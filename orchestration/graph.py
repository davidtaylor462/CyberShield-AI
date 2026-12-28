"""The supervisor: a fixed LangGraph workflow. Routing is code, not a model."""

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import interrupt

from agents.alert_triage.agent import run_triage
from agents.attack_correlation.agent import run_correlation
from agents.common.client import AgentFailure, CallRecord, ModelClient
from agents.common.tools import ToolClient, ToolError
from agents.hunting.agent import run_hunt
from agents.log_analysis.agent import run_log_analysis
from agents.memory.agent import run_comparison
from agents.response_planning.agent import run_response_planning
from agents.risk_assessment.agent import run_risk
from agents.threat_intelligence.agent import run_threat_intel
from contracts import AgentError, AssetRecord, MemoryReport
from intelligence.correlation.rules import apply_rules
from intelligence.evidence import from_asset
from intelligence.hunting.plan import starting_points
from intelligence.memory.rules import incident_text, may_raise
from intelligence.redact import redact
from intelligence.response.candidates import build_candidates, merge_advice
from intelligence.risk_engine.score import score
from observability import tracing
from orchestration.memory import DatabaseMemoryStore, facts_of, messages
from orchestration.response import ActionStore, add_facts, execute_approved, verify_approved
from orchestration.state import InvestigationState, merge_by_id, suspicious_ids


@dataclass
class Deps:
    model: ModelClient
    tools: ToolClient
    record_run: Callable[[str, list[CallRecord]], Awaitable[None]]
    actions: ActionStore | None = None  # needed once an investigation is approved
    internal_domains: tuple[str, ...] = ()  # never told to a reputation service
    memory: DatabaseMemoryStore | None = None
    simulated: bool = False  # scripted runs recall only what scripted runs marked


Update = dict[str, Any]
MAX_UNMARKED_EVENTS = 50
RAISED = " Raised to suspicious because it resembles a past incident you marked as a real attack."


async def guarded(
    deps: Deps,
    state: InvestigationState,
    agent: str,
    key: str,
    run: Awaitable[Any],
) -> Update:
    """Record the agent's calls; any failure becomes an entry in `errors`.

    `run` returns a ModelResult, or (ModelResult, evidence).
    """
    try:
        outcome = await run
    except Exception as error:
        calls = error.calls if isinstance(error, AgentFailure) else []
        reason = error.reason if isinstance(error, AgentFailure) else None
        reason = reason or f"{type(error).__name__}: {error}"
        calls = calls or [CallRecord(agent=agent, model="none")]
        calls[-1].error = calls[-1].error or redact(reason)[:500]
        tracing.current().error(type(error).__name__, reason)
        await deps.record_run(state["investigation_id"], calls)
        return {"errors": [AgentError(agent=agent, reason=redact(reason)[:500])]}
    result, evidence = outcome if isinstance(outcome, tuple) else (outcome, [])
    await deps.record_run(state["investigation_id"], result.calls)
    return {key: result.output, "evidence": evidence}


async def affected_assets(
    tools: ToolClient, state: InvestigationState
) -> tuple[list[AssetRecord | None], list[AssetRecord], list[str]]:
    """Code picks the assets to score: the alert's entities and those in cited log events."""
    cited = set(suspicious_ids(state))
    if state["correlation"]:
        cited.update(state["correlation"].timeline_event_ids)
        cited.update(i for f in state["correlation"].findings for i in f.evidence_ids)
    names: list[object] = [state["alert"].user, state["alert"].host]
    for item in state["evidence"]:
        if item.kind == "log_event" and item.id in cited:
            names += [item.data.get("user"), item.data.get("host")]

    scored: list[AssetRecord | None] = []
    unreachable: list[str] = []
    for name in dict.fromkeys(n for n in names if isinstance(n, str) and n):
        try:
            record = (await tools.call("risk", "get_asset", {"name": name}))["asset"]
        except ToolError:
            record = None
            unreachable.append(name)
        scored.append(AssetRecord.model_validate(record) if record else None)
    return scored, [asset for asset in scored if asset], unreachable


def traced(
    name: str,
    node: Callable[[InvestigationState], Awaitable[Update]],
    kind: tracing.Kind = "AGENT",
) -> Any:  # LangGraph's node protocols do not accept a plain Callable type
    """One span per step. The approval node has none: its interrupt is not an error."""

    async def run(state: InvestigationState) -> Update:
        with tracing.span(name, kind):
            return await node(state)

    return run


def build_graph(deps: Deps, checkpointer: BaseCheckpointSaver) -> CompiledStateGraph:
    async def triage(state: InvestigationState) -> Update:
        return await guarded(
            deps, state, "triage", "triage", run_triage(deps.model, state["alert"])
        )

    async def log_analysis(state: InvestigationState) -> Update:
        assert state["triage"] is not None
        return await guarded(
            deps,
            state,
            "log_analysis",
            "log_analysis",
            run_log_analysis(deps.model, deps.tools, state["alert"], state["triage"]),
        )

    async def threat_intel(state: InvestigationState) -> Update:
        return await guarded(
            deps,
            state,
            "threat_intelligence",
            "threat_intel",
            run_threat_intel(deps.model, deps.tools, state["alert"], deps.internal_domains),
        )

    async def hunting(state: InvestigationState) -> Update:
        wanted = set(suspicious_ids(state))
        marked = [e for e in state["evidence"] if e.id in wanted and e.kind == "log_event"]
        if not starting_points(marked)[0]:
            return {}  # nothing to search for, so no hunt to report
        update = await guarded(
            deps,
            state,
            "hunting",
            "hunt",
            run_hunt(deps.model, deps.tools, state["alert"], marked),
        )
        if "hunt" in update and update["hunt"].failed_searches:
            update["errors"] = [
                AgentError(agent="hunting", reason=redact(reason)[:500])
                for reason in update["hunt"].failed_searches
            ]
        return update

    async def correlation(state: InvestigationState) -> Update:
        update = await guarded(
            deps,
            state,
            "correlation",
            "correlation",
            run_correlation(
                deps.model,
                state["alert"],
                state["evidence"],
                state["triage"],
                state["log_analysis"],
                state["threat_intel"],
                state.get("hunt"),
            ),
        )
        if "correlation" not in update:
            return update
        alert = state["alert"]
        update["correlation"], update["downgrades"] = apply_rules(
            update["correlation"],
            state["evidence"],
            log_analysis_failed=state["log_analysis"] is None,
            alert_names_entity=bool(alert.user or alert.host or alert.source_ip),
        )
        return update

    async def memory_step(state: InvestigationState) -> Update:
        """Recall marked incidents. Correlation has already decided without them."""
        if deps.memory is None:
            return {}
        alert, conclusion = state["alert"], state["correlation"]
        wanted = set(suspicious_ids(state))
        logged = [e for e in state["evidence"] if e.kind == "log_event"]
        marked = [e for e in logged if e.id in wanted]
        claimed = conclusion.findings if conclusion else []
        techniques = [i for finding in claimed for i in finding.technique_ids]
        try:
            matches, problem = await deps.memory.find(
                uuid.UUID(state["investigation_id"]),
                deps.simulated,
                facts_of(alert, marked, techniques, deps.internal_domains),
                incident_text(alert.rule_name, alert.description, messages(marked)),
            )
        except Exception as error:
            reason = redact(f"{type(error).__name__}: {error}")[:500]
            tracing.current().error(type(error).__name__, reason)
            return {"errors": [AgentError(agent="memory", reason=reason)]}
        errors = [AgentError(agent="memory", reason=problem)] if problem else []
        if not matches:
            return {"errors": errors}
        if conclusion is None:
            return {"memory": MemoryReport(matches=matches), "errors": errors}

        events = marked or logged[:MAX_UNMARKED_EVENTS]
        update = await guarded(
            deps,
            state,
            "memory",
            "comparison",
            run_comparison(deps.model, alert, conclusion, events, matches),
        )
        output = update.pop("comparison", None)
        errors += update.pop("errors", [])
        update |= {"memory": MemoryReport(matches=matches, output=output), "errors": errors}
        if output and may_raise(
            conclusion.verdict,
            output,
            matches,
            state["evidence"],
            log_analysis_failed=state["log_analysis"] is None,
            alert_names_entity=bool(alert.user or alert.host or alert.source_ip),
        ):
            note = f"{conclusion.verdict} raised to suspicious: resembles a confirmed real attack"
            update["downgrades"] = [*state["downgrades"], note]
            update["correlation"] = conclusion.model_copy(
                update={
                    "verdict": "suspicious",
                    "confidence": "low",
                    "summary": conclusion.summary + RAISED,
                }
            )
        return update

    async def risk(state: InvestigationState) -> Update:
        conclusion = state["correlation"]
        assets, found, unreachable = await affected_assets(deps.tools, state)
        errors = []
        if unreachable:
            reason = f"asset lookup failed for {', '.join(unreachable)}"
            errors.append(AgentError(agent="risk", reason=reason))
        assessment = score(conclusion.verdict if conclusion else "inconclusive", assets)
        evidence = [from_asset(asset) for asset in found]
        if conclusion is None:
            return {"risk": assessment, "evidence": evidence, "errors": errors}
        update = await guarded(
            deps,
            state,
            "risk",
            "ratings",
            run_risk(
                deps.model,
                state["alert"],
                conclusion,
                assessment,
                merge_by_id(state["evidence"], evidence),
            ),
        )
        assessment.ratings = update.pop("ratings", None)
        errors += update.pop("errors", [])
        return update | {"risk": assessment, "evidence": evidence, "errors": errors}

    async def response(state: InvestigationState) -> Update:
        conclusion = state["correlation"]
        if conclusion is None or conclusion.verdict not in ("malicious", "suspicious"):
            return {}
        suspicious = suspicious_ids(state)
        candidates = build_candidates(conclusion.verdict, suspicious, state["evidence"])
        if not candidates:
            return {"response_note": "no action could be tied to a log event"}
        candidates, errors = await add_facts(deps.tools, candidates)
        events = [item for item in state["evidence"] if item.id in suspicious]
        update = await guarded(
            deps,
            state,
            "response_planning",
            "plan",
            run_response_planning(deps.model, state["alert"], conclusion, events, candidates),
        )
        actions = merge_advice(candidates, update.get("plan"))
        return {"actions": actions, "errors": errors + update.get("errors", [])}

    async def approval(state: InvestigationState) -> Update:
        # Decisions are read from the database; resuming only wakes the graph.
        interrupt("awaiting decisions")
        return {}

    async def execute(state: InvestigationState) -> Update:
        assert deps.actions is not None
        await execute_approved(deps.tools, deps.actions, state["investigation_id"])
        return {}

    async def verify(state: InvestigationState) -> Update:
        assert deps.actions is not None
        return {"errors": await verify_approved(deps.actions, state["investigation_id"])}

    def after_response(state: InvestigationState) -> str:
        return "approval" if state.get("actions") else END

    def after_triage(state: InvestigationState) -> list[str]:
        if state["triage"] is None:
            return [END]
        return ["log_analysis_agent", "threat_intel_agent"]

    graph = StateGraph(InvestigationState)
    graph.add_node("triage_agent", traced("triage", triage))
    graph.add_node("log_analysis_agent", traced("log_analysis", log_analysis))
    graph.add_node("threat_intel_agent", traced("threat_intelligence", threat_intel))
    graph.add_edge(START, "triage_agent")
    graph.add_conditional_edges(
        "triage_agent", after_triage, ["log_analysis_agent", "threat_intel_agent", END]
    )
    graph.add_node("hunting_agent", traced("hunting", hunting))
    graph.add_node("correlation_agent", traced("correlation", correlation))
    graph.add_node("risk_agent", traced("risk", risk))
    graph.add_edge(["log_analysis_agent", "threat_intel_agent"], "hunting_agent")
    graph.add_edge("hunting_agent", "correlation_agent")
    graph.add_node("memory_step", traced("memory", memory_step))
    graph.add_edge("correlation_agent", "memory_step")
    graph.add_edge("memory_step", "risk_agent")
    graph.add_node("response_agent", traced("response_planning", response))
    graph.add_edge("risk_agent", "response_agent")
    graph.add_node("approval", approval)
    graph.add_conditional_edges("response_agent", after_response, ["approval", END])
    graph.add_node("execute", traced("execute", execute, "CHAIN"))
    graph.add_node("verify", traced("verify", verify, "CHAIN"))
    graph.add_edge("approval", "execute")
    graph.add_edge("execute", "verify")
    graph.add_edge("verify", END)
    return graph.compile(checkpointer=checkpointer)
