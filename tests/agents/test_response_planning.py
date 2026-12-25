from sqlalchemy.ext.asyncio import AsyncSession

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from agents.common.tools import McpToolClient
from agents.response_planning.agent import run_response_planning
from contracts import CorrelationOutput, LogEvent
from database.session import make_engine
from evaluation.scenarios import load, seed
from intelligence.evidence import from_alert, from_log_event
from intelligence.response.candidates import build_candidates
from orchestration.checkpoints import checkpointer
from orchestration.graph import Deps, build_graph
from tests.factories import CORRELATION, EVENT, alert


async def test_planning_sends_candidates_as_untrusted_data():
    bad = from_log_event(LogEvent.model_validate(EVENT))
    candidates = build_candidates("malicious", [bad.id], [bad])
    answer = {"findings": [], "uncertainties": [], "next_steps": [], "actions": []}
    model = FakeModelClient({"response_planning": answer})
    conclusion = CorrelationOutput.model_validate(CORRELATION)
    await run_response_planning(model, alert(), conclusion, [bad], candidates)
    request = model.requests[0]
    assert request["agent"] == "response_planning"
    assert [c["id"] for c in request["payload"]["candidates"]] == [c.id for c in candidates]
    assert [e["id"] for e in request["payload"]["suspicious_events"]] == [bad.id]
    assert "u1" not in request["system"]


async def investigate(urls, name, changes=None, model=None):
    """Run a scenario through the graph with the real tool servers."""
    scenario = load(name)
    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        await seed(session, scenario)
    await engine.dispose()
    if model is None:
        model = FakeModelClient(scenario.fake_script | (changes or {}))

    async def record_run(investigation_id, calls):
        pass

    state = {
        "investigation_id": name,
        "alert": scenario.alert,
        "triage": None,
        "evidence": [from_alert(scenario.alert)],
        "log_analysis": None,
        "threat_intel": None,
        "correlation": None,
        "risk": None,
        "actions": [],
        "response_note": None,
        "downgrades": [],
        "errors": [],
    }
    async with (
        checkpointer(urls["app"]) as saver,
        McpToolClient(urls["tools"], urls["responder"]) as tools,
    ):
        graph = build_graph(Deps(model, tools, record_run), saver)
        config = {"configurable": {"thread_id": f"{name}-{id(state)}"}}
        return await graph.ainvoke(state, config), model


async def test_attack_scenario_proposes_four_actions(clean, urls):
    final, _ = await investigate(urls, "compromised_account")
    actions = final["actions"]
    assert [(a.action, a.target) for a in actions] == [
        ("revoke_sessions", "mreyes"),
        ("reset_password", "mreyes"),
        ("block_ip", "198.51.100.23"),
        ("isolate_host", "fs-finance-02"),
    ]
    assert all(a.recommended and a.reason for a in actions)
    facts = {a.action: (a.inventory, a.criticality, a.other_events) for a in actions}
    assert facts["block_ip"] == (None, None, 2)
    assert facts["isolate_host"][:2] == ("listed", 4)


async def test_travel_scenario_makes_no_planning_call(clean, urls):
    final, model = await investigate(urls, "legitimate_travel")
    assert final["actions"] == []
    assert "response_planning" not in [r["agent"] for r in model.requests]


async def test_planning_failure_keeps_the_candidates(clean, urls):
    refusal = {"response_planning": AgentFailure("refused", [])}
    final, _ = await investigate(urls, "compromised_account", refusal)
    assert [a.recommended for a in final["actions"]] == [None] * 4
    assert [e.agent for e in final["errors"]] == ["response_planning"]


async def test_qualifying_verdict_without_events_is_stated(clean, urls):
    script = load("compromised_account").fake_script
    logs = script["log_analysis"] | {
        "output": script["log_analysis"]["output"] | {"suspicious_event_ids": []}
    }
    final, _ = await investigate(urls, "compromised_account", {"log_analysis": logs})
    assert final["actions"] == []
    assert final["response_note"] == "no action could be tied to a log event"
