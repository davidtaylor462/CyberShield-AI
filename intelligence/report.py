"""Assemble the investigation report from state. No model writes this."""

from datetime import datetime
from typing import Any, cast

from pydantic import AwareDatetime, BaseModel

from contracts import (
    AgentError,
    AgentOutput,
    Evidence,
    Finding,
    HuntSummary,
    Level,
    PastIncident,
    RiskAssessment,
    Severity,
    Technique,
    Verdict,
)
from intelligence.attack.catalogue import load
from intelligence.correlation.rules import clean_findings

SECTIONS = (
    ("triage", "triage"),
    ("log_analysis", "log_analysis"),
    ("threat_intelligence", "threat_intel"),
    ("correlation", "correlation"),
)


class ReportFinding(Finding):
    agent: str
    techniques: list[Technique] = []


class TimelineEntry(BaseModel):
    id: str
    observed_at: AwareDatetime | None
    category: str
    summary: str


class Usage(BaseModel):
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    by_model: dict[str, dict[str, int]] = {}


class Report(BaseModel):
    alert_severity: Severity
    verdict: Verdict
    confidence: Level
    risk: RiskAssessment
    summary: str
    timeline: list[TimelineEntry]
    findings: list[ReportFinding]
    evidence: list[Evidence]
    uncertainties: list[str]
    next_steps: list[str]
    errors: list[AgentError]
    downgrades: list[str]
    usage: Usage
    simulated: bool
    hunt: HuntSummary | None = None
    reputation_sources: list[str] = []  # real sources that answered
    suspicious_event_ids: list[str] = []  # marked by log analysis or hunting
    past_incidents: list[PastIncident] = []  # as they were when this was written


def build_report(
    state: Any, downgrades: list[str], usage: Usage, *, simulated: bool = False
) -> Report:
    """`state` is a finished InvestigationState."""
    evidence: list[Evidence] = state["evidence"]
    known = {item.id for item in evidence}
    correlation = state["correlation"]
    risk: RiskAssessment = state["risk"]

    outputs: list[tuple[str, AgentOutput]] = [
        (agent, state[key]) for agent, key in SECTIONS if state[key] is not None
    ]
    if hunt := state.get("hunt"):
        outputs.append(("hunting", hunt.output))
    memory = state.get("memory")
    if memory and memory.output:
        outputs.append(("memory", memory.output))
    if risk.ratings:
        outputs.append(("risk", risk.ratings))

    findings: list[ReportFinding] = []
    for agent, output in outputs:
        cleaned, _ = clean_findings(output.findings, known)
        for item in cleaned:
            # Only correlation labels findings, and apply_rules has checked the labels.
            techniques = [load()[i] for i in getattr(item, "technique_ids", []) if i in load()]
            values = item.model_dump(exclude={"technique_ids"})
            if agent == "memory":  # a comparison with the past is never an observation
                values["basis"] = "inferred"
            findings.append(ReportFinding(agent=agent, techniques=techniques, **values))

    alert = state["alert"]
    gaps = []
    if not (alert.user or alert.host or alert.source_ip):
        gaps.append("the alert names no user, host or source address")
    if note := state.get("response_note"):
        gaps.append(note)

    cited = set(correlation.timeline_event_ids) if correlation else set()
    ordered = sorted(
        (item for item in evidence if item.id in cited and item.observed_at),
        key=lambda item: cast(datetime, item.observed_at),
    )
    return Report(
        alert_severity=state["alert"].severity,
        verdict=correlation.verdict if correlation else "inconclusive",
        confidence=correlation.confidence if correlation else "low",
        risk=risk,
        summary=correlation.summary if correlation else "Correlation did not complete.",
        timeline=[TimelineEntry(**item.model_dump(exclude={"kind", "data"})) for item in ordered],
        findings=findings,
        evidence=evidence,
        uncertainties=list(
            dict.fromkeys(
                gaps + [u for _, o in outputs for u in o.uncertainties] + risk.uncertainties
            )
        ),
        next_steps=list(dict.fromkeys(s for _, o in outputs for s in o.next_steps)),
        errors=state["errors"],
        downgrades=downgrades,
        usage=usage,
        simulated=simulated,
        hunt=hunt.summary if hunt else None,
        past_incidents=memory.matches if memory else [],
        suspicious_event_ids=list(
            dict.fromkeys(
                (state["log_analysis"].suspicious_event_ids if state["log_analysis"] else [])
                + (hunt.summary.event_ids if hunt else [])
            )
        ),
        reputation_sources=sorted(
            {
                str(item.data["provider"])
                for item in evidence
                if item.kind == "reputation" and item.data.get("provider") != "local-mock"
            }
        ),
    )
