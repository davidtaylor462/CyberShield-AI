"""What one investigation knows."""

import operator
from typing import Annotated, TypedDict

from contracts import (
    AgentError,
    Alert,
    CorrelationOutput,
    Evidence,
    HuntReport,
    LogAnalysisOutput,
    MemoryReport,
    PlannedAction,
    RiskAssessment,
    ThreatIntelOutput,
    TriageOutput,
)


def merge_by_id(current: list[Evidence], new: list[Evidence]) -> list[Evidence]:
    """Reducer: keep one copy of each evidence ID, in first-seen order."""
    merged = {item.id: item for item in current}
    for item in new:
        merged.setdefault(item.id, item)
    return list(merged.values())


class InvestigationState(TypedDict):
    investigation_id: str
    alert: Alert
    triage: TriageOutput | None
    evidence: Annotated[list[Evidence], merge_by_id]
    log_analysis: LogAnalysisOutput | None
    threat_intel: ThreatIntelOutput | None
    hunt: HuntReport | None
    correlation: CorrelationOutput | None
    memory: MemoryReport | None
    risk: RiskAssessment | None
    actions: list[PlannedAction]
    response_note: str | None
    downgrades: list[str]
    errors: Annotated[list[AgentError], operator.add]


def suspicious_ids(state: InvestigationState) -> list[str]:
    """What log analysis marked, plus what hunting marked."""
    logs, hunt = state["log_analysis"], state.get("hunt")  # absent in older checkpoints
    ids = list(logs.suspicious_event_ids) if logs else []
    ids += hunt.summary.event_ids if hunt else []
    return list(dict.fromkeys(ids))
