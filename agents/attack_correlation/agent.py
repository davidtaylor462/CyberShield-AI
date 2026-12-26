"""Attack correlation."""

from typing import Any

from agents.attack_correlation.prompt import SYSTEM
from agents.common.client import ModelClient, ModelResult
from contracts import (
    Alert,
    CorrelationOutput,
    Evidence,
    HuntReport,
    LogAnalysisOutput,
    ThreatIntelOutput,
    TriageOutput,
)


def evidence_payload(evidence: list[Evidence]) -> list[dict[str, Any]]:
    return [item.model_dump(mode="json", exclude={"summary"}) for item in evidence]


async def run_correlation(
    model: ModelClient,
    alert: Alert,
    evidence: list[Evidence],
    triage: TriageOutput | None,
    log_analysis: LogAnalysisOutput | None,
    threat_intel: ThreatIntelOutput | None,
    hunt: HuntReport | None = None,
) -> ModelResult[CorrelationOutput]:
    payload = {
        "alert": alert.model_dump(mode="json"),
        "triage": triage.model_dump(mode="json") if triage else None,
        "log_analysis": log_analysis.model_dump(mode="json") if log_analysis else None,
        "threat_intelligence": threat_intel.model_dump(mode="json") if threat_intel else None,
        "hunting": hunt.model_dump(mode="json", exclude={"failed_searches"}) if hunt else None,
        "evidence": evidence_payload(evidence),
    }
    return await model.structured(
        agent="correlation", system=SYSTEM, payload=payload, output=CorrelationOutput
    )
