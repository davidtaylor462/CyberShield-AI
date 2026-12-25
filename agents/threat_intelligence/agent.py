"""Threat intelligence: code does the lookups, the model interprets them."""

from agents.common.client import ModelClient, ModelResult
from agents.common.tools import ToolClient, ToolError
from agents.threat_intelligence.indicators import extract_indicators
from agents.threat_intelligence.prompt import SYSTEM
from contracts import Alert, Evidence, Reputation, ThreatIntelOutput
from intelligence.evidence import from_reputation

AGENT = "threat_intelligence"


async def run_threat_intel(
    model: ModelClient, tools: ToolClient, alert: Alert
) -> tuple[ModelResult[ThreatIntelOutput], list[Evidence]]:
    evidence: list[Evidence] = []
    reputations, gaps = [], []
    for indicator in extract_indicators(alert):
        try:
            raw = await tools.call(AGENT, f"check_{indicator.kind}", {"value": indicator.value})
        except ToolError as error:
            gaps.append(f"no reputation for {indicator.value}: {str(error)[:200]}")
            continue
        reputation = Reputation.model_validate(raw)
        item = from_reputation(reputation)
        evidence.append(item)
        reputations.append({"evidence_id": item.id, **reputation.model_dump(mode="json")})

    if not reputations:
        output = ThreatIntelOutput(
            findings=[],
            uncertainties=gaps or ["the alert has no indicators to check"],
            next_steps=[],
            assessments=[],
        )
        return ModelResult(output, []), evidence

    payload = {"alert": alert.model_dump(mode="json"), "reputations": reputations}
    result = await model.structured(
        agent=AGENT, system=SYSTEM, payload=payload, output=ThreatIntelOutput
    )
    result.output.uncertainties.extend(gaps)
    return result, evidence
