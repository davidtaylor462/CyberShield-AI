"""Risk assessment: ratings and business impact."""

from agents.attack_correlation.agent import evidence_payload
from agents.common.client import ModelClient, ModelResult
from agents.risk_assessment.prompt import SYSTEM
from contracts import Alert, CorrelationOutput, Evidence, RiskAssessment, RiskRatings


async def run_risk(
    model: ModelClient,
    alert: Alert,
    correlation: CorrelationOutput,
    assessment: RiskAssessment,
    evidence: list[Evidence],
) -> ModelResult[RiskRatings]:
    payload = {
        "alert": alert.model_dump(mode="json"),
        "correlation": correlation.model_dump(mode="json"),
        "score": assessment.model_dump(mode="json", exclude={"ratings"}),
        "evidence": evidence_payload(evidence),
    }
    result = await model.structured(
        agent="risk", system=SYSTEM, payload=payload, output=RiskRatings
    )
    known = {item.id for item in evidence}
    for rating in (result.output.privilege, result.output.data_sensitivity):
        rating.evidence_ids = [i for i in rating.evidence_ids if i in known]
    return result
