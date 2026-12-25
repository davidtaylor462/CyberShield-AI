"""Response planning: advice about the candidates, nothing more."""

from agents.attack_correlation.agent import evidence_payload
from agents.common.client import ModelClient, ModelResult
from agents.response_planning.prompt import SYSTEM
from contracts import Alert, Candidate, CorrelationOutput, Evidence, ResponsePlanOutput


async def run_response_planning(
    model: ModelClient,
    alert: Alert,
    correlation: CorrelationOutput,
    events: list[Evidence],
    candidates: list[Candidate],
) -> ModelResult[ResponsePlanOutput]:
    payload = {
        "alert": alert.model_dump(mode="json"),
        "conclusion": correlation.model_dump(
            mode="json", include={"verdict", "confidence", "summary", "findings"}
        ),
        "suspicious_events": evidence_payload(events),
        "candidates": [candidate.model_dump(mode="json") for candidate in candidates],
    }
    return await model.structured(
        agent="response_planning", system=SYSTEM, payload=payload, output=ResponsePlanOutput
    )
