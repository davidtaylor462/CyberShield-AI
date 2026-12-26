"""Compare the current conclusion with confirmed past incidents."""

from agents.attack_correlation.agent import evidence_payload
from agents.common.client import ModelClient, ModelResult
from agents.memory.prompt import SYSTEM
from contracts import Alert, ComparisonOutput, CorrelationOutput, Evidence, PastIncident


async def run_comparison(
    model: ModelClient,
    alert: Alert,
    conclusion: CorrelationOutput,
    events: list[Evidence],
    matches: list[PastIncident],
) -> ModelResult[ComparisonOutput]:
    payload = {
        "alert": alert.model_dump(mode="json"),
        "conclusion": conclusion.model_dump(mode="json"),
        "current_events": evidence_payload(events),
        "past_incidents": [match.model_dump(mode="json") for match in matches],
    }
    return await model.structured(
        agent="memory", system=SYSTEM, payload=payload, output=ComparisonOutput
    )
