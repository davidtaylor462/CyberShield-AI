"""Alert triage."""

from agents.alert_triage.prompt import SYSTEM
from agents.common.client import ModelClient, ModelResult
from contracts import Alert, TriageOutput
from intelligence.evidence import from_alert


async def run_triage(model: ModelClient, alert: Alert) -> ModelResult[TriageOutput]:
    payload = {
        "alert": alert.model_dump(mode="json"),
        "alert_evidence_id": from_alert(alert).id,
    }
    return await model.structured(
        agent="triage", system=SYSTEM, payload=payload, output=TriageOutput
    )
