"""Log analysis: the model chooses searches; code turns results into evidence."""

from typing import Any

from pydantic import AwareDatetime, BaseModel

from agents.common.client import AgentFailure, ModelClient, ModelResult, ToolSpec
from agents.common.tools import ToolClient
from agents.log_analysis.prompt import SYSTEM
from contracts import Alert, AssetRecord, Evidence, LogAnalysisOutput, LogEvent, TriageOutput
from intelligence.evidence import from_alert, from_asset, from_log_event

AGENT = "log_analysis"
MAX_TOOL_CALLS = 8


class SearchEventsArgs(BaseModel):
    start: AwareDatetime
    end: AwareDatetime
    user: str | None = None
    host: str | None = None
    source_ip: str | None = None
    category: str | None = None
    limit: int = 50


class GetAssetArgs(BaseModel):
    name: str


TOOLS = [
    ToolSpec(
        "search_events",
        "Security events between two times (at most 7 days apart), oldest first; limit at most "
        "100. category is one of authentication, vpn, file_access, network, application, hr; "
        "leave it out to get every category.",
        SearchEventsArgs,
    ),
    ToolSpec("get_asset", "Criticality and privilege of a user or host", GetAssetArgs),
]


async def run_log_analysis(
    model: ModelClient, tools: ToolClient, alert: Alert, triage: TriageOutput
) -> tuple[ModelResult[LogAnalysisOutput], list[Evidence]]:
    collected: dict[str, Evidence] = {}
    searches: list[bool] = []

    def keep(evidence: Evidence) -> str:
        collected.setdefault(evidence.id, evidence)
        return evidence.id

    async def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "search_events":
            searches.append(False)
        result = await tools.call(AGENT, name, args)
        if name == "search_events":
            searches[-1] = True
            events = [LogEvent.model_validate(event) for event in result["events"]]
            return {
                "events": [
                    {"evidence_id": keep(from_log_event(e)), **e.model_dump(mode="json")}
                    for e in events
                ]
            }
        if result["asset"] is None:
            return {"asset": None}
        asset = AssetRecord.model_validate(result["asset"])
        return {"asset": {"evidence_id": keep(from_asset(asset)), **asset.model_dump()}}

    payload = {
        "alert": alert.model_dump(mode="json"),
        "alert_evidence_id": from_alert(alert).id,
        "triage": triage.model_dump(mode="json"),
    }
    result = await model.tool_loop(
        agent=AGENT,
        system=SYSTEM,
        payload=payload,
        output=LogAnalysisOutput,
        tools=TOOLS,
        call_tool=call_tool,
        max_calls=MAX_TOOL_CALLS,
    )
    if searches and not any(searches):
        # A conclusion drawn without having read any log must not count as "nothing found".
        raise AgentFailure("no log search succeeded", result.calls)
    return result, list(collected.values())
