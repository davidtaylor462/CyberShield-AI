"""Threat hunting: code searches, the model judges what turned up."""

from typing import Any

from agents.common.client import AgentFailure, ModelClient, ModelResult
from agents.common.tools import ToolClient, ToolError
from agents.hunting.prompt import SYSTEM
from contracts import (
    Alert,
    Evidence,
    Found,
    HuntOutput,
    HuntReport,
    HuntSummary,
    LogEvent,
    Pivot,
)
from intelligence.evidence import from_log_event
from intelligence.hunting.plan import new_events, starting_points, window

AGENT = "hunting"
NAMES = {"source_ip": "address", "user": "user", "host": "host"}


def _found(marked: list[tuple[Evidence, list[Pivot]]], suspicious: list[Evidence]) -> list[Found]:
    """The accounts and hosts that only the hunt's events name."""
    found: dict[tuple[str, str], Found] = {}
    for kind in ("user", "host"):
        known = {item.data.get(kind) for item in suspicious}
        for item, points in marked:
            name = item.data.get(kind)
            if not isinstance(name, str) or not name.strip() or name in known:
                continue
            entry = found.setdefault(
                (kind, name), Found(kind=kind, name=name, evidence_ids=[], found_by=[])
            )
            entry.evidence_ids.append(item.id)
            entry.found_by += [p for p in points if p not in entry.found_by]
    return list(found.values())


async def run_hunt(
    model: ModelClient, tools: ToolClient, alert: Alert, suspicious: list[Evidence]
) -> tuple[ModelResult[HuntReport], list[Evidence]]:
    """`suspicious` is the log events log analysis marked."""
    points, skipped = starting_points(suspicious)
    notes = [f"{skipped} further starting points were not searched"] if skipped else []
    failed: list[str] = []
    returned: list[tuple[LogEvent, Pivot]] = []
    if points:
        start, end, first = window(suspicious)
    for point in points:
        label = f"{NAMES[point.field]} {point.value}"
        args: dict[str, Any] = {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "first": first.isoformat(),
            "limit": 100,
            point.field: point.value,
        }
        try:
            result = await tools.call(AGENT, "search_events", args)
        except ToolError as error:
            failed.append(f"search for {label} failed: {str(error)[:200]}")
            continue
        if result["truncated"]:
            notes.append(f"the search for {label} reached its limit; some events were not seen")
        returned += [(LogEvent.model_validate(e), point) for e in result["events"]]
    if points and len(failed) == len(points):
        raise AgentFailure(failed[0], [])

    offered, cut = new_events(returned, suspicious) if points else ([], 0)
    if cut:
        notes.append(f"{cut} events found by hunting were not judged")
    pairs = [(from_log_event(event), found_by) for event, found_by in offered]
    output = HuntOutput(findings=[], uncertainties=[], next_steps=[], suspicious_event_ids=[])
    calls = []
    if pairs:
        payload = {
            "alert": alert.model_dump(mode="json"),
            "suspicious_events": [item.data for item in suspicious],
            "new_events": [
                {
                    "evidence_id": item.id,
                    "found_by": [p.model_dump() for p in found_by],
                    **item.data,
                }
                for item, found_by in pairs
            ],
        }
        answer = await model.structured(
            agent=AGENT, system=SYSTEM, payload=payload, output=HuntOutput
        )
        output, calls = answer.output, answer.calls

    wanted = set(output.suspicious_event_ids)
    marked = [(item, found_by) for item, found_by in pairs if item.id in wanted]
    ids = [item.id for item, _ in marked]
    output.suspicious_event_ids = ids
    output.uncertainties += notes
    summary = HuntSummary(
        pivots=points,
        events_checked=len(pairs),
        event_ids=ids,
        found=_found(marked, suspicious),
    )
    report = HuntReport(output=output, summary=summary, failed_searches=failed)
    return ModelResult(report, calls), [item for item, _ in marked]
