import pytest

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from agents.common.tools import ToolError
from agents.hunting.agent import run_hunt
from contracts import LogEvent
from intelligence.evidence import evidence_id, from_log_event
from tests.factories import EMPTY, EVENT, StubTools, alert

SUSPICIOUS = [from_log_event(LogEvent.model_validate(EVENT))]  # u1, h1, 198.51.100.23
OTHER = EVENT | {"id": "evt-2", "user": "u2", "occurred_at": "2026-12-20T10:05:00Z"}
MARKED = evidence_id("log_event", "evt-2")


def hunt_script(*ids: str) -> FakeModelClient:
    return FakeModelClient({"hunting": EMPTY | {"suspicious_event_ids": list(ids)}})


class Searches(StubTools):
    """Answers each search by the field it filters on."""

    def __init__(self, **answers: object) -> None:
        super().__init__()
        self.answers = answers

    async def call(self, agent: str, tool: str, args: dict) -> dict:
        self.calls.append((agent, tool, args))
        field = next(name for name in ("source_ip", "user", "host") if name in args)
        answer = self.answers.get(field, [])
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, tuple):
            return {"events": answer[0], "truncated": True}
        return {"events": answer, "truncated": False}


async def test_marked_events_become_evidence():
    tools, model = Searches(source_ip=[EVENT, OTHER]), hunt_script(MARKED)
    result, evidence = await run_hunt(model, tools, alert(), SUSPICIOUS)
    report = result.output
    assert [item.id for item in evidence] == [MARKED] == report.summary.event_ids
    assert report.summary.events_checked == 1
    [found] = report.summary.found
    assert (found.kind, found.name, found.evidence_ids) == ("user", "u2", [MARKED])
    assert [(p.field, p.value) for p in found.found_by] == [("source_ip", "198.51.100.23")]
    assert {(agent, tool) for agent, tool, _ in tools.calls} == {("hunting", "search_events")}
    args = tools.calls[0][2]
    assert args["limit"] == 100 and args["first"] == "2026-12-20T10:01:00+00:00"
    assert model.requests[0]["payload"]["new_events"][0]["evidence_id"] == MARKED


async def test_ids_not_offered_are_dropped():
    model = hunt_script(SUSPICIOUS[0].id, "ev-invented")
    result, evidence = await run_hunt(model, Searches(user=[OTHER]), alert(), SUSPICIOUS)
    assert evidence == [] and result.output.summary.event_ids == []
    assert result.output.output.suspicious_event_ids == []


async def test_nothing_new_makes_no_model_call():
    model = FakeModelClient({})
    result, _ = await run_hunt(model, Searches(user=[EVENT]), alert(), SUSPICIOUS)
    assert result.calls == [] and model.requests == []
    assert result.output.summary.events_checked == 0


async def test_no_suspicious_events_searches_nothing():
    tools = Searches()
    result, _ = await run_hunt(FakeModelClient({}), tools, alert(), [])
    assert tools.calls == [] and result.output.summary.pivots == []


async def test_one_failed_search_is_recorded():
    tools = Searches(user=ToolError("down"), source_ip=[OTHER])
    result, evidence = await run_hunt(hunt_script(MARKED), tools, alert(), SUSPICIOUS)
    assert [item.id for item in evidence] == [MARKED]
    assert "u1" in result.output.failed_searches[0]


async def test_every_search_failing_raises():
    down = ToolError("down")
    tools = Searches(user=down, host=down, source_ip=down)
    with pytest.raises(AgentFailure):
        await run_hunt(FakeModelClient({}), tools, alert(), SUSPICIOUS)


async def test_truncation_is_an_uncertainty():
    tools = Searches(host=([EVENT], True))
    result, _ = await run_hunt(FakeModelClient({}), tools, alert(), SUSPICIOUS)
    assert any("h1" in note for note in result.output.output.uncertainties)
