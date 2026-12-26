from agents.common.fake_client import FakeModelClient
from agents.memory.agent import run_comparison
from contracts import CorrelationOutput, Evidence, PastIncident
from tests.factories import EMPTY, alert


async def test_the_comparison_sees_the_conclusion_events_and_matches():
    model = FakeModelClient({"memory": EMPTY | {"raise_to_suspicious": False, "evidence_ids": []}})
    conclusion = CorrelationOutput(
        **EMPTY,
        verdict="benign",
        confidence="high",
        timeline_event_ids=[],
        summary="Nothing unusual.",
        affected_users=[],
        affected_hosts=[],
    )
    event = Evidence(
        id="ev-1", kind="log_event", category="authentication", summary="login", data={}
    )
    match = PastIncident(
        investigation_id=None,
        outcome="real_attack",
        note="seen before",
        marked_at="2026-12-01T00:00:00Z",
        rule_name="r",
        verdict="malicious",
        summary="s",
        findings=[],
        reasons=["similar wording"],
    )
    await run_comparison(model, alert(), conclusion, [event], [match])

    [request] = model.requests
    assert request["agent"] == "memory"
    payload = request["payload"]
    assert set(payload) == {"alert", "conclusion", "current_events", "past_incidents"}
    assert payload["current_events"][0]["id"] == "ev-1"
    assert payload["past_incidents"][0]["note"] == "seen before"
    assert "not evidence about this alert" in request["system"]


async def test_a_script_without_memory_does_not_raise():
    model = FakeModelClient({})
    conclusion = CorrelationOutput(
        **EMPTY,
        verdict="benign",
        confidence="high",
        timeline_event_ids=[],
        summary="s",
        affected_users=[],
        affected_hosts=[],
    )
    result = await run_comparison(model, alert(), conclusion, [], [])
    assert result.output.raise_to_suspicious is False
