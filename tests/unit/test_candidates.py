import pytest

from contracts import ActionAdvice, LogEvent, ResponsePlanOutput
from intelligence.evidence import from_alert, from_log_event
from intelligence.response.candidates import build_candidates, candidate_id, merge_advice
from tests.factories import EVENT, alert


def event(number="e1", **changes):
    return from_log_event(LogEvent.model_validate(EVENT | {"id": number} | changes))


def plan(actions):
    return ResponsePlanOutput(findings=[], uncertainties=[], next_steps=[], actions=actions)


def advice(identifier, recommended):
    return ActionAdvice(candidate_id=identifier, recommended=recommended, reason="r")


def test_four_actions_from_the_suspicious_events_only():
    bad = event("e1", user="u1", host="h1", source_ip="198.51.100.23")
    office = event("e2", user="u1", host="h2", source_ip="192.0.2.10")
    found = build_candidates("malicious", [bad.id], [bad, office])
    assert [(c.action, c.target_type, c.target) for c in found] == [
        ("revoke_sessions", "user", "u1"),
        ("reset_password", "user", "u1"),
        ("block_ip", "ip", "198.51.100.23"),
        ("isolate_host", "host", "h1"),
    ]
    assert all(c.evidence_ids == [bad.id] for c in found)
    assert found[0].id == candidate_id("revoke_sessions", "u1")


@pytest.mark.parametrize("verdict", ["benign", "inconclusive"])
def test_no_actions_for_other_verdicts(verdict):
    bad = event()
    assert build_candidates(verdict, [bad.id], [bad]) == []


def test_alert_and_unknown_ids_create_no_target():
    claim = from_alert(alert(host="h9"))
    assert build_candidates("malicious", [claim.id, "ev-unknown"], [claim]) == []


def test_blank_or_absent_values_create_nothing():
    bare = event(user=" ", host=None, source_ip=None)
    assert build_candidates("suspicious", [bare.id], [bare]) == []


def test_one_candidate_per_action_and_target_with_all_evidence():
    first, second = event("e1"), event("e2")
    found = build_candidates("suspicious", [first.id, second.id, first.id], [first, second])
    assert len(found) == 4
    assert found[0].evidence_ids == [first.id, second.id]


def three_candidates():
    bad = event(source_ip=None)
    return build_candidates("malicious", [bad.id], [bad])


def test_model_cannot_add_or_hide_an_option():
    a, b, c = three_candidates()
    output = plan([advice(b.id, True), advice("act-invented", True), advice(b.id, False)])
    merged = merge_advice([a, b, c], output)
    assert [(m.id, m.recommended, m.position) for m in merged] == [
        (b.id, True, 0),
        (a.id, None, 1),
        (c.id, None, 2),
    ]


def test_failed_planning_leaves_every_option():
    merged = merge_advice(three_candidates(), None)
    assert [(m.recommended, m.reason) for m in merged] == [(None, None)] * 3
