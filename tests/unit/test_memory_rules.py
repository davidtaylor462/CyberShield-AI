from datetime import UTC, datetime

import pytest

from contracts import ComparisonOutput, Evidence, PastIncident
from intelligence.memory.rules import (
    MIN_SIMILARITY,
    Scored,
    fact,
    incident_text,
    may_raise,
    rank,
)


def incident(name="x", outcome="real_attack"):
    return PastIncident(
        investigation_id=name,
        outcome=outcome,
        note=None,
        marked_at=datetime(2026, 12, 1, tzinfo=UTC),
        rule_name="rule",
        verdict="malicious",
        summary="s",
        findings=[],
        reasons=[],
    )


def test_text_is_cut_to_2000_characters():
    text = incident_text("odd_login", "d" * 4000, ["m" * 500] * 100)
    assert len(text) <= 2000
    assert text.startswith("odd_login")
    assert "mmm" in text  # a long description does not crowd out the messages


def test_facts_are_normalised():
    assert fact("user", " MReyes ") == "user:mreyes"
    assert fact("technique", "T1078") == "technique:T1078"


def test_a_match_needs_a_shared_fact_or_closeness():
    far = Scored(incident("far"), {"user:other"}, MIN_SIMILARITY - 0.01)
    near = Scored(incident("near"), set(), MIN_SIMILARITY)
    shared = Scored(incident("shared"), {"user:mreyes", "ip:x", "technique:T1078"}, None)
    found = rank([far, near, shared], {"user:mreyes", "ip:x", "technique:T1078"})
    reasons = {item.investigation_id: item.reasons for item in found}
    assert set(reasons) == {"shared", "near"}
    assert reasons["near"] == ["similar wording"]
    assert set(reasons["shared"]) == {
        "same user mreyes",
        "same address x",
        "same technique T1078",
    }


def test_false_alarms_cannot_crowd_out_a_real_attack():
    facts = {"user:a", "ip:b", "host:c"}
    alarms = [Scored(incident(f"f{i}", "false_alarm"), facts, None) for i in range(10)]
    attack = Scored(incident("attack"), {"user:a"}, None)
    found = rank([*alarms, attack], facts)
    assert [item.outcome for item in found] == ["real_attack"] + ["false_alarm"] * 3


def test_more_shared_facts_rank_first_then_closeness():
    facts = {"user:a", "ip:b"}
    found = rank(
        [
            Scored(incident("one-close"), {"user:a"}, 0.99),
            Scored(incident("one-far"), {"user:a"}, 0.10),
            Scored(incident("two"), facts, None),
        ],
        facts,
    )
    assert [item.investigation_id for item in found] == ["two", "one-close", "one-far"]


EVIDENCE = [
    Evidence(id="ev-log", kind="log_event", category="authentication", summary="s", data={}),
    Evidence(id="ev-rep", kind="reputation", category="reputation", summary="s", data={}),
]


def decide(verdict="benign", outcome="real_attack", raises=True, cited="ev-log", **conditions):
    output = ComparisonOutput(
        findings=[],
        uncertainties=[],
        next_steps=[],
        raise_to_suspicious=raises,
        evidence_ids=[cited],
    )
    options = {"log_analysis_failed": False, "alert_names_entity": True} | conditions
    return may_raise(verdict, output, [incident(outcome=outcome)], EVIDENCE, **options)


@pytest.mark.parametrize("verdict", ["benign", "inconclusive"])
def test_may_raise(verdict):
    assert decide(verdict)


@pytest.mark.parametrize(
    "change",
    [
        {"verdict": "suspicious"},
        {"verdict": "malicious"},
        {"outcome": "false_alarm"},
        {"raises": False},
        {"cited": "ev-unknown"},
        {"cited": "ev-rep"},
        {"log_analysis_failed": True},
        {"alert_names_entity": False},
    ],
)
def test_may_not_raise(change):
    assert not decide(**change)
