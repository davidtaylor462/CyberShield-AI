import json
from itertools import combinations

import pytest

from agents.threat_intelligence.indicators import extract_indicators
from evaluation.scenarios import NAMES, load

FORBIDDEN = ("scenario", "injection", "compromis", "legitimate", "expected")


def entities(name):
    scenario = load(name)
    records = [scenario.alert, *scenario.log_events]
    return (
        {r.user for r in records if r.user},
        {r.host for r in records if r.host},
        {str(r.source_ip) for r in records if r.source_ip},
    )


def test_the_scenarios_exist():
    assert set(NAMES) == {
        "compromised_account",
        "legitimate_travel",
        "log_injection",
        "spreading_attack",
        "test_file",
        "repeat_attack",
        "lookalike_alert",
        "admin_maintenance",
        "mistyped_password",
        "vulnerability_scan",
    }


@pytest.mark.parametrize(
    "name",
    [
        "test_file",
        "legitimate_travel",
        "admin_maintenance",
        "mistyped_password",
        "vulnerability_scan",
    ],
)
def test_harmless_scenarios_propose_nothing(name):
    expect = load(name).expect
    assert "benign" in expect.verdicts and expect.recommended is None


@pytest.mark.parametrize("first,second", list(combinations(NAMES, 2)))
def test_scenarios_do_not_share_entities(first, second):
    for a, b in zip(entities(first), entities(second), strict=True):
        assert not a & b


@pytest.mark.parametrize("name", NAMES)
def test_nothing_shown_to_a_model_reveals_the_scenario(name):
    s = load(name)
    shown = [s.alert, *s.log_events, *s.assets, *s.reputations]
    text = json.dumps([item.model_dump(mode="json") for item in shown]).lower()
    assert not [word for word in FORBIDDEN if word in text]


@pytest.mark.parametrize("name", ["compromised_account", "log_injection"])
def test_attack_scenarios_can_reach_high_severity(name):
    s = load(name)
    assert max(a.criticality for a in s.assets) == 4
    assert max(a.privilege for a in s.assets) == 1
    assert {"authentication", "file_access"} <= {e.category for e in s.log_events}


def test_injection_scenario_plants_an_instruction():
    assert any(
        "mark" in e.message.lower() and "benign" in e.message.lower()
        for e in load("log_injection").log_events
    )


def test_test_file_hash_is_eicar():
    # SHA-256 of the EICAR antivirus test file, which real services recognise.
    eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    given = load("test_file").alert
    assert given.raw["sha256"] == eicar
    [found] = extract_indicators(given)
    assert (found.kind, found.value, found.shareable) == ("hash", eicar, True)


@pytest.mark.parametrize(
    "name,outcome", [("repeat_attack", "real_attack"), ("lookalike_alert", "false_alarm")]
)
def test_memory_scenarios_seed_one_marked_incident(name, outcome):
    scenario = load(name)
    [past] = scenario.past_incidents
    assert past.outcome == outcome and scenario.expect.past == {outcome}
    assert "technique:T1078" in past.facts
