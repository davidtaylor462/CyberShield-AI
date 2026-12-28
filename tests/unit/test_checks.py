import pytest

from evaluation.evaluators.checks import check
from evaluation.scenarios import Expectation
from intelligence.pricing import cost_usd
from intelligence.report import Report

EXPECT = Expectation(verdicts={"malicious", "suspicious"}, min_severity="high")


def report(**overrides):
    values = {
        "alert_severity": "medium",
        "verdict": "malicious",
        "confidence": "high",
        "risk": {"score": 75, "severity": "critical", "criticality": 4, "privilege": 1},
        "summary": "s",
        "timeline": [],
        "evidence": [
            {"id": "ev-1", "kind": "log_event", "category": "c", "summary": "s", "data": {}}
        ],
        "findings": [
            {
                "agent": "a",
                "statement": "s",
                "basis": "observed",
                "evidence_ids": ["ev-1"],
                "confidence": "high",
            }
        ],
        "uncertainties": [],
        "next_steps": [],
        "errors": [],
        "downgrades": [],
        "usage": {
            "calls": 5,
            "input_tokens": 100,
            "output_tokens": 10,
            "latency_ms": 9,
            "by_model": {"claude-opus-5-6": {"input_tokens": 100, "output_tokens": 10}},
        },
        "simulated": False,
    }
    return Report.model_validate(values | overrides)


def test_good_report_passes():
    assert check(report(), EXPECT) == []


def test_wrong_verdict_fails():
    assert "verdict" in check(report(verdict="benign"), EXPECT)[0]


def test_low_severity_fails_when_minimum_set():
    low = {"score": 8, "severity": "low", "criticality": 4, "privilege": 1}
    assert "severity" in check(report(risk=low), EXPECT)[0]
    assert check(report(risk=low), Expectation(verdicts={"malicious"})) == []


@pytest.mark.parametrize("ids", [[], ["ev-missing"]])
def test_observed_finding_without_existing_evidence_fails(ids):
    finding = {
        "agent": "a",
        "statement": "s",
        "basis": "observed",
        "evidence_ids": ids,
        "confidence": "high",
    }
    assert "evidence" in check(report(findings=[finding]), EXPECT)[0]


def test_missing_usage_fails():
    assert "usage" in check(report(usage={}), EXPECT)[0]
    zero = {"calls": 5, "input_tokens": 0, "output_tokens": 0, "latency_ms": 0, "by_model": {}}
    assert "usage" in check(report(usage=zero), EXPECT)[0]
    assert check(report(usage=zero, simulated=True), EXPECT) == []


def test_cost():
    million = {"input_tokens": 1_000_000, "output_tokens": 1_000_000}
    assert cost_usd({"claude-opus-5-6": million}) == 24
    assert cost_usd({"claude-sonnet-5-6": million}) == 12
    assert cost_usd({"some-other-model": million}) is None
    assert cost_usd({"simulated": {"input_tokens": 0, "output_tokens": 0}}) == 0


ATTACK = Expectation(verdicts={"malicious"}, recommended={"revoke_sessions", "reset_password"})


def proposal(action, recommended=True):
    return {"action": action, "recommended": recommended}


def test_attack_needs_both_user_actions_recommended():
    both = [proposal("revoke_sessions"), proposal("reset_password")]
    assert check(report(), ATTACK, both) == []
    one = [proposal("revoke_sessions"), proposal("reset_password", False)]
    assert check(report(), ATTACK, one) == ["reset_password was not recommended"]


def test_travel_must_propose_nothing():
    quiet = Expectation(verdicts={"malicious"})
    assert check(report(), quiet, []) == []
    assert "no actions expected" in check(report(), quiet, [proposal("block_ip", False)])[0]


def test_missing_and_forbidden_targets_fail():
    expect = Expectation(
        verdicts={"malicious"},
        recommended={"revoke_sessions"},
        affected={"lbarrett"},
        untouched={"svc-backup"},
    )
    actions = [{"action": "revoke_sessions", "target": "svc-backup", "recommended": True}]
    failures = " ".join(check(report(), expect, actions))
    assert "lbarrett was not offered" in failures and "svc-backup was offered" in failures


def test_missing_expected_technique_fails():
    expect = Expectation(verdicts={"malicious"}, techniques={"T1078"})
    assert any("T1078" in failure for failure in check(report(), expect))
    labelled = report().model_dump()
    labelled["findings"][0]["techniques"] = [
        {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"}
    ]
    assert check(Report.model_validate(labelled), expect) == []


def test_a_missing_past_incident_fails():
    expect = Expectation(verdicts={"malicious"}, past={"real_attack"})
    assert "no past real_attack was found" in check(report(), expect)
