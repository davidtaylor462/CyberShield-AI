import pytest

from evaluation.evaluators.checks import check, cost_usd
from evaluation.scenarios import Expectation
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
