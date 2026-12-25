import pytest
from pydantic import ValidationError

from contracts import Alert
from intelligence.evidence import evidence_id

ALERT = {
    "source": "siem",
    "external_id": "a-1",
    "rule_name": "unfamiliar_login",
    "severity": "medium",
    "occurred_at": "2026-12-20T10:00:00Z",
    "description": "d",
}


def test_alert_accepts_aware_timestamp():
    assert Alert(**ALERT).occurred_at.utcoffset() is not None


def test_naive_timestamp_rejected():
    with pytest.raises(ValidationError):
        Alert(**ALERT | {"occurred_at": "2026-12-20T10:00:00"})


def test_evidence_id_is_stable():
    assert evidence_id("log_event", "1") == evidence_id("log_event", "1")
    assert evidence_id("log_event", "1") != evidence_id("asset", "1")
    assert evidence_id("log_event", "1").startswith("ev-")
    assert len(evidence_id("log_event", "1")) == 15
