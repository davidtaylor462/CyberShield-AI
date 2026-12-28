"""When a serious alert starts an investigation of its own."""

from datetime import UTC, datetime, timedelta

import pytest

from intelligence.intake.rules import Group, Limits, decide, group_key

NOW = datetime(2026, 12, 26, 12, tzinfo=UTC)


def test_group_key_prefers_the_address():
    assert group_key("amy", "10.0.0.1", "web") == "ip:10.0.0.1"
    assert group_key("amy", None, "web") == "user:amy"
    assert group_key(None, None, "web") == "host:web"
    assert group_key(None, None, None) == "none"


def waiting(level):
    return Group("waiting", level, None, False)


def started(level, minutes_ago, escalation=False):
    return Group("started", level, NOW - timedelta(minutes=minutes_ago), escalation)


@pytest.mark.parametrize(
    "newest,level,expected",
    [
        (None, 10, "new"),
        (waiting(10), 12, "replace"),
        (waiting(10), 10, "ignore"),
        (started(10, 5), 10, "ignore"),
        (started(10, 5), 12, "escalate"),
        (started(10, 5, escalation=True), 15, "ignore"),
        (started(10, 60), 10, "new"),
        (Group("expired", 10, None, False), 10, "new"),
    ],
)
def test_decide(newest, level, expected):
    assert decide(newest, level, NOW, Limits()) == expected
