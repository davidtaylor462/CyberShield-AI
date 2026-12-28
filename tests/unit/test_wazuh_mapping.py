"""Turning a Wazuh message into an event, and sometimes an alert."""

import json

import pytest

from intelligence.intake.mapping import Unreadable, read, severity_for
from tests.wazuh import line


def test_a_recorded_alert_becomes_an_event():
    record = read(line())
    assert record.alert is None and record.level == 5
    event = record.event
    assert (event.id, event.category) == ("wz-1798279533.710411", "authentication")
    assert (event.user, event.host) == ("mreyes", "fs-finance-02")
    assert str(event.source_ip) == "198.51.100.23"
    assert event.message.startswith("Dec 26 10:05:31")
    assert event.occurred_at.isoformat() == "2026-12-26T10:05:33.018000+00:00"
    assert event.data == {
        "rule_id": "5760",
        "level": 5,
        "groups": ["syslog", "sshd", "authentication_failed"],
        "mitre": ["T1110.001", "T1021.004"],
    }


def test_level_ten_is_also_an_alert():
    alert = read(line(level=10, description="sshd: brute force")).alert
    assert alert is not None
    assert (alert.source, alert.external_id) == ("wazuh", "1798279533.710411")
    assert (alert.rule_name, alert.severity) == ("sshd: brute force", "medium")
    assert (alert.user, alert.host) == ("mreyes", "fs-finance-02")
    assert alert.raw["rule_id"] == "5760"


def test_the_trigger_level_can_be_changed():
    assert read(line(level=7), trigger_level=7).alert is not None


@pytest.mark.parametrize(
    "level,severity",
    [(6, "low"), (7, "medium"), (11, "medium"), (12, "high"), (15, "critical")],
)
def test_severity(level, severity):
    assert severity_for(level) == severity


@pytest.mark.parametrize(
    "data,user",
    [
        ({"dstuser": "amy"}, "amy"),
        ({"srcuser": "amy"}, "amy"),
        ({"dstuser": "root", "srcuser": "amy"}, "amy"),
        ({"dstuser": "root"}, "root"),
        ({}, None),
    ],
)
def test_user(data, user):
    assert read(line(data=data)).event.user == user


@pytest.mark.parametrize(
    "groups,category",
    [
        (["sshd", "authentication_success"], "authentication"),
        (["ossec", "syscheck"], "file_access"),
        (["firewall"], "network"),
        (["web"], "network"),
        (["ids"], "network"),
        (["ossec"], "application"),
    ],
)
def test_category(groups, category):
    assert read(line(groups=groups)).event.category == category


def test_host_falls_back_to_the_agent_name():
    assert read(line(host=None)).event.host == "f3fce58672bd"


def test_bad_address_is_dropped():
    assert read(line(ip="not-an-ip")).event.source_ip is None


def test_long_text_is_cut():
    record = read(line(level=10, full_log="x" * 5000))
    assert len(record.event.message) == 2000
    assert record.alert is not None and len(record.alert.description) == 4000


def test_without_full_log_the_description_is_used():
    assert read(line(full_log=None)).event.message == "sshd: authentication failed."


def test_nul_characters_are_removed_everywhere():
    record = read(line(level=10, full_log="a\x00b", user="my\x00user", groups=["x\x00y"]))
    assert record.event.message == "ab" and record.event.user == "myuser"
    assert record.event.data["groups"] == ["xy"]
    assert record.alert is not None


def test_bad_utf8_is_replaced_not_fatal():
    broken = line(full_log="caf?").replace(b"caf?", b"caf\xff")
    assert read(broken).event.message == "caf\ufffd"


def _without(key):
    record = json.loads(line())
    del record[key]
    return json.dumps(record).encode()


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"{",
        b"[1]",
        b'"x"',
        b"{}",
        b"[" * 100_000,
        line(id=""),
        line(id="1" * 191),
        line(at="yesterday"),
        line(at="2026-12-26T10:05:33"),
        line(level="high"),
        line(rule=None),
        line(data="x"),
        _without("timestamp"),
    ],
)
def test_unreadable(message):
    with pytest.raises(Unreadable):
        read(message)


def test_the_reason_never_quotes_the_message():
    with pytest.raises(Unreadable) as raised:
        read(line(at="secret-marker"))
    assert "secret-marker" not in str(raised.value)


@pytest.mark.parametrize(
    "decoder",
    [{"name": "sshd"}, {"parent": "sshd", "name": "sshd-success"}, {"name": "pam"}],
)
def test_a_correlation_rule_about_logins_is_authentication(decoder):
    # Rule 40112 "failures followed by a success" is tagged only syslog and attacks.
    record = read(line(groups=["syslog", "attacks"], decoder=decoder))
    assert record.event.category == "authentication"


def test_a_login_program_does_not_override_a_file_change():
    record = read(line(groups=["ossec", "syscheck"], decoder={"name": "sshd"}))
    assert record.event.category == "file_access"
