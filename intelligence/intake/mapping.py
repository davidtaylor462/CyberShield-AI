"""Turn one line of Wazuh's alerts.json into an event, and sometimes an alert. Pure functions."""

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from contracts import Alert, LogEvent, Severity

MAX_ID = 190
SOURCE = "wazuh"
NETWORK_GROUPS = {"firewall", "web", "ids"}
LOGIN_PROGRAMS = {"sshd", "pam", "su", "sudo"}  # decoder names


class Unreadable(Exception):
    """The message is not a Wazuh alert. The reason never quotes it."""


@dataclass(frozen=True)
class WazuhRecord:
    event: LogEvent
    level: int
    alert: Alert | None  # set when the level is high enough to be investigated


def severity_for(level: int) -> Severity:
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    return "medium" if level >= 7 else "low"


def _clean(value: Any) -> Any:
    """PostgreSQL cannot store the NUL character or half of a surrogate pair."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode(errors="replace").decode()
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    return [_clean(item) for item in value] if isinstance(value, list) else value


def _text(value: Any, limit: int = 200) -> str | None:
    return value.strip()[:limit] or None if isinstance(value, str) else None


def _address(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def _user(data: dict[str, Any]) -> str | None:
    target, actor = _text(data.get("dstuser")), _text(data.get("srcuser"))
    # "sudo" and "su" name the account that acted in srcuser and root in dstuser.
    if actor and (not target or target == "root"):
        return actor
    return target


def _category(groups: list[str], decoder: dict[str, Any]) -> str:
    programs = {str(decoder.get("name")), str(decoder.get("parent"))}
    # Some correlation rules are tagged only "attacks"; the decoder still says what they read.
    # Calling them anything else would let one login attack count as two kinds of evidence.
    login = LOGIN_PROGRAMS & programs and "syscheck" not in groups
    if login or any("authentication" in group for group in groups):
        return "authentication"
    if "syscheck" in groups:
        return "file_access"
    return "network" if NETWORK_GROUPS & set(groups) else "application"


def _build(message: bytes, trigger_level: int) -> WazuhRecord:
    record = _clean(json.loads(message.decode(errors="replace")))
    rule, data = record["rule"], record.get("data", {})
    level, identifier = rule["level"], record["id"]
    if not isinstance(level, int) or not 0 <= level <= 100:
        raise Unreadable("the rule level is not a number")
    if not isinstance(identifier, str) or not 0 < len(identifier) <= MAX_ID:
        raise Unreadable("the id is missing or too long")
    groups = [str(group)[:100] for group in rule.get("groups", [])][:50]
    description = _text(rule.get("description"), 2000) or "Wazuh alert"
    full = _text(record.get("full_log"), 4000) or description
    occurred_at = datetime.fromisoformat(record["timestamp"])
    if occurred_at.tzinfo is None:
        raise Unreadable("the timestamp has no time zone")
    details = {
        "rule_id": str(rule.get("id", ""))[:100],
        "level": level,
        "groups": groups,
        "mitre": [str(item)[:20] for item in rule.get("mitre", {}).get("id", [])][:20],
    }
    predecoder, agent = record.get("predecoder", {}), record.get("agent", {})
    entity = {
        "user": _user(data),
        "host": _text(predecoder.get("hostname")) or _text(agent.get("name")),
        "source_ip": _address(data.get("srcip")),
    }
    event = LogEvent.model_validate(
        {
            "id": f"wz-{identifier}",
            "occurred_at": occurred_at,
            "category": _category(groups, record.get("decoder", {})),
            "message": full[:2000],
            "data": details,
            **entity,
        }
    )
    alert = None
    if level >= trigger_level:
        alert = Alert.model_validate(
            {
                "source": SOURCE,
                "external_id": identifier,
                "rule_name": description[:200],
                "severity": severity_for(level),
                "occurred_at": occurred_at,
                "description": full,
                "raw": details,
                **entity,
            }
        )
    return WazuhRecord(event, level, alert)


def read(message: bytes, *, trigger_level: int = 10) -> WazuhRecord:
    """Raise Unreadable for anything that is not a usable Wazuh alert."""
    try:
        return _build(message, trigger_level)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as error:
        raise Unreadable(type(error).__name__) from None
