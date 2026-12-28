"""How alerts are grouped, and when a group earns an investigation. Pure functions."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal


@dataclass(frozen=True)
class Limits:
    trigger_level: int = 10
    settle: timedelta = timedelta(seconds=60)
    window: timedelta = timedelta(minutes=60)
    per_hour: int = 6
    per_day: int = 20
    expire: timedelta = timedelta(hours=24)
    keep: timedelta = timedelta(days=30)


@dataclass(frozen=True)
class Group:
    """The newest group of one key."""

    status: Literal["waiting", "started", "expired"]
    level: int
    started_at: datetime | None
    escalation: bool


Decision = Literal["new", "escalate", "replace", "ignore"]


def group_key(user: str | None, source_ip: str | None, host: str | None) -> str:
    for kind, value in (("ip", source_ip), ("user", user), ("host", host)):
        if value:
            return f"{kind}:{value}"
    return "none"


def decide(newest: Group | None, level: int, now: datetime, limits: Limits) -> Decision:
    """What a serious alert of this level does to its group."""
    if newest is None or newest.status == "expired":
        return "new"
    if newest.status == "waiting":
        return "replace" if level > newest.level else "ignore"
    assert newest.started_at is not None
    if now >= newest.started_at + limits.window:
        return "new"
    # One more for something worse, never a third: one attack costs at most two.
    return "escalate" if level > newest.level and not newest.escalation else "ignore"
