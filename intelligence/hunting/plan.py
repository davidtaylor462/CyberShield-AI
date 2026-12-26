"""What to search for and which results need judging. Pure functions."""

from datetime import datetime, timedelta
from typing import Literal

from contracts import Evidence, LogEvent, Pivot

MAX_PIVOTS = 10
MAX_EVENTS = 100
BEFORE = timedelta(days=3)
WINDOW = timedelta(days=7)
FIELDS: tuple[Literal["source_ip", "user", "host"], ...] = ("source_ip", "user", "host")


def _named(events: list[Evidence], field: str) -> list[str]:
    values = (item.data.get(field) for item in events if item.kind == "log_event")
    return list(dict.fromkeys(v for v in values if isinstance(v, str) and v.strip()))


def starting_points(events: list[Evidence]) -> tuple[list[Pivot], int]:
    """Addresses, then users, then hosts. Also returns how many did not fit."""
    points = [
        Pivot(field=field, value=value) for field in FIELDS for value in _named(events, field)
    ]
    return points[:MAX_PIVOTS], max(0, len(points) - MAX_PIVOTS)


def window(events: list[Evidence]) -> tuple[datetime, datetime, datetime]:
    """(start, end, first): `first` is when the earliest suspicious event happened."""
    first = min(item.observed_at for item in events if item.observed_at)
    start = first - BEFORE
    return start, start + WINDOW, first


def new_events(
    found: list[tuple[LogEvent, Pivot]], suspicious: list[Evidence], limit: int = MAX_EVENTS
) -> tuple[list[tuple[LogEvent, list[Pivot]]], int]:
    """Events naming a user or host no suspicious event names, attack time first."""
    users, hosts = set(_named(suspicious, "user")), set(_named(suspicious, "host"))
    marked = {item.data.get("id") for item in suspicious}
    merged: dict[str, tuple[LogEvent, list[Pivot]]] = {}
    for event, pivot in found:
        unknown = (event.user and event.user not in users) or (
            event.host and event.host not in hosts
        )
        if event.id in marked or not unknown:
            continue
        _, points = merged.setdefault(event.id, (event, []))
        if pivot not in points:
            points.append(pivot)
    _, _, first = window(suspicious)
    ordered = sorted(
        merged.values(), key=lambda pair: (pair[0].occurred_at < first, pair[0].occurred_at)
    )
    return ordered[:limit], max(0, len(ordered) - limit)
