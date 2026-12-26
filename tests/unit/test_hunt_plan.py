from datetime import UTC, datetime, timedelta

from contracts import LogEvent, Pivot
from intelligence.evidence import from_alert, from_log_event
from intelligence.hunting.plan import new_events, starting_points, window
from tests.factories import alert

START = datetime(2026, 11, 10, 1, 5, tzinfo=UTC)


def event(number: int, minutes: int = 0, **fields: object) -> LogEvent:
    values: dict[str, object] = {
        "id": f"e{number}",
        "occurred_at": START + timedelta(minutes=minutes),
        "category": "authentication",
        "message": "m",
    }
    return LogEvent.model_validate(values | fields)


def seen(*events: LogEvent):
    return [from_log_event(item) for item in events]


IP = Pivot(field="source_ip", value="198.51.100.61")
USER = Pivot(field="user", value="a")


def test_addresses_first_and_capped():
    events = [event(n, source_ip=f"198.51.100.{n}") for n in range(6)]
    events += [event(10 + n, user=f"u{n}", host=f"h{n}") for n in range(4)]
    points, dropped = starting_points(seen(*events))
    assert len(points) == 10 and dropped == 4
    assert [p.field for p in points[:6]] == ["source_ip"] * 6
    assert [p.field for p in points[6:]] == ["user"] * 4


def test_blank_and_missing_fields_start_nothing():
    events = seen(event(1), event(2, user=" ", host=""))
    assert starting_points([*events, from_alert(alert(host="h1"))]) == ([], 0)


def test_window():
    start, end, first = window(seen(event(2, 30), event(1)))
    assert first == START
    assert start == START - timedelta(days=3)
    assert end == start + timedelta(days=7)


def test_only_events_naming_someone_new():
    suspicious = seen(event(1, user="a", host="h1"))
    returned = [
        (event(1, user="a", host="h1"), IP),
        (event(2, user="a", host="h1"), USER),
        (event(3, user="b", host="h1"), IP),
        (event(3, user="b", host="h1"), USER),
        (event(4, user="a", host="h2"), USER),
    ]
    kept, dropped = new_events(returned, suspicious)
    assert [(item.id, points) for item, points in kept] == [("e3", [IP, USER]), ("e4", [USER])]
    assert dropped == 0


def test_cap_keeps_attack_time_first():
    suspicious = seen(event(0, user="a"))
    returned = [(event(100 + n, -500 + n, user="b"), IP) for n in range(120)]
    returned += [(event(300 + n, n, user="c"), IP) for n in range(5)]
    kept, dropped = new_events(returned, suspicious)
    assert len(kept) == 100 and dropped == 25
    assert [item.id for item, _ in kept[:5]] == [f"e{300 + n}" for n in range(5)]
