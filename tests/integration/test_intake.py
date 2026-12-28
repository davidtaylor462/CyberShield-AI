"""Wazuh messages become events and, within limits, investigations."""

from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from database.session import make_engine
from intelligence.intake.rules import Limits
from orchestration.intake import Intake
from tests.conftest import plain
from tests.wazuh import line

START = datetime(2026, 12, 26, 12, tzinfo=UTC)


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now

    def advance(self, **amount):
        self.now += timedelta(**amount)


@pytest.fixture
async def make(clean, urls):
    engines = []

    def build(**limits):
        engine = make_engine(urls["app"])
        engines.append(engine)
        clock = Clock()
        return Intake(engine, Limits(**limits), clock), clock

    yield build
    for engine in engines:
        await engine.dispose()


def rows(urls, statement):
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        return conn.execute(statement).fetchall()


def counter(urls, name):
    found = rows(urls, f"SELECT value FROM intake_counters WHERE name = '{name}'")
    return found[0][0] if found else 0


GROUPS = "SELECT key, level, status, first_seen FROM intake_groups ORDER BY first_seen"


async def test_a_low_message_is_stored_as_an_event_only(make, urls):
    intake, _ = make()
    await intake.accept(line())
    assert rows(urls, "SELECT id, user_name FROM log_events") == [
        ("wz-1798279533.710411", "mreyes")
    ]
    assert rows(urls, GROUPS) == []
    assert counter(urls, "received") == 1


async def test_a_serious_message_opens_a_waiting_group(make, urls):
    intake, _ = make()
    await intake.accept(line(level=10))
    assert rows(urls, GROUPS) == [("ip:198.51.100.23", 10, "waiting", START)]


async def test_the_same_message_twice_is_one_event_and_one_group(make, urls):
    intake, _ = make()
    await intake.accept(line(level=10))
    await intake.accept(line(level=10))
    assert len(rows(urls, "SELECT id FROM log_events")) == 1
    assert len(rows(urls, GROUPS)) == 1


async def test_a_higher_level_replaces_the_waiting_alert(make, urls):
    intake, clock = make()
    await intake.accept(line(level=10, id="1.1"))
    clock.advance(seconds=30)
    await intake.accept(line(level=12, id="1.2"))
    assert rows(urls, GROUPS) == [("ip:198.51.100.23", 12, "waiting", START)]
    assert rows(urls, "SELECT alert->>'external_id' FROM intake_groups") == [("1.2",)]


async def test_an_unreadable_message_is_counted_and_the_next_one_works(make, urls):
    intake, _ = make()
    await intake.accept(b"{")
    await intake.accept(line())
    assert (counter(urls, "unreadable"), counter(urls, "received")) == (1, 2)
    assert len(rows(urls, "SELECT id FROM log_events")) == 1


async def test_unreadable_content_is_not_logged(make, caplog):
    intake, _ = make()
    await intake.accept(b'{"secret-marker":')
    assert "unreadable" in caplog.text and "secret-marker" not in caplog.text


def test_app_role_has_the_new_tables_and_tools_role_does_not(clean, urls):
    with psycopg.connect(plain(urls["app"])) as conn:
        conn.execute("SELECT * FROM intake_groups")
        conn.execute("SELECT * FROM intake_counters")
    for table in ("intake_groups", "intake_counters"):
        with psycopg.connect(plain(urls["tools"])) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(f"SELECT * FROM {table}")


async def serious(intake, number, level=10, ip=None):
    ip = ip or f"203.0.113.{number}"
    await intake.accept(line(level=level, id=f"1.{number}", ip=ip))


def investigated(urls):
    found = rows(
        urls,
        "SELECT a.external_id FROM alerts a JOIN investigations i ON i.alert_id = a.id "
        "ORDER BY i.created_at",
    )
    return [row[0] for row in found]


async def test_nothing_starts_before_the_settle_time(make, urls):
    intake, clock = make()
    await serious(intake, 1)
    clock.advance(seconds=59)
    assert await intake.start_due() == []
    clock.advance(seconds=1)
    assert len(await intake.start_due()) == 1
    assert await intake.start_due() == []
    assert investigated(urls) == ["1.1"]


async def test_the_highest_alert_of_the_group_is_investigated(make, urls):
    intake, clock = make()
    await serious(intake, 1, level=10, ip="203.0.113.1")
    await serious(intake, 2, level=12, ip="203.0.113.1")
    clock.advance(seconds=60)
    await intake.start_due()
    assert investigated(urls) == ["1.2"]


async def test_one_attack_makes_at_most_two_investigations(make, urls):
    intake, clock = make()
    for number, level in ((1, 10), (2, 12), (3, 15)):
        await serious(intake, number, level=level, ip="203.0.113.1")
        clock.advance(seconds=60)
        await intake.start_due()
    assert investigated(urls) == ["1.1", "1.2"]


async def test_a_backlog_stays_within_the_hourly_limit(make, urls):
    intake, clock = make()
    for number in range(20):
        await serious(intake, number)
    clock.advance(seconds=60)
    assert len(await intake.start_due()) == 6
    assert await intake.start_due() == []
    status = await intake.status()
    assert (status["waiting"], status["started_hour"], status["per_hour"]) == (14, 6, 6)
    clock.advance(hours=1)
    assert len(await intake.start_due()) == 6


async def test_the_daily_limit(make):
    intake, clock = make()
    started = []
    for hour in range(30):
        for number in range(6):
            await serious(intake, hour * 6 + number, ip=f"10.{hour}.0.{number}")
        clock.advance(hours=1)
        started += [clock.now] * len(await intake.start_due())
    for moment in started:
        day = [t for t in started if moment - timedelta(hours=24) < t <= moment]
        assert len(day) <= 20
    assert len(started) > 20  # the limit frees up again the next day


async def test_highest_level_goes_first_then_oldest(make, urls):
    intake, clock = make(per_hour=1)
    for number, level in ((1, 10), (2, 12), (3, 12)):
        await serious(intake, number, level=level)
        clock.advance(seconds=1)
    clock.advance(seconds=60)
    for _ in range(3):
        await intake.start_due()
        clock.advance(hours=1)
    assert investigated(urls) == ["1.2", "1.3", "1.1"]


async def test_a_group_expires_after_a_day(make, urls):
    intake, clock = make()
    await serious(intake, 1)
    clock.advance(hours=24)
    assert await intake.start_due() == []
    status = await intake.status()
    assert (status["expired"], status["waiting"]) == (1, 0)
    assert investigated(urls) == []


async def test_a_redelivered_alert_is_never_investigated_again(make, urls):
    intake, clock = make()
    await serious(intake, 1)
    clock.advance(seconds=60)
    await intake.start_due()
    clock.advance(days=3)
    await serious(intake, 1)
    clock.advance(seconds=60)
    assert await intake.start_due() == []
    assert investigated(urls) == ["1.1"]


async def test_prune_removes_old_wazuh_events_only(make, urls):
    intake, clock = make()
    await intake.accept(line(id="old", at="2026-11-25T10:00:00+0000"))
    await intake.accept(line(id="new"))
    rows(
        urls,
        "INSERT INTO log_events (id, occurred_at, category, message) "
        "VALUES ('evt-old', '2026-11-25T10:00:00Z', 'network', 'demo') RETURNING id",
    )
    assert await intake.prune() == 1
    assert rows(urls, "SELECT id FROM log_events ORDER BY id") == [("evt-old",), ("wz-new",)]


async def test_text_the_database_cannot_hold_does_not_block(make, urls):
    intake, _ = make()
    await intake.accept(line(level=10, full_log="bad \ud800 text", user="a\udfffb"))
    assert rows(urls, "SELECT user_name FROM log_events") == [("a?b",)]


async def test_replaying_an_attack_with_several_serious_alerts_starts_nothing(make, urls):
    intake, clock = make()

    async def deliver():
        await serious(intake, 1, level=10, ip="203.0.113.1")
        await serious(intake, 2, level=12, ip="203.0.113.1")
        clock.advance(seconds=60)
        return await intake.start_due()

    assert len(await deliver()) == 1
    clock.advance(days=3)
    assert await deliver() == []
    assert investigated(urls) == ["1.2"]
