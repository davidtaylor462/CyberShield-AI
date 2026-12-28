"""The API consumes from a message source and starts what is due."""

import asyncio

import pytest

from agents.common.fake_client import FakeModelClient
from tests.conftest import TOKEN, client_for, make_settings
from tests.wazuh import line

ALERT = line(level=10)


class ListSource:
    """Stands in for Kafka."""

    def __init__(self, messages=(), start_failures=0, commit_failures=0):
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        for message in messages:
            self.queue.put_nowait(message)
        self.start_failures = start_failures
        self.commit_failures = commit_failures
        self.commits = 0
        self.stopped = False

    async def start(self):
        if self.start_failures:
            self.start_failures -= 1
            raise ConnectionError("broker down")

    async def next(self):
        return await self.queue.get()

    async def commit(self):
        if self.commit_failures:
            self.commit_failures -= 1
            raise ConnectionError("commit failed")
        self.commits += 1

    async def healthy(self):
        return not self.start_failures

    async def stop(self):
        self.stopped = True


async def until(condition, seconds=30.0):
    async with asyncio.timeout(seconds):
        while not await condition():  # noqa: ASYNC110  (polls another task's work)
            await asyncio.sleep(0.05)


@pytest.fixture
async def open_app(clean, urls, monkeypatch):
    from apps.api import intake
    from apps.api.main import create_app

    monkeypatch.setattr(intake, "RETRY", 0.05)
    monkeypatch.setattr(intake, "EVERY", 0.05)
    clients = []

    async def start(source=None, token=TOKEN, **settings):
        settings = {"intake_settle_seconds": 0} | settings
        app = create_app(
            make_settings(urls, **settings),
            model_client=FakeModelClient.from_scenarios(),
            message_source=source,
        )
        generator = client_for(app, token=token)
        client = await anext(generator)
        client.app = app
        clients.append(generator)
        return client

    yield start
    for generator in reversed(clients):
        await generator.aclose()


async def status(api):
    return (await api.get("/api/intake")).json()


async def test_without_kafka_intake_is_off(open_app):
    api = await open_app()
    assert await status(api) == {"enabled": False}


async def test_a_message_ends_up_as_an_investigation(open_app):
    source = ListSource([ALERT])
    api = await open_app(source)

    async def finished():
        items = (await api.get("/api/investigations")).json()["items"]
        return [i["status"] for i in items] == ["completed"]

    await until(finished)
    [item] = (await api.get("/api/investigations")).json()["items"]
    assert item["alert"]["source"] == "wazuh"
    found = await status(api)
    assert (found["enabled"], found["connected"], found["limited"]) == (True, True, False)
    assert (found["received"], found["started_hour"], source.commits) == (1, 1, 1)


async def test_commit_happens_after_the_message_is_stored(open_app, monkeypatch):
    from orchestration.intake import Intake

    order = []
    accept = Intake.accept

    async def stored(self, message):
        await accept(self, message)
        order.append("stored")

    class Recording(ListSource):
        async def commit(self):
            order.append("commit")

    monkeypatch.setattr(Intake, "accept", stored)
    await open_app(Recording([line()]))

    async def both():
        return len(order) == 2

    await until(both)
    assert order == ["stored", "commit"]


async def test_a_database_failure_retries_and_does_not_commit(open_app, monkeypatch):
    from orchestration.intake import Intake

    source = ListSource([line()])
    commits_at_each_call = []
    accept = Intake.accept

    async def flaky(self, message):
        commits_at_each_call.append(source.commits)
        if len(commits_at_each_call) < 3:
            raise OSError("database down")
        await accept(self, message)

    monkeypatch.setattr(Intake, "accept", flaky)
    await open_app(source)

    async def committed():
        return source.commits == 1

    await until(committed)
    assert commits_at_each_call == [0, 0, 0]


async def test_a_broker_that_is_down_at_start_is_retried(open_app):
    source = ListSource([line()], start_failures=2)
    api = await open_app(source)
    assert (await api.get("/api/health")).status_code == 200

    async def committed():
        return source.commits == 1

    await until(committed)


async def test_a_failed_commit_does_not_stop_the_loop(open_app):
    source = ListSource([line(id="1.1"), line(id="1.2")], commit_failures=1)
    await open_app(source)

    async def committed():
        return source.commits == 1

    await until(committed)


async def test_the_scheduler_survives_an_error(open_app, monkeypatch):
    from orchestration.intake import Intake

    calls = []

    async def broken(self):
        calls.append(1)
        raise OSError("database down")

    monkeypatch.setattr(Intake, "start_due", broken)
    await open_app(ListSource())

    async def twice():
        return len(calls) >= 2

    await until(twice)


async def test_intake_status_needs_a_token(open_app):
    api = await open_app(token=None)
    assert (await api.get("/api/intake")).status_code == 401


async def test_status_says_when_alerts_wait_because_of_a_limit(open_app):
    messages = [line(id="1.1", level=10), line(id="1.2", level=10, ip="203.0.113.5")]
    api = await open_app(ListSource(messages), intake_per_hour=1)

    async def limited():
        found = await status(api)
        return found["limited"] and found["waiting"] == 1

    await until(limited)


async def test_the_source_is_stopped_with_the_api(clean, urls):
    from apps.api.main import create_app

    source = ListSource()
    app = create_app(make_settings(urls), message_source=source)
    async for _ in client_for(app):
        await asyncio.sleep(0.1)
    assert source.stopped
