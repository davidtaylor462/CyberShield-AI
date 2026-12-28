"""Known issues left after milestone 1. Each test failed before its fix."""

import io
import logging
from types import SimpleNamespace

import psycopg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from agents.log_analysis.agent import run_log_analysis
from apps.api.redaction import RedactingFilter, install_redaction
from contracts import TriageOutput
from database import repository
from database.session import make_engine
from evaluation import run as evaluation_run
from evaluation import scenarios
from intelligence.redact import redact
from tests.agents.test_anthropic_client import Stub, response, structured, text
from tests.conftest import TOKEN, client_for, plain
from tests.factories import LOGS, TRIAGE, StubTools, alert

BODY = alert().model_dump(mode="json")


@pytest.fixture
async def client(clean, settings):
    from apps.api.main import create_app

    app = create_app(settings, model_client=FakeModelClient({}))
    async for value in client_for(app, token=TOKEN):
        yield value


def rows(urls, sql):
    with psycopg.connect(plain(urls["migration"])) as conn:
        return conn.execute(sql).fetchall()


async def test_schema_enforcement_failure_is_retried_once():
    stub = Stub(response("schema_enforcement_failed", [text("{")]), response())
    result = await structured(stub)
    assert result.output.value == "ok"
    assert [c.stop_reason for c in result.calls] == ["schema_enforcement_failed", "end_turn"]


@pytest.mark.parametrize(
    "change", [{"description": "a\x00b"}, {"raw": {"k": ["a\x00"]}}, {"raw": {"a\x00": 1}}]
)
async def test_nul_character_is_rejected(client, change):
    reply = await client.post("/api/alerts", json=BODY | change)
    assert reply.status_code == 422
    assert "NUL" in reply.json()["error"]["message"]


@pytest.mark.parametrize("when", [1766224800, 1766224800.5, "1766224800"])
async def test_numeric_timestamp_is_rejected(client, when):
    reply = await client.post("/api/alerts", json=BODY | {"occurred_at": when})
    assert reply.status_code == 422


async def test_conclusion_without_any_log_search_is_a_failure():
    model = FakeModelClient({"log_analysis": LOGS})
    with pytest.raises(AgentFailure, match="no log search succeeded"):
        await run_log_analysis(model, StubTools(), alert(), TriageOutput(**TRIAGE))


def test_database_password_is_redacted():
    out = redact("could not connect to postgresql+psycopg://app:hunter2@db:5432/x")
    assert "hunter2" not in out and "@db:5432/x" in out


def test_uvicorn_log_handlers_redact_too():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("uvicorn")
    logger.addHandler(handler)
    try:
        install_redaction()
        logger.error("key %s", "sk-ant-api03-secret", extra={"color_message": "key %s"})
        assert any(isinstance(f, RedactingFilter) for f in handler.filters)
    finally:
        logger.removeHandler(handler)
    assert stream.getvalue() == "key [redacted]\n"


async def test_reseeding_updates_every_column(clean, urls):
    scenario = scenarios.load("compromised_account")
    event = scenario.log_events[0]
    changed = event.model_copy(
        update={"category": "vpn", "user": "other", "host": "h9", "source_ip": None}
    )
    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        await repository.upsert_log_events(session, [event])
        await repository.upsert_log_events(session, [changed])
    await engine.dispose()
    found = rows(urls, "SELECT category, user_name, host, source_ip FROM log_events")
    assert found == [("vpn", "other", "h9", None)]


async def test_list_says_which_results_are_simulated(clean, settings):
    from apps.api.main import create_app

    app = create_app(settings, model_client=FakeModelClient({"triage": TRIAGE}))
    async for api in client_for(app, token=TOKEN):
        await api.post("/api/alerts", json=BODY)
        await app.state.runner.wait_idle()
        listing = (await api.get("/api/investigations")).json()
    assert listing["items"][0]["simulated"] is True


async def test_api_restart_leaves_evaluation_investigations_alone(clean, settings, urls):
    from apps.api.main import create_app

    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        await repository.create_alert(session, alert(), resumable=False)
    await engine.dispose()
    app = create_app(settings, model_client=FakeModelClient({}))
    async for _ in client_for(app, token=TOKEN):
        await app.state.runner.wait_idle()
    assert rows(urls, "SELECT status FROM investigations") == [("queued",)]


async def test_evaluation_can_run_one_scenario(clean, urls, monkeypatch, tmp_path, settings):
    monkeypatch.setattr(evaluation_run, "Settings", lambda: settings)
    monkeypatch.setattr(evaluation_run, "RESULTS", tmp_path)
    args = SimpleNamespace(runs=1, fake=True, names=("log_injection",))
    assert await evaluation_run.evaluate(args.runs, args.fake, args.names)
    table = next(tmp_path.glob("*.md")).read_text()
    assert "1/1 passed" in table and "compromised_account" not in table
    assert rows(urls, "SELECT resumable FROM investigations") == [(False,)]
