"""The owner marks investigations; a mark is what becomes memory."""

import uuid

import psycopg
import pytest

from agents.common.fake_client import FakeModelClient
from tests.conftest import TOKEN, client_for, make_settings, plain
from tests.fakes import BrokenEmbedder


def sql(urls, statement):
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        cursor = conn.execute(statement)
        return cursor.fetchall() if cursor.description else []


def build(urls, **options):
    from apps.api.main import create_app

    settings = make_settings(urls, demo_mode=True)
    options.setdefault("model_client", FakeModelClient.from_scenarios())
    return create_app(settings, **options)


@pytest.fixture
async def api(clean, urls):
    app = build(urls)
    async for client in client_for(app, token=TOKEN):
        client.app = app
        yield client


async def run(api, name="compromised_account"):
    created = (await api.post(f"/api/scenarios/{name}")).json()
    await api.app.state.runner.wait_idle()
    return created["investigation_id"]


async def mark(api, investigation_id, outcome="real_attack", **body):
    return await api.put(
        f"/api/investigations/{investigation_id}/mark", json={"outcome": outcome, **body}
    )


async def test_a_paused_investigation_can_be_marked(api, urls):
    investigation = await run(api)
    response = await mark(api, investigation, note="Confirmed with the user.")
    assert response.status_code == 200, response.text

    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    assert detail["status"] == "awaiting_approval"
    assert detail["markable"] is True
    assert (detail["mark"]["outcome"], detail["mark"]["note"]) == (
        "real_attack",
        "Confirmed with the user.",
    )
    [(facts, simulated, scope, embedded)] = sql(
        urls,
        "SELECT facts, simulated, scope, embedding IS NOT NULL FROM incident_memory",
    )
    assert {"user:mreyes", "ip:198.51.100.23", "host:fs-finance-02", "technique:T1078"} <= set(
        facts
    )
    assert (simulated, scope, embedded) == (True, "live", True)
    audited = "SELECT detail->>'outcome' FROM audit_log WHERE action = 'investigation.marked'"
    assert sql(urls, audited) == [("real_attack",)]


async def test_a_mark_can_be_changed_and_cleared(api, urls):
    investigation = await run(api)
    await mark(api, investigation)
    await mark(api, investigation, "false_alarm")
    assert sql(urls, "SELECT outcome FROM incident_memory") == [("false_alarm",)]

    for _ in range(2):  # clearing twice is fine
        cleared = await api.delete(f"/api/investigations/{investigation}/mark")
        assert cleared.status_code == 200
    assert sql(urls, "SELECT count(*) FROM incident_memory") == [(0,)]
    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    assert detail["mark"] is None
    audited = "SELECT count(*) FROM audit_log WHERE action = 'investigation.unmarked'"
    assert sql(urls, audited) == [(1,)]


async def test_what_cannot_be_marked(api, urls):
    investigation = await run(api)
    assert (await mark(api, uuid.uuid4())).status_code == 404
    for body in ({"note": "x" * 501}, {"note": "a\u0000b"}):
        assert (await mark(api, investigation, **body)).status_code == 422
    assert (await mark(api, investigation, "maybe")).status_code == 422
    anonymous = await api.put(
        f"/api/investigations/{investigation}/mark",
        json={"outcome": "real_attack"},
        headers={"Authorization": "Bearer wrong"},
    )
    assert anonymous.status_code == 401

    sql(urls, "UPDATE investigations SET resumable = false")  # an evaluation run
    assert (await mark(api, investigation)).status_code == 409
    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    assert detail["markable"] is False


async def test_an_investigation_without_a_report_cannot_be_marked(api, urls):
    investigation = await run(api)
    sql(urls, "DELETE FROM reports")
    assert (await mark(api, investigation)).status_code == 409


async def test_mark_is_saved_when_the_embedder_fails(clean, urls):
    app = build(urls, embedder=BrokenEmbedder())
    async for client in client_for(app, token=TOKEN):
        client.app = app
        investigation = await run(client)
        assert (await mark(client, investigation)).status_code == 200
    assert sql(urls, "SELECT embedding IS NULL FROM incident_memory") == [(True,)]
