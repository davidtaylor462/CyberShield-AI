"""Pause for a human, record decisions, resume."""

import asyncio
import uuid

import psycopg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from agents.common.fake_client import FakeModelClient
from database import repository
from database.session import make_engine
from evaluation.scenarios import load, seed
from orchestration.runner import Runner
from tests.conftest import TOKEN, client_for, make_settings, plain
from tests.factories import CORRELATION, EMPTY, LOGS, RISK, TRIAGE, alert


def rows(urls, sql, *args):
    with psycopg.connect(plain(urls["migration"])) as conn:
        return conn.execute(sql, args).fetchall()


@pytest.fixture
async def api(clean, urls):
    from apps.api.main import create_app

    app = create_app(
        make_settings(urls, demo_mode=True), model_client=FakeModelClient.from_scenarios()
    )
    async for client in client_for(app, token=TOKEN):
        client.app = app
        yield client


async def paused(api, name="compromised_account"):
    created = (await api.post(f"/api/scenarios/{name}")).json()
    await api.app.state.runner.wait_idle()
    identifier = created["investigation_id"]
    return identifier, (await api.get(f"/api/investigations/{identifier}")).json()


async def decide(api, action, decision="reject", **body):
    return await api.post(
        f"/api/approvals/{action['id']}/decision", json={"decision": decision} | body
    )


async def test_attack_pauses_with_report_and_four_proposals(api):
    identifier, detail = await paused(api)
    assert detail["status"] == "awaiting_approval" and detail["finished_at"] is None
    assert [a["decidable"] for a in detail["actions"]] == [True] * 4
    assert (await api.get(f"/api/investigations/{identifier}/report")).status_code == 200
    pending = (await api.get("/api/approvals")).json()["items"]
    assert [p["action"] for p in pending] == [a["action"] for a in detail["actions"]]
    assert pending[0]["investigation_id"] == identifier
    assert pending[0]["rule_name"] == "unfamiliar_location_login"


async def test_decisions_are_final(api):
    _, detail = await paused(api)
    first = detail["actions"][0]
    reply = await decide(api, first, note="not needed")
    assert reply.status_code == 200 and reply.json()["remaining"] == 3
    assert (await decide(api, first, "approve")).status_code == 409
    assert (await decide(api, {"id": str(uuid.uuid4())})).status_code == 404


@pytest.mark.parametrize("note", ["x" * 501, "a\x00b"])
async def test_note_is_limited(api, note):
    _, detail = await paused(api)
    assert (await decide(api, detail["actions"][0], note=note)).status_code == 422


async def test_status_runs_only_after_last_decision(api):
    identifier, detail = await paused(api)
    for action in detail["actions"][:3]:
        await decide(api, action)
    url = f"/api/investigations/{identifier}"
    assert (await api.get(url)).json()["status"] == "awaiting_approval"
    await decide(api, detail["actions"][3])
    await api.app.state.runner.wait_idle()
    done = (await api.get(url)).json()
    assert done["status"] == "completed" and done["finished_at"]


async def test_concurrent_decisions_start_one_run(api, urls):
    identifier, detail = await paused(api)
    replies = await asyncio.gather(*(decide(api, a) for a in detail["actions"] * 2))
    assert sorted(r.status_code for r in replies) == [200] * 4 + [409] * 4
    await api.app.state.runner.wait_idle()
    finished = "SELECT detail->>'status' FROM audit_log WHERE action = 'investigation.finished'"
    assert rows(urls, finished) == [("completed",)]


async def test_start_while_a_task_is_alive_runs_it_once_more():
    runner = Runner(None, None)  # type: ignore[arg-type]
    release, runs = asyncio.Event(), []

    async def run(identifier):
        runs.append(identifier)
        await release.wait()

    runner._run = run  # type: ignore[method-assign]
    identifier = uuid.uuid4()
    runner.start(identifier)
    await asyncio.sleep(0)
    runner.start(identifier)
    runner.start(identifier)
    release.set()
    await runner.wait_idle()
    assert runs == [identifier, identifier]


async def test_evaluation_actions_take_no_decisions(api, urls):
    scenario = load("compromised_account")
    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        await seed(session, scenario)
        _, identifier, _ = await repository.create_alert(session, scenario.alert, resumable=False)
    await engine.dispose()
    api.app.state.runner.start(identifier)
    await api.app.state.runner.wait_idle()
    detail = (await api.get(f"/api/investigations/{identifier}")).json()
    assert detail["status"] == "awaiting_approval"
    assert [a["decidable"] for a in detail["actions"]] == [False] * 4
    assert (await api.get("/api/approvals")).json()["items"] == []
    assert (await decide(api, detail["actions"][0])).status_code == 409


async def test_decisions_do_not_use_the_alert_limit(api):
    _, detail = await paused(api)
    for _ in range(12):
        await decide(api, detail["actions"][0])
    assert (await api.post("/api/alerts", json=alert().model_dump(mode="json"))).status_code == 202
    await api.app.state.runner.wait_idle()


async def test_every_proposal_and_decision_is_audited(api, urls):
    _, detail = await paused(api)
    await decide(api, detail["actions"][0])
    counted = "SELECT count(*) FROM audit_log WHERE action = %s"
    assert rows(urls, counted, "action.proposed") == [(4,)]
    assert rows(urls, counted, "action.decided") == [(1,)]


async def test_hostile_target_names_are_stored_unchanged(clean, urls):
    from apps.api.main import create_app

    name = "<img src=x onerror=alert(1)>\n" + "a" * 500
    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        event = load("compromised_account").log_events[3]
        hostile = event.model_copy(update={"id": "evil-1", "user": name, "host": "h-evil"})
        await repository.upsert_log_events(session, [hostile])
    await engine.dispose()
    window = {"start": "2026-12-19T00:00:00Z", "end": "2026-12-21T00:00:00Z", "host": "h-evil"}
    suspicious = ["@log_event:evil-1"]
    script = {
        "triage": TRIAGE,
        "log_analysis": {
            "calls": [{"tool": "search_events", "args": window}],
            "output": LOGS | {"suspicious_event_ids": suspicious},
        },
        "correlation": CORRELATION | EMPTY | {"verdict": "suspicious"},
        "risk": RISK,
        "response_planning": EMPTY | {"actions": []},
    }
    app = create_app(make_settings(urls), model_client=FakeModelClient(script))
    async for client in client_for(app, token=TOKEN):
        await client.post("/api/alerts", json=alert().model_dump(mode="json"))
        await app.state.runner.wait_idle()
        pending = (await client.get("/api/approvals")).json()["items"]
    users = {p["target"] for p in pending if p["target_type"] == "user"}
    assert users == {name}
