"""Run approved actions, check them, and survive restarts."""

import asyncio

import psycopg
import pytest

from agents.common.fake_client import FakeModelClient
from agents.common.tools import McpToolClient, ToolError
from orchestration.response import DatabaseActionStore
from tests.conftest import TOKEN, client_for, make_settings, plain


def sql(urls, statement):
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        cursor = conn.execute(statement)
        return cursor.fetchall() if cursor.description else []


def build(urls):
    from apps.api.main import create_app

    settings = make_settings(urls, demo_mode=True)
    return create_app(settings, model_client=FakeModelClient.from_scenarios())


@pytest.fixture
async def api(clean, urls):
    app = build(urls)
    async for client in client_for(app, token=TOKEN):
        client.app = app
        yield client


async def paused(api, name="compromised_account"):
    created = (await api.post(f"/api/scenarios/{name}")).json()
    await api.app.state.runner.wait_idle()
    return (await api.get(f"/api/investigations/{created['investigation_id']}")).json()


async def finish(api, detail, rejected=()):
    for action in detail["actions"]:
        decision = "reject" if action["action"] in rejected else "approve"
        await api.post(f"/api/approvals/{action['id']}/decision", json={"decision": decision})
    await api.app.state.runner.wait_idle()
    done = (await api.get(f"/api/investigations/{detail['id']}")).json()
    return done, {action["action"]: action for action in done["actions"]}


async def test_only_approved_actions_run(api, urls):
    done, actions = await finish(api, await paused(api), rejected=("block_ip", "isolate_host"))
    assert done["status"] == "completed", done["error"]
    assert sql(urls, "SELECT property FROM environment_state ORDER BY property") == [
        ("password_reset_required",),
        ("sessions_revoked",),
    ]
    assert actions["revoke_sessions"]["verification"] == "verified"
    assert actions["revoke_sessions"]["manual_step"] is None
    assert actions["block_ip"]["execution_status"] is None
    assert "198.51.100.23" in actions["block_ip"]["manual_step"]
    audited = "SELECT count(*) FROM audit_log WHERE action = "
    assert sql(urls, audited + "'action.executed'") == [(2,)]
    assert sql(urls, audited + "'action.verified'") == [(2,)]


async def test_rejecting_everything_completes(api, urls):
    every = ("revoke_sessions", "reset_password", "block_ip", "isolate_host")
    done, actions = await finish(api, await paused(api), rejected=every)
    assert done["status"] == "completed"
    assert sql(urls, "SELECT count(*) FROM environment_state") == [(0,)]
    assert all(action["manual_step"] for action in actions.values())


async def test_unresponsive_host_is_not_verified(api):
    done, actions = await finish(api, await paused(api, "log_injection"))
    host = actions.pop("isolate_host")
    assert (host["execution_status"], host["verification"]) == ("done", "not_verified")
    assert host["manual_step"]
    assert {a["verification"] for a in actions.values()} == {"verified"}
    assert done["status"] == "completed_partial" and "db-crm-01" in done["error"]


async def test_one_failure_does_not_stop_the_others(api, monkeypatch):
    detail = await paused(api)
    blocked = next(a["id"] for a in detail["actions"] if a["action"] == "block_ip")
    real = McpToolClient.call

    async def call(self, agent, tool, args):
        if args.get("action_id") == blocked:
            raise ToolError("execute_action failed: boom")
        return await real(self, agent, tool, args)

    monkeypatch.setattr(McpToolClient, "call", call)
    done, actions = await finish(api, detail)
    failed = actions.pop("block_ip")
    assert failed["execution_status"] == "failed" and "boom" in failed["execution_error"]
    assert failed["verification"] is None and failed["manual_step"]
    assert {a["verification"] for a in actions.values()} == {"verified"}
    assert done["status"] == "completed_partial"


async def test_restart_after_last_decision_finishes(api, urls):
    detail = await paused(api)
    # As if the process died between storing the last decision and resuming.
    sql(urls, "UPDATE response_actions SET decision = 'approve', decided_at = now()")
    sql(urls, "UPDATE investigations SET status = 'running'")
    app = build(urls)
    async for client in client_for(app, token=TOKEN):
        await app.state.runner.wait_idle()
        done = (await client.get(f"/api/investigations/{detail['id']}")).json()
    assert done["status"] == "completed", done["error"]
    assert [a["verification"] for a in done["actions"]] == ["verified"] * 4


async def test_restart_during_execution_applies_nothing_twice(clean, urls, monkeypatch):
    real, saved, stuck = DatabaseActionStore.save_execution, [], asyncio.Event()

    async def hang_on_the_second(self, *args):
        if saved:
            stuck.set()
            await asyncio.Event().wait()
        saved.append(args)
        await real(self, *args)

    monkeypatch.setattr(DatabaseActionStore, "save_execution", hang_on_the_second)
    app = build(urls)
    async for client in client_for(app, token=TOKEN):
        client.app = app
        detail = await paused(client)
        for action in detail["actions"]:
            url = f"/api/approvals/{action['id']}/decision"
            await client.post(url, json={"decision": "approve"})
        await asyncio.wait_for(stuck.wait(), 30)
        # Leaving the block shuts the app down, as a restart would.
    assert sql(urls, "SELECT status FROM investigations") == [("running",)]
    monkeypatch.setattr(DatabaseActionStore, "save_execution", real)
    app = build(urls)
    async for client in client_for(app, token=TOKEN):
        await app.state.runner.wait_idle()
        done = (await client.get(f"/api/investigations/{detail['id']}")).json()
    assert done["status"] == "completed", done["error"]
    assert [a["execution_status"] for a in done["actions"]] == [
        "done",
        "already_in_place",
        "done",
        "done",
    ]
    assert sql(urls, "SELECT count(*) FROM environment_state") == [(4,)]


async def test_loading_a_scenario_resets_its_state(api, urls):
    await finish(api, await paused(api))
    assert sql(urls, "SELECT count(*) FROM environment_state") == [(4,)]
    await paused(api)
    assert sql(urls, "SELECT count(*) FROM environment_state") == [(0,)]


async def test_paused_investigation_without_hunt_state_resumes(api, urls):
    detail = await paused(api)
    # A checkpoint written before hunting existed has no such channel.
    sql(urls, "DELETE FROM checkpoint_blobs WHERE channel = 'hunt'")
    sql(
        urls,
        "UPDATE checkpoints SET checkpoint = checkpoint #- '{channel_versions,hunt}' "
        "#- '{channel_values,hunt}'",
    )
    done, _ = await finish(api, detail)
    assert done["status"] == "completed", done["error"]
