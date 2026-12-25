"""The response server applies approved rows and nothing else."""

import uuid

import psycopg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from agents.common.tools import McpToolClient, ToolError, ToolNotAllowed
from database.session import make_engine
from evaluation.scenarios import load, seed
from tests.conftest import plain


@pytest.fixture
async def seeded(clean, urls):
    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        await seed(session, load("compromised_account"))
    await engine.dispose()


def owner(urls):
    return psycopg.connect(plain(urls["migration"]), autocommit=True)


def add_action(urls, decision="approve", target="fs-finance-02"):
    alert_id, investigation_id, action_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with owner(urls) as conn:
        conn.execute(
            "INSERT INTO alerts (id, source, external_id, severity, occurred_at, payload) "
            "VALUES (%s, 's', %s, 'low', now(), '{}')",
            (alert_id, str(alert_id)),
        )
        conn.execute(
            "INSERT INTO investigations (id, alert_id) VALUES (%s, %s)",
            (investigation_id, alert_id),
        )
        conn.execute(
            "INSERT INTO response_actions (id, investigation_id, candidate_id, position, action, "
            "target_type, target, evidence_ids, decision) "
            "VALUES (%s, %s, 'c', 0, 'isolate_host', 'host', %s, '{}', %s)",
            (action_id, investigation_id, target, decision),
        )
    return str(action_id)


def applied(urls):
    with owner(urls) as conn:
        return conn.execute("SELECT target, property FROM environment_state").fetchall()


def client(urls):
    return McpToolClient(urls["tools"], urls["responder"])


async def execute(urls, action_id, agent="executor"):
    async with client(urls) as tools:
        return await tools.call(agent, "execute_action", {"action_id": action_id})


@pytest.mark.parametrize("decision", [None, "reject"])
async def test_refuses_unless_approved(seeded, urls, decision):
    with pytest.raises(ToolError, match="not approved"):
        await execute(urls, add_action(urls, decision))
    assert applied(urls) == []


async def test_refuses_an_unknown_action(seeded, urls):
    with pytest.raises(ToolError, match="unknown action"):
        await execute(urls, str(uuid.uuid4()))


async def test_applies_the_row_once(seeded, urls):
    action_id = add_action(urls)
    assert (await execute(urls, action_id))["status"] == "done"
    assert (await execute(urls, action_id))["status"] == "already_in_place"
    assert applied(urls) == [("fs-finance-02", "isolated")]


async def test_unresponsive_asset_changes_nothing(seeded, urls):
    with owner(urls) as conn:
        conn.execute("UPDATE assets SET responds = false WHERE name = 'fs-finance-02'")
    assert (await execute(urls, add_action(urls)))["status"] == "done"
    assert applied(urls) == []


@pytest.mark.parametrize("agent", ["log_analysis", "threat_intelligence", "risk", "response"])
async def test_no_agent_may_execute(urls, agent):
    with pytest.raises(ToolNotAllowed):
        await execute(urls, str(uuid.uuid4()), agent)


async def test_count_events(seeded, urls):
    async with client(urls) as tools:
        found = await tools.call(
            "response", "count_events", {"field": "source_ip", "value": "198.51.100.23"}
        )
    assert found == {"count": 5}
