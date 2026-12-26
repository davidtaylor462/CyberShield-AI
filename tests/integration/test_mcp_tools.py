import psycopg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from agents.common.tools import McpToolClient, ToolError, ToolNotAllowed, server_parameters
from database.session import make_engine
from evaluation.scenarios import load, seed
from tests.conftest import plain

WINDOW = {"start": "2026-12-19T00:00:00Z", "end": "2026-12-21T00:00:00Z"}


@pytest.fixture
async def seeded(clean, urls):
    engine = make_engine(urls["app"])
    async with AsyncSession(engine) as session, session.begin():
        await seed(session, load("compromised_account"))
    await engine.dispose()


async def test_search_events_filters_and_limits(seeded, urls):
    async with McpToolClient(urls["tools"]) as tools:
        result = await tools.call("log_analysis", "search_events", WINDOW | {"user": "mreyes"})
        assert result["events"]
        assert {e["user"] for e in result["events"]} == {"mreyes"}
        limited = await tools.call("log_analysis", "search_events", WINDOW | {"limit": 1})
        assert len(limited["events"]) == 1
        with pytest.raises(ToolError):
            await tools.call("log_analysis", "search_events", WINDOW | {"limit": 101})
        with pytest.raises(ToolError):
            await tools.call(
                "log_analysis",
                "search_events",
                {"start": "2026-12-01T00:00:00Z", "end": "2026-12-20T00:00:00Z"},
            )


async def test_limit_keeps_events_from_first(clean, urls):
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        for number in range(123):
            early = number < 120
            at = f"2026-12-20T{'01' if early else '05'}:{number % 60:02d}:{number // 60:02d}Z"
            conn.execute(
                "INSERT INTO log_events (id, occurred_at, category, source_ip, message) "
                "VALUES (%s, %s, 'network', '198.51.100.99', 'm')",
                (f"busy-{number}", at),
            )
    args = WINDOW | {"source_ip": "198.51.100.99", "limit": 100}
    async with McpToolClient(urls["tools"]) as tools:
        plain_call = await tools.call("log_analysis", "search_events", args)
        kept = await tools.call(
            "log_analysis", "search_events", args | {"first": "2026-12-20T04:00:00Z"}
        )
    assert plain_call["truncated"] and "busy-122" not in {e["id"] for e in plain_call["events"]}
    ids = {e["id"] for e in kept["events"]}
    assert kept["truncated"] and len(ids) == 100
    assert {"busy-120", "busy-121", "busy-122"} <= ids
    times = [e["occurred_at"] for e in kept["events"]]
    assert times == sorted(times)


async def test_asset_and_reputation_lookups(seeded, urls):
    async with McpToolClient(urls["tools"]) as tools:
        asset = await tools.call("log_analysis", "get_asset", {"name": "mreyes"})
        assert asset["asset"]["privilege"] == 1
        missing = await tools.call("log_analysis", "get_asset", {"name": "nobody"})
        assert missing["asset"] is None
        reputation = await tools.call("threat_intelligence", "check_ip", {"value": "198.51.100.23"})
        assert reputation["results"][0]["score"] > 50
        with pytest.raises(ToolError):
            await tools.call("threat_intelligence", "check_ip", {"value": "not-an-ip"})


async def test_unlisted_tool_is_refused(urls):
    async with McpToolClient(urls["tools"]) as tools:
        with pytest.raises(ToolNotAllowed):
            await tools.call("triage", "search_events", WINDOW)
        with pytest.raises(ToolNotAllowed):
            await tools.call("threat_intelligence", "get_asset", {"name": "x"})


def test_mcp_child_env_has_no_secrets(monkeypatch, urls):
    from mcp.client.stdio import get_default_environment

    for name in ("ANTHROPIC_API_KEY", "API_TOKEN", "DATABASE_URL"):
        monkeypatch.setenv(name, "secret")
    for name, params in server_parameters(urls["tools"], urls["responder"]).items():
        expected = "RESPONDER_DATABASE_URL" if name == "response" else "TOOLS_DATABASE_URL"
        assert set(params.env) == {expected}
        assert not {"ANTHROPIC_API_KEY", "API_TOKEN", "DATABASE_URL"} & set(
            get_default_environment()
        )
