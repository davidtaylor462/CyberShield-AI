"""Regressions for the final review's findings."""

import sys

import pytest
from mcp.client.stdio import StdioServerParameters

from agents.common.fake_client import FakeModelClient
from agents.common.tools import McpToolClient, ToolError
from agents.log_analysis.agent import TOOLS, run_log_analysis
from contracts import TriageOutput
from evaluation.scenarios import NAMES, load
from tests.conftest import TOKEN, client_for, make_settings
from tests.factories import LATER, LOGS, SEARCH, SEARCHED, TRIAGE, StubTools, alert

WINDOW = {"start": "2026-12-19T00:00:00Z", "end": "2026-12-21T00:00:00Z"}


def broken(code):
    return StdioServerParameters(command=sys.executable, args=["-c", code])


@pytest.mark.parametrize("code", ["import time; time.sleep(60)", "raise SystemExit(1)"])
async def test_hung_or_dead_server_is_a_tool_error_and_the_next_call_recovers(clean, urls, code):
    async with McpToolClient(urls["tools"], timeout=3) as tools:
        working = tools._parameters["logs"]
        tools._parameters["logs"] = broken(code)
        with pytest.raises(ToolError):
            await tools.call("log_analysis", "search_events", WINDOW)
        tools._parameters["logs"] = working
        assert await tools.call("log_analysis", "search_events", WINDOW) == {
            "events": [],
            "truncated": False,
        }


async def test_log_analysis_fails_when_every_search_failed():
    class Tolerant(FakeModelClient):
        """Behaves like the real client: a tool error goes to the model, which answers anyway."""

        async def tool_loop(self, **kwargs):
            call_tool = kwargs["call_tool"]

            async def swallow(name, args):
                try:
                    return await call_tool(name, args)
                except ToolError as error:
                    return {"error": str(error)}

            return await super().tool_loop(**kwargs | {"call_tool": swallow})

    model = Tolerant({"log_analysis": {"calls": [SEARCH], "output": LOGS}})
    tools = StubTools(search_events=ToolError("database down"))
    with pytest.raises(Exception, match="no log search succeeded"):
        await run_log_analysis(model, tools, alert(), TriageOutput(**TRIAGE))


def test_search_tool_names_every_category_in_the_data():
    description = TOOLS[0].description
    for name in NAMES:
        for event in load(name).log_events:
            assert event.category in description


async def submit(urls, body, script, break_assets=False):
    from apps.api.main import create_app

    app = create_app(make_settings(urls), model_client=FakeModelClient(script))
    async for client in client_for(app, token=TOKEN):
        if break_assets:
            app.state.tools._parameters["assets"] = broken("raise SystemExit(1)")
        created = (await client.post("/api/alerts", json=body)).json()
        await app.state.runner.wait_idle()
        base = f"/api/investigations/{created['investigation_id']}"
        detail = (await client.get(base)).json()
        report = (await client.get(f"{base}/report")).json()
    return detail, report


SCRIPT = {"triage": TRIAGE, "log_analysis": SEARCHED} | LATER


async def test_failed_asset_lookup_keeps_the_report_and_says_so(clean, urls):
    body = alert().model_dump(mode="json")
    detail, report = await submit(urls, body, SCRIPT, break_assets=True)
    assert detail["status"] == "completed_partial"
    assert "asset lookup failed" in report["errors"][0]["reason"]


@pytest.mark.parametrize("user", [None, "   "])
async def test_missing_entities_are_stated_even_when_nothing_is_downgraded(clean, urls, user):
    body = alert().model_dump(mode="json") | {"user": user}
    _, report = await submit(urls, body, SCRIPT)
    assert report["verdict"] == "inconclusive" and report["downgrades"] == []
    assert "the alert names no user, host or source address" in report["uncertainties"]
    assert not any("affected user or host has no" in u for u in report["uncertainties"])
