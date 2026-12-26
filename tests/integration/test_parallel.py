import asyncio

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from intelligence.evidence import from_alert
from orchestration.checkpoints import checkpointer
from orchestration.graph import Deps, build_graph
from tests.factories import ASSET, EVENT, INTEL, LATER, LOGS, SEARCH, TRIAGE, StubTools, alert

SCRIPT = {
    "triage": TRIAGE,
    "log_analysis": {"calls": [SEARCH], "output": LOGS},
    "threat_intelligence": INTEL,
} | LATER


class Tools(StubTools):
    """Each branch waits for the other, so a sequential graph would time out."""

    def __init__(self, **responses):
        super().__init__(**responses)
        self.arrived = asyncio.Barrier(2)

    async def call(self, agent, tool, args):
        if tool != "get_asset":
            await asyncio.wait_for(self.arrived.wait(), 5)
        return await super().call(agent, tool, args)


async def investigate(urls, script, tools):
    async def record_run(investigation_id, calls):
        pass

    subject = alert(source_ip="198.51.100.23")
    async with checkpointer(urls["app"]) as saver:
        graph = build_graph(Deps(FakeModelClient(script), tools, record_run), saver)
        state = {
            "investigation_id": "i",
            "alert": subject,
            "triage": None,
            "evidence": [from_alert(subject)],
            "log_analysis": None,
            "threat_intel": None,
            "correlation": None,
            "risk": None,
            "errors": [],
        }
        thread = {"configurable": {"thread_id": str(id(script))}}
        return await graph.ainvoke(state, thread)


def responses():
    return {
        "search_events": {"events": [EVENT]},
        "get_asset": {"asset": ASSET},
        "check_ip": {
            "results": [
                {
                    "indicator": "198.51.100.23",
                    "provider": "m",
                    "score": 1,
                    "labels": [],
                    "last_seen": None,
                }
            ],
            "skipped": [],
        },
    }


async def test_both_branches_run_and_evidence_merges(clean, urls):
    final = await investigate(urls, dict(SCRIPT), Tools(**responses()))
    assert final["errors"] == []
    assert {e.kind for e in final["evidence"]} == {"alert", "log_event", "reputation", "asset"}
    assert final["log_analysis"] and final["threat_intel"]


async def test_one_branch_failing_keeps_the_other(clean, urls):
    script = SCRIPT | {"log_analysis": AgentFailure("refused", [])}
    final = await investigate(urls, script, StubTools(**responses()))
    assert [e.agent for e in final["errors"]] == ["log_analysis"]
    assert final["threat_intel"] is not None and final["log_analysis"] is None


async def test_failed_triage_stops_the_investigation(clean, urls):
    script = SCRIPT | {"triage": AgentFailure("refused", [])}
    tools = StubTools(**responses())
    final = await investigate(urls, script, tools)
    assert tools.calls == [] and final["threat_intel"] is None
