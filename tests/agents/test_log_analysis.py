from agents.common.fake_client import FakeModelClient
from agents.log_analysis.agent import run_log_analysis
from contracts import TriageOutput
from intelligence.evidence import evidence_id
from tests.factories import ASSET, EVENT, LOGS, SEARCH, TRIAGE, StubTools, alert


async def test_log_events_become_evidence_with_ids_shown_to_model():
    model = FakeModelClient(
        {
            "log_analysis": {
                "calls": [SEARCH, {"tool": "get_asset", "args": {"name": "u1"}}],
                "output": LOGS,
            }
        }
    )
    tools = StubTools(search_events={"events": [EVENT]}, get_asset={"asset": ASSET})
    _, evidence = await run_log_analysis(model, tools, alert(), TriageOutput(**TRIAGE))
    assert [e.id for e in evidence] == [
        evidence_id("log_event", "evt-1"),
        evidence_id("asset", "u1"),
    ]
    assert model.tool_results[0]["events"][0]["evidence_id"] == evidence[0].id
    assert model.tool_results[1]["asset"]["evidence_id"] == evidence[1].id
    assert {agent for agent, _, _ in tools.calls} == {"log_analysis"}


async def test_missing_asset_adds_no_evidence():
    model = FakeModelClient(
        {
            "log_analysis": {
                "calls": [SEARCH, {"tool": "get_asset", "args": {"name": "x"}}],
                "output": LOGS,
            }
        }
    )
    _, evidence = await run_log_analysis(
        model,
        StubTools(search_events={"events": []}, get_asset={"asset": None}),
        alert(),
        TriageOutput(**TRIAGE),
    )
    assert evidence == []
