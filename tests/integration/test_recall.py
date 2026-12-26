"""A later investigation recalls what the owner marked."""

import json

import pytest

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from contracts import MemoryContent
from evaluation import scenarios
from tests.conftest import TOKEN, client_for
from tests.factories import EMPTY
from tests.fakes import BrokenEmbedder
from tests.integration.test_marks import build, mark, run, sql

SCRIPT = scenarios.load("compromised_account").fake_script
MARKER = "zebra-marker"


def raising(cited="@log_event:evt-1004"):
    return EMPTY | {"raise_to_suspicious": True, "evidence_ids": [cited]}


def concluding(verdict, **changes):
    return SCRIPT | {"correlation": SCRIPT["correlation"] | {"verdict": verdict}} | changes


@pytest.fixture
async def start(clean, urls):
    """Start an app with a script; several may follow one another in a test."""
    clients = []

    async def open_app(script=SCRIPT):
        app = build(urls, model_client=FakeModelClient(script))
        generator = client_for(app, token=TOKEN)
        client = await anext(generator)
        client.app = app
        clients.append(generator)
        return client

    yield open_app
    for generator in reversed(clients):
        await generator.aclose()


async def seed(api, outcome="real_attack", **changes):
    values = {
        "scope": "live",
        "simulated": True,
        "outcome": outcome,
        "note": MARKER,
        "content": MemoryContent(
            rule_name="earlier_rule",
            verdict="malicious",
            summary=f"An earlier incident, {MARKER}.",
            findings=[],
            facts=["user:mreyes"],
            text="something else entirely",
        ),
    }
    await api.app.state.memory.add(**(values | changes))


async def report(api, investigation):
    response = await api.get(f"/api/investigations/{investigation}/report")
    assert response.status_code == 200, response.text
    return response.json()


def calls(api, agent):
    return [r for r in api.app.state.model.requests if r["agent"] == agent]


async def test_a_marked_incident_is_recalled_with_its_actions(start):
    api = await start()
    first = await run(api)
    await mark(api, first, note="Confirmed.")
    detail = (await api.get(f"/api/investigations/{first}")).json()
    action = detail["actions"][0]
    await api.post(f"/api/approvals/{action['id']}/decision", json={"decision": "reject"})

    second = await run(api)
    [past] = (await report(api, second))["past_incidents"]
    assert past["investigation_id"] == first and past["note"] == "Confirmed."
    assert "same user mreyes" in past["reasons"] and "similar wording" in past["reasons"]
    assert [a["decision"] for a in past["actions"]].count("reject") == 1
    assert len(calls(api, "memory")) == 1
    assert MARKER not in json.dumps(calls(api, "correlation")[0]["payload"])


async def test_nothing_marked_means_no_extra_call(start):
    api = await start()
    first = await run(api)
    second = await run(api)
    assert (await report(api, second))["past_incidents"] == []
    assert calls(api, "memory") == [] and first != second


async def test_past_text_never_reaches_correlation(start):
    api = await start()
    await seed(api)
    await run(api)
    assert MARKER in json.dumps(calls(api, "memory")[0]["payload"])
    assert MARKER not in json.dumps(calls(api, "correlation")[0]["payload"])


async def test_a_past_real_attack_raises_an_unclear_verdict(start):
    api = await start(concluding("inconclusive", memory=raising()))
    await seed(api)
    investigation = await run(api)
    found = await report(api, investigation)
    assert (found["verdict"], found["confidence"]) == ("suspicious", "low")
    assert "inconclusive raised to suspicious" in found["downgrades"][-1]
    assert "marked as a real attack" in found["summary"]
    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    assert detail["status"] == "awaiting_approval"


async def test_a_raise_offers_nothing_when_no_event_was_marked(start):
    quiet = SCRIPT["log_analysis"] | {
        "output": SCRIPT["log_analysis"]["output"] | {"suspicious_event_ids": []}
    }
    api = await start(concluding("benign", log_analysis=quiet, memory=raising()))
    await seed(api)
    investigation = await run(api)
    found = await report(api, investigation)
    assert found["verdict"] == "suspicious"
    assert "no action could be tied to a log event" in found["uncertainties"]
    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    assert detail["actions"] == []


@pytest.mark.parametrize("verdict", ["malicious", "suspicious", "benign", "inconclusive"])
async def test_a_false_alarm_never_changes_the_verdict(start, verdict):
    api = await start(concluding(verdict, memory=raising()))
    await seed(api, "false_alarm")
    found = await report(api, await run(api))
    assert found["verdict"] == verdict
    assert found["past_incidents"][0]["outcome"] == "false_alarm"


async def test_what_is_never_recalled(start):
    api = await start()
    first = await run(api)
    await mark(api, first)
    # a rerun of the same alert
    again = (await api.post(f"/api/investigations/{first}/rerun")).json()
    await api.app.state.runner.wait_idle()
    assert (await report(api, again["investigation_id"]))["past_incidents"] == []
    # a mark that was cleared
    await api.delete(f"/api/investigations/{first}/mark")
    assert (await report(api, await run(api)))["past_incidents"] == []
    # memory made by a real run, and memory belonging to an evaluation run
    await seed(api, simulated=False)
    await seed(api, scope="11111111-1111-1111-1111-111111111111")
    assert (await report(api, await run(api)))["past_incidents"] == []
    assert calls(api, "memory") == []


async def test_clearing_and_marking_later_leave_old_reports_alone(start):
    api = await start()
    first = await run(api)
    await mark(api, first)
    second = await run(api)
    before = await report(api, second)
    await api.delete(f"/api/investigations/{first}/mark")
    await mark(api, second, "false_alarm")
    assert await report(api, second) == before


async def test_a_failed_comparison_keeps_the_matches_and_the_verdict(start):
    api = await start(concluding("inconclusive", memory=AgentFailure("boom", [])))
    await seed(api)
    investigation = await run(api)
    found = await report(api, investigation)
    assert found["verdict"] == "inconclusive" and found["past_incidents"]
    assert {"agent": "memory", "reason": "boom"} in found["errors"]


async def test_facts_still_match_when_the_model_cannot_load(start):
    api = await start()
    await seed(api)
    api.app.state.memory._embedder = BrokenEmbedder()
    investigation = await run(api)
    found = await report(api, investigation)
    assert found["past_incidents"][0]["reasons"] == ["same user mreyes"]
    assert [e["agent"] for e in found["errors"]] == ["memory"]


async def test_invented_evidence_is_removed_from_memory_findings(start):
    finding = {
        "statement": "Seen before.",
        "basis": "observed",
        "evidence_ids": ["ev-invented"],
        "confidence": "high",
    }
    answer = EMPTY | {
        "findings": [finding],
        "raise_to_suspicious": False,
        "evidence_ids": [],
    }
    api = await start(SCRIPT | {"memory": answer})
    await seed(api)
    found = await report(api, await run(api))
    [kept] = [f for f in found["findings"] if f["agent"] == "memory"]
    assert (kept["evidence_ids"], kept["basis"]) == ([], "inferred")


async def test_an_investigation_paused_before_memory_resumes_and_can_be_marked(start, urls):
    api = await start()
    investigation = await run(api)
    sql(urls, "DELETE FROM checkpoint_blobs WHERE channel = 'memory'")
    sql(
        urls,
        "UPDATE checkpoints SET checkpoint = checkpoint #- '{channel_versions,memory}' "
        "#- '{channel_values,memory}'",
    )
    sql(urls, "UPDATE reports SET content = content - 'past_incidents' - 'suspicious_event_ids'")
    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    for action in detail["actions"]:
        url = f"/api/approvals/{action['id']}/decision"
        await api.post(url, json={"decision": "approve"})
    await api.app.state.runner.wait_idle()
    done = (await api.get(f"/api/investigations/{investigation}")).json()
    assert done["status"] == "completed", done["error"]
    assert (await mark(api, investigation)).status_code == 200
    assert sql(urls, "SELECT facts @> ARRAY['user:mreyes'] FROM incident_memory") == [(True,)]


async def test_the_model_is_not_needed_when_nothing_is_marked(start):
    api = await start()
    api.app.state.memory._embedder = BrokenEmbedder()
    investigation = await run(api)
    assert (await report(api, investigation))["errors"] == []


async def test_remarking_without_the_model_keeps_the_wording_index(start, urls):
    api = await start()
    investigation = await run(api)
    await mark(api, investigation)
    api.app.state.memory._embedder = BrokenEmbedder()
    await mark(api, investigation, note="More detail.")
    assert sql(urls, "SELECT note, embedding IS NOT NULL FROM incident_memory") == [
        ("More detail.", True)
    ]


async def test_a_comparison_is_never_shown_as_observed(start):
    finding = {
        "statement": "Like the earlier takeover.",
        "basis": "observed",
        "evidence_ids": ["@log_event:evt-1004"],
        "confidence": "high",
    }
    answer = EMPTY | {"findings": [finding], "raise_to_suspicious": False, "evidence_ids": []}
    api = await start(SCRIPT | {"memory": answer})
    await seed(api)
    found = await report(api, await run(api))
    [kept] = [f for f in found["findings"] if f["agent"] == "memory"]
    assert kept["basis"] == "inferred" and kept["evidence_ids"]
