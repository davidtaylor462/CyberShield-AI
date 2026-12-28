"""What an investigation looks like to a trace viewer."""

from opentelemetry.trace import StatusCode

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from evaluation.scenarios import load
from tests.conftest import TOKEN, client_for, make_settings


async def investigate(urls, model=None):
    from apps.api.main import create_app

    app = create_app(make_settings(urls, demo_mode=True), model_client=model)
    async for client in client_for(app, token=TOKEN):
        created = (await client.post("/api/scenarios/compromised_account")).json()
        await app.state.runner.wait_idle()
    return created["investigation_id"]


def tree(spans):
    done = spans.get_finished_spans()
    names = {s.context.span_id: s.name for s in done}
    return done, {(s.name, names[s.parent.span_id] if s.parent else None) for s in done}


def roots_of(spans):
    return [s for s in spans.get_finished_spans() if s.name == "investigation"]


async def test_an_investigation_is_one_tree(clean, urls, spans):
    investigation_id = await investigate(urls)
    done, pairs = tree(spans)
    assert ("investigation", None) in pairs
    for step in ("triage", "log_analysis", "correlation", "risk", "response_planning"):
        assert (step, "investigation") in pairs and ("model", step) in pairs
    assert ("search_events", "log_analysis") in pairs
    [root] = roots_of(spans)
    assert root.attributes["session.id"] == investigation_id
    assert root.attributes["alert.source"] == load("compromised_account").alert.source
    assert root.attributes["simulated"] is True and root.attributes["verdict"] == "malicious"
    user = load("compromised_account").alert.user
    assert not [s.name for s in done if user in f"{dict(s.attributes)}{s.status.description}"]


async def test_resuming_after_a_restart_is_a_second_trace_in_the_same_session(clean, urls, spans):
    from apps.api.main import create_app

    investigation_id = await investigate(urls)
    app = create_app(make_settings(urls, demo_mode=True))
    async for client in client_for(app, token=TOKEN):
        detail = (await client.get(f"/api/investigations/{investigation_id}")).json()
        for action in detail["actions"]:
            url = f"/api/approvals/{action['id']}/decision"
            assert (await client.post(url, json={"decision": "approve"})).status_code == 200
        await app.state.runner.wait_idle()
    first, second = roots_of(spans)
    assert first.context.trace_id != second.context.trace_id
    assert {r.attributes["session.id"] for r in (first, second)} == {investigation_id}
    assert second.attributes["verdict"] == first.attributes["verdict"]
    assert {"execute", "verify"} <= {s.name for s in spans.get_finished_spans()}
    assert all(r.status.status_code is not StatusCode.ERROR for r in (first, second))


async def test_a_failed_agent_shows_on_its_step_without_its_message(clean, urls, spans):
    script = load("compromised_account").fake_script
    failure = AgentFailure("refused for mreyes", [])
    await investigate(urls, FakeModelClient(script | {"risk": failure}))
    [risk] = [s for s in spans.get_finished_spans() if s.name == "risk"]
    assert risk.status.status_code is StatusCode.ERROR
    assert risk.attributes["error.type"] == "AgentFailure" and not risk.status.description
