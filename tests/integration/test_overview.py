"""The overview's figures, checked against what is in the database."""

import uuid

import psycopg

from tests.conftest import TOKEN, client_for, make_settings, plain
from tests.factories import alert

VERDICTS = ("malicious", "suspicious", "benign", "inconclusive", "none")
SEVERITIES = ("low", "medium", "high", "critical", "not_assessed")


def change(urls, sql, *args):
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        conn.execute(sql, args)


def insert(urls, *, status="completed", resumable=True, runs=()):
    """An investigation with no report, written directly."""
    alert_id, investigation_id = uuid.uuid4(), uuid.uuid4()
    body = alert(external_id=str(alert_id)).model_dump_json()
    change(
        urls,
        "INSERT INTO alerts (id, source, external_id, severity, occurred_at, payload) "
        "VALUES (%s, 'x', %s, 'low', now(), %s::jsonb)",
        alert_id,
        str(alert_id),
        body,
    )
    change(
        urls,
        "INSERT INTO investigations (id, alert_id, status, resumable) VALUES (%s, %s, %s, %s)",
        investigation_id,
        alert_id,
        status,
        resumable,
    )
    for agent, model, error in runs:
        change(
            urls,
            "INSERT INTO agent_runs (id, investigation_id, agent, model, input_tokens, "
            "output_tokens, latency_ms, error) VALUES (%s, %s, %s, %s, 100, 10, 50, %s)",
            uuid.uuid4(),
            investigation_id,
            agent,
            model,
            error,
        )


async def overview(urls, query="", *, scenarios=(), then=None):
    from apps.api.main import create_app

    app = create_app(make_settings(urls, demo_mode=True))
    async for client in client_for(app, token=TOKEN):
        for name in scenarios:
            await client.post(f"/api/scenarios/{name}")
        await app.state.runner.wait_idle()
        if then:
            then()
        response = await client.get(f"/api/overview{query}")
    return response


async def test_an_empty_database(clean, urls):
    found = (await overview(urls)).json()
    assert found == {
        "range": "7d",
        "total": 0,
        "simulated": 0,
        "waiting_approval": 0,
        "failed": 0,
        "with_errors": 0,
        "by_verdict": dict.fromkeys(VERDICTS, 0),
        "by_severity": dict.fromkeys(SEVERITIES, 0),
        "median_seconds_to_report": None,
        "agents": [],
        "models": [],
    }


async def test_figures_match_the_investigations(clean, urls):
    scenarios = ("compromised_account", "test_file")
    found = (await overview(urls, scenarios=scenarios)).json()
    assert (found["total"], found["simulated"], found["waiting_approval"]) == (2, 2, 1)
    assert (found["failed"], found["with_errors"]) == (0, 0)
    assert found["by_verdict"]["malicious"] == 1 and found["by_verdict"]["benign"] == 1
    assert sum(found["by_severity"].values()) == 2
    assert found["median_seconds_to_report"] > 0
    triage = next(a for a in found["agents"] if a["agent"] == "triage")
    assert (triage["requests"], triage["errors"]) == (2, 0)
    [model] = found["models"]
    assert model["model"] == "simulated" and model["cost_usd"] == 0


async def test_evaluation_runs_are_left_out(clean, urls):
    insert(urls, status="awaiting_approval", resumable=False, runs=[("triage", "m", None)])
    found = (await overview(urls, "?range=all")).json()
    assert found["total"] == found["waiting_approval"] == 0
    assert found["agents"] == found["models"] == []


async def test_range_leaves_out_older_ones_but_not_their_waiting_count(clean, urls):
    def age():
        change(urls, "UPDATE investigations SET created_at = now() - interval '40 days'")

    found = (
        await overview(urls, "?range=30d", scenarios=("compromised_account",), then=age)
    ).json()
    assert found["total"] == 0 and found["waiting_approval"] == 1


async def test_failures_without_a_model_call_or_report(clean, urls):
    runs = [("triage", "none", "no credential"), ("risk", "mystery", None)]
    insert(urls, status="failed", runs=runs)
    found = (await overview(urls)).json()
    assert found["failed"] == 1 and found["by_verdict"]["none"] == 1
    assert found["by_severity"]["not_assessed"] == 1
    agents = {a["agent"]: (a["requests"], a["errors"]) for a in found["agents"]}
    assert agents == {"triage": (0, 1), "risk": (1, 0)}
    [model] = found["models"]
    assert model["model"] == "mystery" and model["cost_usd"] is None


async def test_needs_the_token(clean, settings):
    from apps.api.main import create_app

    async for client in client_for(create_app(settings)):
        assert (await client.get("/api/overview")).status_code == 401


async def test_unknown_range_is_422(clean, urls):
    assert (await overview(urls, "?range=1y")).status_code == 422
