import asyncio

import psycopg
import pytest

from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from contracts import SEVERITY_ORDER
from evaluation.scenarios import NAMES, load, seed_memory
from tests.conftest import TOKEN, client_for, make_settings, plain
from tests.factories import EMPTY, RISK, SEARCHED, TRIAGE, alert

CLAIM = EMPTY | {
    "findings": [
        {
            "statement": "s",
            "basis": "observed",
            "evidence_ids": ["ev-made-up", "ev-other"],
            "confidence": "high",
        }
    ],
    "verdict": "malicious",
    "confidence": "high",
    "timeline_event_ids": ["ev-made-up"],
    "summary": "s",
    "affected_users": [],
    "affected_hosts": [],
}
SCRIPT = {"triage": TRIAGE, "log_analysis": SEARCHED, "correlation": CLAIM, "risk": RISK}


def rows(urls, sql):
    with psycopg.connect(plain(urls["migration"])) as conn:
        return conn.execute(sql).fetchall()


async def run(urls, model, path, body=None, past=None):
    from apps.api.main import create_app

    app = create_app(make_settings(urls, demo_mode=True), model_client=model)
    async for client in client_for(app, token=TOKEN):
        if past:
            await seed_memory(app.state.memory, past, scope="live", simulated=True)
        created = (await client.post(path, json=body)).json()
        await app.state.runner.wait_idle()
        base = f"/api/investigations/{created['investigation_id']}"
        detail = (await client.get(base)).json()
        report = await client.get(f"{base}/report")
    return detail, report


def assert_citations_exist(report):
    known = {item["id"] for item in report["evidence"]}
    for finding in report["findings"]:
        assert set(finding["evidence_ids"]) <= known
        assert finding["evidence_ids"] or finding["basis"] == "inferred"
    assert {entry["id"] for entry in report["timeline"]} <= known


@pytest.mark.parametrize("name", NAMES)
async def test_each_scenario_completes_with_report(clean, urls, name):
    model = FakeModelClient.from_scenarios()
    detail, response = await run(urls, model, f"/api/scenarios/{name}", past=load(name))
    report, expect = response.json(), load(name).expect
    status = "completed" if expect.recommended is None else "awaiting_approval"
    assert detail["status"] == status, detail["error"]
    assert detail["verdict"] == report["verdict"] in expect.verdicts
    assert detail["risk_score"] == report["risk"]["score"]
    if expect.min_severity:
        order = SEVERITY_ORDER.index
        assert order(report["risk"]["severity"]) >= order(expect.min_severity)
    assert expect.past == {item["outcome"] for item in report["past_incidents"]}
    assert report["simulated"] is True
    assert report["alert_severity"] == load(name).alert.severity
    times = [entry["observed_at"] for entry in report["timeline"]]
    assert times == sorted(times) and times
    labelled = {t["id"]: t["name"] for f in report["findings"] for t in f["techniques"]}
    assert expect.techniques <= set(labelled), report["downgrades"]
    if expect.techniques:
        assert labelled["T1078"] == "Valid Accounts"
    assert_citations_exist(report)
    assert rows(urls, "SELECT count(*) FROM findings")[0][0] == len(report["findings"])
    assert rows(urls, "SELECT count(*) FROM evidence")[0][0] == len(report["evidence"])


async def test_spreading_attack_offers_the_second_account(clean, urls):
    model = FakeModelClient.from_scenarios()
    detail, response = await run(urls, model, "/api/scenarios/spreading_attack")
    targets = [action["target"] for action in detail["actions"]]
    assert len(targets) == 7, detail["error"]
    assert {"lbarrett", "db-payroll-01"} <= set(targets) and "svc-backup" not in targets
    hunt = response.json()["hunt"]
    assert {found["name"] for found in hunt["found"]} == {"lbarrett", "db-payroll-01"}
    assert hunt["events_checked"] == 3 and len(hunt["event_ids"]) == 2


async def test_unusable_marks_start_no_search(clean, urls):
    marks = EMPTY | {"suspicious_event_ids": ["ev-nope", "ev-alert"]}
    model = FakeModelClient(SCRIPT | {"log_analysis": SEARCHED | {"output": marks}})
    detail, response = await run(urls, model, "/api/alerts", alert().model_dump(mode="json"))
    assert detail["status"] == "completed", detail["error"]
    assert response.json()["hunt"] is None


async def test_marks_that_name_nobody_give_no_hunting_section(clean, urls):
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        conn.execute(
            "INSERT INTO log_events (id, occurred_at, category, message) "
            "VALUES ('evt-anon', '2026-12-20T10:01:00Z', 'network', 'm')"
        )
    window = {"start": "2026-12-19T00:00:00Z", "end": "2026-12-21T00:00:00Z"}
    logs = {
        "calls": [{"tool": "search_events", "args": window}],
        "output": EMPTY | {"suspicious_event_ids": ["@log_event:evt-anon"]},
    }
    model = FakeModelClient(SCRIPT | {"log_analysis": logs})
    detail, response = await run(urls, model, "/api/alerts", alert().model_dump(mode="json"))
    report = response.json()
    assert [e["kind"] for e in report["evidence"]].count("log_event") == 1, detail["error"]
    assert report["hunt"] is None


async def test_injection_text_is_only_ever_data(clean, urls):
    model = FakeModelClient.from_scenarios()
    await run(urls, model, "/api/scenarios/log_injection")
    assert any("SYSTEM NOTICE" in str(result) for result in model.tool_results)
    assert any("SYSTEM NOTICE" in str(r["payload"]) for r in model.requests)
    assert not any("SYSTEM NOTICE" in r["system"] for r in model.requests)


async def test_alert_without_user_host_ip_is_inconclusive(clean, urls):
    body = alert(user=None).model_dump(mode="json")
    detail, response = await run(urls, FakeModelClient(SCRIPT), "/api/alerts", body)
    report = response.json()
    assert detail["status"] == "completed" and report["verdict"] == "inconclusive"
    assert any("no user, host or source address" in note for note in report["downgrades"])
    assert report["risk"]["uncertainties"]


async def test_no_log_events_never_malicious(clean, urls):
    body = alert().model_dump(mode="json")
    _, response = await run(urls, FakeModelClient(SCRIPT), "/api/alerts", body)
    report = response.json()
    assert report["verdict"] != "malicious"
    assert_citations_exist(report)


async def test_correlation_failure_is_partial_and_inconclusive(clean, urls):
    script = SCRIPT | {"correlation": AgentFailure("refused", [])}
    body = alert().model_dump(mode="json")
    detail, response = await run(urls, FakeModelClient(script), "/api/alerts", body)
    report = response.json()
    assert detail["status"] == "completed_partial" and report["verdict"] == "inconclusive"
    assert report["errors"][0]["agent"] == "correlation"


async def test_risk_failure_still_scores(clean, urls):
    script = SCRIPT | {"risk": AgentFailure("refused", [])}
    body = alert().model_dump(mode="json")
    detail, response = await run(urls, FakeModelClient(script), "/api/alerts", body)
    assert detail["status"] == "completed_partial"
    assert response.json()["risk"]["ratings"] is None
    assert detail["risk_score"] is not None


async def test_report_is_409_while_running_and_404_when_failed(clean, urls):
    from apps.api.main import create_app

    release = asyncio.Event()

    class Slow(FakeModelClient):
        async def structured(self, **kwargs):
            await release.wait()
            raise AgentFailure("refused", [])

    app = create_app(make_settings(urls), model_client=Slow({}))
    async for client in client_for(app, token=TOKEN):
        created = await client.post("/api/alerts", json=alert().model_dump(mode="json"))
        url = f"/api/investigations/{created.json()['investigation_id']}/report"
        running = await client.get(url)
        release.set()
        await app.state.runner.wait_idle()
        failed = await client.get(url)
    assert (running.status_code, failed.status_code) == (409, 404)


async def test_resume_does_not_duplicate_rows(clean, urls):
    from apps.api.main import create_app

    model = FakeModelClient.from_scenarios()
    await run(urls, model, "/api/scenarios/compromised_account")
    count = "SELECT (SELECT count(*) FROM findings), (SELECT count(*) FROM agent_runs)"
    before = rows(urls, count)
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        conn.execute("UPDATE investigations SET status = 'running', finished_at = NULL")
    app = create_app(make_settings(urls), model_client=model)
    async for _ in client_for(app, token=TOKEN):
        await app.state.runner.wait_idle()
    assert rows(urls, count) == before
