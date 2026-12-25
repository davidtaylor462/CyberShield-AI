import psycopg
import pytest

from agents.common.anthropic_client import AnthropicModelClient
from agents.common.client import AgentFailure
from agents.common.fake_client import FakeModelClient
from tests.conftest import TOKEN, client_for, plain
from tests.factories import LATER, SEARCHED, TRIAGE, alert

BODY = alert().model_dump(mode="json")
SCRIPT = {"triage": TRIAGE, "log_analysis": SEARCHED} | LATER


def rows(urls, sql):
    with psycopg.connect(plain(urls["migration"])) as conn:
        return conn.execute(sql).fetchall()


async def submit_and_wait(settings, model):
    from apps.api.main import create_app

    app = create_app(settings, model_client=model)
    async for client in client_for(app, token=TOKEN):
        created = (await client.post("/api/alerts", json=BODY)).json()
        await app.state.runner.wait_idle()
        detail = await client.get(f"/api/investigations/{created['investigation_id']}")
        listing = await client.get("/api/investigations")
    return detail.json(), listing.json()


async def test_runner_completes(clean, settings, urls):
    detail, listing = await submit_and_wait(settings, FakeModelClient(SCRIPT))
    assert detail["status"] == "completed"
    assert detail["alert"]["severity"] == "medium"
    assert [a["agent"] for a in detail["agents"]] == [
        "triage",
        "log_analysis",
        "correlation",
        "risk",
    ]
    assert listing["items"][0]["id"] == detail["id"]
    assert len(rows(urls, "SELECT * FROM agent_runs")) == 4


async def test_auth_error_marks_failed(clean, settings):
    model = FakeModelClient({"triage": AgentFailure("Claude API credential rejected", [])})
    detail, _ = await submit_and_wait(settings, model)
    assert detail["status"] == "failed"
    assert "credential rejected" in detail["error"]


async def test_missing_credential_marks_failed(clean, settings, monkeypatch, tmp_path):
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    detail, _ = await submit_and_wait(settings, AnthropicModelClient())
    assert detail["status"] == "failed"
    assert "credential" in detail["error"].lower()


async def test_unexpected_error_marks_failed(clean, settings):
    detail, _ = await submit_and_wait(settings, FakeModelClient({"triage": RuntimeError("boom")}))
    assert detail["status"] == "failed" and "boom" in detail["error"]


async def test_resume_unfinished_after_restart(clean, settings, urls):
    from apps.api.main import create_app

    await submit_and_wait(settings, FakeModelClient(SCRIPT))
    with psycopg.connect(plain(urls["migration"]), autocommit=True) as conn:
        conn.execute("UPDATE investigations SET status = 'running', finished_at = NULL")
    app = create_app(settings, model_client=FakeModelClient(SCRIPT))
    async for _ in client_for(app, token=TOKEN):
        await app.state.runner.wait_idle()
    assert rows(urls, "SELECT status FROM investigations") == [("completed",)]


async def test_rerun_creates_second_investigation(clean, settings, urls):
    from apps.api.main import create_app

    app = create_app(settings, model_client=FakeModelClient(SCRIPT))
    async for client in client_for(app, token=TOKEN):
        first = (await client.post("/api/alerts", json=BODY)).json()["investigation_id"]
        again = await client.post(f"/api/investigations/{first}/rerun")
        await app.state.runner.wait_idle()
        missing = await client.post(
            "/api/investigations/00000000-0000-0000-0000-000000000000/rerun"
        )
    assert again.status_code == 202 and again.json()["investigation_id"] != first
    assert missing.status_code == 404
    assert rows(urls, "SELECT count(*) FROM investigations") == [(2,)]


@pytest.mark.parametrize("query", ["limit=1"])
async def test_listing_pages(clean, settings, query):
    from apps.api.main import create_app

    app = create_app(settings, model_client=FakeModelClient(SCRIPT))
    async for client in client_for(app, token=TOKEN):
        for n in range(2):
            await client.post("/api/alerts", json=BODY | {"external_id": f"p-{n}"})
        first = (await client.get(f"/api/investigations?{query}")).json()
        second = (
            await client.get(
                "/api/investigations", params={"limit": 1, "cursor": first["next_cursor"]}
            )
        ).json()
        bad = await client.get("/api/investigations", params={"cursor": "junk"})
        await app.state.runner.wait_idle()
    assert first["items"][0]["id"] != second["items"][0]["id"]
    assert bad.status_code == 422
