import asyncio

import psycopg
import pytest

from tests.conftest import TOKEN, client_for, make_settings, plain

ALERT = {
    "source": "siem",
    "external_id": "a-1",
    "rule_name": "unfamiliar_login",
    "severity": "medium",
    "occurred_at": "2026-12-20T10:00:00Z",
    "description": "d",
}


@pytest.fixture
async def client(clean, settings):
    from apps.api.main import create_app

    async for value in client_for(create_app(settings), token=TOKEN):
        yield value


@pytest.fixture
async def demo_client(clean, urls):
    from apps.api.main import create_app

    app = create_app(make_settings(urls, demo_mode=True))
    async for value in client_for(app, token=TOKEN):
        yield value


def count(urls, table):
    with psycopg.connect(plain(urls["migration"])) as conn:
        return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


async def test_submit_alert(client, urls):
    response = await client.post("/api/alerts", json=ALERT)
    assert response.status_code == 202
    assert set(response.json()) == {"alert_id", "investigation_id"}
    assert count(urls, "audit_log WHERE action = 'investigation.created'") == 1


async def test_resubmit_returns_existing(client):
    first = await client.post("/api/alerts", json=ALERT)
    second = await client.post("/api/alerts", json=ALERT)
    assert second.status_code == 200
    assert second.json() == first.json()


async def test_concurrent_submit_creates_one(client, urls):
    responses = await asyncio.gather(*[client.post("/api/alerts", json=ALERT) for _ in range(5)])
    assert len({r.json()["investigation_id"] for r in responses}) == 1
    assert sorted(r.status_code for r in responses) == [200, 200, 200, 200, 202]
    assert count(urls, "investigations") == 1


async def test_naive_time_is_422(client):
    response = await client.post("/api/alerts", json=ALERT | {"occurred_at": "2026-12-20T10:00:00"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"


async def test_body_over_64kb_is_413(client):
    big = ALERT | {"raw": {"blob": "x" * 70_000}}
    assert (await client.post("/api/alerts", json=big)).status_code == 413


async def test_streamed_body_over_64kb_is_413(client):
    async def chunks():
        for _ in range(20):
            yield b"x" * 5_000

    assert (await client.post("/api/alerts", content=chunks())).status_code == 413


async def test_eleventh_post_in_a_minute_is_429(client):
    codes = [(await client.post("/api/alerts", json=ALERT)).status_code for _ in range(11)]
    assert codes[-1] == 429
    assert 429 not in codes[:10]


async def test_scenario_route_404_without_demo_mode(client):
    assert (await client.post("/api/scenarios/compromised_account")).status_code == 404


async def test_scenario_route_twice_creates_two_investigations(demo_client, urls):
    first = await demo_client.post("/api/scenarios/compromised_account")
    second = await demo_client.post("/api/scenarios/compromised_account")
    assert first.status_code == second.status_code == 202
    assert first.json()["investigation_id"] != second.json()["investigation_id"]
    assert count(urls, "log_events") > 0 and count(urls, "assets") == 2


async def test_unknown_scenario_is_404(demo_client):
    assert (await demo_client.post("/api/scenarios/nope")).status_code == 404


async def test_scenarios_are_listed_in_demo_mode(demo_client):
    response = await demo_client.get("/api/scenarios")
    assert "legitimate_travel" in response.json()["items"]
