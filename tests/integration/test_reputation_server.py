"""The threat-intelligence server: the mock and the real sources side by side."""

import httpx
import pytest

from agents.common.tools import server_parameters
from mcp_servers.threat_intelligence import server

DEMO = "198.51.100.23"  # in the demo data, and reserved so never shareable
REAL = "8.8.8.8"
BODY = {"data": {"abuseConfidenceScore": 50, "totalReports": 2, "lastReportedAt": None}}


@pytest.fixture
def asked(monkeypatch):
    """Turn AbuseIPDB on and answer for it here; returns the requests made."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=BODY)

    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    monkeypatch.setattr(
        server, "http_client", lambda: httpx.Client(transport=httpx.MockTransport(handler))
    )
    return seen


def providers(answer):
    return [item["provider"] for item in answer["results"]]


def test_without_keys_only_the_mock_answers(monkeypatch):
    for name in ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    known = server.check_ip(DEMO)
    assert providers(known) == ["local-mock"] and known["results"][0]["score"] > 50
    unknown = server.check_ip(REAL, share=True)
    assert unknown["results"][0]["labels"] == ["no-data"] and unknown["skipped"] == []


def test_a_value_not_to_be_shared_is_not_sent(asked):
    answer = server.check_ip(REAL, share=False)
    assert asked == [] and providers(answer) == ["local-mock"]


def test_a_shared_value_gets_the_real_answer_only(asked):
    assert providers(server.check_ip(REAL, share=True)) == ["abuseipdb"]
    assert len(asked) == 1


def test_an_uncovered_kind_falls_back_to_the_mock(asked):
    assert providers(server.check_domain("evil-real.com", share=True)) == ["local-mock"]
    assert asked == []


def test_demo_data_is_answered_by_the_mock_beside_the_sources(asked, monkeypatch):
    monkeypatch.setitem(
        server.KNOWN, REAL, server.KNOWN[DEMO].model_copy(update={"indicator": REAL})
    )
    assert providers(server.check_ip(REAL, share=True)) == ["local-mock", "abuseipdb"]


def test_keys_reach_only_the_threat_intel_server():
    sources = {"OTX_API_KEY": "k", "INTERNAL_DOMAINS": "acme.com"}
    parameters = server_parameters("db", "responder-db", sources)
    assert parameters.pop("threat_intelligence").env == {"TOOLS_DATABASE_URL": "db"} | sources
    for params in parameters.values():
        assert not set(sources) & set(params.env)


async def test_the_app_passes_keys_to_the_server_and_nowhere_else(clean, urls):
    from apps.api.main import create_app
    from tests.conftest import client_for, make_settings

    settings = make_settings(urls, otx_api_key="k", internal_domains="acme.com")
    async for _ in client_for(create_app(settings)):
        assert settings.sources() == {"OTX_API_KEY": "k", "INTERNAL_DOMAINS": "acme.com"}
