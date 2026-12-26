"""The three sources, against fake HTTP answers. Nothing here leaves the machine."""

from datetime import UTC, datetime

import httpx
import pytest

from mcp_servers.threat_intelligence.providers import covering, lookup

ABUSE = {"ABUSEIPDB_API_KEY": "abuse-secret"}
VT = {"VIRUSTOTAL_API_KEY": "vt-secret"}
OTX = {"OTX_API_KEY": "otx-secret"}
HASH = "a" * 64


def answering(handler, keys, kind="ip", value="8.8.8.8"):
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    with httpx.Client(transport=httpx.MockTransport(record)) as client:
        results, skipped = lookup(kind, value, keys, client)
    return results, skipped, seen


def json_of(body, status=200):
    return lambda request: httpx.Response(status, json=body)


def vt(malicious=12, suspicious=0, harmless=60, undetected=18, date=1_764_633_600):
    stats = {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
    }
    return {"data": {"attributes": {"last_analysis_stats": stats, "last_analysis_date": date}}}


def test_abuseipdb():
    body = {
        "data": {
            "abuseConfidenceScore": 87,
            "totalReports": 14,
            "lastReportedAt": "2026-12-01T10:00:00+00:00",
        }
    }
    [found], skipped, [request] = answering(json_of(body), ABUSE)
    assert str(request.url) == (
        "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90"
    )
    assert request.headers["Key"] == "abuse-secret" and skipped == []
    assert (found.provider, found.score, found.labels) == (
        "abuseipdb",
        87,
        ["14 reports in 90 days"],
    )
    assert found.last_seen == datetime(2026, 12, 1, 10, tzinfo=UTC)


@pytest.mark.parametrize(
    "kind,value,path",
    [
        ("ip", "8.8.8.8", "ip_addresses/8.8.8.8"),
        ("domain", "evil-real.com", "domains/evil-real.com"),
        ("hash", HASH, f"files/{HASH}"),
    ],
)
def test_virustotal(kind, value, path):
    [found], _, [request] = answering(json_of(vt()), VT, kind, value)
    assert str(request.url) == f"https://www.virustotal.com/api/v3/{path}"
    assert request.headers["x-apikey"] == "vt-secret"
    assert (found.score, found.labels) == (13, ["12 of 90 engines"])
    assert found.last_seen == datetime(2025, 12, 2, tzinfo=UTC)


@pytest.mark.parametrize(
    "kind,value,path",
    [
        ("ip", "8.8.8.8", "IPv4/8.8.8.8"),
        ("ip", "2001:4860:4860::8888", "IPv6/2001:4860:4860::8888"),
        ("domain", "evil-real.com", "domain/evil-real.com"),
        ("hash", HASH, f"file/{HASH}"),
    ],
)
def test_otx(kind, value, path):
    body = {"pulse_info": {"count": 23}}
    [found], _, [request] = answering(json_of(body), OTX, kind, value)
    assert request.url.path == f"/api/v1/indicators/{path}/general"
    assert request.url.host == "otx.alienvault.com"
    assert request.headers["X-OTX-API-KEY"] == "otx-secret"
    assert (found.score, found.labels) == (100, ["in 23 pulses"])


def test_nothing_known_is_no_data():
    empty_abuse = {"data": {"abuseConfidenceScore": 0, "totalReports": 0, "lastReportedAt": None}}
    for handler, keys in (
        (json_of(empty_abuse), ABUSE),
        (json_of({"error": {"code": "NotFoundError"}}, 404), VT),
        (json_of({"pulse_info": {"count": 0}}), OTX),
    ):
        [found], skipped, _ = answering(handler, keys)
        assert (found.score, found.labels, skipped) == (0, ["no-data"], [])


def test_each_source_is_asked_only_what_it_covers():
    every = ABUSE | VT | OTX
    assert covering("ip", "8.8.8.8", every) == ["abuseipdb", "virustotal", "otx"]
    assert covering("domain", "evil-real.com", every) == ["virustotal", "otx"]
    assert covering("ip", "8.8.8.8", {}) == []
    assert covering("ip", "8.8.8.8", {"VIRUSTOTAL_API_KEY": ""}) == []
    results, skipped, seen = answering(json_of({}), {})
    assert results == skipped == seen == []


@pytest.mark.parametrize(
    "kind,value",
    [
        ("ip", "10.0.0.1"),
        ("ip", "198.51.100.23"),
        ("domain", "db01.corp.local"),
        ("domain", "intranet.acme.com"),
    ],
)
def test_unsharable_value_is_never_requested(kind, value):
    keys = ABUSE | VT | OTX | {"INTERNAL_DOMAINS": "other.org, acme.com"}
    results, skipped, seen = answering(json_of({}), keys, kind, value)
    assert results == skipped == seen == []


def raising(error):
    def handler(request):
        raise error

    return handler


@pytest.mark.parametrize(
    "handler",
    [
        lambda request: httpx.Response(200, text="<html>Sign in</html>"),
        json_of({}),
        json_of(None),
        json_of({"data": {"attributes": {"last_analysis_stats": {}}}, "pulse_info": {}}),
        json_of(vt(0, 0, 0, 0)),
        json_of({"errors": []}, 401),
        json_of({"errors": []}, 429),
        json_of({}, 500),
        lambda request: httpx.Response(302, headers={"location": "https://elsewhere.org/"}),
        raising(httpx.ReadTimeout("slow")),
    ],
)
@pytest.mark.parametrize("keys", [ABUSE, VT, OTX], ids=["abuseipdb", "virustotal", "otx"])
def test_a_bad_answer_is_skipped_never_scored(keys, handler):
    results, skipped, seen = answering(handler, keys)
    assert results == [] and len(seen) == 1
    [message] = skipped
    assert message.startswith(covering("ip", "8.8.8.8", keys)[0])
    assert "secret" not in message
