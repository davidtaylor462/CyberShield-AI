from agents.common.fake_client import FakeModelClient
from agents.common.tools import ToolError
from agents.threat_intelligence.agent import run_threat_intel
from agents.threat_intelligence.indicators import extract_indicators
from intelligence.evidence import evidence_id
from intelligence.sharing import shareable_ip
from tests.factories import INTEL, StubTools, alert

HASH = "a" * 64


def test_extracts_and_dedupes_indicators():
    found = extract_indicators(
        alert(
            source_ip="198.51.100.23",
            description=f"from 198.51.100.23 to Evil.Example.com file report.pdf {HASH}.",
            raw={"nested": [{"ip": "8.8.8.8"}], "bad": "999.1.1.1"},
        )
    )
    assert [(i.kind, i.value) for i in found] == [
        ("ip", "198.51.100.23"),
        ("domain", "evil.example.com"),
        ("hash", HASH),
        ("ip", "8.8.8.8"),
    ]


def test_at_most_ten_indicators():
    text = " ".join(f"8.8.8.{n}" for n in range(30))
    assert len(extract_indicators(alert(description=text))) == 10


def test_private_and_reserved_ips_not_shareable():
    for ip in ("10.0.0.1", "127.0.0.1", "203.0.113.5", "not-an-ip"):
        assert not shareable_ip(ip)
    assert shareable_ip("8.8.8.8")


REPUTATION = {
    "indicator": "198.51.100.23",
    "provider": "local-mock",
    "score": 78,
    "labels": ["x"],
    "last_seen": None,
}
ANSWER = {"results": [REPUTATION], "skipped": []}


async def test_reputation_becomes_evidence():
    model = FakeModelClient({"threat_intelligence": INTEL})
    tools = StubTools(check_ip=ANSWER)
    _, evidence = await run_threat_intel(model, tools, alert(source_ip="198.51.100.23"))
    assert [e.kind for e in evidence] == ["reputation"]
    assert model.requests[0]["payload"]["reputations"][0]["evidence_id"] == evidence[0].id


async def test_no_indicators_skips_model_call():
    model, tools = FakeModelClient({}), StubTools()
    result, evidence = await run_threat_intel(model, tools, alert())
    assert result.calls == [] and evidence == [] and model.requests == [] and tools.calls == []
    assert result.output.uncertainties


async def test_failed_lookup_is_stated_as_uncertainty():
    model = FakeModelClient({})
    tools = StubTools(check_ip=ToolError("provider down"))
    result, evidence = await run_threat_intel(model, tools, alert(source_ip="198.51.100.23"))
    assert evidence == [] and "198.51.100.23" in result.output.uncertainties[0]


async def test_the_lookup_is_told_whether_the_value_may_be_shared():
    model = FakeModelClient({"threat_intelligence": INTEL})
    tools = StubTools(check_ip=ANSWER, check_domain=ANSWER)
    given = alert(source_ip="8.8.8.8", description="user john.smith")
    await run_threat_intel(model, tools, given)
    assert [args for _, _, args in tools.calls] == [
        {"value": "8.8.8.8", "share": True},
        {"value": "john.smith", "share": False},
    ]


async def test_each_source_is_its_own_evidence():
    real = REPUTATION | {"provider": "abuseipdb", "score": 50}
    tools = StubTools(check_ip={"results": [REPUTATION, real], "skipped": ["otx: HTTP 429"]})
    model = FakeModelClient({"threat_intelligence": INTEL})
    result, evidence = await run_threat_intel(model, tools, alert(source_ip="198.51.100.23"))
    assert len({item.id for item in evidence}) == 2
    assert evidence[0].id == evidence_id("reputation", "198.51.100.23")  # unchanged for the mock
    assert "abuseipdb" in evidence[1].summary
    assert any("otx: HTTP 429" in note for note in result.output.uncertainties)


async def test_every_source_skipped_makes_no_model_call():
    tools = StubTools(check_ip={"results": [], "skipped": ["otx: HTTP 429"]})
    model = FakeModelClient({})
    result, evidence = await run_threat_intel(model, tools, alert(source_ip="8.8.8.8"))
    assert result.calls == [] and evidence == []
    assert "8.8.8.8" in result.output.uncertainties[0]
