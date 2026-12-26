"""AbuseIPDB, VirusTotal and OTX.

Each is off until its key is set. An answer that is not exactly what is expected is reported as
skipped: it must never read as a clean result.
"""

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Literal

import httpx

from contracts import Reputation
from intelligence.sharing import domain_list, internal_domain, shareable_ip

Kind = Literal["ip", "domain", "hash"]


class Unusable(Exception):
    """The source gave no answer that can be trusted."""


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise Unusable("unexpected answer")
    return value


def _body(response: httpx.Response) -> Any:
    if response.status_code != 200:
        raise Unusable(f"HTTP {response.status_code}")
    return response.json()


def _reputation(
    provider: str, value: str, score: int, label: str, found: bool, seen: object = None
) -> Reputation:
    return Reputation.model_validate(
        {
            "indicator": value,
            "provider": provider,
            "score": score if found else 0,
            "labels": [label if found else "no-data"],
            "last_seen": seen,
        }
    )


def abuseipdb(client: httpx.Client, key: str, kind: Kind, value: str) -> Reputation:
    response = client.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": value, "maxAgeInDays": "90"},
        headers={"Key": key, "Accept": "application/json"},
    )
    data = _body(response)["data"]
    score, reports = _count(data["abuseConfidenceScore"]), _count(data["totalReports"])
    label = f"{reports} reports in 90 days"
    found = bool(score or reports)
    return _reputation("abuseipdb", value, score, label, found, data["lastReportedAt"])


def virustotal(client: httpx.Client, key: str, kind: Kind, value: str) -> Reputation:
    collection = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
    response = client.get(
        f"https://www.virustotal.com/api/v3/{collection}/{value}", headers={"x-apikey": key}
    )
    if response.status_code == 404:
        return _reputation("virustotal", value, 0, "", False)
    attributes = _body(response)["data"]["attributes"]
    stats = attributes["last_analysis_stats"]
    bad = _count(stats["malicious"]) + _count(stats["suspicious"])
    total = bad + _count(stats["harmless"]) + _count(stats["undetected"])
    if not total:
        raise Unusable("no engine has judged it")
    date = attributes.get("last_analysis_date")
    seen = datetime.fromtimestamp(_count(date), UTC) if date is not None else None
    label = f"{bad} of {total} engines"
    return _reputation("virustotal", value, round(100 * bad / total), label, True, seen)


def otx(client: httpx.Client, key: str, kind: Kind, value: str) -> Reputation:
    section = {"domain": "domain", "hash": "file"}.get(kind) or ("IPv6" if ":" in value else "IPv4")
    response = client.get(
        f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general",
        headers={"X-OTX-API-KEY": key},
    )
    # The pulse count field is not confirmed by official documentation; a live check is needed.
    pulses = _count(_body(response)["pulse_info"]["count"])
    return _reputation("otx", value, min(100, 10 * pulses), f"in {pulses} pulses", bool(pulses))


Source = Callable[[httpx.Client, str, Kind, str], Reputation]
# (name, key variable, what it can be asked about, how)
SOURCES: tuple[tuple[str, str, tuple[Kind, ...], Source], ...] = (
    ("abuseipdb", "ABUSEIPDB_API_KEY", ("ip",), abuseipdb),
    ("virustotal", "VIRUSTOTAL_API_KEY", ("ip", "domain", "hash"), virustotal),
    ("otx", "OTX_API_KEY", ("ip", "domain", "hash"), otx),
)


def _may_leave(kind: Kind, value: str, keys: Mapping[str, str]) -> bool:
    """The rules that can be checked from the value alone."""
    if kind == "ip":
        return shareable_ip(value)
    if kind == "domain":
        return not internal_domain(value, domain_list(keys.get("INTERNAL_DOMAINS", "")))
    return True


def covering(kind: Kind, value: str, keys: Mapping[str, str]) -> list[str]:
    """The sources that would be asked about this value."""
    if not _may_leave(kind, value, keys):
        return []
    return [name for name, variable, kinds, _ in SOURCES if keys.get(variable) and kind in kinds]


def lookup(
    kind: Kind, value: str, keys: Mapping[str, str], client: httpx.Client
) -> tuple[list[Reputation], list[str]]:
    """Answers, and one message for every source that gave none. No retries."""
    wanted = covering(kind, value, keys)
    results, skipped = [], []
    for name, variable, _, ask in SOURCES:
        if name not in wanted:
            continue
        try:
            results.append(ask(client, keys[variable], kind, value))
        except Unusable as error:
            skipped.append(f"{name}: {error}")
        except Exception as error:  # an error's text can quote the request, so only its type
            skipped.append(f"{name}: {type(error).__name__}")
    return results, skipped
