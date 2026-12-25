"""Find IP addresses, domains and file hashes in an alert, without a model."""

import ipaddress
import re
from collections.abc import Iterator

from pydantic import JsonValue

from contracts import Alert, Indicator

MAX_INDICATORS = 10
TOKEN = re.compile(r"[A-Za-z0-9.\-:]+")
DOMAIN = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}")
HASH = re.compile(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}")
FILE_SUFFIXES = (
    ".bat",
    ".csv",
    ".dll",
    ".doc",
    ".docx",
    ".exe",
    ".gz",
    ".jpg",
    ".js",
    ".json",
    ".log",
    ".pdf",
    ".png",
    ".ps1",
    ".py",
    ".sh",
    ".txt",
    ".xls",
    ".xlsx",
    ".zip",
)


def _strings(value: JsonValue) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _classify(token: str) -> Indicator | None:
    try:
        return Indicator(kind="ip", value=str(ipaddress.ip_address(token)))
    except ValueError:
        pass
    lowered = token.lower()
    if HASH.fullmatch(lowered):
        return Indicator(kind="hash", value=lowered)
    if DOMAIN.fullmatch(lowered) and not lowered.endswith(FILE_SUFFIXES):
        return Indicator(kind="domain", value=lowered)
    return None


def extract_indicators(alert: Alert) -> list[Indicator]:
    """Return up to 10 distinct indicators, the source address first."""
    texts = [str(alert.source_ip)] if alert.source_ip else []
    texts += [alert.description, *_strings(alert.raw)]
    found: dict[str, Indicator] = {}
    for text in texts:
        for token in TOKEN.findall(text):
            indicator = _classify(token.strip(".:-"))
            if indicator:
                found.setdefault(indicator.value, indicator)
    return list(found.values())[:MAX_INDICATORS]


def is_shareable(ip: str) -> bool:
    """Whether an address may be sent to an external provider."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast
