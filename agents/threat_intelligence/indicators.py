"""Find IP addresses, domains and file hashes in an alert, without a model."""

import ipaddress
import re
from collections.abc import Iterator, Sequence
from urllib.parse import urlsplit

from pydantic import JsonValue

from contracts import Alert, Indicator
from intelligence.sharing import internal_domain, shareable_ip

MAX_INDICATORS = 10
TOKEN = re.compile(r"[A-Za-z0-9.\-:]+")
DOMAIN = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}")
HASH = re.compile(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}")
URL = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s\"'<>]+", re.IGNORECASE)
EMAIL = re.compile(r"[\w.+\-]+@([A-Za-z0-9.\-]+)")
HASH_FIELDS = ("md5", "sha1", "sha256", "file_hash")
DOMAIN_FIELDS = ("domain", "url")
# A `domain` under one of these is a directory or network domain, not a web address.
IDENTITIES = frozenset(
    "account agent client computer device host machine observer source user winlog".split()
)
# A hash under a name like these is of a secret or a certificate, not of a file.
SECRET = re.compile(r"pass|pwd|secret|token|credential|key|session|auth|cert|tls|ssl|ntlm")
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


def _strings(value: JsonValue, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every string, with the names of the fields it sits under."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for name, item in value.items():
            yield from _strings(item, (*path, *name.lower().split(".")))
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, path)


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else f"//{url}").hostname or "").rstrip(".")
    except ValueError:
        return ""


def _written_domains(fields: list[tuple[tuple[str, ...], str]]) -> set[str]:
    """Host names written as part of a URL or an email address, or in a field for one."""
    names: set[str] = set()
    for path, text in fields:
        urls = URL.findall(text)
        names.update(_host(url) for url in urls)
        # A URL's query can hold an address of its own, so emails are read outside URLs.
        names.update(match.rstrip(".").lower() for match in EMAIL.findall(URL.sub(" ", text)))
        if path and path[-1] in DOMAIN_FIELDS and not urls and not IDENTITIES & set(path[:-1]):
            names.add(_host(text.strip()))
    return names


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


def extract_indicators(alert: Alert, internal_domains: Sequence[str] = ()) -> list[Indicator]:
    """Return up to 10 distinct indicators, the source address first."""
    fields: list[tuple[tuple[str, ...], str]] = []
    if alert.source_ip:
        fields.append((("source_ip",), str(alert.source_ip)))
    fields += [(("description",), alert.description), *_strings(alert.raw)]
    domains = _written_domains(fields)
    hashes = {
        text.strip().lower()
        for path, text in fields
        if path and path[-1] in HASH_FIELDS and not any(map(SECRET.search, path[:-1]))
    }
    found: dict[str, Indicator] = {}
    for _, text in fields:
        for token in TOKEN.findall(text):
            indicator = _classify(token.strip(".:-"))
            if indicator:
                found.setdefault(indicator.value, indicator)
    for item in found.values():
        if item.kind == "ip":
            item.shareable = shareable_ip(item.value)
        elif item.kind == "hash":
            item.shareable = item.value in hashes
        else:
            item.shareable = item.value in domains and not internal_domain(
                item.value, internal_domains
            )
    return list(found.values())[:MAX_INDICATORS]
