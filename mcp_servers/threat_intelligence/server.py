"""Reputation lookups: a local mock built from the demo data, and real sources when keyed."""

import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any

import httpx
from mcp.server import MCPServer

from contracts import Reputation
from mcp_servers.threat_intelligence.providers import Kind, covering, lookup

SETTINGS = ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY", "INTERNAL_DOMAINS")

DATASETS = Path(__file__).resolve().parents[2] / "evaluation" / "datasets"
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", re.I)
HASH = re.compile(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", re.I)

KNOWN = {
    entry["indicator"]: Reputation(**entry)
    for path in sorted(DATASETS.glob("*.json"))
    for entry in json.loads(path.read_text())["reputations"]
}
server = MCPServer("threat_intelligence")


def http_client() -> httpx.Client:
    # Three sources at 7 s each still fit inside the 30 s a tool call may take.
    return httpx.Client(timeout=7, follow_redirects=False)


def _answer(kind: Kind, value: str, share: bool) -> dict[str, Any]:
    keys = {name: os.environ.get(name, "") for name in SETTINGS}
    asked = covering(kind, value, keys) if share else []
    results: list[Reputation] = []
    skipped: list[str] = []
    if asked:
        with http_client() as client:
            results, skipped = lookup(kind, value, keys, client)
    # The mock speaks for the demo data, and for anything no real source was asked about.
    if value in KNOWN or not asked:
        unknown = Reputation(indicator=value, provider="local-mock", score=0, labels=["no-data"])
        results.insert(0, KNOWN.get(value, unknown))
    return {"results": [r.model_dump(mode="json") for r in results], "skipped": skipped}


@server.tool()
def check_ip(value: str, share: bool = False) -> dict[str, Any]:
    """Reputation of an IP address."""
    return _answer("ip", str(ipaddress.ip_address(value)), share)


@server.tool()
def check_domain(value: str, share: bool = False) -> dict[str, Any]:
    """Reputation of a domain name."""
    if not DOMAIN.fullmatch(value):
        raise ValueError("not a domain name")
    return _answer("domain", value.lower(), share)


@server.tool()
def check_hash(value: str, share: bool = False) -> dict[str, Any]:
    """Reputation of an MD5, SHA-1 or SHA-256 hash."""
    if not HASH.fullmatch(value):
        raise ValueError("not a file hash")
    return _answer("hash", value.lower(), share)


if __name__ == "__main__":
    server.run()
