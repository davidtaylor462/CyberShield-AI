"""Reputation lookups against a local mock provider built from the demo data."""

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from mcp.server import MCPServer

from contracts import Reputation

DATASETS = Path(__file__).resolve().parents[2] / "evaluation" / "datasets"
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", re.I)
HASH = re.compile(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", re.I)

KNOWN = {
    entry["indicator"]: Reputation(**entry)
    for path in sorted(DATASETS.glob("*.json"))
    for entry in json.loads(path.read_text())["reputations"]
}
server = MCPServer("threat_intelligence")


def _lookup(value: str) -> dict[str, Any]:
    unknown = Reputation(indicator=value, provider="local-mock", score=0, labels=["no-data"])
    return KNOWN.get(value, unknown).model_dump(mode="json")


@server.tool()
def check_ip(value: str) -> dict[str, Any]:
    """Reputation of an IP address."""
    return _lookup(str(ipaddress.ip_address(value)))


@server.tool()
def check_domain(value: str) -> dict[str, Any]:
    """Reputation of a domain name."""
    if not DOMAIN.fullmatch(value):
        raise ValueError("not a domain name")
    return _lookup(value.lower())


@server.tool()
def check_hash(value: str) -> dict[str, Any]:
    """Reputation of an MD5, SHA-1 or SHA-256 hash."""
    if not HASH.fullmatch(value):
        raise ValueError("not a file hash")
    return _lookup(value.lower())


if __name__ == "__main__":
    server.run()
