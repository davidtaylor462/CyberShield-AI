"""What may be told to an outside service. Pure functions."""

import ipaddress
import re
from collections.abc import Sequence

INTERNAL_SUFFIXES = (
    "local",
    "internal",
    "lan",
    "corp",
    "home.arpa",
    "test",
    "example",
    "invalid",
    "localhost",
    "localdomain",
    "intranet",
    "private",
    "home",
)
# NAT64 prefixes: the address carries another, possibly private, IPv4 address inside it.
TRANSLATED = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
LABELS = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")


def shareable_ip(value: str) -> bool:
    """Only globally routable addresses leave the machine."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if any(address in network for network in TRANSLATED):
        return False
    return address.is_global and not address.is_multicast


def _plain(name: str) -> str:
    return name.strip().rstrip(".").lower()


def domain_list(text: str) -> tuple[str, ...]:
    """The owner's INTERNAL_DOMAINS. A mistyped entry would protect nothing, so it is refused."""
    names = []
    for entry in re.split(r"[\s,;]+", text):
        name = _plain(entry.removeprefix("*").removeprefix("."))
        if not entry:
            continue
        if not LABELS.fullmatch(name):
            raise ValueError(f"INTERNAL_DOMAINS entry {entry!r} is not a domain name")
        names.append(name)
    return tuple(names)


def internal_domain(name: str, internal: Sequence[str]) -> bool:
    """A reserved or internal suffix, or a domain the owner listed, or under one."""
    plain = _plain(name)
    suffixes = [*INTERNAL_SUFFIXES, *filter(None, map(_plain, internal))]
    return any(plain == suffix or plain.endswith(f".{suffix}") for suffix in suffixes)
