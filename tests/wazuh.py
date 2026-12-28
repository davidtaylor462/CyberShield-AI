"""Lines shaped like a Wazuh 4.14.12 manager writes them to alerts.json."""

import json
from typing import Any


def line(
    *,
    id: Any = "1798279533.710411",
    level: Any = 5,
    rule_id: str = "5760",
    description: str = "sshd: authentication failed.",
    groups: tuple[str, ...] | list[str] = ("syslog", "sshd", "authentication_failed"),
    user: str | None = "mreyes",
    ip: str | None = "198.51.100.23",
    host: str | None = "fs-finance-02",
    at: str = "2026-12-26T10:05:33.018+0000",
    **overrides: Any,
) -> bytes:
    data: dict[str, Any] = {"srcport": "40022"}
    if ip is not None:
        data["srcip"] = ip
    if user is not None:
        data["dstuser"] = user
    record: dict[str, Any] = {
        "timestamp": at,
        "rule": {
            "level": level,
            "description": description,
            "id": rule_id,
            "mitre": {"id": ["T1110.001", "T1021.004"]},
            "firedtimes": 1,
            "groups": list(groups),
        },
        "agent": {"id": "000", "name": "f3fce58672bd"},
        "id": id,
        "full_log": (
            f"Dec 26 10:05:31 {host} sshd[1001]: "
            f"Failed password for {user} from {ip} port 40022 ssh2"
        ),
        "predecoder": {"program_name": "sshd", "hostname": host} if host else {},
        "data": data,
        "location": "/tmp/auth.log",
    }
    return json.dumps(record | overrides).encode()
