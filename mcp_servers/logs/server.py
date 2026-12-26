"""Search security telemetry. Typed filters only; there is no query language."""

from datetime import timedelta
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from pydantic import AwareDatetime, Field

from contracts import LogEvent
from mcp_servers.common import query

MAX_WINDOW = timedelta(days=7)
server = MCPServer("logs")


@server.tool()
def search_events(
    start: AwareDatetime,
    end: AwareDatetime,
    user: str | None = None,
    host: str | None = None,
    source_ip: str | None = None,
    category: str | None = None,
    limit: Annotated[int, Field(ge=1, le=100)] = 50,
    first: AwareDatetime | None = None,
) -> dict[str, Any]:
    """Return events between start and end (at most 7 days), oldest first.

    When the limit cuts, events from `first` onward are kept before earlier ones.
    """
    if end < start or end - start > MAX_WINDOW:
        raise ValueError("end must be after start and at most 7 days later")
    filters = {"user_name": user, "host": host, "source_ip": source_ip, "category": category}
    where = ["occurred_at BETWEEN %(start)s AND %(end)s"]
    params: dict[str, Any] = {"start": start, "end": end, "limit": limit + 1}
    order = "occurred_at"
    if first is not None:
        order = "(occurred_at < %(first)s), occurred_at"
        params["first"] = first
    for column, value in filters.items():
        if value is not None:
            where.append(f"{column} = %({column})s")
            params[column] = value
    rows = query(
        "SELECT id, occurred_at, category, user_name AS user, host, source_ip, message, data "
        f"FROM log_events WHERE {' AND '.join(where)} ORDER BY {order} LIMIT %(limit)s",
        params,
    )
    events = sorted((LogEvent(**row) for row in rows[:limit]), key=lambda e: e.occurred_at)
    return {
        "events": [event.model_dump(mode="json") for event in events],
        "truncated": len(rows) > limit,
    }


@server.tool()
def count_events(field: Literal["user", "host", "source_ip"], value: str) -> dict[str, int]:
    """How many stored events name this user, host or source address."""
    column = {"user": "user_name", "host": "host", "source_ip": "source_ip"}[field]
    rows = query(
        f"SELECT count(*) AS count FROM log_events WHERE {column} = %(value)s", {"value": value}
    )
    return {"count": rows[0]["count"]}


if __name__ == "__main__":
    server.run()
