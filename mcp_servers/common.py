"""Read-only database access for MCP servers."""

import os
from typing import Any

import psycopg
from psycopg.rows import dict_row


def query(sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    """Run one SELECT as the read-only tools role."""
    url = os.environ["TOOLS_DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://", 1)
    with psycopg.connect(
        url, row_factory=dict_row, connect_timeout=10, options="-c statement_timeout=10000"
    ) as connection:
        connection.read_only = True
        return connection.execute(sql, params).fetchall()  # type: ignore[arg-type]
