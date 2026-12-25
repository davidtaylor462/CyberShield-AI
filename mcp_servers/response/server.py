"""Put an approved action into effect in the simulated environment.

The only argument is the action's ID: what to do and to what comes from the stored row.
"""

import os
import uuid
from typing import Any

import psycopg
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from psycopg.rows import dict_row

from contracts import EFFECTS

server = MCPServer("response")


@server.tool()
def execute_action(action_id: str) -> dict[str, Any]:
    """Apply one approved action. Repeating it changes nothing."""
    identifier = uuid.UUID(action_id)
    url = os.environ["RESPONDER_DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://", 1)
    with psycopg.connect(
        url, row_factory=dict_row, connect_timeout=10, options="-c statement_timeout=10000"
    ) as connection:
        row = connection.execute(
            "SELECT action, target_type, target, decision FROM response_actions WHERE id = %s",
            (identifier,),
        ).fetchone()
        if row is None:
            raise ToolError("unknown action")
        if row["decision"] != "approve":
            raise ToolError("the action is not approved")
        asset = connection.execute(
            "SELECT responds FROM assets WHERE name = %s AND type = %s",
            (row["target"], row["target_type"]),
        ).fetchone()
        if asset and not asset["responds"]:
            return {"status": "done"}  # accepted, and nothing happens: verification must notice
        changed = connection.execute(
            "INSERT INTO environment_state (target_type, target, property, action_id) "
            "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING 1",
            (row["target_type"], row["target"], EFFECTS[row["action"]], identifier),
        ).fetchone()
    return {"status": "done" if changed else "already_in_place"}


if __name__ == "__main__":
    server.run()
