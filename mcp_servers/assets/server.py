"""Look up users and hosts in the asset inventory."""

from typing import Any

from mcp.server import MCPServer

from contracts import AssetRecord
from mcp_servers.common import query

server = MCPServer("assets")


@server.tool()
def get_asset(name: str) -> dict[str, Any]:
    """Return the asset with this exact name, or null."""
    rows = query(
        "SELECT name, type, owner, criticality, privilege FROM assets WHERE name = %(name)s",
        {"name": name},
    )
    return {"asset": AssetRecord(**rows[0]).model_dump(mode="json") if rows else None}


if __name__ == "__main__":
    server.run()
