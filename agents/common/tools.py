"""The only way agents reach data: an allowlisted client over four stdio MCP servers."""

import asyncio
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol, Self

from mcp.client import Client
from mcp.client.stdio import StdioServerParameters

from observability import tracing

TOOL_TIMEOUT_SECONDS = 30.0
ROOT = Path(__file__).resolve().parents[2]
SERVERS = {
    "search_events": "logs",
    "get_asset": "assets",
    "check_ip": "threat_intelligence",
    "check_domain": "threat_intelligence",
    "check_hash": "threat_intelligence",
    "count_events": "logs",
    "execute_action": "response",
}
ALLOWED_TOOLS: dict[str, frozenset[str]] = {
    "log_analysis": frozenset({"search_events", "get_asset"}),
    "hunting": frozenset({"search_events"}),
    "threat_intelligence": frozenset({"check_ip", "check_domain", "check_hash"}),
    # The rest are called by code and never offered to a model.
    "risk": frozenset({"get_asset"}),
    "response": frozenset({"get_asset", "count_events"}),
    "executor": frozenset({"execute_action"}),
}


class ToolNotAllowed(Exception):
    """This agent may not use this tool."""


class ToolError(Exception):
    """The tool rejected the call or failed."""


class ToolClient(Protocol):
    async def call(self, agent: str, tool: str, args: dict[str, Any]) -> dict[str, Any]: ...


def server_parameters(
    tools_database_url: str,
    responder_database_url: str | None = None,
    sources: Mapping[str, str] | None = None,
) -> dict[str, StdioServerParameters]:
    """How to start each server. A child gets no secret except what it uses itself.

    `sources` is the reputation keys and internal domains, for threat intelligence only.
    """
    environments = {
        name: {"TOOLS_DATABASE_URL": tools_database_url}
        for name in sorted(set(SERVERS.values()) - {"response"})
    }
    environments["threat_intelligence"] |= sources or {}
    if responder_database_url:
        environments["response"] = {"RESPONDER_DATABASE_URL": responder_database_url}
    return {
        name: StdioServerParameters(
            command=sys.executable,
            args=["-m", f"mcp_servers.{name}.server"],
            env=env,
            cwd=ROOT,
        )
        for name, env in environments.items()
    }


class McpToolClient:
    """Start a server for each call, so a hung or crashed one cannot poison later calls."""

    def __init__(
        self,
        tools_database_url: str,
        responder_database_url: str | None = None,
        timeout: float = TOOL_TIMEOUT_SECONDS,
        sources: Mapping[str, str] | None = None,
    ) -> None:
        self._parameters = server_parameters(tools_database_url, responder_database_url, sources)
        self._timeout = timeout

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def call(self, agent: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        with tracing.span(tool, "TOOL", {"tool.name": tool, "agent": agent}) as traced:
            traced.content("input.value", args)
            result = await self._call(agent, tool, args)
            traced.content("output.value", result)
            return result

    async def _call(self, agent: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool not in ALLOWED_TOOLS.get(agent, frozenset()):
            raise ToolNotAllowed(f"{agent} may not call {tool}")
        try:
            async with asyncio.timeout(self._timeout):
                async with Client(self._parameters[SERVERS[tool]]) as client:
                    result = await client.call_tool(tool, args)
        except TimeoutError:
            raise ToolError(f"{tool} did not answer within {self._timeout:g} s") from None
        except Exception as error:
            raise ToolError(f"{tool} failed: {type(error).__name__}: {error}") from error
        if result.is_error:
            raise ToolError(" ".join(getattr(block, "text", "") for block in result.content))
        content = result.structured_content
        if content is None:
            raise ToolError(f"{tool} returned no structured result")
        return content
