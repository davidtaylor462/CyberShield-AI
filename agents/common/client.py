"""The model interface every agent uses."""

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic import BaseModel

ToolCaller = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass
class CallRecord:
    """One request to the model, for tracing and cost."""

    agent: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    stop_reason: str | None = None
    error: str | None = None


@dataclass
class ModelResult[T: BaseModel]:
    output: T
    calls: list[CallRecord]


class AgentFailure(Exception):
    """An agent produced no usable answer."""

    def __init__(self, reason: str, calls: list[CallRecord]) -> None:
        super().__init__(reason)
        self.reason = reason
        self.calls = calls


@dataclass
class ToolSpec:
    name: str
    description: str
    args: type[BaseModel]


class ModelClient(Protocol):
    async def structured[T: BaseModel](
        self, *, agent: str, system: str, payload: dict[str, Any], output: type[T]
    ) -> ModelResult[T]: ...

    async def tool_loop[T: BaseModel](
        self,
        *,
        agent: str,
        system: str,
        payload: dict[str, Any],
        output: type[T],
        tools: list[ToolSpec],
        call_tool: ToolCaller,
        max_calls: int,
    ) -> ModelResult[T]: ...


def untrusted(payload: dict[str, Any]) -> str:
    """Wrap data for a user message so it cannot close its own delimiter."""
    body = json.dumps(payload, default=str).replace("<", "\\u003c")
    return f"<untrusted_data>\n{body}\n</untrusted_data>"
