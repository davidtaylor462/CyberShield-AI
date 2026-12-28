"""Claude, through the official SDK."""

import asyncio
import os
import time
from typing import Any

import anthropic
from pydantic import BaseModel, ValidationError

from agents.common.client import (
    AgentFailure,
    CallRecord,
    ModelResult,
    ToolCaller,
    ToolSpec,
    untrusted,
)
from observability import tracing

DEFAULT_MODEL = "claude-opus-5-6"
EFFORT = {
    "triage": "low",
    "log_analysis": "medium",
    "threat_intelligence": "low",
    "hunting": "medium",
    "correlation": "medium",
    "risk": "low",
    "response_planning": "medium",
    "memory": "medium",
}
MAX_TOKENS = 16000
TIMEOUT_SECONDS = 120.0
FALLBACK_BETA = "server-side-fallback-2026-07-01"
NO_CREDENTIAL = "Claude API credential missing or rejected"


def model_for(agent: str) -> str:
    return os.environ.get(f"AGENT_MODEL_{agent.upper()}") or DEFAULT_MODEL


def _plain(value: Any) -> Any:
    """SDK content blocks as plain data, for a trace."""
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    return getattr(value, "__dict__", value)


class AnthropicModelClient:
    """Structured output and a bounded tool loop. The SDK retries transport errors twice."""

    def __init__(self, client: Any = None, timeout: float = TIMEOUT_SECONDS) -> None:
        self._client = client
        self._timeout = timeout

    async def structured[T: BaseModel](
        self, *, agent: str, system: str, payload: dict[str, Any], output: type[T]
    ) -> ModelResult[T]:
        calls: list[CallRecord] = []
        messages = [{"role": "user", "content": untrusted(payload)}]
        async with self._limit(calls):
            response = await self._request(agent, system, messages, output, [], calls)
        return ModelResult(self._parse(response, output, calls), calls)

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
    ) -> ModelResult[T]:
        calls: list[CallRecord] = []
        messages: list[dict[str, Any]] = [{"role": "user", "content": untrusted(payload)}]
        definitions = [
            {
                "name": tool.name,
                "description": tool.description,
                "strict": True,
                "input_schema": anthropic.transform_schema(tool.args),
            }
            for tool in tools
        ]
        by_name = {tool.name: tool for tool in tools}
        executed = 0
        async with self._limit(calls):
            for _ in range(max_calls + 2):
                response = await self._request(agent, system, messages, output, definitions, calls)
                if response.stop_reason != "tool_use":
                    return ModelResult(self._parse(response, output, calls), calls)
                results = []
                for block in response.content:
                    if block.type != "tool_use":
                        continue
                    if executed >= max_calls:
                        content, failed = "tool call limit reached; answer now", True
                    else:
                        executed += 1
                        content, failed = await self._run_tool(block, by_name, call_tool)
                    results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": content,
                            "is_error": failed,
                        }
                    )
                messages.append({"role": "assistant", "content": response.content})
                messages.append({"role": "user", "content": results})
        raise AgentFailure("kept requesting tools past the limit", calls)

    async def _run_tool(
        self, block: Any, tools: dict[str, ToolSpec], call_tool: ToolCaller
    ) -> tuple[str, bool]:
        spec = tools.get(block.name)
        if spec is None:
            return f"unknown tool {block.name}", True
        try:
            args = spec.args.model_validate(block.input).model_dump(mode="json", exclude_none=True)
            return untrusted(await call_tool(block.name, args)), False
        except Exception as error:  # reported to the model, which may correct itself
            return untrusted({"error": str(error)[:500]}), True

    def _limit(self, calls: list[CallRecord]) -> "_Guard":
        return _Guard(self._timeout, calls)

    async def _request(
        self,
        agent: str,
        system: str,
        messages: list[dict[str, Any]],
        output: type[BaseModel],
        tools: list[dict[str, Any]],
        calls: list[CallRecord],
    ) -> Any:
        """Send one request, and once more if the answer could not be held to the schema."""
        response = await self._send(agent, system, messages, output, tools, calls)
        if response.stop_reason == "schema_enforcement_failed":
            response = await self._send(agent, system, messages, output, tools, calls)
        return response

    async def _send(
        self,
        agent: str,
        system: str,
        messages: list[dict[str, Any]],
        output: type[BaseModel],
        tools: list[dict[str, Any]],
        calls: list[CallRecord],
    ) -> Any:
        if self._client is None:
            self._client = anthropic.AsyncAnthropic(max_retries=2)
        request: dict[str, Any] = {
            "model": model_for(agent),
            "max_tokens": MAX_TOKENS,
            "system": system,
            "messages": messages,
            "output_config": {
                "effort": EFFORT[agent],
                "format": {"type": "json_schema", "schema": anthropic.transform_schema(output)},
            },
            "betas": [FALLBACK_BETA],
            "fallbacks": "default",
        }
        if tools:
            request["tools"] = tools
        record = CallRecord(agent=agent, model=request["model"])
        calls.append(record)
        asked = {"agent": agent, "llm.model_name": request["model"]}
        with tracing.span("model", "LLM", asked) as traced:
            traced.content("input.value", {"system": system, "messages": _plain(messages)})
            started = time.monotonic()
            try:
                response = await self._client.beta.messages.create(**request)
            except BaseException as error:
                record.error = type(error).__name__
                raise
            finally:
                record.latency_ms = int((time.monotonic() - started) * 1000)
            usage = response.usage
            record.model = response.model
            record.input_tokens = (
                usage.input_tokens
                + (usage.cache_creation_input_tokens or 0)
                + (usage.cache_read_input_tokens or 0)
            )
            record.output_tokens = usage.output_tokens
            record.stop_reason = response.stop_reason
            traced.set(
                {
                    "llm.model_name": record.model,
                    "llm.token_count.prompt": record.input_tokens,
                    "llm.token_count.completion": record.output_tokens,
                    "llm.stop_reason": record.stop_reason,
                }
            )
            traced.content("output.value", _plain(response.content))
        return response

    def _parse[T: BaseModel](self, response: Any, output: type[T], calls: list[CallRecord]) -> T:
        if response.stop_reason != "end_turn":
            raise AgentFailure(f"no usable output: stop_reason {response.stop_reason}", calls)
        texts = [block.text for block in response.content if block.type == "text"]
        try:
            return output.model_validate_json(texts[-1] if texts else "")
        except ValidationError as error:
            calls[-1].error = "invalid output"
            raise AgentFailure(
                f"invalid output: {error.error_count()} validation errors", calls
            ) from error


class _Guard:
    """Apply the per-agent time limit and turn every SDK failure into AgentFailure."""

    def __init__(self, seconds: float, calls: list[CallRecord]) -> None:
        self._seconds = seconds
        self._calls = calls
        self._timeout = asyncio.timeout(seconds)

    async def __aenter__(self) -> None:
        await self._timeout.__aenter__()

    async def __aexit__(self, kind: Any, error: Any, trace: Any) -> None:
        try:
            await self._timeout.__aexit__(kind, error, trace)
        except TimeoutError:
            raise AgentFailure(f"timed out after {self._seconds:g} s", self._calls) from None
        if isinstance(error, AgentFailure) or not isinstance(error, Exception):
            return
        rejected = isinstance(
            error, anthropic.AuthenticationError | anthropic.PermissionDeniedError
        ) or (isinstance(error, TypeError) and "authentication" in str(error).lower())
        if rejected:
            raise AgentFailure(NO_CREDENTIAL, self._calls) from error
        raise AgentFailure(f"{type(error).__name__}: {str(error)[:300]}", self._calls) from error
