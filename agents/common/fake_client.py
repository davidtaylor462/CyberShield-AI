"""A scripted stand-in for Claude. Used by tests and by LLM_MODE=fake demos."""

import re
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel

from agents.common.client import (
    AgentFailure,
    CallRecord,
    ModelResult,
    ToolCaller,
    ToolSpec,
)
from intelligence.evidence import evidence_id
from intelligence.response.candidates import candidate_id

MODEL = "simulated"
REFERENCE = re.compile(r"^@(alert|log_event|reputation|asset|action):(.+)$")
Script = dict[str, Any]
# A script that says nothing about memory finds no reason to raise a verdict.
NO_COMPARISON = {
    "findings": [],
    "uncertainties": [],
    "next_steps": [],
    "raise_to_suspicious": False,
    "evidence_ids": [],
}


def _resolve(value: Any) -> Any:
    """Turn "@log_event:evt-1" or "@action:block_ip:x" into the ID code would create."""
    if isinstance(value, dict):
        return {key: _resolve(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve(item) for item in value]
    if isinstance(value, str) and (match := REFERENCE.match(value)):
        if match[1] == "action":
            return candidate_id(*match[2].split(":", 1))
        return evidence_id(match[1], match[2])
    return value


class FakeModelClient:
    """`script` maps an agent name to an output, an exception, or {"calls", "output"}."""

    def __init__(self, script: Script | Callable[[dict[str, Any]], Script]) -> None:
        self._script = script
        self.requests: list[dict[str, Any]] = []
        self.tool_results: list[dict[str, Any]] = []

    @classmethod
    def from_scenarios(cls) -> "FakeModelClient":
        from evaluation import scenarios

        by_user = {s.alert.user: s.fake_script for s in map(scenarios.load, scenarios.NAMES)}

        def pick(payload: dict[str, Any]) -> Script:
            user = payload.get("alert", {}).get("user")
            if user not in by_user:
                raise AgentFailure("simulated mode has no script for this alert", [])
            return by_user[user]

        return cls(pick)

    def _entry(self, agent: str, system: str, payload: dict[str, Any]) -> Any:
        self.requests.append({"agent": agent, "system": system, "payload": payload})
        script = self._script(payload) if callable(self._script) else self._script
        if agent not in script:
            if agent == "memory":
                return NO_COMPARISON
            raise AgentFailure(f"no scripted answer for {agent}", [])
        entry = script[agent]
        if isinstance(entry, BaseException):
            raise entry
        return entry

    def _result[T: BaseModel](self, agent: str, value: Any, output: type[T]) -> ModelResult[T]:
        call = CallRecord(agent=agent, model=MODEL, stop_reason="end_turn")
        return ModelResult(output.model_validate(_resolve(value)), [call])

    async def structured[T: BaseModel](
        self, *, agent: str, system: str, payload: dict[str, Any], output: type[T]
    ) -> ModelResult[T]:
        entry = self._entry(agent, system, payload)
        return self._result(agent, entry, output)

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
        entry = self._entry(agent, system, payload)
        if isinstance(entry, dict) and "output" in entry:
            for call in entry.get("calls", [])[:max_calls]:
                self.tool_results.append(await call_tool(call["tool"], call["args"]))
            entry = entry["output"]
        return self._result(agent, entry, output)
