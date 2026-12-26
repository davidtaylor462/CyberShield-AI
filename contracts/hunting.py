"""What a hunt searches for, what it finds, and what the model says about it."""

from typing import Literal

from pydantic import BaseModel

from contracts.findings import AgentOutput


class Pivot(BaseModel):
    """One starting point: the value a search is made for."""

    field: Literal["source_ip", "user", "host"]
    value: str


class Found(BaseModel):
    """An account or host that the suspicious events did not name."""

    kind: Literal["user", "host"]
    name: str
    evidence_ids: list[str]
    found_by: list[Pivot]


class HuntSummary(BaseModel):
    pivots: list[Pivot]
    events_checked: int
    event_ids: list[str]  # the events judged part of the attack
    found: list[Found]


class HuntOutput(AgentOutput):
    suspicious_event_ids: list[str]


class HuntReport(BaseModel):
    output: HuntOutput
    summary: HuntSummary
    failed_searches: list[str]
