"""Past incidents the owner has marked, and what comparing with them concluded."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel

from contracts.base import Verdict
from contracts.findings import AgentOutput
from contracts.response import ActionType

Outcome = Literal["real_attack", "false_alarm"]


class MemoryContent(BaseModel):
    """What is stored about one incident."""

    rule_name: str
    verdict: Verdict
    summary: str
    findings: list[str]
    facts: list[str]  # "user:mreyes", "technique:T1078"
    text: str  # what is embedded


class PastAction(BaseModel):
    action: ActionType
    target: str
    decision: str | None
    execution_status: str | None
    verification: str | None


class PastIncident(BaseModel):
    investigation_id: str | None  # None for memories an evaluation run seeded
    outcome: Outcome
    note: str | None
    marked_at: AwareDatetime
    rule_name: str
    verdict: Verdict
    summary: str
    findings: list[str]
    reasons: list[str]  # why it matched
    actions: list[PastAction] = []


class ComparisonOutput(AgentOutput):
    raise_to_suspicious: bool
    evidence_ids: list[str]


class MemoryReport(BaseModel):
    matches: list[PastIncident]
    output: ComparisonOutput | None = None
