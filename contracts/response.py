"""Containment actions: what code proposes and what the planning agent advises."""

from typing import Literal

from pydantic import BaseModel

from contracts.findings import AgentOutput

ActionType = Literal["revoke_sessions", "reset_password", "block_ip", "isolate_host"]
TargetType = Literal["user", "host", "ip"]

# What each action puts into effect in the simulated environment.
EFFECTS: dict[ActionType, str] = {
    "revoke_sessions": "sessions_revoked",
    "reset_password": "password_reset_required",
    "block_ip": "blocked",
    "isolate_host": "isolated",
}


class Candidate(BaseModel):
    """An action code offers. Only code creates these."""

    id: str
    action: ActionType
    target_type: TargetType
    target: str
    evidence_ids: list[str]
    inventory: Literal["listed", "not_listed", "unknown"] | None = None  # None for an address
    criticality: int | None = None
    other_events: int | None = None


class ActionAdvice(BaseModel):
    candidate_id: str
    recommended: bool
    reason: str


class ResponsePlanOutput(AgentOutput):
    actions: list[ActionAdvice]


class PlannedAction(Candidate):
    """A candidate with the advice given about it, if any."""

    recommended: bool | None = None
    reason: str | None = None
    position: int
