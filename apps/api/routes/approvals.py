"""Decisions on proposed actions."""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.limits import limit_decisions
from database import repository
from intelligence.response.manual_steps import manual_step

router = APIRouter()
FIELDS = (
    "id",
    "investigation_id",
    "action",
    "target_type",
    "target",
    "evidence_ids",
    "inventory",
    "criticality",
    "other_events",
    "recommended",
    "reason",
    "decision",
    "note",
    "execution_status",
    "execution_error",
    "verification",
)


def public_action(row: dict[str, Any]) -> dict[str, Any]:
    """One action as the dashboard sees it."""
    decidable = (
        row["resumable"]
        and row["investigation_status"] == "awaiting_approval"
        and row["decision"] is None
    )
    missed = (
        row["decision"] == "reject"
        or row["execution_status"] == "failed"
        or row["verification"] == "not_verified"
    )
    step = manual_step(row["action"], row["target"]) if missed else None
    return {field: row[field] for field in FIELDS} | {
        "decidable": decidable,
        "manual_step": step,
    }


class Decision(BaseModel):
    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, max_length=500)

    @field_validator("note")
    @classmethod
    def no_nul(cls, value: str | None) -> str | None:
        if value and "\x00" in value:
            raise ValueError("text must not contain the NUL character")
        return value


@router.get("/approvals")
async def list_approvals(request: Request) -> dict[str, list[dict[str, Any]]]:
    async with AsyncSession(request.app.state.engine) as session:
        rows = await repository.pending_approvals(session)
    return {"items": [public_action(row) | {"rule_name": row["rule_name"]} for row in rows]}


@router.post("/approvals/{action_id}/decision", dependencies=[Depends(limit_decisions)])
async def decide(action_id: uuid.UUID, body: Decision, request: Request) -> dict[str, Any]:
    try:
        async with AsyncSession(request.app.state.engine) as session, session.begin():
            investigation_id, remaining = await repository.decide_action(
                session, action_id, body.decision, body.note
            )
    except LookupError:
        raise HTTPException(404, "unknown action") from None
    except repository.NotOpen as error:
        raise HTTPException(409, str(error)) from None
    if not remaining:
        request.app.state.runner.start(investigation_id)
    return {"investigation_id": investigation_id, "remaining": remaining}
