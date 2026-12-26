"""The owner's verdict on an investigation."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from apps.api.limits import limit_decisions
from contracts import Outcome
from orchestration.memory import NotMarkable

router = APIRouter()


class Mark(BaseModel):
    outcome: Outcome
    note: str | None = Field(default=None, max_length=500)

    @field_validator("note")
    @classmethod
    def no_nul(cls, value: str | None) -> str | None:
        if value and "\x00" in value:
            raise ValueError("text must not contain the NUL character")
        return value


@router.put("/investigations/{investigation_id}/mark", dependencies=[Depends(limit_decisions)])
async def mark(investigation_id: uuid.UUID, body: Mark, request: Request) -> dict[str, Any]:
    try:
        await request.app.state.memory.mark(investigation_id, body.outcome, body.note)
    except LookupError:
        raise HTTPException(404, "unknown investigation") from None
    except NotMarkable as error:
        raise HTTPException(409, str(error)) from None
    return {"investigation_id": investigation_id, "outcome": body.outcome}


@router.delete("/investigations/{investigation_id}/mark", dependencies=[Depends(limit_decisions)])
async def unmark(investigation_id: uuid.UUID, request: Request) -> dict[str, Any]:
    try:
        await request.app.state.memory.unmark(investigation_id)
    except LookupError:
        raise HTTPException(404, "unknown investigation") from None
    return {"investigation_id": investigation_id}
