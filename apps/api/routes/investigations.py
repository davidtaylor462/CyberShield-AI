"""Investigation routes."""

import base64
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.limits import limit_posts
from apps.api.routes.approvals import public_action
from database import repository

router = APIRouter()
ALERT_FIELDS = (
    "source",
    "rule_name",
    "severity",
    "user",
    "host",
    "source_ip",
    "occurred_at",
    "description",
)


def _public(row: dict[str, Any]) -> dict[str, Any]:
    alert = row.pop("alert")
    return row | {"alert": {field: alert.get(field) for field in ALERT_FIELDS}}


def _encode_cursor(row: dict[str, Any]) -> str:
    raw = f"{row['created_at'].isoformat()}|{row['id']}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def _decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        at, _, identifier = base64.urlsafe_b64decode(cursor).decode().partition("|")
        return datetime.fromisoformat(at), uuid.UUID(identifier)
    except ValueError:
        raise HTTPException(422, "invalid cursor") from None


@router.get("/investigations")
async def list_investigations(
    request: Request, limit: int = Query(20, ge=1, le=100), cursor: str | None = None
) -> dict[str, Any]:
    before = _decode_cursor(cursor) if cursor else None
    async with AsyncSession(request.app.state.engine) as session:
        rows = await repository.list_investigations(session, limit + 1, before)
    page = rows[:limit]
    next_cursor = _encode_cursor(page[-1]) if len(rows) > limit else None
    return {"items": [_public(row) for row in page], "next_cursor": next_cursor}


@router.get("/investigations/{investigation_id}")
async def get_investigation(investigation_id: uuid.UUID, request: Request) -> dict[str, Any]:
    async with AsyncSession(request.app.state.engine) as session:
        row = await repository.get_investigation(session, investigation_id)
        if row is None:
            raise HTTPException(404, "unknown investigation")
        agents = await repository.agent_summaries(session, investigation_id)
        actions = await repository.list_actions(session, investigation_id)
        resumable, report = await repository.mark_state(session, investigation_id)
        mark = await repository.get_mark(session, investigation_id)
    return _public(row) | {
        "agents": agents,
        "actions": [public_action(a) for a in actions],
        "mark": mark,
        "markable": resumable and report is not None,
    }


@router.get("/investigations/{investigation_id}/report")
async def get_report(investigation_id: uuid.UUID, request: Request) -> dict[str, Any]:
    async with AsyncSession(request.app.state.engine) as session:
        row = await repository.get_investigation(session, investigation_id)
        if row is None:
            raise HTTPException(404, "unknown investigation")
        report = await repository.get_report(session, investigation_id)
    if report is None:
        if row["status"] in ("queued", "running"):
            raise HTTPException(409, "the investigation has not finished")
        raise HTTPException(404, "no report: the investigation failed")
    return report


@router.post(
    "/investigations/{investigation_id}/rerun",
    status_code=202,
    dependencies=[Depends(limit_posts)],
)
async def rerun(investigation_id: uuid.UUID, request: Request) -> dict[str, uuid.UUID]:
    async with AsyncSession(request.app.state.engine) as session, session.begin():
        try:
            alert_id, _ = await repository.load_alert(session, investigation_id)
        except LookupError:
            raise HTTPException(404, "unknown investigation") from None
        new_id = await repository.create_investigation(session, alert_id)
    request.app.state.runner.start(new_id)
    return {"alert_id": alert_id, "investigation_id": new_id}
