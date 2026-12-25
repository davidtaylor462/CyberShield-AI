"""Alert submission."""

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.limits import limit_posts
from contracts import Alert
from database import repository

router = APIRouter()


@router.post("/alerts", status_code=202, dependencies=[Depends(limit_posts)])
async def submit_alert(alert: Alert, request: Request, response: Response) -> dict[str, uuid.UUID]:
    """Store the alert and queue an investigation. Repeats return the existing one."""
    async with AsyncSession(request.app.state.engine) as session, session.begin():
        alert_id, investigation_id, created = await repository.create_alert(session, alert)
    if created:
        request.app.state.runner.start(investigation_id)
    else:
        response.status_code = 200
    return {"alert_id": alert_id, "investigation_id": investigation_id}
