"""Demo scenarios. Only mounted when DEMO_MODE is true."""

import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.limits import limit_posts
from database import repository
from evaluation import scenarios

router = APIRouter()


@router.get("/scenarios")
async def list_scenarios() -> dict[str, list[str]]:
    return {"items": list(scenarios.NAMES)}


@router.post("/scenarios/{name}", status_code=202, dependencies=[Depends(limit_posts)])
async def run_scenario(name: str, request: Request) -> dict[str, uuid.UUID]:
    """Load the scenario's telemetry and submit its alert as a new one."""
    try:
        scenario = scenarios.load(name)
    except KeyError:
        raise HTTPException(404, "unknown scenario") from None
    alert = scenario.alert.model_copy(
        update={"external_id": f"{scenario.alert.external_id}-{secrets.token_hex(4)}"}
    )
    async with AsyncSession(request.app.state.engine) as session, session.begin():
        await scenarios.seed(session, scenario)
        alert_id, investigation_id, _ = await repository.create_alert(session, alert)
    request.app.state.runner.start(investigation_id)
    return {"alert_id": alert_id, "investigation_id": investigation_id}
