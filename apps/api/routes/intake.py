"""What has arrived from Wazuh and what is waiting."""

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()


@router.get("/intake")
async def intake_status(request: Request) -> dict[str, Any]:
    intake, source = request.app.state.intake, request.app.state.message_source
    if intake is None:
        return {"enabled": False}
    counts = await intake.status()
    full = (
        counts["started_hour"] >= counts["per_hour"] or counts["started_day"] >= counts["per_day"]
    )
    return {
        "enabled": True,
        "connected": await source.healthy(),
        "limited": counts["waiting"] > 0 and full,
        **counts,
    }
