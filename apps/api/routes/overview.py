"""Figures for the overview page."""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Request
from sqlalchemy.ext.asyncio import AsyncSession

from database.overview import figures
from intelligence.pricing import cost_usd

router = APIRouter()
RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


@router.get("/overview")
async def overview(
    request: Request, range: Literal["24h", "7d", "30d", "all"] = "7d"
) -> dict[str, Any]:
    since = datetime.now(UTC) - RANGES[range] if range in RANGES else None
    async with AsyncSession(request.app.state.engine) as session:
        found = await figures(session, since)
    for model in found["models"]:
        model["cost_usd"] = cost_usd({model["model"]: model})
    return {"range": range, **found}
