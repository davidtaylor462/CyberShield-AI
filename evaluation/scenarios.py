"""Load the demo scenarios and put their telemetry in the database."""

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from contracts import Alert, AssetRecord, LogEvent, Reputation, Severity, Verdict
from database import repository

DATASETS = Path(__file__).parent / "datasets"
NAMES = ("compromised_account", "legitimate_travel", "log_injection")


class Expectation(BaseModel):
    verdicts: set[Verdict]
    min_severity: Severity | None = None


class Scenario(BaseModel):
    alert: Alert
    log_events: list[LogEvent]
    assets: list[AssetRecord]
    reputations: list[Reputation]
    expect: Expectation
    fake_script: dict[str, Any] = Field(default_factory=dict)


def load(name: str) -> Scenario:
    """Load a scenario by name. Unknown names raise KeyError."""
    if name not in NAMES:
        raise KeyError(name)
    return Scenario.model_validate(json.loads((DATASETS / f"{name}.json").read_text()))


async def seed(session: AsyncSession, scenario: Scenario) -> None:
    """Upsert the scenario's telemetry and assets."""
    await repository.upsert_log_events(session, scenario.log_events)
    await repository.upsert_assets(session, scenario.assets)
