"""Load the demo scenarios and put their telemetry in the database."""

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from contracts import ActionType, Alert, AssetRecord, LogEvent, Reputation, Severity, Verdict
from database import repository

DATASETS = Path(__file__).parent / "datasets"
NAMES = (
    "compromised_account",
    "legitimate_travel",
    "log_injection",
    "spreading_attack",
    "test_file",
)


class Expectation(BaseModel):
    verdicts: set[Verdict]
    min_severity: Severity | None = None
    recommended: set[ActionType] | None = None  # None: no action should be proposed
    affected: set[str] = Field(default_factory=set)  # targets that must be offered
    untouched: set[str] = Field(default_factory=set)  # targets that must not be offered
    techniques: set[str] = Field(default_factory=set)  # ATT&CK IDs some finding must carry


class Scenario(BaseModel):
    alert: Alert
    log_events: list[LogEvent]
    assets: list[AssetRecord]
    reputations: list[Reputation]
    unresponsive: list[str] = Field(default_factory=list)  # assets that ignore actions
    expect: Expectation
    fake_script: dict[str, Any] = Field(default_factory=dict)


def load(name: str) -> Scenario:
    """Load a scenario by name. Unknown names raise KeyError."""
    if name not in NAMES:
        raise KeyError(name)
    return Scenario.model_validate(json.loads((DATASETS / f"{name}.json").read_text()))


async def seed(session: AsyncSession, scenario: Scenario) -> None:
    """Upsert the scenario's telemetry and assets, and undo earlier actions on them."""
    await repository.upsert_log_events(session, scenario.log_events)
    await repository.upsert_assets(session, scenario.assets)
    targets = {asset.name for asset in scenario.assets}
    for event in scenario.log_events:
        source = str(event.source_ip) if event.source_ip else None
        targets |= {name for name in (event.user, event.host, source) if name}
    await repository.reset_environment(session, sorted(targets))
    await repository.set_responding(
        session, [asset.name for asset in scenario.assets], scenario.unresponsive
    )
