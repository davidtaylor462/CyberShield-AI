"""The code around response actions: facts about targets, execution and verification."""

import uuid
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from agents.common.tools import ToolClient, ToolError
from contracts import EFFECTS, AgentError, AssetRecord, Candidate
from database import repository
from intelligence.redact import redact

AGENT = "response_planning"


class ActionStore(Protocol):
    async def approved(self, investigation_id: str) -> list[dict[str, Any]]: ...

    async def save_execution(
        self, action_id: uuid.UUID, status: str, error: str | None
    ) -> None: ...

    async def is_in_effect(self, target_type: str, target: str, effect: str) -> bool: ...

    async def save_verification(self, action_id: uuid.UUID, verified: bool) -> None: ...


class DatabaseActionStore:
    """Reads what was approved, and reads the environment without asking the response server."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def approved(self, investigation_id: str) -> list[dict[str, Any]]:
        async with AsyncSession(self._engine) as session:
            rows = await repository.list_actions(session, uuid.UUID(investigation_id))
        return [row for row in rows if row["decision"] == "approve"]

    async def save_execution(self, action_id: uuid.UUID, status: str, error: str | None) -> None:
        async with AsyncSession(self._engine) as session, session.begin():
            await repository.save_execution(session, action_id, status, error)

    async def is_in_effect(self, target_type: str, target: str, effect: str) -> bool:
        async with AsyncSession(self._engine) as session:
            return await repository.is_in_effect(session, target_type, target, effect)

    async def save_verification(self, action_id: uuid.UUID, verified: bool) -> None:
        async with AsyncSession(self._engine) as session, session.begin():
            result = "verified" if verified else "not_verified"
            await repository.save_verification(session, action_id, result)


async def execute_approved(tools: ToolClient, store: ActionStore, investigation_id: str) -> None:
    """One at a time. An action that already has an outcome is not run again."""
    for row in await store.approved(investigation_id):
        if row["execution_status"]:
            continue
        try:
            result = await tools.call("executor", "execute_action", {"action_id": str(row["id"])})
        except ToolError as error:
            await store.save_execution(row["id"], "failed", redact(str(error))[:500])
        else:
            await store.save_execution(row["id"], result["status"], None)


async def verify_approved(store: ActionStore, investigation_id: str) -> list[AgentError]:
    """Check the environment for each action. This shows state changed, not that it helped."""
    errors = []
    for row in await store.approved(investigation_id):
        what = f"{row['action']} on {row['target']}"
        if row["execution_status"] == "failed":
            errors.append(AgentError(agent="response", reason=f"{what} failed"))
            continue
        effect = EFFECTS[row["action"]]
        verified = await store.is_in_effect(row["target_type"], row["target"], effect)
        await store.save_verification(row["id"], verified)
        if not verified:
            errors.append(AgentError(agent="response", reason=f"{what} was not verified"))
    return errors


async def add_facts(
    tools: ToolClient, candidates: list[Candidate]
) -> tuple[list[Candidate], list[AgentError]]:
    """What the analyst should know about each target. Code looks it up, not the model."""
    described, failed = [], set()
    for candidate in candidates:
        facts: dict[str, object] = {}
        field = "source_ip" if candidate.target_type == "ip" else candidate.target_type
        try:
            found = await tools.call(
                "response", "count_events", {"field": field, "value": candidate.target}
            )
            # Every event behind the candidate is one of those counted.
            facts["other_events"] = max(found["count"] - len(candidate.evidence_ids), 0)
        except ToolError:
            failed.add(candidate.target)
        if candidate.target_type != "ip":
            try:
                record = (await tools.call("response", "get_asset", {"name": candidate.target}))[
                    "asset"
                ]
            except ToolError:
                failed.add(candidate.target)
                facts["inventory"] = "unknown"
            else:
                asset = AssetRecord.model_validate(record) if record else None
                listed = asset is not None and asset.type == candidate.target_type
                facts["inventory"] = "listed" if listed else "not_listed"
                facts["criticality"] = asset.criticality if asset and listed else None
        described.append(candidate.model_copy(update=facts))
    errors = [
        AgentError(agent=AGENT, reason=f"lookup failed for {name}") for name in sorted(failed)
    ]
    return described, errors
