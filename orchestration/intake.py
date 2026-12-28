"""Store what Wazuh sends and decide which alerts earn an investigation."""

import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from contracts import Alert
from database import repository
from intelligence.intake.mapping import Unreadable, read
from intelligence.intake.rules import Group, Limits, decide, group_key

log = logging.getLogger(__name__)


def _now() -> datetime:
    return datetime.now(UTC)


class Intake:
    def __init__(
        self, engine: AsyncEngine, limits: Limits, clock: Callable[[], datetime] = _now
    ) -> None:
        self._engine = engine
        self._limits = limits
        self._clock = clock

    async def accept(self, message: bytes) -> None:
        """One transaction per message. Database errors reach the caller, which retries."""
        try:
            record = read(message, trigger_level=self._limits.trigger_level)
        except Unreadable as error:
            log.warning("skipped an unreadable Wazuh message (%s)", error)
            async with AsyncSession(self._engine) as session, session.begin():
                await repository.count(session, "received")
                await repository.count(session, "unreadable")
            return
        async with AsyncSession(self._engine) as session, session.begin():
            await repository.count(session, "received")
            seen = await repository.event_known(session, record.event.id)
            await repository.upsert_log_events(session, [record.event])
            # A redelivered message was offered already: a replay must not cost anything.
            if record.alert is not None and not seen:
                await self._offer(session, record.alert, record.level)

    async def _offer(self, session: AsyncSession, alert: Alert, level: int) -> None:
        if await repository.alert_known(session, alert.source, alert.external_id):
            return  # redelivered: it was investigated already
        source = str(alert.source_ip) if alert.source_ip else None
        key = group_key(alert.user, source, alert.host)
        row = await repository.newest_group(session, key)
        group = (
            Group(row["status"], row["level"], row["started_at"], row["escalation"])
            if row
            else None
        )
        now = self._clock()
        match decide(group, level, now, self._limits):
            case "new":
                await repository.add_group(session, key, level, alert, now, False)
            case "escalate":
                await repository.add_group(session, key, level, alert, now, True)
            case "replace":
                assert row is not None
                await repository.replace_alert(session, row["id"], level, alert)

    async def start_due(self) -> list[uuid.UUID]:
        """Create investigations for settled groups within the limits. The caller starts them."""
        now, limits = self._clock(), self._limits
        created_ids: list[uuid.UUID] = []
        async with AsyncSession(self._engine) as session, session.begin():
            expired = await repository.expire_groups(session, now - limits.expire)
            if expired:
                await repository.count(session, "expired", expired)
                log.warning("%d waiting alert group(s) expired without being investigated", expired)
            hour = await repository.started_since(session, now - timedelta(hours=1))
            day = await repository.started_since(session, now - timedelta(days=1))
            free = max(0, min(limits.per_hour - hour, limits.per_day - day))
            for group in await repository.due_groups(session, now - limits.settle, free):
                _, investigation_id, created = await repository.create_alert(
                    session, Alert.model_validate(group["alert"])
                )
                await repository.mark_started(session, group["id"], investigation_id, now)
                if created:
                    created_ids.append(investigation_id)
        return created_ids

    async def prune(self) -> int:
        async with AsyncSession(self._engine) as session, session.begin():
            return await repository.prune_wazuh_events(session, self._clock() - self._limits.keep)

    async def status(self) -> dict[str, int]:
        now = self._clock()
        async with AsyncSession(self._engine) as session:
            counts = await repository.intake_counts(session)
            hour = await repository.started_since(session, now - timedelta(hours=1))
            day = await repository.started_since(session, now - timedelta(days=1))
        return {
            "received": counts.get("received", 0),
            "unreadable": counts.get("unreadable", 0),
            "expired": counts.get("expired", 0),
            "waiting": counts["waiting"],
            "started_hour": hour,
            "per_hour": self._limits.per_hour,
            "started_day": day,
            "per_day": self._limits.per_day,
        }
