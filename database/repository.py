"""All SQL used by the API and the investigation runner."""

import json
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from contracts import Alert, AssetRecord, LogEvent


async def audit(
    session: AsyncSession,
    action: str,
    object_type: str,
    object_id: str,
    detail: dict[str, Any] | None = None,
    actor: str = "api",
) -> None:
    await session.execute(
        text(
            "INSERT INTO audit_log (actor, action, object_type, object_id, detail) "
            "VALUES (:actor, :action, :type, :id, CAST(:detail AS jsonb))"
        ),
        {
            "actor": actor,
            "action": action,
            "type": object_type,
            "id": object_id,
            "detail": json.dumps(detail or {}),
        },
    )


async def create_investigation(
    session: AsyncSession, alert_id: uuid.UUID, resumable: bool = True
) -> uuid.UUID:
    investigation_id = uuid.uuid4()
    await session.execute(
        text(
            "INSERT INTO investigations (id, alert_id, resumable) VALUES (:id, :alert, :resumable)"
        ),
        {"id": investigation_id, "alert": alert_id, "resumable": resumable},
    )
    await audit(session, "investigation.created", "investigation", str(investigation_id))
    return investigation_id


async def create_alert(
    session: AsyncSession, alert: Alert, resumable: bool = True
) -> tuple[uuid.UUID, uuid.UUID, bool]:
    """Store an alert once. Return (alert id, investigation id, created)."""
    alert_id = uuid.uuid4()
    inserted = await session.execute(
        text(
            "INSERT INTO alerts (id, source, external_id, severity, occurred_at, payload) "
            "VALUES (:id, :source, :external_id, :severity, :occurred_at, "
            "CAST(:payload AS jsonb)) ON CONFLICT (source, external_id) DO NOTHING RETURNING id"
        ),
        {
            "id": alert_id,
            "source": alert.source,
            "external_id": alert.external_id,
            "severity": alert.severity,
            "occurred_at": alert.occurred_at,
            "payload": alert.model_dump_json(),
        },
    )
    if inserted.first():
        return alert_id, await create_investigation(session, alert_id, resumable), True
    existing = (
        await session.execute(
            text(
                "SELECT a.id, i.id FROM alerts a JOIN investigations i ON i.alert_id = a.id "
                "WHERE a.source = :source AND a.external_id = :external_id "
                "ORDER BY i.created_at DESC LIMIT 1"
            ),
            {"source": alert.source, "external_id": alert.external_id},
        )
    ).one()
    return existing[0], existing[1], False


async def upsert_log_events(session: AsyncSession, events: list[LogEvent]) -> None:
    for event in events:
        await session.execute(
            text(
                "INSERT INTO log_events "
                "(id, occurred_at, category, user_name, host, source_ip, message, data) "
                "VALUES (:id, :occurred_at, :category, :user, :host, :ip, :message, "
                "CAST(:data AS jsonb)) ON CONFLICT (id) DO UPDATE SET "
                "occurred_at = EXCLUDED.occurred_at, category = EXCLUDED.category, "
                "user_name = EXCLUDED.user_name, host = EXCLUDED.host, "
                "source_ip = EXCLUDED.source_ip, message = EXCLUDED.message, "
                "data = EXCLUDED.data"
            ),
            {
                "id": event.id,
                "occurred_at": event.occurred_at,
                "category": event.category,
                "user": event.user,
                "host": event.host,
                "ip": str(event.source_ip) if event.source_ip else None,
                "message": event.message,
                "data": json.dumps(event.data),
            },
        )


async def upsert_assets(session: AsyncSession, assets: list[AssetRecord]) -> None:
    for asset in assets:
        await session.execute(
            text(
                "INSERT INTO assets (name, type, owner, criticality, privilege) "
                "VALUES (:name, :type, :owner, :criticality, :privilege) "
                "ON CONFLICT (name) DO UPDATE SET type = EXCLUDED.type, owner = EXCLUDED.owner, "
                "criticality = EXCLUDED.criticality, privilege = EXCLUDED.privilege"
            ),
            asset.model_dump(),
        )


async def load_alert(session: AsyncSession, investigation_id: uuid.UUID) -> tuple[uuid.UUID, Alert]:
    """Return (alert id, alert). Raises LookupError for an unknown investigation."""
    row = (
        await session.execute(
            text(
                "SELECT a.id, a.payload FROM alerts a JOIN investigations i ON i.alert_id = a.id "
                "WHERE i.id = :id"
            ),
            {"id": investigation_id},
        )
    ).first()
    if row is None:
        raise LookupError(investigation_id)
    return row[0], Alert.model_validate(row[1])


async def start_investigation(session: AsyncSession, investigation_id: uuid.UUID) -> Alert:
    await session.execute(
        text("UPDATE investigations SET status = 'running' WHERE id = :id"),
        {"id": investigation_id},
    )
    await audit(
        session, "investigation.started", "investigation", str(investigation_id), actor="runner"
    )
    return (await load_alert(session, investigation_id))[1]


async def finish_investigation(
    session: AsyncSession, investigation_id: uuid.UUID, status: str, error: str | None
) -> None:
    await session.execute(
        text(
            "UPDATE investigations SET status = :status, error = :error, finished_at = now() "
            "WHERE id = :id"
        ),
        {"id": investigation_id, "status": status, "error": error},
    )
    await audit(
        session,
        "investigation.finished",
        "investigation",
        str(investigation_id),
        {"status": status},
        actor="runner",
    )


async def unfinished_investigations(session: AsyncSession) -> list[uuid.UUID]:
    result = await session.execute(
        text(
            "SELECT id FROM investigations WHERE status IN ('queued', 'running') "
            "AND resumable ORDER BY created_at"
        )
    )
    return list(result.scalars())


async def record_runs(
    session: AsyncSession, investigation_id: str, calls: list[dict[str, Any]]
) -> None:
    for call in calls:
        await session.execute(
            text(
                "INSERT INTO agent_runs (id, investigation_id, agent, model, input_tokens, "
                "output_tokens, latency_ms, stop_reason, error, started_at) VALUES (:id, "
                ":investigation_id, :agent, :model, :input_tokens, :output_tokens, :latency_ms, "
                ":stop_reason, :error, clock_timestamp())"
            ),
            call | {"id": uuid.uuid4(), "investigation_id": uuid.UUID(investigation_id)},
        )


INVESTIGATION_COLUMNS = (
    "SELECT i.id, i.status, i.verdict, i.confidence, i.risk_score, i.severity, i.error, "
    "i.created_at, i.finished_at, a.payload AS alert, "
    "EXISTS (SELECT 1 FROM agent_runs r WHERE r.investigation_id = i.id "
    "AND r.model = 'simulated') AS simulated "
    "FROM investigations i JOIN alerts a ON a.id = i.alert_id "
)


async def list_investigations(
    session: AsyncSession, limit: int, before: tuple[datetime, uuid.UUID] | None
) -> list[dict[str, Any]]:
    where = ""
    params: dict[str, Any] = {"limit": limit}
    if before:
        where = "WHERE (i.created_at, i.id) < (:at, :id) "
        params |= {"at": before[0], "id": before[1]}
    result = await session.execute(
        text(INVESTIGATION_COLUMNS + where + "ORDER BY i.created_at DESC, i.id DESC LIMIT :limit"),
        params,
    )
    return [dict(row) for row in result.mappings()]


async def get_investigation(
    session: AsyncSession, investigation_id: uuid.UUID
) -> dict[str, Any] | None:
    result = await session.execute(
        text(INVESTIGATION_COLUMNS + "WHERE i.id = :id"), {"id": investigation_id}
    )
    row = result.mappings().first()
    return dict(row) if row else None


async def agent_summaries(
    session: AsyncSession, investigation_id: uuid.UUID
) -> list[dict[str, Any]]:
    result = await session.execute(
        text(
            "SELECT agent, count(*) AS calls, sum(input_tokens) AS input_tokens, "
            "sum(output_tokens) AS output_tokens, sum(latency_ms) AS latency_ms, "
            "max(error) AS error, bool_or(model = 'simulated') AS simulated "
            "FROM agent_runs WHERE investigation_id = :id GROUP BY agent ORDER BY min(started_at)"
        ),
        {"id": investigation_id},
    )
    return [dict(row) for row in result.mappings()]


async def usage_by_model(
    session: AsyncSession, investigation_id: uuid.UUID
) -> list[dict[str, Any]]:
    result = await session.execute(
        text(
            "SELECT model, count(*) AS calls, sum(input_tokens) AS input_tokens, "
            "sum(output_tokens) AS output_tokens, sum(latency_ms) AS latency_ms "
            "FROM agent_runs WHERE investigation_id = :id GROUP BY model"
        ),
        {"id": investigation_id},
    )
    return [dict(row) for row in result.mappings()]


async def save_report(
    session: AsyncSession, investigation_id: uuid.UUID, report: dict[str, Any]
) -> None:
    """Store the report, its evidence and findings. Safe to repeat after a restart."""
    for item in report["evidence"]:
        await session.execute(
            text(
                "INSERT INTO evidence (investigation_id, id, kind, category, observed_at, "
                "summary, data) VALUES (:investigation_id, :id, :kind, :category, :observed_at, "
                ":summary, CAST(:data AS jsonb)) ON CONFLICT DO NOTHING"
            ),
            item
            | {
                "investigation_id": investigation_id,
                "observed_at": datetime.fromisoformat(item["observed_at"])
                if item["observed_at"]
                else None,
                "data": json.dumps(item["data"]),
            },
        )
    await session.execute(
        text("DELETE FROM findings WHERE investigation_id = :id"), {"id": investigation_id}
    )
    for finding in report["findings"]:
        await session.execute(
            text(
                "INSERT INTO findings (id, investigation_id, agent, statement, basis, "
                "confidence, evidence_ids) VALUES (:id, :investigation_id, :agent, :statement, "
                ":basis, :confidence, :evidence_ids)"
            ),
            finding | {"id": uuid.uuid4(), "investigation_id": investigation_id},
        )
    await session.execute(
        text(
            "INSERT INTO reports (investigation_id, content) VALUES (:id, CAST(:content AS jsonb)) "
            "ON CONFLICT (investigation_id) DO UPDATE SET content = EXCLUDED.content"
        ),
        {"id": investigation_id, "content": json.dumps(report)},
    )
    await session.execute(
        text(
            "UPDATE investigations SET verdict = :verdict, confidence = :confidence, "
            "risk_score = :score, severity = :severity WHERE id = :id"
        ),
        {
            "id": investigation_id,
            "verdict": report["verdict"],
            "confidence": report["confidence"],
            "score": report["risk"]["score"],
            "severity": report["risk"]["severity"],
        },
    )


async def get_report(session: AsyncSession, investigation_id: uuid.UUID) -> dict[str, Any] | None:
    result = await session.execute(
        text("SELECT content FROM reports WHERE investigation_id = :id"), {"id": investigation_id}
    )
    return result.scalar()
