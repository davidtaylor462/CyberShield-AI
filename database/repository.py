"""All SQL used by the API and the investigation runner."""

import json
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from contracts import Alert, AssetRecord, LogEvent, PlannedAction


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


async def set_responding(session: AsyncSession, names: list[str], unresponsive: list[str]) -> None:
    """In the simulation, an unresponsive asset accepts actions and ignores them."""
    await session.execute(
        text(
            "UPDATE assets SET responds = NOT (name = ANY(CAST(:unresponsive AS text[]))) "
            "WHERE name = ANY(CAST(:names AS text[]))"
        ),
        {"names": names, "unresponsive": unresponsive},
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


async def pause_investigation(
    session: AsyncSession, investigation_id: uuid.UUID, error: str | None
) -> None:
    """Wait for decisions. The investigation is not finished, so it gets no finish time."""
    await session.execute(
        text(
            "UPDATE investigations SET status = 'awaiting_approval', error = :error WHERE id = :id"
        ),
        {"id": investigation_id, "error": error},
    )
    await audit(
        session, "investigation.paused", "investigation", str(investigation_id), actor="runner"
    )


class NotOpen(Exception):
    """This action takes no decision, or already has one."""


async def save_proposals(
    session: AsyncSession, investigation_id: uuid.UUID, actions: list[PlannedAction]
) -> None:
    """Store what is on offer. Safe to repeat: the row ID follows from the candidate."""
    for action in actions:
        row_id = uuid.uuid5(investigation_id, action.id)
        inserted = await session.execute(
            text(
                "INSERT INTO response_actions (id, investigation_id, candidate_id, position, "
                "action, target_type, target, evidence_ids, inventory, criticality, "
                "other_events, recommended, reason) VALUES (:row_id, :investigation_id, :id, "
                ":position, :action, :target_type, :target, :evidence_ids, :inventory, "
                ":criticality, :other_events, :recommended, :reason) "
                "ON CONFLICT DO NOTHING RETURNING id"
            ),
            action.model_dump() | {"row_id": row_id, "investigation_id": investigation_id},
        )
        if inserted.first():
            detail = {"action": action.action, "target": action.target}
            await audit(session, "action.proposed", "action", str(row_id), detail, actor="runner")


ACTION_COLUMNS = (
    "SELECT r.*, i.resumable, i.status AS investigation_status, "
    "a.payload->>'rule_name' AS rule_name FROM response_actions r "
    "JOIN investigations i ON i.id = r.investigation_id JOIN alerts a ON a.id = i.alert_id "
)


async def list_actions(session: AsyncSession, investigation_id: uuid.UUID) -> list[dict[str, Any]]:
    result = await session.execute(
        text(ACTION_COLUMNS + "WHERE r.investigation_id = :id ORDER BY r.position"),
        {"id": investigation_id},
    )
    return [dict(row) for row in result.mappings()]


async def pending_approvals(session: AsyncSession) -> list[dict[str, Any]]:
    result = await session.execute(
        text(
            ACTION_COLUMNS + "WHERE r.decision IS NULL AND i.resumable "
            "AND i.status = 'awaiting_approval' "
            "ORDER BY r.created_at, r.investigation_id, r.position"
        )
    )
    return [dict(row) for row in result.mappings()]


async def decide_action(
    session: AsyncSession, action_id: uuid.UUID, decision: str, note: str | None
) -> tuple[uuid.UUID, int]:
    """Record one decision. Return (investigation id, how many are still undecided).

    Raises LookupError for an unknown action and NotOpen when it takes no decision. When
    nothing remains, the investigation is set running in the same transaction.
    """
    investigation_id = (
        await session.execute(
            text("SELECT investigation_id FROM response_actions WHERE id = :id"),
            {"id": action_id},
        )
    ).scalar()
    if investigation_id is None:
        raise LookupError(action_id)
    # The lock makes concurrent last decisions agree on which one was last.
    status, resumable = (
        await session.execute(
            text("SELECT status, resumable FROM investigations WHERE id = :id FOR UPDATE"),
            {"id": investigation_id},
        )
    ).one()
    if not resumable:
        raise NotOpen("evaluation runs take no decisions")
    updated = await session.execute(
        text(
            "UPDATE response_actions SET decision = :decision, note = :note, "
            "decided_at = now() WHERE id = :id AND decision IS NULL RETURNING id"
        ),
        {"id": action_id, "decision": decision, "note": note},
    )
    if status != "awaiting_approval" or not updated.first():
        raise NotOpen("this action is not waiting for a decision")
    await audit(session, "action.decided", "action", str(action_id), {"decision": decision})
    remaining = (
        await session.execute(
            text(
                "SELECT count(*) FROM response_actions "
                "WHERE investigation_id = :id AND decision IS NULL"
            ),
            {"id": investigation_id},
        )
    ).scalar_one()
    if not remaining:
        await session.execute(
            text("UPDATE investigations SET status = 'running' WHERE id = :id"),
            {"id": investigation_id},
        )
    return investigation_id, remaining


async def save_execution(
    session: AsyncSession, action_id: uuid.UUID, status: str, error: str | None
) -> None:
    await session.execute(
        text(
            "UPDATE response_actions SET execution_status = :status, execution_error = :error, "
            "executed_at = now() WHERE id = :id"
        ),
        {"id": action_id, "status": status, "error": error},
    )
    detail = {"status": status}
    await audit(session, "action.executed", "action", str(action_id), detail, actor="runner")


async def save_verification(session: AsyncSession, action_id: uuid.UUID, result: str) -> None:
    await session.execute(
        text(
            "UPDATE response_actions SET verification = :result, verified_at = now() WHERE id = :id"
        ),
        {"id": action_id, "result": result},
    )
    detail = {"result": result}
    await audit(session, "action.verified", "action", str(action_id), detail, actor="runner")


async def is_in_effect(session: AsyncSession, target_type: str, target: str, effect: str) -> bool:
    result = await session.execute(
        text(
            "SELECT 1 FROM environment_state WHERE target_type = :type AND target = :target "
            "AND property = :effect"
        ),
        {"type": target_type, "target": target, "effect": effect},
    )
    return result.first() is not None


async def reset_environment(session: AsyncSession, targets: list[str]) -> None:
    """Forget what was applied to these targets, so a demo scenario starts clean."""
    await session.execute(
        text("DELETE FROM environment_state WHERE target = ANY(CAST(:targets AS text[]))"),
        {"targets": targets},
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


async def mark_state(
    session: AsyncSession, investigation_id: uuid.UUID
) -> tuple[bool, dict[str, Any] | None]:
    """Return (resumable, report). Raises LookupError for an unknown investigation."""
    row = (
        await session.execute(
            text(
                "SELECT i.resumable, r.content FROM investigations i "
                "LEFT JOIN reports r ON r.investigation_id = i.id WHERE i.id = :id"
            ),
            {"id": investigation_id},
        )
    ).first()
    if row is None:
        raise LookupError(investigation_id)
    return row[0], row[1]


def _vector(values: list[float] | None) -> str | None:
    return None if values is None else "[" + ",".join(map(str, values)) + "]"


async def save_memory(
    session: AsyncSession,
    *,
    investigation_id: uuid.UUID | None,
    scope: str,
    simulated: bool,
    outcome: str,
    note: str | None,
    facts: list[str],
    content: dict[str, Any],
    embedding: list[float] | None,
) -> None:
    """One memory per investigation: marking again replaces it."""
    await session.execute(
        text(
            "INSERT INTO incident_memory (id, investigation_id, scope, simulated, outcome, "
            "note, facts, content, embedding) VALUES (:id, :investigation_id, :scope, "
            ":simulated, :outcome, :note, :facts, CAST(:content AS jsonb), "
            "CAST(:embedding AS vector)) ON CONFLICT (investigation_id) DO UPDATE SET "
            "outcome = EXCLUDED.outcome, note = EXCLUDED.note, facts = EXCLUDED.facts, "
            "content = EXCLUDED.content, marked_at = now(), "
            # The embedded text never changes, so a model that is away erases nothing.
            "embedding = COALESCE(EXCLUDED.embedding, incident_memory.embedding)"
        ),
        {
            "id": uuid.uuid4(),
            "investigation_id": investigation_id,
            "scope": scope,
            "simulated": simulated,
            "outcome": outcome,
            "note": note,
            "facts": facts,
            "content": json.dumps(content),
            "embedding": _vector(embedding),
        },
    )


async def delete_memory(session: AsyncSession, investigation_id: uuid.UUID) -> bool:
    result = await session.execute(
        text("DELETE FROM incident_memory WHERE investigation_id = :id RETURNING id"),
        {"id": investigation_id},
    )
    return result.first() is not None


async def get_mark(session: AsyncSession, investigation_id: uuid.UUID) -> dict[str, Any] | None:
    result = await session.execute(
        text("SELECT outcome, note, marked_at FROM incident_memory WHERE investigation_id = :id"),
        {"id": investigation_id},
    )
    row = result.mappings().first()
    return dict(row) if row else None


async def find_memories(
    session: AsyncSession,
    investigation_id: uuid.UUID,
    simulated: bool,
    facts: list[str],
    embedding: list[float] | None,
    min_similarity: float,
) -> list[dict[str, Any]]:
    """Memories sharing a fact or worded alike. Reruns of the same alert are left out."""
    resumable, alert_id = (
        await session.execute(
            text("SELECT resumable, alert_id FROM investigations WHERE id = :id"),
            {"id": investigation_id},
        )
    ).one()
    similarity = "1 - (m.embedding <=> CAST(:embedding AS vector))"
    result = await session.execute(
        text(
            "SELECT m.investigation_id, m.outcome, m.note, m.marked_at, m.facts, m.content, "
            f"{similarity} AS similarity FROM incident_memory m "
            "LEFT JOIN investigations i ON i.id = m.investigation_id "
            "WHERE m.scope = :scope AND m.simulated = :simulated "
            "AND i.alert_id IS DISTINCT FROM :alert_id "
            f"AND (m.facts && CAST(:facts AS text[]) OR {similarity} >= :minimum)"
        ),
        {
            "scope": "live" if resumable else str(investigation_id),
            "simulated": simulated,
            "alert_id": alert_id,
            "facts": facts,
            "embedding": _vector(embedding),
            "minimum": min_similarity,
        },
    )
    return [dict(row) for row in result.mappings()]


async def actions_of(
    session: AsyncSession, investigation_ids: list[uuid.UUID]
) -> list[dict[str, Any]]:
    result = await session.execute(
        text(
            "SELECT investigation_id, action, target, decision, execution_status, verification "
            "FROM response_actions WHERE investigation_id = ANY(:ids) ORDER BY position"
        ),
        {"ids": investigation_ids},
    )
    return [dict(row) for row in result.mappings()]


async def has_embeddings(
    session: AsyncSession, investigation_id: uuid.UUID, simulated: bool
) -> bool:
    """Whether any memory this investigation may recall can be compared by wording."""
    result = await session.execute(
        text(
            "SELECT EXISTS (SELECT 1 FROM incident_memory m JOIN investigations i "
            "ON i.id = :id WHERE m.embedding IS NOT NULL AND m.simulated = :simulated "
            "AND m.scope = CASE WHEN i.resumable THEN 'live' ELSE i.id::text END)"
        ),
        {"id": investigation_id, "simulated": simulated},
    )
    return bool(result.scalar_one())


async def count(session: AsyncSession, name: str, by: int = 1) -> None:
    await session.execute(
        text(
            "INSERT INTO intake_counters (name, value) VALUES (:name, :by) ON CONFLICT (name) "
            "DO UPDATE SET value = intake_counters.value + :by"
        ),
        {"name": name, "by": by},
    )


async def event_known(session: AsyncSession, event_id: str) -> bool:
    result = await session.execute(
        text("SELECT 1 FROM log_events WHERE id = :id"), {"id": event_id}
    )
    return result.first() is not None


async def alert_known(session: AsyncSession, source: str, external_id: str) -> bool:
    result = await session.execute(
        text("SELECT 1 FROM alerts WHERE source = :source AND external_id = :external_id"),
        {"source": source, "external_id": external_id},
    )
    return result.first() is not None


async def newest_group(session: AsyncSession, key: str) -> dict[str, Any] | None:
    result = await session.execute(
        text(
            "SELECT id, level, status, started_at, escalation FROM intake_groups "
            "WHERE key = :key ORDER BY first_seen DESC, escalation DESC LIMIT 1"
        ),
        {"key": key},
    )
    row = result.mappings().first()
    return dict(row) if row else None


async def add_group(
    session: AsyncSession, key: str, level: int, alert: Alert, now: datetime, escalation: bool
) -> None:
    await session.execute(
        text(
            "INSERT INTO intake_groups (id, key, level, alert, first_seen, escalation) "
            "VALUES (:id, :key, :level, CAST(:alert AS jsonb), :now, :escalation)"
        ),
        {
            "id": uuid.uuid4(),
            "key": key,
            "level": level,
            "alert": alert.model_dump_json(),
            "now": now,
            "escalation": escalation,
        },
    )


async def replace_alert(
    session: AsyncSession, group_id: uuid.UUID, level: int, alert: Alert
) -> None:
    await session.execute(
        text(
            "UPDATE intake_groups SET level = :level, alert = CAST(:alert AS jsonb) WHERE id = :id"
        ),
        {"id": group_id, "level": level, "alert": alert.model_dump_json()},
    )


async def expire_groups(session: AsyncSession, before: datetime) -> int:
    result = await session.execute(
        text(
            "UPDATE intake_groups SET status = 'expired' "
            "WHERE status = 'waiting' AND first_seen <= :before RETURNING id"
        ),
        {"before": before},
    )
    return len(result.all())


async def started_since(session: AsyncSession, since: datetime) -> int:
    result = await session.execute(
        text("SELECT count(*) FROM intake_groups WHERE started_at > :since"), {"since": since}
    )
    return int(result.scalar_one())


async def due_groups(
    session: AsyncSession, settled_before: datetime, limit: int
) -> list[dict[str, Any]]:
    result = await session.execute(
        text(
            "SELECT id, alert FROM intake_groups WHERE status = 'waiting' "
            "AND first_seen <= :before ORDER BY level DESC, first_seen LIMIT :limit"
        ),
        {"before": settled_before, "limit": limit},
    )
    return [dict(row) for row in result.mappings()]


async def mark_started(
    session: AsyncSession, group_id: uuid.UUID, investigation_id: uuid.UUID, now: datetime
) -> None:
    await session.execute(
        text(
            "UPDATE intake_groups SET status = 'started', started_at = :now, "
            "investigation_id = :investigation WHERE id = :id"
        ),
        {"id": group_id, "investigation": investigation_id, "now": now},
    )


async def intake_counts(session: AsyncSession) -> dict[str, int]:
    result = await session.execute(text("SELECT name, value FROM intake_counters"))
    counts = {name: int(value) for name, value in result.all()}
    waiting = await session.execute(
        text("SELECT count(*) FROM intake_groups WHERE status = 'waiting'")
    )
    return counts | {"waiting": int(waiting.scalar_one())}


async def prune_wazuh_events(session: AsyncSession, before: datetime) -> int:
    result = await session.execute(
        text("DELETE FROM log_events WHERE id LIKE 'wz-%' AND occurred_at < :before RETURNING id"),
        {"before": before},
    )
    return len(result.all())


async def related_events(
    session: AsyncSession, alert: Alert, *, span: timedelta = timedelta(hours=1), limit: int = 50
) -> list[LogEvent]:
    """Wazuh events near the alert that share its address, user or host."""
    result = await session.execute(
        text(
            "SELECT id, occurred_at, category, user_name, host, source_ip, message, data "
            "FROM log_events WHERE id LIKE 'wz-%' AND occurred_at BETWEEN :start AND :end "
            "AND (source_ip = :ip OR user_name = :user OR host = :host) "
            "ORDER BY (data->>'level')::int DESC, "
            "abs(extract(epoch FROM occurred_at - CAST(:at AS timestamptz))), id LIMIT :limit"
        ),
        {
            "start": alert.occurred_at - span,
            "end": alert.occurred_at + span,
            "at": alert.occurred_at,
            "ip": str(alert.source_ip) if alert.source_ip else None,
            "user": alert.user,
            "host": alert.host,
            "limit": limit,
        },
    )
    return [LogEvent.model_validate({**row, "user": row["user_name"]}) for row in result.mappings()]
