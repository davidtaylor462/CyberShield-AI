"""Figures across investigations. Evaluation and benchmark runs are never counted."""

from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

VERDICTS = ("malicious", "suspicious", "benign", "inconclusive", "none")
SEVERITIES = ("low", "medium", "high", "critical", "not_assessed")

WANTED = "i.resumable AND (CAST(:since AS timestamptz) IS NULL OR i.created_at >= :since)"
RUNS = f"FROM agent_runs r JOIN investigations i ON i.id = r.investigation_id WHERE {WANTED}"


async def figures(session: AsyncSession, since: datetime | None) -> dict[str, Any]:
    async def rows(sql: str) -> list[dict[str, Any]]:
        result = await session.execute(text(sql), {"since": since})
        return [dict(row) for row in result.mappings()]

    [totals] = await rows(
        "SELECT count(*) AS total, "
        "count(*) FILTER (WHERE EXISTS (SELECT 1 FROM agent_runs r "
        "WHERE r.investigation_id = i.id AND r.model = 'simulated')) AS simulated, "
        "count(*) FILTER (WHERE i.status = 'failed') AS failed, "
        "count(*) FILTER (WHERE i.status <> 'failed' AND i.error IS NOT NULL) AS with_errors "
        f"FROM investigations i WHERE {WANTED}"
    )
    # Not ranged: it has to match the approvals page, which shows every age.
    [waiting] = await rows(
        "SELECT count(*) AS waiting_approval FROM investigations "
        "WHERE resumable AND status = 'awaiting_approval'"
    )
    by_verdict = dict.fromkeys(VERDICTS, 0)
    for row in await rows(
        "SELECT coalesce(i.verdict, 'none') AS name, count(*) AS n "
        f"FROM investigations i WHERE {WANTED} GROUP BY 1"
    ):
        by_verdict[row["name"]] = row["n"]
    by_severity = dict.fromkeys(SEVERITIES, 0)
    for row in await rows(
        "SELECT coalesce(i.severity, 'not_assessed') AS name, count(*) AS n "
        f"FROM investigations i WHERE {WANTED} GROUP BY 1"
    ):
        by_severity[row["name"]] = row["n"]
    [timing] = await rows(
        "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY "
        "extract(epoch FROM p.created_at - i.created_at)) AS median "
        f"FROM reports p JOIN investigations i ON i.id = p.investigation_id WHERE {WANTED}"
    )
    # A run of model "none" failed before reaching a model: an error, but not a request.
    agents = await rows(
        "SELECT agent, sum(requests)::int AS requests, sum(errors)::int AS errors, "
        "percentile_cont(0.5) WITHIN GROUP (ORDER BY latency) AS median_ms FROM ("
        "SELECT r.agent, r.investigation_id, "
        "count(*) FILTER (WHERE r.model <> 'none') AS requests, "
        "count(*) FILTER (WHERE r.error IS NOT NULL) AS errors, "
        f"sum(r.latency_ms) AS latency, min(r.started_at) AS first {RUNS} "
        "GROUP BY r.agent, r.investigation_id) per_investigation "
        "GROUP BY agent ORDER BY avg(extract(epoch FROM first)), agent"
    )
    models = await rows(
        "SELECT r.model, count(*) AS requests, sum(r.input_tokens)::int AS input_tokens, "
        f"sum(r.output_tokens)::int AS output_tokens {RUNS} AND r.model <> 'none' "
        "GROUP BY r.model ORDER BY r.model"
    )
    median = timing["median"]
    return {
        **totals,
        **waiting,
        "by_verdict": by_verdict,
        "by_severity": by_severity,
        "median_seconds_to_report": None if median is None else float(median),
        "agents": agents,
        "models": models,
    }
