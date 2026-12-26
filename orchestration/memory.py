"""Store what the owner marked, in the shape a later investigation can match."""

import logging
import uuid
from collections.abc import Iterable, Sequence

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from agents.threat_intelligence.indicators import extract_indicators
from contracts import (
    Alert,
    Evidence,
    MemoryContent,
    Outcome,
    PastAction,
    PastIncident,
)
from database import repository
from intelligence.memory.embed import Embedder
from intelligence.memory.rules import MIN_SIMILARITY, Scored, fact, incident_text, rank
from intelligence.redact import redact
from intelligence.report import Report

log = logging.getLogger(__name__)


class NotMarkable(Exception):
    """This investigation takes no mark."""


def facts_of(
    alert: Alert,
    events: Sequence[Evidence],
    techniques: Iterable[str],
    internal_domains: Sequence[str],
) -> list[str]:
    """What an incident involved: people, machines, addresses, domains, hashes, techniques."""
    facts = [
        fact("user", alert.user or ""),
        fact("host", alert.host or ""),
        fact("ip", str(alert.source_ip or "")),
    ]
    for event in events:
        for kind, field in (("user", "user"), ("host", "host"), ("ip", "source_ip")):
            facts.append(fact(kind, str(event.data.get(field) or "")))
    facts += [
        fact(indicator.kind, indicator.value)
        for indicator in extract_indicators(alert, internal_domains)
        if indicator.kind != "ip"  # addresses are taken from the alert and its events
    ]
    facts += [fact("technique", name) for name in techniques]
    return list(dict.fromkeys(item for item in facts if not item.endswith(":")))


def messages(events: Sequence[Evidence]) -> list[str]:
    ordered = sorted(events, key=lambda e: (e.observed_at is None, e.observed_at))
    return [event.summary for event in ordered]


def content_from_report(report: Report, internal_domains: Sequence[str]) -> MemoryContent:
    alert = Alert.model_validate(next(e.data for e in report.evidence if e.kind == "alert"))
    # Reports written before this milestone carry no marked events; the timeline stands in.
    wanted = set(report.suspicious_event_ids or [entry.id for entry in report.timeline])
    events = [e for e in report.evidence if e.id in wanted and e.kind == "log_event"]
    techniques = [t.id for finding in report.findings for t in finding.techniques]
    return MemoryContent(
        rule_name=alert.rule_name,
        verdict=report.verdict,
        summary=report.summary,
        findings=[finding.statement for finding in report.findings],
        facts=facts_of(alert, events, techniques, internal_domains),
        text=incident_text(alert.rule_name, alert.description, messages(events)),
    )


class DatabaseMemoryStore:
    def __init__(
        self, engine: AsyncEngine, embedder: Embedder, internal_domains: tuple[str, ...] = ()
    ) -> None:
        self._engine = engine
        self._embedder = embedder
        self._internal = internal_domains

    async def _embed(self, text: str) -> tuple[list[float] | None, str | None]:
        """The vector, or why there is none. Shared facts still match without it."""
        try:
            return await self._embedder.embed(text), None
        except Exception as error:
            problem = redact(f"similar wording was not checked: {type(error).__name__}: {error}")
            log.warning(problem)
            return None, problem[:500]

    async def mark(self, investigation_id: uuid.UUID, outcome: Outcome, note: str | None) -> None:
        """Raises LookupError for an unknown investigation and NotMarkable."""
        async with AsyncSession(self._engine) as session:
            resumable, stored = await repository.mark_state(session, investigation_id)
        if not resumable:
            raise NotMarkable("evaluation runs cannot be marked")
        if stored is None:
            raise NotMarkable("there is no report to mark yet")
        report = Report.model_validate(stored)
        content = content_from_report(report, self._internal)
        await self.add(
            scope="live",
            simulated=report.simulated,
            outcome=outcome,
            note=note,
            content=content,
            investigation_id=investigation_id,
        )

    async def add(
        self,
        *,
        scope: str,
        simulated: bool,
        outcome: Outcome,
        note: str | None,
        content: MemoryContent,
        investigation_id: uuid.UUID | None = None,
    ) -> None:
        vector, _ = await self._embed(content.text)
        async with AsyncSession(self._engine) as session, session.begin():
            await repository.save_memory(
                session,
                investigation_id=investigation_id,
                scope=scope,
                simulated=simulated,
                outcome=outcome,
                note=note,
                facts=content.facts,
                content=content.model_dump(mode="json"),
                embedding=vector,
            )
            if investigation_id:
                await repository.audit(
                    session,
                    "investigation.marked",
                    "investigation",
                    str(investigation_id),
                    {"outcome": outcome},
                )

    async def find(
        self, investigation_id: uuid.UUID, simulated: bool, facts: list[str], text: str
    ) -> tuple[list[PastIncident], str | None]:
        """The marked incidents that resemble this one, and any problem worth reporting."""
        async with AsyncSession(self._engine) as session:
            comparable = await repository.has_embeddings(session, investigation_id, simulated)
        # With nothing to compare against, the model is not needed and cannot fail the run.
        vector, problem = await self._embed(text) if comparable else (None, None)
        async with AsyncSession(self._engine) as session:
            rows = await repository.find_memories(
                session, investigation_id, simulated, facts, vector, MIN_SIMILARITY
            )
            actions = await repository.actions_of(
                session, [r["investigation_id"] for r in rows if r["investigation_id"]]
            )
        scored = []
        for row in rows:
            content = MemoryContent.model_validate(row["content"])
            source = row["investigation_id"]
            incident = PastIncident(
                investigation_id=str(source) if source else None,
                outcome=row["outcome"],
                note=row["note"],
                marked_at=row["marked_at"],
                reasons=[],
                actions=[
                    PastAction.model_validate(a) for a in actions if a["investigation_id"] == source
                ],
                **content.model_dump(exclude={"facts", "text"}),
            )
            scored.append(Scored(incident, set(row["facts"]), row["similarity"]))
        return rank(scored, set(facts)), problem

    async def unmark(self, investigation_id: uuid.UUID) -> None:
        async with AsyncSession(self._engine) as session, session.begin():
            await repository.mark_state(session, investigation_id)  # 404 for an unknown one
            if await repository.delete_memory(session, investigation_id):
                await repository.audit(
                    session, "investigation.unmarked", "investigation", str(investigation_id)
                )
