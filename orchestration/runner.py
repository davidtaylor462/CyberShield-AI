"""Run investigations in the background, two at a time, and survive restarts."""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from typing import Any, cast

from langchain_core.runnables import RunnableConfig
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Command
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from agents.common.client import CallRecord
from database import repository
from intelligence.evidence import from_alert, from_log_event
from intelligence.intake.mapping import SOURCE
from intelligence.redact import redact
from intelligence.report import Usage, build_report
from observability import tracing
from orchestration.state import InvestigationState

MAX_CONCURRENT = 2
log = logging.getLogger(__name__)


def recorder(engine: AsyncEngine) -> Callable[[str, list[CallRecord]], Awaitable[None]]:
    """Persist each agent's model calls as soon as the agent finishes."""

    async def record_run(investigation_id: str, calls: list[CallRecord]) -> None:
        async with AsyncSession(engine) as session, session.begin():
            await repository.record_runs(session, investigation_id, [asdict(c) for c in calls])

    return record_run


class Runner:
    def __init__(self, engine: AsyncEngine, graph: CompiledStateGraph) -> None:
        self._engine = engine
        self._graph = graph
        self._slots = asyncio.Semaphore(MAX_CONCURRENT)
        self._tasks: dict[uuid.UUID, asyncio.Task[None]] = {}
        self._again: set[uuid.UUID] = set()

    def start(self, investigation_id: uuid.UUID) -> None:
        if investigation_id in self._tasks:
            # A decision can arrive while the task that paused is still ending.
            self._again.add(investigation_id)
            return
        task = asyncio.create_task(self._run(investigation_id))
        self._tasks[investigation_id] = task
        task.add_done_callback(lambda done: self._ended(investigation_id, done))

    def _ended(self, investigation_id: uuid.UUID, task: asyncio.Task[None]) -> None:
        self._tasks.pop(investigation_id, None)
        if investigation_id in self._again:
            self._again.discard(investigation_id)
            if not task.cancelled():
                self.start(investigation_id)

    async def resume_unfinished(self) -> None:
        async with AsyncSession(self._engine) as session:
            unfinished = await repository.unfinished_investigations(session)
        for investigation_id in unfinished:
            self.start(investigation_id)

    async def wait_idle(self) -> None:
        while self._tasks:
            await asyncio.gather(*list(self._tasks.values()), return_exceptions=True)
            await asyncio.sleep(0)

    async def stop(self) -> None:
        """Cancel work; rows stay `running` so the next start resumes them."""
        self._again.clear()
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(self, investigation_id: uuid.UUID) -> None:
        async with self._slots:
            try:
                session_id = {"session.id": str(investigation_id)}  # groups a resumed one
                with tracing.span("investigation", "CHAIN", session_id):
                    outcome = await self._investigate(investigation_id)
            except Exception as failure:
                log.exception("investigation %s failed", investigation_id)
                outcome = "failed", f"{type(failure).__name__}: {failure}"
            if outcome is None:
                return  # paused for decisions, and already saved as such
            status, error = outcome
            async with AsyncSession(self._engine) as session, session.begin():
                await repository.finish_investigation(
                    session, investigation_id, status, _reason(error)
                )

    async def _investigate(self, investigation_id: uuid.UUID) -> tuple[str, str | None] | None:
        """Run or continue the graph. Return (status, error), or None if it is waiting."""
        async with AsyncSession(self._engine) as session, session.begin():
            alert = await repository.start_investigation(session, investigation_id)
            related = []
            if alert.source == SOURCE:  # code attaches them; the model might not search well
                related = await repository.related_events(session, alert)
        tracing.current().set({"alert.source": alert.source})
        config: RunnableConfig = {"configurable": {"thread_id": str(investigation_id)}}
        initial: InvestigationState = {
            "investigation_id": str(investigation_id),
            "alert": alert,
            "triage": None,
            "evidence": [from_alert(alert), *map(from_log_event, related)],
            "log_analysis": None,
            "threat_intel": None,
            "hunt": None,
            "correlation": None,
            "memory": None,
            "risk": None,
            "actions": [],
            "response_note": None,
            "downgrades": [],
            "errors": [],
        }
        snapshot = await self._graph.aget_state(config)
        if "approval" not in snapshot.next:
            await self._graph.ainvoke(None if snapshot.values else initial, config)
            snapshot = await self._graph.aget_state(config)
        if "approval" in snapshot.next:
            async with AsyncSession(self._engine) as session:
                actions = await repository.list_actions(session, investigation_id)
            if not actions or any(action["decision"] is None for action in actions):
                await self._pause(investigation_id, cast(InvestigationState, snapshot.values))
                return None
            await self._graph.ainvoke(Command(resume=True), config)
            snapshot = await self._graph.aget_state(config)
        return await self._outcome(investigation_id, cast(InvestigationState, snapshot.values))

    async def _pause(self, investigation_id: uuid.UUID, state: InvestigationState) -> None:
        """Save the report and the proposals together with the waiting status."""
        async with AsyncSession(self._engine) as session, session.begin():
            await self._save_report(session, investigation_id, state)
            await repository.save_proposals(session, investigation_id, state["actions"])
            await repository.pause_investigation(
                session, investigation_id, _reason(_reasons(state))
            )

    async def _outcome(
        self, investigation_id: uuid.UUID, final: InvestigationState
    ) -> tuple[str, str | None]:
        reasons = _reasons(final)
        if final["triage"] is None:
            return "failed", reasons
        async with AsyncSession(self._engine) as session, session.begin():
            await self._save_report(session, investigation_id, final)
        return ("completed_partial" if reasons else "completed"), reasons

    async def _save_report(
        self, session: AsyncSession, investigation_id: uuid.UUID, state: InvestigationState
    ) -> None:
        """Written once: what happens after a pause is shown beside it, not inside it."""
        saved = await repository.get_report(session, investigation_id)
        if saved is not None:
            _trace_outcome(saved)
            return
        runs = await repository.usage_by_model(session, investigation_id)
        report = build_report(
            state,
            state["downgrades"],
            _usage(runs),
            simulated=any(run["model"] == "simulated" for run in runs),
        )
        content = report.model_dump(mode="json")
        _trace_outcome(content)
        await repository.save_report(session, investigation_id, content)


def _trace_outcome(report: dict[str, Any]) -> None:
    tracing.current().set({"verdict": report["verdict"], "simulated": report["simulated"]})


def _reasons(state: InvestigationState) -> str | None:
    return "; ".join(f"{e.agent}: {e.reason}" for e in state["errors"]) or None


def _reason(error: str | None) -> str | None:
    return redact(error)[:1000] if error else None


def _usage(runs: list[dict[str, Any]]) -> Usage:
    totals = ("calls", "input_tokens", "output_tokens", "latency_ms")
    return Usage(
        **{key: sum(run[key] for run in runs) for key in totals},
        by_model={
            run["model"]: {k: run[k] for k in ("input_tokens", "output_tokens")} for run in runs
        },
    )
