"""Run investigations in the background, two at a time, and survive restarts."""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from typing import Any, cast

from langchain_core.runnables import RunnableConfig
from langgraph.graph.state import CompiledStateGraph
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from agents.common.client import CallRecord
from database import repository
from intelligence.evidence import from_alert
from intelligence.redact import redact
from intelligence.report import Usage, build_report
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

    def start(self, investigation_id: uuid.UUID) -> None:
        if investigation_id in self._tasks:
            return
        task = asyncio.create_task(self._run(investigation_id))
        self._tasks[investigation_id] = task
        task.add_done_callback(lambda _: self._tasks.pop(investigation_id, None))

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
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(self, investigation_id: uuid.UUID) -> None:
        async with self._slots:
            try:
                status, error = await self._investigate(investigation_id)
            except Exception as failure:
                log.exception("investigation %s failed", investigation_id)
                status, error = "failed", f"{type(failure).__name__}: {failure}"
            async with AsyncSession(self._engine) as session, session.begin():
                await repository.finish_investigation(
                    session, investigation_id, status, redact(error)[:1000] if error else None
                )

    async def _investigate(self, investigation_id: uuid.UUID) -> tuple[str, str | None]:
        async with AsyncSession(self._engine) as session, session.begin():
            alert = await repository.start_investigation(session, investigation_id)
        config: RunnableConfig = {"configurable": {"thread_id": str(investigation_id)}}
        initial: InvestigationState = {
            "investigation_id": str(investigation_id),
            "alert": alert,
            "triage": None,
            "evidence": [from_alert(alert)],
            "log_analysis": None,
            "threat_intel": None,
            "correlation": None,
            "risk": None,
            "downgrades": [],
            "errors": [],
        }
        started = (await self._graph.aget_state(config)).values
        final = await self._graph.ainvoke(None if started else initial, config)
        return await self._outcome(investigation_id, cast(InvestigationState, final))

    async def _outcome(
        self, investigation_id: uuid.UUID, final: InvestigationState
    ) -> tuple[str, str | None]:
        reasons = "; ".join(f"{e.agent}: {e.reason}" for e in final["errors"]) or None
        if final["triage"] is None:
            return "failed", reasons
        async with AsyncSession(self._engine) as session, session.begin():
            runs = await repository.usage_by_model(session, investigation_id)
            report = build_report(
                final,
                final["downgrades"],
                _usage(runs),
                simulated=any(run["model"] == "simulated" for run in runs),
            )
            await repository.save_report(session, investigation_id, report.model_dump(mode="json"))
        return ("completed_partial" if reasons else "completed"), reasons


def _usage(runs: list[dict[str, Any]]) -> Usage:
    totals = ("calls", "input_tokens", "output_tokens", "latency_ms")
    return Usage(
        **{key: sum(run[key] for run in runs) for key in totals},
        by_model={
            run["model"]: {k: run[k] for k in ("input_tokens", "output_tokens")} for run in runs
        },
    )
