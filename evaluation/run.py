"""Run every scenario several times and write a results table.

`python -m evaluation.run --runs 3` calls the Claude API and costs money.
`--scenario NAME` runs one scenario.
`--fake` uses the scripted answers: it checks the pipeline, not the agents.
"""

import argparse
import asyncio
import secrets
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from agents.common.anthropic_client import AnthropicModelClient
from agents.common.client import ModelClient
from agents.common.fake_client import FakeModelClient
from agents.common.tools import McpToolClient
from apps.api.settings import Settings
from database import repository
from database.session import make_engine
from evaluation import scenarios
from evaluation.evaluators.checks import check, cost_usd
from intelligence.memory import embed
from intelligence.report import Report
from orchestration.checkpoints import checkpointer
from orchestration.graph import Deps, build_graph
from orchestration.memory import DatabaseMemoryStore
from orchestration.response import DatabaseActionStore
from orchestration.runner import Runner, recorder

RESULTS = Path(__file__).parent / "results"
HEADER = (
    "| scenario | run | status | verdict | risk | result | seconds | input | output | cost USD |\n"
    "|---|---|---|---|---|---|---|---|---|---|"
)


async def evaluate(runs: int, fake: bool, names: tuple[str, ...] = scenarios.NAMES) -> bool:
    settings = Settings()  # type: ignore[call-arg]
    model: ModelClient = FakeModelClient.from_scenarios() if fake else AnthropicModelClient()
    engine = make_engine(settings.database_url)
    rows, passed, total = [HEADER], 0, 0
    try:
        async with (
            checkpointer(settings.database_url) as saver,
            McpToolClient(
                settings.tools_database_url,
                settings.responder_database_url,
                sources=settings.sources(),
            ) as tools,
        ):
            memory = DatabaseMemoryStore(
                engine,
                embed.default_embedder(settings.model_cache, settings.model_offline),
                settings.internal_domain_list(),
            )
            deps = Deps(
                model,
                tools,
                recorder(engine),
                DatabaseActionStore(engine),
                settings.internal_domain_list(),
                memory=memory,
                simulated=fake,
            )
            runner = Runner(engine, build_graph(deps, saver))
            for name in names:
                for number in range(1, runs + 1):
                    row, ok = await _one(engine, runner, memory, name, number, fake)
                    rows.append(row)
                    print(row, flush=True)
                    passed, total = passed + ok, total + 1
    finally:
        await engine.dispose()

    mode = "simulated (scripted answers)" if fake else "real model"
    summary = f"{passed}/{total} passed, {mode}"
    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}.md"
    path.write_text(f"# Evaluation: {summary}\n\n" + "\n".join(rows) + "\n")
    print(f"{summary}. Written to {path}")
    return passed == total


async def _one(
    engine: AsyncEngine,
    runner: Runner,
    memory: DatabaseMemoryStore,
    name: str,
    number: int,
    simulated: bool = True,
) -> tuple[str, bool]:
    scenario = scenarios.load(name)
    alert = scenario.alert.model_copy(
        update={"external_id": f"{scenario.alert.external_id}-eval-{secrets.token_hex(4)}"}
    )
    async with AsyncSession(engine) as session, session.begin():
        await scenarios.seed(session, scenario)
        _, investigation_id, _ = await repository.create_alert(session, alert, resumable=False)
    # Only this run can recall these: an evaluation never sees what was marked by hand.
    await scenarios.seed_memory(memory, scenario, scope=str(investigation_id), simulated=simulated)

    started = time.monotonic()
    runner.start(investigation_id)
    await runner.wait_idle()
    seconds = time.monotonic() - started

    async with AsyncSession(engine) as session:
        row = await repository.get_investigation(session, investigation_id)
        content = await repository.get_report(session, investigation_id)
        actions = await repository.list_actions(session, investigation_id)
    assert row is not None
    if content is None:
        return (
            f"| {name} | {number} | {row['status']} | - | - | FAIL: {row['error']} "
            f"| {seconds:.1f} | - | - | - |",
            False,
        )
    report = Report.model_validate(content)
    failures = check(report, scenario.expect, actions)
    # Evaluation approves nothing, so an attack is left waiting for decisions.
    waiting = "awaiting_approval" if scenario.expect.recommended else "completed"
    if row["status"] != waiting:
        failures.append(f"status {row['status']}: {row['error']}")
    elif row["error"]:
        # A run with a failed agent still pauses for approval, so status alone hides it.
        failures.append(f"errors: {row['error']}")
    cost = cost_usd(report.usage.by_model)
    result = "pass" if not failures else "FAIL: " + "; ".join(failures)
    return (
        f"| {name} | {number} | {row['status']} | {report.verdict} | {report.risk.severity} "
        f"| {result} | {seconds:.1f} | {report.usage.input_tokens} | "
        f"{report.usage.output_tokens} | {'unknown' if cost is None else f'{cost:.3f}'} |",
        not failures,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--fake", action="store_true")
    parser.add_argument("--scenario", choices=scenarios.NAMES, help="run only this one")
    args = parser.parse_args()
    names = (args.scenario,) if args.scenario else scenarios.NAMES
    sys.exit(0 if asyncio.run(evaluate(args.runs, args.fake, names)) else 1)


if __name__ == "__main__":
    main()
