"""Run every scenario several times and report how well the agents did.

`python -m evaluation.run --runs 3` calls the Claude API and costs money; it asks first.
`--model NAME` sets every agent's model; given twice, the two are compared.
`--publish` also writes docs/benchmarks.md. `--scenario NAME` runs one scenario.
`--fake` uses the scripted answers: it checks the pipeline, not the agents.
"""

import argparse
import asyncio
import json
import os
import secrets
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from agents.common.anthropic_client import EFFORT, AnthropicModelClient, model_for
from agents.common.client import ModelClient
from agents.common.fake_client import FakeModelClient
from agents.common.tools import McpToolClient
from apps.api.settings import Settings
from database import repository
from database.session import make_engine
from evaluation import scenarios
from evaluation.evaluators.checks import check
from evaluation.measures import Run, Summary, kind_of, summarise
from intelligence.memory import embed
from intelligence.pricing import cost_usd
from intelligence.report import Report
from observability import tracing
from orchestration.checkpoints import checkpointer
from orchestration.graph import Deps, build_graph
from orchestration.memory import DatabaseMemoryStore
from orchestration.response import DatabaseActionStore
from orchestration.runner import Runner, recorder

RESULTS = Path(__file__).parent / "results"
PUBLISHED = Path(__file__).resolve().parent.parent / "docs" / "benchmarks.md"
SMALL = "Small sample: read these as counts, not rates."
HEADER = (
    "| scenario | run | status | verdict | risk | result | seconds | input | output | cost USD |\n"
    "|---|---|---|---|---|---|---|---|---|---|"
)


@contextmanager
def using(model: str | None) -> Iterator[None]:
    """Give every agent `model` for a while; None leaves the configuration alone."""
    names = [f"AGENT_MODEL_{agent.upper()}" for agent in EFFORT] if model else []
    before = {name: os.environ.get(name) for name in names}
    os.environ.update({name: model or "" for name in names})
    try:
        yield
    finally:
        for name, value in before.items():
            if value is None:
                del os.environ[name]
            else:
                os.environ[name] = value


def configured_model() -> str:
    """The one model every agent is set to use, or "mixed"."""
    names = {model_for(agent) for agent in EFFORT}
    return names.pop() if len(names) == 1 else "mixed"


def confirm(count: int, models: Sequence[str]) -> bool:
    question = (
        f"About to run {count} investigations on {' and '.join(models)}. "
        "This calls the Claude API and costs money. Type yes to start: "
    )
    try:
        return input(question).strip().lower() == "yes"
    except EOFError:
        return False


async def evaluate(
    runs: int,
    fake: bool,
    names: tuple[str, ...] = scenarios.NAMES,
    models: tuple[str, ...] = (),
    publish: bool = False,
) -> bool:
    settings = Settings()  # type: ignore[call-arg]
    model: ModelClient = FakeModelClient.from_scenarios() if fake else AnthropicModelClient()
    engine = make_engine(settings.database_url)
    stop_tracing = None
    if settings.trace_endpoint:
        stop_tracing = tracing.configure(
            endpoint=settings.trace_endpoint,
            headers=settings.trace_headers.get_secret_value(),
            content=settings.trace_content,
        )
    results: list[tuple[str, list[Run]]] = []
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
            for model_name in models or (None,):
                label = "simulated" if fake else model_name or configured_model()
                done: list[Run] = []
                results.append((label, done))
                print(f"\n{label}\n{HEADER}", flush=True)
                with using(model_name):
                    for name in names:
                        for number in range(1, runs + 1):
                            done.append(await _one(engine, runner, memory, name, number, fake))
                            print(_row(done[-1]), flush=True)
    finally:
        await engine.dispose()
        if stop_tracing:
            stop_tracing()

    every = [run for _, done in results for run in done]
    passed = sum(run.passed for run in every)
    mode = "simulated (scripted answers)" if fake else "real model"
    summary = f"{passed}/{len(every)} passed, {mode}"
    path = _write(results, summary, runs, names, fake)
    print(f"{summary}. Written to {path}")
    if publish:
        _publish(results, runs, names)
        print(f"Published to {PUBLISHED}")
    return passed == len(every)


def _write(
    results: list[tuple[str, list[Run]]],
    summary: str,
    runs: int,
    names: tuple[str, ...],
    simulated: bool,
) -> Path:
    """The readable table, and the same figures as JSON beside it."""
    RESULTS.mkdir(exist_ok=True)
    now = datetime.now(UTC)
    path = RESULTS / f"{now:%Y%m%dT%H%M%SZ}.md"
    parts = [f"# Evaluation: {summary}"]
    for label, done in results:
        parts.append(f"## {label}\n\n" + "\n".join([HEADER, *map(_row, done)]))
    parts.append(f"## Summary\n\n{_comparison(results)}\n\n{SMALL}")
    path.write_text("\n\n".join(parts) + "\n")
    saved = {
        "generated_at": now.isoformat(),
        "simulated": simulated,
        "runs_per_scenario": runs,
        "scenarios": list(names),
        "models": [
            {
                "model": label,
                "summary": asdict(summarise(done)),
                "runs": [asdict(run) for run in done],
            }
            for label, done in results
        ],
    }
    path.with_suffix(".json").write_text(json.dumps(saved, indent=2) + "\n")
    return path


def _publish(results: list[tuple[str, list[Run]]], runs: int, names: tuple[str, ...]) -> None:
    if any(run.simulated for _, done in results for run in done):
        raise ValueError("scripted answers are not a measure of quality; not published")
    scenarios_run = f"{len(names)} scenario{'s' if len(names) != 1 else ''}"
    each = f"{runs} run{'s' if runs != 1 else ''} each"
    PUBLISHED.write_text(
        "# Benchmarks\n\n"
        f"Measured {datetime.now(UTC):%Y-%m-%d} with `make benchmark`: "
        f"{scenarios_run}, {each}. A missed attack is one judged benign or inconclusive; "
        "a false alarm is a harmless case judged malicious or suspicious. A failed run "
        "made no judgement and counts as neither.\n\n"
        f"{_comparison(results)}\n\n{SMALL}\n"
    )


def _comparison(results: list[tuple[str, list[Run]]]) -> str:
    found = [summarise(done) for _, done in results]
    lines: list[tuple[str, list[str]]] = [
        ("Models that answered", [", ".join(s.answered) or "none" for s in found]),
        ("Missed attacks", [f"{s.missed} of {s.attacks}" for s in found]),
        ("False alarms", [f"{s.false_alarms} of {s.harmless}" for s in found]),
        ("Failed runs", [f"{s.failed} of {s.total}" for s in found]),
        ("Passed every check", [f"{s.passed} of {s.total}" for s in found]),
        ("Median seconds", [f"{s.median_seconds:.1f}" for s in found]),
        ("Median cost per investigation (USD)", [_usd(s.median_cost) for s in found]),
        ("Total cost (USD)", [_usd(s.total_cost) for s in found]),
        ("Verdict differed between runs", [_unstable(s) for s in found]),
    ]
    header = ["| |" + "".join(f" {label} |" for label, _ in results)]
    header.append("|---|" + "---|" * len(results))
    return "\n".join(header + [f"| {name} | {' | '.join(cells)} |" for name, cells in lines])


def _usd(value: float | None) -> str:
    return "unknown" if value is None else f"{value:.3f}"


def _unstable(summary: Summary) -> str:
    return ", ".join(summary.unstable) or "none"


def _row(run: Run) -> str:
    result = "pass" if run.passed else "FAIL: " + "; ".join(run.failures)
    return (
        f"| {run.scenario} | {run.number} | {run.status} | {run.verdict or '-'} "
        f"| {run.severity or '-'} | {result} | {run.seconds:.1f} | {run.input_tokens} "
        f"| {run.output_tokens} | {_usd(run.cost_usd)} |"
    )


async def _one(
    engine: AsyncEngine,
    runner: Runner,
    memory: DatabaseMemoryStore,
    name: str,
    number: int,
    simulated: bool = True,
) -> Run:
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
        # From the stored calls, so a run that failed still shows what it cost.
        used = await repository.usage_by_model(session, investigation_id)
    assert row is not None
    by_model = {entry["model"]: entry for entry in used if entry["model"] != "none"}
    report = None if content is None else Report.model_validate(content)
    if report is None:
        failures = [f"{row['status']}: {row['error']}"]
    else:
        failures = check(report, scenario.expect, actions)
        # Evaluation approves nothing, so an attack is left waiting for decisions.
        waiting = "awaiting_approval" if scenario.expect.recommended else "completed"
        if row["status"] != waiting:
            failures.append(f"status {row['status']}: {row['error']}")
        elif row["error"]:
            # A run with a failed agent still pauses for approval, so status alone hides it.
            failures.append(f"errors: {row['error']}")
    errored = {error.agent for error in report.errors} if report else set()
    return Run(
        scenario=name,
        kind=kind_of(scenario.expect.verdicts),
        number=number,
        status=row["status"],
        verdict=report.verdict if report else None,
        severity=report.risk.severity if report else None,
        failed=report is None or bool(errored & {"log_analysis", "correlation"}),
        failures=tuple(failures),
        seconds=seconds,
        input_tokens=sum(entry["input_tokens"] for entry in by_model.values()),
        output_tokens=sum(entry["output_tokens"] for entry in by_model.values()),
        cost_usd=cost_usd(by_model),
        simulated=any(model == "simulated" for model in by_model),
        models=tuple(sorted(by_model)),
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--fake", action="store_true")
    parser.add_argument("--scenario", choices=scenarios.NAMES, help="run only this one")
    parser.add_argument("--model", action="append", default=[], help="repeat to compare")
    parser.add_argument("--publish", action="store_true", help="write docs/benchmarks.md")
    parser.add_argument("--yes", action="store_true", help="do not ask before spending money")
    args = parser.parse_args(argv)
    if args.fake and (args.publish or args.model):
        parser.error("--fake uses scripted answers: there is no model to choose or publish")
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    names = (args.scenario,) if args.scenario else scenarios.NAMES
    models = tuple(args.model)
    if not (args.fake or args.yes):
        count = args.runs * len(names) * max(1, len(models))
        if not confirm(count, models or [configured_model()]):
            print("Nothing was run.")
            sys.exit(1)
    passed = asyncio.run(evaluate(args.runs, args.fake, names, models, args.publish))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
