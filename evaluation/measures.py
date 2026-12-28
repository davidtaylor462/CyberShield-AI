"""What a set of runs says: missed attacks, false alarms and failures, counted apart."""

from collections.abc import Sequence
from dataclasses import dataclass
from statistics import median
from typing import Literal

from contracts import Severity, Verdict

Kind = Literal["attack", "harmless", "other"]
WRONG = {"attack": ("benign", "inconclusive"), "harmless": ("malicious", "suspicious")}


def kind_of(verdicts: set[Verdict]) -> Kind:
    """What a scenario is, from the verdicts it accepts."""
    if verdicts <= {"malicious", "suspicious"}:
        return "attack"
    return "harmless" if "benign" in verdicts else "other"


@dataclass(frozen=True)
class Run:
    scenario: str
    kind: Kind
    number: int
    status: str
    verdict: Verdict | None
    severity: Severity | None
    failed: bool  # no judgement: no report, or log analysis or correlation errored
    failures: tuple[str, ...]  # expectations not met
    seconds: float
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    simulated: bool = False
    models: tuple[str, ...] = ()  # that answered; a fallback is not the one asked for

    @property
    def passed(self) -> bool:
        return not self.failed and not self.failures


@dataclass(frozen=True)
class Summary:
    attacks: int
    missed: int
    harmless: int
    false_alarms: int
    failed: int
    passed: int
    total: int
    median_seconds: float
    median_cost: float | None
    total_cost: float | None
    unstable: tuple[str, ...]  # scenarios whose verdict differed between runs
    answered: tuple[str, ...]  # every model that served a request


def summarise(runs: Sequence[Run]) -> Summary:
    """A failed run is left out of the attack and harmless totals: it judged nothing."""
    judged = [run for run in runs if not run.failed]
    verdicts: dict[str, set[str | None]] = {}
    for run in judged:
        verdicts.setdefault(run.scenario, set()).add(run.verdict)
    costs = [run.cost_usd for run in runs if run.cost_usd is not None]
    known = len(costs) == len(runs) and bool(costs)

    def of(kind: Kind) -> list[Run]:
        return [run for run in judged if run.kind == kind]

    def wrong(kind: Kind) -> int:
        return sum(run.verdict in WRONG[kind] for run in of(kind))

    return Summary(
        attacks=len(of("attack")),
        missed=wrong("attack"),
        harmless=len(of("harmless")),
        false_alarms=wrong("harmless"),
        failed=len(runs) - len(judged),
        passed=sum(run.passed for run in runs),
        total=len(runs),
        median_seconds=median(run.seconds for run in runs) if runs else 0.0,
        median_cost=median(costs) if known else None,
        total_cost=round(sum(costs), 6) if known else None,
        unstable=tuple(sorted(name for name, seen in verdicts.items() if len(seen) > 1)),
        answered=tuple(sorted({model for run in runs for model in run.models})),
    )
