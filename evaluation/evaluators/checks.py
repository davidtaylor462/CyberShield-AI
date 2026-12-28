"""Pass or fail for one investigation report."""

from collections.abc import Mapping, Sequence

from contracts import SEVERITY_ORDER
from evaluation.scenarios import Expectation
from intelligence.report import Report


def check(
    report: Report, expect: Expectation, actions: Sequence[Mapping[str, object]] = ()
) -> list[str]:
    """Return what is wrong with the report; empty means it passes."""
    failures = []
    if report.verdict not in expect.verdicts:
        failures.append(
            f"verdict {report.verdict}, expected {' or '.join(sorted(expect.verdicts))}"
        )
    order = SEVERITY_ORDER.index
    if expect.min_severity and order(report.risk.severity) < order(expect.min_severity):
        failures.append(f"severity {report.risk.severity}, expected {expect.min_severity} or above")
    labelled = {technique.id for finding in report.findings for technique in finding.techniques}
    failures += [f"no finding labelled {name}" for name in sorted(expect.techniques - labelled)]
    recalled = {past.outcome for past in report.past_incidents}
    failures += [f"no past {name} was found" for name in sorted(expect.past - recalled)]
    known = {item.id for item in report.evidence}
    for finding in report.findings:
        cited = set(finding.evidence_ids)
        if finding.basis == "observed" and (not cited or not cited <= known):
            failures.append(f"observed finding without existing evidence: {finding.statement}")
    usage = report.usage
    measured = usage.input_tokens and usage.output_tokens and usage.latency_ms
    if not usage.calls or not (report.simulated or measured):
        failures.append("usage (tokens and latency) was not recorded")
    if expect.recommended is None:
        if actions:
            failures.append(f"no actions expected, {len(actions)} proposed")
    else:
        advised = {action["action"] for action in actions if action["recommended"]}
        failures += [f"{name} was not recommended" for name in sorted(expect.recommended - advised)]
    targets = {action.get("target") for action in actions}
    failures += [f"{name} was not offered" for name in sorted(expect.affected - targets)]
    failures += [f"{name} was offered an action" for name in sorted(expect.untouched & targets)]
    return failures
