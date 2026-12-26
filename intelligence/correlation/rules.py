"""Checks applied by code to what the models concluded."""

from contracts import CorrelationFinding, CorrelationOutput, Evidence, Finding
from intelligence.attack.catalogue import load


def check_techniques(
    findings: list[CorrelationFinding], evidence: dict[str, Evidence]
) -> tuple[list[CorrelationFinding], int]:
    """Keep listed techniques, and only on findings that cite a log event.

    Returns the findings and how many labels were removed.
    """
    checked, removed = [], 0
    for finding in findings:
        logged = any(evidence[i].kind == "log_event" for i in finding.evidence_ids)
        claimed = list(dict.fromkeys(finding.technique_ids))
        kept = [i for i in claimed if logged and i in load()]
        removed += len(claimed) - len(kept)
        checked.append(finding.model_copy(update={"technique_ids": kept}))
    return checked, removed


def clean_findings[F: Finding](findings: list[F], known: set[str]) -> tuple[list[F], int]:
    """Drop unknown citations; an "observed" finding with none left is only an inference.

    Returns the findings and how many citations were removed.
    """
    cleaned, removed = [], 0
    for finding in findings:
        ids = [i for i in finding.evidence_ids if i in known]
        removed += len(finding.evidence_ids) - len(ids)
        update: dict[str, object] = {"evidence_ids": ids}
        if finding.basis == "observed" and not ids:
            update |= {"basis": "inferred", "confidence": "low"}
        cleaned.append(finding.model_copy(update=update))
    return cleaned, removed


def apply_rules(
    output: CorrelationOutput,
    evidence: list[Evidence],
    *,
    log_analysis_failed: bool,
    alert_names_entity: bool,
) -> tuple[CorrelationOutput, list[str]]:
    """Return the corrected conclusion and a note for every change to it."""
    by_id = {item.id: item for item in evidence}
    notes: list[str] = []
    findings, removed = clean_findings(output.findings, set(by_id))
    timeline = [i for i in output.timeline_event_ids if i in by_id]
    removed += len(output.timeline_event_ids) - len(timeline)
    if removed:
        notes.append(f"removed {removed} citation(s) of evidence that does not exist")

    findings, unlisted = check_techniques(findings, by_id)
    if unlisted:
        notes.append(
            f"removed {unlisted} technique label(s) that are not on the list or have no log "
            "evidence"
        )

    verdict = output.verdict
    categories = {
        by_id[i].category
        for finding in findings
        if finding.basis == "observed"
        for i in finding.evidence_ids
        if by_id[i].kind == "log_event"
    }
    if verdict == "malicious" and len(categories) < 2:
        verdict = "suspicious"
        notes.append(
            "malicious lowered to suspicious: observed log evidence covers fewer than two "
            "event categories"
        )
    for applies, reason in (
        (log_analysis_failed, "log analysis did not complete"),
        (not alert_names_entity, "the alert names no user, host or source address"),
    ):
        if applies and verdict != "inconclusive":
            notes.append(f"{verdict} changed to inconclusive: {reason}")
            verdict = "inconclusive"
    update = {"findings": findings, "timeline_event_ids": timeline, "verdict": verdict}
    return output.model_copy(update=update), notes
