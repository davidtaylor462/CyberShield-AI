from contracts import CorrelationOutput, Evidence, Finding
from intelligence.correlation.rules import apply_rules


def evidence(identifier, category, kind="log_event"):
    return Evidence(id=identifier, kind=kind, category=category, summary="s", data={})


EVIDENCE = [
    evidence("ev-auth", "authentication"),
    evidence("ev-file", "file_access"),
    evidence("ev-rep", "reputation", "reputation"),
]
SUBJECT = {"alert_names_entity": True, "log_analysis_failed": False}


def finding(*ids, basis="observed"):
    return Finding(statement="s", basis=basis, evidence_ids=list(ids), confidence="high")


def output(*findings, verdict="malicious", timeline=()):
    return CorrelationOutput(
        findings=list(findings),
        uncertainties=[],
        next_steps=[],
        verdict=verdict,
        confidence="high",
        timeline_event_ids=list(timeline),
        summary="s",
        affected_users=[],
        affected_hosts=[],
    )


def test_two_log_categories_keep_malicious():
    result, notes = apply_rules(output(finding("ev-auth"), finding("ev-file")), EVIDENCE, **SUBJECT)
    assert result.verdict == "malicious" and notes == []


def test_unknown_citation_removed_and_finding_becomes_inferred_low():
    result, notes = apply_rules(
        output(finding("ev-nope"), verdict="suspicious", timeline=["ev-nope", "ev-auth"]),
        EVIDENCE,
        **SUBJECT,
    )
    assert result.findings[0].evidence_ids == []
    assert (result.findings[0].basis, result.findings[0].confidence) == ("inferred", "low")
    assert result.timeline_event_ids == ["ev-auth"]
    assert notes


def test_malicious_with_one_log_category_becomes_suspicious():
    result, notes = apply_rules(output(finding("ev-auth")), EVIDENCE, **SUBJECT)
    assert result.verdict == "suspicious" and notes


def test_reputation_does_not_count_as_second_category():
    result, _ = apply_rules(output(finding("ev-auth", "ev-rep")), EVIDENCE, **SUBJECT)
    assert result.verdict == "suspicious"


def test_inferred_findings_do_not_count():
    result, _ = apply_rules(
        output(finding("ev-auth"), finding("ev-file", basis="inferred")), EVIDENCE, **SUBJECT
    )
    assert result.verdict == "suspicious"


def test_log_failure_forces_inconclusive():
    result, notes = apply_rules(
        output(finding("ev-auth"), finding("ev-file")),
        EVIDENCE,
        alert_names_entity=True,
        log_analysis_failed=True,
    )
    assert result.verdict == "inconclusive" and notes


def test_alert_without_entities_forces_inconclusive():
    result, notes = apply_rules(
        output(verdict="benign"), EVIDENCE, alert_names_entity=False, log_analysis_failed=False
    )
    assert result.verdict == "inconclusive" and notes
