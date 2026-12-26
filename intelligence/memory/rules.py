"""What counts as a similar incident, and when one may raise a verdict. No model decides this."""

from collections.abc import Sequence
from typing import NamedTuple

from contracts import ComparisonOutput, Evidence, PastIncident, Verdict

# Cosine similarity of the embeddings. Measured on the demo scenarios (2026-12-26): the intended
# pairs score 0.90-0.91, legitimate travel against any attack at most 0.82, the unrelated test
# file about 0.55. Login alerts resemble each other closely (0.72-0.91), so shared facts carry
# most of the matching.
MIN_SIMILARITY = 0.86
MAX_PER_OUTCOME = 3
MAX_TEXT = 2000
MAX_DESCRIPTION = 500
# Fact kinds, in the order their reasons are listed.
KINDS = {
    "user": "user",
    "host": "host",
    "ip": "address",
    "domain": "domain",
    "hash": "file hash",
    "technique": "technique",
}


def incident_text(rule_name: str, description: str, messages: Sequence[str]) -> str:
    """What is embedded: parts a new alert and a past incident both have."""
    return "\n".join([rule_name, description[:MAX_DESCRIPTION], *messages])[:MAX_TEXT]


def fact(kind: str, value: str) -> str:
    value = value.strip()
    return f"{kind}:{value if kind == 'technique' else value.lower()}"


class Scored(NamedTuple):
    incident: PastIncident
    facts: set[str]
    similarity: float | None  # None when there is no embedding to compare


def _reasons(shared: set[str], close: bool) -> list[str]:
    order = list(KINDS)
    pairs = sorted(
        (item.partition(":") for item in shared), key=lambda p: (order.index(p[0]), p[2])
    )
    reasons = [f"same {KINDS[kind]} {value}" for kind, _, value in pairs]
    return reasons + (["similar wording"] if close else [])


def rank(candidates: Sequence[Scored], facts: set[str]) -> list[PastIncident]:
    """The matches, real attacks first, so false alarms cannot crowd one out."""
    matched = []
    for item in candidates:
        shared = item.facts & facts
        close = item.similarity is not None and item.similarity >= MIN_SIMILARITY
        if shared or close:
            incident = item.incident.model_copy(update={"reasons": _reasons(shared, close)})
            matched.append(((len(shared), item.similarity or 0.0), incident))
    matched.sort(key=lambda pair: pair[0], reverse=True)
    return [
        incident
        for outcome in ("real_attack", "false_alarm")
        for incident in [i for _, i in matched if i.outcome == outcome][:MAX_PER_OUTCOME]
    ]


def may_raise(
    verdict: Verdict,
    output: ComparisonOutput,
    matches: Sequence[PastIncident],
    evidence: Sequence[Evidence],
    *,
    log_analysis_failed: bool,
    alert_names_entity: bool,
) -> bool:
    """The only change memory can make: an unclear or harmless verdict becomes suspicious."""
    current = {item.id for item in evidence if item.kind == "log_event"}
    return (
        output.raise_to_suspicious
        and verdict in ("benign", "inconclusive")
        and any(match.outcome == "real_attack" for match in matches)
        and any(i in current for i in output.evidence_ids)
        and not log_analysis_failed
        and alert_names_entity
    )
