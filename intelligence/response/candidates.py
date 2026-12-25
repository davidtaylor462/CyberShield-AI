"""Which actions are on offer. Pure functions: no model chooses a target."""

import hashlib

from contracts import (
    ActionAdvice,
    ActionType,
    Candidate,
    Evidence,
    PlannedAction,
    ResponsePlanOutput,
    TargetType,
    Verdict,
)

# (action, what it acts on, the log event field that names the target); this order is kept.
ACTIONS: tuple[tuple[ActionType, TargetType, str], ...] = (
    ("revoke_sessions", "user", "user"),
    ("reset_password", "user", "user"),
    ("block_ip", "ip", "source_ip"),
    ("isolate_host", "host", "host"),
)


def candidate_id(action: str, target: str) -> str:
    return "act-" + hashlib.sha256(f"{action}:{target}".encode()).hexdigest()[:12]


def build_candidates(
    verdict: Verdict, suspicious_ids: list[str], evidence: list[Evidence]
) -> list[Candidate]:
    """One candidate per action and target named by a suspicious log event."""
    if verdict not in ("malicious", "suspicious"):
        return []
    wanted = set(suspicious_ids)
    events = [item for item in evidence if item.kind == "log_event" and item.id in wanted]
    candidates = []
    for action, target_type, field in ACTIONS:
        targets: dict[str, list[str]] = {}
        for item in events:
            value = item.data.get(field)
            if isinstance(value, str) and value.strip():
                targets.setdefault(value, []).append(item.id)
        candidates += [
            Candidate(
                id=candidate_id(action, target),
                action=action,
                target_type=target_type,
                target=target,
                evidence_ids=ids,
            )
            for target, ids in sorted(targets.items())
        ]
    return candidates


def merge_advice(
    candidates: list[Candidate], output: ResponsePlanOutput | None
) -> list[PlannedAction]:
    """Advised candidates first, in the model's order; every other candidate is still offered."""
    by_id = {candidate.id: candidate for candidate in candidates}
    advised: dict[str, ActionAdvice] = {}
    for advice in output.actions if output else []:
        if advice.candidate_id in by_id:
            advised.setdefault(advice.candidate_id, advice)
    order = [*advised, *(i for i in by_id if i not in advised)]
    return [
        PlannedAction(
            **by_id[i].model_dump(),
            recommended=advised[i].recommended if i in advised else None,
            reason=advised[i].reason if i in advised else None,
            position=position,
        )
        for position, i in enumerate(order)
    ]
