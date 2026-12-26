"""Turn records into evidence with stable IDs."""

import hashlib

from contracts import Alert, AssetRecord, Evidence, LogEvent, Reputation


def evidence_id(kind: str, source_key: str) -> str:
    """Return the same ID for the same source record."""
    return "ev-" + hashlib.sha256(f"{kind}:{source_key}".encode()).hexdigest()[:12]


def from_alert(alert: Alert) -> Evidence:
    return Evidence(
        id=evidence_id("alert", f"{alert.source}:{alert.external_id}"),
        kind="alert",
        category="alert",
        observed_at=alert.occurred_at,
        summary=f"{alert.rule_name}: {alert.description}",
        data=alert.model_dump(mode="json"),
    )


def from_log_event(event: LogEvent) -> Evidence:
    return Evidence(
        id=evidence_id("log_event", event.id),
        kind="log_event",
        category=event.category,
        observed_at=event.occurred_at,
        summary=event.message,
        data=event.model_dump(mode="json"),
    )


def from_reputation(reputation: Reputation) -> Evidence:
    labels = ", ".join(reputation.labels) or "no labels"
    # The mock keeps its original key; each real source's answer is separate evidence.
    mock = reputation.provider == "local-mock"
    key = reputation.indicator if mock else f"{reputation.provider}:{reputation.indicator}"
    return Evidence(
        id=evidence_id("reputation", key),
        kind="reputation",
        category="reputation",
        observed_at=reputation.last_seen,
        summary=(
            f"{reputation.indicator}: score {reputation.score} ({labels}), "
            f"from {reputation.provider}"
        ),
        data=reputation.model_dump(mode="json"),
    )


def from_asset(asset: AssetRecord) -> Evidence:
    return Evidence(
        id=evidence_id("asset", asset.name),
        kind="asset",
        category="asset",
        summary=(
            f"{asset.type} {asset.name}: criticality {asset.criticality}, "
            f"privilege {asset.privilege}"
        ),
        data=asset.model_dump(mode="json"),
    )
