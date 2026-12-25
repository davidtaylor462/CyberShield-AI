"""Risk score = likelihood (from the verdict) x impact (from the assets involved)."""

from contracts import AssetRecord, RiskAssessment, Severity, Verdict

LIKELIHOOD: dict[Verdict, float] = {
    "benign": 0.1,
    "inconclusive": 0.4,
    "suspicious": 0.6,
    "malicious": 0.9,
}
UNKNOWN_CRITICALITY = 2


def severity_for(value: int) -> Severity:
    if value < 25:
        return "low"
    if value < 50:
        return "medium"
    if value < 75:
        return "high"
    return "critical"


def score(verdict: Verdict, assets: list[AssetRecord | None]) -> RiskAssessment:
    """`None` stands for an affected user or host with no asset record."""
    nobody = not assets
    assets = assets or [None]
    criticality = max(a.criticality if a else UNKNOWN_CRITICALITY for a in assets)
    privilege = max(a.privilege if a else 0 for a in assets)
    value = round(100 * LIKELIHOOD[verdict] * (criticality + privilege) / 6)
    uncertainties = []
    if nobody:
        uncertainties.append(
            f"no affected user or host is known; criticality {UNKNOWN_CRITICALITY} assumed"
        )
    elif any(a is None for a in assets):
        uncertainties.append(
            "an affected user or host has no asset record; criticality "
            f"{UNKNOWN_CRITICALITY} assumed for it"
        )
    return RiskAssessment(
        score=value,
        severity=severity_for(value),
        criticality=criticality,
        privilege=privilege,
        uncertainties=uncertainties,
    )
