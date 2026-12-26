"""Evidence, findings and what each agent returns.

Agent output models have no free-form dictionaries so they work as structured-output schemas.
"""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, JsonValue

from contracts.base import Level, Severity, Verdict


class Evidence(BaseModel):
    """A stored fact. Only code creates these."""

    id: str
    kind: Literal["alert", "log_event", "reputation", "asset"]
    category: str
    observed_at: AwareDatetime | None = None
    summary: str
    data: dict[str, JsonValue]


class Finding(BaseModel):
    """A statement and what it rests on."""

    statement: str
    basis: Literal["observed", "inferred"]
    evidence_ids: list[str]
    confidence: Level


class Technique(BaseModel):
    """A MITRE ATT&CK technique."""

    id: str
    name: str
    tactic: str


class CorrelationFinding(Finding):
    technique_ids: list[str] = Field(default_factory=list)


class AgentOutput(BaseModel):
    """Common part of every agent's answer."""

    findings: list[Finding]
    uncertainties: list[str]
    next_steps: list[str]


class TriageOutput(AgentOutput):
    category: str
    initial_severity: Severity
    questions: list[str]


class LogAnalysisOutput(AgentOutput):
    suspicious_event_ids: list[str]


class IndicatorAssessment(BaseModel):
    indicator: str
    assessment: Verdict
    rationale: str


class ThreatIntelOutput(AgentOutput):
    assessments: list[IndicatorAssessment]


class CorrelationOutput(AgentOutput):
    findings: list[CorrelationFinding]  # type: ignore[assignment]
    verdict: Verdict
    confidence: Level
    timeline_event_ids: list[str]
    summary: str
    affected_users: list[str]
    affected_hosts: list[str]


class RiskRating(BaseModel):
    level: Level
    evidence_ids: list[str]


class RiskRatings(AgentOutput):
    privilege: RiskRating
    data_sensitivity: RiskRating
    business_impact: str


class RiskAssessment(BaseModel):
    """The score is computed by code; ratings explain it."""

    score: int = Field(ge=0, le=100)
    severity: Severity
    criticality: int
    privilege: int
    ratings: RiskRatings | None = None
    uncertainties: list[str] = Field(default_factory=list)


class AgentError(BaseModel):
    agent: str
    reason: str
