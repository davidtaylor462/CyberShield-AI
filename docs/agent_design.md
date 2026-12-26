# Agent design: state and contracts

## Shared types

```python
Verdict = Literal["malicious", "suspicious", "benign", "inconclusive"]
Level = Literal["low", "medium", "high"]
Severity = Literal["low", "medium", "high", "critical"]


class Alert(BaseModel):
    source: str
    external_id: str
    rule_name: str
    severity: Severity
    occurred_at: datetime
    user: str | None = None
    host: str | None = None
    source_ip: IPvAnyAddress | None = None
    description: str = Field(max_length=4000)
    raw: dict[str, JsonValue]


class Evidence(BaseModel):
    id: str  # "ev-" + hash of kind and source record
    kind: Literal["alert", "log_event", "reputation", "asset"]
    category: str  # e.g. "authentication", "file_access"
    observed_at: datetime | None
    summary: str
    data: dict[str, JsonValue]


class Finding(BaseModel):
    statement: str
    basis: Literal["observed", "inferred"]
    evidence_ids: list[str]  # at least one when basis is "observed"
    confidence: Level


class AgentOutput(BaseModel):
    findings: list[Finding]
    uncertainties: list[str]
    next_steps: list[str]
```

Evidence is created by code from tool results. The model cites evidence IDs and cannot create evidence.

## Graph state

```python
class InvestigationState(TypedDict):
    investigation_id: str
    alert: Alert
    triage: TriageOutput | None
    evidence: Annotated[list[Evidence], merge_by_id]
    log_analysis: LogAnalysisOutput | None
    threat_intel: ThreatIntelOutput | None
    correlation: CorrelationOutput | None
    risk: RiskAssessment | None
    errors: Annotated[list[AgentError], operator.add]
```

Parallel branches write different keys, or keys with a reducer.

## Agents

| Agent | Input | Tools | Output (extends `AgentOutput`) | Effort |
|---|---|---|---|---|
| Triage | alert | none | `category`, `initial_severity`, `questions` | low |
| Log analysis | alert, triage | `search_events`, `get_asset` (max 8 calls) | `suspicious_event_ids` | medium |
| Threat intelligence | indicators extracted by code | `check_ip`, `check_domain`, `check_hash`, called by code | `assessments` per indicator | low |
| Correlation | all findings and evidence | none | `verdict`, `confidence`, `timeline_event_ids`, `summary`, `affected_users`, `affected_hosts` | medium |
| Risk assessment | correlation, asset evidence | none | `privilege`, `data_sensitivity` (ratings with cited evidence), `business_impact` | low |

## Tool contracts

| Tool | Arguments | Returns |
|---|---|---|
| `search_events` | `start`, `end` (at most 7 days apart), optional `user`, `host`, `source_ip`, `category`, `limit` ≤ 100 | events |
| `get_asset` | `name` | type, owner, criticality 1–4, privilege 0–2 |
| `check_ip`, `check_domain`, `check_hash` | one validated indicator | provider, score 0–100, labels, last seen |

`search_events` has no free-text query language. Private and reserved IP addresses are never sent to an external reputation provider. The local mock provider accepts them, so scenarios can use documentation address ranges.

## Response planning (milestone 2)

Code builds the candidates (`revoke_sessions`, `reset_password`, `block_ip`, `isolate_host`)
only for `malicious` or `suspicious` results, and only from log analysis's
`suspicious_event_ids`. One structured call (effort `medium`, no tools) returns, per candidate,
`recommended` and a `reason`. Unknown and repeated IDs are dropped, and a candidate the model
left out is still offered. The graph then pauses; execution and verification are plain code.
`count_events` (logs) and `execute_action` (response) are called by code, never offered to a model.

## Hunting (milestone 3)

Runs only when log analysis marked log events. Code takes their addresses, users and hosts (at
most 10) and searches each once over a 7-day window starting 3 days before the earliest, keeping
attack-time events when the 100-row limit cuts. Events naming a user or host not yet involved (at
most 100) go to one structured call (effort `medium`, no tools), which returns the IDs that belong
to the attack. Unoffered IDs are dropped. Marked events count like log analysis's own: for risk,
response candidates and planning. `search_events` also takes `first` and reports `truncated`.

## ATT&CK labels (milestone 3)

Correlation may put `technique_ids` on a finding, from a list in `intelligence/attack/`. Code drops
IDs not on the list and every label on a finding that cites no log event. Labels do not change the
verdict or score.

## Incident memory (milestone 4)

After correlation, which never sees past incidents, code finds marked investigations that share a
user, host, address, domain, hash or technique, or are worded alike (at most 3 real attacks and 3
false alarms). With none, nothing happens. Otherwise one structured call (effort `medium`, no
tools) compares them with the marked events, or with all log events when none are marked, and may
ask for suspicion. Code allows one change: `benign` or `inconclusive` becomes `suspicious`, with
confidence `low`, when a match is a real attack, a current log event is cited, log analysis
completed and the alert names an entity. Cited events do not create actions.

## Claude client

- One wrapper in `agents/common/`, used by every agent.
- Structured output with `client.messages.parse(output_format=Model)`. The tool loop uses strict tools and validates arguments again with Pydantic.
- `effort` set explicitly per agent. Model per agent from environment variables, default `claude-opus-5-6` (needs 30-day data retention on the organization).
- Server-side refusal fallbacks enabled. Security content can trigger safety classifiers, so `refusal`, `max_tokens` and `schema_enforcement_failed` are all handled as agent errors (the last one after one resend).
- SDK retries (2) and a 120 s timeout per agent.
- Log analysis that ran no successful log search is an agent error, whatever the model concluded.
- Records model, tokens, latency and stop reason for every call.
- A scripted fake client lets tests run with no API key and no cost.

## Rules applied by code after correlation

1. A citation to an unknown evidence ID removes the citation. An `observed` finding with no valid citation becomes `inferred` with `low` confidence.
2. `malicious` requires `observed` findings citing log events in at least two different categories. Otherwise it becomes `suspicious`. Reputation does not count.
3. If log analysis failed, the verdict is `inconclusive`.
4. Every downgrade is written into the report.

## Risk score

```text
likelihood = {benign: 0.1, inconclusive: 0.4, suspicious: 0.6, malicious: 0.9}[verdict]
impact     = highest asset criticality (1-4) + privilege (0-2)       # range 1-6
score      = round(100 * likelihood * impact / 6)
severity   = low < 25 <= medium < 50 <= high < 75 <= critical
```

The assets scored are those matching the alert's user and host and the users and hosts in cited log events; code selects them, not the model. An unknown asset counts as criticality 2 and is listed as an uncertainty. `data_sensitivity` and `business_impact` appear in the rationale and do not change the number. Privilege comes from the asset record; the model's rating explains it.

## Failures

A tool call is limited to 30 s. If log analysis tried to search and every search failed, the agent has failed, so the verdict is `inconclusive`. A failed asset lookup is reported as an error. An alert that names no user, host or source address is `inconclusive`, and the report says why.

A failed agent adds an `AgentError`; the graph carries on, and the investigation ends as `completed_partial` with the gap stated in the report. If triage fails, the investigation is `failed`.
