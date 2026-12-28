export type Verdict = 'malicious' | 'suspicious' | 'benign' | 'inconclusive'
export type Level = 'low' | 'medium' | 'high'
export type Severity = Level | 'critical'
export type Status =
  | 'queued'
  | 'running'
  | 'awaiting_approval'
  | 'completed'
  | 'completed_partial'
  | 'failed'
export type ActionType = 'revoke_sessions' | 'reset_password' | 'block_ip' | 'isolate_host'

export interface Action {
  id: string
  investigation_id: string
  action: ActionType
  target_type: 'user' | 'host' | 'ip'
  target: string
  evidence_ids: string[]
  inventory: 'listed' | 'not_listed' | 'unknown' | null
  criticality: number | null
  other_events: number | null
  recommended: boolean | null
  reason: string | null
  decision: 'approve' | 'reject' | null
  note: string | null
  execution_status: 'done' | 'already_in_place' | 'failed' | null
  execution_error: string | null
  verification: 'verified' | 'not_verified' | null
  decidable: boolean
  manual_step: string | null
}

export type PendingAction = Action & { rule_name: string }

export interface Investigation {
  id: string
  status: Status
  verdict: Verdict | null
  confidence: Level | null
  risk_score: number | null
  severity: Severity | null
  error: string | null
  created_at: string
  finished_at: string | null
  simulated: boolean
  alert: {
    source?: string
    rule_name: string
    severity: Severity
    user: string | null
    host: string | null
    source_ip: string | null
    occurred_at: string
    description: string
  }
}

export interface AgentRun {
  agent: string
  calls: number
  input_tokens: number
  output_tokens: number
  latency_ms: number
  error: string | null
  simulated: boolean
}

export type Outcome = 'real_attack' | 'false_alarm'

export interface Mark {
  outcome: Outcome
  note: string | null
  marked_at: string
}

export type Detail = Investigation & {
  agents: AgentRun[]
  actions: Action[]
  mark?: Mark | null
  markable?: boolean
}

export interface PastIncident {
  investigation_id: string | null
  outcome: Outcome
  note: string | null
  marked_at: string
  rule_name: string
  verdict: Verdict
  summary: string
  findings: string[]
  reasons: string[]
  actions: {
    action: ActionType
    target: string
    decision: 'approve' | 'reject' | null
    execution_status: Action['execution_status']
    verification: Action['verification']
  }[]
}

export interface Evidence {
  id: string
  kind: string
  category: string
  observed_at: string | null
  summary: string
  data: Record<string, unknown>
}

export interface Technique {
  id: string
  name: string
  tactic: string
}

export interface Pivot {
  field: 'source_ip' | 'user' | 'host'
  value: string
}

export interface Hunt {
  pivots: Pivot[]
  events_checked: number
  event_ids: string[]
  found: { kind: 'user' | 'host'; name: string; evidence_ids: string[]; found_by: Pivot[] }[]
}

export interface Finding {
  agent: string
  statement: string
  basis: 'observed' | 'inferred'
  evidence_ids: string[]
  confidence: Level
  techniques?: Technique[]
}

export interface Rating {
  level: Level
  evidence_ids: string[]
}

export interface Report {
  alert_severity: Severity
  verdict: Verdict
  confidence: Level
  risk: {
    score: number
    severity: Severity
    criticality: number
    privilege: number
    ratings: {
      privilege: Rating
      data_sensitivity: Rating
      business_impact: string
    } | null
    uncertainties: string[]
  }
  summary: string
  timeline: { id: string; observed_at: string | null; category: string; summary: string }[]
  findings: Finding[]
  evidence: Evidence[]
  uncertainties: string[]
  next_steps: string[]
  errors: { agent: string; reason: string }[]
  downgrades: string[]
  usage: {
    calls: number
    input_tokens: number
    output_tokens: number
    latency_ms: number
    by_model: Record<string, unknown>
  }
  simulated: boolean
  hunt?: Hunt | null
  past_incidents?: PastIncident[]
  reputation_sources?: string[]
  suspicious_event_ids?: string[]
}

export type IntakeStatus =
  | { enabled: false }
  | {
      enabled: true
      connected: boolean
      limited: boolean
      received: number
      unreadable: number
      expired: number
      waiting: number
      started_hour: number
      per_hour: number
      started_day: number
      per_day: number
    }

export interface OverviewFigures {
  range: string
  total: number
  simulated: number
  waiting_approval: number
  failed: number
  with_errors: number
  by_verdict: Record<Verdict | 'none', number>
  by_severity: Record<Severity | 'not_assessed', number>
  median_seconds_to_report: number | null
  agents: { agent: string; requests: number; errors: number; median_ms: number }[]
  models: {
    model: string
    requests: number
    input_tokens: number
    output_tokens: number
    cost_usd: number | null
  }[]
}
