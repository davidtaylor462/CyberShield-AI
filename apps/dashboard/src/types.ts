export type Verdict = 'malicious' | 'suspicious' | 'benign' | 'inconclusive'
export type Level = 'low' | 'medium' | 'high'
export type Severity = Level | 'critical'
export type Status = 'queued' | 'running' | 'completed' | 'completed_partial' | 'failed'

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

export type Detail = Investigation & { agents: AgentRun[] }

export interface Evidence {
  id: string
  kind: string
  category: string
  observed_at: string | null
  summary: string
  data: Record<string, unknown>
}

export interface Finding {
  agent: string
  statement: string
  basis: 'observed' | 'inferred'
  evidence_ids: string[]
  confidence: Level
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
}
