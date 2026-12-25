import { vi } from 'vitest'
import type { Action, Detail, Report } from '../types'

export const investigation: Detail = {
  id: 'inv-1',
  status: 'completed',
  verdict: 'suspicious',
  confidence: 'medium',
  risk_score: 50,
  severity: 'high',
  error: null,
  simulated: false,
  created_at: '2026-12-20T10:00:00Z',
  finished_at: '2026-12-20T10:01:00Z',
  alert: {
    rule_name: 'unfamiliar_location_login',
    severity: 'medium',
    user: 'mreyes',
    host: 'fs-finance-02',
    source_ip: '198.51.100.23',
    occurred_at: '2026-12-20T02:14:09Z',
    description: 'Successful login from a new location.',
  },
  agents: [
    { agent: 'triage', calls: 1, input_tokens: 10, output_tokens: 5, latency_ms: 900,
      error: null, simulated: true },
  ],
  actions: [],
}

export const report: Report = {
  alert_severity: 'medium',
  verdict: 'suspicious',
  confidence: 'medium',
  risk: { score: 50, severity: 'high', criticality: 4, privilege: 1, ratings: null,
          uncertainties: [] },
  summary: 'Account accessed from a new address.',
  timeline: [
    { id: 'ev-1', observed_at: '2026-12-20T02:14:09Z', category: 'authentication',
      summary: 'Login succeeded.' },
  ],
  findings: [
    { agent: 'correlation', statement: 'A login succeeded without MFA.', basis: 'observed',
      evidence_ids: ['ev-1'], confidence: 'high' },
    { agent: 'correlation', statement: 'The password was probably stolen.', basis: 'inferred',
      evidence_ids: [], confidence: 'low' },
  ],
  evidence: [
    { id: 'ev-1', kind: 'log_event', category: 'authentication',
      observed_at: '2026-12-20T02:14:09Z',
      summary: '<img src=x onerror=alert(1)> <script>alert(2)</script>',
      data: { mfa: 'not_prompted' } },
  ],
  uncertainties: ['The transfer content is unknown.'],
  next_steps: ['Reset the password.'],
  errors: [],
  downgrades: ['malicious lowered to suspicious'],
  usage: { calls: 5, input_tokens: 100, output_tokens: 50, latency_ms: 4000, by_model: {} },
  simulated: true,
}

export function action(overrides: Partial<Action> = {}): Action {
  return {
    id: 'a-1', investigation_id: 'inv-1', action: 'isolate_host', target_type: 'host',
    target: 'db-crm-01', evidence_ids: ['ev-1'], inventory: 'listed', criticality: 4,
    other_events: 0, recommended: true, reason: 'Data left this server.', decision: null,
    note: null, execution_status: null, execution_error: null, verification: null,
    decidable: true, manual_step: null, ...overrides,
  }
}

/** Answer requests by path; returns the mock so calls can be counted. */
export function serve(routes: Record<string, unknown>) {
  const mock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
    const path = String(input)
    const body = routes[path]
    return new Response(JSON.stringify(body ?? { error: { message: 'not found' } }), {
      status: body === undefined ? 404 : 200,
    })
  })
  vi.stubGlobal('fetch', mock)
  return mock
}
