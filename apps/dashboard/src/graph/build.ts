/** Who is connected to what, from the evidence alone. Nothing here is inferred. */
import type { Action, ActionType, Evidence, Report } from '../types'

export type NodeKind = 'ip' | 'user' | 'host'
export type ActionState =
  | 'proposed'
  | 'approved'
  | 'rejected'
  | 'done'
  | 'failed'
  | 'verified'
  | 'not verified'

export interface GraphNode {
  key: string
  kind: NodeKind
  name: string
  suspicious: boolean
  inAlert: boolean
  badReputation: boolean
  critical: boolean
  actions: { action: ActionType; state: ActionState }[]
}

export interface GraphEdge {
  key: string
  from: string
  to: string
  evidenceIds: string[]
  suspicious: boolean
}

export interface AttackGraph {
  nodes: GraphNode[]
  edges: GraphEdge[]
  hidden: number
}

const BAD_SCORE = 50
const CRITICAL = 3

const text = (value: unknown) => (typeof value === 'string' && value ? value : null)

function suspiciousIds(report: Report) {
  const found = new Set(report.suspicious_event_ids ?? [])
  // Findings also cite events to clear them, so they count only when something is wrong.
  if (report.verdict === 'malicious' || report.verdict === 'suspicious')
    for (const finding of report.findings) finding.evidence_ids.forEach((id) => found.add(id))
  return found
}

function stateOf(item: Action): ActionState {
  if (item.decision === null) return 'proposed'
  if (item.decision === 'reject') return 'rejected'
  if (item.execution_status === 'failed') return 'failed'
  if (item.verification) return item.verification === 'verified' ? 'verified' : 'not verified'
  return item.execution_status ? 'done' : 'approved'
}

export function buildGraph(report: Report, actions: Action[], limit = 30): AttackGraph {
  const bad = suspiciousIds(report)
  const nodes = new Map<string, GraphNode>()
  const edges = new Map<string, GraphEdge>()

  function node(kind: NodeKind, value: unknown) {
    const name = text(value)
    if (!name) return null
    const key = `${kind}:${name}`
    let found = nodes.get(key)
    if (!found) {
      found = {
        key, kind, name, suspicious: false, inAlert: false, badReputation: false,
        critical: false, actions: [],
      }
      nodes.set(key, found)
    }
    return found
  }

  function join(from: GraphNode, to: GraphNode, item: Evidence) {
    const key = `${from.key}>${to.key}`
    let edge = edges.get(key)
    if (!edge) {
      edge = { key, from: from.key, to: to.key, evidenceIds: [], suspicious: false }
      edges.set(key, edge)
    }
    edge.evidenceIds.push(item.id)
    if (bad.has(item.id)) edge.suspicious = from.suspicious = to.suspicious = true
  }

  for (const item of report.evidence) {
    if (item.kind !== 'alert' && item.kind !== 'log_event') continue
    const ip = node('ip', item.data.source_ip)
    const user = node('user', item.data.user)
    const host = node('host', item.data.host)
    if (item.kind === 'alert') for (const named of [ip, user, host]) if (named) named.inAlert = true
    if (ip && user) join(ip, user, item)
    if (user && host) join(user, host, item)
    if (ip && host && !user) join(ip, host, item)
  }

  for (const { kind, data } of report.evidence) {
    if (kind === 'reputation' && typeof data.score === 'number' && data.score >= BAD_SCORE) {
      for (const found of nodes.values())
        if (found.name === data.indicator) found.badReputation = true
    }
    if (kind === 'asset' && typeof data.criticality === 'number' && data.criticality >= CRITICAL) {
      const found = nodes.get(`${data.type}:${data.name}`)
      if (found) found.critical = true
    }
  }
  for (const item of actions)
    nodes
      .get(`${item.target_type}:${item.target}`)
      ?.actions.push({ action: item.action, state: stateOf(item) })

  const degree = new Map<string, number>()
  for (const edge of edges.values())
    for (const end of [edge.from, edge.to]) degree.set(end, (degree.get(end) ?? 0) + 1)
  const ranked = [...nodes.values()].sort(
    (a, b) =>
      Number(b.suspicious) - Number(a.suspicious) ||
      Number(b.inAlert) - Number(a.inAlert) ||
      (degree.get(b.key) ?? 0) - (degree.get(a.key) ?? 0) ||
      a.name.localeCompare(b.name),
  )
  const kept = ranked.slice(0, limit)
  const shown = new Set(kept.map((item) => item.key))
  return {
    nodes: kept,
    edges: [...edges.values()].filter((edge) => shown.has(edge.from) && shown.has(edge.to)),
    hidden: ranked.length - kept.length,
  }
}
