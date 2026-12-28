import { expect, test } from 'vitest'
import { action, report } from '../test/fixtures'
import type { Evidence, Report } from '../types'
import { buildGraph } from './build'

const evidence = (id: string, kind: string, data: Record<string, unknown>): Evidence => ({
  id, kind, category: kind, observed_at: null, summary: id, data,
})
const log = (id: string, data: Record<string, unknown>) => evidence(id, 'log_event', data)
const base = (items: Evidence[], more: Partial<Report> = {}): Report => ({
  ...report, verdict: 'suspicious', findings: [], suspicious_event_ids: [], evidence: items,
  ...more,
})
const keys = (found: { key: string }[]) => found.map((item) => item.key).sort()
const node = (graph: ReturnType<typeof buildGraph>, key: string) =>
  graph.nodes.find((item) => item.key === key)!

test('an edge exists only when one event names both ends', () => {
  const graph = buildGraph(base([
    log('e1', { source_ip: '10.0.0.1', user: 'ann' }),
    log('e2', { host: 'web-1' }),
  ]), [])
  expect(keys(graph.edges)).toEqual(['ip:10.0.0.1>user:ann'])
  expect(keys(graph.nodes)).toEqual(['host:web-1', 'ip:10.0.0.1', 'user:ann'])
})

test('address links to the host only when no account is named', () => {
  const through = buildGraph(base([log('e1', { source_ip: 'a', user: 'u', host: 'h' })]), [])
  expect(keys(through.edges)).toEqual(['ip:a>user:u', 'user:u>host:h'].sort())
  const direct = buildGraph(base([log('e1', { source_ip: 'a', host: 'h' })]), [])
  expect(keys(direct.edges)).toEqual(['ip:a>host:h'])
})

test('repeated events join one edge and keep every evidence id', () => {
  const graph = buildGraph(base([
    log('e1', { source_ip: 'a', user: 'u' }), log('e2', { source_ip: 'a', user: 'u' }),
  ]), [])
  expect(graph.edges).toHaveLength(1)
  expect(graph.edges[0].evidenceIds).toEqual(['e1', 'e2'])
})

test('a finding that clears an event does not make it suspicious', () => {
  const items = [log('e1', { source_ip: 'a', user: 'u' })]
  const findings = [{ ...report.findings[0], evidence_ids: ['e1'] }]
  const suspicious = (more: Partial<Report>) =>
    buildGraph(base(items, more), []).edges[0].suspicious
  expect(suspicious({ verdict: 'benign', findings })).toBe(false)
  expect(suspicious({ verdict: 'inconclusive', findings })).toBe(false)
  expect(suspicious({ verdict: 'suspicious', findings })).toBe(true)
  expect(suspicious({ verdict: 'benign', suspicious_event_ids: ['e1'] })).toBe(true)
})

test('reputation, criticality and the alert are marked on their nodes', () => {
  const marks = (score: number, criticality: number) => {
    const graph = buildGraph(base([
      evidence('al', 'alert', { source_ip: 'a', user: 'u' }),
      log('e1', { user: 'u', host: 'h' }),
      evidence('r', 'reputation', { indicator: 'a', score }),
      evidence('s', 'asset', { type: 'host', name: 'h', criticality }),
    ]), [])
    return [node(graph, 'ip:a').badReputation, node(graph, 'host:h').critical,
      node(graph, 'user:u').inAlert, node(graph, 'host:h').inAlert]
  }
  expect(marks(49, 2)).toEqual([false, false, true, false])
  expect(marks(50, 3)).toEqual([true, true, true, false])
})

test('actions are shown with their state on the node they target', () => {
  const state = (more: Parameters<typeof action>[0]) =>
    node(buildGraph(base([log('e1', { user: 'u', host: 'db-crm-01' })]), [action(more)]),
      'host:db-crm-01').actions[0].state
  expect(state({})).toBe('proposed')
  expect(state({ decision: 'reject' })).toBe('rejected')
  expect(state({ decision: 'approve' })).toBe('approved')
  expect(state({ decision: 'approve', execution_status: 'failed' })).toBe('failed')
  expect(state({ decision: 'approve', execution_status: 'done' })).toBe('done')
  expect(state({ decision: 'approve', execution_status: 'done', verification: 'verified' }))
    .toBe('verified')
  expect(state({ decision: 'approve', execution_status: 'done', verification: 'not_verified' }))
    .toBe('not verified')
})

test('past the limit the suspicious and alert nodes are kept', () => {
  const many = Array.from({ length: 200 }, (_, i) =>
    log(`e${i}`, { source_ip: 'a', user: `user-${String(i).padStart(3, '0')}` }))
  const graph = buildGraph(base(
    [evidence('al', 'alert', { user: 'zed' }), ...many],
    { suspicious_event_ids: ['e150'] },
  ), [])
  expect(graph.nodes).toHaveLength(30)
  expect(keys(graph.nodes)).toEqual(expect.arrayContaining(['ip:a', 'user:user-150', 'user:zed']))
  expect(graph.hidden).toBe(172) // 200 accounts, the address and the alert's account
  const shown = new Set(graph.nodes.map((item) => item.key))
  expect(graph.edges.every((edge) => shown.has(edge.from) && shown.has(edge.to))).toBe(true)
})

test('values that are not names are ignored', () => {
  const graph = buildGraph(base([log('e1', { user: null, host: '', source_ip: 7 })]), [])
  expect(graph.nodes).toEqual([])
})
