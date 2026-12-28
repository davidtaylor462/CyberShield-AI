import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { action, report } from '../test/fixtures'
import type { Action, Evidence, Report } from '../types'
import { AttackGraph } from './AttackGraph'

const log = (id: string, data: Record<string, unknown>): Evidence => ({
  id, kind: 'log_event', category: 'authentication', observed_at: null, summary: id, data,
})
const base = (evidence: Evidence[], suspicious: string[] = []): Report => ({
  ...report, findings: [], suspicious_event_ids: suspicious, evidence,
})
function show(value: Report, actions: Action[] = []) {
  const onPick = vi.fn()
  const view = render(
    <AttackGraph report={value} actions={actions} picked={null} onPick={onPick} />,
  )
  return { ...view, onPick }
}

test('lists each connection with its evidence, and picking one calls onPick', async () => {
  const { onPick } = show(base([log('e1', { source_ip: '10.0.0.1', user: 'ann' })]))
  const [item] = within(screen.getByRole('list', { name: 'Connections' })).getAllByRole('listitem')
  expect(item).toHaveTextContent('10.0.0.1 to ann')
  await userEvent.click(within(item).getByRole('button', { name: 'Show evidence e1' }))
  expect(onPick).toHaveBeenCalledWith('e1')
})

test('marks are written out, not only coloured', () => {
  show(
    base([log('e1', { user: 'ann', host: 'db-crm-01' })], ['e1']),
    [action({ action: 'isolate_host', target: 'db-crm-01' })],
  )
  expect(screen.getByRole('list', { name: 'Connections' })).toHaveTextContent('suspicious')
  const marked = screen.getByRole('list', { name: 'Marked' })
  expect(marked).toHaveTextContent('db-crm-01: suspicious, isolate host: proposed')
})

test('a line that skips the accounts column goes under it', () => {
  const { container } = show(
    base([log('e1', { source_ip: 'a', user: 'u' }), log('e2', { source_ip: 'b', host: 'h' })]),
  )
  const boxes = [...container.querySelectorAll('rect')]
  const bottom = Math.max(...boxes.map((r) => +r.getAttribute('y')! + +r.getAttribute('height')!))
  const direct = container.querySelector('path[data-edge="ip:b>host:h"]')!
  const heights = direct.getAttribute('d')!.match(/V\s*[\d.]+/g)!.map((v) => +v.slice(1))
  expect(Math.max(...heights)).toBeGreaterThan(bottom)
})

test('says when nothing connects', () => {
  const { container } = show(base([log('e1', { user: 'ann' })]))
  expect(
    screen.getByText('Nothing in the evidence connects two addresses, accounts or hosts.'),
  ).toBeInTheDocument()
  expect(container.querySelector('svg')).toBeNull()
})

test('says how many are hidden', () => {
  show(base(Array.from({ length: 40 }, (_, i) => log(`e${i}`, { source_ip: 'a', user: `u${i}` }))))
  expect(screen.getByText('11 more are not shown.')).toBeInTheDocument()
})

test('a name with markup is shown as text', () => {
  const { container } = show(base([log('e1', { source_ip: 'a', user: '<img src=x>' })]))
  expect(screen.getByRole('list', { name: 'Connections' })).toHaveTextContent('<img src=x>')
  expect(container.querySelector('img')).toBeNull()
})

test('every mark can be read inside its box, not only in the list below', () => {
  const { container } = show(
    base([
      { ...log('al', { user: 'ann', host: 'db-crm-01' }), kind: 'alert' },
      { ...log('as', { type: 'host', name: 'db-crm-01', criticality: 4 }), kind: 'asset' },
      log('e1', { user: 'ann', host: 'db-crm-01' }),
    ], ['e1']),
    [action({ action: 'isolate_host', target: 'db-crm-01' })],
  )
  const box = [...container.querySelectorAll('g')].find((g) =>
    g.querySelector('text')!.textContent === 'db-crm-01')!
  const written = [...box.querySelectorAll('text')].map((t) => t.textContent).join(' ')
  for (const mark of ['suspicious', 'named in the alert', 'critical asset', 'isolate host: proposed'])
    expect(written).toContain(mark)
})

test('two lines that skip the accounts column share no stretch', () => {
  const { container } = show(
    base([log('e1', { source_ip: 'a', host: 'h1' }), log('e2', { source_ip: 'b', host: 'h2' })]),
  )
  const parts = (key: string, letter: string) =>
    container.querySelector(`path[data-edge="${key}"]`)!.getAttribute('d')!
      .match(new RegExp(`${letter}\\s*[\\d.]+`, 'g'))!.map((part) => +part.slice(1))
  const one = 'ip:a>host:h1'
  const two = 'ip:b>host:h2'
  // M … H riser V lane H riser V row H end
  expect(parts(one, 'V')[0]).not.toBe(parts(two, 'V')[0])
  expect(parts(one, 'H')[0]).not.toBe(parts(two, 'H')[0])
  expect(parts(one, 'H')[1]).not.toBe(parts(two, 'H')[1])
})
