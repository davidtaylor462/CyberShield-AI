import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { time } from '../components/text'
import { investigation, report, serve } from '../test/fixtures'
import { InvestigationDetail } from './InvestigationDetail'
import { InvestigationList } from './InvestigationList'

const DETAIL = '/api/investigations/inv-1'

test('list shows the alert severity and marks simulated results', async () => {
  const item = { ...investigation, simulated: true }
  serve({ '/api/investigations': { items: [item], next_cursor: null } })
  render(<InvestigationList />)
  const row = (await screen.findByText('mreyes')).closest('tr')!
  expect(within(row).getByText('Medium')).toBeInTheDocument()
  expect(within(row).getByText('simulated')).toBeInTheDocument()
})

test('older investigations can be loaded', async () => {
  const older = { ...investigation, id: 'inv-0', alert: { ...investigation.alert, user: 'old' } }
  serve({
    '/api/investigations': { items: [investigation], next_cursor: 'c' },
    '/api/investigations?limit=40': { items: [investigation, older], next_cursor: null },
  })
  render(<InvestigationList />)
  await userEvent.click(await screen.findByRole('button', { name: 'Show older' }))
  expect(await screen.findByText('old')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Show older' })).not.toBeInTheDocument()
})

test('progress lists the agents that have not finished', async () => {
  vi.useFakeTimers()
  serve({ [DETAIL]: { ...investigation, status: 'running', verdict: null } })
  render(<InvestigationDetail id="inv-1" />)
  await act(() => vi.advanceTimersByTimeAsync(100))
  const progress = screen.getByRole('list', { name: 'Agent progress' })
  expect(progress).toHaveTextContent('Triage: done')
  expect(progress).toHaveTextContent('Log analysis: waiting')
  expect(progress).toHaveTextContent('Risk: waiting')
})

test('a finished agent without a model call is not shown as waiting', async () => {
  serve({ [DETAIL]: investigation, [`${DETAIL}/report`]: report })
  render(<InvestigationDetail id="inv-1" />)
  const progress = await screen.findByRole('list', { name: 'Agent progress' })
  expect(progress).toHaveTextContent('Threat intelligence: no model call')
})

test('privilege and data sensitivity ratings are shown with their evidence', async () => {
  const ratings = {
    privilege: { level: 'high', evidence_ids: ['ev-1'] },
    data_sensitivity: { level: 'medium', evidence_ids: [] },
    business_impact: 'Payroll data may be exposed.',
  }
  const rated = { ...report, risk: { ...report.risk, ratings } }
  serve({ [DETAIL]: investigation, [`${DETAIL}/report`]: rated })
  render(<InvestigationDetail id="inv-1" />)
  const section = (await screen.findByText('Payroll data may be exposed.')).closest('section')!
  expect(section).toHaveTextContent('Privilege: high')
  expect(section).toHaveTextContent('Data sensitivity: medium')
  expect(within(section).getByRole('button', { name: 'Show evidence ev-1' })).toBeInTheDocument()
})

test('picking evidence brings it into view', async () => {
  const scroll = vi.fn()
  Element.prototype.scrollIntoView = scroll
  serve({ [DETAIL]: investigation, [`${DETAIL}/report`]: report })
  render(<InvestigationDetail id="inv-1" />)
  await userEvent.click(await screen.findByRole('button', { name: 'Show evidence ev-1' }))
  expect(scroll).toHaveBeenCalledWith({ block: 'nearest' })
})

test('times with another offset are shown in UTC', () => {
  expect(time('2026-12-20T12:00:00+02:00')).toBe('2026-12-20 10:00:00 UTC')
  expect(time('2026-12-20T02:14:09.500Z')).toBe('2026-12-20 02:14:09 UTC')
  expect(time(null)).toBe('time unknown')
})
