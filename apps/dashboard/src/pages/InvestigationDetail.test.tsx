import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { action, investigation, report, serve } from '../test/fixtures'
import { InvestigationDetail } from './InvestigationDetail'

const DETAIL = '/api/investigations/inv-1'
const finished = () => serve({ [DETAIL]: investigation, [`${DETAIL}/report`]: report })

async function open() {
  finished()
  const view = render(<InvestigationDetail id="inv-1" />)
  await screen.findByText(report.summary)
  return view
}

test('detail shows original alert severity beside the verdict', async () => {
  await open()
  const header = screen.getByRole('banner')
  expect(header).toHaveTextContent('Suspicious')
  expect(header).toHaveTextContent('Alert severity: medium')
  expect(header).toHaveTextContent('Assessed risk: high (50 of 100)')
})

test("clicking a finding's evidence id shows that evidence", async () => {
  await open()
  expect(screen.queryByRole('region', { name: 'Selected evidence' })).not.toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Show evidence ev-1' }))
  const panel = screen.getByRole('region', { name: 'Selected evidence' })
  expect(panel).toHaveTextContent('authentication')
  expect(panel).toHaveTextContent('not_prompted')
})

test('observed and inferred findings are labelled differently', async () => {
  await open()
  expect(screen.getByText(/without MFA/).closest('li')).toHaveTextContent('Observed')
  expect(screen.getByText(/probably stolen/).closest('li')).toHaveTextContent('Inferred')
})

test('markup in a log message is shown as text', async () => {
  const { container } = await open()
  await userEvent.click(screen.getByRole('button', { name: 'Show evidence ev-1' }))
  expect(container.querySelector('img, script')).toBeNull()
  expect(screen.getAllByText(/<script>alert\(2\)<\/script>/).length).toBeGreaterThan(0)
})

test('simulated results are marked as simulated', async () => {
  await open()
  expect(screen.getByRole('note')).toHaveTextContent('Simulated')
})

test('corrections made by the rules are shown', async () => {
  await open()
  expect(screen.getByText('malicious lowered to suspicious')).toBeInTheDocument()
})

test('polling stops when the investigation is finished', async () => {
  vi.useFakeTimers()
  const running = { ...investigation, status: 'running', verdict: null }
  const routes: Record<string, unknown> = { [DETAIL]: running, [`${DETAIL}/report`]: report }
  const fetch = serve(routes)
  render(<InvestigationDetail id="inv-1" />)
  await act(() => vi.advanceTimersByTimeAsync(4000))
  expect(fetch.mock.calls.length).toBeGreaterThanOrEqual(3)
  routes[DETAIL] = investigation
  await act(() => vi.advanceTimersByTimeAsync(2000))
  const settled = fetch.mock.calls.length
  await act(() => vi.advanceTimersByTimeAsync(10000))
  expect(fetch.mock.calls.length).toBe(settled)
})

test('a failed investigation shows its reason', async () => {
  serve({ [DETAIL]: { ...investigation, status: 'failed', error: 'triage: credential rejected' } })
  render(<InvestigationDetail id="inv-1" />)
  expect(await screen.findByRole('alert')).toHaveTextContent('credential rejected')
})

test('a failed refresh is retried until the investigation finishes', async () => {
  vi.useFakeTimers()
  const fetch = finished()
  fetch.mockRejectedValueOnce(new TypeError('Failed to fetch'))
  render(<InvestigationDetail id="inv-1" />)
  await act(() => vi.advanceTimersByTimeAsync(100))
  expect(screen.getByRole('alert')).toBeInTheDocument()
  await act(() => vi.advanceTimersByTimeAsync(2000))
  expect(screen.getByText(report.summary)).toBeInTheDocument()
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})

test('hunting is shown with the other agents', async () => {
  await open()
  const progress = screen.getByRole('list', { name: 'Agent progress' })
  expect(progress).toHaveTextContent('Hunting: no model call')
})

test('the verdict buttons appear only when the investigation can be marked', async () => {
  await open()
  expect(screen.queryByRole('button', { name: 'Real attack' })).not.toBeInTheDocument()
})

test('a markable investigation offers the verdict buttons', async () => {
  serve({ [DETAIL]: { ...investigation, markable: true }, [`${DETAIL}/report`]: report })
  render(<InvestigationDetail id="inv-1" />)
  expect(await screen.findByRole('button', { name: 'Real attack' })).toBeInTheDocument()
})

test('a decision updates the graph', async () => {
  const seen = {
    ...report,
    evidence: [{ ...report.evidence[0], data: { user: 'mreyes', host: 'db-crm-01' } }],
  }
  const waiting = { ...investigation, status: 'awaiting_approval', actions: [action()] }
  const routes: Record<string, unknown> = {
    [DETAIL]: waiting,
    [`${DETAIL}/report`]: seen,
    '/api/approvals/a-1/decision': {},
  }
  serve(routes)
  render(<InvestigationDetail id="inv-1" />)
  const marked = await screen.findByRole('list', { name: 'Marked' })
  expect(marked).toHaveTextContent('isolate host: proposed')
  routes[DETAIL] = { ...waiting, actions: [action({ decision: 'approve', decidable: false })] }
  await userEvent.click(screen.getByRole('button', { name: /approve isolating/i }))
  await waitFor(() =>
    expect(screen.getByRole('list', { name: 'Marked' })).toHaveTextContent('isolate host: approved'),
  )
})
