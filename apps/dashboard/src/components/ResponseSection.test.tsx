import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { InvestigationDetail } from '../pages/InvestigationDetail'
import { action, investigation, report, serve } from '../test/fixtures'
import type { Action } from '../types'
import { ResponseSection } from './ResponseSection'

const DECIDE = '/api/approvals/a-1/decision'
const DETAIL = '/api/investigations/inv-1'

function show(actions: Action[]) {
  const onDecided = vi.fn()
  const onPickEvidence = vi.fn()
  render(
    <ResponseSection actions={actions} onDecided={onDecided} onPickEvidence={onPickEvidence} />,
  )
  return { onDecided, onPickEvidence }
}

const posted = (fetch: ReturnType<typeof serve>) =>
  fetch.mock.calls.map(([path, init]) => [path, JSON.parse(String(init?.body))])

test('each action shows target, advice, facts and named buttons', () => {
  show([
    action(),
    action({ id: 'a-2', action: 'block_ip', target_type: 'ip', target: '203.0.113.88',
             inventory: null, criticality: null, other_events: 2, recommended: false,
             reason: 'Shared address.' }),
    action({ id: 'a-3', action: 'revoke_sessions', target_type: 'user', target: 'dv',
             inventory: 'not_listed', criticality: null, recommended: null, reason: null }),
    action({ id: 'a-4', action: 'reset_password', target_type: 'user', target: 'dv' }),
  ])
  const [host, address, sessions] = screen.getAllByRole('listitem')
  expect(host).toHaveTextContent('Recommended: Data left this server.')
  expect(host).toHaveTextContent('Criticality 4 of 4')
  expect(address).toHaveTextContent('Not recommended: Shared address.')
  expect(address).toHaveTextContent('2 other events involve it')
  expect(sessions).toHaveTextContent('No recommendation')
  expect(sessions).toHaveTextContent('Not in the inventory')
  for (const name of ['Approve isolating db-crm-01', 'Approve blocking 203.0.113.88',
                      'Approve revoking sessions for dv', 'Approve resetting the password of dv'])
    expect(screen.getByRole('button', { name })).toBeInTheDocument()
  expect(screen.getAllByRole('button', { name: 'Reject' })).toHaveLength(4)
})

test('approving posts the decision with its note', async () => {
  const fetch = serve({ [DECIDE]: { remaining: 0 } })
  const { onDecided, onPickEvidence } = show([action()])
  await userEvent.click(screen.getByRole('button', { name: 'Show evidence ev-1' }))
  expect(onPickEvidence).toHaveBeenCalledWith('ev-1')
  await userEvent.type(screen.getByLabelText('Note (optional)'), 'checked')
  await userEvent.click(screen.getByRole('button', { name: 'Approve isolating db-crm-01' }))
  expect(posted(fetch)).toEqual([[DECIDE, { decision: 'approve', note: 'checked' }]])
  expect(fetch.mock.calls[0][1]?.headers).toMatchObject({ 'Content-Type': 'application/json' })
  expect(onDecided).toHaveBeenCalled()
})

test('reject the rest rejects only the undecided actions', async () => {
  const fetch = serve({ [DECIDE]: {}, '/api/approvals/a-3/decision': {} })
  show([
    action(),
    action({ id: 'a-2', target: 'other', decision: 'approve', decidable: false }),
    action({ id: 'a-3', target: 'third' }),
  ])
  await userEvent.click(screen.getByRole('button', { name: 'Reject the rest' }))
  expect(posted(fetch).map(([path, body]) => [path, body.decision])).toEqual([
    [DECIDE, 'reject'],
    ['/api/approvals/a-3/decision', 'reject'],
  ])
})

test('a 409 reloads the actions and says it was already decided', async () => {
  vi.stubGlobal('fetch', vi.fn(async () =>
    new Response(JSON.stringify({ error: { message: 'x' } }), { status: 409 })))
  const { onDecided } = show([action()])
  await userEvent.click(screen.getByRole('button', { name: 'Reject' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('already decided')
  expect(onDecided).toHaveBeenCalled()
})

test('outcomes and manual steps are shown', () => {
  const approved = { decision: 'approve' as const, decidable: false }
  show([
    action({ ...approved, execution_status: 'done', verification: 'verified' }),
    action({ ...approved, id: 'a-2', execution_status: 'done', verification: 'not_verified',
             manual_step: 'Disconnect it.' }),
    action({ ...approved, id: 'a-3', execution_status: 'failed', execution_error: 'boom' }),
    action({ ...approved, id: 'a-4', execution_status: 'already_in_place',
             verification: 'verified' }),
    action({ id: 'a-5', decision: 'reject', decidable: false }),
  ])
  const [verified, missed, failed, already, rejected] = screen.getAllByRole('listitem')
  expect(verified).toHaveTextContent('Verified in the simulation')
  expect(missed).toHaveTextContent('Not verified')
  expect(missed).toHaveTextContent('Do by hand: Disconnect it.')
  expect(failed).toHaveTextContent('Failed: boom')
  expect(already).toHaveTextContent('Already in place')
  expect(rejected).toHaveTextContent('Rejected')
  expect(screen.queryByText(/contained|attack stopped/i)).not.toBeInTheDocument()
})

test('actions that take no decision have no buttons', () => {
  show([action({ decidable: false })])
  expect(screen.queryByRole('button', { name: /Approve|Reject/ })).not.toBeInTheDocument()
})

test('hostile target text is shown as text', () => {
  const target = '<img src=x onerror=alert(1)>\n' + 'a'.repeat(500)
  const { container } = render(
    <ResponseSection actions={[action({ target })]} onDecided={vi.fn()}
                     onPickEvidence={vi.fn()} />,
  )
  expect(container.querySelector('img')).toBeNull()
  expect(within(screen.getByRole('listitem')).getByRole('heading').textContent).toContain(target)
})

test('approving on the detail page resumes polling', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const waiting = { ...investigation, status: 'awaiting_approval', actions: [action()] }
  const routes: Record<string, unknown> = {
    [DETAIL]: waiting,
    [`${DETAIL}/report`]: report,
    [DECIDE]: {},
  }
  const fetch = serve(routes)
  render(<InvestigationDetail id="inv-1" />)
  const approve = await screen.findByRole('button', { name: 'Approve isolating db-crm-01' })
  const running = action({ decision: 'approve', decidable: false })
  routes[DETAIL] = { ...investigation, status: 'running', actions: [running] }
  await userEvent.click(approve)
  // The report stays on screen while the approved action runs.
  expect(await screen.findByText('Approved')).toBeInTheDocument()
  expect(screen.getByText(report.summary)).toBeInTheDocument()
  const before = fetch.mock.calls.length
  await act(() => vi.advanceTimersByTimeAsync(4000))
  expect(fetch.mock.calls.length).toBeGreaterThan(before)
})

test('progress includes response planning', async () => {
  serve({ [DETAIL]: investigation, [`${DETAIL}/report`]: report })
  render(<InvestigationDetail id="inv-1" />)
  const progress = await screen.findByRole('list', { name: 'Agent progress' })
  expect(progress).toHaveTextContent('Response planning: no model call')
})
