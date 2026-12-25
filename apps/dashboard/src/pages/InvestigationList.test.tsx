import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import { investigation, serve } from '../test/fixtures'
import { InvestigationList } from './InvestigationList'

const LIST = { items: [investigation], next_cursor: null }
const SCENARIOS = { items: ['compromised_account', 'legitimate_travel'] }

test('list shows status, verdict and severity, and has a run button per scenario', async () => {
  serve({ '/api/investigations': LIST, '/api/scenarios': SCENARIOS })
  render(<InvestigationList />)
  const row = (await screen.findByText('mreyes')).closest('tr')!
  for (const text of ['Completed', 'Suspicious', 'High'])
    expect(within(row).getByText(text)).toBeInTheDocument()
  expect(await screen.findByRole('button', { name: 'Run compromised account' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Run legitimate travel' })).toBeInTheDocument()
})

test('running a scenario posts and opens the new investigation', async () => {
  const fetch = serve({
    '/api/investigations': LIST,
    '/api/scenarios': SCENARIOS,
    '/api/scenarios/compromised_account': { investigation_id: 'inv-2' },
  })
  render(<InvestigationList />)
  await userEvent.click(await screen.findByRole('button', { name: 'Run compromised account' }))
  expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true)
  expect(location.hash).toBe('#/investigations/inv-2')
})

test('without demo mode there are no run buttons and no error', async () => {
  serve({ '/api/investigations': LIST })
  render(<InvestigationList />)
  await screen.findByText('mreyes')
  expect(screen.queryByRole('button', { name: /^Run/ })).not.toBeInTheDocument()
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})
