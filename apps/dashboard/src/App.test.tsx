import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import App from './App'
import { serve } from './test/fixtures'

test('asks for the token once and keeps it for the session', async () => {
  const fetch = serve({ '/api/investigations': { items: [], next_cursor: null } })
  render(<App />)
  await userEvent.type(screen.getByLabelText('API token'), 'secret-token')
  await userEvent.click(screen.getByRole('button', { name: 'Open dashboard' }))
  await screen.findByText(/No investigations yet/)
  expect(sessionStorage.getItem('apiToken')).toBe('secret-token')
  const headers = fetch.mock.calls[0][1]?.headers as Record<string, string>
  expect(headers.Authorization).toBe('Bearer secret-token')
})

test('the overview has a route, and navigation is on every page', async () => {
  sessionStorage.setItem('apiToken', 't')
  serve({})
  location.hash = '#/overview'
  render(<App />)
  expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
  const nav = screen.getByRole('navigation')
  expect(nav).toHaveTextContent('InvestigationsOverviewApprovals')
  expect(screen.getByRole('link', { name: 'Overview' })).toHaveAttribute('aria-current', 'page')
  await userEvent.click(screen.getByRole('link', { name: 'Approvals' }))
  await screen.findByRole('heading', { name: 'Approvals' })
  expect(screen.getByRole('navigation')).toBeInTheDocument()
  location.hash = ''
})
