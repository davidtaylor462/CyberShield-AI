import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import App from '../App'
import { setToken } from '../api'
import { action, serve } from '../test/fixtures'

test('approvals page lists pending actions with a link to the investigation', async () => {
  serve({ '/api/approvals': { items: [{ ...action(), rule_name: 'unfamiliar_login' }] } })
  setToken('t')
  location.hash = '#/approvals'
  render(<App />)
  expect(await screen.findByText(/Isolate db-crm-01/)).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'unfamiliar login' })).toHaveAttribute(
    'href',
    '#/investigations/inv-1',
  )
})

test('an empty queue says so', async () => {
  serve({ '/api/approvals': { items: [] } })
  setToken('t')
  location.hash = '#/approvals'
  render(<App />)
  expect(await screen.findByText('Nothing is waiting for a decision.')).toBeInTheDocument()
})
