import { render, screen, within } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { InvestigationDetail } from '../pages/InvestigationDetail'
import { InvestigationList } from '../pages/InvestigationList'
import { investigation, serve } from '../test/fixtures'
import { IntakeLine } from './IntakeLine'

const STATUS = {
  enabled: true,
  connected: true,
  limited: false,
  received: 12,
  unreadable: 0,
  expired: 0,
  waiting: 0,
  started_hour: 1,
  per_hour: 6,
  started_day: 1,
  per_day: 20,
}
const live = { ...investigation, alert: { ...investigation.alert, source: 'wazuh' } }

test('shows nothing when intake is off', async () => {
  const fetch = serve({ '/api/intake': { enabled: false } })
  const { container } = render(<IntakeLine />)
  await vi.waitFor(() => expect(fetch).toHaveBeenCalled())
  expect(container).toBeEmptyDOMElement()
})

test('counts what arrived and what was started', async () => {
  serve({ '/api/intake': STATUS })
  render(<IntakeLine />)
  expect(
    await screen.findByText('Live alerts: 12 received, 1 of 6 investigations this hour.'),
  ).toBeInTheDocument()
})

test('says why alerts are waiting', async () => {
  serve({ '/api/intake': { ...STATUS, waiting: 3, limited: true, started_hour: 6 } })
  render(<IntakeLine />)
  expect(
    await screen.findByText(/3 alerts waiting: the limit on investigations is reached\./),
  ).toBeInTheDocument()
})

test('says when alerts were dropped or unreadable', async () => {
  serve({ '/api/intake': { ...STATUS, expired: 2, unreadable: 1 } })
  render(<IntakeLine />)
  expect(
    await screen.findByText(/2 expired without investigation\. 1 message unreadable\./),
  ).toBeInTheDocument()
})

test('says when Kafka is unreachable', async () => {
  serve({ '/api/intake': { ...STATUS, connected: false } })
  render(<IntakeLine />)
  expect(await screen.findByText(/Live alerts: not connected\./)).toBeInTheDocument()
})

test('a Wazuh investigation names its source', async () => {
  serve({
    '/api/investigations': { items: [live], next_cursor: null },
    '/api/investigations/inv-1': live,
  })
  const list = render(<InvestigationList />)
  const row = (await screen.findByText('mreyes')).closest('tr')!
  expect(within(row).getByText('wazuh')).toBeInTheDocument()
  list.unmount()
  render(<InvestigationDetail id="inv-1" />)
  expect(await screen.findByText('Source: wazuh')).toBeInTheDocument()
})
