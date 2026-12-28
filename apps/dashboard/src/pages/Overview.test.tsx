import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import { serve } from '../test/fixtures'
import type { OverviewFigures } from '../types'
import { Overview } from './Overview'

const figures: OverviewFigures = {
  range: '7d', total: 3, simulated: 2, waiting_approval: 1, failed: 1, with_errors: 0,
  by_verdict: { malicious: 2, suspicious: 0, benign: 0, inconclusive: 0, none: 1 },
  by_severity: { low: 0, medium: 0, high: 1, critical: 1, not_assessed: 1 },
  median_seconds_to_report: 42.4,
  agents: [{ agent: 'log_analysis', requests: 6, errors: 1, median_ms: 2500 }],
  models: [
    { model: 'simulated', requests: 5, input_tokens: 0, output_tokens: 0, cost_usd: 0 },
    { model: 'mystery', requests: 1, input_tokens: 100, output_tokens: 10, cost_usd: null },
  ],
}
const URL = '/api/overview?range=7d'
const row = (name: RegExp) => screen.getByRole('row', { name })

test('shows counts, time to report, agents and cost', async () => {
  serve({ [URL]: figures })
  render(<Overview />)
  const verdicts = await screen.findByRole('list', { name: 'Verdicts' })
  expect(within(verdicts).getByText('Malicious').closest('li')).toHaveTextContent('2')
  expect(within(verdicts).getByText('No verdict').closest('li')).toHaveTextContent('1')
  expect(screen.getByRole('list', { name: 'Assessed risk' })).toHaveTextContent('Not assessed')
  expect(screen.getByText('42 s')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: '1 waiting for approval' })).toHaveAttribute(
    'href', '#/approvals')
  expect(row(/log analysis/i)).toHaveTextContent('2.5 s')
  expect(row(/simulated/)).toHaveTextContent('$0.00')
  expect(row(/mystery/)).toHaveTextContent('unknown')
})

test('says how many are simulated', async () => {
  serve({ [URL]: figures })
  render(<Overview />)
  expect(
    await screen.findByText('2 of 3 are simulated: no model analysed them.'),
  ).toBeInTheDocument()
})

test('an empty range says so', async () => {
  serve({ [URL]: { ...figures, total: 0, simulated: 0, agents: [], models: [] } })
  render(<Overview />)
  expect(await screen.findByText('No investigations in this range.')).toBeInTheDocument()
  expect(screen.queryByRole('table')).not.toBeInTheDocument()
})

test('choosing a range asks for it', async () => {
  serve({ [URL]: figures, '/api/overview?range=30d': { ...figures, range: '30d', total: 9 } })
  render(<Overview />)
  await screen.findByRole('list', { name: 'Verdicts' })
  await userEvent.click(screen.getByRole('button', { name: '30 days' }))
  expect(await screen.findByText('9')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '30 days' })).toHaveAttribute('aria-pressed', 'true')
})

test('an error is shown', async () => {
  serve({})
  render(<Overview />)
  expect(await screen.findByRole('alert')).toHaveTextContent('not found')
})

test('figures of one range are not left under another', async () => {
  serve({ [URL]: figures })
  render(<Overview />)
  await screen.findByRole('list', { name: 'Verdicts' })
  await userEvent.click(screen.getByRole('button', { name: '30 days' }))
  expect(await screen.findByRole('alert')).toBeInTheDocument()
  expect(screen.queryByRole('list', { name: 'Verdicts' })).not.toBeInTheDocument()
})
