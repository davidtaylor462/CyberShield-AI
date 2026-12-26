import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { serve } from '../test/fixtures'
import { MarkSection } from './MarkSection'

const URL = '/api/investigations/inv-1/mark'
const saved = { outcome: 'false_alarm' as const, note: 'Backup job.', marked_at: '2026-12-20T10:00:00Z' }

test('marking sends the outcome and the note, then reloads', async () => {
  const mock = serve({ [URL]: {} })
  const onSaved = vi.fn()
  render(<MarkSection id="inv-1" mark={null} onSaved={onSaved} />)
  await userEvent.type(screen.getByRole('textbox', { name: 'Note on your verdict' }), 'Confirmed by phone.')
  await userEvent.click(screen.getByRole('button', { name: 'Real attack' }))
  const [path, init] = mock.mock.calls[0]
  expect([path, init?.method]).toEqual([URL, 'PUT'])
  expect(JSON.parse(String(init?.body))).toEqual({
    outcome: 'real_attack',
    note: 'Confirmed by phone.',
  })
  expect(onSaved).toHaveBeenCalled()
})

test('the saved mark is shown and can be cleared', async () => {
  const mock = serve({ [URL]: {} })
  render(<MarkSection id="inv-1" mark={saved} onSaved={() => {}} />)
  expect(screen.getByRole('button', { name: 'False alarm' })).toHaveAttribute('aria-pressed', 'true')
  expect(screen.getByRole('button', { name: 'Real attack' })).toHaveAttribute('aria-pressed', 'false')
  expect(screen.getByRole('textbox', { name: 'Note on your verdict' })).toHaveValue('Backup job.')
  await userEvent.click(screen.getByRole('button', { name: 'Clear mark' }))
  expect(mock.mock.calls[0][1]?.method).toBe('DELETE')
})

test('nothing to clear before a mark, and a refusal is shown', async () => {
  serve({})
  const onSaved = vi.fn()
  render(<MarkSection id="inv-1" mark={null} onSaved={onSaved} />)
  expect(screen.queryByRole('button', { name: 'Clear mark' })).not.toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Real attack' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('not found')
  expect(onSaved).not.toHaveBeenCalled()
})

test('an edited note can be saved under the same mark', async () => {
  const mock = serve({ [URL]: {} })
  render(<MarkSection id="inv-1" mark={saved} onSaved={() => {}} />)
  expect(screen.queryByRole('button', { name: 'Save note' })).not.toBeInTheDocument()
  await userEvent.type(screen.getByRole('textbox', { name: 'Note on your verdict' }), ' Weekly.')
  await userEvent.click(screen.getByRole('button', { name: 'Save note' }))
  expect(JSON.parse(String(mock.mock.calls[0][1]?.body))).toEqual({
    outcome: 'false_alarm',
    note: 'Backup job. Weekly.',
  })
})

test('a note is kept when clearing the mark fails', async () => {
  serve({})
  render(<MarkSection id="inv-1" mark={saved} onSaved={() => {}} />)
  await userEvent.click(screen.getByRole('button', { name: 'Clear mark' }))
  expect(await screen.findByRole('alert')).toBeInTheDocument()
  expect(screen.getByRole('textbox', { name: 'Note on your verdict' })).toHaveValue('Backup job.')
})
