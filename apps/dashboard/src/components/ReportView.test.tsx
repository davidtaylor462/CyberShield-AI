import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { report } from '../test/fixtures'
import type { Report } from '../types'
import { ReportView } from './ReportView'

function show(changes: Partial<Report> = {}) {
  const onPick = vi.fn()
  render(<ReportView report={{ ...report, ...changes }} picked={null} onPick={onPick} />)
  return onPick
}

const hunt: NonNullable<Report['hunt']> = {
  pivots: [{ field: 'source_ip', value: '198.51.100.61' }],
  events_checked: 3,
  event_ids: ['ev-9'],
  found: [
    {
      kind: 'user',
      name: 'lbarrett',
      evidence_ids: ['ev-9'],
      found_by: [{ field: 'source_ip', value: '198.51.100.61' }],
    },
  ],
}

const labelled = (...techniques: { id: string; name: string; tactic: string }[]) => ({
  findings: [{ ...report.findings[0], techniques }],
})

test('accounts found by hunting are listed with how they were found', async () => {
  const onPick = show({ hunt })
  const section = screen.getByRole('region', { name: 'Also affected' })
  expect(section).toHaveTextContent('User lbarrett')
  expect(section).toHaveTextContent('searched address 198.51.100.61')
  await userEvent.click(within(section).getByRole('button', { name: 'Show evidence ev-9' }))
  expect(onPick).toHaveBeenCalledWith('ev-9')
})

test('a hunt that found nobody says what it checked', () => {
  show({ hunt: { ...hunt, event_ids: [], found: [] } })
  expect(screen.getByRole('region', { name: 'Also affected' })).toHaveTextContent(
    'Hunting checked 3 other events and found no further account or host.',
  )
})

test('a report without the newer fields renders', () => {
  show()
  expect(screen.queryByRole('region', { name: 'Also affected' })).toBeNull()
  expect(screen.queryByText(/Reputation checked with/)).toBeNull()
})

test('techniques link to ATT&CK and are summed by tactic', () => {
  show(
    labelled(
      { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access, Persistence' },
      { id: 'T1110.003', name: 'Password Spraying', tactic: 'Credential Access' },
    ),
  )
  const [link] = screen.getAllByRole('link', { name: 'T1078 Valid Accounts' })
  expect(link).toHaveAttribute('href', 'https://attack.mitre.org/techniques/T1078/')
  expect(link).toHaveAttribute('rel', 'noreferrer')
  expect(screen.getByRole('link', { name: 'T1110.003 Password Spraying' })).toHaveAttribute(
    'href',
    'https://attack.mitre.org/techniques/T1110/003/',
  )
  const tactics = screen.getByRole('region', { name: 'Techniques seen' })
  expect(tactics).toHaveTextContent('Persistence: Valid Accounts')
  expect(tactics).toHaveTextContent('Credential Access: Password Spraying')
})

test('an ID that is not a technique ID is never a link', () => {
  show(labelled({ id: 'javascript:alert(1)', name: 'x', tactic: 'y' }))
  expect(screen.queryByRole('link')).toBeNull()
})

test('real reputation sources are named', () => {
  show({ reputation_sources: ['abuseipdb', 'virustotal'] })
  expect(screen.getByText('Reputation checked with AbuseIPDB, VirusTotal.')).toBeInTheDocument()
})
