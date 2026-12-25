import { useState } from 'react'
import { api, ApiError } from '../api'
import type { Action } from '../types'
import { approveLabel, title } from './actions'

function advice(item: Action) {
  if (item.recommended === null) return 'No recommendation'
  return `${item.recommended ? 'Recommended' : 'Not recommended'}: ${item.reason}`
}

function facts(item: Action) {
  const found = []
  if (item.criticality !== null) found.push(`Criticality ${item.criticality} of 4`)
  if (item.inventory === 'not_listed') found.push('Not in the inventory')
  if (item.inventory === 'unknown') found.push('The inventory could not be read')
  if (item.other_events === null) found.push('Other events unknown')
  else if (item.other_events === 1) found.push('1 other event involves it')
  else found.push(`${item.other_events} other events involve it`)
  return `${found.join('. ')}.`
}

function outcome(item: Action) {
  if (item.decision === 'reject') return 'Rejected'
  if (item.decision === null) return null
  if (item.execution_status === 'failed') return `Failed: ${item.execution_error}`
  const checked = {
    verified: 'Verified in the simulation',
    not_verified: 'Not verified',
  }
  const ran = item.execution_status === 'already_in_place' ? 'Already in place. ' : ''
  return item.verification ? ran + checked[item.verification] : 'Approved'
}

interface Props {
  actions: Action[]
  onDecided: () => void
  onPickEvidence: (id: string) => void
}

export function ResponseSection({ actions, onDecided, onPickEvidence }: Props) {
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const open = actions.filter((item) => item.decidable)

  async function decide(items: Action[], decision: 'approve' | 'reject') {
    setBusy(true)
    setProblem('')
    try {
      for (const item of items)
        await api(`/approvals/${item.id}/decision`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ decision, note: notes[item.id] || undefined }),
        })
    } catch (error) {
      const taken = error instanceof ApiError && error.status === 409
      setProblem(taken ? 'That action was already decided.' : (error as Error).message)
    }
    setBusy(false)
    onDecided()
  }

  return (
    <section aria-label="Response" className="mt-6">
      <h2 className="heading">Response</h2>
      {open.length > 0 && (
        <p className="mb-3 max-w-prose text-sm text-muted">
          Nothing runs until every action has a decision. All actions are simulated.
        </p>
      )}
      {problem && (
        <p role="alert" className="mb-3 text-critical">
          {problem}
        </p>
      )}
      <ul className="divide-y divide-line border-y border-line">
        {actions.map((item) => (
          <li key={item.id} className="py-4">
            <h3 className="font-medium break-all">{title(item)}</h3>
            <p className="mt-1 max-w-prose">{advice(item)}</p>
            <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-muted">
              <span>{facts(item)}</span>
              {item.evidence_ids.map((id) => (
                <button
                  key={id}
                  className="id"
                  aria-label={`Show evidence ${id}`}
                  onClick={() => onPickEvidence(id)}
                >
                  {id}
                </button>
              ))}
            </p>
            {outcome(item) && <p className="mt-2 font-medium break-words">{outcome(item)}</p>}
            {item.note && <p className="mt-1 text-sm break-words">Note: {item.note}</p>}
            {item.manual_step && (
              <p className="mt-1 text-sm break-all">Do by hand: {item.manual_step}</p>
            )}
            {item.decidable && (
              <div className="mt-3 flex flex-wrap items-end gap-2">
                <label className="text-sm text-muted">
                  Note (optional)
                  <input
                    maxLength={500}
                    value={notes[item.id] ?? ''}
                    onChange={(event) => setNotes({ ...notes, [item.id]: event.target.value })}
                    className="mt-1 block w-64 max-w-full rounded-md border border-line bg-base-800 p-1.5 text-ink"
                  />
                </label>
                <button
                  className="button max-w-full break-all"
                  disabled={busy}
                  onClick={() => void decide([item], 'approve')}
                >
                  {approveLabel(item)}
                </button>
                <button
                  className="button"
                  disabled={busy}
                  onClick={() => void decide([item], 'reject')}
                >
                  Reject
                </button>
              </div>
            )}
          </li>
        ))}
      </ul>
      {open.length > 1 && (
        <button
          className="button mt-3"
          disabled={busy}
          onClick={() => void decide(open, 'reject')}
        >
          Reject the rest
        </button>
      )}
    </section>
  )
}
