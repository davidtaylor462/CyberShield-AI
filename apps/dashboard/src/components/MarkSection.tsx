import { useState } from 'react'
import { api } from '../api'
import type { Mark, Outcome } from '../types'
import { OUTCOMES } from './text'

interface Props {
  id: string
  mark: Mark | null
  onSaved: () => void
}

export function MarkSection({ id, mark, onSaved }: Props) {
  const [note, setNote] = useState(mark?.note ?? '')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')

  async function send(init: RequestInit) {
    setBusy(true)
    setProblem('')
    try {
      await api(`/investigations/${id}/mark`, init)
      if (init.method === 'DELETE') setNote('')
      onSaved()
    } catch (error) {
      setProblem((error as Error).message)
    }
    setBusy(false)
  }

  const save = (outcome: Outcome) =>
    send({
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ outcome, note: note || undefined }),
    })

  return (
    <section aria-label="Your verdict" className="mt-6">
      <h2 className="heading">Your verdict</h2>
      <p className="mb-3 max-w-prose text-sm text-muted">
        Later investigations that resemble this one will see your mark and note.
      </p>
      {problem && (
        <p role="alert" className="mb-3 text-critical">
          {problem}
        </p>
      )}
      <label className="block max-w-prose text-sm">
        Note on your verdict
        <textarea
          className="border-line mt-1 block w-full rounded-md border bg-base-800 p-2"
          maxLength={500}
          rows={2}
          value={note}
          onChange={(event) => setNote(event.target.value)}
        />
      </label>
      <div className="mt-3 flex flex-wrap gap-3">
        {(Object.keys(OUTCOMES) as Outcome[]).map((outcome) => (
          <button
            key={outcome}
            className={`button ${mark?.outcome === outcome ? 'bg-accent !text-base-900' : ''}`}
            aria-pressed={mark?.outcome === outcome}
            disabled={busy}
            onClick={() => save(outcome)}
          >
            {OUTCOMES[outcome]}
          </button>
        ))}
        {mark && note !== (mark.note ?? '') && (
          <button className="button" disabled={busy} onClick={() => save(mark.outcome)}>
            Save note
          </button>
        )}
        {mark && (
          <button
            className="link text-sm"
            disabled={busy}
            onClick={() => send({ method: 'DELETE' })}
          >
            Clear mark
          </button>
        )}
      </div>
    </section>
  )
}
