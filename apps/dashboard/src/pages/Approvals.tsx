import { useEffect, useState } from 'react'
import { api } from '../api'
import { title } from '../components/actions'
import { words } from '../components/text'
import type { PendingAction } from '../types'

export function Approvals() {
  const [items, setItems] = useState<PendingAction[] | null>(null)
  const [problem, setProblem] = useState('')

  useEffect(() => {
    api<{ items: PendingAction[] }>('/approvals')
      .then((found) => setItems(found.items))
      .catch((error: Error) => setProblem(error.message))
  }, [])

  return (
    <main className="mx-auto max-w-5xl px-4 py-8">
      <a className="link text-sm" href="#/">
        All investigations
      </a>
      <h1 className="mt-4 text-2xl font-semibold">Approvals</h1>
      {problem && (
        <p role="alert" className="mt-4 text-critical">
          {problem}
        </p>
      )}
      {items?.length === 0 && <p className="mt-6 text-muted">Nothing is waiting for a decision.</p>}
      {items && items.length > 0 && (
        <ul className="mt-6 divide-y divide-line border-y border-line">
          {items.map((item) => (
            <li key={item.id} className="py-3">
              <p className="font-medium break-all">{title(item)}</p>
              <p className="text-sm text-muted">
                From{' '}
                <a className="link" href={`#/investigations/${item.investigation_id}`}>
                  {words(item.rule_name)}
                </a>
                . Open it to read the evidence and decide.
              </p>
            </li>
          ))}
        </ul>
      )}
    </main>
  )
}
