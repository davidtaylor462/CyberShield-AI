import type { ReactNode } from 'react'
import type { Hunt, Pivot } from '../types'
import { label } from './text'

const FIELD = { source_ip: 'address', user: 'user', host: 'host' }
const searched = (pivots: Pivot[]) =>
  pivots.map((pivot) => `${FIELD[pivot.field]} ${pivot.value}`).join(' and ')

export function AlsoAffected({ hunt, cite }: { hunt: Hunt; cite: (id: string) => ReactNode }) {
  return (
    <section aria-labelledby="hunt-heading">
      <h2 id="hunt-heading" className="heading">
        Also affected
      </h2>
      {hunt.found.length === 0 ? (
        <p className="text-muted">
          Hunting checked {hunt.events_checked} other events and found no further account or host.
        </p>
      ) : (
        <ul className="space-y-3">
          {hunt.found.map((item) => (
            <li key={`${item.kind}:${item.name}`} className="border-l-4 border-high pl-3">
              <p className="break-words">
                {label(item.kind)} <span className="font-mono">{item.name}</span>
              </p>
              <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-muted">
                <span>Found when hunting searched {searched(item.found_by)}</span>
                {item.evidence_ids.map(cite)}
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
