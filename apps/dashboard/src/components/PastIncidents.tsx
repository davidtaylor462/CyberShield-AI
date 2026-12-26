import type { PastIncident } from '../types'
import { title } from './actions'
import { OUTCOMES, time, words } from './text'

function result(item: PastIncident['actions'][number]) {
  const decided = item.decision ? { approve: 'approved', reject: 'rejected' }[item.decision] : null
  const ran = item.execution_status === 'failed' ? 'failed' : item.verification
  return [decided ?? 'not decided', ran && words(ran)].filter(Boolean).join(', ')
}

export function PastIncidents({ incidents }: { incidents: PastIncident[] }) {
  return (
    <section aria-labelledby="past-heading">
      <h2 id="past-heading" className="heading">
        Similar past incidents
      </h2>
      <ul className="space-y-4">
        {incidents.map((item, index) => (
          <li
            key={index}
            className={`border-l-4 pl-3 ${
              item.outcome === 'real_attack' ? 'border-high' : 'border-low'
            }`}
          >
            <p className="break-words">
              <strong className="font-medium">{OUTCOMES[item.outcome]}</strong>:{' '}
              {words(item.rule_name)}, marked {time(item.marked_at)}
            </p>
            <p className="text-sm text-muted break-words">Matched on: {item.reasons.join(', ')}</p>
            <p className="mt-1 max-w-prose">{item.summary}</p>
            {item.note && <p className="mt-1 text-sm break-words">Note: {item.note}</p>}
            {item.actions.length > 0 && (
              <ul className="mt-1 text-sm text-muted">
                {item.actions.map((action) => (
                  <li key={`${action.action}:${action.target}`} className="break-all">
                    {title(action)}: {result(action)}
                  </li>
                ))}
              </ul>
            )}
            {item.investigation_id && (
              <a className="link text-sm" href={`#/investigations/${item.investigation_id}`}>
                Open that investigation
              </a>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}
