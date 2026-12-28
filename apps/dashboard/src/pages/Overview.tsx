import { useEffect, useState } from 'react'
import { api } from '../api'
import { label, words } from '../components/text'
import type { OverviewFigures } from '../types'

const RANGES = [
  ['24h', '24 hours'],
  ['7d', '7 days'],
  ['30d', '30 days'],
  ['all', 'All'],
] as const

const duration = (seconds: number | null) => {
  if (seconds === null) return 'none yet'
  return seconds < 90 ? `${Math.round(seconds)} s` : `${(seconds / 60).toFixed(1)} min`
}

/** One hue for every bar: the label says which, the number says how many. */
function Bars({ title, counts }: { title: string; counts: [string, number][] }) {
  const most = Math.max(1, ...counts.map(([, count]) => count))
  return (
    <section>
      <h2 className="heading">{title}</h2>
      <ul aria-label={title} className="space-y-1 text-sm">
        {counts.map(([name, count]) => (
          <li key={name} className="grid grid-cols-[8rem_minmax(0,1fr)_3rem] items-center gap-2">
            <span>{name}</span>
            <span aria-hidden="true" className="h-3">
              <span
                className="block h-full rounded-r bg-accent"
                style={{ width: `${(count / most) * 100}%` }}
              />
            </span>
            <span className="text-right tabular-nums">{count}</span>
          </li>
        ))}
      </ul>
    </section>
  )
}

function Table({ title, head, rows }: { title: string; head: string[]; rows: string[][] }) {
  return (
    <section>
      <h2 className="heading">{title}</h2>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line text-muted">
              {head.map((name, column) => (
                <th key={name} className={`py-1 font-normal ${column ? 'text-right' : 'text-left'}`}>
                  {name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((cells) => (
              <tr key={cells[0]} className="border-b border-line">
                {cells.map((cell, column) => (
                  <td
                    key={head[column]}
                    className={`py-1 ${column ? 'pl-3 text-right tabular-nums' : 'break-all'}`}
                  >
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export function Overview() {
  const [range, setRange] = useState<string>('7d')
  const [figures, setFigures] = useState<OverviewFigures | null>(null)
  const [problem, setProblem] = useState('')

  useEffect(() => {
    let stale = false // a slower answer for another range must not replace this one
    api<OverviewFigures>(`/overview?range=${range}`)
      .then((found) => {
        if (!stale) setFigures(found)
      })
      .catch((error: Error) => {
        if (!stale) setProblem(error.message)
      })
    return () => {
      stale = true
    }
  }, [range])

  return (
    <main className="mx-auto max-w-5xl px-4 py-8">
      <h1 className="text-2xl font-semibold">Overview</h1>
      <div className="mt-4 flex flex-wrap gap-2" role="group" aria-label="Range">
        {RANGES.map(([value, name]) => (
          <button
            key={value}
            className={`button ${value === range ? 'bg-base-800 font-semibold' : ''}`}
            aria-pressed={value === range}
            onClick={() => {
              setProblem('')
              setRange(value)
            }}
          >
            {name}
          </button>
        ))}
      </div>
      {problem && (
        <p role="alert" className="mt-4 text-critical">
          {problem}
        </p>
      )}
      {figures && figures.range === range && (
        <>
          {figures.waiting_approval > 0 && (
            <p className="mt-4">
              <a className="link" href="#/approvals">
                {figures.waiting_approval} waiting for approval
              </a>
            </p>
          )}
          {figures.total === 0 ? (
            <p className="mt-6 text-muted">No investigations in this range.</p>
          ) : (
            <Figures figures={figures} />
          )}
        </>
      )}
    </main>
  )
}

function Figures({ figures }: { figures: OverviewFigures }) {
  const headline = [
    ['Investigations', String(figures.total)],
    ['Median time to report', duration(figures.median_seconds_to_report)],
    ['Failed', String(figures.failed)],
    ['Finished with errors', String(figures.with_errors)],
  ]
  return (
    <div className="mt-6 space-y-8">
      {figures.simulated > 0 && (
        <p role="note" className="rounded-md border border-medium p-3 text-medium">
          {figures.simulated} of {figures.total} are simulated: no model analysed them.
        </p>
      )}
      <dl className="flex flex-wrap gap-x-10 gap-y-3">
        {headline.map(([name, value]) => (
          <div key={name}>
            <dt className="text-sm text-muted">{name}</dt>
            <dd className="text-3xl font-semibold tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="grid gap-8 md:grid-cols-2">
        <Bars
          title="Verdicts"
          counts={(['malicious', 'suspicious', 'benign', 'inconclusive', 'none'] as const).map(
            (name) => [name === 'none' ? 'No verdict' : label(name), figures.by_verdict[name]],
          )}
        />
        <Bars
          title="Assessed risk"
          counts={(['critical', 'high', 'medium', 'low', 'not_assessed'] as const).map((name) => [
            label(name),
            figures.by_severity[name],
          ])}
        />
      </div>
      <Table
        title="Agents"
        head={['Agent', 'Model requests', 'Errors', 'Median model time']}
        rows={figures.agents.map((agent) => [
          words(agent.agent),
          String(agent.requests),
          String(agent.errors),
          `${(agent.median_ms / 1000).toFixed(1)} s`,
        ])}
      />
      <Table
        title="Models"
        head={['Model', 'Requests', 'Input tokens', 'Output tokens', 'Estimated cost']}
        rows={figures.models.map((model) => [
          model.model,
          String(model.requests),
          String(model.input_tokens),
          String(model.output_tokens),
          model.cost_usd === null ? 'unknown' : `$${model.cost_usd.toFixed(2)}`,
        ])}
      />
    </div>
  )
}
