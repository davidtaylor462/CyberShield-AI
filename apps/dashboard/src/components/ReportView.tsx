import { useEffect, useRef } from 'react'
import type { Finding, Report } from '../types'
import { AlsoAffected } from './AlsoAffected'
import { PastIncidents } from './PastIncidents'
import { TacticSummary, TechniqueLink } from './Techniques'
import { label, time, words } from './text'

const SOURCES: Record<string, string> = {
  abuseipdb: 'AbuseIPDB',
  virustotal: 'VirusTotal',
  otx: 'OTX',
}

function Cite({ id, selected, onPick }: { id: string; selected: boolean; onPick: () => void }) {
  return (
    <button
      className={`id ${selected ? 'bg-accent text-base-900' : ''}`}
      aria-label={`Show evidence ${id}`}
      aria-pressed={selected}
      onClick={onPick}
    >
      {id}
    </button>
  )
}

function Bullets({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null
  return (
    <section>
      <h2 className="heading">{title}</h2>
      <ul className="list-disc space-y-1 pl-5">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </section>
  )
}

interface Props {
  report: Report
  picked: string | null
  onPick: (id: string) => void
}

export function ReportView({ report, picked, onPick: setPicked }: Props) {
  const evidence = report.evidence.find((item) => item.id === picked)
  const panel = useRef<HTMLElement>(null)
  // On a narrow screen the panel is below the report.
  useEffect(() => {
    if (picked) panel.current?.scrollIntoView?.({ block: 'nearest' })
  }, [picked])
  const ratings = report.risk.ratings
  const cite = (id: string) => (
    <Cite key={id} id={id} selected={id === picked} onPick={() => setPicked(id)} />
  )
  const finding = (item: Finding, index: number) => (
    <li
      key={index}
      className={`border-l-4 pl-3 ${
        item.basis === 'observed' ? 'border-accent' : 'border-dashed border-muted'
      }`}
    >
      <p>{item.statement}</p>
      <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-muted">
        <span>
          {label(item.basis)}, {item.confidence} confidence, from {words(item.agent)}
        </span>
        {item.evidence_ids.map(cite)}
      </p>
      {item.techniques && item.techniques.length > 0 && (
        <p className="mt-1 flex flex-wrap gap-x-3 text-sm">
          {item.techniques.map((technique) => (
            <TechniqueLink key={technique.id} technique={technique} />
          ))}
        </p>
      )}
    </li>
  )

  return (
    <div className="mt-6 grid gap-8 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div className="space-y-8">
        <p className="max-w-prose text-lg">{report.summary}</p>
        {report.hunt && <AlsoAffected hunt={report.hunt} cite={cite} />}
        {report.past_incidents && report.past_incidents.length > 0 && (
          <PastIncidents incidents={report.past_incidents} />
        )}
        {ratings && (
          <section>
            <h2 className="heading">Business impact</h2>
            <p className="max-w-prose">{ratings.business_impact}</p>
            <ul className="mt-3 space-y-1 text-sm">
              {(
                [
                  ['Privilege', ratings.privilege],
                  ['Data sensitivity', ratings.data_sensitivity],
                ] as const
              ).map(([name, rating]) => (
                <li key={name} className="flex flex-wrap items-center gap-2">
                  <span>
                    {name}: {rating.level}
                  </span>
                  {rating.evidence_ids.map(cite)}
                </li>
              ))}
            </ul>
          </section>
        )}
        <Bullets title="Corrections made by the rules" items={report.downgrades} />
        <section>
          <h2 className="heading">Timeline</h2>
          {report.timeline.length === 0 && <p className="text-muted">No dated evidence.</p>}
          <ol className="space-y-3 border-l border-line pl-4">
            {report.timeline.map((entry) => (
              <li key={entry.id}>
                <p className="text-sm text-muted">
                  {time(entry.observed_at)}, {words(entry.category)}
                </p>
                <button className="text-left hover:underline" onClick={() => setPicked(entry.id)}>
                  {entry.summary}
                </button>
              </li>
            ))}
          </ol>
        </section>
        <TacticSummary findings={report.findings} />
        <section>
          <h2 className="heading">Findings</h2>
          {report.findings.length === 0 && <p className="text-muted">No findings.</p>}
          <ul className="space-y-4">{report.findings.map(finding)}</ul>
        </section>
        <Bullets title="What is not known" items={report.uncertainties} />
        <Bullets title="Suggested next steps" items={report.next_steps} />
        <Bullets
          title="Agents that failed"
          items={report.errors.map((e) => `${words(e.agent)}: ${e.reason}`)}
        />
        {report.reputation_sources && report.reputation_sources.length > 0 && (
          <p className="text-sm text-muted">
            Reputation checked with{' '}
            {report.reputation_sources.map((name) => SOURCES[name] ?? name).join(', ')}.
          </p>
        )}
        <p className="text-sm text-muted">
          {report.usage.calls} model calls, {report.usage.input_tokens} input and{' '}
          {report.usage.output_tokens} output tokens,{' '}
          {(report.usage.latency_ms / 1000).toFixed(1)} s of model time.
        </p>
      </div>
      <aside className="self-start lg:sticky lg:top-4">
        <h2 className="heading">Evidence</h2>
        {evidence ? (
          <section
            ref={panel}
            aria-label="Selected evidence"
            className="rounded-md bg-base-800 p-4"
          >
            <p className="text-sm text-muted">
              {words(evidence.kind)}, {words(evidence.category)}, {time(evidence.observed_at)}
            </p>
            <p className="mt-2 break-words">{evidence.summary}</p>
            <pre className="mt-3 overflow-x-auto font-mono text-xs whitespace-pre-wrap">
              {JSON.stringify(evidence.data, null, 2)}
            </pre>
          </section>
        ) : (
          <p className="text-muted">Select an evidence ID or a timeline entry to read it here.</p>
        )}
      </aside>
    </div>
  )
}
