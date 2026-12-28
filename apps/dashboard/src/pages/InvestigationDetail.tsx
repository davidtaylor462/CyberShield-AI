import { useEffect, useState } from 'react'
import { api, ApiError } from '../api'
import { MarkSection } from '../components/MarkSection'
import { ReportView } from '../components/ReportView'
import { ResponseSection } from '../components/ResponseSection'
import { label, time, words } from '../components/text'
import { Tone } from '../components/Tone'
import type { Detail, Report } from '../types'

const POLL_MS = 2000
const AGENTS = [
  'triage',
  'log_analysis',
  'threat_intelligence',
  'hunting',
  'correlation',
  'memory',
  'risk',
  'response_planning',
]

export function InvestigationDetail({ id }: { id: string }) {
  const [detail, setDetail] = useState<Detail | null>(null)
  const [report, setReport] = useState<Report | null>(null)
  const [problem, setProblem] = useState('')
  const [picked, setPicked] = useState<string | null>(null)
  const [decisions, setDecisions] = useState(0) // bumping it reloads and restarts polling

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>
    let stopped = false
    async function poll() {
      try {
        const found = await api<Detail>(`/investigations/${id}`)
        if (stopped) return
        setDetail(found)
        setProblem('')
        const busy = found.status === 'queued' || found.status === 'running'
        // With actions on offer the report is already saved, even while they run.
        if (found.status !== 'failed' && (!busy || found.actions.length > 0)) {
          const result = await api<Report>(`/investigations/${id}/report`)
          if (stopped) return
          setReport(result)
        }
        if (busy) timer = setTimeout(poll, POLL_MS)
      } catch (error) {
        if (stopped) return
        setProblem((error as Error).message)
        const final = error instanceof ApiError && [401, 404].includes(error.status)
        if (!final) timer = setTimeout(poll, POLL_MS)
      }
    }
    void poll()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [id, decisions])

  return (
    <main className="mx-auto max-w-6xl px-4 py-8">
      <a className="link text-sm" href="#/">
        All investigations
      </a>
      {problem && (
        <p role="alert" className="mt-4 text-critical">
          {problem}
        </p>
      )}
      {!detail && !problem && <p className="mt-4 text-muted">Loading.</p>}
      {detail && (
        <>
          <header className="mt-4 border-b border-line pb-4">
            <h1 className="text-3xl font-semibold">
              <Tone value={detail.verdict ?? detail.status} />
              {detail.confidence && (
                <span className="ml-3 text-lg font-normal text-muted">
                  {detail.confidence} confidence
                </span>
              )}
            </h1>
            <p className="mt-2 flex flex-wrap gap-x-6">
              <span>Alert severity: {detail.alert.severity}</span>
              {detail.severity && (
                <span>
                  Assessed risk: {detail.severity} ({detail.risk_score} of 100)
                </span>
              )}
              <span>Status: {words(detail.status)}</span>
              {detail.alert.source === 'wazuh' && <span>Source: wazuh</span>}
            </p>
            <p className="mt-2 text-sm text-muted">
              {words(detail.alert.rule_name)} for {detail.alert.user ?? 'an unknown user'} on{' '}
              {detail.alert.host ?? 'an unknown host'} from{' '}
              {detail.alert.source_ip ?? 'an unknown address'}, {time(detail.alert.occurred_at)}
            </p>
          </header>
          {report?.simulated && (
            <p role="note" className="mt-4 rounded-md border border-medium p-3 text-medium">
              Simulated: these answers are scripted. No model analysed this alert.
            </p>
          )}
          {detail.status === 'failed' && (
            <p role="alert" className="mt-4 text-critical">
              The investigation failed. {detail.error}
            </p>
          )}
          <ul className="mt-4 flex flex-wrap gap-2 text-sm" aria-label="Agent progress">
            {AGENTS.map((name) => {
              const run = detail.agents.find((agent) => agent.agent === name)
              const running = detail.status === 'queued' || detail.status === 'running'
              const absent = running ? 'waiting' : 'no model call'
              return (
                <li key={name} className="rounded-md bg-base-800 px-3 py-1">
                  {label(name)}: {run ? (run.error ? 'failed' : 'done') : absent}
                </li>
              )
            })}
          </ul>
          {detail.actions.length > 0 && (
            <ResponseSection
              actions={detail.actions}
              onDecided={() => setDecisions((count) => count + 1)}
              onPickEvidence={setPicked}
            />
          )}
          {detail.markable && (
            <MarkSection
              key={detail.id}
              id={detail.id}
              mark={detail.mark ?? null}
              onSaved={() => setDecisions((count) => count + 1)}
            />
          )}
          {report && (
            <ReportView
              report={report}
              actions={detail.actions}
              picked={picked}
              onPick={setPicked}
            />
          )}
        </>
      )}
    </main>
  )
}
