import { useEffect, useState } from 'react'
import { api, ApiError } from '../api'
import { ReportView } from '../components/ReportView'
import { label, time, words } from '../components/text'
import { Tone } from '../components/Tone'
import type { Detail, Report } from '../types'

const POLL_MS = 2000
const AGENTS = ['triage', 'log_analysis', 'threat_intelligence', 'correlation', 'risk']

export function InvestigationDetail({ id }: { id: string }) {
  const [detail, setDetail] = useState<Detail | null>(null)
  const [report, setReport] = useState<Report | null>(null)
  const [problem, setProblem] = useState('')

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>
    let stopped = false
    async function poll() {
      try {
        const found = await api<Detail>(`/investigations/${id}`)
        if (stopped) return
        setDetail(found)
        setProblem('')
        if (found.status === 'queued' || found.status === 'running') {
          timer = setTimeout(poll, POLL_MS)
        } else if (found.status !== 'failed') {
          const result = await api<Report>(`/investigations/${id}/report`)
          if (!stopped) setReport(result)
        }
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
  }, [id])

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
          {report && <ReportView report={report} />}
        </>
      )}
    </main>
  )
}
