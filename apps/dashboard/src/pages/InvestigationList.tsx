import { useCallback, useEffect, useState } from 'react'
import { api, ApiError } from '../api'
import { time, words } from '../components/text'
import { Tone } from '../components/Tone'
import type { Investigation } from '../types'

export function InvestigationList() {
  const [items, setItems] = useState<Investigation[] | null>(null)
  const [scenarios, setScenarios] = useState<string[]>([])
  const [problem, setProblem] = useState('')

  const load = useCallback(
    () =>
      api<{ items: Investigation[] }>('/investigations')
        .then((page) => setItems(page.items))
        .catch((error: ApiError) => setProblem(error.message)),
    [],
  )

  useEffect(() => {
    void load()
    api<{ items: string[] }>('/scenarios')
      .then((found) => setScenarios(found.items))
      .catch((error: ApiError) => {
        if (error.status !== 404) setProblem(error.message) // 404: demo mode is off
      })
  }, [load])

  const busy = items?.some((i) => i.status === 'queued' || i.status === 'running')
  useEffect(() => {
    if (!busy) return
    const timer = setInterval(() => void load(), 2000)
    return () => clearInterval(timer)
  }, [busy, load])

  async function run(name: string) {
    setProblem('')
    try {
      const created = await api<{ investigation_id: string }>(`/scenarios/${name}`, {
        method: 'POST',
      })
      location.hash = `#/investigations/${created.investigation_id}`
    } catch (error) {
      setProblem((error as Error).message)
    }
  }

  return (
    <main className="mx-auto max-w-5xl px-4 py-8">
      <h1 className="text-2xl font-semibold">Investigations</h1>
      {scenarios.length > 0 && (
        <div className="mt-4 flex flex-wrap gap-2">
          {scenarios.map((name) => (
            <button key={name} className="button" onClick={() => void run(name)}>
              Run {words(name)}
            </button>
          ))}
        </div>
      )}
      {problem && (
        <p role="alert" className="mt-4 text-critical">
          {problem}
        </p>
      )}
      {items?.length === 0 && (
        <p className="mt-8 text-muted">
          No investigations yet. Run a scenario or submit an alert to the API.
        </p>
      )}
      {items && items.length > 0 && (
        <div className="mt-6 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-muted">
              <tr>
                {['Alert', 'User', 'Status', 'Verdict', 'Risk', 'Received'].map((head) => (
                  <th key={head} className="pr-4 pb-2 font-medium">
                    {head}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className="border-t border-line">
                  <td className="py-3 pr-4">
                    <a className="link" href={`#/investigations/${item.id}`}>
                      {words(item.alert.rule_name)}
                    </a>
                  </td>
                  <td className="pr-4">{item.alert.user ?? 'none'}</td>
                  <td className="pr-4">
                    <Tone value={item.status} />
                  </td>
                  <td className="pr-4">
                    <Tone value={item.verdict} />
                  </td>
                  <td className="pr-4">
                    <Tone value={item.severity} />
                  </td>
                  <td className="whitespace-nowrap text-muted">{time(item.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  )
}
