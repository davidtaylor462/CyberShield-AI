import { useEffect, useState } from 'react'
import { api } from '../api'
import type { IntakeStatus } from '../types'

const count = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

/** One line about alerts that arrive on their own. Nothing is shown when that is off. */
export function IntakeLine() {
  const [status, setStatus] = useState<IntakeStatus | null>(null)

  useEffect(() => {
    const load = () =>
      api<IntakeStatus>('/intake')
        .then(setStatus)
        .catch(() => setStatus(null))
    void load()
    const timer = setInterval(() => void load(), 10_000)
    return () => clearInterval(timer)
  }, [])

  if (!status?.enabled) return null
  const parts = [
    status.connected
      ? `Live alerts: ${status.received} received, ${status.started_hour} of ${status.per_hour} investigations this hour.`
      : 'Live alerts: not connected.',
  ]
  if (status.waiting > 0)
    parts.push(
      `${count(status.waiting, 'alert')} waiting${status.limited ? ': the limit on investigations is reached' : ''}.`,
    )
  if (status.expired > 0) parts.push(`${status.expired} expired without investigation.`)
  if (status.unreadable > 0) parts.push(`${count(status.unreadable, 'message')} unreadable.`)
  return <p className="mt-4 text-sm text-muted">{parts.join(' ')}</p>
}
