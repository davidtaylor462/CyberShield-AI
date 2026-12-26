import type { Outcome } from '../types'

/** "completed_partial" -> "Completed partial". */
export const words = (value: string) => value.replaceAll('_', ' ')
export const label = (value: string) => words(value).replace(/^./, (c) => c.toUpperCase())
export const time = (iso: string | null) => {
  if (!iso) return 'time unknown'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return iso
  return at.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
}
export const OUTCOMES: Record<Outcome, string> = {
  real_attack: 'Real attack',
  false_alarm: 'False alarm',
}
