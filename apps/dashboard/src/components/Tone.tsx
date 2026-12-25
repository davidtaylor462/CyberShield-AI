import { label } from './text'

const TONES: Record<string, string> = {
  critical: 'text-critical',
  malicious: 'text-critical',
  failed: 'text-critical',
  high: 'text-high',
  suspicious: 'text-high',
  medium: 'text-medium',
  inconclusive: 'text-medium',
  completed_partial: 'text-medium',
  awaiting_approval: 'text-medium',
  low: 'text-low',
  benign: 'text-low',
}

/** A status, verdict or severity word, coloured by how worrying it is. */
export function Tone({ value }: { value: string | null }) {
  if (!value) return <span className="text-muted">Pending</span>
  return <span className={TONES[value] ?? 'text-ink'}>{label(value)}</span>
}
