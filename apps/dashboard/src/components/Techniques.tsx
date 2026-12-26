import type { Finding, Technique } from '../types'

// Only a well-formed technique ID becomes part of a link.
const ID = /^T\d{4}(\.\d{3})?$/

export function TechniqueLink({ technique }: { technique: Technique }) {
  const text = `${technique.id} ${technique.name}`
  if (!ID.test(technique.id)) return <span>{text}</span>
  return (
    <a
      className="link"
      href={`https://attack.mitre.org/techniques/${technique.id.replace('.', '/')}/`}
      target="_blank"
      rel="noreferrer"
    >
      {text}
    </a>
  )
}

export function TacticSummary({ findings }: { findings: Finding[] }) {
  const tactics = new Map<string, Set<string>>()
  for (const technique of findings.flatMap((item) => item.techniques ?? [])) {
    for (const tactic of technique.tactic.split(', ')) {
      tactics.set(tactic, (tactics.get(tactic) ?? new Set()).add(technique.name))
    }
  }
  if (tactics.size === 0) return null
  return (
    <section aria-labelledby="techniques-heading">
      <h2 id="techniques-heading" className="heading">
        Techniques seen
      </h2>
      <ul className="space-y-1">
        {[...tactics].map(([tactic, names]) => (
          <li key={tactic}>
            <span className="text-muted">{tactic}:</span> {[...names].join(', ')}
          </li>
        ))}
      </ul>
    </section>
  )
}
