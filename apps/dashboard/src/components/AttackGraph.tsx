import { buildGraph, type GraphEdge, type GraphNode, type NodeKind } from '../graph/build'
import type { Action, Report } from '../types'
import { Cite } from './Cite'
import { words } from './text'

const COLUMNS: { kind: NodeKind; title: string }[] = [
  { kind: 'ip', title: 'Addresses' },
  { kind: 'user', title: 'Accounts' },
  { kind: 'host', title: 'Hosts' },
]
const WIDTH = 720
const BOX = 200
const LINE = 14
const GAP = 14
const LANE = 6
const TOP = 26
const NAME = 24
const NOTE = 32 // characters on one line of marks

const cut = (value: string, length: number) =>
  value.length > length ? `${value.slice(0, length - 1)}…` : value

function marks(node: GraphNode) {
  return [
    node.suspicious && 'suspicious',
    node.inAlert && 'named in the alert',
    node.badReputation && 'bad reputation',
    node.critical && 'critical asset',
    ...node.actions.map((item) => `${words(item.action)}: ${item.state}`),
  ].filter((mark): mark is string => Boolean(mark))
}

/** The marks as lines that fit a box, so none is cut off the drawing. */
function wrap(found: string[]) {
  const lines: string[] = []
  for (const mark of found) {
    const last = lines.at(-1)
    if (last !== undefined && last.length + mark.length + 2 <= NOTE)
      lines[lines.length - 1] = `${last}, ${mark}`
    else lines.push(mark)
  }
  return lines
}

interface Props {
  report: Report
  actions: Action[]
  picked: string | null
  onPick: (id: string) => void
}

export function AttackGraph({ report, actions, picked, onPick }: Props) {
  const graph = buildGraph(report, actions)
  if (graph.edges.length === 0)
    return (
      <section>
        <h2 className="heading">Attack graph</h2>
        <p className="text-muted">
          Nothing in the evidence connects two addresses, accounts or hosts.
        </p>
      </section>
    )

  const notes = new Map(graph.nodes.map((node) => [node.key, wrap(marks(node))]))
  const HEIGHT = 28 + LINE * Math.max(0, ...[...notes.values()].map((lines) => lines.length))
  const ROW = HEIGHT + GAP
  const columns = COLUMNS.map(({ kind }) => graph.nodes.filter((node) => node.kind === kind))
  const place = new Map<string, { x: number; y: number; column: number }>()
  columns.forEach((nodes, column) =>
    nodes.forEach((node, row) =>
      place.set(node.key, { x: column * ((WIDTH - BOX) / 2), y: TOP + row * ROW, column }),
    ),
  )
  const bottom = TOP + Math.max(...columns.map((nodes) => nodes.length)) * ROW
  const gap = (WIDTH - 3 * BOX) / 2

  // A line from an address straight to a host would pass behind the accounts and seem
  // to connect to one, so it goes under them. Each has its own path: a shared stretch
  // would seem to join every such address to every such host.
  const skipping = graph.edges.filter(
    (edge) => place.get(edge.to)!.column - place.get(edge.from)!.column === 2,
  )
  const lanes = bottom + LANE * Math.max(1, skipping.length)
  function route(edge: GraphEdge) {
    const from = place.get(edge.from)!
    const to = place.get(edge.to)!
    const start = `M ${from.x + BOX} ${from.y + HEIGHT / 2}`
    const end = `${to.x} ${to.y + HEIGHT / 2}`
    if (to.column - from.column === 1) return `${start} L ${end}`
    const index = skipping.indexOf(edge)
    const lane = bottom + LANE * (index + 1)
    const aside = (gap * (index + 1)) / (skipping.length + 1)
    return (
      `${start} H ${from.x + BOX + aside} V ${lane} ` +
      `H ${to.x - aside} V ${to.y + HEIGHT / 2} H ${to.x}`
    )
  }

  const nameOf = new Map(graph.nodes.map((node) => [node.key, node.name]))
  const marked = graph.nodes.filter((node) => marks(node).length > 0)

  return (
    <section>
      <h2 className="heading">Attack graph</h2>
      {/* The lists below say the same, for screen readers and narrow screens. */}
      <svg
        aria-hidden="true"
        viewBox={`-2 0 ${WIDTH + 4} ${lanes + LANE}`}
        className="mb-4 hidden w-full sm:block"
      >
        {COLUMNS.map(({ kind, title }, column) => (
          <text
            key={kind}
            x={column * ((WIDTH - BOX) / 2)}
            y={14}
            className="fill-muted text-[13px]"
          >
            {title}
          </text>
        ))}
        {graph.edges.map((edge) => (
          <path
            key={edge.key}
            data-edge={edge.key}
            d={route(edge)}
            fill="none"
            className={edge.suspicious ? 'stroke-critical' : 'stroke-muted'}
            strokeWidth={edge.suspicious ? 2.5 : 1}
            strokeDasharray={edge.suspicious ? '6 4' : undefined}
          />
        ))}
        {graph.nodes.map((node) => {
          const at = place.get(node.key)!
          const note = marks(node).join(', ')
          const lines = notes.get(node.key)!
          return (
            <g key={node.key}>
              <title>{note ? `${node.name}: ${note}` : node.name}</title>
              <rect
                x={at.x}
                y={at.y}
                width={BOX}
                height={HEIGHT}
                rx={6}
                className={`fill-base-800 ${node.suspicious ? 'stroke-critical' : 'stroke-line'}`}
                strokeWidth={node.suspicious ? 2 : 1}
              />
              <text x={at.x + 8} y={at.y + 18} className="fill-ink text-[13px]">
                {cut(node.name, NAME)}
              </text>
              {lines.map((line, index) => (
                <text
                  key={line}
                  x={at.x + 8}
                  y={at.y + 34 + index * LINE}
                  className="fill-muted text-[11px]"
                >
                  {line}
                </text>
              ))}
            </g>
          )
        })}
      </svg>
      <ul aria-label="Connections" className="space-y-1 text-sm">
        {graph.edges.map((edge) => (
          <li key={edge.key} className="flex flex-wrap items-center gap-2">
            <span className="break-all">
              {nameOf.get(edge.from)} to {nameOf.get(edge.to)}
            </span>
            {edge.suspicious && <span className="text-critical">suspicious</span>}
            {edge.evidenceIds.map((id) => (
              <Cite key={id} id={id} selected={id === picked} onPick={() => onPick(id)} />
            ))}
          </li>
        ))}
      </ul>
      {marked.length > 0 && (
        <ul aria-label="Marked" className="mt-3 space-y-1 text-sm text-muted">
          {marked.map((node) => (
            <li key={node.key} className="break-all">
              {node.name}: {marks(node).join(', ')}
            </li>
          ))}
        </ul>
      )}
      {graph.hidden > 0 && (
        <p className="mt-2 text-sm text-muted">{graph.hidden} more are not shown.</p>
      )}
    </section>
  )
}
