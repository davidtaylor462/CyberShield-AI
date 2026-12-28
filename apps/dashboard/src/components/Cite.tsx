/** An evidence ID that shows that evidence when picked. */
export function Cite({ id, selected, onPick }: { id: string; selected: boolean; onPick: () => void }) {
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
