/** "completed_partial" -> "Completed partial". */
export const words = (value: string) => value.replaceAll('_', ' ')
export const label = (value: string) => words(value).replace(/^./, (c) => c.toUpperCase())
export const time = (iso: string | null) =>
  iso ? iso.replace('T', ' ').replace(/(\.\d+)?(Z|\+00:00)$/, ' UTC') : 'time unknown'
