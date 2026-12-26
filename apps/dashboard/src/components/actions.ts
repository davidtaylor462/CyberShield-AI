import type { Action, ActionType } from '../types'

const WORDS: Record<ActionType, { does: string; doing: string }> = {
  revoke_sessions: { does: 'Revoke sessions for', doing: 'revoking sessions for' },
  reset_password: { does: 'Reset the password of', doing: 'resetting the password of' },
  block_ip: { does: 'Block', doing: 'blocking' },
  isolate_host: { does: 'Isolate', doing: 'isolating' },
}

export const title = (item: Pick<Action, 'action' | 'target'>) => `${WORDS[item.action].does} ${item.target}`
export const approveLabel = (item: Action) => `Approve ${WORDS[item.action].doing} ${item.target}`
