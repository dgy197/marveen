// Card 9f6ad95a (owner-button GO), node N2b: which delivered row earns OWNER_BUTTON_GO_ADDENDUM
// (src/web/agent-message-wrap.ts). The message row alone proves nothing: the grant needs the approval that
// the consume (./store.ts) spent on exactly this row, re-checked at delivery time. Read only, fails closed.

import { getApproval, getDb, isOwnerVerified } from '../../db.js'
import { MAIN_AGENT_ID } from '../../config.js'
import { resolveAlertOwnerChat } from '../../owner-chat.js'
import type { AgentMessageCategory } from '../agent-message-wrap.js'
import {
  OWNER_BUTTON_SENDER_AUTH, RELAYED_GO_CATEGORY, RELAYED_GO_RECIPIENT, relayedGoBinding, relayedGoMessageText,
} from './payload.js'

// How far the clock may stand before consumed_at (a wall-clock correction between the write and the delivery).
const CLOCK_SKEW_S = 60

export function ownerButtonGoFor(
  row: { id: number; from_agent: string; to_agent: string; sender_auth?: string | null; content: string },
  verdict: { ok: true; version: string } | { ok: false },
  category: AgentMessageCategory,
  freshness: { newerFromSameSender?: number; redelivered?: boolean } | undefined,
  nowS: number = Math.floor(Date.now() / 1000),
): boolean {
  try {
    if (!(category === 'trusted-peer'
      && verdict.ok === true && verdict.version === 'v2'
      && row.from_agent === MAIN_AGENT_ID
      && row.to_agent === RELAYED_GO_RECIPIENT
      && row.sender_auth === OWNER_BUTTON_SENDER_AUTH)) return false
    // The same two freshness rules as relayedGoFor (../relayed-go.ts): a stale GO is not granted.
    if (!freshness || freshness.redelivered !== false || (freshness.newerFromSameSender ?? 1) !== 0) return false
    if (!Number.isSafeInteger(row.id) || !Number.isFinite(nowS)) return false
    // The same rule as the button press (telegramOwnerUserId in routes/approvals.ts): the id that was allowed to press.
    const ownerId = resolveAlertOwnerChat().chatId
    // isOwnerVerified(id, undefined) would accept any owner, so a missing id stops here.
    if (!ownerId) return false
    // Status and the rest are checked below, not in SQL: a second row on the same ref, in any state, refuses.
    const rows = getDb()
      .prepare('SELECT id FROM approvals WHERE category = ? AND consumed_ref = ? LIMIT 2')
      .all(RELAYED_GO_CATEGORY, String(row.id)) as { id: string }[]
    if (rows.length !== 1) return false
    const approval = getApproval(rows[0].id)
    if (!approval) return false
    const consumedAt = approval.consumed_at
    if (approval.status !== 'approved' || typeof consumedAt !== 'number' || approval.agent_id !== MAIN_AGENT_ID) return false
    const binding = relayedGoBinding(approval)
    if (!binding.bound) return false
    if (isOwnerVerified(approval.id, ownerId) !== true) return false
    if (row.content !== relayedGoMessageText(binding.payload, approval.id, consumedAt)) return false
    return nowS >= consumedAt - CLOCK_SKEW_S && nowS <= consumedAt + binding.payload.valid_minutes * 60
  } catch {
    return false
  }
}
