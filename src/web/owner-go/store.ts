// Card 9f6ad95a (owner-button GO), section A, node N1: the single-use consume of
// a relayed_go approval, which writes the recipient's message in the same
// transaction. Modelled on consumeProdMergeApproval (web/owner-merge/store.ts).
// Nothing calls it yet; N2 binds it to the owner's button.

import { createAgentMessage, getApproval, getDb, isOwnerVerified, type Approval } from '../../db.js'
import { MAIN_AGENT_ID } from '../../config.js'
import { logger } from '../../logger.js'
import {
  OWNER_BUTTON_SENDER_AUTH, RELAYED_GO_CATEGORY, relayedGoBinding, relayedGoMessageText, type RelayedGoPayload,
} from './payload.js'

// An approval is consumable for 15 minutes after the owner's press.
export const RELAYED_GO_CONSUME_WINDOW_S = 900

const TELEGRAM_USER_ID = /^[1-9][0-9]{0,15}$/

export type RelayedGoConsumeRefusal =
  | 'bad_request' | 'not_found' | 'wrong_category' | 'already_consumed' | 'not_approved' | 'unbound'
  | 'not_owner_verified' | 'expired' | 'wrong_requester' | 'write_failed'

export type RelayedGoConsumeResult =
  | { ok: true; approval: Approval; payload: RelayedGoPayload; messageId: number }
  | { ok: false; reason: RelayedGoConsumeRefusal; approval?: Approval }

/**
 * Spend an owner-approved relayed_go approval, once, and write the message to
 * the recipient. Everything happens in ONE BEGIN IMMEDIATE transaction, so a
 * consumed row and its message exist together or not at all. A normal return
 * COMMITS: after the conditional UPDATE has flipped consumed_at, any failure
 * must THROW, which rolls everything back and answers write_failed.
 */
export function consumeRelayedGoApproval(p: {
  id: string
  ownerId: string
  consumer: string
  nowS?: number
}): RelayedGoConsumeResult {
  const { id, ownerId, consumer } = p
  if (typeof id !== 'string' || id === '' || typeof ownerId !== 'string' || !TELEGRAM_USER_ID.test(ownerId)
    || typeof consumer !== 'string' || consumer === '') {
    return { ok: false, reason: 'bad_request' }
  }
  const now = p.nowS ?? Math.floor(Date.now() / 1000)
  const db = getDb()
  const spend = db.transaction((): RelayedGoConsumeResult => {
    const pre = getApproval(id)
    if (!pre) return { ok: false, reason: 'not_found' }
    const event = db.prepare(`
      INSERT INTO approval_events (approval_id, event, reason, actor, ref, created_at) VALUES (?, ?, ?, ?, ?, ?)
    `)
    const refuse = (reason: RelayedGoConsumeRefusal): RelayedGoConsumeResult => {
      event.run(id, 'consume_refused', reason, consumer, null, now)
      return { ok: false, reason, approval: getApproval(id) }
    }
    if (pre.category !== RELAYED_GO_CATEGORY) return refuse('wrong_category')
    if (pre.consumed_at != null) return refuse('already_consumed')
    if (pre.status !== 'approved') return refuse('not_approved')
    const binding = relayedGoBinding(pre)
    if (!binding.bound) return refuse('unbound')
    if (!isOwnerVerified(id, ownerId)) return refuse('not_owner_verified')
    if (pre.resolved_at == null || now > pre.resolved_at + RELAYED_GO_CONSUME_WINDOW_S) return refuse('expired')
    if (pre.agent_id !== MAIN_AGENT_ID) return refuse('wrong_requester')
    const changes = db.prepare(`
      UPDATE approvals SET consumed_at = ?, consumed_by = ?
       WHERE id = ? AND category = ? AND agent_id = ? AND status = 'approved' AND consumed_at IS NULL
         AND content_hash = ? AND action_payload = ? AND resolved_at IS NOT NULL AND resolved_at >= ?
    `).run(now, consumer, id, RELAYED_GO_CATEGORY, MAIN_AGENT_ID, pre.content_hash, pre.action_payload, now - RELAYED_GO_CONSUME_WINDOW_S).changes
    if (changes !== 1) return refuse('already_consumed')
    // From here on the only non-throwing exit is success.
    const message = createAgentMessage(
      MAIN_AGENT_ID, binding.payload.recipient, relayedGoMessageText(binding.payload, id), null, null,
      { senderAuth: OWNER_BUTTON_SENDER_AUTH },
    )
    const ref = String(message.id)
    const stored = db.prepare('UPDATE approvals SET consumed_ref = ? WHERE id = ? AND consumed_ref IS NULL').run(ref, id).changes
    if (stored !== 1) throw new Error('relayed_go consume: consumed_ref was not stored')
    event.run(id, 'consumed', null, consumer, ref, now)
    return { ok: true, approval: getApproval(id) as Approval, payload: binding.payload, messageId: message.id }
  })
  try {
    return spend.immediate()
  } catch (err) {
    logger.warn({ err, reason: 'write_failed' }, 'relayed_go consume rolled back')
    return { ok: false, reason: 'write_failed' }
  }
}
