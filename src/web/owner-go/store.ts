// Card 9f6ad95a (owner-button GO), section A: the capped filing of a relayed_go
// approval and its single-use consume, which writes the recipient's message in the
// same transaction. Modelled on web/owner-merge/store.ts. The consume is called
// from one place only: the owner's button press (routes/approvals.ts).

import { createAgentMessage, createApproval, getApproval, getDb, isOwnerVerified, type Approval } from '../../db.js'
import { MAIN_AGENT_ID } from '../../config.js'
import { logger } from '../../logger.js'
import {
  OWNER_BUTTON_SENDER_AUTH, RELAYED_GO_CATEGORY, relayedGoBinding, relayedGoMessageText, type RelayedGoPayload,
} from './payload.js'

export const RELAYED_GO_RATE_LIMIT = 6
export const RELAYED_GO_RATE_WINDOW_S = 3600

export type RelayedGoCreateResult =
  | { ok: true; approval: Approval }
  | { ok: false; reason: 'relayed_go_pending'; blockingId: string }
  | { ok: false; reason: 'relayed_go_rate_limited' }

/**
 * File one relayed_go approval, in ONE BEGIN IMMEDIATE transaction: no other
 * pending, unexpired one may exist, and fewer than RELAYED_GO_RATE_LIMIT rows
 * (any status) were made in the last RELAYED_GO_RATE_WINDOW_S. The caller has
 * already validated the requester, the payload and the hash.
 */
export function createRelayedGoApproval(p: {
  id: string
  agentId: string
  actionDescription: string
  actionPayload: string
  contentHash: string
  timeoutAt: number
  nowS?: number
}): RelayedGoCreateResult {
  const db = getDb()
  return db.transaction((): RelayedGoCreateResult => {
    const now = p.nowS ?? Math.floor(Date.now() / 1000)
    const blocking = db.prepare(`
      SELECT id FROM approvals
       WHERE category = ? AND status = 'pending' AND (timeout_at IS NULL OR timeout_at > ?)
       ORDER BY requested_at ASC, id ASC LIMIT 1
    `).get(RELAYED_GO_CATEGORY, now) as { id: string } | undefined
    if (blocking) return { ok: false, reason: 'relayed_go_pending', blockingId: blocking.id }
    const recent = db.prepare('SELECT COUNT(*) AS n FROM approvals WHERE category = ? AND requested_at > ?')
      .get(RELAYED_GO_CATEGORY, now - RELAYED_GO_RATE_WINDOW_S) as { n: number }
    if (recent.n >= RELAYED_GO_RATE_LIMIT) return { ok: false, reason: 'relayed_go_rate_limited' }
    const approval = createApproval({
      id: p.id,
      agent_id: p.agentId,
      category: RELAYED_GO_CATEGORY,
      action_description: p.actionDescription,
      action_payload: p.actionPayload,
      timeout_at: p.timeoutAt,
      content_hash: p.contentHash,
      for_agent: null,
    })
    return { ok: true, approval }
  }).immediate()
}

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
      MAIN_AGENT_ID, binding.payload.recipient, relayedGoMessageText(binding.payload, id, now), null, null,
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
