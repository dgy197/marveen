import { createApproval, getApproval, getDb, isOwnerVerified, type Approval } from '../../db.js'
import { PROD_MERGE_CATEGORY, prodMergeBinding, type ProdMergePayload } from './approval-payload.js'
import type { OwnerMergeEventName } from './schema.js'

// Card 4e0013c8 (owner-button prod merge), node N3: the prod_merge rows in the
// dashboard DB -- the capped creation (spec D8, E18), the owner-verified,
// single-use consume (D5, E8, E9) and the owner_merge_events trail (D11).
// db.ts only wires the category into its lists; the logic lives here.

// D5/Q4: an approval is consumable for 15 minutes after the owner's press.
export const PROD_MERGE_CONSUME_WINDOW_S = 900
// D8: a request expires after at most 30 minutes, so an abandoned one cannot hold the single slot long.
export const PROD_MERGE_MAX_TIMEOUT_S = 1800
// F1 (S2a): a request below 5 minutes is refused, so the owner always has time to read it.
export const PROD_MERGE_MIN_TIMEOUT_S = 300
// F1 (S2a): at most this many prod_merge requests per rolling window, all requesters together.
export const PROD_MERGE_RATE_LIMIT = 3
export const PROD_MERGE_RATE_WINDOW_S = 3600

const TELEGRAM_USER_ID = /^[1-9][0-9]{0,15}$/

/** D8: the request's deadline. Default and ceiling are both PROD_MERGE_MAX_TIMEOUT_S. */
export function prodMergeTimeoutAt(timeoutSeconds: unknown, nowMs: number = Date.now()): number {
  const now = Math.floor(nowMs / 1000)
  const asked = typeof timeoutSeconds === 'number' && Number.isFinite(timeoutSeconds) && timeoutSeconds > 0
    ? Math.floor(timeoutSeconds) : PROD_MERGE_MAX_TIMEOUT_S
  return now + Math.max(1, Math.min(asked, PROD_MERGE_MAX_TIMEOUT_S))
}

// --- owner_merge_events ---------------------------------------------------------------

export interface OwnerMergeEvent {
  id: number
  approval_id: string
  event: OwnerMergeEventName
  reason: string | null
  actor: string | null
  ref: string | null
  created_at: number
}

export function addOwnerMergeEvent(e: {
  approvalId: string
  event: OwnerMergeEventName
  reason?: string | null
  actor?: string | null
  ref?: string | null
  nowS?: number
}): void {
  getDb().prepare(`
    INSERT INTO owner_merge_events (approval_id, event, reason, actor, ref, created_at) VALUES (?, ?, ?, ?, ?, ?)
  `).run(e.approvalId, e.event, e.reason ?? null, e.actor ?? null, e.ref ?? null, e.nowS ?? Math.floor(Date.now() / 1000))
}

export function listOwnerMergeEvents(approvalId: string): OwnerMergeEvent[] {
  return getDb().prepare('SELECT * FROM owner_merge_events WHERE approval_id = ? ORDER BY id').all(approvalId) as OwnerMergeEvent[]
}

// --- creation (D8, E18) ---------------------------------------------------------------

export type CreateProdMergeResult =
  | { ok: true; approval: Approval }
  | { ok: false; reason: 'prod_merge_pending'; blockingId: string }
  | { ok: false; reason: 'prod_merge_rate_limited' }

export type ProdMergeSlotRefusal =
  | { reason: 'prod_merge_pending'; blockingId: string }
  | { reason: 'prod_merge_rate_limited' }

/**
 * Read-only check of the creation limits (D8, S2a): the 1-pending slot first, then the rolling
 * rate limit (rows created in the last PROD_MERGE_RATE_WINDOW_S, any requester, any status).
 * createProdMergeApproval repeats it inside its transaction; create.ts runs it before any git call.
 */
export function prodMergeSlotRefusal(now: number = Math.floor(Date.now() / 1000)): ProdMergeSlotRefusal | null {
  const db = getDb()
  const blocking = db.prepare(`
    SELECT id FROM approvals
     WHERE category = ? AND status = 'pending' AND (timeout_at IS NULL OR timeout_at > ?)
     ORDER BY requested_at ASC, id ASC LIMIT 1
  `).get(PROD_MERGE_CATEGORY, now) as { id: string } | undefined
  if (blocking) return { reason: 'prod_merge_pending', blockingId: blocking.id }
  const recent = db.prepare(`
    SELECT COUNT(*) AS n FROM approvals WHERE category = ? AND requested_at > ?
  `).get(PROD_MERGE_CATEGORY, now - PROD_MERGE_RATE_WINDOW_S) as { n: number }
  if (recent.n >= PROD_MERGE_RATE_LIMIT) return { reason: 'prod_merge_rate_limited' }
  return null
}

/**
 * File one prod_merge approval. In ONE BEGIN IMMEDIATE transaction: no other
 * pending, unexpired prod_merge may exist (the sweeper may not have run yet, so
 * the deadline is read here), fewer than PROD_MERGE_RATE_LIMIT rows were made in
 * the last PROD_MERGE_RATE_WINDOW_S, then the row and its `requested` event. Of two
 * concurrent requests at most one row is made; the other names the blocker.
 * The caller has already validated the payload, the hash and the repo state.
 */
export function createProdMergeApproval(p: {
  id: string
  agentId: string
  actionDescription: string
  actionPayload: string
  contentHash: string
  timeoutAt: number
  /** `token:<tokenAgent>` (authenticated) or `declared:<agent_id>` (self-declared) */
  actor: string
  tipSha: string
  nowS?: number
}): CreateProdMergeResult {
  const db = getDb()
  return db.transaction((): CreateProdMergeResult => {
    const now = p.nowS ?? Math.floor(Date.now() / 1000)
    const refusal = prodMergeSlotRefusal(now)
    if (refusal) return { ok: false, ...refusal }
    const approval = createApproval({
      id: p.id,
      agent_id: p.agentId,
      category: PROD_MERGE_CATEGORY,
      action_description: p.actionDescription,
      action_payload: p.actionPayload,
      timeout_at: p.timeoutAt,
      content_hash: p.contentHash,
      for_agent: null,
    })
    addOwnerMergeEvent({ approvalId: p.id, event: 'requested', actor: p.actor, ref: p.tipSha, nowS: now })
    return { ok: true, approval }
  }).immediate()
}

// --- the single-use consume (D5, E8, E9) ------------------------------------------------

export type ProdMergeConsumeRefusal =
  | 'bad_request' | 'not_found' | 'wrong_category' | 'already_consumed' | 'not_approved' | 'unbound'
  | 'not_owner_verified' | 'expired'

export type ProdMergeConsumeResult =
  | { ok: true; approval: Approval; payload: ProdMergePayload }
  | { ok: false; reason: ProdMergeConsumeRefusal; approval?: Approval }

/**
 * Spend an owner-approved prod_merge approval, once. Everything is decided in
 * ONE BEGIN IMMEDIATE transaction: the category; the row is approved and not
 * yet consumed; its payload is still the one its content_hash approves; the
 * owner's button trace names exactly `ownerId` (isOwnerVerified -- a PATCH
 * decision, a born-approved row or another Telegram user never passes); the
 * press is at most PROD_MERGE_CONSUME_WINDOW_S old. The conditional UPDATE
 * repeats the state, the payload, the hash and the window, so of two callers
 * exactly one flips consumed_at. consumed_ref is the approved tip_sha (E15).
 * Every refusal on an existing row leaves a consume_refused approval_events
 * row with the reason; the win leaves `consumed`.
 */
export function consumeProdMergeApproval(p: {
  id: string
  ownerId: string
  consumer: string
  nowS?: number
}): ProdMergeConsumeResult {
  const { id, ownerId, consumer } = p
  if (typeof id !== 'string' || id === '' || typeof ownerId !== 'string' || !TELEGRAM_USER_ID.test(ownerId)
    || typeof consumer !== 'string' || consumer === '') {
    return { ok: false, reason: 'bad_request' }
  }
  const now = p.nowS ?? Math.floor(Date.now() / 1000)
  const db = getDb()
  return db.transaction((): ProdMergeConsumeResult => {
    const pre = getApproval(id)
    if (!pre) return { ok: false, reason: 'not_found' }
    const event = db.prepare(`
      INSERT INTO approval_events (approval_id, event, reason, actor, ref, created_at) VALUES (?, ?, ?, ?, ?, ?)
    `)
    const refuse = (reason: ProdMergeConsumeRefusal): ProdMergeConsumeResult => {
      event.run(id, 'consume_refused', reason, consumer, null, now)
      return { ok: false, reason, approval: getApproval(id) }
    }
    if (pre.category !== PROD_MERGE_CATEGORY) return refuse('wrong_category')
    if (pre.consumed_at != null) return refuse('already_consumed')
    if (pre.status !== 'approved') return refuse('not_approved')
    const binding = prodMergeBinding(pre)
    if (!binding.bound) return refuse('unbound')
    if (!isOwnerVerified(id, ownerId)) return refuse('not_owner_verified')
    if (pre.resolved_at == null || now > pre.resolved_at + PROD_MERGE_CONSUME_WINDOW_S) return refuse('expired')
    const ref = binding.payload.tip_sha
    const changes = db.prepare(`
      UPDATE approvals SET consumed_at = ?, consumed_by = ?, consumed_ref = ?
       WHERE id = ? AND category = ? AND status = 'approved' AND consumed_at IS NULL
         AND content_hash = ? AND action_payload = ? AND resolved_at IS NOT NULL AND resolved_at >= ?
    `).run(now, consumer, ref, id, PROD_MERGE_CATEGORY, pre.content_hash, pre.action_payload, now - PROD_MERGE_CONSUME_WINDOW_S).changes
    if (changes !== 1) return refuse('already_consumed')
    event.run(id, 'consumed', null, consumer, ref, now)
    return { ok: true, approval: getApproval(id) as Approval, payload: binding.payload }
  }).immediate()
}
