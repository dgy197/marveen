import { getApproval, getDb, isOwnerVerified, isServerFiledApproval, type Approval } from '../../db.js'
import {
  ARTICLE_PUBLISH_CATEGORY, ARTICLE_PUBLISH_CONSUME_WINDOW_S, articlePublishBinding, type ArticlePublishPayload,
} from './publish-payload.js'

// Card fe3ed181 (B2): the article_publish rows in the dashboard DB -- the publish state shown to the owner, and the
// owner-verified, single-use consume (modelled on consumeProdMergeApproval, web/owner-merge/store.ts). The approve
// route files the row (routes/articles.ts); only the owner's Telegram button decides it (db.ts strict-owner set).

const TELEGRAM_USER_ID = /^[1-9][0-9]{0,15}$/
const KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/

export type PublishState =
  | { state: 'none' }
  | { state: 'pending'; approval_id: string; expires_at: number }
  | { state: 'approved'; approval_id: string; expires_at: number }
  | { state: 'consumed'; approval_id: string }

/** The bound article_publish rows of one key, newest first. A row whose payload does not bind is not listed. */
function boundRows(key: string): Array<{ approval: Approval; payload: ArticlePublishPayload }> {
  if (!KEY_RE.test(key)) return []
  const ids = getDb().prepare(`
    SELECT id FROM approvals WHERE category = ? AND action_payload LIKE ? ORDER BY requested_at DESC, id DESC LIMIT 50
  `).all(ARTICLE_PUBLISH_CATEGORY, `%"key":"${key}"%`) as Array<{ id: string }>
  const out: Array<{ approval: Approval; payload: ArticlePublishPayload }> = []
  for (const { id } of ids) {
    const approval = getApproval(id)
    const binding = approval ? articlePublishBinding(approval) : null
    if (approval && binding?.bound && binding.payload.key === key) out.push({ approval, payload: binding.payload })
  }
  return out
}

/**
 * The publish state of ONE version of an article: consumed beats approved beats pending, and only a row for exactly this
 * version counts (a new version needs a new approval): every given field of `version` (the version hash, the tip commit;
 * the list knows only the commit) must equal the row's. `approved` = the owner's button trace is intact, the row is not
 * consumed and its consume window is still open; `pending` = undecided and not past its deadline (the sweeper may lag).
 */
export function publishStateFor(
  key: string, version: { versionHash?: string; commit?: string }, nowS: number = Math.floor(Date.now() / 1000),
): PublishState {
  let best: PublishState = { state: 'none' }
  const rank = { none: 0, pending: 1, approved: 2, consumed: 3 } as const
  for (const { approval: a, payload } of boundRows(key)) {
    if ((version.versionHash !== undefined && payload.version_hash !== version.versionHash)
      || (version.commit !== undefined && payload.commit !== version.commit)) continue
    let s: PublishState = { state: 'none' }
    if (a.status === 'approved' && a.consumed_at != null && isOwnerVerified(a.id)) s = { state: 'consumed', approval_id: a.id }
    else if (a.status === 'approved' && a.consumed_at == null && a.resolved_at != null
      && nowS <= a.resolved_at + ARTICLE_PUBLISH_CONSUME_WINDOW_S && isOwnerVerified(a.id)) {
      s = { state: 'approved', approval_id: a.id, expires_at: a.resolved_at + ARTICLE_PUBLISH_CONSUME_WINDOW_S }
    } else if (a.status === 'pending' && a.timeout_at != null && a.timeout_at > nowS) {
      s = { state: 'pending', approval_id: a.id, expires_at: a.timeout_at }
    }
    if (rank[s.state] > rank[best.state]) best = s
  }
  return best
}

export type ArticlePublishConsumeRefusal =
  | 'bad_request' | 'not_found' | 'wrong_category' | 'not_server_filed' | 'already_consumed' | 'not_approved' | 'unbound'
  | 'not_owner_verified' | 'expired' | 'key_mismatch' | 'moved' | 'hash_mismatch' | 'live_moved'

/**
 * The live-branch commit an article_publish approval was filed against, or null (no row, another category, a payload its
 * content_hash does not approve). The consume route reads it BEFORE the transaction to run its async ancestry check;
 * the payload is immutable under its content_hash, and the transaction re-reads and re-binds it.
 */
export function approvedLiveCommit(id: string): string | null {
  const a = typeof id === 'string' && id !== '' ? getApproval(id) : null
  if (!a || a.category !== ARTICLE_PUBLISH_CATEGORY) return null
  const b = articlePublishBinding(a)
  return b.bound ? b.payload.live_commit : null
}

export type ArticlePublishConsumeResult =
  | { ok: true; approval: Approval; payload: ArticlePublishPayload }
  | { ok: false; reason: ArticlePublishConsumeRefusal; approval?: Approval }

/**
 * Spend an owner-approved article_publish approval, once, for `key`. ONE BEGIN IMMEDIATE transaction: the category, the
 * server-filed mark, approved and not consumed, the payload still the one its content_hash approves, the owner's button
 * trace for exactly `ownerId`, the press at most ARTICLE_PUBLISH_CONSUME_WINDOW_S old, the payload's key is `key`, and
 * the caller's fresh reading of the article (`current`: the branch, its tip NOW, the version hash of that tip) is the very
 * one approved (`moved` / `hash_mismatch`: refused WITHOUT consuming, a later call after the tip returns still works).
 * The conditional UPDATE repeats the state, payload, hash and window, so of two callers exactly one flips consumed_at.
 * Every refusal on an existing row leaves a consume_refused approval_events row; the win leaves `consumed`.
 */
export function consumeArticlePublishApproval(p: {
  id: string
  key: string
  ownerId: string
  consumer: string
  /** `liveVerified`: the approved live_commit when the caller proved the live branch is still there or descends from
   * it (approvedLiveCommit + isAncestor), else null; anything but the approved value refuses with live_moved. */
  current: { branch: string; commit: string; versionHash: string; liveVerified: string | null }
  nowS?: number
}): ArticlePublishConsumeResult {
  const { id, key, ownerId, consumer, current } = p
  if (typeof id !== 'string' || id === '' || !KEY_RE.test(key) || typeof ownerId !== 'string' || !TELEGRAM_USER_ID.test(ownerId)
    || typeof consumer !== 'string' || consumer === '') {
    return { ok: false, reason: 'bad_request' }
  }
  const now = p.nowS ?? Math.floor(Date.now() / 1000)
  const db = getDb()
  return db.transaction((): ArticlePublishConsumeResult => {
    const pre = getApproval(id)
    if (!pre) return { ok: false, reason: 'not_found' }
    const event = db.prepare(`
      INSERT INTO approval_events (approval_id, event, reason, actor, ref, created_at) VALUES (?, ?, ?, ?, ?, ?)
    `)
    const refuse = (reason: ArticlePublishConsumeRefusal): ArticlePublishConsumeResult => {
      event.run(id, 'consume_refused', reason, consumer, null, now)
      return { ok: false, reason, approval: getApproval(id) }
    }
    if (pre.category !== ARTICLE_PUBLISH_CATEGORY) return refuse('wrong_category')
    if (pre.consumed_at != null) return refuse('already_consumed')
    if (pre.status !== 'approved') return refuse('not_approved')
    if (!isServerFiledApproval(id)) return refuse('not_server_filed')
    const binding = articlePublishBinding(pre)
    if (!binding.bound) return refuse('unbound')
    if (!isOwnerVerified(id, ownerId)) return refuse('not_owner_verified')
    if (pre.resolved_at == null || now > pre.resolved_at + ARTICLE_PUBLISH_CONSUME_WINDOW_S) return refuse('expired')
    const approved = binding.payload
    if (approved.key !== key) return refuse('key_mismatch')
    if (approved.branch !== current.branch || approved.commit !== current.commit) return refuse('moved')
    if (approved.version_hash !== current.versionHash) return refuse('hash_mismatch')
    if (current.liveVerified === null || current.liveVerified !== approved.live_commit) return refuse('live_moved')
    const changes = db.prepare(`
      UPDATE approvals SET consumed_at = ?, consumed_by = ?, consumed_ref = ?
       WHERE id = ? AND category = ? AND status = 'approved' AND consumed_at IS NULL
         AND content_hash = ? AND action_payload = ? AND resolved_at IS NOT NULL AND resolved_at >= ?
    `).run(now, consumer, approved.commit, id, ARTICLE_PUBLISH_CATEGORY, pre.content_hash, pre.action_payload, now - ARTICLE_PUBLISH_CONSUME_WINDOW_S).changes
    if (changes !== 1) return refuse('already_consumed')
    event.run(id, 'consumed', null, consumer, approved.commit, now)
    return { ok: true, approval: getApproval(id) as Approval, payload: approved }
  }).immediate()
}
