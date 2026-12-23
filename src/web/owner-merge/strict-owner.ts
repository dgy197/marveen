// Card 4e0013c8 (owner-button prod merge), node N3: the categories that only the
// owner's Telegram button may decide AND whose canonical payload is bound to
// the approval's content_hash (spec D12). Until this card that was the
// credit-gate requests alone, and db.ts asked isCreditGateCategory() at each
// of those places; prod_merge joins them, so the places ask this one predicate
// and this one binding instead. email_send is a button category too, but it is
// bound by its envelope (approval-envelope.ts), not here.
//
// Pure: no db, no I/O. db.ts imports this module, never the other way round.

import { CREDIT_GATE_APPROVAL_CATEGORIES, creditGateBinding, isCreditGateCategory } from '../credit-gate/approval-payload.js'
import { PROD_MERGE_CATEGORY, prodMergeBinding } from './approval-payload.js'
import { ARTICLE_PUBLISH_CATEGORY, articlePublishBinding } from '../articles/publish-payload.js'
import { RELAYED_GO_CATEGORY, relayedGoBinding } from '../owner-go/payload.js'

// Card fe3ed181 (B2): article_publish joins them, bound like prod_merge (web/articles/publish-payload.ts).
export const STRICT_OWNER_CATEGORIES: readonly string[] = Object.freeze([...CREDIT_GATE_APPROVAL_CATEGORIES, PROD_MERGE_CATEGORY, ARTICLE_PUBLISH_CATEGORY, RELAYED_GO_CATEGORY])

export function isStrictOwnerCategory(c: unknown): boolean {
  return typeof c === 'string' && STRICT_OWNER_CATEGORIES.includes(c)
}

// Structural, so an Approval (or the partial rows db.ts selects) fits.
export interface StrictOwnerBindable {
  readonly category: string
  readonly content_hash: string | null
  readonly action_payload: string | null
}

// The reason is safe to log: no hash, no payload content.
export type StrictOwnerBinding = { readonly bound: true } | { readonly bound: false; readonly reason: string }

/** Whether the row's payload is the very canonical payload its content_hash approves. */
export function strictOwnerBinding(a: StrictOwnerBindable): StrictOwnerBinding {
  if (isCreditGateCategory(a.category)) {
    const b = creditGateBinding(a)
    return b.bound ? { bound: true } : { bound: false, reason: b.reason }
  }
  if (a.category === PROD_MERGE_CATEGORY) {
    const b = prodMergeBinding(a)
    return b.bound ? { bound: true } : { bound: false, reason: b.reason }
  }
  if (a.category === ARTICLE_PUBLISH_CATEGORY) {
    const b = articlePublishBinding(a)
    return b.bound ? { bound: true } : { bound: false, reason: b.reason }
  }
  if (a.category === RELAYED_GO_CATEGORY) {
    const b = relayedGoBinding(a)
    return b.bound ? { bound: true } : { bound: false, reason: b.reason }
  }
  return { bound: false, reason: 'not_strict_owner' }
}
