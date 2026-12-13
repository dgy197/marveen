import type { Approval } from '../../db.js'

// Card 06497daa (slice 1): the single-use owner approval for one TvMI candidate run. Pure constants and the reply
// shape; the filing route, the owner decision and the consume branch (db.ts consumeCategoryApproval) all read them here.

export const TVMI_CANDIDATE_CATEGORY = 'tvmi_candidate_build'
/** The only sub-agent that may file for and consume this category, with its own per-agent token. */
export const TVMI_CANDIDATE_GRANTEE = 'fejleszto'
/** Longest lifetime of a request, in seconds from filing (the filing route sets timeout_at itself). */
export const TVMI_MAX_EXPIRY_S = 1800
export const TVMI_RUN_REF_RE = /^[A-Za-z0-9._:-]{1,128}$/

/** What the owner decision records: resolved_by of decideApproval({channel:'dashboard', mode:'owner'}). */
export const TVMI_OWNER_RESOLVED_BY = 'dashboard_owner'
/**
 * The approval_events 'decided' row the owner's PATCH must write (decidedEvent, same transaction as the decision).
 * Only decideApproval writes such a row, so a row approved by plain resolveApproval never has it and is not consumable.
 */
export const TVMI_OWNER_DECIDED_ACTOR = 'owner'

/** The success reply of a consume: these six fields and nothing else (no payload, description or run_ref). */
export function tvmiConsumeReply(a: Approval): {
  id: string; category: string; content_hash: string | null; status: string; consumed_by: string | null; consumed_at: number | null
} {
  return {
    id: a.id, category: a.category, content_hash: a.content_hash, status: a.status,
    consumed_by: a.consumed_by ?? null, consumed_at: a.consumed_at,
  }
}
