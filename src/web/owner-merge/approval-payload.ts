// Card 4e0013c8 (owner-button prod merge), node N1: the `prod_merge` approval
// category, its bound payload, and the binding of that payload to the approval's
// content_hash. Modelled on src/web/credit-gate/approval-payload.ts.
//
// The payload names ONE merge: the live checkout's HEAD the candidate was cut
// from (base_sha) and the commit the owner approves to fast-forward to
// (tip_sha), both as full 40-digit lowercase hex. It has no repository field:
// the repository is the server's PROJECT_ROOT (spec D4), never a request value,
// so a payload that carries one (or any other extra key) is refused.
//
// A payload is accepted only in its CANONICAL form: exactly the text
// canonicalJson() produces (Python's json.dumps(v, ensure_ascii=False,
// sort_keys=True, separators=(",", ":")), UTF-8). The content_hash is the
// sha256 of that text, so one approval has one byte sequence: no whitespace,
// key order, duplicate key, number spelling or escape spelling can make the
// owner see one thing and the gate read another.
//
// Pure: no I/O, no clock, no git. The git checks (branch is the current one,
// base is HEAD, tip exists and descends from base) are the route's and the
// executor's, not this module's.

import { createHash } from 'node:crypto'
import { canonicalJson } from '../../approval-envelope.js'

export const PROD_MERGE_CATEGORY = 'prod_merge'

export const PROD_MERGE_PAYLOAD_KEYS = ['base_sha', 'branch', 'kind', 'source_ref', 'tip_sha', 'v'] as const

// A real payload is ~250 characters; this bounds the text before it is parsed.
export const MAX_PROD_MERGE_PAYLOAD_CHARS = 1024

const SHA1_HEX_RE = /^[0-9a-f]{40}$/
const SHA256_HEX_RE = /^[0-9a-f]{64}$/
// Spec section 4: the alphabet of source_ref (display and log only). `branch` is a ref name too and is checked against
// the live checkout's current branch later; here it only has to fit this conservative alphabet. It is NOT a well-formed
// ref name check (it accepts a//b, /x, x. and x.lock), which is safe because `branch` is only string-compared to the
// live branch and source_ref is display/log only.
const REF_NAME_RE = /^[A-Za-z0-9._/-]{1,120}$/
// A key name is echoed back as the failing field only when it is short and plain, so an attacker's key cannot reach a
// log line or an error body as free text.
const SAFE_KEY_RE = /^[A-Za-z0-9_.-]{1,40}$/

export interface ProdMergePayload {
  readonly v: 1
  readonly kind: 'prod_merge'
  readonly base_sha: string
  readonly tip_sha: string
  readonly branch: string
  readonly source_ref: string
}

export type ProdMergePayloadResult =
  | { readonly ok: true; readonly payload: ProdMergePayload; readonly canonical: string; readonly contentHash: string }
  // The NAME of the first bad field, never its value: safe to log and to answer with.
  | { readonly ok: false; readonly field: string }

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function isRefName(v: unknown): v is string {
  return typeof v === 'string' && REF_NAME_RE.test(v) && !v.startsWith('-') && !v.includes('..')
}

/** The first missing key, else the first extra key (by name), else null. */
function keyProblem(o: Record<string, unknown>): string | null {
  for (const k of PROD_MERGE_PAYLOAD_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(o, k)) return k
  }
  for (const k of Object.keys(o)) {
    if (!(PROD_MERGE_PAYLOAD_KEYS as readonly string[]).includes(k)) return SAFE_KEY_RE.test(k) ? k : 'keys'
  }
  return null
}

/**
 * Strictly parse the action_payload of a prod_merge approval. Accepted only when
 * every field is valid AND the text is exactly the canonical form of what it
 * parses to; the result carries that text and its sha256 (the content_hash the
 * approval must have).
 */
export function parseProdMergePayload(raw: unknown): ProdMergePayloadResult {
  if (typeof raw !== 'string' || raw === '') return { ok: false, field: 'action_payload' }
  if (raw.length > MAX_PROD_MERGE_PAYLOAD_CHARS) return { ok: false, field: 'size' }
  let obj: unknown
  try {
    obj = JSON.parse(raw)
  } catch {
    return { ok: false, field: 'json' }
  }
  if (!isPlainObject(obj)) return { ok: false, field: 'json' }
  const keyField = keyProblem(obj)
  if (keyField !== null) return { ok: false, field: keyField }
  if (obj['v'] !== 1) return { ok: false, field: 'v' }
  if (obj['kind'] !== PROD_MERGE_CATEGORY) return { ok: false, field: 'kind' }
  const base = obj['base_sha']
  if (typeof base !== 'string' || !SHA1_HEX_RE.test(base)) return { ok: false, field: 'base_sha' }
  const tip = obj['tip_sha']
  if (typeof tip !== 'string' || !SHA1_HEX_RE.test(tip)) return { ok: false, field: 'tip_sha' }
  if (!isRefName(obj['branch'])) return { ok: false, field: 'branch' }
  if (!isRefName(obj['source_ref'])) return { ok: false, field: 'source_ref' }
  const canonical = canonicalJson(obj)
  if (canonical === null || canonical !== raw) return { ok: false, field: 'canonical_form' }
  return { ok: true, payload: obj as unknown as ProdMergePayload, canonical, contentHash: prodMergeContentHash(canonical) }
}

/** sha256 hex of the canonical payload text (UTF-8). */
export function prodMergeContentHash(canonical: string): string {
  return createHash('sha256').update(canonical, 'utf8').digest('hex')
}

// Structural, so this module does not depend on db.ts; an Approval fits.
export interface ProdMergeBindable {
  readonly category: string
  readonly content_hash: string | null
  readonly action_payload: string | null
}

// Safe to log: no hash, no payload content.
export type ProdMergeUnboundReason = 'not_prod_merge' | 'no_content_hash' | 'no_payload' | 'bad_payload' | 'hash_mismatch'

export type ProdMergeBinding =
  | { readonly bound: true; readonly payload: ProdMergePayload }
  | { readonly bound: false; readonly reason: ProdMergeUnboundReason }

/** Whether the approval's payload is the very payload its content_hash approves. */
export function prodMergeBinding(a: ProdMergeBindable): ProdMergeBinding {
  if (a.category !== PROD_MERGE_CATEGORY) return { bound: false, reason: 'not_prod_merge' }
  if (typeof a.content_hash !== 'string' || !SHA256_HEX_RE.test(a.content_hash)) return { bound: false, reason: 'no_content_hash' }
  if (typeof a.action_payload !== 'string' || a.action_payload === '') return { bound: false, reason: 'no_payload' }
  const parsed = parseProdMergePayload(a.action_payload)
  if (!parsed.ok) return { bound: false, reason: 'bad_payload' }
  if (parsed.contentHash !== a.content_hash) return { bound: false, reason: 'hash_mismatch' }
  return { bound: true, payload: parsed.payload }
}
