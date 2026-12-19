// Card fe3ed181 (B2): the `article_publish` approval category and its bound payload, built like prod_merge
// (src/web/owner-merge/approval-payload.ts). The payload names ONE article version: the key, the branch, the
// 40-hex tip the owner approves and the 64-hex version hash of that commit. It is accepted only in its CANONICAL
// form (canonicalJson), and the content_hash is the sha256 of that text, so one approval has one byte sequence.
//
// Pure: no I/O, no clock, no db (strict-owner.ts imports this and db.ts imports strict-owner.ts). The consume
// lives in publish-store.ts.

import { createHash } from 'node:crypto'
import { canonicalJson } from '../../approval-envelope.js'
import { ARTICLE_BRANCH_RE } from './branches.js'

export const ARTICLE_PUBLISH_CATEGORY = 'article_publish'
export const ARTICLE_PUBLISH_REQUESTER = 'lapszabasz'
// The prod_merge bounds: a request lives 30 minutes, an owner's press can be consumed for 15 minutes.
export const ARTICLE_PUBLISH_TIMEOUT_S = 1800
export const ARTICLE_PUBLISH_CONSUME_WINDOW_S = 900

// live_commit (card 2367c89e): the live-branch commit the approve measured the scope against; the consume accepts the
// live branch only there or after it (a descendant), never moved back or sideways.
export const ARTICLE_PUBLISH_PAYLOAD_KEYS = ['branch', 'commit', 'key', 'kind', 'live_commit', 'v', 'version_hash'] as const
const MAX_PAYLOAD_CHARS = 1024
const SHA1_HEX_RE = /^[0-9a-f]{40}$/
const SHA256_HEX_RE = /^[0-9a-f]{64}$/
const KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/

export interface ArticlePublishPayload {
  readonly v: 1
  readonly kind: 'article_publish'
  readonly key: string
  readonly branch: string
  readonly commit: string
  readonly live_commit: string
  readonly version_hash: string
}

export type ArticlePublishPayloadResult =
  | { readonly ok: true; readonly payload: ArticlePublishPayload; readonly canonical: string; readonly contentHash: string }
  // The NAME of the first bad field, never its value.
  | { readonly ok: false; readonly field: string }

/** sha256 hex of the canonical payload text (UTF-8). */
export function articlePublishContentHash(canonical: string): string {
  return createHash('sha256').update(canonical, 'utf8').digest('hex')
}

/** The canonical payload text and its hash for one article version (what the approve route files). */
export function buildArticlePublishPayload(p: { key: string; branch: string; commit: string; liveCommit: string; versionHash: string }): { canonical: string; contentHash: string } {
  const canonical = canonicalJson({ v: 1, kind: ARTICLE_PUBLISH_CATEGORY, key: p.key, branch: p.branch, commit: p.commit, live_commit: p.liveCommit, version_hash: p.versionHash })
  if (canonical === null) throw new Error('article_publish payload is not canonicalisable')
  return { canonical, contentHash: articlePublishContentHash(canonical) }
}

export function parseArticlePublishPayload(raw: unknown): ArticlePublishPayloadResult {
  if (typeof raw !== 'string' || raw === '') return { ok: false, field: 'action_payload' }
  if (raw.length > MAX_PAYLOAD_CHARS) return { ok: false, field: 'size' }
  let obj: unknown
  try { obj = JSON.parse(raw) } catch { return { ok: false, field: 'json' } }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) return { ok: false, field: 'json' }
  const o = obj as Record<string, unknown>
  const keys = Object.keys(o)
  if (keys.length !== ARTICLE_PUBLISH_PAYLOAD_KEYS.length || !ARTICLE_PUBLISH_PAYLOAD_KEYS.every((k) => Object.prototype.hasOwnProperty.call(o, k))) {
    return { ok: false, field: 'keys' }
  }
  if (o['v'] !== 1) return { ok: false, field: 'v' }
  if (o['kind'] !== ARTICLE_PUBLISH_CATEGORY) return { ok: false, field: 'kind' }
  if (typeof o['key'] !== 'string' || !KEY_RE.test(o['key'])) return { ok: false, field: 'key' }
  if (typeof o['branch'] !== 'string' || !ARTICLE_BRANCH_RE.test(o['branch'])) return { ok: false, field: 'branch' }
  if (typeof o['commit'] !== 'string' || !SHA1_HEX_RE.test(o['commit'])) return { ok: false, field: 'commit' }
  if (typeof o['live_commit'] !== 'string' || !SHA1_HEX_RE.test(o['live_commit'])) return { ok: false, field: 'live_commit' }
  if (typeof o['version_hash'] !== 'string' || !SHA256_HEX_RE.test(o['version_hash'])) return { ok: false, field: 'version_hash' }
  const canonical = canonicalJson(o)
  if (canonical === null || canonical !== raw) return { ok: false, field: 'canonical_form' }
  return { ok: true, payload: o as unknown as ArticlePublishPayload, canonical, contentHash: articlePublishContentHash(canonical) }
}

// Structural, so this module does not depend on db.ts; an Approval fits.
export interface ArticlePublishBindable {
  readonly category: string
  readonly content_hash: string | null
  readonly action_payload: string | null
}

// Safe to log: no hash, no payload content.
export type ArticlePublishUnboundReason = 'not_article_publish' | 'no_content_hash' | 'no_payload' | 'bad_payload' | 'hash_mismatch'

export type ArticlePublishBinding =
  | { readonly bound: true; readonly payload: ArticlePublishPayload }
  | { readonly bound: false; readonly reason: ArticlePublishUnboundReason }

/** Whether the approval's payload is the very payload its content_hash approves. */
export function articlePublishBinding(a: ArticlePublishBindable): ArticlePublishBinding {
  if (a.category !== ARTICLE_PUBLISH_CATEGORY) return { bound: false, reason: 'not_article_publish' }
  if (typeof a.content_hash !== 'string' || !SHA256_HEX_RE.test(a.content_hash)) return { bound: false, reason: 'no_content_hash' }
  if (typeof a.action_payload !== 'string' || a.action_payload === '') return { bound: false, reason: 'no_payload' }
  const parsed = parseArticlePublishPayload(a.action_payload)
  if (!parsed.ok) return { bound: false, reason: 'bad_payload' }
  if (parsed.contentHash !== a.content_hash) return { bound: false, reason: 'hash_mismatch' }
  return { bound: true, payload: parsed.payload }
}

/** What follows the title in the owner text: it names the payload's own key, branch and commit. */
export function articlePublishDescriptionTail(p: Pick<ArticlePublishPayload, 'key' | 'branch' | 'commit'>): string {
  return `(${p.key}), ág ${p.branch} @ ${p.commit.slice(0, 7)}`
}

// Every C0/C1 control, DEL and Unicode line or paragraph separator becomes a space (no forged line in the owner text).
// eslint-disable-next-line no-control-regex
const TITLE_BREAK_RE = new RegExp(`[\\u0000-\\u001f\\u007f-\\u009f${String.fromCharCode(0x2028, 0x2029)}]+`, 'g')

/** "Cikk élesítése: <title> (<key>), ág <branch> @ <7 hex>": the headline the owner reads; the title is one short plain line. */
export function articlePublishDescription(title: string, p: Pick<ArticlePublishPayload, 'key' | 'branch' | 'commit'>): string {
  const plain = Array.from(title.replace(TITLE_BREAK_RE, ' ').trim()).slice(0, 120).join('')
  return `Cikk élesítése: ${plain || p.key} ${articlePublishDescriptionTail(p)}`
}
