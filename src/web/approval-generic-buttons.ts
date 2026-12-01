// The owner's Telegram buttons on a GENERIC approval (card 5f6677b1, node N1):
// which categories may carry them, what a button is bound to, and the text the
// owner reads above them.
//
// The email_send and credit_gate_* buttons (345f34e2, fec6335f) stay on their
// own path, untouched: this list is separate from TELEGRAM_BUTTON_CATEGORIES,
// and a row decided here never gets the owner-verified trace (db.ts), so
// isOwnerVerified() stays false for it.
//
// A button is bound to the content it was sent with: bind_hash is the sha256 of
// the JSON of {v, category, content_hash, action_payload, action_description},
// and db.ts stores per button sha256(nonceHash ':' bind_hash) only. The press
// recomputes bind_hash from the row, so a row changed after the message went
// out matches no button. Only a row that arrives WITH a content_hash is bound
// (Brainy S2-b); a hash-less row keeps today's plain notification.
//
// data_delete is generic only in the shape the server files for a memory
// delete (routes/memories.ts, Brainy S1-A): the payload is exactly
// {"memory_id":<id>,"version":<16 hex>}, the content_hash is the memory-delete
// anchor of that id and version, and the memory still exists in that version.
// Its text is built from that live row, never from the action_description
// (which any token holder may word as they like, S6).
//
// Pure: no I/O, no clock. The memory row is passed in (db.ts reads it inside
// its transaction, the notifier before sending); only types come from db.ts, so
// db.ts can import this module without a cycle. Nothing here imports
// routes/memories.ts or routes/approvals.ts (both import the approvals route
// side, which will import this).

import { createHash } from 'node:crypto'
import type { Approval, MemoryRow } from '../db.js'
import { OWNER_TEXT, formatExpiry, type ApprovalLang } from './approval-texts.js'
import { TEST_RUN_PREFIX } from '../test-run-marker.js'

// The categories a generic button may decide (Brainy S3, v1, exact; payment
// added by Gyuri's decision, bound like the others). Fail closed: a category
// not named here (a new one, a made-up one, email_send, credit_gate_*,
// email_standing_recipient, external_message, publish_content, ...) never gets
// a generic button.
export const GENERIC_BUTTON_CATEGORIES: readonly string[] = Object.freeze([
  'data_delete',
  'kanban_archive_done',
  'kanban_stuck_nudge',
  'kanban_restructure',
  'memory_maintenance',
  'routine_trivial_fix',
  'deploy_retry',
  'skill_patch',
  'external_skill_adoption',
  'payment',
])

export function isGenericButtonCategory(c: unknown): boolean {
  return typeof c === 'string' && GENERIC_BUTTON_CATEGORIES.includes(c)
}

const SHA256_HEX = /^[0-9a-f]{64}$/
const MEMORY_VERSION_HEX = /^[0-9a-f]{16}$/

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

// Own copies of routes/memories.ts memoryVersion() and memoryDeleteAnchor()
// (that module imports the approvals route, which will import this one). A test
// pins them against the originals.
export function genericMemoryVersion(content: string | null | undefined): string {
  return sha256(content ?? '').slice(0, 16)
}

export function genericMemoryDeleteAnchor(id: number, version: string): string {
  return sha256(`memory-delete\n${id}\n${version}`)
}

export type GenericUnboundReason =
  | 'not_generic' | 'no_content_hash' | 'not_memory_shape' | 'memory_missing' | 'memory_changed'
  | 'no_payload' | 'payload_hash_mismatch'

export type GenericBinding =
  | { bound: true; bindHash: string; memoryDelete: { memoryId: number; version: string; memory: MemoryRow } | null }
  | { bound: false; reason: GenericUnboundReason }

export type GenericBindable = Pick<Approval, 'category' | 'content_hash' | 'action_payload' | 'action_description'>

// The memory id and version of a server-filed memory delete, or null. The
// payload must be byte for byte what the server writes, so no duplicate key,
// spacing, number spelling or extra field can make the shown and the deleted
// memory differ.
function memoryDeleteShape(a: GenericBindable): { memoryId: number; version: string } | null {
  if (typeof a.action_payload !== 'string') return null
  let p: unknown
  try { p = JSON.parse(a.action_payload) } catch { return null }
  if (typeof p !== 'object' || p === null || Array.isArray(p)) return null
  const { memory_id: memoryId, version } = p as Record<string, unknown>
  if (typeof memoryId !== 'number' || !Number.isSafeInteger(memoryId) || memoryId <= 0) return null
  if (typeof version !== 'string' || !MEMORY_VERSION_HEX.test(version)) return null
  if (a.action_payload !== JSON.stringify({ memory_id: memoryId, version })) return null
  if (a.content_hash !== genericMemoryDeleteAnchor(memoryId, version)) return null
  return { memoryId, version }
}

/**
 * Whether a generic button may be bound to this row, and to what. `readMemory`
 * is consulted for a data_delete only (db.ts passes getMemoryById).
 */
export function genericBinding(
  approval: GenericBindable,
  readMemory: (id: number) => MemoryRow | undefined,
): GenericBinding {
  if (!isGenericButtonCategory(approval.category)) return { bound: false, reason: 'not_generic' }
  if (typeof approval.content_hash !== 'string' || !SHA256_HEX.test(approval.content_hash)) {
    return { bound: false, reason: 'no_content_hash' }
  }
  if (typeof approval.action_description !== 'string'
    || (approval.action_payload !== null && typeof approval.action_payload !== 'string')) {
    return { bound: false, reason: 'not_memory_shape' }
  }
  // B1: outside data_delete (its payload is bound by the memory-delete anchor
  // below) the shown payload must be what the content_hash names: the hash is
  // the sha256 of exactly the stored payload string. Otherwise the owner would
  // approve a payload while a consumer holding another hash executes something
  // else. No payload or a different hash: no button, today's plain path.
  if (approval.category !== 'data_delete') {
    if (approval.action_payload === null || approval.action_payload === '') return { bound: false, reason: 'no_payload' }
    if (sha256(approval.action_payload) !== approval.content_hash) return { bound: false, reason: 'payload_hash_mismatch' }
  }
  let memoryDelete: { memoryId: number; version: string; memory: MemoryRow } | null = null
  if (approval.category === 'data_delete') {
    const shape = memoryDeleteShape(approval)
    if (!shape) return { bound: false, reason: 'not_memory_shape' }
    const memory = readMemory(shape.memoryId)
    if (!memory || memory.id !== shape.memoryId) return { bound: false, reason: 'memory_missing' }
    if (genericMemoryVersion(memory.content) !== shape.version) return { bound: false, reason: 'memory_changed' }
    memoryDelete = { ...shape, memory }
  }
  const bindHash = sha256(JSON.stringify({
    v: 1,
    category: approval.category,
    content_hash: approval.content_hash,
    action_payload: approval.action_payload,
    action_description: approval.action_description,
  }))
  return { bound: true, bindHash, memoryDelete }
}

// --- The owner's text ------------------------------------------------------------
//
// Plain text, like every approval message (sendTelegramMessage sets no
// parse_mode). Every requester-written field (agent id, description, payload,
// the memory's owner, tier and content) is split on every character a client
// may render as a line break, each line framed with '┊ ', and every control,
// format (bidi, zero-width), surrogate and separator character shown as
// <U+XXXX>: no forged "Lejárat:" or "Döntés:" line can leave the frame.

const FRAME_PREFIX = '┊ '
const LINE_BREAK = /\r\n|[\n\r\u000b\u000c\u0085\u2028\u2029]/
// Zs (every space but the plain U+0020) and the letters that render empty
// (Hangul fillers, Braille blank, Mongolian vowel separator, which is Cf in
// newer Unicode tables but Zs in older ones) are shown too: a "Lejárat:" line
// padded with them must not pass as a clean line.
const UNSAFE_CHAR = /(?!\u0020)\p{Zs}|[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\u00a0\u1680\u180e\u2000-\u200a\u202f\u205f\u3000\u115f\u1160\u3164\uffa0\u2800]/u

function hex(ch: string): string {
  return (ch.codePointAt(0) as number).toString(16).toUpperCase().padStart(4, '0')
}

/** The string with every control, format, surrogate and separator character as <U+XXXX>. */
export function genericVisible(s: string): string {
  let out = ''
  for (const ch of s) out += UNSAFE_CHAR.test(ch) ? `<U+${hex(ch)}>` : ch
  return out
}

/** Requester text as framed lines: one '┊ ' line per source line, each made visible. */
export function genericFramed(s: string): string[] {
  return s.split(LINE_BREAK).map((l) => FRAME_PREFIX + genericVisible(l))
}

const GENERIC_TEXT = {
  hu: {
    request: (id8: string, hash: string) => `Kérés: ${id8}, tartalom-hash: ${hash}`,
    description: 'A kérés leírása (a kérő szövege):',
    payload: 'A kérés adata (a kérő szövege):',
    noPayload: 'A kérés adata: nincs',
    decide: (id: string) => `Döntés: a lenti gombokkal, vagy Dashboard -> Jóváhagyások (id: ${id})`,
    memory: (id: number, owner: string, tier: string, len: number) =>
      `Emlék végleges törlése: #${id} (gazdája: ${owner}, tier: ${tier}, ${len} karakter).`,
    starts: 'Kezdete:',
    requestedBy: (who: string) => `Kérte: ${who}. A törlés a verziókat is viszi, nem visszaállítható.`,
    version: (version: string, hash16: string) => `Verzió: ${version}, tartalom-hash: ${hash16}`,
    unknownOwner: 'ismeretlen',
  },
  en: {
    request: (id8: string, hash: string) => `Request: ${id8}, content hash: ${hash}`,
    description: 'The request (the requester\'s text):',
    payload: 'The request\'s data (the requester\'s text):',
    noPayload: 'The request\'s data: none',
    decide: (id: string) => `Decide: with the buttons below, or Dashboard -> Approvals (id: ${id})`,
    memory: (id: number, owner: string, tier: string, len: number) =>
      `Permanent deletion of memory #${id} (owner: ${owner}, tier: ${tier}, ${len} characters).`,
    starts: 'Starts with:',
    requestedBy: (who: string) => `Requested by: ${who}. The deletion takes its versions too and cannot be undone.`,
    version: (version: string, hash16: string) => `Version: ${version}, content hash: ${hash16}`,
    unknownOwner: 'unknown',
  },
} as const

/**
 * The button message of a BOUND generic approval, or null when `binding` is not
 * bound (the caller then keeps today's plain notification). A data_delete is
 * worded from the live memory row of the binding, never from the
 * action_description; any other category shows its whole bound content
 * (description, payload, content hash), untruncated -- the caller checks the
 * length (fitsGenericButtonMessage).
 */
export function buildGenericApprovalText(approval: Approval, binding: GenericBinding, lang: ApprovalLang): string | null {
  if (!binding.bound) return null
  const t = GENERIC_TEXT[lang]
  const frame = OWNER_TEXT[lang]
  const hash = approval.content_hash as string
  const head = `${frame.requestTag} ${genericVisible(approval.agent_id)} | ${genericVisible(approval.category)}`
  const tail = [`${frame.expires}: ${formatExpiry(approval.timeout_at, lang)}`, t.decide(approval.id)]
  if (binding.memoryDelete) {
    const { memoryId, version, memory } = binding.memoryDelete
    const snippet = memory.content.replace(/\s+/g, ' ').trim().slice(0, 160)
    const more = memory.content.length > 160 ? '...' : ''
    const owner = memory.agent_id ?? t.unknownOwner
    return [
      head,
      t.memory(memoryId, genericVisible(owner), genericVisible(memory.category ?? '-'), memory.content.length),
      t.starts,
      ...genericFramed(snippet + more),
      t.requestedBy(genericVisible(approval.agent_id)),
      t.version(version, hash.slice(0, 16)),
      ...tail,
    ].join('\n')
  }
  return [
    head,
    t.request(approval.id.slice(0, 8), hash),
    t.description,
    ...genericFramed(approval.action_description),
    ...(approval.action_payload === null ? [t.noPayload] : [t.payload, ...genericFramed(approval.action_payload)]),
    ...tail,
  ].join('\n')
}

// Telegram's 4096, minus the test-run prefix sendTelegramMessage may add, minus
// the room the plugin needs to append the outcome line (the same budget as the
// email_send button message, routes/approvals.ts). Read at call time, not at
// load: db.ts imports this module, and tests that mock test-run-marker without
// TEST_RUN_PREFIX would otherwise fail on load.
export const GENERIC_OUTCOME_RESERVE = 300

export function genericTextLimit(): number {
  return 4096 - TEST_RUN_PREFIX.length - GENERIC_OUTCOME_RESERVE
}

export function fitsGenericButtonMessage(text: string): boolean {
  return text.length <= genericTextLimit()
}

// The line under the plain notification of a bound generic request too long for
// one button message: no nonce is made for it.
export const GENERIC_TOO_LONG_LINE: Readonly<Record<ApprovalLang, string>> = Object.freeze({
  hu: 'A kérés túl hosszú a gombos jóváhagyáshoz (nem fér egy üzenetbe), a dashboardon dönts.',
  en: 'The request is too long for button approval (it does not fit one message); decide on the dashboard.',
})

function formatBudapest(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toLocaleString('hu-HU', { timeZone: 'Europe/Budapest' })
}

/**
 * The outcome line the server returns and the plugin appends under a decided
 * generic button message. A data_delete is consumed by the memory DELETE within
 * the approval window (`windowMinutes`); any other category by its requester,
 * once, in a window the requester names, so no minutes are promised there.
 */
export function formatGenericOutcomeText(
  category: string,
  status: 'approved' | 'rejected',
  resolvedAt: number,
  windowMinutes: number,
): string {
  const when = formatBudapest(resolvedAt)
  if (status === 'rejected') return `❌ Elutasítva: ${when} (Budapest).`
  if (category === 'data_delete') {
    return `✅ Jóváhagyva: ${when} (Budapest). A törlés ${windowMinutes} percen belül, egyszer futhat le.`
  }
  return `✅ Jóváhagyva: ${when} (Budapest). A kérő egyszer használhatja fel.`
}
