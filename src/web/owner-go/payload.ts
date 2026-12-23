// Card 9f6ad95a (owner-button GO), node N1: the `relayed_go` approval payload, its
// binding to content_hash and the one text the recipient gets. Only the canonical
// form is accepted. The owner must see the WHOLE scope, so too long is refused,
// never cut. Pure: no I/O, no clock, no db (so relayed-go.ts is not imported).

import { createHash } from 'node:crypto'
import { canonicalJson } from '../../approval-envelope.js'
import { APP_TZ } from '../../config.js'

export const RELAYED_GO_CATEGORY = 'relayed_go'

export const RELAYED_GO_RECIPIENT = 'fejleszto'

/** sender_auth of the message row the button press writes; the delivery check of N2 reads it too. */
export const OWNER_BUTTON_SENDER_AUTH = 'owner_button'

export const RELAYED_GO_PAYLOAD_KEYS = ['kind', 'out_of_scope', 'recipient', 'scope', 'v', 'valid_minutes'] as const

// The raw text is bounded before it is parsed; the two texts must fit the button message (~3500 characters).
export const MAX_RELAYED_GO_PAYLOAD_CHARS = 8000
export const MAX_RELAYED_GO_SCOPE_CHARS = 2000
export const MAX_RELAYED_GO_OUT_OF_SCOPE_CHARS = 900
export const MAX_RELAYED_GO_VALID_MINUTES = 1440

const SHA256_HEX_RE = /^[0-9a-f]{64}$/
const SAFE_KEY_RE = /^[A-Za-z0-9_.-]{1,40}$/
// Everything the owner cannot see or that reorders the visible text: controls, format characters (bidi, zero width, BOM,
// tags), line and paragraph separators, lone surrogates, private use, unassigned, default-ignorable code points and
// the blank braille cell. A plain newline is taken out before the test.
const HIDDEN_CHAR_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u

export interface RelayedGoPayload {
  readonly v: 1
  readonly kind: 'relayed_go'
  readonly recipient: typeof RELAYED_GO_RECIPIENT
  readonly scope: string
  readonly out_of_scope: string
  readonly valid_minutes: number
}

export type RelayedGoPayloadResult =
  | { readonly ok: true; readonly payload: RelayedGoPayload; readonly canonical: string; readonly contentHash: string }
  // The NAME of the first bad field, never its value: safe to log and to answer with.
  | { readonly ok: false; readonly field: string }

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

// Any white space other than a plain space or newline. Tested on the RAW text: NFKC would turn NBSP into a space.
const ODD_SPACE_RE = /[^\S \n]/u
// Enough of either could push the end of a text out of the owner's sight.
const LONG_SPACE_RUN_RE = / {20}/
const MAX_BLANK_LINE_RUN = 2
// Every line gets a prefix (relayedGoSections), so the number of lines is bounded for the button message to fit.
export const MAX_RELAYED_GO_TEXT_LINES = 40
// A combining mark can strike a word through on the owner's screen only. NFC Hungarian text has none.
const COMBINING_MARK_RE = /\p{M}/u
// What an envelope or header imitation starts with, and the labels of the finished message and of the owner's button
// message (telegram-text.ts): a line that starts with one could pass for the server's own line.
const BRACKET_LINE_RE = /^\s*\[/m
const TAG_OPEN_RE = /<[\p{L}/!]/u
const OWN_LABELS: readonly string[] = [
  'scope:', 'out of scope:', 'mit szabad:', 'mit nem:', 'c\u00edmzett:', '\u00e9rv\u00e9nyess\u00e9g:', 'k\u00e9r\u00e9s:', 'lej\u00e1rat:',
]

// The shape of the section markers and their section names, anywhere in a text.
const MARKER_RE = /={3}|\((?:out of )?scope\)/i

function looksForged(t: string): boolean {
  return MARKER_RE.test(t) || BRACKET_LINE_RE.test(t) || TAG_OPEN_RE.test(t)
    || t.split('\n').some((line) => OWN_LABELS.some((l) => line.trim().toLowerCase().startsWith(l)))
}

function hasTooManyBlankLines(t: string): boolean {
  let run = 0
  for (const line of t.split('\n')) {
    run = line.trim() === '' ? run + 1 : 0
    if (run > MAX_BLANK_LINE_RUN) return true
  }
  return false
}

// Default-deny: the forgery rules are applied to the raw text and to its NFKC form (full-width brackets and colons).
function isOwnerText(v: unknown, max: number): v is string {
  if (typeof v !== 'string' || v.length > max || v.trim() === '') return false
  if (HIDDEN_CHAR_RE.test(v.replaceAll('\n', '')) || ODD_SPACE_RE.test(v)) return false
  if (v !== v.normalize('NFC') || COMBINING_MARK_RE.test(v) || v.split('\n').length > MAX_RELAYED_GO_TEXT_LINES) return false
  const folded = v.normalize('NFKC')
  if (LONG_SPACE_RUN_RE.test(v) || LONG_SPACE_RUN_RE.test(folded) || hasTooManyBlankLines(v)) return false
  return !looksForged(v) && !looksForged(folded)
}

/** The first missing key, else the first extra key (by name), else null. */
function keyProblem(o: Record<string, unknown>): string | null {
  for (const k of RELAYED_GO_PAYLOAD_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(o, k)) return k
  }
  for (const k of Object.keys(o)) {
    if (!(RELAYED_GO_PAYLOAD_KEYS as readonly string[]).includes(k)) return SAFE_KEY_RE.test(k) ? k : 'keys'
  }
  return null
}

/** Strictly parse the action_payload of a relayed_go approval. */
export function parseRelayedGoPayload(raw: unknown): RelayedGoPayloadResult {
  if (typeof raw !== 'string' || raw === '') return { ok: false, field: 'action_payload' }
  if (raw.length > MAX_RELAYED_GO_PAYLOAD_CHARS) return { ok: false, field: 'size' }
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
  if (obj['kind'] !== RELAYED_GO_CATEGORY) return { ok: false, field: 'kind' }
  if (obj['recipient'] !== RELAYED_GO_RECIPIENT) return { ok: false, field: 'recipient' }
  if (!isOwnerText(obj['scope'], MAX_RELAYED_GO_SCOPE_CHARS)) return { ok: false, field: 'scope' }
  if (!isOwnerText(obj['out_of_scope'], MAX_RELAYED_GO_OUT_OF_SCOPE_CHARS)) return { ok: false, field: 'out_of_scope' }
  const minutes = obj['valid_minutes']
  if (typeof minutes !== 'number' || !Number.isInteger(minutes) || minutes < 1 || minutes > MAX_RELAYED_GO_VALID_MINUTES) {
    return { ok: false, field: 'valid_minutes' }
  }
  const canonical = canonicalJson(obj)
  if (canonical === null || canonical !== raw) return { ok: false, field: 'canonical_form' }
  return { ok: true, payload: obj as unknown as RelayedGoPayload, canonical, contentHash: relayedGoContentHash(canonical) }
}

/** sha256 hex of the canonical payload text (UTF-8). */
export function relayedGoContentHash(canonical: string): string {
  return createHash('sha256').update(canonical, 'utf8').digest('hex')
}

// Structural, so this module does not depend on db.ts; an Approval fits.
export interface RelayedGoBindable {
  readonly category: string
  readonly content_hash: string | null
  readonly action_payload: string | null
}

// Safe to log: no hash, no payload content.
export type RelayedGoUnboundReason = 'not_relayed_go' | 'no_content_hash' | 'no_payload' | 'bad_payload' | 'hash_mismatch'

export type RelayedGoBinding =
  | { readonly bound: true; readonly payload: RelayedGoPayload }
  | { readonly bound: false; readonly reason: RelayedGoUnboundReason }

/** Whether the approval's payload is the very payload its content_hash approves. */
export function relayedGoBinding(a: RelayedGoBindable): RelayedGoBinding {
  if (a.category !== RELAYED_GO_CATEGORY) return { bound: false, reason: 'not_relayed_go' }
  if (typeof a.content_hash !== 'string' || !SHA256_HEX_RE.test(a.content_hash)) return { bound: false, reason: 'no_content_hash' }
  if (typeof a.action_payload !== 'string' || a.action_payload === '') return { bound: false, reason: 'no_payload' }
  const parsed = parseRelayedGoPayload(a.action_payload)
  if (!parsed.ok) return { bound: false, reason: 'bad_payload' }
  if (parsed.contentHash !== a.content_hash) return { bound: false, reason: 'hash_mismatch' }
  return { bound: true, payload: parsed.payload }
}

const quoted = (t: string): string => t.split('\n').map((line) => `| ${line}`).join('\n')

/**
 * The two texts between the server's own marker lines: the SAME block in the owner's button message and in the
 * recipient's message. The delivery types a message as ONE line (pane-text.ts), so a line start marks nothing there.
 * What marks a section is the approval id in its markers: the server makes it at filing, after the text is fixed,
 * so no request can contain it. The "| " prefix only helps the owner's eye.
 */
export function relayedGoSections(payload: RelayedGoPayload, approvalId: string): string {
  const tag = approvalId.slice(0, 8)
  return [
    `=== ${tag}: Mit szabad (Scope) ===`, quoted(payload.scope), `=== ${tag}: Scope vége ===`, '',
    `=== ${tag}: Mit nem szabad (Out of scope) ===`, quoted(payload.out_of_scope), `=== ${tag}: Out of scope vége ===`,
  ].join('\n')
}

/**
 * The ONLY producer of the recipient's message text: the consume writes it and the delivery check of N2 rebuilds it
 * from the stored consumed_at. Deterministic. It must not start with the old [GO tg:<id>] marker.
 */
export function relayedGoMessageText(payload: RelayedGoPayload, approvalId: string, consumedAtS: number): string {
  const until = new Date((consumedAtS + payload.valid_minutes * 60) * 1000).toLocaleString('sv-SE', { timeZone: APP_TZ })
  return [
    `[OWNER-BUTTON GO] approval ${approvalId}`,
    `The owner approved this with the Telegram button. Valid until ${until} (${APP_TZ}).`,
    '',
    relayedGoSections(payload, approvalId),
  ].join('\n')
}
