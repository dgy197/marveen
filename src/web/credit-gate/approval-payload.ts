// The owner-approved credit-gate requests (card fec6335f, blueprint 3.7, node
// N2b): their categories, their bound payloads, and the binding of a payload
// to the approval's content_hash.
//
// Six categories travel the strict Telegram button path of card 345f34e2
// (owner:telegram:<id>, a nonce per button, one conditional UPDATE):
//   credit_gate_calibration    a Console reading, grant by grant (G-02, D-01)
//   credit_gate_canary         the one canary run (K-01)
//   credit_gate_incident_clear the owner lifts one INCIDENT (3.5)
//   credit_gate_enforce        card 40e03382: the ONE button of the grant_model
//                              calibration -- the grant-model config hash, enforce
//                              and the canary's terms in one approval
//   credit_gate_reservation_void  card 77853600: the owner voids ONE batch
//                              reservation that stays 'unknown' for good; the
//                              RAG root authority ledger's evidence (nothing was
//                              ever sent) travels in the payload
//   credit_gate_source_revalidate  card 0d86326c: the owner revalidates ONE usage
//                              source that stays broken as 'replaced' because its
//                              device id changed (a remounted volume); the cursor
//                              as the requester saw it and the current dev travel
//                              in the payload
// The gate itself (consume, calibration, the INCIDENT lift) is node N2c; this
// module only decides what such an approval may carry and whether its payload
// is the one its content_hash approves.
//
// A payload is accepted only in its CANONICAL form: exactly the text
// canonicalJson() produces (Python's json.dumps(v, ensure_ascii=False,
// sort_keys=True, separators=(",", ":")), UTF-8). The content_hash is the
// sha256 of that text. So one approval has one byte sequence: no whitespace,
// key order, duplicate key or escape spelling can make the owner see one
// thing and the gate read another (WYSIWYS). Every key is fixed, every number
// a strict decimal string (money.ts parseUsd: exactly two decimals), and
// nothing in a payload is free text: the only strings that are not a number, a
// date, a hash or an id are the screenshot path and the canary's cwd, and
// their alphabet is closed.
//
// BE-4b P6 (N4b): a canary approval names its run -- the node, the cwd and the
// sha256 of the prompt -- and the gate consumes it only for exactly that run,
// so nobody else holding the Bearer token can spend it on another prompt.
//
// Pure: no I/O, no clock. db.ts uses creditGateBinding() inside the decision
// transaction, the route uses parseCreditGatePayload() on create.

import { createHash } from 'node:crypto'
import { canonicalJson } from '../../approval-envelope.js'
import { parseUtcInstant, SOURCE_ID_RE } from './config.js'
import { MICRO_PER_USD, parseUsd } from './money.js'

export const CREDIT_GATE_APPROVAL_CATEGORIES = [
  'credit_gate_calibration',
  'credit_gate_canary',
  'credit_gate_incident_clear',
  'credit_gate_enforce',
  'credit_gate_reservation_void',
  'credit_gate_source_revalidate',
] as const

export type CreditGateApprovalCategory = (typeof CREDIT_GATE_APPROVAL_CATEGORIES)[number]

const CATEGORY_SET: ReadonlySet<string> = new Set(CREDIT_GATE_APPROVAL_CATEGORIES)

export function isCreditGateCategory(c: unknown): c is CreditGateApprovalCategory {
  return typeof c === 'string' && CATEGORY_SET.has(c)
}

const RESERVED_PREFIX = 'credit_gate_'

/**
 * True when the category claims the reserved credit_gate_ prefix (case and
 * whitespace do not matter). The route accepts such a category only when it is
 * exactly one of the categories above.
 */
export function claimsCreditGatePrefix(c: unknown): boolean {
  return typeof c === 'string' && c.replace(/\s/g, '').toLowerCase().startsWith(RESERVED_PREFIX)
}

/**
 * The requester of a credit-gate approval: an agent id, nothing else. It is
 * shown on the owner's button message, so it must not be a sentence.
 */
export const CREDIT_GATE_REQUESTER_RE = /^[a-z0-9][a-z0-9_-]{0,49}$/

/** A reservation's caller as the gate stores it: the same alphabet as gate.ts CALLER_RE. */
export const RESERVATION_CALLER_RE = /^[A-Za-z0-9_.-]{1,64}$/

// Bounds. The grant limits are gate.ts's (validateCalibration): a reading the
// gate would refuse to use is not offered for approval either.
export const MAX_PAYLOAD_CHARS = 8192
export const MAX_GRANTS = 16
export const MAX_GRANT_USD_MICRO = 10_000 * MICRO_PER_USD
export const MAX_GRANTS_TOTAL_USD_MICRO = 20_000 * MICRO_PER_USD
// K-01: the canary's ceiling is below 1 USD, and it must cost at least 0.10 USD
// so the change shows at two decimals on the Console.
export const CANARY_BUDGET_LIMIT_MICRO = 1 * MICRO_PER_USD
export const CANARY_MIN_EXPECTED_MICRO = 100_000
export const MAX_SCREENSHOT_PATH_CHARS = 300
// The owner's message repeats a path with a non-ASCII letter with every such
// letter escaped (<U+XXXX>, 8 characters): this cap keeps the largest valid
// calibration inside one button message.
export const MAX_SCREENSHOT_NON_ASCII = 64

export interface CalibrationGrantReading {
  readonly granted: string
  readonly expires: string
  readonly original_usd: string
  readonly remaining_usd: string
}

export interface CalibrationPayload {
  readonly v: 1
  readonly kind: 'credit_gate_calibration'
  /** The earliest moment the screenshot may have been taken: YYYY-MM-DDTHH:MM:SSZ. */
  readonly captured_at_lb: string
  readonly grants: readonly CalibrationGrantReading[]
  readonly protected: {
    readonly R: { readonly remaining_usd: string; readonly expires: string }
    readonly V: { readonly remaining_usd: string }
  }
  /** Absolute path of the Console screenshot the numbers were read from. */
  readonly screenshot: string
}

export interface CanaryPayload {
  readonly v: 1
  readonly kind: 'credit_gate_canary'
  /** sha256 hex of the headless runner's launch configuration (E-04). */
  readonly config_hash: string
  readonly model: string
  readonly budget_usd: string
  readonly min_expected_usd: string
  /** The approval id (UUID) of the owner-approved calibration taken before the run. */
  readonly before_calibration_id: string
  /** BE-4b P6: the node id the run is for (the runs API's node_id). */
  readonly node: string
  /** BE-4b P6: the run's working directory, exactly as the runs API receives it. */
  readonly cwd: string
  /** BE-4b P6: sha256 hex of the prompt's UTF-8 bytes. */
  readonly prompt_sha256: string
}

export interface IncidentClearPayload {
  readonly v: 1
  readonly kind: 'credit_gate_incident_clear'
  /** credit_gate_events.id of the INCIDENT the owner lifts. */
  readonly incident_event_id: number
}

/**
 * Card 40e03382: the canary's terms inside the enforce approval. The canary
 * payload's own fields, minus the Console calibration it follows (there is none
 * under the grant model: the first period row is its before-reading).
 */
export interface EnforceCanaryTerms {
  readonly config_hash: string
  readonly model: string
  readonly budget_usd: string
  readonly min_expected_usd: string
  readonly node: string
  readonly cwd: string
  readonly prompt_sha256: string
}

/** Card 40e03382: the one owner button of the grant_model calibration (spec 4). */
export interface EnforcePayload {
  readonly v: 1
  readonly kind: 'credit_gate_enforce'
  /** grantModelHash(): the grant-model config and what it rests on, as the owner saw it. */
  readonly grant_model_hash: string
  readonly mode: 'enforce'
  readonly canary: EnforceCanaryTerms
}

/**
 * Card 77853600: the owner voids one 'unknown' batch reservation. The
 * `reservation` block is what the gate's own row must still say; the `authority`
 * block is the RAG root authority ledger's evidence that the run never sent
 * anything. attempts, charged and reserved are exactly "0": a void must never
 * release something that may have been charged.
 */
export interface ReservationVoidPayload {
  readonly v: 1
  readonly kind: 'credit_gate_reservation_void'
  /** credit_reservations.id (lowercase UUID). */
  readonly reservation_id: string
  readonly reservation: {
    readonly kind: 'batch'
    readonly caller: string
    /** Strict decimal string of micro-USD, > 0 and <= MAX_GRANT_USD_MICRO. */
    readonly amount_micro: string
    /** Strict decimal string of epoch milliseconds (13 digits). */
    readonly created_at_ms: string
  }
  readonly authority: {
    readonly run_id: string
    readonly head: string
    readonly attempts: '0'
    readonly charged_micro: '0'
    readonly reserved_micro: '0'
    /** sha256 hex of the authority ledger the evidence was read from. */
    readonly ledger_sha256: string
  }
}

/**
 * Card 0d86326c: the owner revalidates one usage source the ledger holds as
 * broken ('replaced'). `cursor` is the stored cursor as the requester saw it,
 * `current_dev` the device id the file reports now; the gate applies it only if
 * the stored cursor is still exactly this one, the file has the same inode and
 * the reported device id, and the bytes before the offset still hash to the
 * stored tail. The offset is never moved and the cursor never deleted. Every
 * number is a strict decimal string.
 */
export interface SourceRevalidatePayload {
  readonly v: 1
  readonly kind: 'credit_gate_source_revalidate'
  /** The configured ledger source id (config.ts SOURCE_ID_RE). */
  readonly source: string
  readonly cursor: {
    readonly dev: string
    readonly ino: string
    readonly offset: string
    readonly tail_sha256: string
  }
  readonly current_dev: string
}

export type CreditGatePayload =
  | CalibrationPayload
  | CanaryPayload
  | IncidentClearPayload
  | EnforcePayload
  | ReservationVoidPayload
  | SourceRevalidatePayload

export type CreditGatePayloadResult =
  | { readonly ok: true; readonly payload: CreditGatePayload; readonly canonical: string; readonly contentHash: string }
  // The NAME (path) of the first bad field, never its value: safe to log and to answer with.
  | { readonly ok: false; readonly field: string }

const SHA256_HEX_RE = /^[0-9a-f]{64}$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const STAMP_Z_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/
const MODEL_RE = /^claude-[a-z0-9]+(?:[.-][a-z0-9]+)*$/
// BE-3b LOW-3: printable ASCII and the Hungarian accented letters, nothing
// else: no other script, no look-alike, no combining, invisible or full-width
// character, no no-break space. The same alphabet as the route's attribution
// text (ATTRIBUTION_TEXT_RE), written with escapes so the source carries no
// NFC-vs-NFD ambiguity. checkScreenshot also requires NFC and no trailing
// whitespace.
export const CREDIT_GATE_TEXT_CHARS = '\\x20-\\x7E\\u00E1\\u00E9\\u00ED\\u00F3\\u00F6\\u0151\\u00FA\\u00FC\\u0171\\u00C1\\u00C9\\u00CD\\u00D3\\u00D6\\u0150\\u00DA\\u00DC\\u0170'
const SCREENSHOT_CHARS_RE = new RegExp(`^[${CREDIT_GATE_TEXT_CHARS}]+$`)
const DOT_SEGMENT_RE = /(^|\/)\.{1,2}(\/|$)/
// The runs API's node id alphabet.
const NODE_ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/
// Card 77853600 (reservation void): strict decimal strings, no sign, no leading zero.
const AMOUNT_MICRO_RE = /^(0|[1-9][0-9]{0,11})$/
const EPOCH_MS_RE = /^[1-9][0-9]{12}$/
const HEAD_RE = /^[1-9][0-9]{0,9}$/
const AUTHORITY_RUN_ID_RE = /^[A-Za-z0-9_-]{1,128}$/
// Card 0d86326c (source revalidate): st.dev / st.ino as the ledger stores them (decimal, up to 2^64-1),
// and the offset (the usage file is at most 64 MiB, so 12 digits are plenty).
const DEV_INO_RE = /^(0|[1-9][0-9]{0,19})$/
const CURSOR_OFFSET_RE = /^(0|[1-9][0-9]{0,11})$/

class Bad extends Error {
  constructor(readonly field: string) {
    super(field)
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

// Exactly these keys, each present (none optional in 3.7).
function exactKeys(v: unknown, keys: readonly string[], field: string): Record<string, unknown> {
  if (!isPlainObject(v)) throw new Bad(field)
  const got = Object.keys(v)
  if (got.length !== keys.length || !keys.every((k) => Object.prototype.hasOwnProperty.call(v, k))) {
    throw new Bad(field === '' ? 'keys' : `${field}.keys`)
  }
  return v
}

function usd(v: unknown, field: string): number {
  const m = parseUsd(v)
  if (m === null) throw new Bad(field)
  return m
}

// A grant date: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, a real calendar instant.
function instant(v: unknown, field: string): number {
  const ms = parseUtcInstant(v)
  if (ms === null) throw new Bad(field)
  return ms
}

// An absolute path in the closed alphabet (the screenshot, the canary's cwd).
function checkPath(v: unknown, field: string): string {
  if (typeof v !== 'string' || v.length < 2 || v.length > MAX_SCREENSHOT_PATH_CHARS) throw new Bad(field)
  if (!v.startsWith('/') || v.includes('//') || DOT_SEGMENT_RE.test(v)) throw new Bad(field)
  if (!SCREENSHOT_CHARS_RE.test(v) || v.normalize('NFC') !== v || /\s$/.test(v)) throw new Bad(field)
  if ((v.match(/[^\x20-\x7E]/g) ?? []).length > MAX_SCREENSHOT_NON_ASCII) throw new Bad(field)
  return v
}

function checkScreenshot(v: unknown): string {
  return checkPath(v, 'screenshot')
}

function checkCalibration(o: Record<string, unknown>): void {
  exactKeys(o, ['v', 'kind', 'captured_at_lb', 'grants', 'protected', 'screenshot'], '')
  const lb = o['captured_at_lb']
  if (typeof lb !== 'string' || !STAMP_Z_RE.test(lb)) throw new Bad('captured_at_lb')
  const lbMs = instant(lb, 'captured_at_lb')

  const grants = o['grants']
  if (!Array.isArray(grants) || grants.length === 0 || grants.length > MAX_GRANTS) throw new Bad('grants')
  let totalOriginal = 0
  let totalRemaining = 0
  grants.forEach((g, i) => {
    const p = `grants[${i}]`
    const grant = exactKeys(g, ['granted', 'expires', 'original_usd', 'remaining_usd'], p)
    const granted = instant(grant['granted'], `${p}.granted`)
    // A grant credited after the screenshot cannot be on it.
    if (granted > lbMs) throw new Bad(`${p}.granted`)
    if (instant(grant['expires'], `${p}.expires`) <= granted) throw new Bad(`${p}.expires`)
    const original = usd(grant['original_usd'], `${p}.original_usd`)
    if (original <= 0 || original > MAX_GRANT_USD_MICRO) throw new Bad(`${p}.original_usd`)
    const remaining = usd(grant['remaining_usd'], `${p}.remaining_usd`)
    if (remaining > original) throw new Bad(`${p}.remaining_usd`)
    totalOriginal += original
    totalRemaining += remaining
  })
  if (totalOriginal > MAX_GRANTS_TOTAL_USD_MICRO || totalRemaining > MAX_GRANTS_TOTAL_USD_MICRO) throw new Bad('grants')

  const prot = exactKeys(o['protected'], ['R', 'V'], 'protected')
  const r = exactKeys(prot['R'], ['remaining_usd', 'expires'], 'protected.R')
  usd(r['remaining_usd'], 'protected.R.remaining_usd')
  instant(r['expires'], 'protected.R.expires')
  const vv = exactKeys(prot['V'], ['remaining_usd'], 'protected.V')
  usd(vv['remaining_usd'], 'protected.V.remaining_usd')

  checkScreenshot(o['screenshot'])
}

// The canary terms the canary approval and the enforce approval share, one
// rule set: the runner's config hash, the model, the budget strictly below 1 USD
// and the minimum cost. `at` prefixes the reported field name of a nested copy.
function checkCanaryHead(o: Record<string, unknown>, at: string): void {
  const hash = o['config_hash']
  if (typeof hash !== 'string' || !SHA256_HEX_RE.test(hash)) throw new Bad(`${at}config_hash`)
  const model = o['model']
  if (typeof model !== 'string' || model.length > 64 || !MODEL_RE.test(model)) throw new Bad(`${at}model`)
  const budget = usd(o['budget_usd'], `${at}budget_usd`)
  if (budget <= 0 || budget >= CANARY_BUDGET_LIMIT_MICRO) throw new Bad(`${at}budget_usd`)
  const min = usd(o['min_expected_usd'], `${at}min_expected_usd`)
  if (min < CANARY_MIN_EXPECTED_MICRO || min > budget) throw new Bad(`${at}min_expected_usd`)
}

// The run the canary is for (BE-4b P6): its node, cwd and prompt hash.
function checkCanaryRun(o: Record<string, unknown>, at: string): void {
  const node = o['node']
  if (typeof node !== 'string' || !NODE_ID_RE.test(node)) throw new Bad(`${at}node`)
  checkPath(o['cwd'], `${at}cwd`)
  const promptHash = o['prompt_sha256']
  if (typeof promptHash !== 'string' || !SHA256_HEX_RE.test(promptHash)) throw new Bad(`${at}prompt_sha256`)
}

function checkCanary(o: Record<string, unknown>): void {
  exactKeys(o, ['v', 'kind', 'config_hash', 'model', 'budget_usd', 'min_expected_usd', 'before_calibration_id', 'node', 'cwd', 'prompt_sha256'], '')
  checkCanaryHead(o, '')
  const before = o['before_calibration_id']
  if (typeof before !== 'string' || !UUID_RE.test(before)) throw new Bad('before_calibration_id')
  checkCanaryRun(o, '')
}

function checkEnforce(o: Record<string, unknown>): void {
  exactKeys(o, ['v', 'kind', 'grant_model_hash', 'mode', 'canary'], '')
  const hash = o['grant_model_hash']
  if (typeof hash !== 'string' || !SHA256_HEX_RE.test(hash)) throw new Bad('grant_model_hash')
  if (o['mode'] !== 'enforce') throw new Bad('mode')
  const c = exactKeys(o['canary'], ['config_hash', 'model', 'budget_usd', 'min_expected_usd', 'node', 'cwd', 'prompt_sha256'], 'canary')
  checkCanaryHead(c, 'canary.')
  checkCanaryRun(c, 'canary.')
}

function checkIncidentClear(o: Record<string, unknown>): void {
  exactKeys(o, ['v', 'kind', 'incident_event_id'], '')
  const id = o['incident_event_id']
  if (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0) throw new Bad('incident_event_id')
}

function checkReservationVoid(o: Record<string, unknown>): void {
  exactKeys(o, ['v', 'kind', 'reservation_id', 'reservation', 'authority'], '')
  const id = o['reservation_id']
  if (typeof id !== 'string' || !UUID_RE.test(id)) throw new Bad('reservation_id')
  const r = exactKeys(o['reservation'], ['kind', 'caller', 'amount_micro', 'created_at_ms'], 'reservation')
  if (r['kind'] !== 'batch') throw new Bad('reservation.kind')
  const caller = r['caller']
  if (typeof caller !== 'string' || !RESERVATION_CALLER_RE.test(caller)) throw new Bad('reservation.caller')
  const amount = r['amount_micro']
  if (typeof amount !== 'string' || !AMOUNT_MICRO_RE.test(amount)) throw new Bad('reservation.amount_micro')
  const amountN = Number(amount)
  if (amountN <= 0 || amountN > MAX_GRANT_USD_MICRO) throw new Bad('reservation.amount_micro')
  const created = r['created_at_ms']
  if (typeof created !== 'string' || !EPOCH_MS_RE.test(created)) throw new Bad('reservation.created_at_ms')
  const a = exactKeys(o['authority'], ['run_id', 'head', 'attempts', 'charged_micro', 'reserved_micro', 'ledger_sha256'], 'authority')
  const runId = a['run_id']
  if (typeof runId !== 'string' || !AUTHORITY_RUN_ID_RE.test(runId)) throw new Bad('authority.run_id')
  const head = a['head']
  if (typeof head !== 'string' || !HEAD_RE.test(head)) throw new Bad('authority.head')
  if (a['attempts'] !== '0') throw new Bad('authority.attempts')
  if (a['charged_micro'] !== '0') throw new Bad('authority.charged_micro')
  if (a['reserved_micro'] !== '0') throw new Bad('authority.reserved_micro')
  const ledger = a['ledger_sha256']
  if (typeof ledger !== 'string' || !SHA256_HEX_RE.test(ledger)) throw new Bad('authority.ledger_sha256')
}

function checkSourceRevalidate(o: Record<string, unknown>): void {
  exactKeys(o, ['v', 'kind', 'source', 'cursor', 'current_dev'], '')
  const source = o['source']
  if (typeof source !== 'string' || !SOURCE_ID_RE.test(source)) throw new Bad('source')
  const c = exactKeys(o['cursor'], ['dev', 'ino', 'offset', 'tail_sha256'], 'cursor')
  if (typeof c['dev'] !== 'string' || !DEV_INO_RE.test(c['dev'])) throw new Bad('cursor.dev')
  if (typeof c['ino'] !== 'string' || !DEV_INO_RE.test(c['ino'])) throw new Bad('cursor.ino')
  if (typeof c['offset'] !== 'string' || !CURSOR_OFFSET_RE.test(c['offset'])) throw new Bad('cursor.offset')
  if (typeof c['tail_sha256'] !== 'string' || !SHA256_HEX_RE.test(c['tail_sha256'])) throw new Bad('cursor.tail_sha256')
  if (typeof o['current_dev'] !== 'string' || !DEV_INO_RE.test(o['current_dev'])) throw new Bad('current_dev')
}

/**
 * Strictly parse the action_payload of a credit-gate approval of `category`.
 * Accepted only when every field is valid AND the text is exactly the
 * canonical form of what it parses to; the result carries that text and its
 * sha256 (the content_hash the approval must have).
 */
export function parseCreditGatePayload(category: unknown, raw: unknown): CreditGatePayloadResult {
  if (!isCreditGateCategory(category)) return { ok: false, field: 'category' }
  if (typeof raw !== 'string' || raw === '') return { ok: false, field: 'action_payload' }
  if (raw.length > MAX_PAYLOAD_CHARS) return { ok: false, field: 'size' }
  let obj: unknown
  try {
    obj = JSON.parse(raw)
  } catch {
    return { ok: false, field: 'json' }
  }
  try {
    if (!isPlainObject(obj)) throw new Bad('json')
    if (obj['v'] !== 1) throw new Bad('v')
    if (obj['kind'] !== category) throw new Bad('kind')
    if (category === 'credit_gate_calibration') checkCalibration(obj)
    else if (category === 'credit_gate_canary') checkCanary(obj)
    else if (category === 'credit_gate_enforce') checkEnforce(obj)
    else if (category === 'credit_gate_reservation_void') checkReservationVoid(obj)
    else if (category === 'credit_gate_source_revalidate') checkSourceRevalidate(obj)
    else checkIncidentClear(obj)
  } catch (err) {
    if (err instanceof Bad) return { ok: false, field: err.field }
    throw err
  }
  const canonical = canonicalJson(obj)
  if (canonical === null || canonical !== raw) return { ok: false, field: 'canonical_form' }
  return { ok: true, payload: obj as unknown as CreditGatePayload, canonical, contentHash: creditGateContentHash(canonical) }
}

/** sha256 hex of the canonical payload text (UTF-8). */
export function creditGateContentHash(canonical: string): string {
  return createHash('sha256').update(canonical, 'utf8').digest('hex')
}

// Structural, so this module does not depend on db.ts; an Approval fits.
export interface CreditGateBindable {
  readonly category: string
  readonly content_hash: string | null
  readonly action_payload: string | null
}

// Safe to log: no hash, no payload content.
export type CreditGateUnboundReason = 'not_credit_gate' | 'no_content_hash' | 'no_payload' | 'bad_payload' | 'hash_mismatch'

export type CreditGateBinding =
  | { readonly bound: true; readonly payload: CreditGatePayload }
  | { readonly bound: false; readonly reason: CreditGateUnboundReason }

/** Whether the approval's payload is the very payload its content_hash approves. */
export function creditGateBinding(a: CreditGateBindable): CreditGateBinding {
  if (!isCreditGateCategory(a.category)) return { bound: false, reason: 'not_credit_gate' }
  if (typeof a.content_hash !== 'string' || !SHA256_HEX_RE.test(a.content_hash)) return { bound: false, reason: 'no_content_hash' }
  if (typeof a.action_payload !== 'string' || a.action_payload === '') return { bound: false, reason: 'no_payload' }
  const parsed = parseCreditGatePayload(a.category, a.action_payload)
  if (!parsed.ok) return { bound: false, reason: 'bad_payload' }
  if (parsed.contentHash !== a.content_hash) return { bound: false, reason: 'hash_mismatch' }
  return { bound: true, payload: parsed.payload }
}
