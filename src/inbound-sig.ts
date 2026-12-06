// HMACINBOUND1125: the server's signature on an agent_messages row.
//
// Who speaks with the owner's voice (the channel-inbound envelope) and which row may STOP or interrupt a busy pane
// used to be read off the row itself: from_agent and the urgent / stop_authorized / priority / affects_current_work
// columns. Any process that can write the database could therefore mint an owner-voiced row, STOP included, with one
// INSERT (CHANINBOUNDFORGE1125, measured by Dani: the db-write-gate lets agent_messages writes through). The gate
// rule added for that is a text brake; this is the lock behind it: the rows the server writes carry an HMAC over
// their fields, and delivery honours the owner's voice and the flags only on a row whose HMAC checks out.
//
// The key is store/.inbound-sig-key: 32 random bytes, mode 0600, created by the dashboard at boot. The Telegram
// backfill coordinator (a separate process) only reads it. Stated limit: the key is a file of the same OS user the
// agents run as, so a pre-written script can read it. The bar moves from "one raw INSERT" to "read the key and
// compute the HMAC"; sub-agents are denied the Read (agent-scaffold.ts SUBAGENT_INBOUND_SIG_KEY_DENY) and the file
// is left out of every export (backup.sh STORE_SKIP).
//
// The signed fields include the row id, so a signed row copied into a new row (INSERT ... SELECT) does not verify.
// A delivered signed row put back to pending verifies, so the delivery log in db.ts (inbound_sig_log) stops that one.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { closeSync, openSync, readFileSync, renameSync, writeSync, fsyncSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { STORE_DIR } from './config.js'

export const INBOUND_SIG_KEY_FILE = '.inbound-sig-key'
const KEY_BYTES = 32
const SIG_VERSION = 'v1'
const SIG_VERSION_V2 = 'v2'

/** The fields the v1 signature covers, in this order. */
export interface SignedRowFields {
  id: number
  from_agent: string
  to_agent: string
  content: string
  created_at: number
  stop_authorized?: number | null
  urgent?: number | null
  priority?: number | null
  affects_current_work?: string | null
}

// Card aa93af76: v2 also covers every other field the panel shows or acts on (origin_note, remote_ref, sender_auth).
// v1 stays accepted (rows written before v2, and a coordinator that has not restarted yet), but a row that verifies
// only as v1 has these three fields unproven: the delivery paths show them as null.
export interface VerifiableRow extends SignedRowFields {
  origin_note?: string | null
  remote_ref?: string | null
  sender_auth?: string | null
  inbound_sig?: string | null
}

export type SigVersion = 'v1' | 'v2'
export type SigVerdict =
  | { ok: true; version: SigVersion }
  | { ok: false; reason: 'unsigned' | 'malformed' | 'bad_signature' | 'no_key' }

export function inboundSigKeyPath(storeDir: string = STORE_DIR): string {
  return join(storeDir, INBOUND_SIG_KEY_FILE)
}

let cached: { dir: string; key: Buffer | null; at: number } | null = null
// A missing key is looked up again after this long, so a coordinator that started before the dashboard created the
// key starts signing without a restart.
const MISSING_RECHECK_MS = 10_000

// Test-key seam (card aa93af76). A vitest worker holds one in-memory key, so a test store needs no key file and the
// live store is never read. It lives on globalThis (not in a module variable) so vi.resetModules() does not lose it,
// and it has effect only while VITEST is set: a production process ignores it, whatever is on globalThis.
//   undefined = seam off (the real key file), null = "no key", Buffer = that key.
const TEST_KEY_SLOT = Symbol.for('marveen.inboundSigTestKey')

function seamKey(): Buffer | null | undefined {
  if (!process.env.VITEST) return undefined
  return (globalThis as Record<symbol, Buffer | null | undefined>)[TEST_KEY_SLOT]
}

/** Test hook: set the seam key (Buffer), the "no key" state (null), or switch the seam off (undefined). Inert outside VITEST. */
export function _setInboundSigKeyForTest(key: Buffer | null | undefined): void {
  if (!process.env.VITEST) return
  const g = globalThis as Record<symbol, Buffer | null | undefined>
  if (key === undefined) delete g[TEST_KEY_SLOT]
  else g[TEST_KEY_SLOT] = key
}

/** The key, or null when the file is missing or not KEY_BYTES long. Never creates it. */
export function readInboundSigKey(storeDir: string = STORE_DIR): Buffer | null {
  const seam = seamKey()
  if (seam !== undefined) return seam
  const now = Date.now()
  if (cached && cached.dir === storeDir && (cached.key !== null || now - cached.at < MISSING_RECHECK_MS)) return cached.key
  let key: Buffer | null = null
  try {
    const raw = readFileSync(inboundSigKeyPath(storeDir))
    key = raw.length === KEY_BYTES ? raw : null
  } catch {
    key = null
  }
  cached = { dir: storeDir, key, at: now }
  return key
}

/**
 * The key, created when missing (the dashboard's boot). Written to a temp file with mode 0600 and renamed into place
 * with no overwrite race that matters: a second creator's rename would replace the first's key only if both started
 * on a missing file, and both run in the one dashboard process at boot. Returns null when the store is not writable.
 */
export function ensureInboundSigKey(storeDir: string = STORE_DIR): Buffer | null {
  const seam = seamKey()
  if (seam !== undefined) return seam
  const existing = readInboundSigKey(storeDir)
  if (existing) return existing
  const path = inboundSigKeyPath(storeDir)
  const tmp = `${path}.tmp-${process.pid}`
  try {
    const key = randomBytes(KEY_BYTES)
    const fd = openSync(tmp, 'wx', 0o600)
    try {
      writeSync(fd, key)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, path)
    cached = null
    return readInboundSigKey(storeDir)
  } catch {
    try { unlinkSync(tmp) } catch { /* not there */ }
    cached = null
    return readInboundSigKey(storeDir)
  }
}

/** Test hook: forget the cached key. */
export function _resetInboundSigKeyCacheForTest(): void {
  cached = null
}

/** The canonical bytes: "v1:" and a JSON array, numbers as numbers, the content as it is stored. */
export function canonicalSignedRow(r: SignedRowFields): string {
  return `${SIG_VERSION}:${JSON.stringify([
    r.id, r.from_agent, r.to_agent, r.content, r.created_at,
    r.stop_authorized ?? 0, r.urgent ?? 0, r.priority ?? 0, r.affects_current_work ?? null,
  ])}`
}

export function signRow(r: SignedRowFields, key: Buffer): string {
  return createHmac('sha256', key).update(canonicalSignedRow(r), 'utf8').digest('hex')
}

// The L1 backfill (db.ts) folds the system prefix of a federated id (the part before the first '/') to lower case in
// place, with SQLite's lower(), which folds ASCII letters only. v2 signs that folded form, so the backfill leaves a v2
// signature valid. Not toLowerCase(): it folds non-ASCII letters too, and the stored form would no longer match.
function normFederatedId(id: string): string {
  const i = id.indexOf('/')
  if (i <= 0) return id
  return id.slice(0, i).replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32)) + id.slice(i)
}

/**
 * The v2 canonical bytes: "v2:" and a JSON array of the v1 fields (ids in their folded form) plus origin_note,
 * remote_ref and sender_auth, so every field the panel shows is covered.
 */
// A lone UTF-16 surrogate cannot be stored: SQLite keeps U+FFFD in its place, while JSON.stringify would escape it.
// Every string is brought to its stored (well-formed) shape first, so the row signed at INSERT verifies after a read.
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g
function storedShape(v: unknown): unknown {
  return typeof v === 'string' ? v.replace(LONE_SURROGATE_RE, '\uFFFD') : v
}

export function canonicalSignedRowV2(r: VerifiableRow): string {
  return `${SIG_VERSION_V2}:${JSON.stringify([
    r.id, normFederatedId(r.from_agent), normFederatedId(r.to_agent), r.content, r.created_at,
    r.stop_authorized ?? 0, r.urgent ?? 0, r.priority ?? 0, r.affects_current_work ?? null,
    r.origin_note ?? null, r.remote_ref ?? null, r.sender_auth ?? null,
  ].map(storedShape))}`
}

/** The stored v2 signature: 'v2:' and the HMAC as 64 lower-case hex digits. */
export function signRowV2(r: VerifiableRow, key: Buffer): string {
  return `${SIG_VERSION_V2}:${createHmac('sha256', key).update(canonicalSignedRowV2(r), 'utf8').digest('hex')}`
}

const SIG_V1_RE = /^[0-9a-f]{64}$/
const SIG_V2_RE = /^v2:[0-9a-f]{64}$/

/**
 * The signature verdict of one row, with no database access: unsigned (no signature stored), malformed (not a v1 or v2
 * shape), no_key (the key is missing, so nothing can be told), bad_signature (a MAC that does not match: the row, or
 * a field of it, was changed or copied). A v2 MAC that lost its "v2:" prefix is a v1 candidate and fails as one: the
 * two canonical forms differ, so there is no downgrade.
 */
export function verifyRowSig(r: VerifiableRow, storeDir: string = STORE_DIR): SigVerdict {
  const sig = r.inbound_sig
  if (sig === null || sig === undefined || sig === '') return { ok: false, reason: 'unsigned' }
  if (typeof sig !== 'string') return { ok: false, reason: 'malformed' }
  const version: SigVersion | null = SIG_V2_RE.test(sig) ? 'v2' : SIG_V1_RE.test(sig) ? 'v1' : null
  if (!version) return { ok: false, reason: 'malformed' }
  const key = readInboundSigKey(storeDir)
  if (!key) return { ok: false, reason: 'no_key' }
  const wantHex = version === 'v2' ? signRowV2(r, key).slice(3) : signRow(r, key)
  const want = Buffer.from(wantHex, 'hex')
  const got = Buffer.from(version === 'v2' ? sig.slice(3) : sig, 'hex')
  return want.length === got.length && timingSafeEqual(want, got)
    ? { ok: true, version }
    : { ok: false, reason: 'bad_signature' }
}

/** True when the row carries a v1 or v2 signature that checks out under the current key (constant-time compare). */
export function rowSigOk(r: VerifiableRow, storeDir: string = STORE_DIR): boolean {
  return verifyRowSig(r, storeDir).ok
}
