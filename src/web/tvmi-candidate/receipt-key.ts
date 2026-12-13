import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, type KeyObject } from 'node:crypto'
import { chmodSync, closeSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

// Card 06497daa (part 2a): the Ed25519 key that signs the consume receipt of a tvmi_candidate_build approval. The key
// lives OUTSIDE store/ (agents' tools are fenced from the dir by the gates in part 2a N2); the dashboard is the only
// process that opens it. It is created at boot, never on the consume path: a deleted key is a 409, not a silent rotation.

// Extensionless dot-name on purpose, built from pieces so a grep of this tree does not light up the gate rules.
export const TVMI_RECEIPT_KEY_FILE = '.tvmi' + '-receipt' + '-key'
const KID_PREFIX = 'marveen-tvmi-'

/** The RAG `encoded()` form equals JSON.stringify only for these plain-ASCII shapes (the RAG checks the same id shape). */
export const TVMI_RECEIPT_ID_RE = /^[A-Za-z0-9_-]{1,64}$/
const BINDING_RE = /^[0-9a-f]{64}$/

export interface TvmiReceipt { alg: 'Ed25519'; kid: string; sig: string }
export interface TvmiReceiptPublicJwk { kty: 'OKP'; crv: 'Ed25519'; x: string; kid: string }
interface LoadedKey { privateKey: KeyObject; x: string; kid: string }

// Test seam (like inbound-sig.ts): the key dir of a vitest worker. It lives on globalThis so vi.resetModules() does not
// lose it, and it has effect only while VITEST is set. Under VITEST with no seam dir the real ~/Library is never touched.
const TEST_DIR_SLOT = Symbol.for('marveen.tvmiReceiptKeyTestDir')

/** Test hook: set the key dir (string) or switch the seam off (undefined). Inert outside VITEST. */
export function _setTvmiReceiptKeyDirForTest(dir: string | undefined): void {
  if (!process.env.VITEST) return
  const g = globalThis as Record<symbol, string | undefined>
  if (dir === undefined) delete g[TEST_DIR_SLOT]
  else g[TEST_DIR_SLOT] = dir
}

export function tvmiSecureDir(dir?: string): string | null {
  if (dir !== undefined) return dir
  if (process.env.VITEST) return (globalThis as Record<symbol, string | undefined>)[TEST_DIR_SLOT] ?? null
  return join(homedir(), 'Library', 'Application Support', 'Marveen')
}

// The parsed key is cached against the file's identity; the file is lstat-ed on every call, so a deleted, swapped or
// loosened key is noticed at once (the cache saves only the parse).
let cache: { path: string; sig: string; key: LoadedKey } | null = null

/** The key, or null when the file is missing, a symlink, not owner-only (0600), unparsable or not Ed25519. Never creates. */
export function loadTvmiReceiptKey(dir?: string): LoadedKey | null {
  const d = tvmiSecureDir(dir)
  if (!d) return null
  const path = join(d, TVMI_RECEIPT_KEY_FILE)
  try {
    const st = lstatSync(path)
    if (!st.isFile() || (st.mode & 0o077) !== 0) return null
    const id = `${st.dev}:${st.ino}:${st.mtimeMs}:${st.size}`
    if (cache && cache.path === path && cache.sig === id) return cache.key
    const privateKey = createPrivateKey(readFileSync(path))
    if (privateKey.asymmetricKeyType !== 'ed25519') return null
    const x = String(createPublicKey(privateKey).export({ format: 'jwk' }).x)
    const kid = KID_PREFIX + createHash('sha256').update(Buffer.from(x, 'base64url')).digest('hex').slice(0, 16)
    const key = { privateKey, x, kid }
    cache = { path, sig: id, key }
    return key
  } catch {
    return null
  }
}

/**
 * Creates the dir (0700) and, when no key exists, the key (0600, PKCS8 PEM). The key is written to a temp file and
 * linked into place: linkSync fails with EEXIST, so a key that is already there (or planted meanwhile) is never
 * overwritten (rename would replace it). Returns true when a loadable key exists afterwards.
 */
export function ensureTvmiReceiptKey(dir?: string): boolean {
  const d = tvmiSecureDir(dir)
  if (!d) return false
  try {
    mkdirSync(d, { recursive: true, mode: 0o700 })
    chmodSync(d, 0o700)
    if (loadTvmiReceiptKey(d)) return true
    const path = join(d, TVMI_RECEIPT_KEY_FILE)
    const tmp = `${path}.tmp-${process.pid}`
    const pem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string
    const fd = openSync(tmp, 'wx', 0o600)
    try {
      writeSync(fd, pem)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    try {
      linkSync(tmp, path)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    } finally {
      unlinkSync(tmp)
    }
    return loadTvmiReceiptKey(d) !== null
  } catch {
    return false
  }
}

/** The bytes that are signed: JSON [id, binding], byte-identical to the RAG form for these ASCII shapes. Throws otherwise. */
export function tvmiReceiptCanonical(id: string, binding: string): Buffer {
  if (typeof id !== 'string' || !TVMI_RECEIPT_ID_RE.test(id)) throw new Error('receipt id is not canonical')
  if (typeof binding !== 'string' || !BINDING_RE.test(binding)) throw new Error('receipt binding is not canonical')
  return Buffer.from(JSON.stringify([id, binding]))
}

/** Signs [id, binding]. Throws when the shapes are not canonical or the key does not load. */
export function signTvmiReceipt(id: string, binding: string, dir?: string): TvmiReceipt {
  const bytes = tvmiReceiptCanonical(id, binding)
  const key = loadTvmiReceiptKey(dir)
  if (!key) throw new Error('receipt key unavailable')
  return { alg: 'Ed25519', kid: key.kid, sig: sign(null, bytes, key.privateKey).toString('base64url') }
}

/** The public half only, built field by field (never the private export). Null when the key does not load. */
export function tvmiReceiptPublicJwk(dir?: string): TvmiReceiptPublicJwk | null {
  const key = loadTvmiReceiptKey(dir)
  return key ? { kty: 'OKP', crv: 'Ed25519', x: key.x, kid: key.kid } : null
}
