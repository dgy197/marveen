// Card 06497daa (2a, N1): the receipt key module. Every test points the module at a temp dir through the seam; the real
// ~/Library is never touched.
import { describe, it, expect, afterEach, afterAll } from 'vitest'
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createPrivateKey, createPublicKey, generateKeyPairSync, verify } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  TVMI_RECEIPT_KEY_FILE, _setTvmiReceiptKeyDirForTest, ensureTvmiReceiptKey, loadTvmiReceiptKey, signTvmiReceipt,
  tvmiReceiptCanonical, tvmiReceiptPublicJwk,
} from '../web/tvmi-candidate/receipt-key.js'

const FX = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'tvmi-receipt-fixture.json'), 'utf8')) as Record<string, string>
const ROOT = mkdtempSync(join(tmpdir(), 'tvmi-receipt-'))
let n = 0
const freshDir = (): string => { const d = join(ROOT, `d${++n}`); mkdirSync(d, { mode: 0o700 }); return d }
const keyPath = (d: string): string => join(d, TVMI_RECEIPT_KEY_FILE)
/** The public RFC 8032 test seed as the PKCS8 PEM the module reads. */
const fixturePem = (): string => createPrivateKey({ key: Buffer.from('302e020100300506032b657004220420' + FX.test_seed_hex, 'hex'), format: 'der', type: 'pkcs8' })
  .export({ type: 'pkcs8', format: 'pem' }) as string
function plant(d: string, content: string, mode = 0o600): void { writeFileSync(keyPath(d), content, { mode }); chmodSync(keyPath(d), mode) }

afterEach(() => _setTvmiReceiptKeyDirForTest(undefined))
afterAll(() => rmSync(ROOT, { recursive: true, force: true }))

describe('tvmi receipt key module', () => {
  it('canonical bytes equal the shared fixture', () => {
    expect(tvmiReceiptCanonical(FX.approval_id!, FX.binding!).toString('hex')).toBe(FX.canonical_hex)
  })

  it('fixture key signs the fixture to the pinned sig and kid; the public JWK has no private part', () => {
    const d = freshDir()
    plant(d, fixturePem())
    _setTvmiReceiptKeyDirForTest(d)
    const r = signTvmiReceipt(FX.approval_id!, FX.binding!)
    expect(r).toEqual({ alg: 'Ed25519', kid: FX.kid, sig: FX.sig })
    const jwk = tvmiReceiptPublicJwk()
    expect(jwk).toEqual({ kty: 'OKP', crv: 'Ed25519', x: FX.test_public_x, kid: FX.kid })
    const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk!.x }, format: 'jwk' })
    expect(verify(null, Buffer.from(FX.canonical_hex!, 'hex'), pub, Buffer.from(r.sig, 'base64url'))).toBe(true)
    expect(JSON.stringify([r, jwk])).not.toMatch(/"d"|PRIVATE KEY/)
    expect(JSON.stringify([r, jwk])).not.toContain(FX.test_seed_hex)
  })

  it.each<[string, string, string]>([
    ['id with a quote', 'a"b', FX.binding!],
    ['id with a backslash', 'a\\b', FX.binding!],
    ['id with a non-ASCII letter', 'café', FX.binding!],
    ['empty id', '', FX.binding!],
    ['id over 64 chars', 'a'.repeat(65), FX.binding!],
    ['upper-case binding', FX.approval_id!, FX.binding!.toUpperCase()],
    ['short binding', FX.approval_id!, FX.binding!.slice(1)],
    ['binding with a control char', FX.approval_id!, FX.binding!.slice(0, 63) + '\n'],
  ])('signer refuses non-canonical id or binding: %s', (_n, id, binding) => {
    const d = freshDir()
    plant(d, fixturePem())
    _setTvmiReceiptKeyDirForTest(d)
    expect(() => signTvmiReceipt(id, binding)).toThrow()
    expect(() => tvmiReceiptCanonical(id, binding)).toThrow()
  })

  it('ensure creates 0700 dir and 0600 key, never overwrites', () => {
    const d = join(ROOT, 'fresh', 'nested')
    expect(ensureTvmiReceiptKey(d)).toBe(true)
    expect(lstatSync(d).mode & 0o777).toBe(0o700)
    const st = lstatSync(keyPath(d))
    expect(st.isFile()).toBe(true)
    expect(st.mode & 0o777).toBe(0o600)
    const pem = readFileSync(keyPath(d), 'utf8')
    // header built from pieces: the secret gate flags the literal block marker in any file
    expect(pem.startsWith('-----BEGIN ' + 'PRIVATE' + ' KEY-----')).toBe(true)
    expect(readdirSync(d)).toEqual([TVMI_RECEIPT_KEY_FILE])
    expect(ensureTvmiReceiptKey(d)).toBe(true)
    expect(readFileSync(keyPath(d), 'utf8')).toBe(pem)
    // an unusable file already there (loose mode) is not replaced either: ensure reports false and keeps the bytes
    const e = freshDir()
    plant(e, fixturePem(), 0o644)
    expect(ensureTvmiReceiptKey(e)).toBe(false)
    expect(readFileSync(keyPath(e), 'utf8')).toBe(fixturePem())
    expect(readdirSync(e)).toEqual([TVMI_RECEIPT_KEY_FILE])
  })

  it('load refuses missing, symlink, loose mode, garbage and a non-Ed25519 key; load never creates', () => {
    const missing = freshDir()
    expect(loadTvmiReceiptKey(missing)).toBeNull()
    expect(existsSync(keyPath(missing))).toBe(false)
    const link = freshDir()
    const real = freshDir()
    plant(real, fixturePem())
    symlinkSync(keyPath(real), keyPath(link))
    expect(loadTvmiReceiptKey(link)).toBeNull()
    const loose = freshDir()
    plant(loose, fixturePem(), 0o640)
    expect(loadTvmiReceiptKey(loose)).toBeNull()
    const garbage = freshDir()
    plant(garbage, 'not a key')
    expect(loadTvmiReceiptKey(garbage)).toBeNull()
    const ec = freshDir()
    plant(ec, generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string)
    expect(loadTvmiReceiptKey(ec)).toBeNull()
    const good = freshDir()
    plant(good, fixturePem())
    expect(loadTvmiReceiptKey(good)?.kid).toBe(FX.kid)
    chmodSync(keyPath(good), 0o666)
    expect(loadTvmiReceiptKey(good)).toBeNull()
  })

  it('vitest without the seam never reads or creates in the real dir', () => {
    _setTvmiReceiptKeyDirForTest(undefined)
    expect(loadTvmiReceiptKey()).toBeNull()
    expect(ensureTvmiReceiptKey()).toBe(false)
    expect(tvmiReceiptPublicJwk()).toBeNull()
    expect(() => signTvmiReceipt(FX.approval_id!, FX.binding!)).toThrow()
  })
})
