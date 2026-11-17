// Card 646f3f37 (S1): signed vault reads in SHADOW mode. Every value read gets a signature verdict in its audit line;
// VAULT_SIGNED_READS=enforce (OFF by default) refuses a read that carries no signed identity. Fake keys only.
import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type http from 'node:http'
import { Readable } from 'node:stream'
import type { RouteContext } from '../web/routes/types.js'

const STORE = mkdtempSync(join(tmpdir(), 'vault-signed-reads-test-'))
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), STORE_DIR: STORE }))

const logSpy = { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() }
vi.mock('../logger.js', () => ({ logger: logSpy, PRETTY_OPTIONS: {} }))

const ID = 'EXISTS'
const SECRET_VALUE = 'SECRET-VALUE-do-not-log-7c41'
vi.mock('../web/vault.js', () => ({
  listSecrets: () => [],
  setSecret: () => undefined,
  deleteSecret: () => false,
  getSecret: (id: string) => (id === 'EXISTS' ? SECRET_VALUE : null),
  getSecretsForEnv: () => ({}),
}))

const savedEnvDir = process.env.CLAUDECLAW_ENV_DIR
process.env.CLAUDECLAW_ENV_DIR = STORE
const acl = await import('../web/vault-acl.js')
const { vaultReadSignature, vaultReadSigAllowed, vaultSignedReadsMode, getVaultReadSigCounters, logVaultRead, vaultReadRefused } = acl
const { tryHandleConnectors } = await import('../web/routes/connectors.js')
const { setOverride, clearOverride } = await import('../settings-store.js')
const { initDatabase, getDb } = await import('../db.js')
const { mintAgentSendKey, revokeAgentSendKey, AGENT_SEND_KEY_MAX_LEN } = await import('../web/agent-send-keys.js')

type Auth = RouteContext['auth']
const BARE: Auth = { kind: 'token' }
const CLAIM: Auth = { kind: 'token', agent: 'zz-agent' }
const CLAIM_OTHER: Auth = { kind: 'token', agent: 'other-agent' }
const ACL_FILE = join(STORE, 'vault-acl.json')
const savedSigned = process.env.VAULT_SIGNED_READS
const savedAcl = process.env.VAULT_ACL_MODE

let KEY = ''
const FAKE_KEY = 'mvak_' + 'f'.repeat(43)

beforeEach(() => {
  initDatabase(':memory:')
  KEY = mintAgentSendKey('zz-agent')
  logSpy.info.mockClear()
  logSpy.warn.mockClear()
  delete process.env.VAULT_SIGNED_READS
  delete process.env.VAULT_ACL_MODE
  clearOverride('VAULT_SIGNED_READS')
  clearOverride('VAULT_ACL_MODE')
  rmSync(ACL_FILE, { force: true })
  rmSync(join(STORE, '.env'), { force: true })
})
afterEach(() => {
  vi.useRealTimers()
  if (savedSigned === undefined) delete process.env.VAULT_SIGNED_READS
  else process.env.VAULT_SIGNED_READS = savedSigned
  if (savedAcl === undefined) delete process.env.VAULT_ACL_MODE
  else process.env.VAULT_ACL_MODE = savedAcl
})
afterAll(() => {
  if (savedEnvDir === undefined) delete process.env.CLAUDECLAW_ENV_DIR
  else process.env.CLAUDECLAW_ENV_DIR = savedEnvDir
  rmSync(STORE, { recursive: true, force: true })
})

type Hdrs = Record<string, string | string[]>
// A request stub: node lists a repeated header in rawHeaders, so the stub derives it from the headers it is given.
function mkReq(headers: Hdrs, extra: { method?: string; url?: string; body?: string } = {}): http.IncomingMessage {
  const req = (extra.body !== undefined ? Readable.from([Buffer.from(extra.body)]) : Readable.from([])) as unknown as http.IncomingMessage
  const rawHeaders: string[] = []
  const flat: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    for (const one of Array.isArray(v) ? v : [v]) rawHeaders.push(k, one)
    flat[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v
  }
  Object.assign(req, { headers: flat, rawHeaders, method: extra.method ?? 'GET', url: extra.url ?? '/' })
  return req
}

function mkRes() {
  const r = {
    statusCode: 200, body: '', headers: {} as Record<string, string>,
    writeHead(c: number, h?: Record<string, string>) { r.statusCode = c; Object.assign(r.headers, h ?? {}) },
    end(b?: string) { r.body = b ?? '' },
    setHeader(k: string, v: string) { r.headers[k] = v },
    getHeader(k: string) { return r.headers[k] },
  }
  return r
}
async function call(method: string, path: string, auth: Auth, headers: Hdrs, rawBody?: string) {
  const res = mkRes()
  const req = mkReq(headers, { method, url: path, body: rawBody })
  const ctx: RouteContext = {
    req, res: res as unknown as http.ServerResponse,
    path, method, url: new URL(`http://127.0.0.1:3420${path}`), auth,
  }
  await tryHandleConnectors(ctx)
  return res
}
const get = (id: string, auth: Auth, headers: Hdrs = {}) => call('GET', `/api/vault/${id}`, auth, headers)
const resolve = (ids: string[], auth: Auth, headers: Hdrs = {}) => call('POST', '/api/vault/resolve', auth, headers, JSON.stringify({ ids }))
const readRows = () => logSpy.info.mock.calls.map(c => c[0]).filter(f => f?.event === 'vault-read')
const sigOf = (auth: Auth, headers: Hdrs = {}) => vaultReadSignature(mkReq(headers), auth)

describe('vaultReadSignature: every verdict', () => {
  it('T1 session, device and federation keep their lane', () => {
    expect(sigOf({ kind: 'session', user: 'owner' })).toEqual({ sig: 'session' })
    expect(sigOf({ kind: 'device', device: 'd' })).toEqual({ sig: 'device' })
    expect(sigOf({ kind: 'federation', peer: 'p' } as Auth)).toEqual({ sig: 'federation' })
  })
  it('T2 a sub-agent own token is agent_token, even with a key header that would not resolve', () => {
    expect(sigOf({ kind: 'token', agent: 'zz-agent', tokenAgent: 'zz-agent' })).toEqual({ sig: 'agent_token' })
    expect(sigOf({ kind: 'token', agent: 'zz-agent', tokenAgent: 'zz-agent' }, { 'X-Agent-Key': FAKE_KEY })).toEqual({ sig: 'agent_token' })
  })
  it('T3 no key: bare without a claim, claimed_unsigned with one', () => {
    expect(sigOf(BARE)).toEqual({ sig: 'bare' })
    expect(sigOf(CLAIM)).toEqual({ sig: 'claimed_unsigned' })
    expect(sigOf({ kind: 'token', agent: '   ' })).toEqual({ sig: 'bare' })
  })
  it('T4 a valid key: signed, with the key agent; a claim naming the same agent is fine', () => {
    expect(sigOf(BARE, { 'X-Agent-Key': KEY })).toEqual({ sig: 'signed', signedAgent: 'zz-agent' })
    expect(sigOf(CLAIM, { 'X-Agent-Key': KEY })).toEqual({ sig: 'signed', signedAgent: 'zz-agent' })
  })
  it('T5 a valid key with a claim for another agent: mismatch, no signed agent', () => {
    expect(sigOf(CLAIM_OTHER, { 'X-Agent-Key': KEY })).toEqual({ sig: 'mismatch' })
  })
  it('T6 invalid: unknown, wrong prefix, empty, over-long, repeated header', () => {
    expect(sigOf(CLAIM, { 'X-Agent-Key': FAKE_KEY })).toEqual({ sig: 'invalid' })
    expect(sigOf(CLAIM, { 'X-Agent-Key': 'not-a-key' })).toEqual({ sig: 'invalid' })
    expect(sigOf(CLAIM, { 'X-Agent-Key': '' })).toEqual({ sig: 'invalid' })
    expect(sigOf(CLAIM, { 'X-Agent-Key': 'mvak_' + 'x'.repeat(AGENT_SEND_KEY_MAX_LEN) })).toEqual({ sig: 'invalid' })
    expect(sigOf(CLAIM, { 'X-Agent-Key': [KEY, KEY] })).toEqual({ sig: 'invalid' })
    // an empty claim-less caller with a bad key is invalid too, not bare
    expect(sigOf(BARE, { 'X-Agent-Key': FAKE_KEY })).toEqual({ sig: 'invalid' })
  })
  it('T7 a revoked key is invalid; a rotated-out key is signed inside the grace window and invalid after it', () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    const rotated = mintAgentSendKey('zz-agent')
    expect(sigOf(BARE, { 'X-Agent-Key': KEY })).toEqual({ sig: 'signed', signedAgent: 'zz-agent' })
    vi.setSystemTime(Date.now() + 11 * 60 * 1000)
    expect(sigOf(BARE, { 'X-Agent-Key': KEY })).toEqual({ sig: 'invalid' })
    expect(sigOf(BARE, { 'X-Agent-Key': rotated })).toEqual({ sig: 'signed', signedAgent: 'zz-agent' })
    revokeAgentSendKey('zz-agent')
    expect(sigOf(BARE, { 'X-Agent-Key': rotated })).toEqual({ sig: 'invalid' })
  })
  it('T8 a key-store error is invalid, never a throw, and nothing logged carries the key', () => {
    getDb().close()
    expect(sigOf(CLAIM, { 'X-Agent-Key': KEY })).toEqual({ sig: 'invalid' })
    expect(JSON.stringify([logSpy.info.mock.calls, logSpy.warn.mock.calls, logSpy.error.mock.calls])).not.toContain(KEY)
  })
  it('T9 vaultReadSigAllowed: the five signed lanes pass, the other four do not', () => {
    for (const s of ['session', 'device', 'federation', 'agent_token', 'signed'] as const) expect(vaultReadSigAllowed(s)).toBe(true)
    for (const s of ['mismatch', 'invalid', 'claimed_unsigned', 'bare'] as const) expect(vaultReadSigAllowed(s)).toBe(false)
  })
})

describe('vaultSignedReadsMode', () => {
  it('M1 the code default is shadow', () => {
    expect(vaultSignedReadsMode({})).toBe('shadow')
    expect(vaultSignedReadsMode()).toBe('shadow')
  })
  it('M2 only the exact value enforce enforces, from the environment or the registry', () => {
    expect(vaultSignedReadsMode({ VAULT_SIGNED_READS: 'enforce' })).toBe('enforce')
    expect(vaultSignedReadsMode({ VAULT_SIGNED_READS: ' enforce ' })).toBe('enforce')
    expect(vaultSignedReadsMode({ VAULT_SIGNED_READS: 'Enforce' })).toBe('shadow')
    expect(vaultSignedReadsMode({ VAULT_SIGNED_READS: 'on' })).toBe('shadow')
    expect(setOverride('VAULT_SIGNED_READS', 'enforce').ok).toBe(true)
    expect(vaultSignedReadsMode({})).toBe('enforce')
    expect(setOverride('VAULT_SIGNED_READS', 'shadow').ok).toBe(true)
    expect(vaultSignedReadsMode({})).toBe('shadow')
  })
})

describe('the audit line', () => {
  it('A1 carries sig, signed_agent when signed, and never the value or the key; the counter moves', async () => {
    const before = getVaultReadSigCounters()
    await get(ID, BARE)
    await get(ID, CLAIM)
    await get(ID, CLAIM, { 'X-Agent-Key': KEY })
    await resolve([ID], BARE, { 'X-Agent-Key': FAKE_KEY })
    const rows = readRows()
    expect(rows.map(r => r.sig)).toEqual(['bare', 'claimed_unsigned', 'signed', 'invalid'])
    expect(rows[2]).toMatchObject({ signed_agent: 'zz-agent', id: ID, channel: 'value' })
    expect('signed_agent' in rows[0]).toBe(false)
    expect('signed_agent' in rows[3]).toBe(false)
    const dump = JSON.stringify(logSpy.info.mock.calls) + JSON.stringify(logSpy.warn.mock.calls)
    expect(dump).not.toContain(SECRET_VALUE)
    expect(dump).not.toContain(KEY)
    expect(dump).not.toContain(FAKE_KEY)
    const after = getVaultReadSigCounters()
    for (const [sig, n] of [['bare', 1], ['claimed_unsigned', 1], ['signed', 1], ['invalid', 1]] as const) {
      expect((after[sig] ?? 0) - (before[sig] ?? 0)).toBe(n)
    }
  })
  it('A2 logVaultRead computes the verdict itself when the caller passes none', () => {
    logVaultRead(ID, CLAIM, true, mkReq({ 'X-Agent-Key': KEY }), {})
    expect(readRows()[0]).toMatchObject({ sig: 'signed', signed_agent: 'zz-agent' })
  })
  it('A3 a resolve of several ids carries one verdict on every row of the request', async () => {
    await resolve([ID, 'nope', 'ssh-key-x'], CLAIM, { 'X-Agent-Key': KEY })
    const rows = readRows()
    expect(rows).toHaveLength(3)
    expect(rows.every(r => r.sig === 'signed' && r.signed_agent === 'zz-agent' && r.channel === 'resolve')).toBe(true)
  })
})

describe('shadow mode: the answers do not change', () => {
  it('S1 value GET: bare and claimed_unsigned (and an invalid key) still read', async () => {
    for (const [auth, headers] of [[BARE, {}], [CLAIM, {}], [CLAIM, { 'X-Agent-Key': FAKE_KEY }]] as const) {
      const res = await get(ID, auth, headers)
      expect(res.statusCode).toBe(200)
      expect(JSON.parse(res.body)).toEqual({ id: ID, value: SECRET_VALUE })
    }
  })
  it('S2 resolve: bare and claimed_unsigned get the same body as before, with no unsigned reason', async () => {
    for (const auth of [BARE, CLAIM]) {
      const res = await resolve([ID, 'nope', 'ssh-key-x'], auth)
      expect(res.statusCode).toBe(200)
      expect(JSON.parse(res.body)).toEqual({
        values: { [ID]: SECRET_VALUE }, missing: ['nope'], refused: [{ id: 'ssh-key-x', reason: 'ssh-key' }], mode: 'audit',
      })
    }
  })
  it('S3 an explicit shadow value changes nothing', async () => {
    process.env.VAULT_SIGNED_READS = 'shadow'
    expect((await get(ID, BARE)).statusCode).toBe(200)
    expect(JSON.parse((await resolve([ID], BARE)).body).values).toEqual({ [ID]: SECRET_VALUE })
  })
})

describe('enforce mode', () => {
  beforeEach(() => { process.env.VAULT_SIGNED_READS = 'enforce' })

  const UNSIGNED: Array<[string, Auth, Hdrs]> = [
    ['bare', BARE, {}],
    ['claimed_unsigned', CLAIM, {}],
    ['invalid', CLAIM, { 'X-Agent-Key': FAKE_KEY }],
    ['mismatch', CLAIM_OTHER, { 'X-Agent-Key': '__KEY__' }],
  ]
  const hdrs = (h: Hdrs): Hdrs => (h['X-Agent-Key'] === '__KEY__' ? { 'X-Agent-Key': KEY } : h)

  it('E1 value GET: bare, claimed_unsigned, invalid and mismatch get 403 and no value; the row says refused', async () => {
    for (const [sig, auth, h] of UNSIGNED) {
      logSpy.info.mockClear()
      const res = await get(ID, auth, hdrs(h))
      expect(res.statusCode, sig).toBe(403)
      expect(JSON.parse(res.body)).toEqual({ error: 'signed identity required' })
      expect(res.body).not.toContain(SECRET_VALUE)
      expect(readRows()[0], sig).toMatchObject({ sig, refused: true, channel: 'value' })
    }
  })
  it('E2 resolve: the same four get 200 with every id refused as unsigned, and no value', async () => {
    for (const [sig, auth, h] of UNSIGNED) {
      logSpy.info.mockClear()
      const res = await resolve([ID, 'nope'], auth, hdrs(h))
      expect(res.statusCode, sig).toBe(200)
      const body = JSON.parse(res.body)
      expect(body.values).toEqual({})
      expect(body.missing).toEqual([])
      expect(body.refused).toEqual([{ id: ID, reason: 'unsigned' }, { id: 'nope', reason: 'unsigned' }])
      expect(res.body).not.toContain(SECRET_VALUE)
      expect(readRows().map(r => [r.sig, r.refused])).toEqual([[sig, true], [sig, true]])
    }
  })
  it('E3 a signed read is served on both lanes', async () => {
    const g = await get(ID, CLAIM, { 'X-Agent-Key': KEY })
    expect(g.statusCode).toBe(200)
    expect(JSON.parse(g.body)).toEqual({ id: ID, value: SECRET_VALUE })
    const r = JSON.parse((await resolve([ID], BARE, { 'X-Agent-Key': KEY })).body)
    expect(r.values).toEqual({ [ID]: SECRET_VALUE })
    expect(r.refused).toEqual([])
  })
  it('E4 session, device and a sub-agent own token are served', async () => {
    expect((await get(ID, { kind: 'session', user: 'owner' })).statusCode).toBe(200)
    expect((await get(ID, { kind: 'device', device: 'd' })).statusCode).toBe(200)
    // a sub-agent token is held to the allowlist in every mode: list it, then it reads
    writeFileSync(ACL_FILE, JSON.stringify({ [ID]: ['zz-agent'] }), 'utf-8')
    const tok: Auth = { kind: 'token', agent: 'zz-agent', tokenAgent: 'zz-agent' }
    expect((await get(ID, tok)).statusCode).toBe(200)
    expect(JSON.parse((await resolve([ID], tok)).body).values).toEqual({ [ID]: SECRET_VALUE })
  })
  it('E5 the ssh-key refusal is unchanged: reason ssh-key on resolve, the old 403 text on GET', async () => {
    const r = JSON.parse((await resolve(['ssh-key-x', ID], BARE)).body)
    expect(r.refused).toEqual([{ id: 'ssh-key-x', reason: 'ssh-key' }, { id: ID, reason: 'unsigned' }])
    const g = await get('ssh-key-x', BARE)
    expect(g.statusCode).toBe(403)
    expect(JSON.parse(g.body)).toEqual({ error: 'SSH private keys are not served by this route' })
    // and a signed caller is still refused the key
    const gs = await get('ssh-key-x', CLAIM, { 'X-Agent-Key': KEY })
    expect(JSON.parse(gs.body)).toEqual({ error: 'SSH private keys are not served by this route' })
  })
  it('E6 the registry switch enforces too, and the allowlist still applies on top of a signature', async () => {
    delete process.env.VAULT_SIGNED_READS
    expect(setOverride('VAULT_SIGNED_READS', 'enforce').ok).toBe(true)
    expect((await get(ID, BARE)).statusCode).toBe(403)
    process.env.VAULT_ACL_MODE = 'enforce'
    const res = await get(ID, CLAIM, { 'X-Agent-Key': KEY })
    expect(res.statusCode).toBe(403)
    expect(JSON.parse(res.body).error).toContain('allowlist')
  })
  it('E7 a missing secret for a signed caller is still a 404', async () => {
    expect((await get('nope', CLAIM, { 'X-Agent-Key': KEY })).statusCode).toBe(404)
  })
})

// Card 8bf2b58e (S2a): in VAULT_ACL_MODE=enforce a caller that is signed but sends no X-Agent-Id is judged by its SIGNED
// name (an agent, or a svc-<name> service identity), not waved through as nameless.
describe('the allowlist judges the signed name when there is no claim', () => {
  const writeAcl = (acl: Record<string, string[]>) => writeFileSync(ACL_FILE, JSON.stringify(acl), 'utf-8')
  let SVC_KEY = ''
  beforeEach(() => {
    process.env.VAULT_ACL_MODE = 'enforce'
    SVC_KEY = mintAgentSendKey('svc-hangkapu')
  })

  it('L1 signed, no X-Agent-Id, the secret is allowlisted to ANOTHER agent: refused on both lanes (reason acl)', async () => {
    writeAcl({ [ID]: ['other-agent'] })
    const g = await get(ID, BARE, { 'X-Agent-Key': KEY })
    expect(g.statusCode).toBe(403)
    expect(JSON.parse(g.body).error).toContain('allowlist')
    expect(g.body).not.toContain(SECRET_VALUE)
    const r = JSON.parse((await resolve([ID], BARE, { 'X-Agent-Key': KEY })).body)
    expect(r.values).toEqual({})
    expect(r.refused).toEqual([{ id: ID, reason: 'acl' }])
    expect(JSON.stringify(r)).not.toContain(SECRET_VALUE)
  })
  it('L2 signed, no X-Agent-Id, allowlisted to it: served on both lanes', async () => {
    writeAcl({ [ID]: ['zz-agent'] })
    const g = await get(ID, BARE, { 'X-Agent-Key': KEY })
    expect(g.statusCode).toBe(200)
    expect(JSON.parse(g.body)).toEqual({ id: ID, value: SECRET_VALUE })
    expect(JSON.parse((await resolve([ID], BARE, { 'X-Agent-Key': KEY })).body).values).toEqual({ [ID]: SECRET_VALUE })
  })
  it('L3 signed, no allowlist entry or an empty list: refused (the same rule as a claimed agent)', async () => {
    expect((await get(ID, BARE, { 'X-Agent-Key': KEY })).statusCode).toBe(403)
    writeAcl({ [ID]: [] })
    expect((await get(ID, BARE, { 'X-Agent-Key': KEY })).statusCode).toBe(403)
  })
  it('L4 a service identity: svc-hangkapu is served only when listed under that name', async () => {
    writeAcl({ [ID]: ['zz-agent'] })
    expect((await get(ID, BARE, { 'X-Agent-Key': SVC_KEY })).statusCode).toBe(403)
    writeAcl({ [ID]: ['zz-agent', 'svc-hangkapu'] })
    const res = await get(ID, BARE, { 'X-Agent-Key': SVC_KEY })
    expect(res.statusCode).toBe(200)
    const rows = readRows()
    expect(rows[rows.length - 1]).toMatchObject({ sig: 'signed', signed_agent: 'svc-hangkapu', refused: false })
  })
  it('L5 a signed caller with a claim: the claim is the same name, so the verdict is unchanged', async () => {
    writeAcl({ [ID]: ['other-agent'] })
    expect((await get(ID, CLAIM, { 'X-Agent-Key': KEY })).statusCode).toBe(403)
    writeAcl({ [ID]: ['zz-agent'] })
    expect((await get(ID, CLAIM, { 'X-Agent-Key': KEY })).statusCode).toBe(200)
  })
  it('L6 audit mode (the default) is unchanged: a signed caller is served whatever the allowlist says', async () => {
    delete process.env.VAULT_ACL_MODE
    writeAcl({ [ID]: ['other-agent'] })
    expect((await get(ID, BARE, { 'X-Agent-Key': KEY })).statusCode).toBe(200)
    expect(JSON.parse((await resolve([ID], BARE, { 'X-Agent-Key': KEY })).body).refused).toEqual([])
  })
  it('L7 an unsigned bare caller is still not judged by the allowlist (that is VAULT_SIGNED_READS\' job)', async () => {
    writeAcl({ [ID]: ['other-agent'] })
    expect((await get(ID, BARE)).statusCode).toBe(200)
    expect((await get(ID, BARE, { 'X-Agent-Key': FAKE_KEY })).statusCode).toBe(200) // invalid: no signed name to judge
  })
  it('L8 vaultReadRefused: signedAgent only counts in enforce, never overrides a claim, never touches the tokenAgent branch', () => {
    const list = { [ID]: ['zz-agent'] }
    expect(vaultReadRefused(ID, BARE, list, 'enforce', 'other-agent')).toBe(true)
    expect(vaultReadRefused(ID, BARE, list, 'enforce', 'zz-agent')).toBe(false)
    expect(vaultReadRefused(ID, BARE, list, 'enforce', undefined)).toBe(false)
    expect(vaultReadRefused(ID, BARE, list, 'audit', 'other-agent')).toBe(false)
    expect(vaultReadRefused(ID, CLAIM, list, 'enforce', 'other-agent')).toBe(false) // the claim zz-agent is listed
    expect(vaultReadRefused(ID, CLAIM_OTHER, list, 'enforce', 'zz-agent')).toBe(true) // the claim other-agent is not
    const tok: Auth = { kind: 'token', agent: 'zz-agent', tokenAgent: 'zz-agent' }
    expect(vaultReadRefused(ID, tok, list, 'audit', 'other-agent')).toBe(false)
    expect(vaultReadRefused(ID, tok, { [ID]: ['other-agent'] }, 'audit', 'zz-agent')).toBe(true)
  })
})
