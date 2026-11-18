// DASHOPERATOR1005 PR-2: an 'operator' scoped device key reaches /api/operator/*
// only, decided before any handler; it must expire; and only the owner (token,
// session) reads or changes what an operator gets.
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest'
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
// Card 053f4e66 B: the shared Bearer ('token') mints a device key only while the
// install .env opens BEARER_CREDENTIAL_ADMIN_ENABLED=1 (credential-admin.ts).
// The scope/expiry cases below test what an operator key may be, not that gate,
// so they run against a throwaway install whose .env has the switch open
// (setSwitch(true) in beforeEach); one case pins that an operator-scope mint by
// the token is the gate's too. CLAUDECLAW_ENV_DIR must be set before any app
// module loads. The owner notification of a token mint is stubbed.
const ENV = vi.hoisted(() => {
  const fs = require('node:fs') as typeof import('node:fs')
  const os = require('node:os') as typeof import('node:os')
  const path = require('node:path') as typeof import('node:path')
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'op-scope-env-')))
  process.env.CLAUDECLAW_ENV_DIR = dir
  for (const k of ['BEARER_CREDENTIAL_ADMIN_ENABLED', 'BEARER_CREDENTIAL_ADMIN_UNTIL', 'BEARER_CREDENTIAL_ADMIN_NONCE']) delete process.env[k]
  return { file: path.join(dir, '.env') }
})
vi.mock('../notify.js', () => ({
  notifyChannel: vi.fn(async () => {}),
  notifyTelegram: vi.fn(async () => {}),
  notifySecurityEvent: vi.fn(async () => {}),
}))
// The switch is read from the .env per request, so it can flip between calls.
function setSwitch(on: boolean): void {
  writeFileSync(ENV.file, on ? 'BEARER_CREDENTIAL_ADMIN_ENABLED=1\n' : 'BEARER_CREDENTIAL_ADMIN_ENABLED=0\n')
}
// The owner-switch file goes to a scratch path, never the checkout's store/.
const ACCESS_FILE = vi.hoisted(() => {
  const { mkdtempSync } = require('node:fs') as typeof import('node:fs')
  const { tmpdir } = require('node:os') as typeof import('node:os')
  const { join } = require('node:path') as typeof import('node:path')
  return join(mkdtempSync(join(tmpdir(), 'op-access-route-')), 'operator-access.json')
})
vi.mock('../web/operator-access.js', async (orig) => {
  const real = await orig<typeof import('../web/operator-access.js')>()
  return {
    ...real,
    readOperatorAccess: (p?: string) => real.readOperatorAccess(p ?? ACCESS_FILE),
    writeOperatorAccess: (a: any, p?: string) => real.writeOperatorAccess(a, p ?? ACCESS_FILE),
  }
})

import { initDatabase, getDb } from '../db.js'
import { createDeviceKey, resolveDeviceKey, _clearDeviceKeyCacheForTest } from '../web/auth-device-keys.js'
import { resolveAuth } from '../web/auth-gate.js'
import { operatorGateDecision, OPERATOR_API_PREFIX } from '../web/operator-gate.js'
import { defaultOperatorAccess, normaliseOperatorAccess, readOperatorAccess, type OperatorAccess } from '../web/operator-access.js'
import { tryHandleAuth } from '../web/routes/auth.js'
import { tryHandleOperatorAccess } from '../web/routes/operator-access.js'
import type { RouteContext } from '../web/routes/types.js'

beforeAll(() => { initDatabase(':memory:') })
beforeEach(() => { setSwitch(true); _clearDeviceKeyCacheForTest() })

const ON: OperatorAccess = { ...defaultOperatorAccess(), enabled: true }
const OFF: OperatorAccess = defaultOperatorAccess()
const operator = { kind: 'device', scope: 'operator' }

// Every /api path the server handles, enumerated from the source (not a hand
// list): literal `path === '/api/...'` checks and `/^\/api\/...$/` matchers,
// with each capture group / wildcard replaced by a concrete segment.
function enumerateApiPaths(): string[] {
  const root = join(__dirname, '..')
  const files = [join(root, 'web.ts'), ...readdirSync(join(root, 'web', 'routes')).filter(f => f.endsWith('.ts')).map(f => join(root, 'web', 'routes', f))]
  const out = new Set<string>()
  for (const f of files) {
    const src = readFileSync(f, 'utf-8')
    for (const m of src.matchAll(/'(\/api\/[A-Za-z0-9/_.-]*)'/g)) out.add(m[1]!)
    // A regex literal on one line, from `/^\/api\/` up to its closing `$/`.
    for (const m of src.matchAll(/\/\^(\\\/api\\\/[^\n]*?)\$\//g)) {
      const p = m[1]!
        .replace(/\([^)]*\)/g, 'x') // capture groups -> one concrete segment
        .replace(/\[[^\]]*\][+*]?/g, 'x') // character classes
        .replace(/\\\//g, '/') // unescape slashes
        .replace(/[?+*\\]/g, '')
      if (p.startsWith('/api/')) out.add(p)
    }
  }
  return [...out].sort()
}

describe('operatorGateDecision over every enumerated /api path', () => {
  const paths = enumerateApiPaths()

  it('the enumeration is not trivially small (the scanner works)', () => {
    expect(paths.length).toBeGreaterThan(150)
    expect(paths).toContain('/api/vault')
    expect(paths).toContain('/api/memories')
    expect(paths).toContain('/api/operator-access')
    // regex routes come out whole, with their parameter as a concrete segment
    expect(paths).toContain('/api/agents/x/keys')
    expect(paths).toContain('/api/vault/x')
  })

  it('an operator key is refused on every path outside /api/operator/', () => {
    // A literal, not the imported constant: a mutated prefix must not move the test with it.
    expect(OPERATOR_API_PREFIX).toBe('/api/operator/')
    const allowed = paths.filter(p => !p.startsWith('/api/operator/') && operatorGateDecision(operator, p, () => ON) === null)
    expect(allowed).toEqual([])
  })

  it('a sibling of the operator prefix is outside it (the owner switch route, a future /api/operatorX)', () => {
    for (const p of ['/api/operator-access', '/api/operators', '/api/operator']) {
      expect(operatorGateDecision(operator, p, () => ON), p).not.toBeNull()
    }
  })

  it('with the surface OFF the operator key is refused everywhere, /api/operator/* included', () => {
    expect(operatorGateDecision(operator, '/api/operator/status', () => OFF)).toBe('operator access is turned off')
    expect(operatorGateDecision(operator, '/api/operator/status', () => ON)).toBeNull()
  })

  it('every other credential is untouched by the gate, and it does not even read the switches', () => {
    let reads = 0
    const get = () => { reads++; return OFF }
    for (const kind of ['token', 'session', 'federation']) expect(operatorGateDecision({ kind }, '/api/vault', get)).toBeNull()
    expect(operatorGateDecision({ kind: 'device', scope: 'full' }, '/api/vault', get)).toBeNull()
    expect(reads).toBe(0)
  })
})

describe('the gate binding in web.ts', () => {
  const SRC = readFileSync(join(__dirname, '../web.ts'), 'utf-8')
  it('runs after the 401 check and before ANY handler (network-info and the route chain)', () => {
    // The 401 answer lives in gateRequest (auth-gate.ts) since per-agent tokens; web.ts calls it first.
    const unauthorized = SRC.indexOf('await gateRequest(req, res, url, path, method')
    const gate = SRC.indexOf('operatorGateDecision(auth, path, () => readOperatorAccess())')
    const networkInfo = SRC.indexOf("if (path === '/api/network-info' && method === 'GET')")
    const firstHandler = SRC.indexOf('if (await tryHandleAuth(routeCtx)) return')
    expect(unauthorized).toBeGreaterThan(0)
    expect(gate).toBeGreaterThan(unauthorized)
    expect(gate).toBeLessThan(networkInfo)
    expect(gate).toBeLessThan(firstHandler)
    expect(SRC.slice(gate - 200, gate)).toMatch(/if \(requiresAuth\(path, method\)\) \{/)
  })
})

describe('operator device keys', () => {
  it('an operator key cannot be minted without an expiry', () => {
    expect(() => createDeviceKey('it-op', { scope: 'operator' })).toThrow(/must expire/)
  })

  it('the scope travels from the stored key to the gate', () => {
    const k = createDeviceKey('it-op', { scope: 'operator', expiresInDays: 30 })
    _clearDeviceKeyCacheForTest() // force the DB path
    expect(resolveDeviceKey(k.key)?.scope).toBe('operator')
    const req: any = { headers: { authorization: `Bearer ${k.key}` } }
    const auth = resolveAuth(req, new URL('http://x/api/vault'), '/api/vault', 'GET', 'a'.repeat(64))
    expect(auth).toMatchObject({ kind: 'device', scope: 'operator' })
  })

  it('a key minted without a scope is a full key (existing behaviour unchanged)', () => {
    const k = createDeviceKey('phone')
    expect(k.scope).toBe('full')
    expect(resolveDeviceKey(k.key)?.scope).toBe('full')
  })
})

function fakeCtx(method: string, path: string, body: unknown, auth: RouteContext['auth']) {
  const out: { status: number; body: any } = { status: 0, body: null }
  const res: any = { setHeader() { return res }, writeHead(s: number) { out.status = s; return res }, end(c?: string) { if (c) out.body = JSON.parse(c) } }
  const req: any = Readable.from([Buffer.from(body === undefined ? '' : JSON.stringify(body))])
  req.headers = { 'content-type': 'application/json' }
  return { ctx: { req, res, path, method, url: new URL(`http://localhost${path}`), auth } as RouteContext, out }
}

describe('POST /api/auth/device-keys with a scope', () => {
  // OWNERGATE4-1104: the owner as a session; the bare token mints only the first key of an install with no login.
  const owner = { kind: 'session', user: 'owner' } as RouteContext['auth']

  it('the token\'s operator-key mint is the gate: 403 with the switch off (no row), 201 with it on', async () => {
    // U1C502 fixture (D1, OWNERGATE4-1104 'first-device'): the owner gate stands before the switch, so the bare token
    // reaches the switch only on an install that never issued a device key and has no dashboard login. The earlier
    // cases of this file issued keys on this in-memory db, so back to that install first (rows and the autoincrement
    // counter, which deviceKeyEverIssued reads).
    getDb().exec("DELETE FROM device_keys; DELETE FROM sqlite_sequence WHERE name = 'device_keys'")
    _clearDeviceKeyCacheForTest()
    const token = { kind: 'token' } as RouteContext['auth']
    setSwitch(false)
    const before = (getDb().prepare('SELECT COUNT(*) AS c FROM device_keys').get() as { c: number }).c
    const refused = fakeCtx('POST', '/api/auth/device-keys', { name: 'it-op', scope: 'operator' }, token)
    await tryHandleAuth(refused.ctx)
    expect(refused.out.status).toBe(403)
    expect(refused.out.body).toMatchObject({ code: 'bearer_credential_admin_off' })
    expect(refused.out.body).not.toHaveProperty('key')
    expect((getDb().prepare('SELECT COUNT(*) AS c FROM device_keys').get() as { c: number }).c).toBe(before)
    setSwitch(true)
    const ok = fakeCtx('POST', '/api/auth/device-keys', { name: 'it-op', scope: 'operator' }, token)
    await tryHandleAuth(ok.ctx)
    expect(ok.out.status).toBe(201)
    expect(ok.out.body.scope).toBe('operator')
  })

  it('an operator key defaults to 90 days', async () => {
    const { ctx, out } = fakeCtx('POST', '/api/auth/device-keys', { name: 'it-op', scope: 'operator' }, owner)
    await tryHandleAuth(ctx)
    expect(out.status).toBe(201)
    expect(out.body.scope).toBe('operator')
    const days = (out.body.expires_at - out.body.created_at) / 86400
    expect(days).toBe(90)
  })

  it('an operator key with an explicit "no expiry" is refused', async () => {
    for (const expires of [0, null]) {
      const { ctx, out } = fakeCtx('POST', '/api/auth/device-keys', { name: 'it-op', scope: 'operator', expires_in_days: expires }, owner)
      await tryHandleAuth(ctx)
      expect(out.status).toBe(400)
    }
  })

  it('an operator key lives at most 365 days; over the API a full key does too (card 053f4e66 B, E3)', async () => {
    const ok = fakeCtx('POST', '/api/auth/device-keys', { name: 'it-op', scope: 'operator', expires_in_days: 365 }, owner)
    await tryHandleAuth(ok.ctx)
    expect(ok.out.status).toBe(201)
    const tooLong = fakeCtx('POST', '/api/auth/device-keys', { name: 'it-op', scope: 'operator', expires_in_days: 366 }, owner)
    await tryHandleAuth(tooLong.ctx)
    expect(tooLong.out.status).toBe(400)
    const full = fakeCtx('POST', '/api/auth/device-keys', { name: 'phone', expires_in_days: 365 }, owner)
    await tryHandleAuth(full.ctx)
    expect(full.out.status).toBe(201)
    // The old 3650-day full ceiling is gone: the route refuses it, no row.
    const before = (getDb().prepare('SELECT COUNT(*) AS c FROM device_keys').get() as { c: number }).c
    const fullTooLong = fakeCtx('POST', '/api/auth/device-keys', { name: 'phone', expires_in_days: 3650 }, owner)
    await tryHandleAuth(fullTooLong.ctx)
    expect(fullTooLong.out.status).toBe(400)
    expect(fullTooLong.out.body).toEqual({ error: 'Invalid expires_in_days (1-365)' })
    expect((getDb().prepare('SELECT COUNT(*) AS c FROM device_keys').get() as { c: number }).c).toBe(before)
    expect(() => createDeviceKey('it-op', { scope: 'operator', expiresInDays: 366 })).toThrow(/at most 365 days/)
    // createDeviceKey itself is unchanged (R1): the ceiling is the route's.
    expect(createDeviceKey('phone', { expiresInDays: 3650 }).scope).toBe('full')
  })

  it('an unknown scope is refused', async () => {
    const { ctx, out } = fakeCtx('POST', '/api/auth/device-keys', { name: 'x', scope: 'admin' }, owner)
    await tryHandleAuth(ctx)
    expect(out.status).toBe(400)
  })
})

describe('the owner switches', () => {
  it('only a literal true turns anything on; unknown keys and commands are dropped', () => {
    const a = normaliseOperatorAccess({ enabled: 'yes', capabilities: { update: true, paneView: 1, bogus: true }, commands: ['login', 'rm -rf', 'mcp', 'login'] })
    expect(a.enabled).toBe(false)
    expect(a.capabilities).toEqual({ agentControl: false, mainAgentRestart: false, update: true, vaultWrite: false, vaultOverwrite: false, paneView: false, commands: false })
    expect(a.commands).toEqual(['login', 'mcp'])
  })

  it('a missing or malformed file reads as everything OFF', () => {
    const dir = mkdtempSync(join(tmpdir(), 'op-access-'))
    expect(readOperatorAccess(join(dir, 'nope.json'))).toEqual(defaultOperatorAccess())
    writeFileSync(join(dir, 'bad.json'), '{"enabled": tru')
    expect(readOperatorAccess(join(dir, 'bad.json'))).toEqual(defaultOperatorAccess())
  })

  it('an owner PUT lands in config_change_log with the before, the after and the actor', async () => {
    const before = getDb().prepare("SELECT COUNT(*) AS c FROM config_change_log WHERE key = 'operator-access'").get() as { c: number }
    const { ctx, out } = fakeCtx('PUT', '/api/operator-access', { enabled: true, capabilities: { update: true } }, { kind: 'session', user: 'owner' } as RouteContext['auth'])
    expect(await tryHandleOperatorAccess(ctx)).toBe(true)
    expect(out.status).toBe(200)
    const rows = getDb().prepare("SELECT old_value, new_value, actor FROM config_change_log WHERE key = 'operator-access' ORDER BY id").all() as Array<{ old_value: string; new_value: string; actor: string }>
    expect(rows.length).toBe(before.c + 1)
    const row = rows[rows.length - 1]!
    expect(JSON.parse(row.new_value)).toMatchObject({ enabled: true, capabilities: { update: true, paneView: false } })
    expect(JSON.parse(row.old_value)).toHaveProperty('enabled')
    expect(row.actor).toBe('session:owner')
  })

  it('an unexpected stored scope reads as operator (fail closed), only the literal full is full', () => {
    const k = createDeviceKey('odd')
    getDb().prepare("UPDATE device_keys SET scope = 'FULL' WHERE id = ?").run(k.id)
    _clearDeviceKeyCacheForTest()
    expect(resolveDeviceKey(k.key)?.scope).toBe('operator')
  })

  it('GET/PUT /api/operator-access is owner-only: device keys (full or operator) get 403', async () => {
    for (const auth of [{ kind: 'device', scope: 'full' }, { kind: 'device', scope: 'operator' }, { kind: 'federation' }] as RouteContext['auth'][]) {
      const { ctx, out } = fakeCtx('GET', '/api/operator-access', undefined, auth)
      expect(await tryHandleOperatorAccess(ctx)).toBe(true)
      expect(out.status).toBe(403)
    }
  })
})
