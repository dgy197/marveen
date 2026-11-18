// SSHKEYOWNER1115 (card fa6c7ea2): generating, importing and deleting an SSH key take the owner's session once a
// dashboard login exists. The fleet's one shared bearer token reaches these routes from every agent, so without the
// gate any agent could mint a key, plant a private key or delete the pool. The list and the public key carry no
// private material and stay open. Real mayActAsOwner, real sessions; principals are the RouteContext['auth'] shapes.
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest'
import type http from 'node:http'
import { Readable } from 'node:stream'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type { RouteContext } from '../web/routes/types.js'

const tmpRoot = mkdtempSync(join(tmpdir(), 'vault-ssh-keys-owner-gate-'))
afterAll(() => { rmSync(tmpRoot, { recursive: true, force: true }) })
mkdirSync(join(tmpRoot, 'store'), { recursive: true })

vi.mock('../config.js', async (orig) => {
  const actual = await orig<typeof import('../config.js')>()
  return { ...actual, PROJECT_ROOT: tmpRoot, STORE_DIR: join(tmpRoot, 'store') }
})

const { initDatabase, getDb, createDashboardUser, listVaultSshKeys, getVaultSshKey } = await import('../db.js')
const { tryHandleVaultSshKeys } = await import('../web/routes/vault-ssh-keys.js')
const { getSecret } = await import('../web/vault.js')
const { createSession, _clearSessionCacheForTest } = await import('../web/auth-sessions.js')
const { SESSION_COOKIE_NAME } = await import('../web/auth-gate.js')

type Auth = RouteContext['auth']

const TOKEN: Auth = { kind: 'token' }
const SUB_AGENT_TOKEN: Auth = { kind: 'token', agent: 'zara', tokenAgent: 'zara' }
const SESSION: Auth = { kind: 'session', user: 'owner' }
const DEVICE_FULL: Auth = { kind: 'device', device: 'Bridge', deviceId: 1, scope: 'full' }
// The union has no separate operator-key kind: an operator key is a 'device' principal with scope 'operator'.
const OPERATOR_KEY: Auth = { kind: 'device', device: 'Op', deviceId: 2, scope: 'operator' }
const FEDERATION_PEER: Auth = { kind: 'federation', peer: 'peer-a' }

let cookie = ''
const cookieHeader = () => `${SESSION_COOKIE_NAME}=${cookie}`
// true = the owner's valid session cookie; 'bogus' = a cookie that names no session (R1-E1).
type CookieMode = boolean | 'bogus'

async function call(method: string, path: string, auth: Auth, body?: unknown, withCookie: CookieMode = false) {
  const req = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]) as unknown as http.IncomingMessage
  req.headers = withCookie === 'bogus' ? { cookie: `${SESSION_COOKIE_NAME}=not-a-session-value` }
    : withCookie ? { cookie: cookieHeader() } : {}
  const out = { status: 0, body: '' }
  const res = {
    writeHead(s: number) { out.status = s; return res },
    setHeader() {},
    end(d?: string) { if (d !== undefined) out.body += d },
  }
  const url = new URL(`http://127.0.0.1:3420${path}`)
  const handled = await tryHandleVaultSshKeys({ req, res: res as unknown as http.ServerResponse, path: url.pathname, method, url, auth })
  expect(handled).toBe(true)
  return {
    status: out.status || 200,
    raw: out.body,
    json: () => JSON.parse(out.body || '{}') as Record<string, any>,
    // true when nothing ever pulled bytes from the request stream
    bodyUntouched: !(req as any).readableDidRead,
  }
}

function freshPrivateKey(): string {
  const dir = mkdtempSync(join(tmpdir(), 'vault-ssh-keys-owner-fixture-'))
  try {
    execFileSync('ssh-keygen', ['-t', 'ed25519', '-f', join(dir, 'k'), '-N', '', '-C', 'fixture'], { stdio: 'pipe' })
    return readFileSync(join(dir, 'k'), 'utf-8')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const generate = (auth: Auth, withCookie: CookieMode = false, label = 'gen-key') =>
  call('POST', '/api/vault/ssh-keys', auth, { label, username: 'deploy' }, withCookie)
const importKey = (auth: Auth, withCookie: CookieMode = false, label = 'imp-key') =>
  call('POST', '/api/vault/ssh-keys/import', auth, { label, username: 'deploy', privateKey: freshPrivateKey() }, withCookie)
const del = (auth: Auth, id: string, withCookie: CookieMode = false) =>
  call('DELETE', `/api/vault/ssh-keys/${id}`, auth, undefined, withCookie)

// Seeds one generated and one imported key through the owner session principal (which passes in any state).
async function seedKeys(): Promise<{ genId: string; impId: string }> {
  const g = await generate(SESSION)
  const i = await importKey(SESSION)
  expect(g.status).toBe(201)
  expect(i.status).toBe(201)
  return { genId: g.json().key.id as string, impId: i.json().key.id as string }
}

function resetState(): void {
  getDb().exec('DELETE FROM auth_sessions; DELETE FROM dashboard_users; DELETE FROM vault_ssh_keys')
  _clearSessionCacheForTest()
}

function loginPresent(): void {
  const u = createDashboardUser('owner', 'test-not-a-real-hash')
  cookie = createSession({ userId: u.id, username: 'owner' })
}

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
})

// A refused caller: each entry is a principal that must get 403 owner_session_required on all three mutation routes.
const REFUSED: Array<{ name: string; auth: Auth; withCookie: CookieMode }> = [
  { name: 'shared token, no cookie', auth: TOKEN, withCookie: false },
  { name: 'shared token beside a cookie that names no session', auth: TOKEN, withCookie: 'bogus' },
  { name: 'full device key beside a cookie that names no session', auth: DEVICE_FULL, withCookie: 'bogus' },
  { name: 'sub-agent token', auth: SUB_AGENT_TOKEN, withCookie: false },
  { name: 'sub-agent token beside a valid owner cookie', auth: SUB_AGENT_TOKEN, withCookie: true },
  { name: 'operator key', auth: OPERATOR_KEY, withCookie: false },
  { name: 'operator key beside a valid owner cookie', auth: OPERATOR_KEY, withCookie: true },
  { name: 'full device key, no owner cookie', auth: DEVICE_FULL, withCookie: false },
  { name: 'federation peer', auth: FEDERATION_PEER, withCookie: false },
  { name: 'no principal at all', auth: undefined, withCookie: false },
]

describe('with a dashboard login present: the mutation routes refuse everything but the owner', () => {
  let genId = ''
  let impId = ''
  beforeEach(async () => {
    resetState()
    loginPresent()
    ;({ genId, impId } = await seedKeys())
  })

  describe.each(REFUSED)('$name', ({ auth, withCookie }) => {
    it('generate: 403 owner_session_required, body never read, no key stored', async () => {
      const before = listVaultSshKeys().length
      const r = await generate(auth, withCookie, 'refused-gen')
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
      expect(r.bodyUntouched).toBe(true)
      expect(listVaultSshKeys().length).toBe(before)
    })

    it('import with a VALID private key: 403 owner_session_required, body never read, nothing stored', async () => {
      const before = listVaultSshKeys().length
      const r = await importKey(auth, withCookie, 'refused-imp')
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
      expect(r.bodyUntouched).toBe(true)
      expect(listVaultSshKeys().length).toBe(before)
      expect(listVaultSshKeys().some((k) => k.label === 'refused-imp')).toBe(false)
    })

    it('delete: 403 owner_session_required, the row and its vault secret survive', async () => {
      for (const id of [genId, impId]) {
        const row = getVaultSshKey(id)!
        const before = listVaultSshKeys().length
        const r = await del(auth, id, withCookie)
        expect(r.status).toBe(403)
        expect(r.json().code).toBe('owner_session_required')
        expect(listVaultSshKeys().length).toBe(before)
        expect(getVaultSshKey(id)).toBeDefined()
        expect(getSecret(row.vault_key_id)).not.toBeNull()
      }
    })

    it('delete of a non-existent id: 403, not 404 (no existence oracle)', async () => {
      const r = await del(auth, 'does-not-exist', withCookie)
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
    })
  })
})

describe('with a dashboard login present: the owner passes', () => {
  beforeEach(() => {
    resetState()
    loginPresent()
  })

  const PASSING: Array<{ name: string; auth: Auth; withCookie: boolean }> = [
    { name: 'session principal', auth: SESSION, withCookie: false },
    { name: 'shared token beside a valid owner cookie', auth: TOKEN, withCookie: true },
    { name: 'full device key beside a valid owner cookie', auth: DEVICE_FULL, withCookie: true },
  ]

  describe.each(PASSING)('$name', ({ auth, withCookie }) => {
    it('generate 201, import 201, delete 200 (row and vault secret gone)', async () => {
      const g = await generate(auth, withCookie)
      expect(g.status).toBe(201)
      const i = await importKey(auth, withCookie)
      expect(i.status).toBe(201)
      expect(listVaultSshKeys().length).toBe(2)

      for (const id of [g.json().key.id as string, i.json().key.id as string]) {
        const row = getVaultSshKey(id)!
        expect(getSecret(row.vault_key_id)).not.toBeNull()
        const d = await del(auth, id, withCookie)
        expect(d.status).toBe(200)
        expect(getVaultSshKey(id)).toBeUndefined()
        expect(getSecret(row.vault_key_id)).toBeNull()
      }
      expect(listVaultSshKeys().length).toBe(0)
    })
  })
})

describe('first run (zero dashboard users)', () => {
  beforeEach(() => {
    resetState()
    expect(getDb().prepare('SELECT COUNT(*) AS c FROM dashboard_users').get()).toEqual({ c: 0 })
  })

  it('a sub-agent token is refused even now, nothing stored', async () => {
    const { genId } = await seedKeys()
    const before = listVaultSshKeys().length
    for (const r of [await generate(SUB_AGENT_TOKEN), await importKey(SUB_AGENT_TOKEN), await del(SUB_AGENT_TOKEN, genId), await del(SUB_AGENT_TOKEN, 'nope')]) {
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
    }
    expect(listVaultSshKeys().length).toBe(before)
    expect(getVaultSshKey(genId)).toBeDefined()
  })

  it('the shared token is refused too: no first-run branch (the strict owner gate): generate, import and delete 403, nothing stored', async () => {
    // U1C502 pin (D1): the upstream owner gate has no first-run branch any more, so before the first login the bare
    // token meets owner_session_required on all three pool-key routes (the error text says to create a login first).
    const { genId } = await seedKeys()
    const before = listVaultSshKeys().length
    for (const r of [await generate(TOKEN), await importKey(TOKEN), await del(TOKEN, genId)]) {
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
    }
    expect(listVaultSshKeys().length).toBe(before)
    expect(getVaultSshKey(genId)).toBeDefined()
  })

  it('a bare full device key is refused (the first-run branch is the shared token only)', async () => {
    const before = listVaultSshKeys().length
    expect((await generate(DEVICE_FULL)).status).toBe(403)
    expect((await importKey(DEVICE_FULL)).status).toBe(403)
    expect((await del(DEVICE_FULL, 'nope')).status).toBe(403)
    expect(listVaultSshKeys().length).toBe(before)
  })
})

describe('the open routes stay open and carry no private material', () => {
  let genId = ''
  let impId = ''
  beforeEach(async () => {
    resetState()
    loginPresent()
    ;({ genId, impId } = await seedKeys())
  })

  const OPEN_CALLERS: Array<{ name: string; auth: Auth }> = [
    { name: 'shared token', auth: TOKEN },
    { name: 'sub-agent token', auth: SUB_AGENT_TOKEN },
    { name: 'full device key without a cookie', auth: DEVICE_FULL },
    { name: 'operator key', auth: OPERATOR_KEY },
  ]

  it.each(OPEN_CALLERS)('GET list and GET public-key answer 200 to $name', async ({ auth }) => {
    const list = await call('GET', '/api/vault/ssh-keys', auth)
    expect(list.status).toBe(200)
    expect((list.json().keys as unknown[]).length).toBe(2)
    for (const id of [genId, impId]) {
      const pub = await call('GET', `/api/vault/ssh-keys/${id}/public-key`, auth)
      expect(pub.status).toBe(200)
    }
  })

  it('the list items carry EXACTLY id, label, username, publicKey, fingerprint, keyType, createdAt', async () => {
    const list = await call('GET', '/api/vault/ssh-keys', TOKEN)
    const keys = list.json().keys as Array<Record<string, unknown>>
    expect(keys.length).toBe(2)
    for (const k of keys) {
      expect(Object.keys(k).sort()).toEqual(['createdAt', 'fingerprint', 'id', 'keyType', 'label', 'publicKey', 'username'])
    }
  })

  it('the public-key response carries EXACTLY publicKey, fingerprint, keyType', async () => {
    for (const id of [genId, impId]) {
      const pub = await call('GET', `/api/vault/ssh-keys/${id}/public-key`, TOKEN)
      expect(Object.keys(pub.json()).sort()).toEqual(['fingerprint', 'keyType', 'publicKey'])
    }
  })

  it('neither response leaks private material, vault ids, a passphrase or a filesystem path', async () => {
    const bodies = [(await call('GET', '/api/vault/ssh-keys', TOKEN)).raw]
    for (const id of [genId, impId]) bodies.push((await call('GET', `/api/vault/ssh-keys/${id}/public-key`, TOKEN)).raw)
    const vaultIds = listVaultSshKeys().map((k) => k.vault_key_id)
    expect(vaultIds.length).toBe(2)
    const forbidden = ['PRIVATE KEY', 'BEGIN OPENSSH', 'passphrase', 'vault_key_id', 'ssh-key-', '/tmp', '/Users/', tmpdir(), ...vaultIds]
    for (const body of bodies) {
      for (const needle of forbidden) expect(body).not.toContain(needle)
    }
  })
})
