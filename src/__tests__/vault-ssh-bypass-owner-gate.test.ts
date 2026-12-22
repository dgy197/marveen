// SSHKEYBYPASS1115 (card 5e541ae8): the SSH key pool routes are owner-only (card fa6c7ea2), so the routes AROUND the
// pool must not let the fleet's shared bearer token do the same thing: generate-key on a server, assigning or
// unassigning a pool key through PUT ssh-servers/:id, and writing, deleting or importing an `ssh-key-*` vault id
// through the generic vault routes. Real mayActAsOwner, real sessions, real vault in a temp store.
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest'
import type http from 'node:http'
import { Readable } from 'node:stream'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type { RouteContext } from '../web/routes/types.js'

const tmpRoot = mkdtempSync(join(tmpdir(), 'vault-ssh-bypass-owner-gate-'))
afterAll(() => { rmSync(tmpRoot, { recursive: true, force: true }) })
mkdirSync(join(tmpRoot, 'store'), { recursive: true })

vi.mock('../config.js', async (orig) => {
  const actual = await orig<typeof import('../config.js')>()
  return { ...actual, PROJECT_ROOT: tmpRoot, STORE_DIR: join(tmpRoot, 'store') }
})
// Never the real login Keychain: the master key is a file key in the temp store.
vi.mock('../web/keychain.js', () => ({
  isKeychainAvailable: () => false,
  keychainRetrieveStatus: () => ({ status: 'empty', value: null }),
  keychainRetrieve: () => null,
  keychainStore: () => {},
  keychainDelete: () => true,
}))

const {
  initDatabase, getDb, createDashboardUser, listVaultSshKeys, getVaultSshKey,
  createVaultSshKey, createVaultSshServer, getVaultSshServer,
} = await import('../db.js')
const { tryHandleVaultSsh } = await import('../web/routes/vault-ssh.js')
const { tryHandleConnectors } = await import('../web/routes/connectors.js')
const { getSecret, setSecret, deleteSecret, listSecrets } = await import('../web/vault.js')
const { createSession, _clearSessionCacheForTest } = await import('../web/auth-sessions.js')
const { SESSION_COOKIE_NAME } = await import('../web/auth-gate.js')

type Auth = RouteContext['auth']

const TOKEN: Auth = { kind: 'token' }
const SUB_AGENT_TOKEN: Auth = { kind: 'token', agent: 'zara', tokenAgent: 'zara' }
const SESSION: Auth = { kind: 'session', user: 'owner' }
const DEVICE_FULL: Auth = { kind: 'device', device: 'Bridge', deviceId: 1, scope: 'full' }
const OPERATOR_KEY: Auth = { kind: 'device', device: 'Op', deviceId: 2, scope: 'operator' }
const FEDERATION_PEER: Auth = { kind: 'federation', peer: 'peer-a' }

let cookie = ''
// true = the owner's valid session cookie; 'bogus' = a cookie that names no session.
type CookieMode = boolean | 'bogus'

type Handler = (ctx: RouteContext) => Promise<boolean>

async function callWith(handler: Handler, method: string, path: string, auth: Auth, body?: unknown, withCookie: CookieMode = false) {
  const raw = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body)
  const req = Readable.from(raw === undefined ? [] : [Buffer.from(raw)]) as unknown as http.IncomingMessage
  req.headers = withCookie === 'bogus' ? { cookie: `${SESSION_COOKIE_NAME}=not-a-session-value` }
    : withCookie ? { cookie: `${SESSION_COOKIE_NAME}=${cookie}` } : {}
  const out = { status: 0, body: '' }
  const res = {
    writeHead(s: number) { out.status = s; return res },
    setHeader() {},
    getHeader() { return undefined },
    end(d?: string) { if (d !== undefined) out.body += d },
  }
  const url = new URL(`http://127.0.0.1:3420${path}`)
  const handled = await handler({ req, res: res as unknown as http.ServerResponse, path: url.pathname, method, url, auth })
  expect(handled).toBe(true)
  return {
    status: out.status || 200,
    json: () => JSON.parse(out.body || '{}') as Record<string, any>,
    // true when nothing ever pulled bytes from the request stream
    bodyUntouched: !(req as any).readableDidRead,
  }
}
const ssh = (method: string, path: string, auth: Auth, body?: unknown, c: CookieMode = false) => callWith(tryHandleVaultSsh, method, path, auth, body, c)
const vault = (method: string, path: string, auth: Auth, body?: unknown, c: CookieMode = false) => callWith(tryHandleConnectors, method, path, auth, body, c)

function resetState(): void {
  getDb().exec('DELETE FROM auth_sessions; DELETE FROM dashboard_users; DELETE FROM vault_ssh_servers; DELETE FROM vault_ssh_keys')
  for (const s of listSecrets()) deleteSecret(s.id)
  _clearSessionCacheForTest()
}

function loginPresent(): void {
  const u = createDashboardUser('owner', 'test-not-a-real-hash')
  cookie = createSession({ userId: u.id, username: 'owner' })
}

const POOL_SECRET = 'ORIGINAL-POOL-PRIVATE-VALUE-fixture'

// A pool key as the pool routes store it: a vault secret `ssh-key-<id>` plus the vault_ssh_keys row.
function seedPoolKey(id: string): void {
  setSecret(`ssh-key-${id}`, `SSH private key: ${id}`, POOL_SECRET)
  createVaultSshKey({ id, label: id, username: 'deploy', vault_key_id: `ssh-key-${id}`, public_key: 'ssh-ed25519 AAAAfixture', fingerprint: 'SHA256:fixture', key_type: 'ed25519' })
}
function seedServer(id = 'srv1'): void {
  createVaultSshServer({ id, name: 'Server One', host: 'srv1.example.test', port: 22, username: 'deploy', description: null })
}
const poolSecretIds = () => listSecrets().map((s) => s.id).filter((i) => i.startsWith('ssh-key-'))

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
})

// Every principal that must be refused once a login exists.
const REFUSED: Array<{ name: string; auth: Auth; withCookie: CookieMode }> = [
  { name: 'shared token, no cookie', auth: TOKEN, withCookie: false },
  { name: 'shared token beside a cookie that names no session', auth: TOKEN, withCookie: 'bogus' },
  { name: 'sub-agent token', auth: SUB_AGENT_TOKEN, withCookie: false },
  { name: 'operator key', auth: OPERATOR_KEY, withCookie: false },
  { name: 'full device key, no owner cookie', auth: DEVICE_FULL, withCookie: false },
  { name: 'federation peer', auth: FEDERATION_PEER, withCookie: false },
  { name: 'no principal at all', auth: undefined, withCookie: false },
]
const PASSING: Array<{ name: string; auth: Auth; withCookie: boolean }> = [
  { name: 'session principal', auth: SESSION, withCookie: false },
  { name: 'shared token beside a valid owner cookie', auth: TOKEN, withCookie: true },
  { name: 'full device key beside a valid owner cookie', auth: DEVICE_FULL, withCookie: true },
]

describe('POST /api/vault/ssh-servers/:id/generate-key', () => {
  describe('with a login present: everything but the owner is refused', () => {
    beforeEach(() => { resetState(); loginPresent(); seedServer() })

    describe.each(REFUSED)('$name', ({ auth, withCookie }) => {
      it('403 owner_session_required, body never read, no pool row, no ssh-key-* secret, server unchanged', async () => {
        const serverBefore = getVaultSshServer('srv1')
        const r = await ssh('POST', '/api/vault/ssh-servers/srv1/generate-key', auth, { username: 'root' }, withCookie)
        expect(r.status).toBe(403)
        expect(r.json().code).toBe('owner_session_required')
        expect(r.bodyUntouched).toBe(true)
        expect(listVaultSshKeys().length).toBe(0)
        expect(poolSecretIds()).toEqual([])
        expect(getVaultSshServer('srv1')).toEqual(serverBefore)
        expect(getVaultSshServer('srv1')!.ssh_key_id).toBeNull()
      })

      it('403, not 404, for a non-existent server (no existence oracle)', async () => {
        const r = await ssh('POST', '/api/vault/ssh-servers/no-such-server/generate-key', auth, undefined, withCookie)
        expect(r.status).toBe(403)
        expect(r.json().code).toBe('owner_session_required')
      })
    })
  })

  describe('with a login present: the owner passes', () => {
    beforeEach(() => { resetState(); loginPresent(); seedServer() })

    it.each(PASSING)('$name: generates, stores the secret and assigns the key', async ({ auth, withCookie }) => {
      const r = await ssh('POST', '/api/vault/ssh-servers/srv1/generate-key', auth, undefined, withCookie)
      expect(r.status).toBe(200)
      const keys = listVaultSshKeys()
      expect(keys.length).toBe(1)
      expect(getVaultSshServer('srv1')!.ssh_key_id).toBe(keys[0].id)
      expect(poolSecretIds()).toEqual([keys[0].vault_key_id])
      expect(getSecret(keys[0].vault_key_id)).not.toBeNull()
    })

    it('a non-existent server is still 404 for the owner', async () => {
      const r = await ssh('POST', '/api/vault/ssh-servers/no-such-server/generate-key', SESSION)
      expect(r.status).toBe(404)
    })
  })

  describe('first run (zero dashboard users)', () => {
    beforeEach(() => { resetState(); seedServer() })

    it('a sub-agent token is refused, nothing stored', async () => {
      expect(getDb().prepare('SELECT COUNT(*) AS c FROM dashboard_users').get()).toEqual({ c: 0 })
      const r = await ssh('POST', '/api/vault/ssh-servers/srv1/generate-key', SUB_AGENT_TOKEN)
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
      expect(listVaultSshKeys().length).toBe(0)
      expect(poolSecretIds()).toEqual([])
    })

    it('the shared token is refused too: no first-run branch (the strict owner gate)', async () => {
      // U1C502 pin (D1): the upstream owner gate (VAULTSSHOWNER1109, sshWriteRefused -> mayActAsOwner) has no first-run
      // branch, so before the first login the bare token is refused with owner_session_required and nothing is minted.
      const r = await ssh('POST', '/api/vault/ssh-servers/srv1/generate-key', TOKEN)
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
      expect(listVaultSshKeys().length).toBe(0)
      expect(getVaultSshServer('srv1')!.ssh_key_id).toBeFalsy()
    })
  })
})

describe('PUT /api/vault/ssh-servers/:id with sshKeyId', () => {
  describe('with a login present: everything but the owner is refused', () => {
    beforeEach(() => { resetState(); loginPresent(); seedServer(); seedPoolKey('k1') })

    describe.each(REFUSED)('$name', ({ auth, withCookie }) => {
      it.each([
        ['assign an existing key', { sshKeyId: 'k1' }],
        ['unassign (null)', { sshKeyId: null }],
        ['a key id that does not exist (403, not 404)', { sshKeyId: 'does-not-exist' }],
      ])('403 owner_session_required for: %s, server row unchanged', async (_label, body) => {
        const serverBefore = getVaultSshServer('srv1')
        const r = await ssh('PUT', '/api/vault/ssh-servers/srv1', auth, body, withCookie)
        expect(r.status).toBe(403)
        expect(r.json().code).toBe('owner_session_required')
        expect(getVaultSshServer('srv1')).toEqual(serverBefore)
      })

      it('403 also when the same body renames the server (no partial write)', async () => {
        const serverBefore = getVaultSshServer('srv1')
        const r = await ssh('PUT', '/api/vault/ssh-servers/srv1', auth, { name: 'renamed', sshKeyId: 'k1' }, withCookie)
        expect(r.status).toBe(403)
        expect(getVaultSshServer('srv1')).toEqual(serverBefore)
      })
    })

    it('an unassign by a refused caller leaves an assigned key assigned', async () => {
      expect((await ssh('PUT', '/api/vault/ssh-servers/srv1', SESSION, { sshKeyId: 'k1' })).status).toBe(200)
      expect((await ssh('PUT', '/api/vault/ssh-servers/srv1', TOKEN, { sshKeyId: null })).status).toBe(403)
      expect(getVaultSshServer('srv1')!.ssh_key_id).toBe('k1')
    })
  })

  describe('with a login present: the owner passes', () => {
    beforeEach(() => { resetState(); loginPresent(); seedServer(); seedPoolKey('k1') })

    it.each(PASSING)('$name: assign 200 then unassign 200', async ({ auth, withCookie }) => {
      const a = await ssh('PUT', '/api/vault/ssh-servers/srv1', auth, { sshKeyId: 'k1' }, withCookie)
      expect(a.status).toBe(200)
      expect(getVaultSshServer('srv1')!.ssh_key_id).toBe('k1')
      expect(a.json().server.sshKeyId).toBe('k1')
      const u = await ssh('PUT', '/api/vault/ssh-servers/srv1', auth, { sshKeyId: null }, withCookie)
      expect(u.status).toBe(200)
      expect(getVaultSshServer('srv1')!.ssh_key_id).toBeNull()
    })

    it('an unknown key id is still 404 for the owner', async () => {
      expect((await ssh('PUT', '/api/vault/ssh-servers/srv1', SESSION, { sshKeyId: 'does-not-exist' })).status).toBe(404)
    })
  })

  // U1C502 pin (D1): VAULTSSHOWNER1109 made every SSH server write owner-only (sshWriteRefused), also a PUT without
  // sshKeyId. The token no longer keeps its old behaviour: it is refused and the row stays; the owner's PUT does the
  // update the tests used to pin on the token.
  describe('a PUT without sshKeyId is owner-only too (VAULTSSHOWNER1109)', () => {
    beforeEach(() => { resetState(); loginPresent(); seedServer() })

    it('shared token {name} -> 403 owner_session_required, the name is unchanged; the owner updates it', async () => {
      const before = getVaultSshServer('srv1')
      const r = await ssh('PUT', '/api/vault/ssh-servers/srv1', TOKEN, { name: 'x' })
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
      expect(getVaultSshServer('srv1')).toEqual(before)
      const o = await ssh('PUT', '/api/vault/ssh-servers/srv1', SESSION, { name: 'x' })
      expect(o.status).toBe(200)
      expect(getVaultSshServer('srv1')!.name).toBe('x')
    })

    it('sub-agent token {host, port, desc} -> 403 owner_session_required, the row is unchanged; the owner updates it', async () => {
      const before = getVaultSshServer('srv1')
      const r = await ssh('PUT', '/api/vault/ssh-servers/srv1', SUB_AGENT_TOKEN, { host: 'h.example.test', port: 2222, desc: 'd' })
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('owner_session_required')
      expect(getVaultSshServer('srv1')).toEqual(before)
      const o = await ssh('PUT', '/api/vault/ssh-servers/srv1', SESSION, { host: 'h.example.test', port: 2222, desc: 'd' })
      expect(o.status).toBe(200)
      expect(getVaultSshServer('srv1')).toMatchObject({ host: 'h.example.test', port: 2222, description: 'd' })
    })
  })
})

describe('generic vault routes and ssh-key-* ids', () => {
  const OWNER_AND_TOKEN: Array<{ name: string; auth: Auth }> = [
    { name: 'shared token', auth: TOKEN },
    { name: 'session owner', auth: SESSION },
  ]
  beforeEach(() => { resetState(); loginPresent(); seedPoolKey('abc') })

  describe.each(OWNER_AND_TOKEN)('POST /api/vault as $name', ({ auth }) => {
    it.each(['ssh-key-abc', ' ssh-key-abc', 'ssh-key-brand-new'])('id %j -> 403, the stored pool secret is unchanged, nothing new', async (id) => {
      const r = await vault('POST', '/api/vault', auth, { id, label: 'hijack', value: 'HIJACKED-VALUE' })
      expect(r.status).toBe(403)
      expect(r.json().error).toBe('SSH private keys are managed by the SSH key pool')
      expect(getSecret('ssh-key-abc')).toBe(POOL_SECRET)
      expect(poolSecretIds()).toEqual(['ssh-key-abc'])
      expect(listSecrets().some((s) => s.id.trim() !== s.id)).toBe(false)
    })
  })

  it('POST /api/vault with a normal id still works for the shared token', async () => {
    const r = await vault('POST', '/api/vault', TOKEN, { id: 'test-secret', label: 'Test', value: 'normal-value' })
    expect(r.status).toBe(200)
    expect(getSecret('test-secret')).toBe('normal-value')
  })

  describe.each(OWNER_AND_TOKEN)('DELETE /api/vault/:id as $name', ({ auth }) => {
    it.each(['ssh-key-abc', '%73sh-key-abc', 'ssh-key-never-stored'])('%s -> 403, the secret and the pool row survive', async (id) => {
      const r = await vault('DELETE', `/api/vault/${id}`, auth)
      expect(r.status).toBe(403)
      // card ff8723f2 (2c00f85c, VAULTWRITEGATE1204): deleting any secret needs an owner session, and that check comes
      // first. The shared token is refused with the owner message; the owner session reaches the ssh-key-* branch and
      // gets the pool message. Either way the pool secret and its row survive.
      expect(r.json().error).toBe(auth === TOKEN
        ? 'Deleting a secret needs the dashboard login (an owner session).'
        : 'SSH private keys are managed by the SSH key pool')
      expect(getSecret('ssh-key-abc')).toBe(POOL_SECRET)
      expect(getVaultSshKey('abc')).toBeDefined()
    })
  })

  // card ff8723f2 (2c00f85c): the shared token no longer deletes a plain secret; the owner session does.
  it('DELETE /api/vault/:id of a normal id: the shared token is refused (403), the secret survives', async () => {
    setSecret('test-secret', 'Test', 'normal-value')
    const r = await vault('DELETE', '/api/vault/test-secret', TOKEN)
    expect(r.status).toBe(403)
    expect(getSecret('test-secret')).toBe('normal-value')
  })

  it('DELETE /api/vault/:id of a normal id still works for the owner session', async () => {
    setSecret('test-secret', 'Test', 'normal-value')
    const r = await vault('DELETE', '/api/vault/test-secret', SESSION)
    expect(r.status).toBe(200)
    expect(getSecret('test-secret')).toBeNull()
  })

  it('the owner still deletes a pool key through DELETE /api/vault/ssh-keys/:id (the pool route, not the generic one)', async () => {
    const { tryHandleVaultSshKeys } = await import('../web/routes/vault-ssh-keys.js')
    const r = await callWith(tryHandleVaultSshKeys, 'DELETE', '/api/vault/ssh-keys/abc', SESSION)
    expect(r.status).toBe(200)
    expect(getVaultSshKey('abc')).toBeUndefined()
    expect(getSecret('ssh-key-abc')).toBeNull()
  })

  describe.each(OWNER_AND_TOKEN)('POST /api/vault/import as $name', ({ auth }) => {
    const mcpFile = () => join(tmpRoot, 'import-fixture.mcp.json')
    const entry = (vaultId: unknown, envVar = 'FOO') => ({
      serverName: 'srv', envVar, vaultId, label: 'l', createBinding: false,
      targets: [{ mcpFilePath: mcpFile(), serverName: 'srv' }],
    })
    beforeEach(() => {
      writeFileSync(mcpFile(), JSON.stringify({ mcpServers: { srv: { env: { FOO: 'foo-from-mcp', BAR: 'bar-from-mcp' } } } }))
    })

    it('one ssh-key-* entry among normal ones -> 403 and NOTHING is imported (not even the normal entry)', async () => {
      const r = await vault('POST', '/api/vault/import', auth, { imports: [entry('normal-import-id'), entry('ssh-key-x', 'BAR')] })
      expect(r.status).toBe(403)
      expect(getSecret('normal-import-id')).toBeNull()
      expect(getSecret('ssh-key-x')).toBeNull()
      expect(getSecret('ssh-key-abc')).toBe(POOL_SECRET)
      expect(poolSecretIds()).toEqual(['ssh-key-abc'])
    })

    it('the ssh-key-* entry first -> 403 as well, and one with a leading space', async () => {
      expect((await vault('POST', '/api/vault/import', auth, { imports: [entry('ssh-key-abc'), entry('normal-import-id')] })).status).toBe(403)
      expect((await vault('POST', '/api/vault/import', auth, { imports: [entry(' ssh-key-abc')] })).status).toBe(403)
      expect(getSecret('ssh-key-abc')).toBe(POOL_SECRET)
      expect(getSecret('normal-import-id')).toBeNull()
    })

    it.each([[123], [null], [undefined], [['ssh-key-x']]])('a non-string vaultId %j -> 400 and nothing is imported', async (bad) => {
      const r = await vault('POST', '/api/vault/import', auth, { imports: [entry('normal-import-id'), entry(bad, 'BAR')] })
      expect(r.status).toBe(400)
      expect(getSecret('normal-import-id')).toBeNull()
    })

    it('a normal import keeps working (fixture mcp file)', async () => {
      const r = await vault('POST', '/api/vault/import', auth, { imports: [entry('normal-import-id')] })
      expect(r.status).toBe(200)
      expect(r.json().imported).toBe(1)
      expect(getSecret('normal-import-id')).toBe('foo-from-mcp')
    })
  })
})
