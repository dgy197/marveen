// FLEETIMPORTGATE1022: once a dashboard login exists, an applied fleet import and an export
// with the vault take the owner's session. The shared token reaches /api/fleet/* from every
// agent: an applied import overwrites store/autonomy-config.json (email_send to 3 switches the
// mail approval gate off) and an export with a vault password returns the vault's master key
// and every secret under a password the caller chose. The dry run and the plain export stay
// on the token. OWNERGATE4-1104: before the first login the bare token gets neither (no first-run path).
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest'
import type http from 'node:http'
import { Readable } from 'node:stream'

// Our install-level switches (card 053f4e66, 89df7a00) are OFF by default and read from the install's .env
// only. This suite pins upstream's owner-session gate, so the switches are opened in a throwaway .env
// (set before any app module loads: env.ts reads CLAUDECLAW_ENV_DIR at import). The switch refusals
// themselves are pinned in fleet-import-apply-gate.test.ts and the credential/code-exec admin suites.
await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'fleet-owner-gate-')))
  fs.writeFileSync(
    path.join(dir, '.env'),
    'FLEET_IMPORT_APPLY_ENABLED=1\nBEARER_CODE_EXEC_ADMIN_ENABLED=1\nBEARER_CREDENTIAL_ADMIN_ENABLED=1\n',
  )
  process.env.CLAUDECLAW_ENV_DIR = dir
})

const h = vi.hoisted(() => ({
  imports: [] as Array<{ raw: string; apply: boolean; vaultPassword?: string }>,
  exports: [] as Array<{ vaultPassword?: string }>,
}))
vi.mock('../web/fleet-transfer.js', async (orig) => {
  const real = await orig<typeof import('../web/fleet-transfer.js')>()
  return {
    ...real,
    importFleet: (raw: string, options: { vaultPassword?: string; apply: boolean }) => {
      h.imports.push({ raw, ...options })
      return options.apply ? { applied: true, warnings: [] } : { dryRun: true, errors: [], warnings: [] }
    },
    exportFleet: (options: { vaultPassword?: string } = {}) => {
      h.exports.push(options)
      return { data: '{}', exportedAt: '2026-10-27T00:00:00.000Z' }
    },
  }
})

import { initDatabase, getDb, getDashboardUser } from '../db.js'
import { tryHandleAuth } from '../web/routes/auth.js'
import { tryHandleFleet } from '../web/routes/fleet.js'
import { _clearSessionCacheForTest, createSession } from '../web/auth-sessions.js'
import { SESSION_COOKIE_NAME } from '../web/auth-gate.js'
import type { RouteContext } from '../web/routes/types.js'

const TOKEN_AUTH: RouteContext['auth'] = { kind: 'token' }
const SESSION_AUTH: RouteContext['auth'] = { kind: 'session', user: 'owner' }
const DEVICE_AUTH: RouteContext['auth'] = { kind: 'device', device: 'phone', deviceId: 1, scope: 'full' }
const VAULT_PW = 'a-long-vault-password'
const FLEET_BODY = JSON.stringify({ schemaVersion: 1, dashboardSettings: { autonomy: { categories: [{ key: 'email_send', level: 3 }] } } })

type Handler = (ctx: RouteContext) => Promise<boolean>
async function call(handler: Handler, method: string, path: string, auth: RouteContext['auth'], body?: string, headers: Record<string, string> = {}) {
  const req = Readable.from(body === undefined ? [] : [Buffer.from(body)]) as unknown as http.IncomingMessage
  req.headers = headers
  const out = { status: 0, body: '' }
  const res = {
    writeHead(s: number) { out.status = s; return res },
    setHeader() {},
    end(d?: string | Buffer) { if (d !== undefined) out.body += d.toString() },
  }
  const url = new URL(`http://127.0.0.1:3420${path}`)
  expect(await handler({ req, res: res as unknown as http.ServerResponse, path: url.pathname, method, url, auth, fedPeer: null })).toBe(true)
  return { status: out.status || 200, json: () => JSON.parse(out.body || '{}') as Record<string, unknown> }
}

const applyImport = (auth: RouteContext['auth'], headers: Record<string, string> = {}) =>
  call(tryHandleFleet, 'POST', '/api/fleet/import?apply=true', auth, FLEET_BODY, headers)
const dryRun = (auth: RouteContext['auth']) => call(tryHandleFleet, 'POST', '/api/fleet/import', auth, FLEET_BODY)
const exportWithVault = (auth: RouteContext['auth'], headers: Record<string, string> = {}) =>
  call(tryHandleFleet, 'GET', '/api/fleet/export', auth, undefined, { 'x-vault-password': VAULT_PW, ...headers })
const plainExport = (auth: RouteContext['auth']) => call(tryHandleFleet, 'GET', '/api/fleet/export', auth)
const addUser = (auth: RouteContext['auth'], username: string) =>
  call(tryHandleAuth, 'POST', '/api/auth/users', auth, JSON.stringify({ username, password: 'super-secret-pw', confirm_no_reset_path: true }))

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
})

beforeEach(() => {
  getDb().exec('DELETE FROM auth_sessions; DELETE FROM dashboard_users')
  _clearSessionCacheForTest()
  h.imports = []
  h.exports = []
})

describe('first-run setup (no dashboard user yet): the token can neither apply an import nor export the vault', () => {
  // OWNERGATE4-1104: flipped; both are refused with setup_required and nothing is imported or exported.
  it('an applied import and an export with the vault are refused with setup_required', async () => {
    const i = await applyImport(TOKEN_AUTH)
    expect(i.status).toBe(403)
    expect(i.json().code).toBe('owner_session_required')
    expect(i.json().setup_required).toBe(true)
    expect(h.imports).toEqual([])
    const e = await exportWithVault(TOKEN_AUTH)
    expect(e.status).toBe(403)
    expect(e.json().setup_required).toBe(true)
    expect(h.exports).toEqual([])
  })
})

describe('the install switches in their default (off) state refuse the shared token', () => {
  // The suite opens the switches in a throwaway .env; here the .env is put back to the default for one test.
  async function withEnv(lines: string, fn: () => Promise<void>) {
    const { readFileSync, writeFileSync } = await import('node:fs')
    const envFile = `${process.env.CLAUDECLAW_ENV_DIR}/.env`
    const on = readFileSync(envFile, 'utf8')
    writeFileSync(envFile, lines)
    try { await fn() } finally { writeFileSync(envFile, on) }
  }

  it('FLEET_IMPORT_APPLY_ENABLED off: an applied import is refused (403) and nothing is imported', async () => {
    await withEnv('', async () => {
      const r = await applyImport(TOKEN_AUTH)
      expect(r.status).toBe(403)
      expect(String(r.json().error)).toContain('FLEET_IMPORT_APPLY_ENABLED')
      expect(h.imports).toEqual([])
    })
  })

  it('BEARER_CODE_EXEC_ADMIN_ENABLED off (import switch on): an applied import is refused with bearer_code_exec_admin_off', async () => {
    await withEnv('FLEET_IMPORT_APPLY_ENABLED=1\n', async () => {
      const r = await applyImport(TOKEN_AUTH)
      expect(r.status).toBe(403)
      // U1C502 pin (D1): the upstream owner gate (mayActAsOwner) stands before the code-exec switch on the applied import,
      // and has no first-run branch, so the bare token is refused with owner_session_required, not bearer_code_exec_admin_off.
      expect(r.json().code).toBe('owner_session_required')
      expect(h.imports).toEqual([])
    })
  })

  it('BEARER_CREDENTIAL_ADMIN_ENABLED off: the shared token cannot create the first dashboard user (bearer_credential_admin_off)', async () => {
    await withEnv('', async () => {
      const r = await addUser(TOKEN_AUTH, 'owner')
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('bearer_credential_admin_off')
      expect(getDashboardUser('owner')).toBeFalsy()
    })
  })
})

describe('once a login exists, the token cannot apply an import or export the vault', () => {
  beforeEach(async () => {
    expect((await addUser(TOKEN_AUTH, 'owner')).status).toBe(201)
  })

  it('an applied import is refused before anything is imported', async () => {
    const r = await applyImport(TOKEN_AUTH)
    expect(r.status).toBe(403)
    expect(r.json().code).toBe('owner_session_required')
    expect(h.imports).toEqual([])
  })

  it('an export with a vault password is refused before anything is exported', async () => {
    const r = await exportWithVault(TOKEN_AUTH)
    expect(r.status).toBe(403)
    expect(r.json().code).toBe('owner_session_required')
    expect(h.exports).toEqual([])
  })

  it('a full device key is refused too (it never was the owner)', async () => {
    expect((await applyImport(DEVICE_AUTH)).status).toBe(403)
    expect((await exportWithVault(DEVICE_AUTH)).status).toBe(403)
    expect(h.imports).toEqual([])
    expect(h.exports).toEqual([])
  })

  it('the dry run and the plain export stay on the token (nothing written, no secret)', async () => {
    expect((await dryRun(TOKEN_AUTH)).status).toBe(200)
    expect(h.imports).toEqual([{ raw: FLEET_BODY, apply: false, vaultPassword: undefined }])
    expect((await plainExport(TOKEN_AUTH)).status).toBe(200)
    expect(h.exports).toEqual([{ vaultPassword: undefined }])
  })

  it('the owner session applies and exports', async () => {
    expect((await applyImport(SESSION_AUTH)).status).toBe(200)
    expect(h.imports).toEqual([{ raw: FLEET_BODY, apply: true, vaultPassword: undefined }])
    expect((await exportWithVault(SESSION_AUTH)).status).toBe(200)
    expect(h.exports).toEqual([{ vaultPassword: VAULT_PW }])
  })

  it("the owner's browser that also keeps the token: a valid session cookie alongside it is the owner", async () => {
    const u = getDashboardUser('owner')!
    const cookie = `${SESSION_COOKIE_NAME}=${createSession({ userId: u.id, username: u.username })}`
    expect((await applyImport(TOKEN_AUTH, { cookie })).status).toBe(200)
    expect((await exportWithVault(TOKEN_AUTH, { cookie })).status).toBe(200)
    expect(h.imports).toHaveLength(1)
    expect(h.exports).toHaveLength(1)
  })
})
