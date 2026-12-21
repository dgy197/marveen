// FLEETIMPORTGATE1022 (4): once a dashboard login exists, raising an autonomy level takes the
// owner's session. The fleet's one shared token reaches POST /api/autonomy from every agent, and
// email_send at 3 lets the mail approval gate wave every send through. Lowering (and setting
// the same level) stays on the token. OWNERGATE4-1104: before the first login the token no longer raises either.
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest'
import type http from 'node:http'
import { Readable } from 'node:stream'

// Our install-level switches (card 053f4e66, 89df7a00) are OFF by default and read from the install's .env
// only. This suite pins upstream's behaviour of the routes they guard, so the needed ones are opened in a
// throwaway .env (set before any app module loads: env.ts reads CLAUDECLAW_ENV_DIR at import). The switch
// refusals themselves are pinned in the credential/code-exec admin suites.
await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'autonomy-raise-owner-gate-')))
  fs.writeFileSync(path.join(dir, '.env'), 'BEARER_CREDENTIAL_ADMIN_ENABLED=1\n')
  process.env.CLAUDECLAW_ENV_DIR = dir
})

const h = vi.hoisted(() => ({ file: '', writes: 0 }))
vi.mock('node:fs', async (orig) => {
  const real = await orig<typeof import('node:fs')>()
  const ours = (p: unknown) => String(p).endsWith('autonomy-config.json')
  return {
    ...real,
    existsSync: (p: Parameters<typeof real.existsSync>[0]) => (ours(p) ? true : real.existsSync(p)),
    readFileSync: ((p: Parameters<typeof real.readFileSync>[0], ...rest: unknown[]) =>
      ours(p) ? h.file : (real.readFileSync as (...a: unknown[]) => unknown)(p, ...rest)) as typeof real.readFileSync,
    writeFileSync: ((p: Parameters<typeof real.writeFileSync>[0], data: unknown, ...rest: unknown[]) => {
      if (ours(p)) { h.file = String(data); h.writes++; return }
      return (real.writeFileSync as (...a: unknown[]) => unknown)(p, data, ...rest)
    }) as typeof real.writeFileSync,
  }
})

import { initDatabase, getDb, getDashboardUser } from '../db.js'
import { tryHandleAuth } from '../web/routes/auth.js'
import { tryHandleAutonomy } from '../web/routes/autonomy.js'
import { _clearSessionCacheForTest, createSession } from '../web/auth-sessions.js'
import { SESSION_COOKIE_NAME } from '../web/auth-gate.js'
import type { RouteContext } from '../web/routes/types.js'

const TOKEN_AUTH: RouteContext['auth'] = { kind: 'token' }
const SESSION_AUTH: RouteContext['auth'] = { kind: 'session', user: 'owner' }
const DEVICE_AUTH: RouteContext['auth'] = { kind: 'device', device: 'phone', deviceId: 1, scope: 'full' }

const MISSING = Symbol('missing')
function seed(emailLevel: unknown = 2, emailMax: unknown = 3): void {
  const email: Record<string, unknown> = { key: 'email_send', label: 'Email', level: emailLevel, locked: false }
  if (emailMax !== MISSING) email.maxLevel = emailMax
  h.file = JSON.stringify({
    version: 1, updated_at: 0,
    categories: [
      email,
      { key: 'data_delete', label: 'Delete', level: 1, locked: true, maxLevel: 1 },
      { key: 'deploy_retry', label: 'Retry', level: 1, locked: false, maxLevel: 3 },
    ],
  })
  h.writes = 0
}
const levelOf = (key: string) => (JSON.parse(h.file).categories as Array<{ key: string; level: unknown }>).find((c) => c.key === key)!.level

type Handler = (ctx: RouteContext) => Promise<boolean>
async function call(handler: Handler, method: string, path: string, auth: RouteContext['auth'], body?: unknown, headers: Record<string, string> = {}) {
  const req = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]) as unknown as http.IncomingMessage
  req.headers = headers
  const out = { status: 0, body: '' }
  const res = {
    writeHead(s: number) { out.status = s; return res },
    setHeader() {},
    end(d?: string) { if (d !== undefined) out.body += d },
  }
  const url = new URL(`http://127.0.0.1:3420${path}`)
  expect(await handler({ req, res: res as unknown as http.ServerResponse, path: url.pathname, method, url, auth, fedPeer: null })).toBe(true)
  return { status: out.status || 200, json: () => JSON.parse(out.body || '{}') as Record<string, unknown> }
}

const setLevel = (auth: RouteContext['auth'], key: string, level: number, headers: Record<string, string> = {}) =>
  call(tryHandleAutonomy, 'POST', '/api/autonomy', auth, { key, level }, headers)
const addUser = (auth: RouteContext['auth'], username: string) =>
  call(tryHandleAuth, 'POST', '/api/auth/users', auth, { username, password: 'super-secret-pw', confirm_no_reset_path: true })

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
})

beforeEach(() => {
  getDb().exec('DELETE FROM auth_sessions; DELETE FROM dashboard_users')
  _clearSessionCacheForTest()
  seed()
})

describe('first-run setup (no dashboard user yet): the token cannot raise either', () => {
  // OWNERGATE4-1104: raising a level is no first-run path; refuseOwner says to create the login first.
  it('a raise of email_send to 2 is refused with setup_required and nothing is written', async () => {
    seed(1)
    const r = await setLevel(TOKEN_AUTH, 'email_send', 2)
    expect(r.status).toBe(403)
    expect(r.json().code).toBe('owner_session_required')
    expect(r.json().setup_required).toBe(true)
    expect(levelOf('email_send')).toBe(1)
    expect(h.writes).toBe(0)
  })
})

describe('BEARER_CREDENTIAL_ADMIN_ENABLED in its default (off) state', () => {
  it('the shared token cannot create the first dashboard user (bearer_credential_admin_off), nothing is created', async () => {
    const { readFileSync, writeFileSync } = await import('node:fs')
    const envFile = `${process.env.CLAUDECLAW_ENV_DIR}/.env`
    const on = readFileSync(envFile, 'utf8')
    writeFileSync(envFile, '')
    try {
      const r = await addUser(TOKEN_AUTH, 'owner')
      expect(r.status).toBe(403)
      expect(r.json().code).toBe('bearer_credential_admin_off')
      expect(getDashboardUser('owner')).toBeFalsy()
    } finally { writeFileSync(envFile, on) }
  })
})

describe('once a login exists, the token cannot raise a level', () => {
  beforeEach(async () => {
    expect((await addUser(TOKEN_AUTH, 'owner')).status).toBe(201)
    seed()
  })

  it('a raise is refused and nothing is written', async () => {
    seed(1)
    const r = await setLevel(TOKEN_AUTH, 'email_send', 2)
    expect(r.status).toBe(403)
    expect(r.json().code).toBe('owner_session_required')
    expect(levelOf('email_send')).toBe(1)
    expect(h.writes).toBe(0)
  })

  it('a full device key cannot raise either', async () => {
    expect((await setLevel(DEVICE_AUTH, 'deploy_retry', 3)).status).toBe(403)
    expect(h.writes).toBe(0)
  })

  it('a current level that is not a number counts as a raise', async () => {
    seed('2')
    expect((await setLevel(TOKEN_AUTH, 'email_send', 1)).status).toBe(403)
    expect(h.writes).toBe(0)
  })

  it('lowering and setting the same level stay on the token', async () => {
    expect((await setLevel(TOKEN_AUTH, 'email_send', 2)).status).toBe(200)
    expect((await setLevel(TOKEN_AUTH, 'email_send', 1)).status).toBe(200)
    expect(levelOf('email_send')).toBe(1)
  })

  it('the owner session raises, up to the ceiling; a locked category stays locked', async () => {
    seed(1, 2)
    expect((await setLevel(SESSION_AUTH, 'email_send', 2)).status).toBe(200)
    expect(levelOf('email_send')).toBe(2)
    expect((await setLevel(SESSION_AUTH, 'data_delete', 2)).status).toBe(403)
    expect(levelOf('data_delete')).toBe(1)
  })

  it('card 95042da9: an owner session cannot set email_send level 3, whatever the stored maxLevel is (missing, null, "3", 3, 99)', async () => {
    for (const stored of [MISSING, null, '3', 3, 99]) {
      seed(1, stored)
      const r = await setLevel(SESSION_AUTH, 'email_send', 3)
      expect(r.status, String(stored)).toBe(400)
      expect(r.json().error).toBe('Category "email_send" max level is 2')
      expect(levelOf('email_send')).toBe(1)
      expect(h.writes).toBe(0)
      // level 2 is still allowed, also with a drifted stored ceiling
      expect((await setLevel(SESSION_AUTH, 'email_send', 2)).status, String(stored)).toBe(200)
      expect(levelOf('email_send')).toBe(2)
    }
  })

  it('a stored ceiling below the pin still wins (1 stays 1)', async () => {
    seed(1, 1)
    const r = await setLevel(SESSION_AUTH, 'email_send', 2)
    expect(r.status).toBe(400)
    expect(r.json().error).toBe('Category "email_send" max level is 1')
  })

  it('other categories are unchanged: a non-pinned category with maxLevel 3 still takes 3 from an owner', async () => {
    expect((await setLevel(SESSION_AUTH, 'deploy_retry', 3)).status).toBe(200)
    expect(levelOf('deploy_retry')).toBe(3)
    expect((await setLevel(SESSION_AUTH, 'deploy_retry', 4)).status).toBe(400)
  })

  it("the owner's browser that also keeps the token: a valid session cookie alongside it is the owner", async () => {
    const u = getDashboardUser('owner')!
    const cookie = `${SESSION_COOKIE_NAME}=${createSession({ userId: u.id, username: u.username })}`
    expect((await setLevel(TOKEN_AUTH, 'email_send', 3, { cookie })).status).toBe(400)
    expect((await setLevel(TOKEN_AUTH, 'email_send', 2, { cookie })).status).toBe(200)
    expect(levelOf('email_send')).toBe(2)
  })
})

// Card 95042da9 (was EMAILMAX3-1115): with the shipped seed (email_send level 1, ceiling 2) the ceiling is
// reachable only by the owner: the shared token still gets 403 for 2 and for 3, the owner's session reaches 2.
describe('the shipped seed: email_send ceiling 2, raising it stays the owner', () => {
  const SHIPPED = (() => {
    const real = vi.importActual<typeof import('node:fs')>('node:fs')
    return real.then((fs) => fs.readFileSync(new URL('../../seed-config/autonomy-config.json', import.meta.url), 'utf8') as string)
  })()

  beforeEach(async () => {
    expect((await addUser(TOKEN_AUTH, 'owner')).status).toBe(201)
    h.file = await SHIPPED
    h.writes = 0
  })

  it('the seed under test is the shipped one: level 1, ceiling 2', () => {
    const e = (JSON.parse(h.file).categories as Array<{ key: string; level: number; maxLevel: number }>).find((c) => c.key === 'email_send')!
    expect([e.level, e.maxLevel]).toEqual([1, 2])
  })

  it('the token cannot raise to 2: 403, nothing written (3 is past the ceiling: 400)', async () => {
    const r = await setLevel(TOKEN_AUTH, 'email_send', 2)
    expect(r.status).toBe(403)
    expect(r.json().code).toBe('owner_session_required')
    expect((await setLevel(TOKEN_AUTH, 'email_send', 3)).status).toBe(400)
    expect(levelOf('email_send')).toBe(1)
    expect(h.writes).toBe(0)
  })

  it('the owner session raises to 2, and not past it', async () => {
    expect((await setLevel(SESSION_AUTH, 'email_send', 2)).status).toBe(200)
    expect(levelOf('email_send')).toBe(2)
    expect((await setLevel(SESSION_AUTH, 'email_send', 3)).status).toBe(400)
    expect(levelOf('email_send')).toBe(2)
  })
})
