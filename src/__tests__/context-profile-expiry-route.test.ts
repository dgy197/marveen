import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest'
import { mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { EventEmitter } from 'node:events'
import type { RouteContext } from '../web/routes/types.js'

// DEEPEXPIRY24 (card 24cb66ca): the PUT route and the runner sweep feed the DEEP-profile expiry. Temp PROJECT_ROOT,
// so nothing here can touch the live store. Harness shape from context-guard-put-merge.test.ts.
const SANDBOX = mkdtempSync(join(tmpdir(), 'cgexpiry-route-'))
mkdirSync(join(SANDBOX, 'store'), { recursive: true })
for (const a of ['tuzvedelem', 'paragrafus', 'iroda']) mkdirSync(join(SANDBOX, 'agents', a), { recursive: true })

vi.mock('../config.js', async (orig) => {
  const actual = await orig<typeof import('../config.js')>()
  return { ...actual, PROJECT_ROOT: SANDBOX, STORE_DIR: join(SANDBOX, 'store') }
})

// Wrappers that keep the real behaviour and record call order (runner test).
const callLog: string[] = []
let expireOverride: ((now: number) => void) | null = null
vi.mock('../web/context-profile-expiry.js', async (orig) => {
  const actual = await orig<typeof import('../web/context-profile-expiry.js')>()
  return {
    ...actual,
    expireDeepProfiles: (now: number) => {
      callLog.push('expire')
      if (expireOverride) return expireOverride(now)
      return actual.expireDeepProfiles(now)
    },
  }
})
vi.mock('../web/context-guard-store.js', async (orig) => {
  const actual = await orig<typeof import('../web/context-guard-store.js')>()
  return {
    ...actual,
    readContextGuardConfig: (name: string) => { callLog.push(`read:${name}`); return actual.readContextGuardConfig(name) },
  }
})

const CG = join(SANDBOX, 'store', 'context-guard.json')
const SIDECAR = join(SANDBOX, 'store', 'context-profile-expiry.json')
// The 403 branch (refuseOwner) counts dashboard users, so the route needs a database: in-memory, as owner-gate-round3.
const { initDatabase } = await import('../db.js')
initDatabase(':memory:')
const { tryHandleAgents } = await import('../web/routes/agents.js')
const { CONTEXT_PROFILES } = await import('../context-guard-profiles.js')
const { DEFAULT_CONTEXT_GUARD } = await import('../context-guard.js')
const { DEEP_TTL_MS, expireDeepProfiles } = await import('../web/context-profile-expiry.js')
const { startContextGuardRunner } = await import('../web/context-guard-runner.js')

type Auth = RouteContext['auth']
const TOKEN: Auth = { kind: 'token' }
const SESSION: Auth = { kind: 'session' }

async function put(name: string, auth: Auth, body: unknown, method: 'PUT' | 'GET' = 'PUT'): Promise<{ status: number; body: any }> {
  const req = new EventEmitter() as unknown as RouteContext['req']
  ;(req as unknown as { headers: Record<string, string> }).headers = {}
  const out: { status: number; body: any } = { status: 0, body: null }
  const res = {
    writeHead(status: number) { out.status = status; return res },
    end(chunk?: string) { if (chunk) out.body = JSON.parse(chunk) },
    setHeader() {},
  }
  const url = new URL(`http://localhost:3420/api/agents/${encodeURIComponent(name)}/context-guard`)
  process.nextTick(() => {
    ;(req as unknown as EventEmitter).emit('data', Buffer.from(JSON.stringify(body ?? {})))
    ;(req as unknown as EventEmitter).emit('end')
  })
  const handled = await tryHandleAgents(
    { req, res, path: url.pathname, method, url, auth } as unknown as RouteContext,
    join(SANDBOX, 'web'),
  )
  expect(handled).toBe(true)
  return { status: out.status || 200, body: out.body }
}

function seed(agent: string, cfg: Record<string, unknown>) {
  writeFileSync(CG, JSON.stringify({ [agent]: { ...DEFAULT_CONTEXT_GUARD, enabled: true, ...cfg } }, null, 2))
}
const sidecar = (): Record<string, any> => JSON.parse(readFileSync(SIDECAR, 'utf-8'))
const sidecarRaw = () => readFileSync(SIDECAR, 'utf-8')
const stored = (agent: string) => JSON.parse(readFileSync(CG, 'utf-8'))[agent]

beforeEach(() => {
  writeFileSync(CG, '{}')
  writeFileSync(SIDECAR, '{}')
  callLog.length = 0
  expireOverride = null
})
afterAll(() => rmSync(SANDBOX, { recursive: true, force: true }))

describe('DEEPEXPIRY24 route', () => {
  it('a token PUT onto MELY is 200 and sets the sidecar, with no kontextus-profil.json anywhere', async () => {
    seed('tuzvedelem', CONTEXT_PROFILES.konnyu)
    const t = Date.now()
    const r = await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.mely })
    expect(r.status).toBe(200)
    const e = sidecar().tuzvedelem
    expect(e.setBy).toBe('token')
    expect(e.expiresAt - e.since).toBe(DEEP_TTL_MS)
    expect(e.since).toBeGreaterThanOrEqual(t)
  })

  it('AC1: the sweep at since+8h puts the KONNYU tuple back, the other guard fields stay', async () => {
    seed('tuzvedelem', { ...CONTEXT_PROFILES.konnyu, cooldownMinutes: 30 })
    await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.mely })
    const since = sidecar().tuzvedelem.since
    expireDeepProfiles(since + DEEP_TTL_MS - 1)
    expect(stored('tuzvedelem')).toMatchObject(CONTEXT_PROFILES.mely)
    expireDeepProfiles(since + DEEP_TTL_MS)
    const g = await put('tuzvedelem', TOKEN, undefined, 'GET')
    expect(g.body.contextGuard).toMatchObject(CONTEXT_PROFILES.konnyu)
    expect(g.body.contextGuard.enabled).toBe(true)
    expect(g.body.contextGuard.cooldownMinutes).toBe(30)
  })

  it('AC3: no PUT on a live DEEP window moves expiresAt (token, owner, owner saving another field); a new window only via LIGHT', async () => {
    seed('paragrafus', CONTEXT_PROFILES.konnyu)
    await put('paragrafus', TOKEN, { ...CONTEXT_PROFILES.mely })
    const first = sidecar().paragrafus
    await new Promise(r => setTimeout(r, 5))
    await put('paragrafus', TOKEN, { ...CONTEXT_PROFILES.mely })
    expect(sidecar().paragrafus.expiresAt).toBe(first.expiresAt)
    await put('paragrafus', SESSION, { ...CONTEXT_PROFILES.mely })
    expect(sidecar().paragrafus).toEqual(first)
    // review E1: the dashboard saves the whole config; an unrelated owner save must not restart the window
    expect((await put('paragrafus', SESSION, { cooldownMinutes: 45 })).status).toBe(200)
    expect(sidecar().paragrafus).toEqual(first)
    expect((await put('paragrafus', TOKEN, { ...CONTEXT_PROFILES.konnyu })).status).toBe(200)
    expect(sidecar().paragrafus).toBeUndefined()
    await new Promise(r => setTimeout(r, 5))
    await put('paragrafus', SESSION, { ...CONTEXT_PROFILES.mely })
    const fresh = sidecar().paragrafus
    expect(fresh.expiresAt).toBeGreaterThan(first.expiresAt)
    expect(fresh.setBy).toBe('owner')
  })

  it('AC4: a body with expiresAt or since is 400 and the sidecar bytes do not change', async () => {
    seed('tuzvedelem', CONTEXT_PROFILES.konnyu)
    await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.mely })
    const before = sidecarRaw()
    const cgBefore = readFileSync(CG, 'utf-8')
    for (const body of [{ expiresAt: 1 }, { since: 1 }, { setBy: 'owner' }, { ...CONTEXT_PROFILES.konnyu, expiresAt: 1 }]) {
      const r = await put('tuzvedelem', SESSION, body)
      expect(r.status).toBe(400)
    }
    expect(sidecarRaw()).toBe(before)
    expect(readFileSync(CG, 'utf-8')).toBe(cgBefore)
  })

  it('AC5: a PUT the gate refuses (403) leaves the sidecar untouched', async () => {
    seed('tuzvedelem', CONTEXT_PROFILES.konnyu)
    const before = sidecarRaw()
    const r = await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.mely, actPct: 0.5 })
    expect(r.status).toBe(403)
    const off = await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.mely, enabled: false })
    expect(off.status).toBe(403)
    expect(sidecarRaw()).toBe(before)
  })

  it('AC6: MELY -> KONNYU by token before expiry deletes the record, and the sweep writes no config', async () => {
    seed('tuzvedelem', CONTEXT_PROFILES.konnyu)
    await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.mely })
    const r = await put('tuzvedelem', TOKEN, { ...CONTEXT_PROFILES.konnyu })
    expect(r.status).toBe(200)
    expect(sidecar().tuzvedelem).toBeUndefined()
    const cgBefore = readFileSync(CG, 'utf-8')
    expireDeepProfiles(Date.now() + 2 * DEEP_TTL_MS)
    expect(readFileSync(CG, 'utf-8')).toBe(cgBefore)
  })

  it('AC7: an unlisted agent on the MELY tuple (owner PUT) gets no record', async () => {
    seed('iroda', CONTEXT_PROFILES.konnyu)
    const r = await put('iroda', SESSION, { ...CONTEXT_PROFILES.mely })
    expect(r.status).toBe(200)
    expect(sidecar()).toEqual({})
  })

  it('the record follows the stored (merged) config, not the raw body: a partial body without profile fields adds nothing', async () => {
    seed('tuzvedelem', CONTEXT_PROFILES.konnyu)
    // owner session: with the token a non-default cooldownMinutes is a direction-gate 403 (correctly), not the point here
    const r = await put('tuzvedelem', SESSION, { cooldownMinutes: 30 })
    expect(r.status).toBe(200)
    expect(sidecar()).toEqual({})
    // a MELY config already stored, then a partial body: the merged config is still MELY, so a record exists
    seed('paragrafus', CONTEXT_PROFILES.mely)
    const r2 = await put('paragrafus', SESSION, { cooldownMinutes: 31 })
    expect(r2.status).toBe(200)
    expect(sidecar().paragrafus).toBeDefined()
  })
})

describe('DEEPEXPIRY24 runner', () => {
  async function sweepOnce() {
    vi.useFakeTimers()
    try {
      const handle = startContextGuardRunner()
      await vi.advanceTimersByTimeAsync(280_000)
      clearInterval(handle)
    } finally {
      vi.useRealTimers()
    }
  }

  it('the sweep calls expireDeepProfiles before the per-agent checks', async () => {
    await sweepOnce()
    const firstExpire = callLog.indexOf('expire')
    const firstRead = callLog.findIndex(c => c.startsWith('read:'))
    expect(firstExpire).toBeGreaterThanOrEqual(0)
    expect(firstRead).toBeGreaterThan(firstExpire)
  })

  it('a throwing expireDeepProfiles does not stop the sweep: the agent checks still run', async () => {
    expireOverride = () => { throw new Error('boom') }
    await sweepOnce()
    const i = callLog.indexOf('expire')
    expect(i).toBeGreaterThanOrEqual(0)
    expect(callLog.slice(i + 1).some(c => c.startsWith('read:'))).toBe(true)
  })
})
