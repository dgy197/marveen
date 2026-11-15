// D4: POST /api/skills/propose queues a complete SKILL.md for the GLOBAL root; approval stays owner-only.
import { describe, it, expect, vi, beforeAll, beforeEach, afterAll } from 'vitest'
import type http from 'node:http'
import { Readable } from 'node:stream'
import { mkdtempSync, rmSync, existsSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// Our install-level switch BEARER_CREDENTIAL_ADMIN_ENABLED is OFF by default and read from the install's .env only.
// R5 needs a dashboard owner, which the shared token creates only with the switch on, so it is opened in a throwaway
// .env (set before any app module loads: env.ts reads CLAUDECLAW_ENV_DIR at import). The off state is pinned below.
const envDir = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'skills-propose-env-')))
  fs.writeFileSync(path.join(dir, '.env'), 'BEARER_CREDENTIAL_ADMIN_ENABLED=1\n')
  process.env.CLAUDECLAW_ENV_DIR = dir
  return dir
})

const tmpHome = mkdtempSync(join(tmpdir(), 'skills-propose-home-'))
const tmpRoot = mkdtempSync(join(tmpdir(), 'skills-propose-root-'))
const realHome = process.env.HOME
process.env.HOME = tmpHome
afterAll(() => { process.env.HOME = realHome; rmSync(tmpHome, { recursive: true, force: true }); rmSync(tmpRoot, { recursive: true, force: true }) })

// SKILLAPPROVALOFF1101: this file pins the quarantine ON (the hold for approval); the OFF path is skill-quarantine-switch.test.ts.
vi.mock('../settings-store.js', async (orig) => {
  const actual = await orig<typeof import('../settings-store.js')>()
  return { ...actual, getEffectiveSettingValue: (k: string) => (k === 'SKILL_QUARANTINE' ? '1' : actual.getEffectiveSettingValue(k)) }
})
vi.mock('../config.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../config.js')>()),
  PROJECT_ROOT: tmpRoot, STORE_DIR: join(tmpRoot, 'store'), MAIN_AGENT_ID: 'host-main',
}))

const q = await import('../web/skill-quarantine.js')
const { tryHandleSkills } = await import('../web/routes/skills.js')
const { tryHandleAuth } = await import('../web/routes/auth.js')
const { initDatabase, getDb } = await import('../db.js')
const { _clearSessionCacheForTest } = await import('../web/auth-sessions.js')
type Auth = import('../web/routes/types.js').RouteContext['auth']

async function call(method: string, path: string, body: unknown, auth: Auth, handler = tryHandleSkills) {
  const out: { status: number; body: any } = { status: 0, body: null }
  const res: any = { writeHead(s: number) { out.status = s; return res }, setHeader() {}, end(c?: string) { if (c) try { out.body = JSON.parse(c) } catch { out.body = c } } }
  const raw = body === undefined ? [] : [Buffer.from(typeof body === 'string' ? body : JSON.stringify(body))]
  const req = Readable.from(raw) as unknown as http.IncomingMessage
  req.headers = {}
  const url = new URL(`http://localhost${path}`)
  expect(await handler({ req, res, path: url.pathname, method, url, auth } as any)).toBe(true)
  return out
}
const TOKEN: Auth = { kind: 'token', agent: 'soma' }
const GLOBAL = join(tmpHome, '.claude', 'skills')
const MD = '---\nname: good-skill\ndescription: x\n---\n# x\n'
const propose = (body: unknown) => call('POST', '/api/skills/propose', body, TOKEN)

beforeAll(() => { process.env.NODE_ENV = 'test'; initDatabase(':memory:') })
beforeEach(() => {
  rmSync(GLOBAL, { recursive: true, force: true })
  rmSync(join(tmpRoot, 'store'), { recursive: true, force: true })
  getDb().exec('DELETE FROM auth_sessions; DELETE FROM dashboard_users')
  _clearSessionCacheForTest()
})

describe('POST /api/skills/propose', () => {
  it('R1: queues the proposal, nothing goes live', async () => {
    const r = await propose({ name: 'good-skill', skill_md: MD, reason: 'why' })
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ ok: true, pending: true, replaces: false })
    expect(typeof r.body.id).toBe('string')
    expect(q.getPending(r.body.id)!.reason).toBe('why')
    expect(q.getPending(r.body.id)!.proposedBy).toBe('soma')
    expect(existsSync(join(GLOBAL, 'good-skill'))).toBe(false)
  })

  it('R2: 400 for bad input', async () => {
    for (const b of [
      { name: 'Bad_Name', skill_md: MD },
      { name: '../x', skill_md: MD },
      { name: 'good-skill' },
      { name: 'good-skill', skill_md: '   ' },
      { name: 'good-skill', skill_md: 'a'.repeat(q.MAX_PROPOSED_SKILL_BYTES + 1) },
      'not json',
    ]) expect((await propose(b)).status).toBe(400)
  })

  it('R3: the same name twice is 409', async () => {
    expect((await propose({ name: 'good-skill', skill_md: MD })).status).toBe(200)
    expect((await propose({ name: 'good-skill', skill_md: MD })).status).toBe(409)
  })

  it('R4: a live name is a replacement', async () => {
    mkdirSync(join(GLOBAL, 'good-skill'), { recursive: true })
    writeFileSync(join(GLOBAL, 'good-skill', 'SKILL.md'), 'old')
    const r = await propose({ name: 'good-skill', skill_md: MD })
    expect(r.status).toBe(200)
    expect(r.body.replaces).toBe(true)
  })

  it('R5: the shared token cannot approve a proposed skill', async () => {
    await call('POST', '/api/auth/users', { username: 'owner', password: 'super-secret-pw' }, TOKEN, tryHandleAuth)
    const r = await propose({ name: 'good-skill', skill_md: MD })
    const hash = (await call('GET', `/api/skills/pending/${r.body.id}`, undefined, TOKEN)).body.hash
    const a = await call('POST', `/api/skills/pending/${r.body.id}/approve`, { hash }, TOKEN)
    expect(a.status).toBe(403)
    expect(existsSync(join(GLOBAL, 'good-skill'))).toBe(false)
  })

  it('R5-off: BEARER_CREDENTIAL_ADMIN_ENABLED in its default (off) state, the shared token cannot create the owner (bearer_credential_admin_off), nothing is created', async () => {
    const envFile = join(envDir, '.env')
    const on = readFileSync(envFile, 'utf8')
    writeFileSync(envFile, '')
    try {
      const u = await call('POST', '/api/auth/users', { username: 'owner', password: 'super-secret-pw' }, TOKEN, tryHandleAuth)
      expect(u.status).toBe(403)
      expect(u.body.code).toBe('bearer_credential_admin_off')
      expect(getDb().prepare('SELECT COUNT(*) AS n FROM dashboard_users').get()).toEqual({ n: 0 })
    } finally { writeFileSync(envFile, on) }
  })
})

// Card a7fe0b5a: a proposal goes to the root where the name is live (project or global), so a project skill's other
// files (scripts/, assets/, references/) are kept; an explicit "target" wins; live in both is ambiguous.
describe('POST /api/skills/propose: target root (project or global)', () => {
  const PROJECT = join(tmpRoot, '.claude', 'skills')
  const liveSkill = (root: string, name: string, files: Record<string, string> = {}) => {
    mkdirSync(join(root, name), { recursive: true })
    writeFileSync(join(root, name, 'SKILL.md'), 'old')
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(join(root, name, rel.split('/').slice(0, -1).join('/')), { recursive: true })
      writeFileSync(join(root, name, rel), text)
    }
  }
  beforeEach(() => { rmSync(PROJECT, { recursive: true, force: true }) })

  it('T1: live only in the project -> project target; approval writes into the project root and keeps scripts/ and assets/, no global copy', async () => {
    liveSkill(PROJECT, 'proj-skill', { 'scripts/x.sh': '#!/bin/sh\necho x\n', 'assets/y': 'asset-bytes' })
    const r = await propose({ name: 'proj-skill', skill_md: MD })
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ ok: true, pending: true, replaces: true, target: { scope: 'project', path: join(PROJECT, 'proj-skill') } })
    const p = q.getPending(r.body.id)!
    expect(p.target).toEqual({ scope: 'project' })
    const a = q.approvePending(r.body.id, p.hash)
    expect(a.ok).toBe(true)
    expect(readFileSync(join(PROJECT, 'proj-skill', 'SKILL.md'), 'utf8')).toBe(MD)
    expect(readFileSync(join(PROJECT, 'proj-skill', 'scripts', 'x.sh'), 'utf8')).toBe('#!/bin/sh\necho x\n')
    expect(readFileSync(join(PROJECT, 'proj-skill', 'assets', 'y'), 'utf8')).toBe('asset-bytes')
    expect(existsSync(join(GLOBAL, 'proj-skill'))).toBe(false)
    expect(q.listPending()).toHaveLength(0)
  })

  it('T2: live only in global -> global target, as before', async () => {
    liveSkill(GLOBAL, 'glob-skill', { 'scripts/g.sh': 'g' })
    const r = await propose({ name: 'glob-skill', skill_md: MD })
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ replaces: true, target: { scope: 'global', path: join(GLOBAL, 'glob-skill') } })
    expect(q.getPending(r.body.id)!.target).toEqual({ scope: 'global' })
    expect(existsSync(join(PROJECT, 'glob-skill'))).toBe(false)
  })

  it('T3: live in neither -> a new global skill, and the answer names the global target', async () => {
    const r = await propose({ name: 'brand-new', skill_md: MD })
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ replaces: false, target: { scope: 'global', path: join(GLOBAL, 'brand-new') } })
  })

  it('T4: live in BOTH -> 409 ambiguous_target, nothing is queued', async () => {
    liveSkill(GLOBAL, 'both-skill')
    liveSkill(PROJECT, 'both-skill')
    const r = await propose({ name: 'both-skill', skill_md: MD })
    expect(r.status).toBe(409)
    expect(r.body.code).toBe('ambiguous_target')
    expect(q.listPending()).toHaveLength(0)
  })

  it('T5: an explicit target is honoured, also when the name is live in both', async () => {
    liveSkill(GLOBAL, 'both-skill')
    liveSkill(PROJECT, 'both-skill', { 'scripts/p.sh': 'p' })
    const rp = await propose({ name: 'both-skill', skill_md: MD, target: 'project' })
    expect(rp.status).toBe(200)
    expect(rp.body).toMatchObject({ replaces: true, target: { scope: 'project', path: join(PROJECT, 'both-skill') } })
    const rg = await propose({ name: 'both-skill', skill_md: MD, target: 'global' })
    expect(rg.status).toBe(200)
    expect(rg.body).toMatchObject({ replaces: true, target: { scope: 'global', path: join(GLOBAL, 'both-skill') } })
  })

  it('T6: an explicit target where the name is not live is a new skill there', async () => {
    liveSkill(GLOBAL, 'glob-only')
    const r = await propose({ name: 'glob-only', skill_md: MD, target: 'project' })
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ replaces: false, target: { scope: 'project', path: join(PROJECT, 'glob-only') } })
    expect(q.getPending(r.body.id)!.target).toEqual({ scope: 'project' })
  })

  it('T7: a bad target is 400 and nothing is queued', async () => {
    for (const target of ['local', 'agent', 'GLOBAL', '', 5, {}, ['project'], true]) {
      const r = await propose({ name: 'good-skill', skill_md: MD, target })
      expect(r.status, JSON.stringify(target)).toBe(400)
    }
    expect(q.listPending()).toHaveLength(0)
  })

  it('T8: a pending project proposal and a pending global one of the same name do not collide; the same target twice does', async () => {
    expect((await propose({ name: 'twin-skill', skill_md: MD, target: 'project' })).status).toBe(200)
    expect((await propose({ name: 'twin-skill', skill_md: MD, target: 'global' })).status).toBe(200)
    expect((await propose({ name: 'twin-skill', skill_md: MD, target: 'project' })).status).toBe(409)
    expect((await propose({ name: 'twin-skill', skill_md: MD, target: 'global' })).status).toBe(409)
    expect(q.listPending()).toHaveLength(2)
  })

  it('T9: target null is a bad target (400), not "absent"', async () => {
    const r = await propose({ name: 'good-skill', skill_md: MD, target: null })
    expect(r.status).toBe(400)
    expect(q.listPending()).toHaveLength(0)
  })

  it('T10: a name only WAITING for the project resolves to the project, so a target-less fix does not open a parallel global proposal', async () => {
    expect((await propose({ name: 'wait-proj', skill_md: MD, target: 'project' })).status).toBe(200)
    const r = await propose({ name: 'wait-proj', skill_md: MD })
    expect(r.status).toBe(409)
    expect(r.body.code).not.toBe('ambiguous_target')
    const left = q.listPending()
    expect(left).toHaveLength(1)
    expect(left[0].target).toEqual({ scope: 'project' })
  })

  it('T11: live in the project and WAITING for global -> 409 ambiguous_target, nothing new is queued', async () => {
    expect((await propose({ name: 'split-skill', skill_md: MD })).status).toBe(200) // new, global
    liveSkill(PROJECT, 'split-skill')
    const r = await propose({ name: 'split-skill', skill_md: MD })
    expect(r.status).toBe(409)
    expect(r.body.code).toBe('ambiguous_target')
    expect(q.listPending()).toHaveLength(1)
  })
})
