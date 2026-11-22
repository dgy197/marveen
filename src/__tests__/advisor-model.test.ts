// Card dccc28b7: per-agent Claude Code advisor model.
//
// The dashboard owns a sub-agent's isolated .claude-config/settings.json (it rewrites it from the shared
// ~/.claude/settings.json on every start, and nothing else may write it). So `advisorModel` is a dashboard field:
// PUT /api/agents/:name {advisorModel} stores it in agent-config.json, and provisionIsolatedConfigDir stamps it into
// the isolated settings after the target-only merge. Pinned here:
//   - a valid value is written and survives a re-provision (the restart path);
//   - an invalid value is a 400 and writes nothing;
//   - '' / null clears it, and the next provision removes the settings key (also one the shared file carries);
//   - another agent's settings are untouched;
//   - the main agent is refused.
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { EventEmitter } from 'node:events'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ensureIsolatedChannelConfigDir } from '../web/agent-process.js'
import { readAgentAdvisorModel, writeAgentAdvisorModel, isAdvisorModel } from '../web/agent-config.js'
import { tryHandleAgents } from '../web/routes/agents.js'
import type { RouteContext } from '../web/routes/types.js'
import { MAIN_AGENT_ID, PROJECT_ROOT } from '../config.js'

const A = 'advisor-probe-a'
const B = 'advisor-probe-b'
const dirOf = (n: string) => join(PROJECT_ROOT, 'agents', n)
const settingsOf = (n: string) => join(dirOf(n), '.claude-config', 'settings.json')
const configOf = (n: string) => join(dirOf(n), 'agent-config.json')

let fakeHome: string
let realHome: string | undefined
let shared: Record<string, unknown>

function readSettings(n: string): Record<string, unknown> {
  return JSON.parse(readFileSync(settingsOf(n), 'utf-8')) as Record<string, unknown>
}

function writeShared(): void {
  writeFileSync(join(fakeHome, '.claude', 'settings.json'), JSON.stringify(shared))
}

async function put(name: string, body: unknown): Promise<{ status: number; body: any }> {
  const req = new EventEmitter() as unknown as RouteContext['req']
  ;(req as unknown as { headers: Record<string, string> }).headers = {}
  const out: { status: number; body: any } = { status: 0, body: null }
  const res = {
    writeHead(status: number) { out.status = status; return res },
    end(chunk?: string) { if (chunk) out.body = JSON.parse(chunk) },
    setHeader() {},
  }
  const url = new URL(`http://localhost:3420/api/agents/${encodeURIComponent(name)}`)
  process.nextTick(() => {
    ;(req as unknown as EventEmitter).emit('data', Buffer.from(JSON.stringify(body)))
    ;(req as unknown as EventEmitter).emit('end')
  })
  // The bare shared token (not an owner session): advisorModel is token-writable like model.
  const handled = await tryHandleAgents(
    { req, res, path: url.pathname, method: 'PUT', url, auth: { kind: 'token' } } as unknown as RouteContext,
    join(PROJECT_ROOT, 'web'),
  )
  expect(handled).toBe(true)
  return { status: out.status || 200, body: out.body }
}

beforeEach(() => {
  realHome = process.env.HOME
  fakeHome = mkdtempSync(join(tmpdir(), 'advisor-'))
  process.env.HOME = fakeHome
  mkdirSync(join(fakeHome, '.claude'), { recursive: true })
  shared = { enabledPlugins: {}, statusLine: { type: 'command', command: 'echo shared' } }
  writeShared()
  for (const n of [A, B]) {
    if (existsSync(join(dirOf(n), 'HANDOFF.md'))) throw new Error(`refusing: agents/${n} looks like a live agent`)
    rmSync(dirOf(n), { recursive: true, force: true })
    mkdirSync(dirOf(n), { recursive: true })
    writeFileSync(join(dirOf(n), 'CLAUDE.md'), `# ${n}\n`)
    writeFileSync(configOf(n), JSON.stringify({ model: 'claude-sonnet-5-5' }))
  }
})

afterEach(() => {
  process.env.HOME = realHome
  rmSync(fakeHome, { recursive: true, force: true })
  for (const n of [A, B]) rmSync(dirOf(n), { recursive: true, force: true })
})

describe('isAdvisorModel', () => {
  it('admits exactly fable, opus and sonnet', () => {
    for (const v of ['fable', 'opus', 'sonnet']) expect(isAdvisorModel(v)).toBe(true)
    for (const v of ['', 'Fable', 'haiku', 'claude-fable-5-2', ' fable', null, 1, undefined]) expect(isAdvisorModel(v)).toBe(false)
  })
})

describe('provisioning stamps advisorModel into the isolated settings', () => {
  it('a configured value is written, and survives a re-provision (restart)', () => {
    writeAgentAdvisorModel(A, 'fable')
    expect(ensureIsolatedChannelConfigDir(A, null)).not.toBeNull()
    expect(readSettings(A).advisorModel).toBe('fable')
    // control: the shared copy still arrives
    expect(readSettings(A).statusLine).toEqual(shared.statusLine)
    ensureIsolatedChannelConfigDir(A, null)
    expect(readSettings(A).advisorModel).toBe('fable')
  })

  it('no config value: the key is absent, even when the agent file or the shared file carries one', () => {
    mkdirSync(join(dirOf(A), '.claude-config'), { recursive: true })
    writeFileSync(settingsOf(A), JSON.stringify({ advisorModel: 'opus', agentOnlyKey: 'kept' }))
    ensureIsolatedChannelConfigDir(A, null)
    expect(readSettings(A).advisorModel).toBeUndefined()
    expect(readSettings(A).agentOnlyKey).toBe('kept')
    shared.advisorModel = 'fable'
    writeShared()
    ensureIsolatedChannelConfigDir(A, null)
    expect(readSettings(A).advisorModel).toBeUndefined()
  })

  it('a hand-edited value outside the list is not stamped', () => {
    writeFileSync(configOf(A), JSON.stringify({ model: 'claude-sonnet-5-5', advisorModel: 'haiku' }))
    expect(readAgentAdvisorModel(A)).toBeNull()
    ensureIsolatedChannelConfigDir(A, null)
    expect(readSettings(A).advisorModel).toBeUndefined()
  })
})

describe('PUT /api/agents/:name advisorModel', () => {
  it('a valid value is stored, stamped on the next start, and another agent stays unchanged', async () => {
    ensureIsolatedChannelConfigDir(B, null)
    const before = readFileSync(settingsOf(B), 'utf-8')
    const r = await put(A, { advisorModel: 'fable' })
    expect(r.status).toBe(200)
    expect(r.body.restartRequired).toBe(true)
    expect(JSON.parse(readFileSync(configOf(A), 'utf-8')).advisorModel).toBe('fable')
    // the same value again changes nothing: no restart asked; an unrelated PUT never asks either
    expect((await put(A, { advisorModel: 'fable' })).body).toEqual({ ok: true })
    expect((await put(A, { model: 'claude-sonnet-5-5' })).body).toEqual({ ok: true })
    ensureIsolatedChannelConfigDir(A, null)
    ensureIsolatedChannelConfigDir(B, null)
    expect(readSettings(A).advisorModel).toBe('fable')
    expect(readFileSync(settingsOf(B), 'utf-8')).toBe(before)
    expect(JSON.parse(readFileSync(configOf(B), 'utf-8')).advisorModel).toBeUndefined()
  })

  it('an invalid value is a 400 and writes nothing (not even a field riding in the same body)', async () => {
    const configBefore = readFileSync(configOf(A), 'utf-8')
    for (const bad of ['haiku', 'Fable', 'claude-fable-5-2', 42, true]) {
      const r = await put(A, { advisorModel: bad, model: 'claude-opus-5-5' })
      expect(r.status).toBe(400)
      expect(String(r.body.error)).toContain('advisorModel')
    }
    expect(readFileSync(configOf(A), 'utf-8')).toBe(configBefore)
  })

  it("'' and null clear it, and the next start removes the settings key", async () => {
    for (const empty of ['', null]) {
      expect((await put(A, { advisorModel: 'opus' })).status).toBe(200)
      ensureIsolatedChannelConfigDir(A, null)
      expect(readSettings(A).advisorModel).toBe('opus')
      const cleared = await put(A, { advisorModel: empty })
      expect(cleared.status).toBe(200)
      expect(cleared.body.restartRequired).toBe(true)
      expect(JSON.parse(readFileSync(configOf(A), 'utf-8'))).not.toHaveProperty('advisorModel')
      ensureIsolatedChannelConfigDir(A, null)
      expect(readSettings(A)).not.toHaveProperty('advisorModel')
    }
  })

  it('the main agent is refused', async () => {
    const r = await put(MAIN_AGENT_ID, { advisorModel: 'fable' })
    expect(r.status).toBe(400)
    expect(String(r.body.error)).toContain('Main agent configuration is read-only')
  })
})
