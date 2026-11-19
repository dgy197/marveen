import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

// DEEPEXPIRY24 (card 24cb66ca): the server records the start of the DEEP context profile and puts the agent back on
// the LIGHT tuple after 8 hours. Temp PROJECT_ROOT; every time-dependent call gets an injected `nowMs`.
const SANDBOX = mkdtempSync(join(tmpdir(), 'cgexpiry-'))
mkdirSync(join(SANDBOX, 'store'), { recursive: true })

vi.mock('../config.js', async (orig) => {
  const actual = await orig<typeof import('../config.js')>()
  return { ...actual, PROJECT_ROOT: SANDBOX, STORE_DIR: join(SANDBOX, 'store') }
})

const CG = join(SANDBOX, 'store', 'context-guard.json')
const SIDECAR = join(SANDBOX, 'store', 'context-profile-expiry.json')
const LOG = join(SANDBOX, 'store', 'context-profile-expiry.log')

// The config file content at the moment setStoreWriteActor is called: proves the actor is set BEFORE the write.
const actorCalls: Array<{ actor: string; cgAtCall: string }> = []
vi.mock('../store-watcher.js', () => ({
  setStoreWriteActor: (actor: string) => {
    let cgAtCall = ''
    try { cgAtCall = readFileSync(join(SANDBOX, 'store', 'context-guard.json'), 'utf-8') } catch { /* none yet */ }
    actorCalls.push({ actor, cgAtCall })
  },
  clearStoreWriteActor: () => {},
}))

const { DEFAULT_CONTEXT_GUARD, normalizeContextGuardConfig } = await import('../context-guard.js')
const { CONTEXT_PROFILES } = await import('../context-guard-profiles.js')
const { readContextGuardConfig } = await import('../web/context-guard-store.js')
const { DEEP_TTL_MS, recordProfilePut, expireDeepProfiles, decideOnPut, decideOnSweep } =
  await import('../web/context-profile-expiry.js')

const T0 = 1_800_000_000_000
const TUNED = {
  ...DEFAULT_CONTEXT_GUARD,
  enabled: true,
  cooldownMinutes: 30,
  idleFlushEnabled: true,
  dailyHandoffEnabled: true,
  dailyHandoffTime: '03:30',
}
const MELY = { ...TUNED, ...CONTEXT_PROFILES.mely }
const KONNYU = { ...TUNED, ...CONTEXT_PROFILES.konnyu }
const CUSTOM = { ...TUNED, limitTokens: 777_000, idleFlushTokens: 111_000, idleMinutes: 7 }

function setCfg(map: Record<string, unknown>) { writeFileSync(CG, JSON.stringify(map)) }
function sidecar(): Record<string, any> { return JSON.parse(readFileSync(SIDECAR, 'utf-8')) }
function logLines(): any[] {
  const t = readFileSync(LOG, 'utf-8')
  return t.split('\n').filter(Boolean).map(l => JSON.parse(l))
}

beforeEach(() => {
  writeFileSync(CG, '{}')
  writeFileSync(SIDECAR, '{}')
  writeFileSync(LOG, '')
  actorCalls.length = 0
})

describe('DEEPEXPIRY24 unit', () => {
  it('set: a token PUT onto the DEEP tuple opens an 8h window setBy=token', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    expect(sidecar().tuzvedelem).toEqual({ since: T0, expiresAt: T0 + 8 * 3600 * 1000, setBy: 'token' })
    expect(DEEP_TTL_MS).toBe(8 * 3600 * 1000)
  })

  it('set: an owner PUT onto the DEEP tuple opens an 8h window setBy=owner', () => {
    recordProfilePut('paragrafus', MELY, { owner: true, nowMs: T0 })
    expect(sidecar().paragrafus).toEqual({ since: T0, expiresAt: T0 + DEEP_TTL_MS, setBy: 'owner' })
  })

  it('kept: a token PUT on a live record does not move expiresAt', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 + 3600_000 })
    expect(sidecar().tuzvedelem.expiresAt).toBe(T0 + DEEP_TTL_MS)
    expect(sidecar().tuzvedelem.since).toBe(T0)
    expect(logLines().map(l => l.event)).toEqual(['set', 'kept'])
  })

  it('no PUT extends a live window: an owner PUT on a live record keeps expiresAt (review E1)', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    recordProfilePut('tuzvedelem', MELY, { owner: true, nowMs: T0 + 3600_000 })
    expect(sidecar().tuzvedelem).toEqual({ since: T0, expiresAt: T0 + DEEP_TTL_MS, setBy: 'token' })
    expect(logLines().map(l => l.event)).toEqual(['set', 'kept'])
  })

  it('a new window only after leaving DEEP: DEEP -> LIGHT -> DEEP opens a fresh, logged window', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    recordProfilePut('tuzvedelem', KONNYU, { owner: false, nowMs: T0 + 1000 })
    recordProfilePut('tuzvedelem', MELY, { owner: true, nowMs: T0 + 2000 })
    expect(sidecar().tuzvedelem).toEqual({ since: T0 + 2000, expiresAt: T0 + 2000 + DEEP_TTL_MS, setBy: 'owner' })
    expect(logLines().map(l => l.event)).toEqual(['set', 'cleared', 'set'])
  })

  it('an implausible record (window over 8h, or started in the future) is expired by the sweep (review B1)', () => {
    setCfg({ tuzvedelem: MELY, paragrafus: MELY })
    writeFileSync(SIDECAR, JSON.stringify({
      tuzvedelem: { since: T0, expiresAt: 1e300, setBy: 'token' },
      paragrafus: { since: T0 + 10_000, expiresAt: T0 + 20_000, setBy: 'owner' },
    }))
    expireDeepProfiles(T0 + 1000)
    for (const a of ['tuzvedelem', 'paragrafus']) {
      const c = readContextGuardConfig(a)
      expect([c.limitTokens, c.idleFlushTokens, c.idleMinutes]).toEqual(
        [CONTEXT_PROFILES.konnyu.limitTokens, CONTEXT_PROFILES.konnyu.idleFlushTokens, CONTEXT_PROFILES.konnyu.idleMinutes])
    }
    expect(sidecar()).toEqual({})
    const bad = { since: T0, expiresAt: T0 + DEEP_TTL_MS + 1, setBy: 'token' as const }
    expect(decideOnPut(bad, MELY, false, T0 + 1).action).toBe('set')
  })

  it('fail closed: an adoption that cannot be persisted puts the agent back on LIGHT (review B2)', () => {
    setCfg({ tuzvedelem: MELY })
    rmSync(SIDECAR, { force: true })
    mkdirSync(SIDECAR)
    try {
      expireDeepProfiles(T0)
      expect(readContextGuardConfig('tuzvedelem').idleMinutes).toBe(CONTEXT_PROFILES.konnyu.idleMinutes)
      expect(readContextGuardConfig('tuzvedelem').enabled).toBe(true)
      expect(logLines().map(l => l.event)).toEqual(['adopted', 'adopt-reverted'])
    } finally {
      rmSync(SIDECAR, { recursive: true, force: true })
    }
  })

  it('a sidecar write failure on a PUT is logged, not thrown (review E3)', () => {
    rmSync(SIDECAR, { force: true })
    mkdirSync(SIDECAR)
    try {
      expect(() => recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })).not.toThrow()
      expect(logLines().map(l => l.event)).toEqual(['record-failed'])
    } finally {
      rmSync(SIDECAR, { recursive: true, force: true })
    }
  })

  it('cleared: DEEP -> LIGHT before expiry removes the record', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    recordProfilePut('tuzvedelem', KONNYU, { owner: false, nowMs: T0 + 1000 })
    expect(sidecar().tuzvedelem).toBeUndefined()
    expect(logLines().map(l => l.event)).toEqual(['set', 'cleared'])
  })

  it('cleared: DEEP -> a custom tuple removes the record', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: true, nowMs: T0 })
    recordProfilePut('tuzvedelem', CUSTOM, { owner: true, nowMs: T0 + 1000 })
    expect(sidecar().tuzvedelem).toBeUndefined()
    expect(logLines().map(l => l.event)).toEqual(['set', 'cleared'])
  })

  it('unlisted agent never gets a record or a log line', () => {
    recordProfilePut('iroda', MELY, { owner: true, nowMs: T0 })
    recordProfilePut('brainy', MELY, { owner: false, nowMs: T0 })
    expect(sidecar()).toEqual({})
    expect(logLines()).toEqual([])
  })

  it('sweep before 8h-1ms writes nothing', () => {
    setCfg({ tuzvedelem: MELY })
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    const before = readFileSync(CG, 'utf-8')
    expireDeepProfiles(T0 + DEEP_TTL_MS - 1)
    expect(readFileSync(CG, 'utf-8')).toBe(before)
    expect(sidecar().tuzvedelem).toBeDefined()
    expect(actorCalls).toEqual([])
  })

  it('sweep at exactly 8h restores only the 3 profile fields, other fields unchanged', () => {
    setCfg({ tuzvedelem: MELY })
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    expireDeepProfiles(T0 + DEEP_TTL_MS)
    const cfg = readContextGuardConfig('tuzvedelem')
    expect(cfg).toEqual(normalizeContextGuardConfig(KONNYU))
    expect(cfg.enabled).toBe(true)
    expect(cfg.cooldownMinutes).toBe(30)
    expect(cfg.dailyHandoffTime).toBe('03:30')
    expect(sidecar().tuzvedelem).toBeUndefined()
    expect(logLines().map(l => l.event)).toEqual(['set', 'expired'])
  })

  it('sweep sets the write actor before the config write', () => {
    setCfg({ tuzvedelem: MELY })
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    const beforeJson = readFileSync(CG, 'utf-8')
    expireDeepProfiles(T0 + DEEP_TTL_MS)
    expect(actorCalls).toHaveLength(1)
    expect(actorCalls[0].actor).toBe('context-guard-expiry')
    expect(actorCalls[0].cgAtCall).toBe(beforeJson)
  })

  it('sweep with a non-DEEP config drops the record and leaves the config untouched', () => {
    recordProfilePut('tuzvedelem', MELY, { owner: true, nowMs: T0 })
    setCfg({ tuzvedelem: CUSTOM })
    const before = readFileSync(CG, 'utf-8')
    expireDeepProfiles(T0 + DEEP_TTL_MS + 5000)
    expect(readFileSync(CG, 'utf-8')).toBe(before)
    expect(sidecar().tuzvedelem).toBeUndefined()
    expect(actorCalls).toEqual([])
    expect(logLines().map(l => l.event)).toEqual(['set', 'cleared'])
  })

  it('adopted: a DEEP config without a record gets one window, and a second sweep does not reopen it', () => {
    setCfg({ paragrafus: MELY })
    expireDeepProfiles(T0)
    expect(sidecar().paragrafus).toEqual({ since: T0, expiresAt: T0 + DEEP_TTL_MS, setBy: 'adopted' })
    expireDeepProfiles(T0 + 60_000)
    expect(sidecar().paragrafus.expiresAt).toBe(T0 + DEEP_TTL_MS)
    expect(logLines().map(l => l.event)).toEqual(['adopted'])
    expireDeepProfiles(T0 + DEEP_TTL_MS)
    expect(readContextGuardConfig('paragrafus')).toEqual(normalizeContextGuardConfig(KONNYU))
  })

  it('corrupt sidecar JSON counts as empty: adopted, no throw', () => {
    setCfg({ tuzvedelem: MELY })
    writeFileSync(SIDECAR, '{not json')
    expect(() => expireDeepProfiles(T0)).not.toThrow()
    expect(sidecar().tuzvedelem.setBy).toBe('adopted')
  })

  it('every event writes exactly one log line, without secrets or auth fields', () => {
    setCfg({ tuzvedelem: MELY })
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 })
    recordProfilePut('tuzvedelem', MELY, { owner: false, nowMs: T0 + 1 })
    recordProfilePut('tuzvedelem', MELY, { owner: true, nowMs: T0 + 2 })
    expireDeepProfiles(T0 + 2 + DEEP_TTL_MS)
    const lines = logLines()
    expect(lines.map(l => l.event)).toEqual(['set', 'kept', 'kept', 'expired'])
    for (const l of lines) {
      expect(Object.keys(l).every(k => ['ts', 'event', 'agent', 'since', 'expiresAt', 'setBy'].includes(k))).toBe(true)
    }
  })

  it('pure deciders: an expired record is replaced by a new window, sweep decisions', () => {
    const e = { since: T0, expiresAt: T0 + DEEP_TTL_MS, setBy: 'token' as const }
    expect(decideOnPut(e, MELY, false, T0 + DEEP_TTL_MS).action).toBe('set')
    expect(decideOnPut(null, KONNYU, false, T0).action).toBe('none')
    expect(decideOnSweep(e, MELY, T0 + DEEP_TTL_MS - 1)).toBe('none')
    expect(decideOnSweep(e, MELY, T0 + DEEP_TTL_MS)).toBe('expire')
    expect(decideOnSweep(null, KONNYU, T0)).toBe('none')
  })
})
