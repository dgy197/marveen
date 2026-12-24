import { describe, it, expect, vi, afterAll, beforeEach } from 'vitest'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

// The declared window (customProviderContextTokens) is what sets the act and hard tiers of a custom-provider agent
// on a model the guard does not know; without it the 200k fallback asks for a handoff far too early.

const SANDBOX = mkdtempSync(join(tmpdir(), 'guard-declared-tier-'))
const AGENT = 'fejleszto'
const MODEL = 'chatgpt/gpt-6.3-astra'
const AGENT_DIR = join(SANDBOX, 'agents', AGENT)
const ORIGINAL_WINDOW = process.env.CLAUDE_CODE_AUTO_COMPACT_WINDOW
delete process.env.CLAUDE_CODE_AUTO_COMPACT_WINDOW
mkdirSync(join(SANDBOX, 'store'), { recursive: true })
mkdirSync(AGENT_DIR, { recursive: true })
afterAll(() => {
  if (ORIGINAL_WINDOW !== undefined) process.env.CLAUDE_CODE_AUTO_COMPACT_WINDOW = ORIGINAL_WINDOW
  rmSync(SANDBOX, { recursive: true, force: true })
})

const home = vi.hoisted(() => ({ dir: '' }))
home.dir = join(SANDBOX, 'home')
let tokens = 0
let compaction: number | null = null

// compactionPoint() and the config-dir probe read settings and transcripts under the home dir.
vi.mock('node:os', async (orig) => ({ ...(await orig<typeof import('node:os')>()), homedir: () => home.dir }))
vi.mock('../config.js', async (orig) => {
  const actual = await orig<typeof import('../config.js')>()
  return { ...actual, MAIN_AGENT_ID: 'marveen', PROJECT_ROOT: SANDBOX, STORE_DIR: join(SANDBOX, 'store') }
})
vi.mock('../logger.js', () => ({ logger: { info: vi.fn(), warn: vi.fn(), debug: vi.fn(), error: vi.fn() } }))
vi.mock('../db.js', () => ({ createAgentMessage: vi.fn() }))
vi.mock('../web/channel-monitor.js', () => ({
  hardRestartMarveenChannels: vi.fn(() => ({ ok: true })),
  lastMainRespawnAt: () => null,
  MARVEEN_POST_RESPAWN_GRACE_MS: 0,
}))
vi.mock('../web/stuck-tool-call-watcher.js', () => ({ shouldDeferForRecentRespawn: () => false }))
vi.mock('../web/agent-process.js', () => ({
  withTmuxBatch: (fn: () => unknown) => fn(),
  clearFeedbackModalAndRecheck: () => false,
  agentRunState: () => 'stopped',
  agentSessionName: (n: string) => `agent-${n}`,
  restartAgentProcess: vi.fn(),
  capturePane: () => null,
  sendPromptToSession: vi.fn(),
  isSessionReadyForPrompt: async () => false,
}))
vi.mock('../web/main-agent.js', () => ({ MAIN_CHANNELS_SESSION: 'marveen-channels' }))
vi.mock('../web/agent-config.js', async (orig) => ({
  ...(await orig<typeof import('../web/agent-config.js')>()),
  agentDir: (n: string) => join(SANDBOX, 'agents', n),
  readAgentModel: () => MODEL,
  readAgentRemoteHost: () => null,
}))
vi.mock('../web/active-model.js', async (orig) => ({
  ...(await orig<typeof import('../web/active-model.js')>()),
  readContextTokensFromProjectDir: () => tokens,
  readActiveModelFromProjectDir: () => MODEL,
  readTranscriptMtimeFromProjectDir: () => null,
  readAutoCompactPointFromProjectDir: () => compaction,
}))

const { measurePct } = await import('../web/context-guard-runner.js')
const { decideGuard, DEFAULT_CONTEXT_GUARD, INITIAL_GUARD_STATE } = await import('../context-guard.js')

const CFG = { ...DEFAULT_CONTEXT_GUARD, enabled: true, limitTokens: null, actPct: 0.9, hardPct: 0.97 }

function declare(window: number | null): void {
  writeFileSync(join(AGENT_DIR, 'agent-config.json'), JSON.stringify({
    customProvider: 'litellm-chatgpt',
    ...(window === null ? {} : { customProviderContextTokens: window }),
  }))
}

function tick(contextTokens: number) {
  tokens = contextTokens
  const pct = measurePct(AGENT, CFG.limitTokens)!
  const decision = decideGuard(INITIAL_GUARD_STATE, {
    nowMs: 1_000_000_000, pct, running: true, paneIdle: true, paneBusy: false, paneBackgroundWork: false,
    sessionReady: true, handoffMtime: null, paneSaturated: false, dailyHandoffDue: false, periodicHandoffDue: false,
    taskCloseHandoffDue: false, contextTokens, idleMs: null, usageLimited: false, pendingResumeExpiresAtMs: null,
  }, CFG)
  return { pct, action: decision.action }
}

beforeEach(() => {
  compaction = null
  declare(920_000)
})

describe('the declared window sets the act tier', () => {
  it('827 999 tokens: below the act tier, no handoff', () => {
    const r = tick(827_999)
    expect(r.pct).toBeLessThan(0.9)
    expect(r.action).toBe('none')
  })

  it('828 000 tokens: the act tier asks for the handoff', () => {
    const r = tick(828_000)
    expect(r.pct).toBeGreaterThanOrEqual(0.9)
    expect(r.action).toBe('request-handoff')
  })

  it('892 400 tokens: the hard tier restarts', () => {
    const r = tick(892_400)
    expect(r.pct).toBeGreaterThanOrEqual(0.97)
    expect(r.action).toBe('restart')
  })

  it('180 000 tokens: no handoff with the declared window', () => {
    expect(tick(180_000).action).toBe('none')
  })

  it('180 000 tokens without the declared window: the handoff does come', () => {
    declare(null)
    const r = tick(180_000)
    expect(r.pct).toBeCloseTo(0.9)
    expect(r.action).toBe('request-handoff')
  })

  it('a measured compaction point of 887 000 caps the declared window: act tier at 798 300', () => {
    compaction = 887_000
    expect(tick(798_299).action).toBe('none')
    expect(tick(798_300).action).toBe('request-handoff')
  })
})
