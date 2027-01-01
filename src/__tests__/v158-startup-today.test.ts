// Card 2ff2428c S6: with nothing switched on, the v1.58.0 code starts and runs as the fork did before it.
//
// Each block turns red on one change:
//   group rotation  the wiring stops passing the switch, the switch reads anything but 'on' as on, or the per-agent
//                   path gets the group's sign-in filter or fleet-plan reservation back while off
//   model notices   a failed settings read counts as on again, or the switched-off notice starts its timer
//   web.ts          the dropped writers are wired, or the Gromzo command loop starts without the Gromzo channel
//   daily log       appendDailyLog rewrites the heading (stampDailyLogHeading wired in)
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const h = vi.hoisted(() => ({
  settings: {} as Record<string, string | Error>,
  agents: {} as Record<string, string>,
  answers: {} as Record<string, unknown>,
  refusesToken: false,
}))

vi.mock('../settings-store.js', async (orig) => {
  const real = await orig<typeof import('../settings-store.js')>()
  const { SETTINGS_REGISTRY } = await import('../config-registry.js')
  return {
    ...real,
    getEffectiveSettingValue: (key: string) => {
      if (key !== 'PLAN_GROUP_ROTATION' && key !== 'MODEL_UPGRADE_NOTIFY') return real.getEffectiveSettingValue(key)
      const v = h.settings[key]
      if (v instanceof Error) throw v
      return v ?? SETTINGS_REGISTRY.find((e) => e.key === key)!.default
    },
  }
})
vi.mock('../web/agent-config.js', async (orig) => ({
  ...(await orig<typeof import('../web/agent-config.js')>()),
  listAllAgentNames: () => Object.keys(h.agents),
  readAgentClaudePlan: (name: string) => h.agents[name] ?? null,
  agentConfigUnreadable: () => false,
  readAgentRemoteHost: () => null,
  readAgentLatestRecord: () => ({ model: 'claude-sonnet-5-5', switchedFrom: 'claude-sonnet-4-6' }),
  readAgentDisplayName: (name: string) => name,
  clearAgentLatestSwitch: () => {},
}))
vi.mock('../web/agent-process.js', async (orig) => ({
  ...(await orig<typeof import('../web/agent-process.js')>()),
  isAgentRunning: () => true,
  planTokenPreflight: () => (h.refusesToken ? { kind: 'refuse', reason: 'plan-token-conflicts-with-oauthTokenFile' } : { kind: 'none' }),
}))
vi.mock('../web/vault.js', async (orig) => ({
  ...(await orig<typeof import('../web/vault.js')>()),
  getSecret: (id: string) => id,
}))
vi.mock('../claude-plan-usage-probe.js', async (orig) => ({
  ...(await orig<typeof import('../claude-plan-usage-probe.js')>()),
  probePlanUsage: async (token: string) => h.answers[token.slice(2)],
}))

const { runSubAgentStage } = await import('../web/claude-plan-subagent-wiring.js')
const { runModelUpgradeNotice, scheduleModelUpgradeNotice } = await import('../web/model-upgrade-notify.js')
const { notifyLatestModelSwitch } = await import('../web/latest-model-notify.js')
const { appendDailyLog, getDailyLog, getDb, initDatabase } = await import('../db.js')

beforeEach(() => {
  h.settings = {}
  h.agents = {}
  h.answers = {}
  h.refusesToken = false
})
afterEach(() => { vi.useRealTimers() })

const NOW = Date.UTC(2026, 11, 23, 9, 0, 0)
const plan = (id: string) => ({ id, label: `L-${id}`, tokenSecretId: `S-${id}`, planType: 'team' as const, channelsAllowed: true })
const week = (pct: number) => ({
  ok: true, httpStatus: 200,
  usage: {
    fiveHour: null,
    sevenDay: { usedPercent: pct, resetsAt: Math.floor(NOW / 1000) + 3 * 86_400, status: pct >= 100 ? 'rejected' : 'allowed' },
    overallStatus: 'allowed', representativeClaim: null,
  },
})

describe('group rotation stays off unless the switch is exactly on', () => {
  // A spent window switches at once, so no pane is sampled. The fleet token sits on the best plan.
  const stage = () => {
    h.agents = { s1: 'a', s2: 'a' }
    h.answers = { a: week(100), b: week(10), c: week(50) }
    const fleet = { fleetPlanId: 'b', rotatedAt: NOW, outcome: 'rotated' as const, line: '', restarted: [], failed: [], notRunning: [] }
    return runSubAgentStage(['a', 'b', 'c'].map(plan), { activePlanByAgent: {}, plans: {}, fleet }, NOW, null)
  }
  const kinds = (lines: string[]) => lines.map((l) => `${l.split(' ')[0]} ${/target=(\S+)/.exec(l)?.[1]}`)

  it.each([
    ['off', 'off'],
    ['missing', undefined],
    ['unreadable', new Error('unreadable')],
    ['not a plain on', 'ON'],
  ] as Array<[string, string | Error | undefined]>)('%s: each agent switches on its own, as before', async (_label, value) => {
    if (value !== undefined) h.settings.PLAN_GROUP_ROTATION = value
    h.refusesToken = true // the per-agent rule did not ask how an agent signs in
    const r = await stage()
    expect(kinds(r.lines)).toEqual(['SUBAGENT_ROTATE b', 'SUBAGENT_ROTATE c'])
    expect(r.state.groups).toBeUndefined()
    expect(r.mainHandled).toBe(false)
    expect(r.groupTargets.size).toBe(0)
  })

  it('on: the agents of one plan switch together', async () => {
    h.settings.PLAN_GROUP_ROTATION = 'on'
    const r = await stage()
    expect(kinds(r.lines)).toEqual(['GROUP_ROTATE c'])
  })
})

describe('the model notices stay silent when the switch cannot be read', () => {
  beforeEach(() => { h.settings.MODEL_UPGRADE_NOTIFY = new Error('unreadable') })

  it('upgrade notice: nothing is sent', async () => {
    const notify = vi.fn(async () => true)
    const dir = mkdtempSync(join(tmpdir(), 'v158-startup-'))
    try {
      const agents = () => [{ name: 'a', model: 'claude-sonnet-4-6', newer: { id: 'claude-sonnet-5-5', label: 'Sonnet 5.5', cliTooOld: false } }]
      expect(await runModelUpgradeNotice({ agents, notify, path: join(dir, 'told.json'), lang: 'hu' })).toBe('disabled')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
    expect(notify).not.toHaveBeenCalled()
  })

  it('latest-model switch: nothing is sent', async () => {
    const notify = vi.fn(async () => true)
    expect(await notifyLatestModelSwitch('a', { notify, lang: 'hu' })).toBe('disabled')
    expect(notify).not.toHaveBeenCalled()
  })

  it.each([['switched off', '0', 0], ['switched on', '1', 1]] as Array<[string, string, number]>)('the start-up timer, %s', (_l, value, timers) => {
    h.settings.MODEL_UPGRADE_NOTIFY = value
    vi.useFakeTimers()
    scheduleModelUpgradeNotice()
    expect(vi.getTimerCount()).toBe(timers)
  })
})

describe('web.ts starts nothing new on its own', () => {
  const web = readFileSync(new URL('../web.ts', import.meta.url), 'utf-8').replace(/^\s*\/\/.*$/gm, '')

  it('the dropped CLAUDE.md writers are not wired', () => {
    expect(web).not.toMatch(/\bensureSoulSection\b/)
    expect(web).not.toMatch(/\bensureOwnerAlertRuleSection\b/)
    expect(web).not.toMatch(/owner-alert-rule-section/)
  })

  it('the Gromzo command loop needs the Gromzo channel', () => {
    expect(web.match(/startLiveGromzoCommands\(\)/g)).toHaveLength(1)
    expect(web).toMatch(/!servicesOff && \(CHANNEL_PROVIDER === 'gromzo' \|\| readExtraChannelPluginIds\(\)\.includes\(GROMZO_PLUGIN_ID\)\)\n\s+\? startLiveGromzoCommands\(\)\n\s+: undefined/)
  })
})

describe('a daily-log entry is stored as the agent wrote it', () => {
  it('keeps the heading, in the log row and in its memory mirror', () => {
    initDatabase(':memory:')
    const text = '## 07:3x -- Topic'
    const { memoryId, date } = appendDailyLog('geri', text, { mirror: true })
    expect(getDailyLog('geri', date).map((r) => r.content)).toEqual([text])
    const row = getDb().prepare('SELECT content FROM memories WHERE id = ?').get(memoryId) as { content: string }
    expect(row.content.endsWith(`] ${text}`)).toBe(true)
  })
})
