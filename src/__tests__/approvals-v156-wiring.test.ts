// Card ff8723f2 (A7), the v1.56.0 wiring of routes/approvals.ts on the fork's side: the Telegram approval bot (3eb52c5a),
// the schedule_change route (3ef2bcba) and the voice_action route (0b7b33d1).
//  - APPROVAL_TELEGRAM_BOT is off by default: the poller is not started, nothing calls Telegram.
//  - One request, one button message: the upstream email_send post with the separate bot is NOT wired (the fork's bound
//    button on the main bot is the one); only agent_create goes to the approval bot, and the fork gives it no button.
//  - schedule_change and voice_action are decided by the owner only: no generic button, no delegated approver, no
//    approval-bot post row (so decideApprovalFromTelegram, which is not category-limited, finds nothing to decide), and
//    the two filing routes only ever create PENDING rows.
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { initDatabase, createApproval, getApproval, decideApprovalFromTelegram } from '../db.js'
import { isGenericButtonCategory } from '../web/approval-generic-buttons.js'
import { isOwnerOnlyCategory, DELEGABLE_APPROVAL_CATEGORIES } from '../web/approver-access.js'

const pollerStarts: unknown[] = []
vi.mock('../web/approval-telegram-bot.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/approval-telegram-bot.js')>()
  return { ...real, startTelegramApprovalPoller: (deps: unknown) => { pollerStarts.push(deps) } }
})

const approvalsRoute = await import('../web/routes/approvals.js')
const bot = await import('../web/approval-telegram-bot.js')

const SRC = join(__dirname, '..')
const approvalsSource = readFileSync(join(SRC, 'web', 'routes', 'approvals.ts'), 'utf-8')

beforeEach(() => { initDatabase(':memory:'); pollerStarts.length = 0 })

describe('the approval bot poller is off unless APPROVAL_TELEGRAM_BOT is exactly on', () => {
  const withSetting = (fn: (key: string) => string, run: () => void) => {
    const keep = approvalsRoute.telegramApprovalDeps.setting
    approvalsRoute.telegramApprovalDeps.setting = fn
    try { run() } finally { approvalsRoute.telegramApprovalDeps.setting = keep }
  }
  it.each(['', 'off', 'OFF', 'yes', '1', 'true', 'onn', ' of f '])('setting %j: the poller is not started', (val) => {
    withSetting((k) => (k === 'APPROVAL_TELEGRAM_BOT' ? val : ''), () => approvalsRoute.startApprovalTelegramPoller())
    expect(pollerStarts).toHaveLength(0)
  })
  it('a throwing setting read: not started (fail-closed)', () => {
    withSetting(() => { throw new Error('settings store down') }, () => approvalsRoute.startApprovalTelegramPoller())
    expect(pollerStarts).toHaveLength(0)
  })
  it('the real default of the setting is off, and with it the poller is not started', () => {
    approvalsRoute.startApprovalTelegramPoller()
    expect(pollerStarts).toHaveLength(0)
  })
  it('on (any case, padded): started once with the route deps', () => {
    withSetting((k) => (k === 'APPROVAL_TELEGRAM_BOT' ? ' On ' : ''), () => approvalsRoute.startApprovalTelegramPoller())
    expect(pollerStarts).toEqual([approvalsRoute.telegramApprovalDeps])
  })
})

describe('only agent_create is posted with the approval bot; nothing else makes a post row', () => {
  const apiCalls: string[] = []
  const deps = (): import('../web/approval-telegram-bot.js').TelegramApprovalDeps => ({
    setting: (k) => (k === 'APPROVAL_TELEGRAM_BOT' ? 'on' : k === 'APPROVAL_TELEGRAM_OWNER_ID' ? '12345' : ''),
    token: () => '111111:approval-bot-token-for-the-test',
    mainToken: () => null,
    agentTokens: () => [],
    alert: () => {},
    api: async (_token, method) => { apiCalls.push(method); throw new Error('the network must not be reached') },
  })
  let n = 0
  const request = (category: string) => createApproval({
    id: `v156-${n++}`, agent_id: 'samu', category, action_description: 'x', action_payload: null,
    timeout_at: Math.floor(Date.now() / 1000) + 3600, content_hash: 'b'.repeat(64),
  })
  beforeEach(() => { apiCalls.length = 0 })

  // Fork decision (card 2ff2428c): the v1.58.0 module can word a schedule_change (SCHEDBOT1220), the route does not
  // wire that post. A request without its stored spec is not posted by the module either.
  it('schedule_change: no post, no Telegram call, even with the switch on', async () => {
    const a = request('schedule_change')
    expect(await bot.postAgentCreateToTelegramBot(a, 'hu', deps())).toBe('not_agent_create')
    expect(await bot.postApprovalToTelegramBot(a, 'hu', deps())).toBe('not_verifiable')
    expect(apiCalls).toEqual([])
    expect(approvalsSource).not.toContain('postApprovalToTelegramBot')
  })

  it.each(['voice_action', 'second_review', 'payment', 'some_new_category'])('%s: no post, no Telegram call, even with the switch on', async (category) => {
    const a = request(category)
    expect(await bot.postAgentCreateToTelegramBot(a, 'hu', deps())).toBe('not_agent_create')
    expect(await bot.postApprovalToTelegramBot(a, 'hu', deps())).toBe('not_supported')
    expect(apiCalls).toEqual([])
  })

  it('a click path with no post row decides nothing: decideApprovalFromTelegram on a schedule_change / voice_action stays pending', () => {
    for (const category of ['schedule_change', 'voice_action']) {
      for (const status of ['approved', 'rejected'] as const) {
        const a = request(category)
        const d = decideApprovalFromTelegram({ approvalId: a.id, status, updateId: 900 + n, ownerUserId: '12345' })
        expect(d.outcome).toBe('post_already_used')
        expect(getApproval(a.id)?.status).toBe('pending')
      }
    }
  })

  it('the route does not post an email_send request with the approval bot (one button message per request)', () => {
    // the upstream seam and its call are gone; the only approval-bot post left is agent_create's
    expect(approvalsSource).not.toContain('emailSendTelegramPoster')
    expect(approvalsSource).not.toMatch(/postApprovalToTelegramBot\(/)
    expect((approvalsSource.match(/postAgentCreateToTelegramBot\(/g) ?? []).length).toBe(1)
  })

  it('decideApprovalFromTelegram is called from the approval bot module only, and so is the post row writer', () => {
    const files: string[] = []
    const walk = (dir: string) => {
      for (const f of readdirSync(dir)) {
        const p = join(dir, f)
        if (statSync(p).isDirectory()) { if (f !== '__tests__') walk(p) } else if (p.endsWith('.ts')) files.push(p)
      }
    }
    walk(SRC)
    const callers = (name: string) => files
      .filter((p) => !p.endsWith(join('src', 'db.ts')) && new RegExp(`\\b${name}\\(`).test(readFileSync(p, 'utf-8')))
      .map((p) => p.slice(SRC.length + 1))
    expect(callers('decideApprovalFromTelegram')).toEqual([join('web', 'approval-telegram-bot.ts')])
    expect(callers('recordApprovalTelegramPost')).toEqual([join('web', 'approval-telegram-bot.ts')])
  })
})

describe('schedule_change and voice_action are the owner\'s alone on every other way to decide', () => {
  it.each(['schedule_change', 'voice_action'])('%s: no generic button, no delegated approver', (category) => {
    expect(isGenericButtonCategory(category)).toBe(false)
    expect(isOwnerOnlyCategory(category)).toBe(true)
    expect(DELEGABLE_APPROVAL_CATEGORIES).not.toContain(category)
  })
  it('an unknown or made-up category gets neither (deny until the owner allows it in code)', () => {
    for (const category of ['new_thing_from_upstream', 'SCHEDULE_CHANGE', 'voice_action ', '']) {
      expect(isGenericButtonCategory(category)).toBe(false)
      expect(isOwnerOnlyCategory(category)).toBe(true)
    }
  })
  it('POST /api/approvals reserves both categories for the server, like second_review', () => {
    // card 2ff2428c: the reserved names are one map now, the refusal one 403 branch
    for (const entry of ["['second_review', 'POST /api/review-action']", "[SCHEDULE_CHANGE_CATEGORY, 'POST /api/schedule-proposals']", "[VOICE_ACTION_CATEGORY, 'POST /api/voice-actions']"]) {
      expect(approvalsSource).toContain(entry)
    }
    expect(approvalsSource).toMatch(/const ownPath = OWN_FILING_PATH\.get\(category\.trim\(\)\)\s+if \(ownPath\) \{\s+json\(res, \{ error: `category [^\n]+ is reserved for the server; [^\n]+ \}, 403\)\s+return true/)
  })
  it('the approve branch needs the owner session and the shown hash for both (the owner gate runs first)', () => {
    const ownerGate = approvalsSource.indexOf("if (status === 'approved' && !mayActAsOwner(ctx.auth, req))")
    const hashBranch = approvalsSource.indexOf('target?.category === AGENT_CREATE_CATEGORY || target?.category === SCHEDULE_CHANGE_CATEGORY || target?.category === VOICE_ACTION_CATEGORY')
    expect(ownerGate).toBeGreaterThan(0)
    expect(hashBranch).toBeGreaterThan(ownerGate)
  })
})

describe('the two filing routes open a pending row and execute nothing', () => {
  const start = approvalsSource.indexOf("if (path === '/api/schedule-proposals' && method === 'POST')")
  const end = approvalsSource.indexOf('// POST /api/approvals -- create new approval request')
  const block = approvalsSource.slice(start, end)
  it('both blocks are found and sit before the generic POST /api/approvals', () => {
    expect(start).toBeGreaterThan(0)
    expect(end).toBeGreaterThan(start)
    expect(block).toContain("path === '/api/voice-actions'")
  })
  it('they only file and notify: no decision, no consume, no consumer, no row creation of their own', () => {
    expect(block).toMatch(/fileScheduleChange\(/)
    expect(block).toMatch(/fileVoiceAction\(/)
    for (const forbidden of [/decideApproval\(/, /resolveApproval\(/, /consumeApproval\(/, /consumeCategoryApproval\(/, /createApproval\(/, /runApprovalConsumer\(/, /consumeVoiceAction\(/, /applyScheduleUpdate\(/]) {
      expect(block, String(forbidden)).not.toMatch(forbidden)
    }
  })
})
