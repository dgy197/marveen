// Card 2ff2428c S2a: what the v1.58.0 approval route must NOT change here. Today's request lifetimes, no use of an
// expired request, no Gromzo traffic or decision on an install without Gromzo, no run without the owner in 'ask' mode,
// and one button message per request.
import { describe, it, expect, vi, afterAll, beforeEach } from 'vitest'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const h = vi.hoisted(() => ({ gromzo: false, internal: 'ask', stateDir: '' }))
const OWNER = '1000000001'
const BOT_TOKEN = '7000000001:AAsendSECRETpartXYZ'
const sendSpy = vi.hoisted(() => vi.fn(async (..._args: unknown[]) => 4242))
const mxdSpy = vi.hoisted(() => vi.fn(async (..._args: unknown[]): Promise<Record<string, unknown>> => { throw new Error('no dash.sock in tests') }))

vi.mock('../config.js', async (orig) => ({ ...(await orig<typeof import('../config.js')>()), MAIN_AGENT_ID: 'marveen', TELEGRAM_BOT_TOKEN: '7000000001:AAsendSECRETpartXYZ', CHANNEL_PROVIDER: 'telegram' }))
// card 2ff2428c: resolveAlertOwnerChat answers { chatId }; a bare string reads as no owner and drops the buttons.
vi.mock('../owner-chat.js', async (orig) => ({ ...(await orig<typeof import('../owner-chat.js')>()), resolveOwnerChatId: () => '1000000001', resolveAlertOwnerChat: () => ({ chatId: '1000000001' }) }))
vi.mock('../channel-provider.js', async (orig) => {
  const real = await orig<typeof import('../channel-provider.js')>()
  // no import of config.js here: config.js imports this module, and the two mock factories would wait for each other
  return { ...real, channelStateDir: () => h.stateDir, readChannelToken: () => '7000000001:AAchannelSECRETpartQRS' }
})
vi.mock('../web/telegram.js', async (orig) => ({ ...(await orig<typeof import('../web/telegram.js')>()), sendTelegramMessage: sendSpy }))
vi.mock('../web/mxd-dash.js', async (orig) => ({ ...(await orig<typeof import('../web/mxd-dash.js')>()), mxdDashCall: mxdSpy }))
vi.mock('../web/main-gromzo.js', async (orig) => ({ ...(await orig<typeof import('../web/main-gromzo.js')>()), readMainGromzoToken: () => ({ ok: true, on: h.gromzo }) }))
vi.mock('../web/agent-config.js', async (orig) => ({ ...(await orig<typeof import('../web/agent-config.js')>()), listAgentNames: () => [], readAgentGromzo: () => false }))
vi.mock('../web/main-session-caller.js', () => ({ calledFromMainSession: () => true }))
vi.mock('../settings-store.js', async (orig) => {
  const real = await orig<typeof import('../settings-store.js')>()
  return { ...real, getEffectiveSettingValue: (k: string) => (k === 'INTERNAL_APPROVALS' ? h.internal : real.getEffectiveSettingValue(k)) }
})

import { PROJECT_ROOT } from '../config.js'
import { initDatabase, getDb, createApproval, getApproval, decideApproval, recordApprovalGromzoPost } from '../db.js'
import { tryHandleApprovals, ownerNotificationsSettled, computeTimeoutAt, PERMISSION_CHANGE_TIMEOUT_S, gromzoInstallDeps } from '../web/routes/approvals.js'
import { AGENT_CREATE_TIMEOUT_S } from '../web/agent-create-approval.js'
import { postApprovalToGromzo, gromzoDecisionTick } from '../web/agent-create-gromzo.js'
import { applyWithoutOwnerButton } from '../web/schedule-change-approval.js'
import { mainSessionInLogMode } from '../web/internal-approvals.js'
import type { RouteContext } from '../web/routes/types.js'

h.stateDir = join(PROJECT_ROOT, '.claude', 'channels', 'telegram')

const td = mkdtempSync(join(tmpdir(), 'v158-approvals-'))
afterAll(() => rmSync(td, { recursive: true, force: true }))
initDatabase(join(td, 'claudeclaw.db'))

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')
const nowS = () => Math.floor(Date.now() / 1000)

beforeEach(async () => {
  await ownerNotificationsSettled()
  getDb().exec('DELETE FROM approval_gromzo_posts; DELETE FROM approval_events; DELETE FROM approvals')
  h.gromzo = false
  h.internal = 'ask'
  sendSpy.mockClear()
  mxdSpy.mockClear()
})

async function post(body: Record<string, unknown>) {
  const out: { status: number; body: any } = { status: 0, body: null }
  const res: any = { writeHead(s: number) { out.status = s; return res }, end(c?: string) { if (c) out.body = JSON.parse(c) } }
  const raw = JSON.stringify(body)
  const req: any = { headers: {}, on(ev: string, cb: (c?: Buffer) => void) { if (ev === 'data') cb(Buffer.from(raw)); if (ev === 'end') cb() } }
  const url = new URL('http://localhost/api/approvals')
  expect(await tryHandleApprovals({ req, res, path: url.pathname, method: 'POST', url, auth: { kind: 'token' } } as unknown as RouteContext)).toBe(true)
  await ownerNotificationsSettled()
  return out
}

const row = (category: string, timeoutAt: number, payload = 'p') => createApproval({
  id: randomUUID(), agent_id: 'samu', category, action_description: 'x', action_payload: payload, timeout_at: timeoutAt, content_hash: sha(payload),
})

describe('request lifetimes (fork decision)', () => {
  it('agent_create lives one hour', () => {
    expect(AGENT_CREATE_TIMEOUT_S).toBe(3600)
  })

  it('permission_change takes the requester value, and 24 hours only when nothing names one', () => {
    const ms = 1_787_300_000_000
    expect(computeTimeoutAt('permission_change', 60, ms)).toBe(ms / 1000 + 60)
    expect(computeTimeoutAt('permission_change', undefined, ms)).toBe(ms / 1000 + PERMISSION_CHANGE_TIMEOUT_S)
    expect(PERMISSION_CHANGE_TIMEOUT_S).toBe(86400)
  })
})

describe('an expired request is never used', () => {
  it('cannot be approved, so there is nothing to consume', () => {
    const a = row('skill_patch', nowS() - 1)
    expect(decideApproval({ approvalId: a.id, status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: a.content_hash! }).outcome).toBe('expired')
    expect(getApproval(a.id)?.status).toBe('pending')
  })
})

describe('an install without Gromzo', () => {
  it('posts nothing, reads nothing and decides nothing from Gromzo', async () => {
    expect(gromzoInstallDeps.gromzoSource()).toBeNull()
    const a = row('skill_patch', nowS() + 3600)
    expect(await postApprovalToGromzo(a, 'hu')).toBe('unavailable')
    // a row left from an earlier binding is not read either
    recordApprovalGromzoPost(a.id, 'mxd-hash', 'spec-hash')
    expect(await gromzoDecisionTick()).toEqual([])
    const r = await post({ agent_id: 'samu', category: 'permission_change', action_description: 'y' })
    expect(r.status).toBe(201)
    expect(r.body.gromzo_card).toBeUndefined()
    expect(mxdSpy).not.toHaveBeenCalled()
    expect(getApproval(a.id)?.status).toBe('pending')
  })

  it('positive control: with Gromzo the same post and watcher do call mxd', async () => {
    h.gromzo = true
    const a = row('skill_patch', nowS() + 3600)
    await postApprovalToGromzo(a, 'hu')
    expect(mxdSpy).toHaveBeenCalled()
    mxdSpy.mockClear()
    recordApprovalGromzoPost(a.id, 'mxd-hash', 'spec-hash')
    await gromzoDecisionTick()
    expect(mxdSpy).toHaveBeenCalled()
  })
})

describe('INTERNAL_APPROVALS = ask', () => {
  const auth = { kind: 'token' } as RouteContext['auth']

  it('nothing runs without the owner button, even for the main session', () => {
    const a = row('schedule_change', nowS() + 3600)
    expect(applyWithoutOwnerButton(a, true)).toBeNull()
    expect(mainSessionInLogMode(auth, {} as never)).toBe(false)
    expect(getApproval(a.id)?.status).toBe('pending')
  })

  it('positive control: the switch is what holds it back', () => {
    h.internal = 'log'
    expect(mainSessionInLogMode(auth, {} as never)).toBe(true)
  })
})

describe('one request, one button message', () => {
  it('the upstream approval-bot post of email_send and schedule_change is not wired', () => {
    const route = readFileSync(join(process.cwd(), 'src/web/routes/approvals.ts'), 'utf-8')
    expect(route).not.toContain('postApprovalToTelegramBot')
    expect(route).not.toContain('emailSendTelegramPoster')
  })

  it('a button category sends exactly one message, with the buttons', async () => {
    const payload = 'skill patch: x'
    const r = await post({ agent_id: 'samu', category: 'skill_patch', action_description: 'y', action_payload: payload, content_hash: sha(payload) })
    expect(r.status).toBe(201)
    expect(sendSpy).toHaveBeenCalledTimes(1)
    expect(sendSpy.mock.calls[0]!.slice(0, 2)).toEqual([BOT_TOKEN, OWNER])
    expect(sendSpy.mock.calls[0]![3]).toHaveProperty('inline_keyboard')
  })

  it('the same permission_change filed again returns the open request and sends nothing more', async () => {
    const body = { agent_id: 'samu', category: 'permission_change', action_description: 'y', content_hash: sha('call') }
    const first = await post(body)
    const again = await post(body)
    expect([first.status, again.status]).toEqual([201, 200])
    expect(again.body.id).toBe(first.body.id)
    expect(sendSpy).toHaveBeenCalledTimes(1)
  })
})
