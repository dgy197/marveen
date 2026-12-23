import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { join } from 'node:path'

// 5f6677b1 N3: the generic button chain in one process, no live service. The
// approval-buttons-e2e.test.ts (345f34e2) harness, pointed at the generic
// categories: POST /api/approvals (or the server-filed memory DELETE) -> a fake
// Telegram records the button message -> the plugin block
// (src/telegram-plugin-patches/approval-callback.ts) runs on a fake grammY ctx,
// its fetch bridged straight into the route handler -> POST
// /api/approvals/:id/telegram -> the DB -> the requester's consume path
// (the memory DELETE for data_delete, POST /api/approvals/:id/consume otherwise).
// The route-level cases (every refusal reason, text content, too-long, off-list)
// live in approvals-generic-buttons-route.test.ts; this file checks that the
// plugin's real code and the dashboard's route meet.

const state = vi.hoisted(() => ({
  token: '',
  allowedChatId: '',
  stateDir: '',
  channelToken: null as string | null,
}))

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    APP_TZ: 'Europe/Budapest', // the expected texts are Budapest times (card a5756c0a)
    MAIN_AGENT_ID: 'marveen',
    get TELEGRAM_BOT_TOKEN() { return state.token },
    get ALLOWED_CHAT_ID() { return state.allowedChatId },
  }
})

vi.mock('../owner-chat.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-chat.js')>()
  // The live access.json never decides a test: no file, only the .env owner.
  const read = () => { throw new Error('ENOENT') }
  return {
    ...real,
    resolveOwnerChatId: vi.fn((_read?: unknown, configured?: string | null) => real.resolveOwnerChatId(read, configured)),
    resolveAlertOwnerChat: vi.fn((_read?: unknown, configured?: string | null) => real.resolveAlertOwnerChat(read, configured)),
  }
})

vi.mock('../channel-provider.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../channel-provider.js')>()
  return {
    ...real,
    channelStateDir: vi.fn((provider: Parameters<typeof real.channelStateDir>[0], agentDir?: string) =>
      provider === 'telegram' && !agentDir ? state.stateDir : real.channelStateDir(provider, agentDir)),
    readChannelToken: vi.fn((_provider: string, _path: string) => state.channelToken),
  }
})

// The memory DELETE reads the data_delete level: level 1 (the shipped one), so
// the server files the approval itself. No config file decides a test.
vi.mock('../web/autonomy-level.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/autonomy-level.js')>()
  return { ...real, readAutonomyLevel: () => ({ level: 1, source: 'config' }) }
})

import { PROJECT_ROOT } from '../config.js'
import { initDatabase, getDb, getApproval, saveAgentMemory, getMemoryById, isOwnerVerified } from '../db.js'
import { logger } from '../logger.js'
import { tryHandleApprovals, ownerNotificationsSettled, setOwnerNotificationSleep, approvalWindowSeconds } from '../web/routes/approvals.js'
import { tryHandleMemories } from '../web/routes/memories.js'
import { APPROVAL_CALLBACK_RE, CALLBACK_DATA_MAX_BYTES, parseCallbackData } from '../web/approval-callback-data.js'
import { genericMemoryVersion } from '../web/approval-generic-buttons.js'
import {
  marveenApprovalCallback, MARVEEN_APV_CALLBACK_RE, MARVEEN_APV_TOAST,
  type MarveenApvCtx, type MarveenApvDeps,
} from '../telegram-plugin-patches/approval-callback.js'
import type { RouteContext } from '../web/routes/types.js'

const OWNER = '1000000001'
const STRANGER = '2000000002'
const BOT_TOKEN = '7000000001:AAsendSECRETpartXYZ'
const CHANNEL_TOKEN = '7000000001:AAchannelSECRETpartQRS'
const DASHBOARD_TOKEN = 'e2e-dashboard-token-' + 'beef'.repeat(8)
const INSTALL_STATE_DIR = join(PROJECT_ROOT, '.claude', 'channels', 'telegram')

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')

const PAYMENT_PAYLOAD = JSON.stringify({ amount: '125 000 HUF', beneficiary: 'Minta Szállító Kft.', reference: 'SZ-2026-77' })
const PAYMENT_DESCRIPTION = 'Szállítói számla kifizetése'

// --- fake Telegram (the dashboard's sendMessage) -------------------------------

type TgCall = { url: string; rawBody: string; body: { chat_id: string; text: string; reply_markup?: any } }
let tgCalls: TgCall[] = []
let nextMessageId = 5000

const fakeTelegram = vi.fn(async (url: string, init: { body: string }) => {
  // saveAgentMemory fires an embedding request through the same global fetch:
  // only Telegram sends are recorded, anything else is a failed request.
  if (!String(url).includes('api.telegram.org/bot')) {
    return { ok: false, status: 503, text: async () => '', json: async () => ({}) }
  }
  const call: TgCall = { url, rawBody: init.body, body: JSON.parse(init.body) }
  tgCalls.push(call)
  const messageId = nextMessageId++
  return { ok: true, status: 200, text: async () => '', json: async () => ({ ok: true, result: { message_id: messageId } }) }
})

// --- route plumbing --------------------------------------------------------------

function fakeReq(raw: string) {
  return {
    on(event: string, cb: (chunk?: Buffer) => void) {
      if (event === 'data' && raw) cb(Buffer.from(raw))
      if (event === 'end') cb()
    },
  }
}

type Out = { status: number; raw: string; body: any }

function fakeRes(out: Out) {
  const res: any = {
    writeHead(status: number) { out.status = status; return res },
    end(chunk?: string) { if (chunk) { out.raw = chunk; out.body = JSON.parse(chunk) } },
  }
  return res
}

async function route(method: string, path: string, raw: string, auth?: RouteContext['auth']): Promise<Out> {
  const out: Out = { status: 0, raw: '', body: null }
  const url = new URL(`http://localhost:3420${path}`)
  expect(await tryHandleApprovals({ req: fakeReq(raw), res: fakeRes(out), path, method, url, auth } as unknown as RouteContext)).toBe(true)
  return out
}

// The memory DELETE as an agent sends it: without approval_id the server files
// the data_delete approval itself and answers 409.
async function deleteMemory(id: number, approvalId?: string): Promise<Out> {
  const out: Out = { status: 0, raw: '', body: null }
  const url = new URL(`http://localhost:3420/api/memories/${id}`)
  if (approvalId) url.searchParams.set('approval_id', approvalId)
  const ctx = { req: fakeReq(''), res: fakeRes(out), path: url.pathname, method: 'DELETE', url, auth: { kind: 'token', agent: 'leanscout' } }
  expect(await tryHandleMemories(ctx as unknown as RouteContext)).toBe(true)
  return out
}

// The plugin's fetch, bridged into the route handler. It checks what a real
// dashboard's auth middleware would see (URL, method, bearer) and records the
// exchange.
type Bridged = { url: string; method: string; body: any; status: number; response: any }
let bridged: Bridged[] = []

const bridgeFetch = vi.fn(async (input: unknown, init?: RequestInit) => {
  const url = String(input)
  const u = new URL(url)
  expect(u.origin).toBe('http://127.0.0.1:3420')
  expect(init?.method).toBe('POST')
  expect(u.pathname).toMatch(/^\/api\/approvals\/[0-9a-f-]{36}\/telegram$/)
  expect((init?.headers as Record<string, string>).Authorization).toBe(`Bearer ${DASHBOARD_TOKEN}`)
  expect(init?.redirect).toBe('manual')
  const raw = String(init?.body)
  const out = await route('POST', u.pathname, raw)
  bridged.push({ url, method: 'POST', body: JSON.parse(raw), status: out.status, response: out.body })
  return new Response(out.raw, { status: out.status, headers: { 'content-type': 'application/json' } })
})

function pluginDeps(allowFrom: string[] = [OWNER]): MarveenApvDeps {
  const files: Record<string, string> = {
    [`${PROJECT_ROOT}/store/.dashboard-token`]: `${DASHBOARD_TOKEN}\n`,
    [`${PROJECT_ROOT}/.env`]: 'WEB_PORT=3420\n',
  }
  return {
    stateDir: INSTALL_STATE_DIR,
    readFileSync: (p: string) => {
      const v = files[p]
      if (v === undefined) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      return v
    },
    fetch: bridgeFetch as unknown as typeof fetch,
    loadAccess: () => ({ allowFrom }),
    env: {},
    envAtLoad: {},
  }
}

// The message the owner sees: one Telegram message, its buttons, and what the
// plugin did to it.
type Shown = {
  messageId: number
  text: string
  keyboard: { inline_keyboard: { text: string; callback_data: string }[][] } | null
  answers: (string | undefined)[]
}

function pressCtx(shown: Shown, o: { fromId?: string; chatId?: string; chatType?: string } = {}): MarveenApvCtx {
  return {
    from: { id: Number(o.fromId ?? OWNER) },
    callbackQuery: {
      message: {
        message_id: shown.messageId,
        chat: { id: Number(o.chatId ?? OWNER), type: o.chatType ?? 'private' },
        text: shown.text,
      },
    },
    answerCallbackQuery: async (other?: { text?: string }) => { shown.answers.push(other?.text) },
    editMessageText: async (text: string, other?: { reply_markup?: any }) => {
      shown.text = text
      shown.keyboard = other?.reply_markup ?? null
    },
    editMessageReplyMarkup: async (other?: { reply_markup?: any }) => {
      shown.keyboard = other?.reply_markup?.inline_keyboard?.length ? other.reply_markup : null
    },
  }
}

async function press(shown: Shown, which: 'approve' | 'reject', o: Parameters<typeof pressCtx>[1] & { data?: string; allowFrom?: string[] } = {}) {
  const data = o.data ?? shown.keyboard?.inline_keyboard[0]?.[which === 'approve' ? 0 : 1]?.callback_data
  if (!data) throw new Error('no button to press')
  await marveenApprovalCallback(pressCtx(shown, o), data, pluginDeps(o.allowFrom))
  return shown.answers[shown.answers.length - 1]
}

// --- the requester side ----------------------------------------------------------

// The button message the last notification put on the fake Telegram, as the
// owner sees it.
async function shownFor(id: string): Promise<{ id: string; shown: Shown; call: TgCall }> {
  await ownerNotificationsSettled()
  const call = tgCalls[tgCalls.length - 1]!
  expect(call.body.chat_id).toBe(OWNER)
  expect(call.body.reply_markup).toBeTruthy()
  const row = getApproval(id)!
  expect(row.telegram_message_id).toBeGreaterThan(0)
  const shown: Shown = { messageId: row.telegram_message_id!, text: call.body.text, keyboard: call.body.reply_markup, answers: [] }
  return { id, shown, call }
}

// A bound generic request, as the agent's POST /api/approvals files it.
async function requestGeneric(category: string, description: string, payload: string) {
  const created = await route('POST', '/api/approvals', JSON.stringify({
    agent_id: 'marveen', category, action_description: description, action_payload: payload,
    content_hash: sha(payload), timeout_seconds: 3600,
  }))
  expect(created.status).toBe(201)
  return { ...(await shownFor(created.body.id as string)), contentHash: sha(payload) }
}

// A server-filed data_delete: the agent's memory DELETE answers 409 and files it.
async function requestMemoryDelete(content: string) {
  const { id: memoryId } = saveAgentMemory('leanscout', content, 'hot')
  const filed = await deleteMemory(memoryId)
  expect(filed.status).toBe(409)
  expect(filed.body.error).toBe('approval_required')
  return { memoryId, ...(await shownFor(filed.body.approval_id as string)) }
}

const genericRow = (id: string) =>
  getDb().prepare('SELECT approve_bind IS NOT NULL AS a, reject_bind IS NOT NULL AS r, bind_hash IS NOT NULL AS h FROM approval_generic_buttons WHERE approval_id = ?').get(id)
const BOUND = { a: 1, r: 1, h: 1 }
const SPENT = { a: 0, r: 0, h: 1 }
const legacyNonceColumns = (id: string) =>
  getDb().prepare('SELECT callback_nonce_hash_approve AS a, callback_nonce_hash_reject AS r FROM approvals WHERE id = ?').get(id)

const nonceOf = (shown: Shown, which: 'approve' | 'reject') =>
  parseCallbackData(shown.keyboard!.inline_keyboard[0]![which === 'approve' ? 0 : 1]!.callback_data)!.nonce
const idPartOf = (id: string) => id.replace(/-/g, '')

let logged: unknown[][] = []

beforeEach(() => {
  initDatabase(':memory:')
  state.token = BOT_TOKEN
  state.allowedChatId = OWNER
  state.stateDir = INSTALL_STATE_DIR
  state.channelToken = CHANNEL_TOKEN
  tgCalls = []
  bridged = []
  nextMessageId = 5000
  fakeTelegram.mockClear()
  bridgeFetch.mockClear()
  vi.stubGlobal('fetch', fakeTelegram)
  setOwnerNotificationSleep(async () => {})
  logged = []
  for (const level of ['info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(logger, level).mockImplementation(((...args: unknown[]) => { logged.push([level, ...args]) }) as never)
  }
})

afterEach(async () => {
  await ownerNotificationsSettled()
  // Both nonces of every button message stay out of the logs, the message
  // text and every API answer.
  const logs = JSON.stringify(logged)
  for (const c of tgCalls.filter(t => t.body.reply_markup)) {
    for (const button of c.body.reply_markup.inline_keyboard[0]) {
      const nonce = parseCallbackData(button.callback_data)!.nonce
      expect(logs).not.toContain(nonce)
      expect(logs).not.toContain(sha(nonce))
      expect(c.body.text).not.toContain(nonce)
      for (const b of bridged) {
        expect(JSON.stringify(b.response)).not.toContain(nonce)
        expect(JSON.stringify(b.response)).not.toContain(sha(nonce))
      }
    }
  }
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('generic approval buttons end to end (card 5f6677b1, N3)', () => {
  it('1. server-filed data_delete: approve through the plugin, the memory DELETE runs once and never again', async () => {
    const content = 'Elavult jegyzet a régi deploy-folyamatról'
    const { memoryId, id, shown, call } = await requestMemoryDelete(content)

    // The message is worded from the live memory row, and the callback_data passes the plugin regex.
    expect(call.body.text).toContain(`#${memoryId}`)
    expect(call.body.text).toContain(`┊ ${content}`)
    expect(call.body.text).toContain(genericMemoryVersion(content))
    expect(call.body.text).not.toContain(getApproval(id)!.action_description)
    expect(call.body.text.length + 300).toBeLessThanOrEqual(4096)
    const [approve, reject] = shown.keyboard!.inline_keyboard[0]!
    for (const b of [approve!, reject!]) {
      expect(Buffer.byteLength(b.callback_data, 'utf8')).toBeLessThanOrEqual(CALLBACK_DATA_MAX_BYTES)
      expect(MARVEEN_APV_CALLBACK_RE.test(b.callback_data)).toBe(true)
      expect(APPROVAL_CALLBACK_RE.test(b.callback_data)).toBe(true)
      expect(parseCallbackData(b.callback_data)!.approvalId).toBe(id)
    }
    expect(nonceOf(shown, 'approve')).not.toBe(nonceOf(shown, 'reject'))
    expect(genericRow(id)).toEqual(BOUND)
    expect(legacyNonceColumns(id)).toEqual({ a: null, r: null })

    expect(await press(shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    expect(bridged).toHaveLength(1)
    expect(bridged[0]!.status).toBe(200)
    expect(bridged[0]!.url).toBe(`http://127.0.0.1:3420/api/approvals/${id}/telegram`)
    expect(bridged[0]!.body).toMatchObject({
      status: 'approved', resolved_by: `owner:telegram:${OWNER}`, telegram_message_id: shown.messageId,
      telegram_chat_id: OWNER, telegram_chat_type: 'private', callback_protocol: 1,
    })
    expect(shown.keyboard).toBeNull()
    // The generic outcome line, not the letter's: the delete window in minutes, no "levél".
    const minutes = approvalWindowSeconds() / 60
    expect(shown.text).toMatch(/\n\n✅ Jóváhagyva: .+ \(Budapest\)\./)
    expect(shown.text).toContain(`A törlés ${minutes} percen belül, egyszer futhat le.`)
    expect(shown.text.slice(call.body.text.length)).not.toMatch(/levél/i)

    const row = getApproval(id)!
    expect(row.status).toBe('approved')
    expect(row.resolved_by).toBe(`owner:telegram:${OWNER}`)
    expect(genericRow(id)).toEqual(SPENT)
    expect(isOwnerVerified(id)).toBe(false)

    // The requester's DELETE with the approval removes the memory, once.
    const del = await deleteMemory(memoryId, id)
    expect(del.status).toBe(200)
    expect(getMemoryById(memoryId)).toBeUndefined()
    expect(getApproval(id)!.consumed_by).toBe('memory-delete')
    expect(getApproval(id)!.consumed_at).not.toBeNull()
    // The same call again finds no memory; the spent approval deletes no other one.
    expect((await deleteMemory(memoryId, id)).status).toBe(404)
    const { id: other } = saveAgentMemory('leanscout', 'Maradjon', 'hot')
    const reuse = await deleteMemory(other, id)
    expect(reuse.status).toBe(409)
    expect(getMemoryById(other)).toBeDefined()
  })

  it('2. server-filed data_delete: reject through the plugin, and the DELETE cannot consume it', async () => {
    const { memoryId, id, shown } = await requestMemoryDelete('Ez az emlék megmarad, mert elutasítjuk a törlést')
    expect(await press(shown, 'reject')).toBe(MARVEEN_APV_TOAST.rejected)
    expect(bridged[0]!.body.status).toBe('rejected')
    expect(bridged[0]!.status).toBe(200)
    expect(shown.keyboard).toBeNull()
    expect(shown.text).toMatch(/\n\n❌ Elutasítva: .+ \(Budapest\)\.$/)

    const row = getApproval(id)!
    expect(row.status).toBe('rejected')
    expect(row.resolved_by).toBe(`owner:telegram:${OWNER}`)
    expect(genericRow(id)).toEqual(SPENT)

    const del = await deleteMemory(memoryId, id)
    expect(del.status).toBe(409)
    expect(del.body).toMatchObject({ error: 'approval_not_usable', reason: 'not_approved' })
    expect(getMemoryById(memoryId)).toBeDefined()
    expect(getApproval(id)!.consumed_at).toBeNull()
    // The approve button of the same message is dead now (already_resolved, not a decision).
    const stale: Shown = { ...shown, keyboard: tgCalls[0]!.body.reply_markup, answers: [] }
    expect(await press(stale, 'approve')).toBe(MARVEEN_APV_TOAST.alreadyResolved)
    expect(getApproval(id)!.status).toBe('rejected')
  })

  it('3. payment with a content_hash: the text shows description AND payload fields; approve; the generic consume is 200 once, then 409', async () => {
    const { id, shown, call, contentHash } = await requestGeneric('payment', PAYMENT_DESCRIPTION, PAYMENT_PAYLOAD)
    expect(call.body.text).toContain(`┊ ${PAYMENT_DESCRIPTION}`)
    expect(call.body.text).toContain('125 000 HUF')
    expect(call.body.text).toContain('Minta Szállító Kft.')
    expect(call.body.text).toContain('SZ-2026-77')
    expect(call.body.text).toContain(contentHash)
    expect(genericRow(id)).toEqual(BOUND)

    expect(await press(shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    expect(bridged[0]!.status).toBe(200)
    expect(shown.keyboard).toBeNull()
    expect(shown.text).toMatch(/\n\n✅ Jóváhagyva: .+ \(Budapest\)\. A kérő egyszer használhatja fel\.$/)
    expect(getApproval(id)).toMatchObject({ status: 'approved', resolved_by: `owner:telegram:${OWNER}` })
    expect(genericRow(id)).toEqual(SPENT)
    expect(isOwnerVerified(id)).toBe(false)

    // A different hash or category does not consume it; the right pair does, once.
    // Card a7369207: a payment row is spent only by a per-agent token naming itself as the consumer.
    const consume = { category: 'payment', content_hash: contentHash, consumer: 'marveen' }
    const tool: RouteContext['auth'] = { kind: 'token', agent: 'marveen', tokenAgent: 'marveen' }
    expect((await route('POST', `/api/approvals/${id}/consume`, JSON.stringify({ ...consume, content_hash: sha('mas') }), tool)).status).toBe(409)
    expect((await route('POST', `/api/approvals/${id}/consume`, JSON.stringify({ ...consume, category: 'skill_patch' }), tool)).status).toBe(409)
    expect((await route('POST', `/api/approvals/${id}/consume`, JSON.stringify(consume))).status).toBe(403)
    expect(getApproval(id)!.consumed_at).toBeNull()
    expect((await route('POST', `/api/approvals/${id}/consume`, JSON.stringify(consume), tool)).status).toBe(200)
    const second = await route('POST', `/api/approvals/${id}/consume`, JSON.stringify(consume), tool)
    expect(second.status).toBe(409)
    expect(second.body.ok).toBe(false)
    expect(getApproval(id)!.consumed_by).toBe('marveen')
  })

  it('4. skill_patch with a content_hash: approve, then a stale second press is already_resolved (the plugin\'s settle branch)', async () => {
    const payload = '{"skill":"x","patch":"y"}'
    const { id, shown } = await requestGeneric('skill_patch', 'Skill javítása: x', payload)
    const original = { ...shown, keyboard: shown.keyboard, answers: [] as (string | undefined)[] }
    expect(await press(shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    expect(shown.text).toMatch(/\n\n✅ Jóváhagyva: /)

    // A stale client still shows the buttons: the same button, then the other one.
    for (const which of ['approve', 'reject'] as const) {
      const stale: Shown = { ...original, answers: [] }
      expect(await press(stale, which)).toBe(MARVEEN_APV_TOAST.alreadyResolved)
      expect(stale.keyboard).toBeNull()
      expect(stale.text).toContain('Jóváhagyva')
      expect(stale.text).toContain('A kérő egyszer használhatja fel.')
    }
    expect(bridged.map(b => b.status)).toEqual([200, 409, 409])
    expect(bridged[1]!.response).toMatchObject({ ok: false, reason: 'already_resolved', status: 'approved' })
    expect(bridged[2]!.response).toMatchObject({ ok: false, reason: 'already_resolved', status: 'approved' })
    expect(getApproval(id)).toMatchObject({ status: 'approved', resolved_by: `owner:telegram:${OWNER}` })
    expect(genericRow(id)).toEqual(SPENT)
  })

  it('5. a press from a foreign chat on a payment button: forbidden toast, the buttons stay, the row is pending', async () => {
    const { id, shown } = await requestGeneric('payment', PAYMENT_DESCRIPTION, PAYMENT_PAYLOAD)
    const keyboardBefore = shown.keyboard
    const textBefore = shown.text

    // A stranger is not on the plugin's allowlist; a group and the owner's id from a foreign chat fail the plugin's own chat rule.
    expect(await press(shown, 'approve', { fromId: STRANGER, chatId: STRANGER })).toBe(MARVEEN_APV_TOAST.forbidden)
    expect(await press(shown, 'approve', { chatType: 'group', chatId: '-100123' })).toBe(MARVEEN_APV_TOAST.forbidden)
    expect(await press(shown, 'approve', { chatId: STRANGER })).toBe(MARVEEN_APV_TOAST.forbidden)
    expect(bridged).toHaveLength(0)

    // Even an allowlisted stranger fails on the server's owner rule.
    expect(await press(shown, 'approve', { fromId: STRANGER, chatId: STRANGER, allowFrom: [OWNER, STRANGER] }))
      .toBe(MARVEEN_APV_TOAST.forbidden)
    expect(bridged).toHaveLength(1)
    expect(bridged[0]!.status).toBe(403)
    expect(bridged[0]!.response).toEqual({ ok: false, reason: 'not_owner' })

    expect(shown.keyboard).toBe(keyboardBefore)
    expect(shown.text).toBe(textBefore)
    expect(getApproval(id)).toMatchObject({ status: 'pending', resolved_by: null })
    expect(genericRow(id)).toEqual(BOUND)
    // The owner's own press still decides it.
    expect(await press(shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    expect(getApproval(id)!.status).toBe('approved')
  })

  it('6. the payment button\'s nonce replayed on a skill_patch row (and back): rejected, both rows unchanged', async () => {
    const pay = await requestGeneric('payment', PAYMENT_DESCRIPTION, PAYMENT_PAYLOAD)
    const skill = await requestGeneric('skill_patch', 'Skill javítása: x', '{"skill":"x","patch":"y"}')
    expect(pay.shown.messageId).not.toBe(skill.shown.messageId)

    // The payment's approve nonce under the skill_patch id and message, and the
    // skill_patch's reject nonce under the payment id and message.
    const onSkill = `apv:a:${idPartOf(skill.id)}:${nonceOf(pay.shown, 'approve')}`
    const onPay = `apv:r:${idPartOf(pay.id)}:${nonceOf(skill.shown, 'reject')}`
    const skillKeyboard = skill.shown.keyboard
    const payKeyboard = pay.shown.keyboard
    expect(await press(skill.shown, 'approve', { data: onSkill })).toBe(MARVEEN_APV_TOAST.invalid)
    expect(await press(pay.shown, 'reject', { data: onPay })).toBe(MARVEEN_APV_TOAST.invalid)
    expect(bridged.map(b => [b.status, b.response])).toEqual([
      [403, { ok: false, reason: 'bad_nonce' }],
      [403, { ok: false, reason: 'bad_nonce' }],
    ])
    expect(skill.shown.keyboard).toBe(skillKeyboard)
    expect(pay.shown.keyboard).toBe(payKeyboard)
    for (const r of [pay, skill]) {
      expect(getApproval(r.id)).toMatchObject({ status: 'pending', resolved_by: null })
      expect(genericRow(r.id)).toEqual(BOUND)
    }

    // Each row's own buttons still work, and decide only their own row.
    expect(await press(skill.shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    expect(getApproval(skill.id)!.status).toBe('approved')
    expect(getApproval(pay.id)!.status).toBe('pending')
    expect(genericRow(pay.id)).toEqual(BOUND)
    expect(await press(pay.shown, 'reject')).toBe(MARVEEN_APV_TOAST.rejected)
    expect(getApproval(pay.id)!.status).toBe('rejected')
    expect(getApproval(skill.id)!.status).toBe('approved')
  })
})
