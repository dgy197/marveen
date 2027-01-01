import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { join } from 'node:path'

// 5f6677b1 N2: the generic Telegram buttons wired into the approvals route. The
// owner notification of a bound GENERIC_BUTTON_CATEGORIES request (with a
// content_hash; a data_delete only when the server filed it for a memory)
// carries the two buttons, and the press endpoint decides it through the
// generic binds; everything else keeps today's plain path and today's refusals.
// No network: fetch is stubbed, the DB is in memory, and the owner/channel
// inputs are controlled below (the harness of approvals-telegram-notify.test.ts).

const state = vi.hoisted(() => ({
  token: '',
  allowedChatId: '',
  accessJson: null as string | null,
  ownerChatOverride: null as string | null,
  stateDir: '',
  channelToken: null as string | null,
  level: 1 as 1 | 2 | 3,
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
  // The live access.json must never decide a test: the read is replaced, the rules are the real ones.
  const read = () => {
    if (state.accessJson == null) throw new Error('ENOENT')
    return state.accessJson
  }
  return {
    ...real,
    resolveOwnerChatId: vi.fn((_read?: unknown, configured?: string | null) =>
      state.ownerChatOverride ?? real.resolveOwnerChatId(read, configured)),
    resolveAlertOwnerChat: vi.fn((_read?: unknown, configured?: string | null) =>
      real.resolveAlertOwnerChat(read, configured)),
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

// The memory DELETE reads the data_delete level; no config file decides a test.
vi.mock('../web/autonomy-level.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/autonomy-level.js')>()
  return { ...real, readAutonomyLevel: () => ({ level: state.level, source: 'config' }) }
})

// Every nonce the notifier mints is recorded, so the leak check covers every path.
const issuedNonces = vi.hoisted(() => [] as string[])

vi.mock('../web/approval-callback-data.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/approval-callback-data.js')>()
  return {
    ...real,
    newCallbackNonce: vi.fn(() => {
      const n = real.newCallbackNonce()
      issuedNonces.push(n)
      return n
    }),
  }
})

import { PROJECT_ROOT } from '../config.js'
import {
  initDatabase, getDb, getApproval, getPendingMessages, saveAgentMemory, getMemoryById, updateMemory, deleteMemoryById,
  resolveApproval, isOwnerVerified, isGenericButtonIssued,
} from '../db.js'
import { logger } from '../logger.js'
import {
  tryHandleApprovals, ownerNotificationsSettled, buildOwnerApprovalText, setOwnerNotificationSleep, fileServerApproval,
} from '../web/routes/approvals.js'
import { tryHandleMemories } from '../web/routes/memories.js'
import { computeContentAnchor, type EnvelopeV1 } from '../approval-envelope.js'
import { parseCallbackData, newCallbackNonce } from '../web/approval-callback-data.js'
import {
  GENERIC_TOO_LONG_LINE, genericTextLimit, genericBinding, genericMemoryVersion, genericMemoryDeleteAnchor,
} from '../web/approval-generic-buttons.js'
import { approvalTextLang } from '../web/agent-text-lang.js'
import { TEST_RUN_PREFIX } from '../test-run-marker.js'
import type { RouteContext } from '../web/routes/types.js'

const OWNER = '1000000001'
const STRANGER = '1000000002'
const BOT_TOKEN = '7000000001:AAsendSECRETpartXYZ'
const SAME_BOT_OTHER_SECRET = '7000000001:AAchannelSECRETpartQRS'
const SECRETS = ['AAsendSECRETpartXYZ', 'AAchannelSECRETpartQRS']
const INSTALL_STATE_DIR = join(PROJECT_ROOT, '.claude', 'channels', 'telegram')
const UNKNOWN_ID = '00000000-0000-4000-8000-000000000000'

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')

// --- fake Telegram -----------------------------------------------------------

type Call = { url: string; rawBody: string; body: { chat_id: string; text: string; reply_markup?: any } }

let calls: Call[] = []
let nextMessageId = 1000

const fakeFetch = vi.fn(async (url: string, init: { body: string }) => {
  // saveAgentMemory fires an embedding request through the same fetch; only
  // Telegram Bot API calls are owner messages.
  if (!String(url).includes('api.telegram.org/bot')) {
    return { ok: false, status: 503, text: async () => '', json: async () => ({}) }
  }
  const call: Call = { url, rawBody: init.body, body: JSON.parse(init.body) }
  calls.push(call)
  const messageId = nextMessageId++
  return { ok: true, status: 200, text: async () => '', json: async () => ({ ok: true, result: { message_id: messageId } }) }
})

// --- logger capture ----------------------------------------------------------

let logged: unknown[][] = []
const dump = (v: unknown) => JSON.stringify(v, (_k, val) => val instanceof Error ? { name: val.name, message: val.message } : val)
const sentLine = () => logged.find(a => a[0] === 'info' && a[2] === 'approval owner notification sent')![1] as Record<string, unknown>

// --- route helpers -----------------------------------------------------------

function fakeReq(body: unknown) {
  const bodyStr = body === undefined ? '' : JSON.stringify(body)
  return {
    on(event: string, cb: (chunk?: Buffer) => void) {
      if (event === 'data' && bodyStr) cb(Buffer.from(bodyStr))
      if (event === 'end') cb()
    },
  }
}

type Out = { status: number; body: any; raw: string }

function fakeRes(out: Out) {
  const res: any = {
    writeHead(status: number) { out.status = status; return res },
    end(chunk?: string) { if (chunk) { out.raw = chunk; out.body = JSON.parse(chunk) } },
  }
  return res
}

async function route(method: 'POST' | 'PATCH', path: string, body: unknown): Promise<Out> {
  const out: Out = { status: 0, body: null, raw: '' }
  const url = new URL(`http://localhost:3420${path}`)
  expect(await tryHandleApprovals({ req: fakeReq(body), res: fakeRes(out), path, method, url } as unknown as RouteContext)).toBe(true)
  return out
}

// The memory DELETE as an agent sends it (the server files the data_delete itself).
async function deleteMemory(id: number, approvalId?: string): Promise<Out> {
  const out: Out = { status: 0, body: null, raw: '' }
  const url = new URL(`http://localhost:3420/api/memories/${id}`)
  if (approvalId) url.searchParams.set('approval_id', approvalId)
  const ctx = { req: fakeReq(undefined), res: fakeRes(out), path: url.pathname, method: 'DELETE', url, auth: { kind: 'token', agent: 'leanscout' } }
  expect(await tryHandleMemories(ctx as unknown as RouteContext)).toBe(true)
  return out
}

async function post(body: Record<string, unknown>): Promise<string> {
  const out = await route('POST', '/api/approvals', { agent_id: 'marveen', action_description: 'Kérés: valami', timeout_seconds: 3600, ...body })
  expect(out.status).toBe(201)
  return out.body.id as string
}

const PAYMENT_PAYLOAD = JSON.stringify({ amount: '125 000 HUF', beneficiary: 'Minta Szállító Kft.', reference: 'SZ-2026-77' })

// A listed category, bound: the payload and its content_hash.
async function postBoundGeneric(category: string, description: string, payload: string | null = '{"step":1}') {
  return post({ category, action_description: description, ...(payload !== null ? { action_payload: payload } : {}), content_hash: sha(payload ?? description) })
}

type PressOpts = { status?: string; from?: string; chatId?: string; chatType?: string; messageId?: number; nonce?: unknown }

function press(id: string, nonce: unknown, messageId: number, opts: PressOpts = {}) {
  const from = opts.from ?? OWNER
  return route('POST', `/api/approvals/${id}/telegram`, {
    status: opts.status ?? 'approved',
    resolved_by: `owner:telegram:${from}`,
    telegram_message_id: opts.messageId ?? messageId,
    telegram_chat_id: opts.chatId ?? from,
    telegram_chat_type: opts.chatType ?? 'private',
    callback_nonce: opts.nonce ?? nonce,
    callback_protocol: 1,
  })
}

function buttonsOf(call: Call, approvalId: string): { nonce: string; rejectNonce: string } {
  const kb = call.body.reply_markup
  expect(kb).toBeTruthy()
  expect(kb.inline_keyboard).toHaveLength(1)
  expect(kb.inline_keyboard[0]).toHaveLength(2)
  const [approve, reject] = kb.inline_keyboard[0]
  expect(approve.text).toBe('✅ Jóváhagyom')
  expect(reject.text).toBe('❌ Elutasítom')
  const a = parseCallbackData(approve.callback_data)
  const r = parseCallbackData(reject.callback_data)
  expect(a).toMatchObject({ decision: 'approved', approvalId })
  expect(r).toMatchObject({ decision: 'rejected', approvalId })
  expect(a?.nonce).not.toBe(r?.nonce)
  return { nonce: a!.nonce, rejectNonce: r!.nonce }
}

// A plain notification: exactly today's text (plus an optional tail), no buttons, no generic binds.
function expectPlain(call: Call, id: string, tail = '') {
  expect(call.body.reply_markup).toBeUndefined()
  expect(call.rawBody).toBe(JSON.stringify({ chat_id: call.body.chat_id, text: TEST_RUN_PREFIX + buildOwnerApprovalText(getApproval(id)!) + tail }))
  expect(isGenericButtonIssued(id)).toBe(false)
}

const genericRow = (id: string) =>
  getDb().prepare('SELECT approve_bind IS NOT NULL AS a, reject_bind IS NOT NULL AS r, bind_hash IS NOT NULL AS h FROM approval_generic_buttons WHERE approval_id = ?').get(id)

const responses: string[] = []
async function pressed(p: Promise<Out>): Promise<Out> {
  const out = await p
  responses.push(out.raw)
  return out
}

beforeEach(() => {
  initDatabase(':memory:')
  state.token = BOT_TOKEN
  state.allowedChatId = OWNER
  state.accessJson = null
  state.ownerChatOverride = null
  state.stateDir = INSTALL_STATE_DIR
  state.channelToken = SAME_BOT_OTHER_SECRET
  state.level = 1
  calls = []
  nextMessageId = 1000
  issuedNonces.length = 0
  responses.length = 0
  setOwnerNotificationSleep(async () => {})
  vi.stubGlobal('fetch', fakeFetch)
  logged = []
  for (const level of ['info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(logger, level).mockImplementation(((...args: unknown[]) => { logged.push([level, ...args]) }) as never)
  }
})

afterEach(async () => {
  await ownerNotificationsSettled()
  // No nonce (nor its hash) outside the button message's reply_markup.
  const logs = dump(logged)
  for (const n of issuedNonces) {
    for (const c of calls) {
      expect(c.body.text).not.toContain(n)
      const { reply_markup: _kb, ...rest } = c.body
      expect(JSON.stringify(rest)).not.toContain(n)
    }
    expect(logs).not.toContain(n)
    expect(logs).not.toContain(sha(n))
    for (const r of responses) {
      expect(r).not.toContain(n)
      expect(r).not.toContain(sha(n))
    }
    expect(dump(getPendingMessages())).not.toContain(n)
  }
  for (const s of SECRETS) expect(logs).not.toContain(s)
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('listed and bound: the button message', () => {
  it('skill_patch with a content_hash: one message with the whole bound content and two buttons; the press decides it once', async () => {
    const payload = '{"skill":"x","patch":"y"}'
    const id = await postBoundGeneric('skill_patch', 'Skill javítása: x', payload)
    await ownerNotificationsSettled()

    expect(calls).toHaveLength(1)
    const msg = calls[0]!
    expect(msg.body.chat_id).toBe(OWNER)
    expect(msg.body.text).toContain('┊ Skill javítása: x')
    expect(msg.body.text).toContain(`┊ ${payload}`)
    expect(msg.body.text).toContain(sha(payload))
    const { nonce, rejectNonce } = buttonsOf(msg, id)
    expect(issuedNonces).toEqual([nonce, rejectNonce])
    expect(genericRow(id)).toEqual({ a: 1, r: 1, h: 1 })
    // The legacy nonce columns stay empty on a generic row.
    expect(getDb().prepare('SELECT callback_nonce_hash_approve AS a, callback_nonce_hash_reject AS r FROM approvals WHERE id = ?').get(id))
      .toEqual({ a: null, r: null })
    expect(getApproval(id)!.telegram_message_id).toBe(1000)
    expect(sentLine()).toEqual({ approvalId: id, messageId: 1000, buttons: true })

    const ok = await pressed(press(id, nonce, 1000))
    expect(ok.status).toBe(200)
    expect(ok.body.approval.status).toBe('approved')
    expect(ok.body.approval.resolved_by).toBe(`owner:telegram:${OWNER}`)
    expect(ok.body.outcome_text).toContain('A kérő egyszer használhatja fel.')
    expect(ok.body.outcome_text).not.toMatch(/levél/i)
    expect(ok.body.outcome_text.length).toBeLessThanOrEqual(300)
    // A generic decision is never owner-verified (that trace is the credit gate's).
    expect(isOwnerVerified(id)).toBe(false)
    expect(genericRow(id)).toEqual({ a: 0, r: 0, h: 1 })

    // Pressed again (either button): already_resolved with the final status and the generic outcome line.
    for (const n of [nonce, rejectNonce]) {
      const again = await pressed(press(id, n, 1000, { status: n === nonce ? 'approved' : 'rejected' }))
      expect(again.status).toBe(409)
      expect(again.body).toMatchObject({ ok: false, reason: 'already_resolved', status: 'approved' })
      expect(again.body.outcome_text).toContain('A kérő egyszer használhatja fel.')
      expect(again.body.outcome_text).not.toMatch(/levél|Már eldöntve/)
    }

    // The requester consumes it once.
    const consume = { category: 'skill_patch', content_hash: sha(payload), consumer: 'skill-tool' }
    expect((await route('POST', `/api/approvals/${id}/consume`, consume)).status).toBe(200)
    const second = await route('POST', `/api/approvals/${id}/consume`, consume)
    expect(second.status).toBe(409)
    expect(second.body.ok).toBe(false)
    const used = await pressed(press(id, nonce, 1000))
    expect(used.body.outcome_text).toContain('A jóváhagyást már felhasználták.')
  })

  it('the reject button rejects; the approve nonce cannot reject and the reject nonce cannot approve', async () => {
    const id = await postBoundGeneric('kanban_restructure', 'Kanban átrendezés')
    await ownerNotificationsSettled()
    const { nonce, rejectNonce } = buttonsOf(calls[0]!, id)
    expect((await pressed(press(id, nonce, 1000, { status: 'rejected' }))).body).toEqual({ ok: false, reason: 'bad_nonce' })
    expect((await pressed(press(id, rejectNonce, 1000, { status: 'approved' }))).status).toBe(403)
    expect(getApproval(id)!.status).toBe('pending')
    const out = await pressed(press(id, rejectNonce, 1000, { status: 'rejected' }))
    expect(out.status).toBe(200)
    expect(out.body.approval.status).toBe('rejected')
    expect(out.body.outcome_text).toMatch(/^❌ Elutasítva: .* \(Budapest\)\.$/)
  })

  it('payment with a content_hash: buttons, and the text shows the description AND the payload fields', async () => {
    const id = await postBoundGeneric('payment', 'Szállítói számla kifizetése', PAYMENT_PAYLOAD)
    await ownerNotificationsSettled()
    expect(calls).toHaveLength(1)
    const text = calls[0]!.body.text
    buttonsOf(calls[0]!, id)
    expect(text).toContain('┊ Szállítói számla kifizetése')
    expect(text).toContain('125 000 HUF')
    expect(text).toContain('Minta Szállító Kft.')
    expect(text).toContain('SZ-2026-77')
    expect(text).toContain(sha(PAYMENT_PAYLOAD))
  })

  it('a payment whose payload is rewritten after the message went out cannot be decided (bad_nonce, still pending)', async () => {
    const id = await postBoundGeneric('payment', 'Szállítói számla kifizetése', PAYMENT_PAYLOAD)
    await ownerNotificationsSettled()
    const { nonce } = buttonsOf(calls[0]!, id)
    getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?')
      .run(JSON.stringify({ amount: '9 999 999 HUF', beneficiary: 'Más Kft.', reference: 'SZ-2026-77' }), id)
    const out = await pressed(press(id, nonce, 1000))
    expect(out).toMatchObject({ status: 403, body: { ok: false, reason: 'bad_nonce' } })
    expect(getApproval(id)!.status).toBe('pending')
    getDb().prepare('UPDATE approvals SET action_payload = ?, action_description = ? WHERE id = ?').run(PAYMENT_PAYLOAD, 'Más leírás', id)
    expect((await pressed(press(id, nonce, 1000))).body.reason).toBe('bad_nonce')
    expect(getApproval(id)!.status).toBe('pending')
  })

  it('too long for one message: the plain notification with the generic too-long line, no nonce, no binds', async () => {
    // A long payload (the plain text shows the description only, so it still fits one message).
    const payload = JSON.stringify({ steps: 'lépés '.repeat(Math.ceil(genericTextLimit() / 6) + 10) })
    const id = await postBoundGeneric('deploy_retry', 'Újrapróbált deploy', payload)
    await ownerNotificationsSettled()
    expect(calls).toHaveLength(1)
    expectPlain(calls[0]!, id, `\n${GENERIC_TOO_LONG_LINE[approvalTextLang()]}`)
    expect(calls[0]!.body.text.length).toBeLessThanOrEqual(4096)
    expect(issuedNonces).toHaveLength(0)
    expect(sentLine()).toMatchObject({ buttons: false, buttons_withheld: 'too_long' })
    expect(getDb().prepare('SELECT count(*) AS n FROM approval_generic_buttons').get()).toEqual({ n: 0 })
  })

  it('a refused precondition (the delivery chat is not the strict owner): plain, no nonce, the reason logged', async () => {
    state.ownerChatOverride = '1000000099'
    const id = await postBoundGeneric('memory_maintenance', 'Memória karbantartás')
    await ownerNotificationsSettled()
    expect(calls).toHaveLength(1)
    expect(calls[0]!.body.reply_markup).toBeUndefined()
    expect(isGenericButtonIssued(id)).toBe(false)
    expect(issuedNonces).toHaveLength(0)
    expect(sentLine()).toMatchObject({ buttons: false, buttons_withheld: 'owner_chat_mismatch' })
  })
})

describe('everything else keeps today\'s plain path', () => {
  it('payment without a content_hash is refused at the POST (card a6eafcad): 400, no row, no message', async () => {
    const out = await route('POST', '/api/approvals', { agent_id: 'marveen', action_description: 'Kifizetés', timeout_seconds: 3600, category: 'payment', action_payload: PAYMENT_PAYLOAD })
    expect(out.status).toBe(400)
    expect(out.body.field).toBe('content_hash')
    await ownerNotificationsSettled()
    expect(calls).toHaveLength(0)
    expect(issuedNonces).toHaveLength(0)
  })

  it('skill_patch without a content_hash (S2-b): today\'s plain message, withheld not_email_send', async () => {
    const id = await post({ category: 'skill_patch' })
    await ownerNotificationsSettled()
    expectPlain(calls[0]!, id)
    expect(sentLine()).toMatchObject({ buttons: false, buttons_withheld: 'not_email_send' })
    expect(issuedNonces).toHaveLength(0)
  })

  it.each(['uj_kategoria_x', 'email_standing_recipient', 'publish_content', 'external_skill_adoptionx'])(
    'a category off the list (%s), with a content_hash: today\'s plain message', async (category) => {
      const id = await post({ category, action_payload: '{"a":1}', content_hash: sha('{"a":1}') })
      await ownerNotificationsSettled()
      expect(calls).toHaveLength(1)
      expectPlain(calls[0]!, id)
      expect(sentLine()).toMatchObject({ buttons: false, buttons_withheld: 'not_email_send' })
      expect(issuedNonces).toHaveLength(0)
    })

  it('credit_gate_canary (filed in a generic shape): the credit-gate path, never a generic button', async () => {
    const a = fileServerApproval({
      agent_id: 'marveen', category: 'credit_gate_canary', action_description: 'canary',
      action_payload: '{"a":1}', content_hash: sha('{"a":1}'),
    })
    await ownerNotificationsSettled()
    expect(calls).toHaveLength(1)
    expect(calls[0]!.body.reply_markup).toBeUndefined()
    expect(isGenericButtonIssued(a.id)).toBe(false)
    expect(issuedNonces).toHaveLength(0)
  })

  it('an email_send letter still gets the letter buttons, decided by the letter path', async () => {
    const env: EnvelopeV1 = { envelope_v: 1, to: ['ugyfel@example.com'], cc: [], bcc: [], text: 'Tárgy\nSzöveg', subject: 'Tárgy' }
    const id = await post({ category: 'email_send', action_payload: JSON.stringify(env), content_hash: computeContentAnchor(env) })
    await ownerNotificationsSettled()
    const { nonce } = buttonsOf(calls[0]!, id)
    expect(isGenericButtonIssued(id)).toBe(false)
    const out = await pressed(press(id, nonce, 1000))
    expect(out.status).toBe(200)
    expect(out.body.approval.status).toBe('approved')
    expect(isOwnerVerified(id)).toBe(true)
  })
})

describe('data_delete: only the server-filed memory delete gets buttons (S1-A)', () => {
  // Card ba394c0b L1: the POST no longer files a data_delete at all (it used to answer 201 and send a plain
  // notification, with a press ending in wrong_category). 403, no row, no notification.
  it('a client-POSTed data_delete with a perfect memory shape and a live anchor: 403, no row, nothing sent', async () => {
    const { id: memoryId } = saveAgentMemory('leanscout', 'Régi jegyzet a telepítésről', 'hot')
    const version = genericMemoryVersion(getMemoryById(memoryId)!.content)
    const out = await route('POST', '/api/approvals', {
      agent_id: 'marveen', action_description: 'Ártalmatlan rendrakás', timeout_seconds: 3600,
      category: 'data_delete',
      action_payload: JSON.stringify({ memory_id: memoryId, version }),
      content_hash: genericMemoryDeleteAnchor(memoryId, version),
    })
    await ownerNotificationsSettled()
    expect(out.status).toBe(403)
    // Card 2ff2428c: a request with a content_hash meets the v1.58.0 refusal first, so the 403 is worded by it.
    expect(out.body.error).toBe('category data_delete with a content_hash is reserved for the server; it is filed by DELETE /api/memories/<id>')
    expect(getDb().prepare("SELECT COUNT(*) AS n FROM approvals WHERE category = 'data_delete'").get()).toEqual({ n: 0 })
    expect(calls).toHaveLength(0)
    expect(issuedNonces).toHaveLength(0)
  })

  it('the server-filed memory delete: buttons over the live memory text; approved, the DELETE runs once', async () => {
    const content = 'Elavult jegyzet a régi deploy-folyamatról'
    const { id: memoryId } = saveAgentMemory('leanscout', content, 'hot')
    const filed = await deleteMemory(memoryId)
    expect(filed.status).toBe(409)
    const id = filed.body.approval_id as string
    await ownerNotificationsSettled()

    expect(calls).toHaveLength(1)
    const text = calls[0]!.body.text
    const { nonce } = buttonsOf(calls[0]!, id)
    expect(text).toContain(`#${memoryId}`)
    expect(text).toContain(`┊ ${content}`)
    expect(text).toContain(sha(content).slice(0, 16))
    // Worded from the live row, not from the stored description.
    expect(text).not.toContain(getApproval(id)!.action_description)

    const ok = await pressed(press(id, nonce, 1000))
    expect(ok.status).toBe(200)
    expect(ok.body.outcome_text).toContain('A törlés 30 percen belül, egyszer futhat le.')
    const del = await deleteMemory(memoryId, id)
    expect(del.status).toBe(200)
    expect(getMemoryById(memoryId)).toBeUndefined()
    expect(getApproval(id)!.consumed_by).toBe('memory-delete')
    // The used approval deletes nothing else.
    const { id: other } = saveAgentMemory('leanscout', 'Maradjon', 'hot')
    const reuse = await deleteMemory(other, id)
    expect(reuse.status).toBe(409)
    expect(getMemoryById(other)).toBeDefined()
  })

  it('the memory changed after the buttons went out: 409 not_bound, still pending', async () => {
    const { id: memoryId } = saveAgentMemory('leanscout', 'Eredeti tartalom', 'hot')
    const id = (await deleteMemory(memoryId)).body.approval_id as string
    await ownerNotificationsSettled()
    const { nonce } = buttonsOf(calls[0]!, id)
    expect(updateMemory(memoryId, 'Módosított tartalom')).toBe(true)
    const out = await pressed(press(id, nonce, 1000))
    expect(out).toMatchObject({ status: 409, body: { ok: false, reason: 'not_bound' } })
    expect(getApproval(id)!.status).toBe('pending')
  })

  it('the memory is gone: 409 not_bound, still pending', async () => {
    const { id: memoryId } = saveAgentMemory('leanscout', 'Eltűnő tartalom', 'hot')
    const id = (await deleteMemory(memoryId)).body.approval_id as string
    await ownerNotificationsSettled()
    const { nonce } = buttonsOf(calls[0]!, id)
    expect(deleteMemoryById(memoryId)).toBe(true)
    const out = await pressed(press(id, nonce, 1000))
    expect(out).toMatchObject({ status: 409, body: { ok: false, reason: 'not_bound' } })
    expect(getApproval(id)!.status).toBe('pending')
  })
})

describe('the press: refusals', () => {
  async function bound() {
    const id = await postBoundGeneric('routine_trivial_fix', 'Apró javítás')
    await ownerNotificationsSettled()
    const { nonce } = buttonsOf(calls[calls.length - 1]!, id)
    return { id, nonce }
  }

  it('not the owner, a group chat, a foreign chat: the legacy refusal, byte for byte the answer an unknown id gets', async () => {
    const { id, nonce } = await bound()
    const cases: PressOpts[] = [
      { from: STRANGER },
      { chatType: 'group', chatId: '-1001234567890' },
      { chatId: STRANGER },
    ]
    for (const c of cases) {
      const mine = await pressed(press(id, nonce, 1000, c))
      const unknown = await pressed(press(UNKNOWN_ID, nonce, 1000, c))
      expect(mine.status).toBe(403)
      expect(mine.raw).toBe(unknown.raw)
      expect(mine.status).toBe(unknown.status)
    }
    expect((await pressed(press(id, nonce, 1000, { from: STRANGER }))).body).toEqual({ ok: false, reason: 'not_owner' })
    expect((await pressed(press(id, nonce, 1000, { chatType: 'group', chatId: '-1001234567890' }))).body).toEqual({ ok: false, reason: 'chat_mismatch' })
    expect(getApproval(id)!.status).toBe('pending')
    expect(genericRow(id)).toEqual({ a: 1, r: 1, h: 1 })
  })

  it('a forged callback: bad shape 400, wrong nonce 403 bad_nonce, wrong message id 403 message_mismatch, unknown id 404', async () => {
    const { id, nonce } = await bound()
    expect(await pressed(press(id, 'x', 1000))).toMatchObject({ status: 400, body: { ok: false, reason: 'bad_request' } })
    expect(await pressed(press(id, newCallbackNonce(), 1000))).toMatchObject({ status: 403, body: { ok: false, reason: 'bad_nonce' } })
    expect(await pressed(press(id, nonce, 1001))).toMatchObject({ status: 403, body: { ok: false, reason: 'message_mismatch' } })
    expect(await pressed(press(UNKNOWN_ID, nonce, 1000))).toMatchObject({ status: 404, body: { ok: false, reason: 'not_found' } })
    expect(getApproval(id)!.status).toBe('pending')
  })

  it('a nonce replayed onto another generic row is bad_nonce, and the other row is unchanged', async () => {
    const a = await bound()
    const b = await bound()
    expect(await pressed(press(b.id, a.nonce, getApproval(b.id)!.telegram_message_id!))).toMatchObject({ status: 403, body: { reason: 'bad_nonce' } })
    expect(getApproval(b.id)!.status).toBe('pending')
    expect(getApproval(a.id)!.status).toBe('pending')
  })

  it('expired: 409 expired; decided on the dashboard: 409 already_resolved, "not by button"', async () => {
    const e = await bound()
    getDb().prepare('UPDATE approvals SET timeout_at = ? WHERE id = ?').run(Math.floor(Date.now() / 1000) - 1, e.id)
    expect(await pressed(press(e.id, e.nonce, 1000))).toMatchObject({ status: 409, body: { ok: false, reason: 'expired' } })

    const d = await bound()
    expect(resolveApproval(d.id, 'rejected', 'dashboard')).toBe(true)
    const out = await pressed(press(d.id, d.nonce, getApproval(d.id)!.telegram_message_id!))
    expect(out.status).toBe(409)
    expect(out.body).toMatchObject({ ok: false, reason: 'already_resolved', status: 'rejected' })
    expect(out.body.outcome_text).toMatch(/^Már eldöntve, nem gombbal: ❌ Elutasítva: /)
  })
})
