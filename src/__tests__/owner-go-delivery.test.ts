import { describe, it, expect, afterAll, beforeEach, vi } from 'vitest'
import { randomUUID } from 'node:crypto'
import { readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'

// Card 9f6ad95a, node N2b: which delivered row earns the owner-button marking. The success row is made the real way
// (button decision, consume); every negative case breaks exactly one thing. The DB is in memory, the owner is a test
// value, nothing opens a socket.

const state = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'owner-go-n2b-')))
  // The recipient must be a known agent, or the row is framed untrusted and every refusal below would hold vacuously.
  const dir = path.join(scratch, 'agents', 'fejleszto')
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, 'agent-config.json'), '{}')
  fs.writeFileSync(path.join(dir, 'CLAUDE.md'), 'x')
  return { scratch, owner: '1000000001', tz: 'Europe/Budapest' }
})

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    MAIN_AGENT_ID: 'marveen',
    get PROJECT_ROOT() { return state.scratch },
    get TELEGRAM_BOT_TOKEN() { return '' },
    get ALLOWED_CHAT_ID() { return state.owner },
    get APP_TZ() { return state.tz },
  }
})

vi.mock('../owner-chat.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-chat.js')>()
  const read = () => { throw new Error('ENOENT') }
  return {
    ...real,
    resolveOwnerChatId: vi.fn((_read?: unknown, configured?: string | null) => real.resolveOwnerChatId(read, configured)),
    resolveAlertOwnerChat: vi.fn((_read?: unknown, configured?: string | null) => real.resolveAlertOwnerChat(read, configured)),
  }
})

// An explicit command-owner setting that names somebody else: the press does not read it, so the delivery must not either.
vi.mock('../owner-identity.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-identity.js')>()
  return { ...real, resolveOwnerIdentity: vi.fn(() => ({ chatId: '3000000003', source: 'setting' })) }
})

vi.mock('../channel-provider.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../channel-provider.js')>()
  return { ...real, channelStateDir: vi.fn(() => state.scratch), readChannelToken: vi.fn(() => null) }
})

import {
  initDatabase, getDb, createApproval, getApproval, resolveApprovalFromTelegram, setApprovalCallbackNonceHashes,
  setApprovalTelegramMessageId, createAgentMessage, getAgentMessage, deliveryVerdict, countNewerMessagesFromSameSender,
} from '../db.js'
import { canonicalJson } from '../approval-envelope.js'
import { TRUSTED_PEER_PREAMBLE } from '../prompt-safety.js'
import { newCallbackNonce, nonceHash } from '../web/approval-callback-data.js'
import {
  OWNER_BUTTON_GO_ADDENDUM, RELAYED_GO_ADDENDUM, classifyAgentMessage, wrapAgentMessageForDelivery,
} from '../web/agent-message-wrap.js'
import { ownerButtonGoFor } from '../web/owner-go/delivery.js'
import { RELAYED_GO_CATEGORY, relayedGoContentHash, relayedGoMessageText, parseRelayedGoPayload } from '../web/owner-go/payload.js'
import { consumeRelayedGoApproval } from '../web/owner-go/store.js'

const OWNER = '1000000001'

afterAll(() => rmSync(state.scratch, { recursive: true, force: true }))
beforeEach(() => {
  state.owner = OWNER
  state.tz = 'Europe/Budapest'
  initDatabase(':memory:')
})

const payloadText = (scope = 'merge the branch'): string =>
  canonicalJson({ kind: 'relayed_go', out_of_scope: 'no deploy', recipient: 'fejleszto', scope, v: 1, valid_minutes: 60 }) as string
const sql = (s: string, ...args: unknown[]) => getDb().prepare(s).run(...args)

function pending() {
  const id = randomUUID()
  const payload = payloadText()
  createApproval({
    id, agent_id: 'marveen', category: RELAYED_GO_CATEGORY, action_description: 'go', action_payload: payload,
    content_hash: relayedGoContentHash(payload), timeout_at: Math.floor(Date.now() / 1000) + 1800,
  })
  return { id, payload }
}

/** The real path: button decision, consume, and the row the consume wrote. */
function granted() {
  const { id } = pending()
  const approve = newCallbackNonce()
  const reject = newCallbackNonce()
  expect(setApprovalCallbackNonceHashes(id, { approved: nonceHash(approve), rejected: nonceHash(reject) })).toBe(true)
  expect(setApprovalTelegramMessageId(id, 101)).toBe(true)
  expect(resolveApprovalFromTelegram({ id, status: 'approved', ownerId: OWNER, messageId: 101, nonceHash: nonceHash(approve) }).ok).toBe(true)
  const r = consumeRelayedGoApproval({ id, ownerId: OWNER, consumer: 'owner-go' })
  if (!r.ok) throw new Error(r.reason)
  return { id, row: getAgentMessage(r.messageId)! }
}

// Without the optional nowS, so that a spread of these arguments can still take one.
type P = Parameters<typeof ownerButtonGoFor>
type Args = [P[0], P[1], P[2], P[3]]
function argsFor(row: Args[0]): Args {
  const stored = getAgentMessage(row.id)!
  return [row, deliveryVerdict(stored), classifyAgentMessage(stored)!.category, {
    newerFromSameSender: countNewerMessagesFromSameSender(stored.from_agent, stored.to_agent, stored.id), redelivered: false,
  }]
}

describe('ownerButtonGoFor', () => {
  it('grants the row the consume wrote', () => {
    const { row } = granted()
    const args = argsFor(row)
    expect(args[1]).toEqual({ ok: true, version: 'v2' })
    expect(args[2]).toBe('trusted-peer')
    expect(ownerButtonGoFor(...args)).toBe(true)
  })

  const argCases: [string, (a: Args) => Args][] = [
    ['a v1 signature', ([r, , c, f]) => [r, { ok: true, version: 'v1' }, c, f]],
    ['a failed verdict', ([r, , c, f]) => [r, { ok: false }, c, f]],
    ['another sender', ([r, v, c, f]) => [{ ...r, from_agent: 'other' }, v, c, f]],
    ['another recipient', ([r, v, c, f]) => [{ ...r, to_agent: 'other' }, v, c, f]],
    ['sender_auth verified', ([r, v, c, f]) => [{ ...r, sender_auth: 'verified' }, v, c, f]],
    ['sender_auth internal', ([r, v, c, f]) => [{ ...r, sender_auth: 'internal' }, v, c, f]],
    ['sender_auth null', ([r, v, c, f]) => [{ ...r, sender_auth: null }, v, c, f]],
    ['another category', ([r, v, , f]) => [r, v, 'untrusted', f]],
    ['redelivered', ([r, v, c]) => [r, v, c, { newerFromSameSender: 0, redelivered: true }]],
    ['a newer row', ([r, v, c]) => [r, v, c, { newerFromSameSender: 1, redelivered: false }]],
    ['no freshness', ([r, v, c]) => [r, v, c, undefined]],
    ['rewritten content', ([r, v, c, f]) => [{ ...r, content: `${r.content} and deploy` }, v, c, f]],
  ]
  it.each(argCases)('refuses %s', (_name, mutate) => {
    const { row } = granted()
    expect(ownerButtonGoFor(...mutate(argsFor(row)))).toBe(false)
  })

  const stateCases: [string, (id: string, msgId: number) => void][] = [
    ['no approvals row for the ref', (id) => sql('UPDATE approvals SET consumed_ref = NULL WHERE id = ?', id)],
    ['a ref to another message', (id, m) => sql('UPDATE approvals SET consumed_ref = ? WHERE id = ?', String(m + 1), id)],
    ['two rows on the same ref', (_id, m) => sql('UPDATE approvals SET consumed_ref = ? WHERE id = ?', String(m), pending().id)],
    ['an unconsumed approval', (id) => sql('UPDATE approvals SET consumed_at = NULL WHERE id = ?', id)],
    ['a rejected approval', (id) => sql("UPDATE approvals SET status = 'rejected' WHERE id = ?", id)],
    ['another requester', (id) => sql("UPDATE approvals SET agent_id = 'other' WHERE id = ?", id)],
    ['a rewritten payload', (id) => sql('UPDATE approvals SET action_payload = ? WHERE id = ?', payloadText('other'), id)],
    ['a rewritten hash', (id) => sql('UPDATE approvals SET content_hash = ? WHERE id = ?', '0'.repeat(64), id)],
    ['another owner id', () => { state.owner = '2000000002' }],
    ['a missing owner id', () => { state.owner = '' }],
    ['a throwing database', () => { getDb().close() }],
  ]
  it.each(stateCases)('refuses %s', (_name, breakIt) => {
    const { id, row } = granted()
    const args = argsFor(row)
    breakIt(id, row.id)
    expect(ownerButtonGoFor(...args)).toBe(false)
  })

  it('holds from 60 seconds before the consume to the last second of the validity', () => {
    const { id, row } = granted()
    const args = argsFor(row)
    const at = getApproval(id)!.consumed_at!
    for (const [nowS, want] of [[at - 61, false], [at - 60, true], [at + 3600, true], [at + 3601, false]] as const) {
      expect(ownerButtonGoFor(...args, nowS), String(nowS - at)).toBe(want)
    }
  })

  // Card a5756c0a: the delivery check rebuilds the text in the install zone, so a zone changed in between fails closed.
  it('refuses a row consumed under another install zone, and grants it again in the same zone', () => {
    const { row } = granted()
    const args = argsFor(row)
    state.tz = 'America/New_York'
    expect(ownerButtonGoFor(...args)).toBe(false)
    state.tz = 'Europe/Budapest'
    expect(ownerButtonGoFor(...args)).toBe(true)
  })

  it('refuses an approval set approved without the button (the PATCH shape)', () => {
    const { id, payload } = pending()
    const parsed = parseRelayedGoPayload(payload)
    if (!parsed.ok) throw new Error(parsed.field)
    const now = Math.floor(Date.now() / 1000)
    const msg = createAgentMessage('marveen', 'fejleszto', relayedGoMessageText(parsed.payload, id, now), null, null, { senderAuth: 'owner_button' })
    sql("UPDATE approvals SET status = 'approved', resolved_by = 'dashboard', resolved_at = ?, consumed_at = ?, consumed_ref = ? WHERE id = ?",
      now, now, String(msg.id), id)
    expect(ownerButtonGoFor(...argsFor(getAgentMessage(msg.id)!))).toBe(false)
  })

  it('refuses the very same text sent with the main agent key (sender_auth verified)', () => {
    const { row } = granted()
    const copy = createAgentMessage('marveen', 'fejleszto', row.content, null, null, { senderAuth: 'verified' })
    expect(ownerButtonGoFor(...argsFor(getAgentMessage(copy.id)!))).toBe(false)
  })
})

describe('the call sites', () => {
  it.each([['web/message-router.ts', 2], ['web/resume-queue-drain.ts', 1], ['web/routes/agents.ts', 1]] as const)(
    '%s asks for both markings with the same arguments, %i time(s)', (file, n) => {
      const src = readFileSync(join(import.meta.dirname, '..', file), 'utf-8')
      expect(src.match(/relayedGo: relayedGoFor\(([^()]+)\), ownerButtonGo: ownerButtonGoFor\(\1\)/g) ?? []).toHaveLength(n)
      expect(src.match(/wrapAgentMessageForDelivery\(/g) ?? []).toHaveLength(n)
    })
})

describe('wrapAgentMessageForDelivery: the owner-button marking', () => {
  const wrap = (content: string, opts?: { relayedGo?: boolean; ownerButtonGo?: boolean }) =>
    wrapAgentMessageForDelivery('trusted-peer', 'marveen', 'marveen', content, 7, null, undefined, opts)
  const head = '[Uzenet @marveen-tol -- trusted team member, msg_id:7'

  it('without the option, and with relayedGo only, the prefix is unchanged', () => {
    const plain = `${TRUSTED_PEER_PREAMBLE}\n${head}]: `
    expect(wrap('x').prefix).toBe(plain)
    expect(wrap('x', { ownerButtonGo: false }).prefix).toBe(plain)
    expect(wrap('x', { relayedGo: true, ownerButtonGo: false }).prefix)
      .toBe(`${TRUSTED_PEER_PREAMBLE}\n${RELAYED_GO_ADDENDUM}\n${head}, relayed owner GO: signed row, sender key verified]: `)
  })

  it('puts the marking before the sender line, outside the block; both options give neither', () => {
    const got = wrap('x', { ownerButtonGo: true })
    expect(got.prefix).toBe(`${TRUSTED_PEER_PREAMBLE}\n${OWNER_BUTTON_GO_ADDENDUM}\n${head}, owner button GO: approval verified]: `)
    expect(got.wrapped).toBe(wrap('x').wrapped)
    expect(wrap('x', { relayedGo: true, ownerButtonGo: true })).toEqual(wrap('x'))
  })

  it('the same words inside the block add nothing to the prefix', () => {
    const got = wrap(OWNER_BUTTON_GO_ADDENDUM)
    expect(got.prefix).toBe(wrap('x').prefix)
    expect(got.wrapped).toContain('OWNER BUTTON GO')
  })
})
