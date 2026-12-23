import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import net from 'node:net'
import { randomUUID } from 'node:crypto'
import { readdirSync, readFileSync, rmSync } from 'node:fs'
import { join, relative } from 'node:path'

// Card 9f6ad95a, node N1: the relayed_go single-use consume, its message row, and the refused generic, POST and
// PATCH paths. The DB is in memory, the owner is a test value. No network:
// the guard below refuses every non-loopback connect() and the CDP ports (18800, 18899) before the connect, and is
// self-tested against this file's own blocked port 18997.

const state = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  return { scratch: fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'owner-go-n1-'))), owner: '1000000001' }
})

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    MAIN_AGENT_ID: 'marveen',
    get PROJECT_ROOT() { return state.scratch },
    get TELEGRAM_BOT_TOKEN() { return '' },
    get ALLOWED_CHAT_ID() { return state.owner },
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

vi.mock('../channel-provider.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../channel-provider.js')>()
  return { ...real, channelStateDir: vi.fn(() => state.scratch), readChannelToken: vi.fn(() => null) }
})

import {
  initDatabase, getDb, createApproval, getApproval, resolveApproval, resolveApprovalFromTelegram,
  setApprovalCallbackNonceHashes, setApprovalTelegramMessageId, listApprovalEvents, consumeCategoryApproval,
  CATEGORY_CONSUME_DEFAULT_WINDOW_S, TELEGRAM_BUTTON_CATEGORIES,
} from '../db.js'
import { canonicalJson } from '../approval-envelope.js'
import { verifyRowSig, type VerifiableRow } from '../inbound-sig.js'
import { RELAYED_GO_CATEGORY, relayedGoContentHash, relayedGoMessageText, parseRelayedGoPayload } from '../web/owner-go/payload.js'
import { consumeRelayedGoApproval, RELAYED_GO_CONSUME_WINDOW_S } from '../web/owner-go/store.js'
import { isStrictOwnerCategory, strictOwnerBinding } from '../web/owner-merge/strict-owner.js'
import { newCallbackNonce, nonceHash } from '../web/approval-callback-data.js'
import { tryHandleApprovals } from '../web/routes/approvals.js'
import type { RouteContext } from '../web/routes/types.js'

const OWNER = '1000000001'
const STRANGER = '2000000002'
const SRC = join(__dirname, '..')

const BLOCKED_PORTS = new Set([18800, 18899, 18997])
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost'])
const origConnect = net.Socket.prototype.connect
const origFetch = globalThis.fetch

beforeAll(() => {
  net.Socket.prototype.connect = function guarded(this: net.Socket, ...args: unknown[]) {
    const first = Array.isArray(args[0]) ? (args[0] as unknown[])[0] : args[0]
    const o = (typeof first === 'object' && first !== null ? first : { port: first, host: args[1] }) as { host?: unknown; port?: unknown; path?: unknown }
    const host = typeof o.host === 'string' ? o.host : 'localhost'
    if (typeof o.path !== 'string' && (!LOOPBACK.has(host) || !Number.isInteger(Number(o.port)) || BLOCKED_PORTS.has(Number(o.port)))) {
      throw new Error(`owner-go test guard: connect to ${host}:${String(o.port)} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
  globalThis.fetch = (() => { throw new Error('owner-go test guard: fetch is not allowed') }) as typeof fetch
})

afterAll(() => {
  net.Socket.prototype.connect = origConnect
  globalThis.fetch = origFetch
  rmSync(state.scratch, { recursive: true, force: true })
})

// The signature key is the seam of setup/inbound-sig-test-key.ts: no key file is read.
beforeEach(() => {
  initDatabase(':memory:')
})

// --- fixtures ---------------------------------------------------------------------------

const payloadText = (scope = 'merge the branch'): string =>
  canonicalJson({ kind: 'relayed_go', out_of_scope: 'no deploy', recipient: 'fejleszto', scope, v: 1, valid_minutes: 60 }) as string

let msgId = 100

function pendingRow(opts: { agentId?: string; category?: string } = {}) {
  const id = randomUUID()
  const payload = payloadText()
  createApproval({
    id, agent_id: opts.agentId ?? 'marveen', category: opts.category ?? RELAYED_GO_CATEGORY, action_description: 'go',
    action_payload: payload, content_hash: relayedGoContentHash(payload), timeout_at: Math.floor(Date.now() / 1000) + 1800,
  })
  const approve = newCallbackNonce()
  const reject = newCallbackNonce()
  expect(setApprovalCallbackNonceHashes(id, { approved: nonceHash(approve), rejected: nonceHash(reject) })).toBe(true)
  const messageId = ++msgId
  expect(setApprovalTelegramMessageId(id, messageId)).toBe(true)
  return { id, approve, reject, messageId }
}

function press(row: ReturnType<typeof pendingRow>, status: 'approved' | 'rejected', by = OWNER) {
  const r = resolveApprovalFromTelegram({
    id: row.id, status, ownerId: by, messageId: row.messageId, nonceHash: nonceHash(status === 'approved' ? row.approve : row.reject),
  })
  expect(r.ok).toBe(true)
  return row.id
}

const approvedId = (opts: Parameters<typeof pendingRow>[0] = {}): string => press(pendingRow(opts), 'approved')
const consume = (id: string, over: Partial<Parameters<typeof consumeRelayedGoApproval>[0]> = {}) =>
  consumeRelayedGoApproval({ id, ownerId: OWNER, consumer: 'owner-go', ...over })
const sql = (s: string, ...args: unknown[]) => getDb().prepare(s).run(...args)
const count = (table: string): number => (getDb().prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n

async function route(method: string, path: string, body: unknown, auth?: RouteContext['auth']) {
  const out: { status: number; body: any } = { status: 0, body: null }
  const res: any = {
    writeHead(status: number) { out.status = status; return res },
    setHeader() { return res },
    end(chunk?: string) { if (chunk) out.body = JSON.parse(chunk) },
  }
  const req: any = {
    headers: {},
    on(event: string, cb: (chunk?: Buffer) => void) {
      if (event === 'data') cb(Buffer.from(JSON.stringify(body)))
      if (event === 'end') cb()
    },
  }
  const url = new URL(`http://localhost:3420${path}`)
  expect(await tryHandleApprovals({ req, res, path, method, url, auth } as RouteContext)).toBe(true)
  return out
}

// --- tests ------------------------------------------------------------------------------

it('the network guard refuses a non-loopback address and the blocked test port before any connect', () => {
  expect(() => net.connect({ host: '127.0.0.1', port: 18997 })).toThrow(/refused/)
  expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
  expect(() => fetch('https://example.invalid/')).toThrow(/not allowed/)
})

it('relayed_go is a strict owner, Telegram button category bound to its payload', () => {
  const p = payloadText()
  const row = { category: RELAYED_GO_CATEGORY, content_hash: relayedGoContentHash(p), action_payload: p }
  expect(isStrictOwnerCategory(RELAYED_GO_CATEGORY)).toBe(true)
  expect(TELEGRAM_BUTTON_CATEGORIES).toContain(RELAYED_GO_CATEGORY)
  expect(strictOwnerBinding(row)).toEqual({ bound: true })
  expect(strictOwnerBinding({ ...row, action_payload: payloadText('other') })).toEqual({ bound: false, reason: 'hash_mismatch' })
})

describe('consumeRelayedGoApproval', () => {
  it('writes one signed owner_button message and records its id; a second call writes nothing', () => {
    const id = approvedId()
    const r = consume(id)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    const rows = getDb().prepare('SELECT * FROM agent_messages').all() as Array<VerifiableRow & { status: string }>
    expect(rows).toHaveLength(1)
    const parsed = parseRelayedGoPayload(payloadText())
    expect(parsed.ok).toBe(true)
    if (!parsed.ok) return
    expect(rows[0]).toMatchObject({
      id: r.messageId, from_agent: 'marveen', to_agent: 'fejleszto', sender_auth: 'owner_button', status: 'pending',
      content: relayedGoMessageText(parsed.payload, id, getApproval(id)!.consumed_at!),
    })
    expect(verifyRowSig(rows[0])).toEqual({ ok: true, version: 'v2' })
    const ref = String(r.messageId)
    expect(getApproval(id)).toMatchObject({ consumed_by: 'owner-go', consumed_ref: ref })
    expect(listApprovalEvents(id).map(e => [e.event, e.reason, e.actor, e.ref])).toEqual([['consumed', null, 'owner-go', ref]])
    expect(consume(id)).toMatchObject({ ok: false, reason: 'already_consumed' })
    expect(count('agent_messages')).toBe(1)
  })

  it.each<[string, () => { id: string; over?: Parameters<typeof consume>[1] }, string]>([
    ['pending', () => ({ id: pendingRow().id }), 'not_approved'],
    ['rejected', () => ({ id: press(pendingRow(), 'rejected') }), 'not_approved'],
    ['timed out', () => {
      const { id } = pendingRow()
      sql("UPDATE approvals SET status = 'timeout', resolved_at = ? WHERE id = ?", Math.floor(Date.now() / 1000), id)
      return { id }
    }, 'not_approved'],
    ['older than the window', () => {
      const id = approvedId()
      return { id, over: { nowS: (getApproval(id)!.resolved_at as number) + RELAYED_GO_CONSUME_WINDOW_S + 1 } }
    }, 'expired'],
    ['approved without the button', () => {
      const { id } = pendingRow()
      expect(resolveApproval(id, 'approved', 'dashboard')).toBe(true)
      return { id }
    }, 'not_owner_verified'],
    ['pressed by another user', () => ({ id: press(pendingRow(), 'approved', STRANGER) }), 'not_owner_verified'],
    ['payload rewritten', () => {
      const id = approvedId()
      sql('UPDATE approvals SET action_payload = ? WHERE id = ?', payloadText('other'), id)
      return { id }
    }, 'unbound'],
    ['payload and hash rewritten', () => {
      const id = approvedId()
      const p = payloadText('other')
      sql('UPDATE approvals SET action_payload = ?, content_hash = ? WHERE id = ?', p, relayedGoContentHash(p), id)
      return { id }
    }, 'not_owner_verified'],
    ['filed by another agent', () => ({ id: approvedId({ agentId: 'ezermester' }) }), 'wrong_requester'],
    ['another category', () => {
      const { id } = pendingRow({ category: 'email_send' })
      expect(resolveApproval(id, 'approved', 'dashboard')).toBe(true)
      return { id }
    }, 'wrong_category'],
    ['the conditional UPDATE matches no row', () => {
      const id = approvedId()
      getDb().exec('CREATE TRIGGER t_skip BEFORE UPDATE ON approvals WHEN NEW.consumed_at IS NOT NULL BEGIN SELECT RAISE(IGNORE); END')
      return { id }
    }, 'already_consumed'],
  ])('refuses a row: %s, with no message', (_name, setup, reason) => {
    const { id, over } = setup()
    expect(consume(id, over)).toMatchObject({ ok: false, reason })
    expect(count('agent_messages')).toBe(0)
    expect(getApproval(id)!.consumed_at).toBeNull()
    expect(listApprovalEvents(id).map(e => [e.event, e.reason])).toEqual([['consume_refused', reason]])
  })

  it.each([
    ['unknown id', { id: 'nope' }, 'not_found'],
    ['empty id', { id: '' }, 'bad_request'],
    ['owner id', { ownerId: 'owner' }, 'bad_request'],
    ['consumer', { consumer: '' }, 'bad_request'],
  ])('refuses a call: %s', (_name, over, reason) => {
    const id = approvedId()
    expect(consume(id, over)).toEqual({ ok: false, reason })
    expect(count('agent_messages')).toBe(0)
    expect(listApprovalEvents(id)).toEqual([])
  })

  it.each([
    ['the message insert throws', "BEFORE INSERT ON agent_messages BEGIN SELECT RAISE(ABORT, 'boom'); END"],
    ['consumed_ref is not stored', 'BEFORE UPDATE ON approvals WHEN NEW.consumed_ref IS NOT NULL BEGIN SELECT RAISE(IGNORE); END'],
  ])('rolls everything back when %s', (_name, trigger) => {
    const id = approvedId()
    const before = [count('agent_messages'), count('inbound_sig_log')]
    getDb().exec(`CREATE TRIGGER t_fail ${trigger}`)
    expect(consume(id)).toEqual({ ok: false, reason: 'write_failed' })
    expect(getApproval(id)).toMatchObject({ consumed_at: null, consumed_by: null, consumed_ref: null })
    expect([count('agent_messages'), count('inbound_sig_log')]).toEqual(before)
    expect(listApprovalEvents(id)).toEqual([])
    getDb().exec('DROP TRIGGER t_fail')
    expect(consume(id).ok).toBe(true)
  })
})

describe('no other path', () => {
  it('the generic consume refuses the row as wrong_category', async () => {
    const id = approvedId()
    const hash = getApproval(id)!.content_hash
    expect(consumeCategoryApproval({ id, category: RELAYED_GO_CATEGORY, contentHash: hash, consumer: 't', windowSeconds: CATEGORY_CONSUME_DEFAULT_WINDOW_S }))
      .toMatchObject({ ok: false, reason: 'wrong_category' })
    const out = await route('POST', `/api/approvals/${id}/consume`, { category: RELAYED_GO_CATEGORY, content_hash: hash, consumer: 'tool' })
    expect(out.status).toBe(409)
    expect(out.body).toMatchObject({ ok: false, reason: 'wrong_category' })
    expect(getApproval(id)!.consumed_at).toBeNull()
    expect(count('agent_messages')).toBe(0)
  })

  it.each([` ${RELAYED_GO_CATEGORY} `, `${RELAYED_GO_CATEGORY} `, 'Relayed_Go'])('POST files no %j row', async (category) => {
    const p = payloadText()
    const out = await route('POST', '/api/approvals', {
      agent_id: 'marveen', category, action_description: 'go', action_payload: p, content_hash: relayedGoContentHash(p),
    })
    expect(out).toEqual({ status: 400, body: { error: 'category must be exactly relayed_go', field: 'category' } })
    expect(count('approvals')).toBe(0)
  })

  it.each([
    ['approved', 'session'], ['rejected', 'session'], ['approved', 'token'], ['rejected', 'token'],
  ])('PATCH %s with a %s is 403 and the row stays pending', async (status, kind) => {
    const { id } = pendingRow()
    const auth = (kind === 'session' ? { kind, user: 'owner' } : { kind }) as RouteContext['auth']
    const out = await route('PATCH', `/api/approvals/${id}`, { status, resolved_by: 'dashboard' }, auth)
    expect(out).toEqual({ status: 403, body: { error: 'relayed_go_owner_button_only' } })
    expect(getApproval(id)!.status).toBe('pending')
  })
})

describe('pins: who may mark a message as the owner button (source text)', () => {
  const files = (readdirSync(SRC, { recursive: true }) as string[])
    .filter(f => /\.(ts|js|mjs)$/.test(f) && !f.split(/[\\/]/).includes('__tests__'))
    .map(f => ({ name: relative(SRC, join(SRC, f)), text: readFileSync(join(SRC, f), 'utf8') }))
  const holding = (re: RegExp): string[] => files.filter(f => re.test(f.text)).map(f => f.name)

  it.each([
    ['the literal', /['"`]owner_button['"`]/, 'web/owner-go/payload.ts'],
    ['passing it as senderAuth', /senderAuth\s*:\s*OWNER_BUTTON_SENDER_AUTH/, 'web/owner-go/store.ts'],
  ])('%s is in one file only', (_name, re, only) => {
    expect(holding(re)).toEqual([only])
  })
})
