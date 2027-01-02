import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import net from 'node:net'
import { createHash, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// Owner-merge node N3 (card 4e0013c8, spec D5/D8/D11/D12, E1-E3, E7-E9, E16-E18, B5/B6): the strict
// owner category, the owner-verified single-use consume and the capped creation of a prod_merge
// approval. The DB is in-memory (or a throwaway file under mkdtemp); the creation path runs git on
// throwaway repos under an absolute mkdtemp path (PROJECT_ROOT is mocked to point at one), never the
// live tree or the live store. The owner is the .env value of the test (no access.json is read).
//
// Network: none is used. A process-level guard refuses every non-loopback connect() and the live
// CDP ports (18800, 18899) BEFORE the connect, self-tested against this file's own blocked port
// 18996 (never 18800); fetch throws.

// The scratch dir exists before any app module loads, so a module-level PROJECT_ROOT read never
// sees an empty (cwd-relative) path.
const state = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'owner-merge-n3-')))
  const empty = path.join(scratch, 'not-a-repo')
  fs.mkdirSync(empty)
  return { scratch, root: empty, owner: '1000000001' }
})

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    MAIN_AGENT_ID: 'marveen',
    get PROJECT_ROOT() { return state.root },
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

// The live bot token and the live channel state dir are never read (no token -> no owner send).
vi.mock('../channel-provider.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../channel-provider.js')>()
  return {
    ...real,
    channelStateDir: vi.fn(() => state.root),
    readChannelToken: vi.fn(() => null),
  }
})

// A spy on the hardened runner as repo-state.ts sees it (checkRepoConfig's own call inside git.ts
// is not routed through this export, so after a repo_config refusal the spy must stay at zero).
vi.mock('../web/owner-merge/git.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/owner-merge/git.js')>()
  return { ...real, runGit: vi.fn(real.runGit) }
})

import {
  initDatabase, getDb, createApproval, getApproval, resolveApproval, resolveApprovalFromTelegram,
  setApprovalCallbackNonceHashes, setApprovalTelegramMessageId, listApprovalEvents, consumeCategoryApproval,
  isOwnerVerified, setGenericButtonBinds, isGenericButtonIssued, TELEGRAM_BUTTON_CATEGORIES, CATEGORY_CONSUME_DEFAULT_WINDOW_S,
} from '../db.js'
import { canonicalJson } from '../approval-envelope.js'
import { PROD_MERGE_CATEGORY, prodMergeContentHash } from '../web/owner-merge/approval-payload.js'
import { isStrictOwnerCategory, strictOwnerBinding, STRICT_OWNER_CATEGORIES } from '../web/owner-merge/strict-owner.js'
import { consumeProdMergeApproval, PROD_MERGE_CONSUME_WINDOW_S } from '../web/owner-merge/store.js'
import { GENERIC_BUTTON_CATEGORIES, isGenericButtonCategory } from '../web/approval-generic-buttons.js'
import { CREDIT_GATE_APPROVAL_CATEGORIES } from '../web/credit-gate/approval-payload.js'
import { newCallbackNonce, nonceHash } from '../web/approval-callback-data.js'
import { tryHandleApprovals, ownerNotificationsSettled } from '../web/routes/approvals.js'
import { runGit } from '../web/owner-merge/git.js'
import { listOwnerMergeEvents, PROD_MERGE_MAX_TIMEOUT_S, PROD_MERGE_MIN_TIMEOUT_S, PROD_MERGE_RATE_LIMIT, PROD_MERGE_RATE_WINDOW_S } from '../web/owner-merge/store.js'
import type { RouteContext } from '../web/routes/types.js'

vi.setConfig({ testTimeout: 60_000 })

const SRC = join(__dirname, '..')
const OWNER = '1000000001'
const STRANGER = '2000000002'
const BASE = 'a'.repeat(40)
const TIP = 'b'.repeat(40)

// --- network guard (self-tested) ----------------------------------------------------

const BLOCKED_PORTS = new Set([18800, 18899, 18996])
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost'])
const origConnect = net.Socket.prototype.connect
const origFetch = globalThis.fetch

function guardTarget(args: unknown[]): { host: string; port: number } | null {
  const first = Array.isArray(args[0]) ? (args[0] as unknown[])[0] : args[0]
  if (typeof first === 'object' && first !== null) {
    const o = first as { host?: unknown; port?: unknown; path?: unknown }
    if (typeof o.path === 'string') return { host: 'unix', port: 0 }
    const port = Number(o.port)
    if (o.host !== undefined && typeof o.host !== 'string') return null
    return Number.isInteger(port) ? { host: (o.host as string | undefined) ?? 'localhost', port } : null
  }
  const port = Number(first)
  if (!Number.isInteger(port)) return null
  return { host: typeof args[1] === 'string' ? args[1] : 'localhost', port }
}

let scratch = ''

beforeAll(() => {
  net.Socket.prototype.connect = function guarded(this: net.Socket, ...args: unknown[]) {
    const t = guardTarget(args)
    if (t === null || (t.host !== 'unix' && (!LOOPBACK.has(t.host) || BLOCKED_PORTS.has(t.port)))) {
      throw new Error(`owner-merge N3 test guard: connect to ${t ? `${t.host}:${t.port}` : 'an unreadable target'} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
  globalThis.fetch = (() => { throw new Error('owner-merge N3 test guard: fetch is not allowed') }) as typeof fetch
  // Until a creation case points it at a throwaway repo, PROJECT_ROOT is an empty scratch dir.
  scratch = state.scratch
})

afterAll(() => {
  net.Socket.prototype.connect = origConnect
  globalThis.fetch = origFetch
  if (scratch) rmSync(scratch, { recursive: true, force: true })
})

beforeEach(() => {
  initDatabase(':memory:')
})

describe('the network guard of this file (self-test)', () => {
  it('refuses a non-loopback address and the blocked test port before any connect', () => {
    expect(() => net.connect({ host: '127.0.0.1', port: 18996 })).toThrow(/refused/)
    expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
    expect(() => fetch('https://example.invalid/')).toThrow(/not allowed/)
  })
})

// --- fixtures --------------------------------------------------------------------------

function payloadText(over: Partial<Record<string, unknown>> = {}): string {
  return canonicalJson({ base_sha: BASE, branch: 'main', kind: 'prod_merge', source_ref: 'deploy/4e0013c8', tip_sha: TIP, v: 1, ...over }) as string
}

let msgId = 100

/** A pending prod_merge row with its button bound (nonces, message id), as the button path leaves it. */
function pendingRow(opts: { category?: string; payload?: string; id?: string } = {}): { id: string; approve: string; reject: string; messageId: number } {
  const id = opts.id ?? randomUUID()
  const payload = opts.payload ?? payloadText()
  createApproval({
    id, agent_id: 'ezermester', category: opts.category ?? PROD_MERGE_CATEGORY, action_description: 'merge',
    action_payload: payload, content_hash: prodMergeContentHash(payload), timeout_at: Math.floor(Date.now() / 1000) + 1800,
  })
  const approve = newCallbackNonce()
  const reject = newCallbackNonce()
  expect(setApprovalCallbackNonceHashes(id, { approved: nonceHash(approve), rejected: nonceHash(reject) })).toBe(true)
  const messageId = ++msgId
  expect(setApprovalTelegramMessageId(id, messageId)).toBe(true)
  return { id, approve, reject, messageId }
}

/** The owner (or `by`) presses a button on the row. */
function press(row: { id: string; approve: string; reject: string; messageId: number }, status: 'approved' | 'rejected', by = OWNER) {
  return resolveApprovalFromTelegram({
    id: row.id, status, ownerId: by, messageId: row.messageId, nonceHash: nonceHash(status === 'approved' ? row.approve : row.reject),
  })
}

function approvedRow(): { id: string; resolvedAt: number } {
  const row = pendingRow()
  const r = press(row, 'approved')
  expect(r.ok).toBe(true)
  return { id: row.id, resolvedAt: r.approval!.resolved_at as number }
}

function routeCtx(path: string, body: unknown, auth?: RouteContext['auth']): { ctx: RouteContext; out: { status: number; body: any } } {
  const out: { status: number; body: any } = { status: 0, body: null }
  const res: any = {
    writeHead(status: number) { out.status = status; return res },
    setHeader() { return res },
    end(chunk?: string) { if (chunk) out.body = JSON.parse(chunk) },
  }
  const url = new URL(`http://localhost:3420${path}`)
  const bodyStr = JSON.stringify(body)
  const req: any = {
    headers: {},
    on(event: string, cb: (chunk?: Buffer) => void) {
      if (event === 'data') cb(Buffer.from(bodyStr))
      if (event === 'end') cb()
    },
  }
  return { ctx: { req, res, path, method: 'POST', url, auth } as RouteContext, out }
}

async function post(path: string, body: unknown, auth?: RouteContext['auth']) {
  const c = routeCtx(path, body, auth)
  expect(await tryHandleApprovals(c.ctx)).toBe(true)
  return c.out
}

// --- the strict owner category -------------------------------------------------------------

describe('the strict owner category (D12)', () => {
  it('holds the credit-gate requests and prod_merge, nothing else; prod_merge is a Telegram button category', () => {
    // Card fe3ed181 B2: article_publish is strict-owner too (server-filed, owner button, consumed only by its own route).
    expect([...STRICT_OWNER_CATEGORIES].sort()).toEqual([...CREDIT_GATE_APPROVAL_CATEGORIES, PROD_MERGE_CATEGORY, 'article_publish', 'relayed_go'].sort())
    expect(isStrictOwnerCategory(PROD_MERGE_CATEGORY)).toBe(true)
    for (const c of ['email_send', 'data_delete', 'prod_merge ', 'PROD_MERGE', '', null, 7]) expect(isStrictOwnerCategory(c), String(c)).toBe(false)
    expect(TELEGRAM_BUTTON_CATEGORIES).toContain(PROD_MERGE_CATEGORY)
  })

  it('binds a prod_merge row only to the canonical payload its content_hash approves', () => {
    const p = payloadText()
    expect(strictOwnerBinding({ category: PROD_MERGE_CATEGORY, content_hash: prodMergeContentHash(p), action_payload: p }).bound).toBe(true)
    expect(strictOwnerBinding({ category: PROD_MERGE_CATEGORY, content_hash: prodMergeContentHash(p), action_payload: payloadText({ tip_sha: 'c'.repeat(40) }) }).bound).toBe(false)
    expect(strictOwnerBinding({ category: 'email_send', content_hash: prodMergeContentHash(p), action_payload: p })).toEqual({ bound: false, reason: 'not_strict_owner' })
  })

  it('a payload changed after the create is closed at the press as payload_mismatch, never decided', () => {
    const row = pendingRow()
    getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?').run(payloadText({ tip_sha: 'c'.repeat(40) }), row.id)
    const r = press(row, 'approved')
    expect(r).toMatchObject({ ok: false, reason: 'payload_mismatch' })
    expect(getApproval(row.id)!.status).toBe('rejected')
  })
})

// --- the consume ----------------------------------------------------------------------------

describe('consumeProdMergeApproval (D5, E8, E9)', () => {
  it('the owner-approved row is consumed once inside the window; consumed_ref is the tip; the event is consumed', () => {
    const { id, resolvedAt } = approvedRow()
    const r = consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'owner-merge', nowS: resolvedAt + PROD_MERGE_CONSUME_WINDOW_S })
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.payload.tip_sha).toBe(TIP)
    const a = getApproval(id)!
    expect([a.consumed_at, a.consumed_by, a.consumed_ref]).toEqual([resolvedAt + PROD_MERGE_CONSUME_WINDOW_S, 'owner-merge', TIP])
    expect(listApprovalEvents(id).map(e => [e.event, e.reason, e.actor, e.ref])).toEqual([['consumed', null, 'owner-merge', TIP]])
  })

  it('a rejected and a timed-out row: not_approved, with a consume_refused event', () => {
    const rej = pendingRow()
    expect(press(rej, 'rejected').ok).toBe(true)
    expect(consumeProdMergeApproval({ id: rej.id, ownerId: OWNER, consumer: 'owner-merge' })).toMatchObject({ ok: false, reason: 'not_approved' })
    const to = pendingRow()
    getDb().prepare("UPDATE approvals SET status = 'timeout', resolved_at = ? WHERE id = ?").run(Math.floor(Date.now() / 1000), to.id)
    expect(consumeProdMergeApproval({ id: to.id, ownerId: OWNER, consumer: 'owner-merge' })).toMatchObject({ ok: false, reason: 'not_approved' })
    expect(listApprovalEvents(rej.id).map(e => [e.event, e.reason])).toEqual([['consume_refused', 'not_approved']])
    expect(listApprovalEvents(to.id).map(e => [e.event, e.reason])).toEqual([['consume_refused', 'not_approved']])
    expect(getApproval(rej.id)!.consumed_at).toBeNull()
  })

  it('later than resolved_at + 900 s: expired, and the row stays unconsumed', () => {
    const { id, resolvedAt } = approvedRow()
    expect(consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'owner-merge', nowS: resolvedAt + PROD_MERGE_CONSUME_WINDOW_S + 1 }))
      .toMatchObject({ ok: false, reason: 'expired' })
    expect(getApproval(id)!.consumed_at).toBeNull()
    expect(listApprovalEvents(id).map(e => [e.event, e.reason])).toEqual([['consume_refused', 'expired']])
  })

  it('a repeated consume is already_consumed and changes nothing', () => {
    const { id, resolvedAt } = approvedRow()
    expect(consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'owner-merge', nowS: resolvedAt + 1 }).ok).toBe(true)
    const first = getApproval(id)!
    expect(consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'other', nowS: resolvedAt + 2 })).toMatchObject({ ok: false, reason: 'already_consumed' })
    const after = getApproval(id)!
    expect([after.consumed_at, after.consumed_by, after.consumed_ref]).toEqual([first.consumed_at, first.consumed_by, first.consumed_ref])
  })

  it('of two concurrent callers exactly one consumes', async () => {
    const { id, resolvedAt } = approvedRow()
    const call = async (c: string) => consumeProdMergeApproval({ id, ownerId: OWNER, consumer: c, nowS: resolvedAt + 1 })
    const results = await Promise.all([call('a'), call('b')])
    expect(results.filter(r => r.ok)).toHaveLength(1)
    expect(results.filter(r => !r.ok).map(r => (r as { reason: string }).reason)).toEqual(['already_consumed'])
    expect(listApprovalEvents(id).filter(e => e.event === 'consumed')).toHaveLength(1)
  })

  it('a credit_gate_* or an email_send row is wrong_category', () => {
    const cg = randomUUID()
    createApproval({ id: cg, agent_id: 'x', category: 'credit_gate_canary', action_description: 'x', content_hash: 'ab'.repeat(32) })
    expect(resolveApproval(cg, 'approved', 'dashboard')).toBe(true)
    const em = randomUUID()
    createApproval({ id: em, agent_id: 'x', category: 'email_send', action_description: 'x', content_hash: 'ab'.repeat(32) })
    expect(resolveApproval(em, 'approved', 'dashboard')).toBe(true)
    for (const id of [cg, em]) {
      expect(consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'owner-merge' })).toMatchObject({ ok: false, reason: 'wrong_category' })
      expect(getApproval(id)!.consumed_at).toBeNull()
      expect(listApprovalEvents(id).map(e => [e.event, e.reason])).toEqual([['consume_refused', 'wrong_category']])
    }
  })

  it('approved by PATCH (no button trace), or by another Telegram user: not_owner_verified', () => {
    const patched = pendingRow()
    // The legacy PATCH writes its own resolver (it may never write owner:telegram:) and no button trace.
    expect(resolveApproval(patched.id, 'approved', 'dashboard')).toBe(true)
    expect(getApproval(patched.id)!.status).toBe('approved')
    expect(isOwnerVerified(patched.id, OWNER)).toBe(false)
    expect(consumeProdMergeApproval({ id: patched.id, ownerId: OWNER, consumer: 'owner-merge' })).toMatchObject({ ok: false, reason: 'not_owner_verified' })

    const other = pendingRow()
    expect(press(other, 'approved', STRANGER).ok).toBe(true)
    expect(consumeProdMergeApproval({ id: other.id, ownerId: OWNER, consumer: 'owner-merge' })).toMatchObject({ ok: false, reason: 'not_owner_verified' })
    expect(getApproval(other.id)!.consumed_at).toBeNull()
  })

  it('a payload rewritten after the approval: unbound; payload and hash rewritten together: not_owner_verified', () => {
    const a = approvedRow()
    getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?').run(payloadText({ tip_sha: 'c'.repeat(40) }), a.id)
    expect(consumeProdMergeApproval({ id: a.id, ownerId: OWNER, consumer: 'owner-merge', nowS: a.resolvedAt + 1 })).toMatchObject({ ok: false, reason: 'unbound' })

    const b = approvedRow()
    const p2 = payloadText({ tip_sha: 'c'.repeat(40) })
    getDb().prepare('UPDATE approvals SET action_payload = ?, content_hash = ? WHERE id = ?').run(p2, prodMergeContentHash(p2), b.id)
    expect(consumeProdMergeApproval({ id: b.id, ownerId: OWNER, consumer: 'owner-merge', nowS: b.resolvedAt + 1 })).toMatchObject({ ok: false, reason: 'not_owner_verified' })
    expect(getApproval(b.id)!.consumed_at).toBeNull()
  })

  it('a malformed owner id or consumer is bad_request and touches nothing', () => {
    const { id } = approvedRow()
    for (const ownerId of ['', '0', '-1', 'owner', undefined as unknown as string]) {
      expect(consumeProdMergeApproval({ id, ownerId, consumer: 'owner-merge' })).toEqual({ ok: false, reason: 'bad_request' })
    }
    expect(consumeProdMergeApproval({ id, ownerId: OWNER, consumer: '' })).toEqual({ ok: false, reason: 'bad_request' })
    expect(listApprovalEvents(id)).toEqual([])
  })
})

describe('no other consume path (E7)', () => {
  it('a prod_merge row on POST /api/approvals/:id/consume is 409 wrong_category, and the generic consume refuses it', async () => {
    const { id } = approvedRow()
    const hash = getApproval(id)!.content_hash
    const out = await post(`/api/approvals/${id}/consume`, { category: PROD_MERGE_CATEGORY, content_hash: hash, consumer: 'tool' })
    expect(out.status).toBe(409)
    expect(out.body).toMatchObject({ ok: false, reason: 'wrong_category' })
    expect(consumeCategoryApproval({ id, category: PROD_MERGE_CATEGORY, contentHash: hash, consumer: 't', windowSeconds: CATEGORY_CONSUME_DEFAULT_WINDOW_S }))
      .toMatchObject({ ok: false, reason: 'wrong_category' })
    // The letter path (no category) does not take it either.
    const letter = await post(`/api/approvals/${id}/consume`, { content_hash: hash, consumer: 'tool' })
    expect(letter.status).not.toBe(200)
    expect(getApproval(id)!.consumed_at).toBeNull()
  })
})

describe('the generic button path never takes a prod_merge row (B5)', () => {
  it('prod_merge is not a generic button category, and no generic button can be issued for such a row', () => {
    expect(GENERIC_BUTTON_CATEGORIES).not.toContain(PROD_MERGE_CATEGORY)
    expect(isGenericButtonCategory(PROD_MERGE_CATEGORY)).toBe(false)
    const id = randomUUID()
    const p = payloadText()
    createApproval({ id, agent_id: 'ezermester', category: PROD_MERGE_CATEGORY, action_description: 'm', action_payload: p, content_hash: prodMergeContentHash(p), timeout_at: Math.floor(Date.now() / 1000) + 600 })
    expect(setGenericButtonBinds(id, { approved: 'a'.repeat(64), rejected: 'b'.repeat(64), bindHash: 'c'.repeat(64) })).toBe(false)
    expect(isGenericButtonIssued(id)).toBe(false)
  })

  it("the owner's press on POST /api/approvals/:id/telegram is decided by the strict path (owner trace), then consumable", async () => {
    const row = pendingRow()
    const out = await post(`/api/approvals/${row.id}/telegram`, {
      status: 'approved', resolved_by: `owner:telegram:${OWNER}`, telegram_message_id: row.messageId,
      telegram_chat_id: OWNER, telegram_chat_type: 'private', callback_nonce: row.approve, callback_protocol: 1,
    })
    expect(out.status).toBe(200)
    expect(out.body.ok).toBe(true)
    expect(getApproval(row.id)!.resolved_by).toBe(`owner:telegram:${OWNER}`)
    expect(isOwnerVerified(row.id, OWNER)).toBe(true)
    expect(isGenericButtonIssued(row.id)).toBe(false)
    expect(consumeProdMergeApproval({ id: row.id, ownerId: OWNER, consumer: 'owner-merge' }).ok).toBe(true)
  })

  it("a stranger's press is refused by the strict path (not_owner), nothing decided", async () => {
    const row = pendingRow()
    const out = await post(`/api/approvals/${row.id}/telegram`, {
      status: 'approved', resolved_by: `owner:telegram:${STRANGER}`, telegram_message_id: row.messageId,
      telegram_chat_id: STRANGER, telegram_chat_type: 'private', callback_nonce: row.approve, callback_protocol: 1,
    })
    expect(out.status).toBe(403)
    expect(out.body).toMatchObject({ ok: false, reason: 'not_owner' })
    expect(getApproval(row.id)!.status).toBe('pending')
  })
})

// --- schema ----------------------------------------------------------------------------------

describe('owner_merge_events (D11)', () => {
  it('is created on an already existing DB, and approval_events keeps its schema byte for byte', () => {
    const file = join(scratch, `existing-${randomUUID()}.db`)
    initDatabase(file)
    const sqlOf = (name: string) => (getDb().prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?").get(name) as { sql: string } | undefined)?.sql
    const eventsBefore = sqlOf('approval_events')
    expect(eventsBefore).toBeTruthy()
    // A DB from before this card: no owner_merge_events table.
    getDb().exec('DROP TABLE owner_merge_events')
    expect(sqlOf('owner_merge_events')).toBeUndefined()
    initDatabase(file)
    expect(sqlOf('owner_merge_events')).toMatch(/CHECK\(event IN \('requested','merge_started','merge_done','merge_refused','merge_failed'\)\)/)
    expect(sqlOf('approval_events')).toBe(eventsBefore)
    expect(() => getDb().prepare("INSERT INTO owner_merge_events (approval_id, event) VALUES ('x', 'consumed')").run()).toThrow(/CHECK/)
    initDatabase(':memory:')
  })
})

// --- pins (source text, not line numbers) ------------------------------------------------------

describe('pins: the D12 places use the common predicate and list', () => {
  const db = readFileSync(join(SRC, 'db.ts'), 'utf8')
  const approvals = readFileSync(join(SRC, 'web', 'routes', 'approvals.ts'), 'utf8')

  it('db.ts: button list, nonce binding, payload_mismatch, isOwnerVerified, generic-consume exclusion', () => {
    expect(db).toContain("export const TELEGRAM_BUTTON_CATEGORIES: readonly string[] = ['email_send', ...STRICT_OWNER_CATEGORIES]")
    expect(db).toContain('const creditGate = isStrictOwnerCategory(pre.category)')
    expect(db).toContain("const creditGate = pre !== undefined && isStrictOwnerCategory(pre.category)")
    expect(db).toContain('&& !strictOwnerBinding(pre).bound) {')
    expect(db).toContain('if (isStrictOwnerCategory(t.category) && !strictOwnerBinding(t).bound) return false')
    expect(db).not.toContain('isCreditGateCategory(pre.category)')
    expect(db).not.toContain('isCreditGateCategory(t.category)')
    expect(db).toMatch(/const NOT_GENERICALLY_CONSUMED: readonly string\[\] = \[[^\]]*\.\.\.CREDIT_GATE_APPROVAL_CATEGORIES, PROD_MERGE_CATEGORY, ARTICLE_PUBLISH_CATEGORY, RELAYED_GO_CATEGORY\]/)
  })

  it('approvals.ts: the credit_gate_ prefix check and the credit-gate create branch are unchanged', () => {
    expect(approvals.split('if (claimsCreditGatePrefix(cat) && !isCreditGateCategory(cat)) {').length).toBe(2)
    expect(approvals.split('    if (isCreditGateCategory(cat)) {\n      if (!CREDIT_GATE_REQUESTER_RE.test(agent_id.trim())) {').length).toBe(2)
  })

  it('the content_hash of a prod_merge row is the sha256 of the canonical payload', () => {
    const p = payloadText()
    expect(prodMergeContentHash(p)).toBe(createHash('sha256').update(p, 'utf8').digest('hex'))
  })
})

// --- creation (E1-E3, E16-E18, B6) --------------------------------------------------------------

const GIT = '/usr/bin/git'
let repoCounter = 0

function setupGit(cwd: string, args: string[]): string {
  const home = join(state.scratch, 'setup-home')
  mkdirSync(home, { recursive: true })
  return execFileSync(GIT, args, {
    cwd, encoding: 'utf8',
    env: {
      PATH: '/usr/bin:/bin', HOME: home, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid',
      ...(process.env.TMPDIR ? { TMPDIR: process.env.TMPDIR } : {}),
    },
  }).trim()
}

/** A throwaway repo on `main`: base = HEAD, tip = one commit ahead on deploy/x, orphan = an unrelated commit. */
function makeRepo(): { dir: string; base: string; tip: string; orphan: string } {
  const dir = join(state.scratch, `repo-${++repoCounter}`)
  mkdirSync(dir)
  setupGit(dir, ['init', '-q', '-b', 'main'])
  writeFileSync(join(dir, 'a.txt'), 'base\n')
  setupGit(dir, ['add', 'a.txt'])
  setupGit(dir, ['commit', '-q', '-m', 'base'])
  const base = setupGit(dir, ['rev-parse', 'HEAD'])
  setupGit(dir, ['checkout', '-q', '-b', 'deploy/x'])
  writeFileSync(join(dir, 'a.txt'), 'tip\n')
  setupGit(dir, ['commit', '-q', '-am', 'tip'])
  const tip = setupGit(dir, ['rev-parse', 'HEAD'])
  setupGit(dir, ['checkout', '-q', 'main'])
  const tree = setupGit(dir, ['rev-parse', 'HEAD^{tree}'])
  const orphan = setupGit(dir, ['commit-tree', tree, '-m', 'orphan'])
  return { dir, base, tip, orphan }
}

function createBody(r: { base: string; tip: string }, over: Partial<Record<string, unknown>> = {}, bodyOver: Record<string, unknown> = {}) {
  const payload = canonicalJson({ base_sha: r.base, branch: 'main', kind: 'prod_merge', source_ref: 'deploy/x', tip_sha: r.tip, v: 1, ...over }) as string
  return { agent_id: 'ezermester', category: PROD_MERGE_CATEGORY, action_description: 'merge deploy/x', action_payload: payload, content_hash: prodMergeContentHash(payload), ...bodyOver }
}

function prodMergeRows(): number {
  return (getDb().prepare('SELECT COUNT(*) AS n FROM approvals WHERE category = ?').get(PROD_MERGE_CATEGORY) as { n: number }).n
}

async function create(body: unknown, auth?: RouteContext['auth']) {
  const out = await post('/api/approvals', body, auth)
  await ownerNotificationsSettled()
  return out
}

describe('creating a prod_merge request (POST /api/approvals)', () => {
  let repo: { dir: string; base: string; tip: string; orphan: string }
  const spy = vi.mocked(runGit)

  beforeEach(() => {
    repo = makeRepo()
    state.root = repo.dir
    spy.mockClear()
  })

  it('a valid request makes one pending row with a requested event (declared actor on the shared token), timeout 1800 s', async () => {
    const out = await create(createBody(repo), { kind: 'token' })
    expect(out.status).toBe(201)
    const a = getApproval(out.body.id)!
    expect(a).toMatchObject({ category: PROD_MERGE_CATEGORY, status: 'pending', agent_id: 'ezermester' })
    expect((a.timeout_at as number) - a.requested_at).toBe(PROD_MERGE_MAX_TIMEOUT_S)
    expect(listOwnerMergeEvents(a.id).map(e => [e.event, e.actor, e.ref])).toEqual([['requested', 'declared:ezermester', repo.tip]])
    // Positive control for the git spy: the repo checks ran through the hardened runner.
    expect(spy.mock.calls.map(c => c[0][0])).toEqual(expect.arrayContaining(['symbolic-ref', 'rev-parse', 'merge-base']))
  })

  it('a requested timeout above 1800 s is cut to 1800 s', async () => {
    const out = await create(createBody(repo, {}, { timeout_seconds: 99999 }))
    expect(out.status).toBe(201)
    const a = getApproval(out.body.id)!
    expect((a.timeout_at as number) - a.requested_at).toBe(PROD_MERGE_MAX_TIMEOUT_S)
  })

  it.each([
    ['a repo key in the payload', (r: typeof repo) => {
      const p = `{"base_sha":"${r.base}","branch":"main","kind":"prod_merge","repo":"/tmp/x","source_ref":"deploy/x","tip_sha":"${r.tip}","v":1}`
      return { ...createBody(r), action_payload: p, content_hash: prodMergeContentHash(p) }
    }, 'repo'],
    ['a non-canonical payload', (r: typeof repo) => {
      const p = `{"base_sha": "${r.base}","branch":"main","kind":"prod_merge","source_ref":"deploy/x","tip_sha":"${r.tip}","v":1}`
      return { ...createBody(r), action_payload: p, content_hash: prodMergeContentHash(p) }
    }, 'canonical_form'],
    ['a content_hash of another payload', (r: typeof repo) => ({ ...createBody(r), content_hash: 'ab'.repeat(32) }), 'content_hash'],
    ['no content_hash', (r: typeof repo) => { const b: Record<string, unknown> = createBody(r); delete b.content_hash; return b }, 'content_hash'],
    ['a requester that is not a bare agent id', (r: typeof repo) => createBody(r, {}, { agent_id: 'Ezermester Bot' }), 'agent_id'],
    ['base_sha that is not HEAD', (r: typeof repo) => createBody(r, { base_sha: r.orphan }), 'base_sha'],
    ['tip_sha == base_sha (B6)', (r: typeof repo) => createBody(r, { tip_sha: r.base }), 'tip_sha'],
    ['a tip that is no commit', (r: typeof repo) => createBody(r, { tip_sha: 'c'.repeat(40) }), 'tip_sha'],
    ['a tip that does not descend from base', (r: typeof repo) => createBody(r, { tip_sha: r.orphan }), 'tip_sha'],
    ['a branch that is not the checked-out one', (r: typeof repo) => createBody(r, { branch: 'develop' }), 'branch'],
    ['for_agent', (r: typeof repo) => createBody(r, {}, { for_agent: 'iroda' }), 'for_agent'],
    ['owner_approved_message_id', (r: typeof repo) => createBody(r, {}, { owner_approved_message_id: 5 }), 'owner_approved_message_id'],
  ])('%s: 400 naming the field, no row, no event', async (_name, build, field) => {
    const out = await create(build(repo))
    expect(out.status).toBe(400)
    // card 2ff2428c: the v1.58.0 agent-name check answers a bad agent_id first, without a `field`
    if (field === 'agent_id') expect(out.body.error).toContain('agent_id must be an agent name')
    else expect(out.body.field).toBe(field)
    expect(prodMergeRows()).toBe(0)
    expect((getDb().prepare('SELECT COUNT(*) AS n FROM owner_merge_events').get() as { n: number }).n).toBe(0)
  })

  it('a local config key outside the allowlist: 400 repo_config with the key, and no further git call ran (no diff)', async () => {
    setupGit(repo.dir, ['config', 'core.fsmonitor', join(state.scratch, 'never-run.sh')])
    const out = await create(createBody(repo))
    expect(out.status).toBe(400)
    expect(out.body).toMatchObject({ reason: 'repo_config', key: 'core.fsmonitor' })
    expect(spy).not.toHaveBeenCalled()
    expect(prodMergeRows()).toBe(0)
  })

  it("a sub-agent's own token naming another agent_id: 403; naming itself: 201 with a token: actor", async () => {
    const denied = await create(createBody(repo), { kind: 'token', agent: 'iroda', tokenAgent: 'iroda' })
    expect(denied.status).toBe(403)
    expect(prodMergeRows()).toBe(0)
    const ok = await create(createBody(repo), { kind: 'token', agent: 'ezermester', tokenAgent: 'ezermester' })
    expect(ok.status).toBe(201)
    expect(listOwnerMergeEvents(ok.body.id).map(e => [e.event, e.actor])).toEqual([['requested', 'token:ezermester']])
  })

  it('a second request while one is pending: 409 prod_merge_pending naming the blocker; an expired one does not block', async () => {
    const first = await create(createBody(repo))
    expect(first.status).toBe(201)
    const second = await create(createBody(repo))
    expect(second.status).toBe(409)
    expect(second.body).toMatchObject({ reason: 'prod_merge_pending', blocking_id: first.body.id })
    expect(prodMergeRows()).toBe(1)
    getDb().prepare('UPDATE approvals SET timeout_at = ? WHERE id = ?').run(Math.floor(Date.now() / 1000) - 1, first.body.id)
    const third = await create(createBody(repo))
    expect(third.status).toBe(201)
    expect(prodMergeRows()).toBe(2)
  })

  it('F1 S2a: timeout_seconds 299 is 400 (no row), 300 is accepted with a 300 s deadline', async () => {
    const low = await create(createBody(repo, {}, { timeout_seconds: 299 }))
    expect(low.status).toBe(400)
    expect(low.body.field).toBe('timeout_seconds')
    expect(prodMergeRows()).toBe(0)
    const ok = await create(createBody(repo, {}, { timeout_seconds: 300 }))
    expect(ok.status).toBe(201)
    const a = getApproval(ok.body.id)!
    expect((a.timeout_at as number) - a.requested_at).toBe(PROD_MERGE_MIN_TIMEOUT_S)
  })

  it('F1 S2a: the 4th request within an hour is 429 prod_merge_rate_limited, from any requester; one older than an hour does not count', async () => {
    const ids: string[] = []
    for (let i = 0; i < PROD_MERGE_RATE_LIMIT; i++) {
      const out = await create(createBody(repo, {}, { agent_id: i === 1 ? 'iroda' : 'ezermester' }))
      expect(out.status).toBe(201)
      ids.push(out.body.id)
      // Free the 1-pending slot so only the rate limit can refuse the next one.
      getDb().prepare("UPDATE approvals SET status = 'timeout' WHERE id = ?").run(out.body.id)
    }
    const fourth = await create(createBody(repo))
    expect(fourth.status).toBe(429)
    expect(fourth.body).toMatchObject({ error: 'prod_merge_rate_limited', reason: 'prod_merge_rate_limited' })
    expect(prodMergeRows()).toBe(PROD_MERGE_RATE_LIMIT)
    // The oldest row leaves the rolling window.
    getDb().prepare('UPDATE approvals SET requested_at = ? WHERE id = ?').run(Math.floor(Date.now() / 1000) - PROD_MERGE_RATE_WINDOW_S - 5, ids[0])
    const fifth = await create(createBody(repo))
    expect(fifth.status).toBe(201)
  })

  it('F1 S4a: a request refused by the slot or the rate limit is refused before any git process starts', async () => {
    expect((await create(createBody(repo))).status).toBe(201)
    spy.mockClear()
    const pending = await create(createBody(repo))
    expect(pending.status).toBe(409)
    expect(spy).not.toHaveBeenCalled()
    getDb().prepare("UPDATE approvals SET status = 'timeout' WHERE category = ?").run(PROD_MERGE_CATEGORY)
    for (let i = 1; i < PROD_MERGE_RATE_LIMIT; i++) {
      expect((await create(createBody(repo))).status).toBe(201)
      getDb().prepare("UPDATE approvals SET status = 'timeout' WHERE category = ?").run(PROD_MERGE_CATEGORY)
    }
    spy.mockClear()
    const limited = await create(createBody(repo))
    expect(limited.status).toBe(429)
    expect(spy).not.toHaveBeenCalled()
  })

  it('of two simultaneous requests at most one row is made', async () => {
    const [a, b] = await Promise.all([create(createBody(repo)), create(createBody(repo))])
    expect([a.status, b.status].sort()).toEqual([201, 409])
    expect(prodMergeRows()).toBe(1)
  })
})
