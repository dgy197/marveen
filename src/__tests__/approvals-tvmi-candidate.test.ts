// Card 06497daa (slice 1, 4a): the routes of the single-use owner approval `tvmi_candidate_build`. Filed only by the
// fejleszto's OWN token, decided only by the owner's dashboard session with the shown hash, consumed only by that token.
// Requests go through the real gate (gateRequest) and then the real route, as web.ts chains them.
import { describe, it, expect, beforeEach, vi } from 'vitest'
import type http from 'node:http'
import { Readable } from 'node:stream'

vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), MAIN_AGENT_ID: 'fo-agens', TELEGRAM_BOT_TOKEN: '' }))
vi.mock('../web/telegram.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../web/telegram.js')>()), sendTelegramMessage: vi.fn(async () => null) }))

import { initDatabase, getApproval, getDb, listApprovals, createApproval, resolveApproval, createDashboardUser, TELEGRAM_BUTTON_CATEGORIES } from '../db.js'
import { gateRequest, SESSION_COOKIE_NAME } from '../web/auth-gate.js'
import { createSession, _clearSessionCacheForTest } from '../web/auth-sessions.js'
import { tryHandleApprovals } from '../web/routes/approvals.js'
import { GENERIC_BUTTON_CATEGORIES } from '../web/approval-generic-buttons.js'
import { teamsCardRoute } from '../web/approval-teams-card.js'

const MAIN = 'fo-agens'
const MAIN_TOKEN = 'f'.repeat(64)
const TOK: Record<string, string> = { fejleszto: 'a'.repeat(64), alfa: 'b'.repeat(64) }
const resolver = (t: string): string | null => Object.entries(TOK).find(([, v]) => v === t)?.[0] ?? null
const HASH = 'ab'.repeat(32)
const CAT = 'tvmi_candidate_build'
const FEJ = TOK.fejleszto!

type Out = { status: number; body: any }
let ownerCookie = ''

function mkReq(token: string, body: unknown, owner: boolean): http.IncomingMessage {
  const r = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]) as unknown as http.IncomingMessage
  ;(r as unknown as { headers: Record<string, string> }).headers = {
    authorization: `Bearer ${token}`,
    ...(token === MAIN_TOKEN && owner ? { cookie: `${SESSION_COOKIE_NAME}=${ownerCookie}` } : {}),
  }
  return r
}
function mkRes(out: Out): http.ServerResponse {
  const res = {
    writeHead(code: number) { out.status = code; return res },
    end(data?: unknown) { if (data !== undefined) { try { out.body = JSON.parse(String(data)) } catch { out.body = String(data) } } },
    setHeader() { return res },
  }
  return res as unknown as http.ServerResponse
}
/** gate -> route. The shared bearer carries the owner's session cookie unless owner=false. */
async function call(method: string, path: string, token: string, body?: unknown, owner = true): Promise<Out> {
  const out: Out = { status: 0, body: null }
  const req = mkReq(token, body, owner)
  const res = mkRes(out)
  const url = new URL(`http://127.0.0.1${path}`)
  const auth = await gateRequest(req, res, url, url.pathname, method, { dashboardToken: MAIN_TOKEN, resolveAgentToken: resolver, mainAgentId: MAIN })
  if (auth === null) return out
  const ctxAuth = auth.kind === 'token' ? { kind: 'token' as const, agent: auth.agent, ...(auth.tokenAgent ? { tokenAgent: auth.tokenAgent } : {}) } : undefined
  expect(await tryHandleApprovals({ req, res, path: url.pathname, method, url, auth: ctxAuth } as never)).toBe(true)
  await new Promise((r) => setImmediate(r))
  return out
}
/** The route alone with a given principal: the defence that does not rest on the gate table. */
async function routeOnly(method: string, path: string, auth: Record<string, unknown>, body: unknown): Promise<Out> {
  const out: Out = { status: 0, body: null }
  const req = mkReq('unused', body, false)
  const url = new URL(`http://127.0.0.1${path}`)
  expect(await tryHandleApprovals({ req, res: mkRes(out), path: url.pathname, method, url, auth } as never)).toBe(true)
  await new Promise((r) => setImmediate(r))
  return out
}

const fileBody = (over: Record<string, unknown> = {}) => ({
  agent_id: 'fejleszto', category: CAT, action_description: 'TvMI jelolt epites', content_hash: HASH, run_ref: 'run-1', timeout_seconds: 600, ...over,
})
const file = (over: Record<string, unknown> = {}, token = FEJ) => call('POST', '/api/approvals', token, fileBody(over))
const tvmiRows = () => listApprovals({ category: CAT, limit: 500 }).length
const ownerApprove = (id: string, hash: unknown = HASH) => call('PATCH', `/api/approvals/${id}`, MAIN_TOKEN, { status: 'approved', resolved_by: 'owner', content_hash: hash })
const consume = (id: string, token = FEJ, over: Record<string, unknown> = {}) =>
  call('POST', `/api/approvals/${id}/consume`, token, { category: CAT, content_hash: HASH, consumer: 'fejleszto', ref: 'r', ...over })
/** Filed by the token and approved by the owner's dashboard session: the one consumable shape. */
async function approved(over: Record<string, unknown> = {}): Promise<string> {
  const f = await file(over)
  expect(f.status, JSON.stringify(f.body)).toBe(201)
  const a = await ownerApprove(f.body.id as string, (over.content_hash as string | undefined) ?? HASH)
  expect(a.status, JSON.stringify(a.body)).toBe(200)
  return f.body.id as string
}

beforeEach(() => {
  initDatabase(':memory:')
  _clearSessionCacheForTest()
  ownerCookie = createSession({ userId: createDashboardUser('owner', 'x'.repeat(60)).id, username: 'owner' })
})

describe('filing: POST /api/approvals', () => {
  it.each<[string, string | null, Record<string, unknown>]>([
    ['shared bearer with an owner session, naming fejleszto', MAIN_TOKEN, {}],
    ['another agent token', TOK.alfa!, {}],
    ['the fejleszto token naming another agent_id', FEJ, { agent_id: 'alfa' }],
    ['main agent for_agent=fejleszto lane', MAIN_TOKEN, { agent_id: MAIN, for_agent: 'fejleszto' }],
    ['born approved by the main agent', MAIN_TOKEN, { owner_approved_message_id: 4711 }],
    ['born approved by the fejleszto token', FEJ, { owner_approved_message_id: 4711 }],
    ['a foreign for_agent from the fejleszto token', FEJ, { for_agent: 'alfa' }],
    ['route only: born approved from the fejleszto principal', null, { owner_approved_message_id: 4711 }],
    ['route only: a foreign for_agent from the fejleszto principal', null, { for_agent: 'alfa' }],
  ])('filing refused (403, no row): %s', async (_n, token, over) => {
    const r = token === null
      ? await routeOnly('POST', '/api/approvals', { kind: 'token', agent: 'fejleszto', tokenAgent: 'fejleszto' }, fileBody(over))
      : await file(over, token)
    expect(r.status, JSON.stringify(r.body)).toBe(403)
    expect(tvmiRows()).toBe(0)
  })

  it.each<[string, Record<string, unknown>]>([
    ['content_hash missing', { content_hash: undefined }],
    ['content_hash not sha256 hex', { content_hash: 'XYZ' }],
    ['run_ref missing', { run_ref: undefined }],
    ['run_ref empty', { run_ref: '' }],
    ['run_ref with a space', { run_ref: 'a b' }],
    ['run_ref over 128 chars', { run_ref: 'r'.repeat(129) }],
    ['timeout_seconds missing', { timeout_seconds: undefined }],
    ['timeout_seconds 0', { timeout_seconds: 0 }],
    ['timeout_seconds 1801', { timeout_seconds: 1801 }],
    ['timeout_seconds not an integer', { timeout_seconds: 1.5 }],
    ['timeout_seconds a string', { timeout_seconds: '60' }],
    ['action_payload present', { action_payload: '{}' }],
  ])('filing refused (400, no row): %s', async (_n, over) => {
    const r = await file(over)
    expect(r.status, JSON.stringify(r.body)).toBe(400)
    expect(tvmiRows()).toBe(0)
  })

  it.each([[1], [1800]])('timeout_seconds %i: 201, timeout_at = now + timeout_seconds, run_ref stored, no grant', async (secs) => {
    const r = await file({ timeout_seconds: secs, run_ref: `run-${secs}` })
    expect(r.status, JSON.stringify(r.body)).toBe(201)
    const row = getApproval(r.body.id)!
    expect(row).toMatchObject({ category: CAT, agent_id: 'fejleszto', status: 'pending', run_ref: `run-${secs}`, content_hash: HASH, for_agent: null })
    expect(Math.abs(row.timeout_at! - (row.requested_at + secs))).toBeLessThanOrEqual(1)
  })
})

describe('decision: PATCH /api/approvals/:id', () => {
  it.each<[string, () => Promise<Out>, number]>([
    ['the fejleszto token cannot approve', () => file().then((f) => call('PATCH', `/api/approvals/${f.body.id}`, FEJ, { status: 'approved', resolved_by: 'owner', content_hash: HASH })), 403],
    ['the shared bearer without an owner session cannot approve', () => file().then((f) => call('PATCH', `/api/approvals/${f.body.id}`, MAIN_TOKEN, { status: 'approved', resolved_by: 'owner', content_hash: HASH }, false)), 403],
    ['an approver session cannot decide (approver scope)', () => file().then((f) => routeOnly('PATCH', `/api/approvals/${f.body.id}`, { kind: 'approver', user: 'bela' }, { status: 'approved', resolved_by: 'bela', content_hash: HASH })), 403],
    ['the owner without the shown hash: 400', () => file().then((f) => ownerApprove(f.body.id, null)), 400],
    ['the owner with another hash: 409', () => file().then((f) => ownerApprove(f.body.id, 'cd'.repeat(32))), 409],
  ])('%s, the row stays pending', async (_n, run, expected) => {
    const r = await run()
    expect(r.status, JSON.stringify(r.body)).toBe(expected)
    expect(listApprovals({ category: CAT, limit: 5 })[0]!.status).toBe('pending')
  })

  it('the owner session with the shown hash approves, and the decision records the owner event', async () => {
    const id = await approved()
    expect(getApproval(id)).toMatchObject({ status: 'approved', resolved_by: 'dashboard_owner' })
    expect(getDb().prepare(`SELECT actor, ref FROM approval_events WHERE approval_id = ? AND event = 'decided'`).get(id)).toEqual({ actor: 'owner', ref: HASH })
  })

  it('no generic button, no Telegram button, no Teams card for this category', () => {
    expect(GENERIC_BUTTON_CATEGORIES).not.toContain(CAT)
    expect(TELEGRAM_BUTTON_CATEGORIES).not.toContain(CAT)
    const row = createApproval({ id: 'teams-1', agent_id: 'fejleszto', category: CAT, action_description: 'x', content_hash: HASH, run_ref: 'r-t' })
    const setting = (k: string) => ({ APPROVAL_TEAMS_CARDS: 'on', TEAMS_OWNER_AAD_OBJECT_ID: '11111111-2222-3333-4444-555555555555' }[k] ?? '')
    expect(teamsCardRoute(row, { setting, creds: () => null })).toEqual({ ok: false, reason: 'not_email_send' })
  })
})

describe('consume: POST /api/approvals/:id/consume', () => {
  it.each<[string, string, boolean, Record<string, unknown>]>([
    ['shared bearer naming fejleszto', MAIN_TOKEN, false, {}],
    ['shared bearer with an owner session naming fejleszto', MAIN_TOKEN, true, {}],
    ['another agent token', TOK.alfa!, true, {}],
    ['the fejleszto token naming another consumer', FEJ, true, { consumer: 'alfa' }],
  ])('only the fejleszto token consumes (403, unspent): %s', async (_n, token, owner, over) => {
    const id = await approved()
    const r = await call('POST', `/api/approvals/${id}/consume`, token, { category: CAT, content_hash: HASH, consumer: 'fejleszto', ref: 'r', ...over }, owner)
    expect(r.status, JSON.stringify(r.body)).toBe(403)
    expect(getApproval(id)!.consumed_at).toBeNull()
  })

  const sql = (q: string, ...p: unknown[]) => getDb().prepare(q).run(...p)
  const nowS = () => Math.floor(Date.now() / 1000)
  // each arrange returns the id to consume
  it.each<[string, (id: string) => Promise<string> | string, Record<string, unknown>, string]>([
    ['hash mismatch', (id) => id, { content_hash: 'cd'.repeat(32) }, 'hash_mismatch'],
    ['hash absent', (id) => id, { content_hash: undefined }, 'hash_mismatch'],
    ['after expiry', (id) => { sql('UPDATE approvals SET timeout_at = ? WHERE id = ?', nowS() - 5, id); return id }, {}, 'expired'],
    ['max_age_seconds cannot widen the window', (id) => { sql('UPDATE approvals SET resolved_at = ? WHERE id = ?', nowS() - 1900, id); return id }, { max_age_seconds: 86400 }, 'expired'],
    ['same run_ref, new id, after one was consumed', async (id) => {
      expect((await consume(id)).status).toBe(200)
      const sib = await file({ run_ref: 'run-1' })
      expect((await ownerApprove(sib.body.id)).status).toBe(200)
      return sib.body.id as string
    }, {}, 'already_consumed'],
  ])('409, row unspent: %s', async (_n, arrange, over, reason) => {
    const target = await arrange(await approved())
    const r = await consume(target, FEJ, over)
    expect(r.status, JSON.stringify(r.body)).toBe(409)
    expect(r.body.reason).toBe(reason)
    expect(getApproval(target)!.consumed_at).toBeNull()
  })

  it('a row approved any way but the owner dashboard decision is not consumable', async () => {
    const f = await file()
    expect(resolveApproval(f.body.id, 'approved', 'dashboard_owner')).toBeTruthy()
    const r = await consume(f.body.id)
    expect(r.status).toBe(409)
    expect(r.body.reason).toBe('not_approved')
    expect(getApproval(f.body.id)!.consumed_at).toBeNull()
  })

  it('happy path: file, owner approves with the shown hash, consume -> exactly the six fields; the second consume is 409', async () => {
    const id = await approved()
    const first = await consume(id)
    expect(first.status, JSON.stringify(first.body)).toBe(200)
    expect(Object.keys(first.body.approval).sort()).toEqual(['category', 'consumed_at', 'consumed_by', 'content_hash', 'id', 'status'])
    expect(first.body.approval).toMatchObject({ id, category: CAT, content_hash: HASH, status: 'approved', consumed_by: 'fejleszto' })
    expect(typeof first.body.approval.consumed_at).toBe('number')
    const second = await consume(id)
    expect(second.status).toBe(409)
    expect(second.body.reason).toBe('already_consumed')
  })
})
