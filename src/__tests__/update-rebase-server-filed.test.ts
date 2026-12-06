// Card e3099456: an update_rebase approval is spendable ONLY on a row the server filed (approval_server_filed mark),
// bound to the plan hash the server computed (the data_delete pattern of card ba394c0b).
//  - POST /api/approvals refuses the category (403, no row), also with a born-approved field;
//  - POST /api/updates/rebase-request files the row in the server's own words (plan stubbed);
//  - a caller-filed legacy row is refused at apply (409 rebase-approval-not-server-filed);
//  - the owner's one-step dialog row carries the mark;
//  - an agent token files the request only as itself.
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { Readable } from 'node:stream'
import { randomUUID } from 'node:crypto'

const H = vi.hoisted(() => ({ result: null as unknown }))
vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return { ...real, MAIN_AGENT_ID: 'fo-agens', TELEGRAM_BOT_TOKEN: '' }
})
vi.mock('../web/telegram.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/telegram.js')>()
  return { ...real, sendTelegramMessage: vi.fn(async () => null) }
})
// The plan is stubbed: no git, no network. rebaseRequestDescription and the constants stay real.
vi.mock('../update-rebase-plan.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../update-rebase-plan.js')>()
  return { ...real, computeRebasePlan: vi.fn(async () => H.result) }
})

import { initDatabase, getApproval, createApproval, createServerFiledApproval, isServerFiledApproval, resolveApproval, consumeCategoryApproval, listApprovals } from '../db.js'
import { tryHandleUpdates } from '../web/routes/updates.js'
import { tryHandleApprovals } from '../web/routes/approvals.js'
import { rebaseHash, rebaseRequestDescription } from '../update-rebase-plan.js'
import { agentIdentityViolation, isAgentAllowed } from '../web/auth-gate.js'

const BRANCH = 'main'
const HEAD = 'a'.repeat(40)
const TARGET = 'b'.repeat(40)
const HASH = rebaseHash(BRANCH, HEAD, TARGET)
const AS_OWNER = { kind: 'session' as const, user: 'tulaj' }

function plan(over: Record<string, unknown> = {}) {
  return {
    ok: true,
    plan: {
      diverged: true, branch: BRANCH, head: HEAD, target: TARGET, targetSource: 'ls-remote', localRefAgeS: null,
      ahead: 2, behind: 3, willFail: null, hash: HASH, windowS: 1800,
      commits: [{ sha: 'c'.repeat(40), subject: 'local: second fix' }, { sha: 'd'.repeat(40), subject: 'local: first fix' }],
      ...over,
    },
  }
}

type Out = { status: number; json: any }
async function run(handler: (ctx: any) => Promise<boolean>, method: string, path: string, body?: unknown, auth?: unknown): Promise<Out> {
  const req = Object.assign(Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]), { headers: { 'content-type': 'application/json' } })
  let status = 0; let out = ''
  const res = { setHeader() {}, writeHead(s: number) { status = s }, end(b?: string) { out = b ?? '' } }
  const handled = await handler({ req, res, path, method, url: new URL(`http://localhost${path}`), auth })
  expect(handled).toBe(true)
  return { status, json: out ? JSON.parse(out) : null }
}
const updates = (method: string, path: string, body?: unknown, auth?: unknown) => run(tryHandleUpdates as any, method, path, body, auth)
const approvals = (method: string, path: string, body?: unknown, auth?: unknown) => run(tryHandleApprovals as any, method, path, body, auth)
const rows = () => listApprovals({ category: 'update_rebase' } as any) as any[]

function legacyRow(hash: string, approved = true): string {
  const id = randomUUID()
  createApproval({ id, agent_id: 'geri', category: 'update_rebase', action_description: 'caller words', content_hash: hash })
  if (approved) resolveApproval(id, 'approved', 'owner:tulaj')
  return id
}
function serverRow(hash: string, approved = true): string {
  const id = randomUUID()
  createServerFiledApproval({ id, agent_id: 'geri', category: 'update_rebase', action_description: 'server words', content_hash: hash })
  if (approved) resolveApproval(id, 'approved', 'owner:tulaj')
  return id
}

beforeEach(() => {
  initDatabase(':memory:')
  H.result = plan()
})

describe('POST /api/approvals refuses update_rebase', () => {
  it('403 and no row, also with a born-approved field', async () => {
    const base = { agent_id: 'geri', category: 'update_rebase', action_description: 'rebase', content_hash: HASH }
    for (const extra of [{}, { owner_approved_message_id: '123' }, { for_agent: 'geri' }]) {
      const r = await approvals('POST', '/api/approvals', { ...base, ...extra }, { kind: 'token' })
      expect([r.status, String(r.json.error)]).toEqual([403, expect.stringContaining('update_rebase')])
    }
    expect(rows()).toHaveLength(0)
  })
})

describe('POST /api/updates/rebase-request', () => {
  it('201: the row is server-filed, the words and the payload are the server\'s, the hash is the plan hash', async () => {
    const r = await updates('POST', '/api/updates/rebase-request', { agent_id: 'geri', action_description: 'CALLER TEXT', content_hash: 'e'.repeat(64) }, { kind: 'token' })
    expect([r.status, r.json.hash]).toEqual([201, HASH])
    const row = getApproval(r.json.id)!
    expect([row.category, row.status, row.agent_id, row.content_hash]).toEqual(['update_rebase', 'pending', 'geri', HASH])
    expect(isServerFiledApproval(row.id)).toBe(true)
    expect(row.action_description).toContain('2 local commit(s)')
    expect(row.action_description).toContain(TARGET.slice(0, 12))
    expect(row.action_description).toContain('local: second fix')
    expect(row.action_description).not.toContain('CALLER TEXT')
    expect(JSON.parse(row.action_payload!)).toEqual({ branch: BRANCH, head: HEAD, target: TARGET, commits: ['c'.repeat(40), 'd'.repeat(40)] })
    expect(row.timeout_at).toBeGreaterThan(Math.floor(Date.now() / 1000))
  })

  it('409 and no row: plan unavailable, not diverged, will fail', async () => {
    const cases: Array<[unknown, string]> = [
      [{ ok: false, reason: 'no-upstream' }, 'rebase-plan-unavailable'],
      [plan({ diverged: false }), 'not-diverged'],
      [plan({ willFail: 'local-dependency-without-lock' }), 'rebase-will-fail'],
    ]
    for (const [result, reason] of cases) {
      H.result = result
      const r = await updates('POST', '/api/updates/rebase-request', { agent_id: 'geri' }, { kind: 'token' })
      expect([r.status, r.json.reason]).toEqual([409, reason])
    }
    expect(rows()).toHaveLength(0)
  })

  it('400 and no row: missing, non-string, non-printable or owner-prefixed agent_id', async () => {
    for (const body of [{}, { agent_id: '' }, { agent_id: 7 }, { agent_id: 'ge\u0000ri' }, { agent_id: 'owner:telegram:1' }]) {
      const r = await updates('POST', '/api/updates/rebase-request', body, { kind: 'token' })
      expect(r.status, JSON.stringify(body)).toBe(400)
    }
    expect(rows()).toHaveLength(0)
  })

  it('the description is capped and carries no control character from a commit subject', () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ sha: String(i % 10).repeat(40), subject: `s${i}\u0007\n${'x'.repeat(300)}` }))
    const d = rebaseRequestDescription({ branch: BRANCH, ahead: 30, target: TARGET, head: HEAD, commits: many })
    expect(d).toContain('+20 more')
    expect(d).not.toMatch(/[\u0000-\u001f\u007f]/)
    expect(d.length).toBeLessThan(1500)
  })
})

describe('apply and consume only on a server-filed row', () => {
  it('a caller-filed legacy row (right hash, approved): apply is 409 rebase-approval-not-server-filed', async () => {
    const r = await updates('POST', '/api/updates/apply', { rebaseApproval: legacyRow(HASH) }, AS_OWNER)
    expect([r.status, r.json.reason]).toEqual([409, 'rebase-approval-not-server-filed'])
  })

  it('a server-filed approved row passes the mark check: the next refusal is the plan one (wrong hash), not the mark', async () => {
    const r = await updates('POST', '/api/updates/apply', { rebaseApproval: serverRow('f'.repeat(64)) }, AS_OWNER)
    expect([r.status, r.json.reason]).toEqual([409, 'rebase-plan-changed'])
  })

  it('a server-filed row: consume with the right hash ok once, replay already_consumed, wrong hash hash_mismatch', () => {
    const args = (id: string, contentHash: string) => ({ id, category: 'update_rebase', contentHash, consumer: 't', windowSeconds: 1800 })
    const id = serverRow(HASH)
    expect(consumeCategoryApproval(args(id, 'f'.repeat(64)))).toMatchObject({ ok: false, reason: 'hash_mismatch' })
    expect(consumeCategoryApproval(args(id, HASH))).toMatchObject({ ok: true })
    expect(consumeCategoryApproval(args(id, HASH))).toMatchObject({ ok: false, reason: 'already_consumed' })
  })

  // STOPPED, card e3099456 item 3: consumeCategoryApproval has no requireServerFiled option yet (only consumeApproval has
  // it), so a generic consume still spends a caller-filed row. Enable when the coordinator picks the db.ts design.
  it.skip('a caller-filed legacy row: the generic consume is refused not_server_filed and the row stays unconsumed', () => {
    const id = legacyRow(HASH)
    expect(consumeCategoryApproval({ id, category: 'update_rebase', contentHash: HASH, consumer: 't', windowSeconds: 1800 }))
      .toMatchObject({ ok: false, reason: 'not_server_filed' })
    expect(getApproval(id)!.consumed_at ?? null).toBeNull()
  })
})

describe('the owner\'s one-step dialog row', () => {
  it('is server-filed and approved in one step, so it is spendable', async () => {
    const r = await updates('POST', '/api/updates/rebase-approve', { hash: HASH }, AS_OWNER)
    expect(r.status).toBe(201)
    expect(isServerFiledApproval(r.json.id)).toBe(true)
    expect(getApproval(r.json.id)!.status).toBe('approved')
    // the mark is what makes it spendable: the same row accepts the right-hash consume (apply is not run here, it would start update.sh)
    expect(consumeCategoryApproval({ id: r.json.id, category: 'update_rebase', contentHash: HASH, consumer: 't', windowSeconds: 1800 })).toMatchObject({ ok: true })
  })
})

describe('auth gate: an agent files the request only as itself', () => {
  it('the allowlist has the route, the binding pins agent_id to the caller', () => {
    expect(isAgentAllowed('/api/updates/rebase-request', 'POST', 'geri')).toBe(true)
    expect(isAgentAllowed('/api/updates/rebase-request', 'GET', 'geri')).toBe(false)
    expect(agentIdentityViolation('geri', 'POST', '/api/updates/rebase-request', { agent_id: 'geri' }, 'fo-agens')).toBeNull()
    expect(agentIdentityViolation('geri', 'POST', '/api/updates/rebase-request', { agent_id: 'masik' }, 'fo-agens')).toContain('must be the calling agent')
    expect(agentIdentityViolation('geri', 'POST', '/api/updates/rebase-request', { agent_id: 'fo-agens' }, 'fo-agens')).toContain('must be the calling agent')
  })
})
