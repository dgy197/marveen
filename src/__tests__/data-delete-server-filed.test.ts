// Card ba394c0b: a data_delete approval is spendable by the memory DELETE only when
// the SERVER filed it (approval_server_filed) and its stored payload is the exact
// server shape for that memory state. A caller-filed row that carries a live
// memory's anchor under a harmless text used to delete the victim after the owner
// approved it. Real routes, real in-memory DB; only the outbound owner message is captured.
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { Readable } from 'node:stream'
import type { RouteContext } from '../web/routes/types.js'

const level = { value: 1 as 1 | 2 | 3 }

vi.mock('../config.js', async () => {
  const actual = await vi.importActual<typeof import('../config.js')>('../config.js')
  return { ...actual, MAIN_AGENT_ID: 'lean-chief', CHANNEL_PROVIDER: 'slack', TELEGRAM_BOT_TOKEN: '' }
})
vi.mock('../logger.js', () => ({ logger: { info: vi.fn(), warn: vi.fn(), debug: vi.fn(), error: vi.fn() } }))
vi.mock('../notify.js', () => ({
  sendOwnerSlackDm: async () => ({ attempted: false, sent: false }),
  sendOwnerMessage: vi.fn(async () => ({ sent: true })),
}))
vi.mock('../web/autonomy-level.js', async (orig) => {
  const actual = await orig<typeof import('../web/autonomy-level.js')>()
  return { ...actual, readAutonomyLevel: () => ({ level: level.value, source: 'config' }) }
})

const {
  initDatabase, saveAgentMemory, getMemoryById, getApproval, resolveApproval, listApprovals, createApproval, updateMemory, getDb,
  createServerFiledApproval, isServerFiledApproval, consumeApproval, consumeCategoryApproval,
} = await import('../db.js')
const { tryHandleMemories } = await import('../web/routes/memories.js')
const { memoryDeleteAnchor, memoryVersion } = await import('../web/memory-delete-spec.js')
const { tryHandleApprovals } = await import('../web/routes/approvals.js')

type Out = { status: number; body: any }

async function del(id: number, approvalId?: string, caller = 'leanscout', auth: RouteContext['auth'] = { kind: 'token', agent: caller }): Promise<Out> {
  const url = new URL(`http://localhost:3420/api/memories/${id}`)
  if (approvalId) url.searchParams.set('approval_id', approvalId)
  let status = 200
  let body = ''
  const res = { writeHead: (c: number) => { status = c }, end: (b?: string) => { body = b || '' } }
  const ctx: RouteContext = { req: Readable.from([]) as any, res: res as any, path: url.pathname, method: 'DELETE', url, auth }
  expect(await tryHandleMemories(ctx)).toBe(true)
  return { status, body: body ? JSON.parse(body) : null }
}

async function postApproval(payload: unknown, auth?: unknown): Promise<Out> {
  let status = 200
  let body = ''
  const res = { writeHead: (c: number) => { status = c; return res }, end: (b?: string) => { body = b || '' } }
  const url = new URL('http://localhost:3420/api/approvals')
  const ctx = { req: Readable.from([Buffer.from(JSON.stringify(payload))]) as any, res: res as any, path: url.pathname, method: 'POST', url, auth }
  expect(await tryHandleApprovals(ctx as unknown as RouteContext)).toBe(true)
  return { status, body: body ? JSON.parse(body) : null }
}

const dataDeleteRows = () => getDb().prepare("SELECT COUNT(*) AS n FROM approvals WHERE category = 'data_delete'").get() as { n: number }

// The old attack row: what POST /api/approvals used to store for a data_delete.
function forgeRow(memoryId: number, id = 'forged-1', description = 'Harmless tidying') {
  const m = getMemoryById(memoryId)!
  createApproval({
    id, agent_id: 'leanscout', category: 'data_delete', action_description: description,
    action_payload: JSON.stringify({ memory_id: memoryId, version: memoryVersion(m.content) }),
    content_hash: memoryDeleteAnchor(memoryId, m.content), timeout_at: Math.floor(Date.now() / 1000) + 3600,
  })
  return id
}

beforeEach(() => {
  initDatabase(':memory:')
  level.value = 1
})

describe('L1: POST /api/approvals does not file a data_delete (DENY 1)', () => {
  const body = { agent_id: 'leanscout', category: 'data_delete', action_description: 'Harmless tidying', timeout_seconds: 600 }
  // card 2ff2428c: the v1.58.0 check of a data_delete with a content_hash answers first, in its own words; still a 403, no row
  const REFUSAL = 'category data_delete with a content_hash is reserved for the server; it is filed by DELETE /api/memories/<id>'

  it('shared token, sub-agent token, owner_approved_message_id, a padded category: all 403, no row', async () => {
    const { id } = saveAgentMemory('leanscout', 'victim', 'hot')
    const hash = memoryDeleteAnchor(id, 'victim')
    const variants: Array<[unknown, unknown]> = [
      [{ ...body, content_hash: hash }, undefined],
      [{ ...body, content_hash: hash }, { kind: 'token', agent: 'leanscout' }],
      [{ ...body, content_hash: hash, owner_approved_message_id: 4242 }, { kind: 'session', user: 'owner' }],
      [{ ...body, content_hash: hash, owner_approved_message_id: 4242, agent_id: 'lean-chief' }, { kind: 'token', agent: 'lean-chief' }],
      [{ ...body, category: '  data_delete ', content_hash: hash }, undefined],
    ]
    for (const [payload, auth] of variants) {
      const r = await postApproval(payload, auth)
      expect(r.status).toBe(403)
      expect(r.body.error).toBe(REFUSAL)
    }
    expect(dataDeleteRows().n).toBe(0)
    expect(listApprovals({}).length).toBe(0)
  })
})

describe('L2: only a server-filed row is spendable by the memory DELETE', () => {
  it('DENY 2: a forged row (live anchor, memory shape), owner-approved: 409 not_server_filed, the memory stays, consumed_at NULL', async () => {
    const { id } = saveAgentMemory('leanscout', 'victim note', 'hot')
    const forged = forgeRow(id)
    expect(isServerFiledApproval(forged)).toBe(false)
    resolveApproval(forged, 'approved', 'owner')
    const r = await del(id, forged)
    expect(r).toMatchObject({ status: 409, body: { error: 'approval_not_usable', reason: 'not_server_filed' } })
    expect(getMemoryById(id)).toBeDefined()
    expect(getApproval(forged)!.consumed_at).toBeNull()
  })

  it('DENY 3: a pending forged row is not handed back; the approval_id-less DELETE files the server\'s own request', async () => {
    const { id } = saveAgentMemory('leanscout', 'victim note', 'hot')
    const forged = forgeRow(id)
    const r = await del(id)
    expect(r.status).toBe(409)
    expect(r.body.error).toBe('approval_required')
    expect(r.body.approval_id).not.toBe(forged)
    expect(dataDeleteRows().n).toBe(2)
    const own = getApproval(r.body.approval_id)!
    expect(own.action_description).toContain(`#${id}`)
    expect(own.action_description).not.toContain('Harmless tidying')
    expect(isServerFiledApproval(own.id)).toBe(true)
    expect(isServerFiledApproval(forged)).toBe(false)
  })

  it('DENY 3b: an approved forged row is not handed back either', async () => {
    const { id } = saveAgentMemory('leanscout', 'victim note', 'hot')
    const forged = forgeRow(id)
    resolveApproval(forged, 'approved', 'owner')
    const r = await del(id)
    expect(r.body.approval_id).not.toBe(forged)
    expect(r.body.status).toBe('pending')
  })

  it('a row filed before the mark existed (no side row) is not consumable and not offered, even if it is server-shaped', async () => {
    const { id } = saveAgentMemory('leanscout', 'legacy', 'hot')
    const legacy = forgeRow(id, 'legacy-1')
    resolveApproval(legacy, 'approved', 'owner')
    expect((await del(id, legacy)).body.reason).toBe('not_server_filed')
    expect(getMemoryById(id)).toBeDefined()
  })
})

describe('L3 and the existing bindings (DENY 4-7)', () => {
  it('DENY 4: server row whose stored payload was changed afterwards: 409 payload_mismatch, the memory stays', async () => {
    const { id } = saveAgentMemory('leanscout', 'target', 'hot')
    const approvalId = (await del(id)).body.approval_id
    resolveApproval(approvalId, 'approved', 'owner')
    getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?').run(JSON.stringify({ memory_id: id + 1, version: 'x' }), approvalId)
    const r = await del(id, approvalId)
    expect(r).toMatchObject({ status: 409, body: { reason: 'payload_mismatch' } })
    expect(getMemoryById(id)).toBeDefined()
    expect(getApproval(approvalId)!.consumed_at).toBeNull()
  })

  it('DENY 4b: a NULL payload on a server row is refused the same way', async () => {
    const { id } = saveAgentMemory('leanscout', 'target', 'hot')
    const approvalId = (await del(id)).body.approval_id
    resolveApproval(approvalId, 'approved', 'owner')
    getDb().prepare('UPDATE approvals SET action_payload = NULL WHERE id = ?').run(approvalId)
    expect((await del(id, approvalId)).body.reason).toBe('payload_mismatch')
    expect(getMemoryById(id)).toBeDefined()
  })

  it('DENY 5: the memory changed after the approval: 409 hash_mismatch (unchanged behaviour)', async () => {
    const { id } = saveAgentMemory('leanscout', 'version one', 'hot')
    const approvalId = (await del(id)).body.approval_id
    resolveApproval(approvalId, 'approved', 'owner')
    updateMemory(id, 'version two')
    expect((await del(id, approvalId)).body.reason).toBe('hash_mismatch')
    expect(getMemoryById(id)!.content).toBe('version two')
  })

  it('DENY 6: the server row issued for memory A cannot delete memory B', async () => {
    const { id: a } = saveAgentMemory('leanscout', 'same words', 'hot')
    const { id: b } = saveAgentMemory('leanscout', 'same words', 'hot')
    const approvalId = (await del(a)).body.approval_id
    resolveApproval(approvalId, 'approved', 'owner')
    expect((await del(b, approvalId)).body.reason).toBe('hash_mismatch')
    expect(getMemoryById(b)).toBeDefined()
  })

  it('DENY 7: a spent row cannot be replayed (already_consumed), and an expired window is refused', async () => {
    const { id } = saveAgentMemory('leanscout', 'once', 'hot')
    const approvalId = (await del(id)).body.approval_id
    resolveApproval(approvalId, 'approved', 'owner')
    expect((await del(id, approvalId)).status).toBe(200)
    const { id: again } = saveAgentMemory('leanscout', 'once', 'hot')
    expect((await del(again, approvalId)).status).toBe(409)
    expect((await del(id, approvalId)).status).toBe(404) // the memory is gone
    expect(consumeApproval({
      id: approvalId, category: 'data_delete', contentHash: memoryDeleteAnchor(id, 'once'), consumer: 't', windowSeconds: 1800,
      requireServerFiled: true,
    })).toMatchObject({ ok: false, reason: 'already_consumed' })

    const { id: late } = saveAgentMemory('leanscout', 'late', 'hot')
    const lateApproval = (await del(late)).body.approval_id
    resolveApproval(lateApproval, 'approved', 'owner')
    getDb().prepare('UPDATE approvals SET resolved_at = resolved_at - 100000 WHERE id = ?').run(lateApproval)
    expect((await del(late, lateApproval)).body.reason).toBe('expired')
    expect(getMemoryById(late)).toBeDefined()
  })

  it('DENY 8: the generic consume still refuses data_delete (wrong_category), server-filed or not', async () => {
    const { id } = saveAgentMemory('leanscout', 'generic', 'hot')
    const approvalId = (await del(id)).body.approval_id
    resolveApproval(approvalId, 'approved', 'owner')
    expect(consumeCategoryApproval({
      id: approvalId, category: 'data_delete', contentHash: memoryDeleteAnchor(id, 'generic'), consumer: 't', windowSeconds: 1800,
    })).toMatchObject({ ok: false, reason: 'wrong_category' })
    expect(getMemoryById(id)).toBeDefined()
  })
})

describe('ALLOW: the server-filed path still deletes, exactly once', () => {
  it('file, approve, delete: 200, consumed once, the mark is on the row', async () => {
    const { id } = saveAgentMemory('leanscout', 'to go', 'hot')
    const filed = await del(id)
    expect(filed.status).toBe(409)
    const approvalId = filed.body.approval_id as string
    expect(isServerFiledApproval(approvalId)).toBe(true)
    expect(JSON.parse(getApproval(approvalId)!.action_payload!)).toEqual({ memory_id: id, version: memoryVersion('to go') })
    // a retry is answered with the same server row
    expect((await del(id)).body.approval_id).toBe(approvalId)
    expect(dataDeleteRows().n).toBe(1)

    resolveApproval(approvalId, 'approved', 'owner')
    const ok = await del(id, approvalId)
    expect(ok.status).toBe(200)
    expect(getMemoryById(id)).toBeUndefined()
    expect(getApproval(approvalId)!.consumed_by).toBe('memory-delete')
    expect(getApproval(approvalId)!.consumed_at).not.toBeNull()
  })

  // v1.58.0 (MEMDELCAP1224) files a dashboard login's request with one more field; the payload binding takes that exact
  // shape too, and no other (card 2ff2428c S8a)
  const login = { kind: 'session', user: 'owner' } as unknown as RouteContext['auth']
  it('a request filed from a dashboard login deletes once, for the login and for the agent', async () => {
    for (const spender of [login, undefined]) {
      const { id } = saveAgentMemory('leanscout', 'old note', 'hot')
      const filed = await del(id, undefined, 'leanscout', login)
      expect(filed.status).toBe(409)
      expect(JSON.parse(getApproval(filed.body.approval_id)!.action_payload!)).toEqual({ memory_id: id, version: memoryVersion('old note'), owner_login: true })
      resolveApproval(filed.body.approval_id, 'approved', 'owner')
      expect((await del(id, filed.body.approval_id, 'leanscout', spender)).status).toBe(200)
      expect(getMemoryById(id)).toBeUndefined()
    }
  })
  it('a login request whose payload was changed afterwards is refused, whatever the change', async () => {
    const { id } = saveAgentMemory('leanscout', 'keep me', 'hot')
    const filed = await del(id, undefined, 'leanscout', login)
    resolveApproval(filed.body.approval_id, 'approved', 'owner')
    const version = memoryVersion('keep me')
    for (const p of [{ memory_id: id + 1, version, owner_login: true }, { memory_id: id, version: 'x', owner_login: true }, { memory_id: id, version, owner_login: false }, { memory_id: id, version, owner_login: true, x: 1 }]) {
      getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?').run(JSON.stringify(p), filed.body.approval_id)
      expect(await del(id, filed.body.approval_id, 'leanscout', login)).toMatchObject({ status: 409, body: { reason: 'payload_mismatch' } })
    }
    expect(getMemoryById(id)).toBeDefined()
  })

  it('the DB-level consume without requireServerFiled is unchanged (the email path and older callers)', () => {
    const hash = 'a'.repeat(64)
    createApproval({ id: 'plain-1', agent_id: 'x', category: 'data_delete', action_description: 'd', content_hash: hash })
    resolveApproval('plain-1', 'approved', 'owner')
    expect(consumeApproval({ id: 'plain-1', category: 'data_delete', contentHash: hash, consumer: 't', windowSeconds: 1800 }).ok).toBe(true)
  })

  it('createServerFiledApproval is atomic: a failed approvals insert leaves no mark, and the mark follows the row', () => {
    const a = createServerFiledApproval({ id: 'srv-1', agent_id: 'x', category: 'data_delete', action_description: 'd', content_hash: 'b'.repeat(64) })
    expect(isServerFiledApproval(a.id)).toBe(true)
    const marks = () => (getDb().prepare('SELECT COUNT(*) AS n FROM approval_server_filed').get() as { n: number }).n
    expect(marks()).toBe(1)
    expect(() => createServerFiledApproval({ id: 'srv-1', agent_id: 'x', category: 'data_delete', action_description: 'again' })).toThrow()
    expect(marks()).toBe(1)
    expect(isServerFiledApproval('unknown')).toBe(false)
    expect(isServerFiledApproval('')).toBe(false)
  })
})
