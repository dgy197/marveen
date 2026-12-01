import { describe, it, expect, beforeEach } from 'vitest'
import { createHash, randomBytes } from 'node:crypto'
import {
  initDatabase, getDb, createApproval, getApproval, listApprovals, resolveApproval, getMemoryById,
  setApprovalTelegramMessageId, setApprovalCallbackNonceHashes, resolveApprovalFromTelegram,
  setGenericButtonBinds, resolveGenericApprovalFromTelegram, isGenericButtonIssued, isOwnerVerified,
  consumeApproval, consumeCategoryApproval,
  TELEGRAM_BUTTON_CATEGORIES, STANDING_DECISION_CATEGORIES,
} from '../db.js'
import {
  GENERIC_BUTTON_CATEGORIES, isGenericButtonCategory, genericBinding, genericMemoryDeleteAnchor, genericMemoryVersion,
} from '../web/approval-generic-buttons.js'
import { CREDIT_GATE_APPROVAL_CATEGORIES } from '../web/credit-gate/approval-payload.js'

// 5f6677b1 N1: the DB side of the generic Telegram buttons. Their own table
// (approval_generic_buttons) keeps per button only sha256(nonceHash ':'
// bind_hash); a press decides through one conditional UPDATE inside a BEGIN
// IMMEDIATE transaction that re-derives the bound content from the row (and,
// for a data_delete, the live memory). The email_send / credit-gate path is
// never touched in either direction.
const HASH = 'cd'.repeat(32)
const OTHER_HASH = 'ef'.repeat(32)
const OWNER = '1000000001'
const MSG = 4242
const NOW = Math.floor(Date.now() / 1000)

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')
const newNonce = () => randomBytes(16).toString('base64url')

function generic(id: string, opts: {
  category?: string; hash?: string | null; payload?: string | null; description?: string; timeoutAt?: number | null
} = {}) {
  const payload = opts.payload === undefined ? '{"skill":"x"}' : opts.payload
  return createApproval({
    id,
    agent_id: 'marveen',
    category: opts.category ?? 'skill_patch',
    action_description: opts.description ?? 'Skill javítás: a buktatók szakasza',
    action_payload: payload,
    // B1: a generic row is bound only when its content_hash is the sha256 of its payload.
    content_hash: opts.hash === undefined ? (typeof payload === 'string' ? sha(payload) : HASH) : opts.hash,
    timeout_at: opts.timeoutAt === undefined ? NOW + 600 : opts.timeoutAt,
  })
}

function memory(content: string, agent = 'leanscout', tier = 'warm'): number {
  const info = getDb().prepare(
    "INSERT INTO memories (chat_id, content, sector, salience, created_at, accessed_at, agent_id, category) VALUES ('t', ?, 'semantic', 1.0, ?, ?, ?, ?)",
  ).run(content, NOW, NOW, agent, tier)
  return Number(info.lastInsertRowid)
}

// A data_delete exactly as routes/memories.ts files it.
function deleteRequest(id: string, memoryId: number, opts: { timeoutAt?: number } = {}) {
  const version = genericMemoryVersion(getMemoryById(memoryId)!.content)
  return createApproval({
    id,
    agent_id: 'leanscout',
    category: 'data_delete',
    action_description: 'Emlék végleges törlése (szerver szövege)',
    action_payload: JSON.stringify({ memory_id: memoryId, version }),
    content_hash: genericMemoryDeleteAnchor(memoryId, version),
    timeout_at: opts.timeoutAt === undefined ? NOW + 600 : opts.timeoutAt,
  })
}

function bindOf(id: string): string {
  const b = genericBinding(getApproval(id)!, getMemoryById)
  if (!b.bound) throw new Error(`not bound: ${b.reason}`)
  return b.bindHash
}

// Issues both buttons the way the notifier will: binds first, then the message id.
function issue(id: string) {
  const approveNonce = newNonce()
  const rejectNonce = newNonce()
  const bindHash = bindOf(id)
  expect(setGenericButtonBinds(id, { approved: sha(approveNonce), rejected: sha(rejectNonce), bindHash, nowS: NOW })).toBe(true)
  expect(setApprovalTelegramMessageId(id, MSG)).toBe(true)
  return { approveNonce, rejectNonce, approveHash: sha(approveNonce), rejectHash: sha(rejectNonce), bindHash }
}

function press(id: string, nonceHash: string, over: Partial<Parameters<typeof resolveGenericApprovalFromTelegram>[0]> = {}) {
  return resolveGenericApprovalFromTelegram({ id, status: 'approved', ownerId: OWNER, messageId: MSG, nonceHash, nowS: NOW, ...over })
}

const fullRow = (id: string) => getDb().prepare('SELECT * FROM approvals WHERE id = ?').get(id)
const binds = (id: string) => getDb().prepare(
  'SELECT approve_bind, reject_bind, bind_hash, issued_at FROM approval_generic_buttons WHERE approval_id = ?',
).get(id) as { approve_bind: string | null; reject_bind: string | null; bind_hash: string; issued_at: number } | undefined
const traceCount = () => (getDb().prepare('SELECT count(*) AS n FROM approval_owner_resolutions').get() as { n: number }).n

beforeEach(() => {
  initDatabase(':memory:')
})

describe('the generic category list (Brainy S3, v1)', () => {
  it('is exactly the S3 list plus payment (Gyuri), frozen', () => {
    expect([...GENERIC_BUTTON_CATEGORIES]).toEqual([
      'data_delete', 'kanban_archive_done', 'kanban_stuck_nudge', 'kanban_restructure', 'memory_maintenance',
      'routine_trivial_fix', 'deploy_retry', 'skill_patch', 'external_skill_adoption', 'payment',
    ])
    expect(Object.isFrozen(GENERIC_BUTTON_CATEGORIES)).toBe(true)
    expect(isGenericButtonCategory('payment')).toBe(true)
  })

  it('is disjoint from every path of its own and from the categories left out on purpose', () => {
    const excluded = [
      ...TELEGRAM_BUTTON_CATEGORIES, ...STANDING_DECISION_CATEGORIES, ...CREDIT_GATE_APPROVAL_CATEGORIES,
      'email_send', 'email_standing_recipient', 'external_message', 'update_rebase', 'second_review',
      'publish_content', 'permission_change', 'email_standing_templates', 'credential_alias',
    ]
    for (const c of excluded) {
      expect(GENERIC_BUTTON_CATEGORIES, c).not.toContain(c)
      expect(isGenericButtonCategory(c), c).toBe(false)
    }
    for (const c of GENERIC_BUTTON_CATEGORIES) expect(c.startsWith('credit_gate_'), c).toBe(false)
  })

  it('fails closed on anything that is not exactly a listed name', () => {
    for (const c of [undefined, null, 1, {}, ['skill_patch'], '', 'uj_kategoria_x', 'SKILL_PATCH', ' skill_patch', 'skill_patch ', 'credit_gate_canary']) {
      expect(isGenericButtonCategory(c), String(c)).toBe(false)
    }
  })
})

describe('schema (5f6677b1)', () => {
  it('has its own table with exactly these columns, and no new approvals column', () => {
    const cols = (getDb().prepare('PRAGMA table_info(approval_generic_buttons)').all() as { name: string }[]).map((c) => c.name)
    expect(cols).toEqual(['approval_id', 'approve_bind', 'reject_bind', 'bind_hash', 'issued_at'])
    const approvalCols = (getDb().prepare('PRAGMA table_info(approvals)').all() as { name: string }[]).map((c) => c.name)
    expect(approvalCols.some((c) => /bind/.test(c))).toBe(false)
  })
})

describe('setGenericButtonBinds', () => {
  it('issues once for a pending, hash-carrying generic row; stores only the bound values; legacy columns stay NULL', () => {
    generic('g1')
    const { approveHash, rejectHash, bindHash } = issue('g1')
    expect(isGenericButtonIssued('g1')).toBe(true)
    const b = binds('g1')!
    expect(b.bind_hash).toBe(bindHash)
    expect(b.approve_bind).toBe(sha(`${approveHash}:${bindHash}`))
    expect(b.reject_bind).toBe(sha(`${rejectHash}:${bindHash}`))
    expect([b.approve_bind, b.reject_bind]).not.toContain(approveHash)
    expect([b.approve_bind, b.reject_bind]).not.toContain(rejectHash)
    const legacy = getDb().prepare('SELECT callback_nonce_hash_approve AS a, callback_nonce_hash_reject AS r FROM approvals WHERE id = ?').get('g1')
    expect(legacy).toEqual({ a: null, r: null })
  })

  it('issues at most once', () => {
    generic('g1')
    const bindHash = bindOf('g1')
    expect(setGenericButtonBinds('g1', { approved: sha('a'), rejected: sha('r'), bindHash, nowS: NOW })).toBe(true)
    const first = binds('g1')
    expect(setGenericButtonBinds('g1', { approved: sha('a2'), rejected: sha('r2'), bindHash, nowS: NOW })).toBe(false)
    expect(binds('g1')).toEqual(first)
  })

  it('refuses malformed hashes, two equal hashes, and a bind hash that is not the row\'s content', () => {
    generic('g1')
    const bindHash = bindOf('g1')
    const nonce = newNonce()
    for (const p of [
      { approved: nonce, rejected: sha('r'), bindHash },
      { approved: sha('a'), rejected: 'zz'.repeat(32), bindHash },
      { approved: sha('a'), rejected: sha('a'), bindHash },
      { approved: sha('a'), rejected: sha('r'), bindHash: 'nope' },
      { approved: sha('a'), rejected: sha('r'), bindHash: OTHER_HASH },
      { approved: sha('a').toUpperCase(), rejected: sha('r'), bindHash },
    ]) {
      expect(setGenericButtonBinds('g1', { ...p, nowS: NOW })).toBe(false)
    }
    expect(isGenericButtonIssued('g1')).toBe(false)
  })

  it('refuses every row a generic button may not decide, and writes nothing for it', () => {
    generic('nohash', { hash: null }) // S2-b: hash-less keeps the plain path
    generic('mail', { category: 'email_send' })
    generic('unknown', { category: 'uj_kategoria_x' })
    generic('standing', { category: 'email_standing_recipient' })
    generic('publish', { category: 'publish_content' })
    generic('payment-nohash', { category: 'payment', hash: null })
    generic('expired', { timeoutAt: NOW - 1 })
    generic('atdeadline', { timeoutAt: NOW })
    generic('nodeadline', { timeoutAt: null })
    generic('decided')
    expect(resolveApproval('decided', 'rejected', 'dashboard')).toBe(true)
    generic('stamped')
    expect(setApprovalTelegramMessageId('stamped', 77)).toBe(true)
    for (const id of ['nohash', 'mail', 'unknown', 'standing', 'publish', 'payment-nohash', 'expired', 'atdeadline', 'nodeadline', 'decided', 'stamped']) {
      // A bind hash computed as if the row were listed: the refusal must not depend on the caller.
      const r = getApproval(id)!
      const fake = genericBinding({ ...r, category: 'skill_patch', content_hash: r.content_hash ?? sha(r.action_payload ?? '') }, getMemoryById)
      const bindHash = fake.bound ? fake.bindHash : OTHER_HASH
      expect(setGenericButtonBinds(id, { approved: sha('a'), rejected: sha('r'), bindHash, nowS: NOW }), id).toBe(false)
      expect(isGenericButtonIssued(id), id).toBe(false)
    }
    expect(setGenericButtonBinds('missing', { approved: sha('a'), rejected: sha('r'), bindHash: OTHER_HASH, nowS: NOW })).toBe(false)
  })

  it('refuses a row that already carries legacy button hashes', () => {
    generic('g1')
    getDb().prepare('UPDATE approvals SET callback_nonce_hash_approve = ? WHERE id = ?').run(sha('legacy'), 'g1')
    expect(setGenericButtonBinds('g1', { approved: sha('a'), rejected: sha('r'), bindHash: bindOf('g1'), nowS: NOW })).toBe(false)
  })

  it('data_delete: only the server-filed memory shape of a live memory in that version', () => {
    const m = memory('Ez egy emlék, amit törölni kell.')
    deleteRequest('d1', m)
    expect(genericBinding(getApproval('d1')!, getMemoryById)).toMatchObject({ bound: true })
    const version = genericMemoryVersion('Ez egy emlék, amit törölni kell.')
    const anchor = genericMemoryDeleteAnchor(m, version)
    const shapes: [string, string | null, string][] = [
      ['free text', null, anchor],
      ['spaced', JSON.stringify({ memory_id: m, version }, null, 1), anchor],
      ['swapped keys', JSON.stringify({ version, memory_id: m }), anchor],
      ['extra key', JSON.stringify({ memory_id: m, version, path: '/x' }), anchor],
      ['duplicate key', `{"memory_id":${m + 1},"memory_id":${m},"version":"${version}"}`, anchor],
      ['string id', JSON.stringify({ memory_id: String(m), version }), anchor],
      ['float id', `{"memory_id":${m}.0,"version":"${version}"}`, anchor],
      ['upper version', JSON.stringify({ memory_id: m, version: version.toUpperCase() }), anchor],
      ['wrong anchor', JSON.stringify({ memory_id: m, version }), OTHER_HASH],
    ]
    for (const [name, payload, hash] of shapes) {
      createApproval({ id: `s-${name}`, agent_id: 'x', category: 'data_delete', action_description: 'Törlés', action_payload: payload, content_hash: hash, timeout_at: NOW + 600 })
      expect(genericBinding(getApproval(`s-${name}`)!, getMemoryById), name).toEqual({ bound: false, reason: 'not_memory_shape' })
      expect(setGenericButtonBinds(`s-${name}`, { approved: sha('a'), rejected: sha('r'), bindHash: OTHER_HASH, nowS: NOW }), name).toBe(false)
    }
    // The memory changed or vanished before the buttons went out.
    const bindHash = bindOf('d1')
    getDb().prepare('UPDATE memories SET content = ? WHERE id = ?').run('Átírt tartalom', m)
    expect(genericBinding(getApproval('d1')!, getMemoryById)).toEqual({ bound: false, reason: 'memory_changed' })
    expect(setGenericButtonBinds('d1', { approved: sha('a'), rejected: sha('r'), bindHash, nowS: NOW })).toBe(false)
    getDb().prepare('DELETE FROM memories WHERE id = ?').run(m)
    expect(genericBinding(getApproval('d1')!, getMemoryById)).toEqual({ bound: false, reason: 'memory_missing' })
    expect(isGenericButtonIssued('d1')).toBe(false)
  })
})

describe('resolveGenericApprovalFromTelegram', () => {
  it('the approve button approves: owner attribution, both binds cleared, the issue row kept, no owner-verified trace', () => {
    generic('g1')
    const { approveHash, bindHash } = issue('g1')
    const r = press('g1', approveHash)
    expect(r).toMatchObject({ ok: true, approval: { id: 'g1', status: 'approved', resolved_at: NOW, resolved_by: `owner:telegram:${OWNER}` } })
    expect(binds('g1')).toMatchObject({ approve_bind: null, reject_bind: null, bind_hash: bindHash })
    expect(isGenericButtonIssued('g1')).toBe(true)
    expect(traceCount()).toBe(0)
    expect(isOwnerVerified('g1')).toBe(false)
    expect(isOwnerVerified('g1', OWNER)).toBe(false)
  })

  it('the reject button rejects', () => {
    generic('g1')
    const { rejectHash } = issue('g1')
    expect(press('g1', rejectHash, { status: 'rejected' })).toMatchObject({ ok: true, approval: { status: 'rejected' } })
    expect(traceCount()).toBe(0)
  })

  it('the approve nonce cannot reject and the reject nonce cannot approve (bad_nonce, row unchanged)', () => {
    generic('g1')
    const { approveHash, rejectHash } = issue('g1')
    const before = fullRow('g1')
    const bindsBefore = binds('g1')
    expect(press('g1', approveHash, { status: 'rejected' })).toMatchObject({ ok: false, reason: 'bad_nonce' })
    expect(press('g1', rejectHash)).toMatchObject({ ok: false, reason: 'bad_nonce' })
    expect(press('g1', sha('wrong'))).toMatchObject({ ok: false, reason: 'bad_nonce' })
    expect(fullRow('g1')).toEqual(before)
    expect(binds('g1')).toEqual(bindsBefore)
  })

  it('a nonce issued for row A does not decide row B (another category, another id)', () => {
    generic('a', { category: 'skill_patch' })
    generic('b', { category: 'deploy_retry' })
    const a = issue('a')
    issue('b')
    const before = fullRow('b')
    expect(press('b', a.approveHash)).toMatchObject({ ok: false, reason: 'bad_nonce' })
    expect(fullRow('b')).toEqual(before)
  })

  it('an email_send row is never decided here, and a generic row never by the legacy function', () => {
    generic('mail', { category: 'email_send' })
    const mailNonce = newNonce()
    expect(setApprovalCallbackNonceHashes('mail', { approved: sha(mailNonce), rejected: sha(newNonce()) })).toBe(true)
    expect(setApprovalTelegramMessageId('mail', MSG)).toBe(true)
    const mailBefore = fullRow('mail')
    expect(press('mail', sha(mailNonce))).toMatchObject({ ok: false, reason: 'wrong_category' })
    expect(fullRow('mail')).toEqual(mailBefore)

    generic('g1')
    const { approveHash } = issue('g1')
    const before = fullRow('g1')
    expect(resolveApprovalFromTelegram({ id: 'g1', status: 'approved', ownerId: OWNER, messageId: MSG, nonceHash: approveHash, nowS: NOW }))
      .toMatchObject({ ok: false, reason: 'wrong_category' })
    expect(fullRow('g1')).toEqual(before)
    expect(binds('g1')!.approve_bind).not.toBeNull()
  })

  it('a row whose content changed after the buttons went out is not decided (bad_nonce, still pending)', () => {
    const edits: [string, string, unknown][] = [
      ['description', 'UPDATE approvals SET action_description = ? WHERE id = ?', 'Más szöveg'],
      ['payload', 'UPDATE approvals SET action_payload = ? WHERE id = ?', '{"skill":"y"}'],
      ['payload null', 'UPDATE approvals SET action_payload = ? WHERE id = ?', null],
      ['content_hash', 'UPDATE approvals SET content_hash = ? WHERE id = ?', OTHER_HASH],
      ['content_hash bad', 'UPDATE approvals SET content_hash = ? WHERE id = ?', 'x'],
      ['category', 'UPDATE approvals SET category = ? WHERE id = ?', 'deploy_retry'],
    ]
    for (const [name, sql, value] of edits) {
      const id = `c-${name}`
      generic(id)
      const { approveHash } = issue(id)
      getDb().prepare(sql).run(value, id)
      expect(press(id, approveHash), name).toMatchObject({ ok: false, reason: 'bad_nonce' })
      expect(getApproval(id)!.status, name).toBe('pending')
      expect(binds(id)!.approve_bind, name).not.toBeNull()
    }
    generic('to-mail')
    const { approveHash } = issue('to-mail')
    getDb().prepare("UPDATE approvals SET category = 'email_send' WHERE id = ?").run('to-mail')
    expect(press('to-mail', approveHash)).toMatchObject({ ok: false, reason: 'wrong_category' })
    expect(getApproval('to-mail')!.status).toBe('pending')
  })

  it('past the deadline: expired, whether or not the sweeper has run', () => {
    generic('g1', { timeoutAt: NOW + 60 })
    const { approveHash } = issue('g1')
    expect(press('g1', approveHash, { nowS: NOW + 60 })).toMatchObject({ ok: false, reason: 'expired' })
    expect(getApproval('g1')!.status).toBe('pending')
    getDb().prepare("UPDATE approvals SET status = 'timeout' WHERE id = ?").run('g1')
    expect(press('g1', approveHash)).toMatchObject({ ok: false, reason: 'expired', approval: { status: 'timeout' } })
  })

  it('a second press reads already_resolved with the final status', () => {
    generic('g1')
    const { approveHash, rejectHash } = issue('g1')
    expect(press('g1', approveHash).ok).toBe(true)
    expect(press('g1', approveHash)).toMatchObject({ ok: false, reason: 'already_resolved', approval: { status: 'approved' } })
    expect(press('g1', rejectHash, { status: 'rejected' })).toMatchObject({ ok: false, reason: 'already_resolved', approval: { status: 'approved' } })
  })

  it('two presses and a dashboard PATCH: exactly one decides', () => {
    for (const order of ['press-first', 'patch-first'] as const) {
      initDatabase(':memory:')
      generic('g1')
      const { approveHash, rejectHash } = issue('g1')
      const wins: boolean[] = []
      if (order === 'patch-first') wins.push(resolveApproval('g1', 'rejected', 'dashboard'))
      wins.push(press('g1', approveHash).ok)
      wins.push(press('g1', rejectHash, { status: 'rejected' }).ok)
      if (order === 'press-first') wins.push(resolveApproval('g1', 'rejected', 'dashboard'))
      expect(wins.filter(Boolean), order).toHaveLength(1)
    }
  })

  it('the message id must be the stored one; a row without one, or never issued, is not_bound', () => {
    generic('g1')
    const { approveHash } = issue('g1')
    expect(press('g1', approveHash, { messageId: MSG + 1 })).toMatchObject({ ok: false, reason: 'message_mismatch' })
    generic('nomsg')
    const n = newNonce()
    expect(setGenericButtonBinds('nomsg', { approved: sha(n), rejected: sha(newNonce()), bindHash: bindOf('nomsg'), nowS: NOW })).toBe(true)
    expect(press('nomsg', sha(n))).toMatchObject({ ok: false, reason: 'not_bound' })
    generic('never')
    expect(setApprovalTelegramMessageId('never', MSG)).toBe(true)
    expect(press('never', sha(n))).toMatchObject({ ok: false, reason: 'not_bound' })
    expect(press('missing', sha(n))).toEqual({ ok: false, reason: 'not_found' })
  })

  it('malformed arguments are bad_request and write nothing', () => {
    generic('g1')
    const { approveNonce, approveHash } = issue('g1')
    const before = fullRow('g1')
    for (const over of [
      { nonceHash: approveNonce },
      { nonceHash: approveHash.toUpperCase() },
      { ownerId: '0' }, { ownerId: 'abc' }, { ownerId: '' },
      { messageId: 0 }, { messageId: 1.5 },
      { status: 'timeout' as 'approved' },
      { id: '' },
    ]) {
      expect(press('g1', approveHash, over), JSON.stringify(Object.keys(over))).toEqual({ ok: false, reason: 'bad_request' })
    }
    expect(fullRow('g1')).toEqual(before)
  })

  it('no result, read or list carries a nonce, its hash or a bind value', () => {
    generic('g1')
    generic('g2')
    const one = issue('g1')
    const two = issue('g2')
    const results: unknown[] = [
      press('g1', sha('wrong')),
      press('g1', one.approveHash),
      press('g1', one.approveHash),
      press('g2', two.rejectHash),
      getApproval('g1'), getApproval('g2'), ...listApprovals({}),
      isGenericButtonIssued('g1'),
    ]
    const text = JSON.stringify(results)
    const secrets = [one, two].flatMap((x) => [
      x.approveNonce, x.rejectNonce, x.approveHash, x.rejectHash, x.bindHash,
      sha(`${x.approveHash}:${x.bindHash}`), sha(`${x.rejectHash}:${x.bindHash}`),
    ])
    for (const s of secrets) expect(text).not.toContain(s)
  })

  describe('data_delete', () => {
    it('approves a live, unchanged memory; the memory delete then consumes it once', () => {
      const m = memory('Törlendő emlék tartalma.')
      deleteRequest('d1', m)
      const { approveHash } = issue('d1')
      expect(press('d1', approveHash)).toMatchObject({ ok: true, approval: { status: 'approved', category: 'data_delete' } })
      const anchor = getApproval('d1')!.content_hash as string
      const consume = () => consumeApproval({ id: 'd1', category: 'data_delete', contentHash: anchor, consumer: 'memory-delete', messageId: null, windowSeconds: 1800 })
      expect(consume().ok).toBe(true)
      expect(consume()).toMatchObject({ ok: false, reason: 'already_consumed' })
    })

    it('the memory changed or vanished after the buttons went out: not_bound, still pending, buttons kept', () => {
      const m = memory('Eredeti tartalom.')
      deleteRequest('d1', m)
      const { approveHash } = issue('d1')
      getDb().prepare('UPDATE memories SET content = ? WHERE id = ?').run('Időközben átírva.', m)
      expect(press('d1', approveHash)).toMatchObject({ ok: false, reason: 'not_bound', approval: { status: 'pending' } })
      expect(binds('d1')!.approve_bind).not.toBeNull()

      const m2 = memory('Másik emlék.')
      deleteRequest('d2', m2)
      const two = issue('d2')
      getDb().prepare('DELETE FROM memories WHERE id = ?').run(m2)
      expect(press('d2', two.approveHash)).toMatchObject({ ok: false, reason: 'not_bound', approval: { status: 'pending' } })
      // The dashboard can still decide it.
      expect(resolveApproval('d2', 'rejected', 'dashboard')).toBe(true)
    })

    it('a repeated press after the delete ran is already_resolved, not not_bound', () => {
      const m = memory('Lefutott törlés.')
      deleteRequest('d1', m)
      const { approveHash } = issue('d1')
      expect(press('d1', approveHash).ok).toBe(true)
      getDb().prepare('DELETE FROM memories WHERE id = ?').run(m)
      expect(press('d1', approveHash)).toMatchObject({ ok: false, reason: 'already_resolved', approval: { status: 'approved' } })
    })
  })

  describe('payment (Gyuri: bound like the other generic categories)', () => {
    const PAY = '{"amount":"125000.00","currency":"HUF","beneficiary":"Teszt Kft."}'

    it('with a content_hash it gets buttons and the approve button decides it', () => {
      generic('p1', { category: 'payment', description: 'Számla kifizetése: X', payload: PAY })
      const { approveHash } = issue('p1')
      expect(press('p1', approveHash)).toMatchObject({ ok: true, approval: { status: 'approved', category: 'payment' } })
      expect(traceCount()).toBe(0)
    })

    it('a payload changed after the buttons went out is not decided (bad_nonce, still pending)', () => {
      generic('p1', { category: 'payment', description: 'Számla kifizetése: X', payload: PAY })
      const { approveHash } = issue('p1')
      getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?')
        .run('{"amount":"999999.00","currency":"HUF","beneficiary":"Más Kft."}', 'p1')
      expect(press('p1', approveHash)).toMatchObject({ ok: false, reason: 'bad_nonce', approval: { status: 'pending' } })
    })
  })

  // B1 (BE on 96360717): the owner approves the payload he sees, so outside
  // data_delete the content_hash must be the sha256 of that very payload.
  describe('the content_hash must be the sha256 of the payload (B1)', () => {
    const PAY = '{"amount":"10 000 HUF","beneficiary":"A"}'
    const OTHER_PAY = '{"amount":"1 000 000 HUF","beneficiary":"B"}'

    it.each(['payment', 'skill_patch'])('%s with the hash of ANOTHER payload: not bound, no button can be issued', (category) => {
      generic('m1', { category, payload: PAY, hash: sha(OTHER_PAY) })
      expect(genericBinding(getApproval('m1')!, getMemoryById)).toEqual({ bound: false, reason: 'payload_hash_mismatch' })
      expect(setGenericButtonBinds('m1', { approved: sha('a'), rejected: sha('r'), bindHash: OTHER_HASH, nowS: NOW })).toBe(false)
      expect(isGenericButtonIssued('m1')).toBe(false)
      expect(binds('m1')).toBeUndefined()
      expect(press('m1', sha('a'))).toMatchObject({ ok: false, reason: 'not_bound', approval: { status: 'pending' } })
    })

    it.each(['payment', 'skill_patch'])('%s without a payload (null or empty): not bound', (category) => {
      generic('n1', { category, payload: null, hash: sha('') })
      generic('n2', { category, payload: '', hash: sha('') })
      expect(genericBinding(getApproval('n1')!, getMemoryById)).toEqual({ bound: false, reason: 'no_payload' })
      expect(genericBinding(getApproval('n2')!, getMemoryById)).toEqual({ bound: false, reason: 'no_payload' })
      expect(isGenericButtonIssued('n1')).toBe(false)
      expect(isGenericButtonIssued('n2')).toBe(false)
    })

    it.each(['payment', 'skill_patch'])('%s with sha256(payload): bound, and the approve button decides it', (category) => {
      generic('ok1', { category, payload: PAY, hash: sha(PAY) })
      expect(genericBinding(getApproval('ok1')!, getMemoryById).bound).toBe(true)
      const { approveHash } = issue('ok1')
      expect(press('ok1', approveHash)).toMatchObject({ ok: true, approval: { status: 'approved', category } })
    })

    it('the hash is taken over the stored bytes: a re-spelled payload does not match', () => {
      generic('b1', { category: 'payment', payload: ' ' + PAY, hash: sha(PAY) })
      expect(genericBinding(getApproval('b1')!, getMemoryById)).toEqual({ bound: false, reason: 'payload_hash_mismatch' })
    })
  })

  it('a generic approval is consumed by its requester once (the generic consume)', () => {
    generic('g1')
    const { approveHash } = issue('g1')
    expect(press('g1', approveHash).ok).toBe(true)
    const consume = () => consumeCategoryApproval({ id: 'g1', category: 'skill_patch', contentHash: sha('{"skill":"x"}'), consumer: 'test', windowSeconds: 3600 })
    expect(consume().ok).toBe(true)
    expect(consume()).toMatchObject({ ok: false, reason: 'already_consumed' })
  })
})
