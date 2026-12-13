import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import Database from 'better-sqlite3'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  initDatabase, createApproval, resolveApproval, decideApproval, getApproval, consumeCategoryApproval, listApprovalEvents,
} from '../db.js'
import { TVMI_CANDIDATE_CATEGORY as CAT } from '../web/tvmi-candidate/approval.js'

// Card 06497daa N1: the DB layer of tvmi_candidate_build -- run_ref column, one consumed row per run, expiry, grantee.
const HASH = 'ab'.repeat(32)
const W = 1800
const NOW = Math.floor(Date.now() / 1000)
let dir = ''
let file = ''

// A row as the filing route will create it, decided the way the owner's PATCH decides it (decision core + 'decided' event).
function filed(id: string, run: string | null, opts: { owner?: boolean; ttl?: number } = {}) {
  createApproval({ id, agent_id: 'fejleszto', category: CAT, action_description: 'x', content_hash: HASH, timeout_at: NOW + (opts.ttl ?? 1800), run_ref: run })
  if (opts.owner === false) return resolveApproval(id, 'approved', 'dashboard_owner')
  const d = decideApproval({
    approvalId: id, status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: HASH,
    decidedEvent: { actor: 'owner', reason: 'approved dashboard_owner', ref: HASH },
  })
  return d.outcome === 'decided'
}
const consume = (id: string, over: Partial<Parameters<typeof consumeCategoryApproval>[0]> = {}) =>
  consumeCategoryApproval({ id, category: CAT, contentHash: HASH, consumer: 'fejleszto', windowSeconds: W, tvmiAdvance: () => {}, ...over })

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'approvals-tvmi-db-'))
  file = join(dir, 'test.db')
  initDatabase(file)
})
afterEach(() => { rmSync(dir, { recursive: true, force: true }) })

describe('tvmi_candidate_build consume (db layer)', () => {
  it('stores run_ref at filing and consumes an owner-decided, unexpired row once', () => {
    expect(filed('t1', 'run-1')).toBe(true)
    expect(getApproval('t1')!.run_ref).toBe('run-1')
    const r = consume('t1')
    expect(r.ok).toBe(true)
    expect(getApproval('t1')).toMatchObject({ consumed_by: 'fejleszto', status: 'approved' })
  })

  it('unique index rejects a second consumed row for a run', () => {
    filed('a', 'run-2'); filed('b', 'run-2'); filed('c', 'run-3')
    expect(consume('a').ok).toBe(true)
    const other = new Database(file)
    try {
      const spend = other.prepare(`UPDATE approvals SET consumed_at = ?, consumed_by = 'fejleszto' WHERE id = ?`)
      expect(() => spend.run(NOW, 'b')).toThrow(/UNIQUE/)
      expect(spend.run(NOW, 'c').changes).toBe(1)
    } finally { other.close() }
    expect(getApproval('b')!.consumed_at).toBeNull()
  })

  it('same run_ref new id refused after one consumed', () => {
    filed('a', 'run-4'); filed('b', 'run-4')
    expect(consume('a').ok).toBe(true)
    expect(consume('b')).toMatchObject({ ok: false, reason: 'already_consumed' })
    expect(getApproval('b')!.consumed_at).toBeNull()
  })

  it('double consume: exactly one wins', () => {
    filed('a', 'run-5')
    const results = [consume('a'), consume('a')]
    expect(results.map((r) => r.ok)).toEqual([true, false])
    expect(results[1].reason).toBe('already_consumed')
    const n = (new Database(file, { readonly: true }).prepare(`SELECT COUNT(*) AS n FROM approvals WHERE category = ? AND run_ref = 'run-5' AND consumed_at IS NOT NULL`).get(CAT) as { n: number }).n
    expect(n).toBe(1)
  })

  it('consume after timeout_at refused expired', () => {
    filed('a', 'run-6', { ttl: 10 })
    expect(consume('a', { nowS: NOW + 11 })).toMatchObject({ ok: false, reason: 'expired' })
    expect(getApproval('a')!.consumed_at).toBeNull()
    expect(consume('a', { nowS: NOW + 5 }).ok).toBe(true)
  })

  it('consumer other than fejleszto refused', () => {
    filed('a', 'run-7')
    for (const consumer of ['brainy', 'fejleszto2', '']) {
      expect(consume('a', { consumer })).toMatchObject({ ok: false, reason: 'wrong_category' })
    }
    expect(getApproval('a')!.consumed_at).toBeNull()
    expect(consume('a').ok).toBe(true)
  })

  it('no high-water callback: refused highwater_frozen, nothing spent', () => {
    filed('hw', 'run-14')
    expect(consume('hw', { tvmiAdvance: undefined })).toMatchObject({ ok: false, reason: 'highwater_frozen' })
    expect(getApproval('hw')!.consumed_at).toBeNull()
    expect(consume('hw').ok).toBe(true)
  })

  it('refusal writes consume_refused', () => {
    filed('a', 'run-8')
    expect(consume('a', { contentHash: 'cd'.repeat(32) })).toMatchObject({ ok: false, reason: 'hash_mismatch' })
    expect(consume('a', { consumer: 'brainy' }).ok).toBe(false)
    const refused = listApprovalEvents('a').filter((e) => e.event === 'consume_refused')
    expect(refused.map((e) => e.reason)).toEqual(['hash_mismatch', 'wrong_category'])
  })

  it('row approved by plain resolveApproval is not consumable', () => {
    // Even with the resolved_by string the owner decision writes, and with the matching hash, run and expiry.
    filed('p1', 'run-9', { owner: false })
    expect(getApproval('p1')).toMatchObject({ status: 'approved', resolved_by: 'dashboard_owner' })
    filed('p2', 'run-10', { owner: false })
    // Owner evidence WITHOUT the decided event (what the existing owner routes write today) is refused too.
    createApproval({ id: 'p4', agent_id: 'fejleszto', category: CAT, action_description: 'x', content_hash: HASH, timeout_at: NOW + 1800, run_ref: 'run-11' })
    decideApproval({ approvalId: 'p4', status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: HASH })
    for (const id of ['p1', 'p2', 'p4']) {
      expect(consume(id)).toMatchObject({ ok: false, reason: 'not_approved' })
      expect(getApproval(id)!.consumed_at).toBeNull()
    }
    filed('ok', 'run-12')
    expect(consume('ok').ok).toBe(true)
  })

  it('a row without hash, expiry or run is never consumable', () => {
    createApproval({ id: 'n1', agent_id: 'fejleszto', category: CAT, action_description: 'x', content_hash: HASH, timeout_at: null, run_ref: 'run-13' })
    createApproval({ id: 'n2', agent_id: 'fejleszto', category: CAT, action_description: 'x', content_hash: HASH, timeout_at: NOW + 60, run_ref: null })
    for (const id of ['n1', 'n2']) {
      resolveApproval(id, 'approved', 'dashboard_owner')
      expect(consume(id)).toMatchObject({ ok: false, reason: 'unbound' })
    }
  })
})

describe('other categories are unchanged', () => {
  it('run_ref NULL: two consumed rows coexist, nothing needs expiry or the grantee', () => {
    for (const id of ['o1', 'o2']) {
      createApproval({ id, agent_id: 'agent-a', category: 'ad_launch', action_description: 'x', content_hash: HASH })
      resolveApproval(id, 'approved', 'owner-tg-101')
      const r = consumeCategoryApproval({ id, category: 'ad_launch', contentHash: HASH, consumer: 'launcher.py', windowSeconds: W })
      expect(r.ok).toBe(true)
      expect(getApproval(id)!.run_ref).toBeNull()
    }
  })
})
