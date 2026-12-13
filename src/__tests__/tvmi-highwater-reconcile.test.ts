import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { initDatabase, getDb, createApproval, decideApproval, getApproval, consumeCategoryApproval, listApprovalEvents, tvmiConsumedState } from '../db.js'
import { TVMI_CANDIDATE_CATEGORY as CAT } from '../web/tvmi-candidate/approval.js'
import { TVMI_HIGHWATER_FILE, classifyTvmiHighwater, readTvmiHighwater } from '../web/tvmi-candidate/highwater.js'
// The script sits outside tsconfig's rootDir (src): loaded dynamically, untyped, like the self-pace gate in inbound-sig.test.ts.
const runReconcile = (o: Record<string, unknown>) => import('../../scripts/tvmi-highwater-reconcile.ts' as string).then((m) => m.runReconcile(o))

// Card 06497daa (2b N2): the owner's reconcile. Temp DB and temp record dir; the script's main is never invoked.
const HASH = 'ab'.repeat(32)
let root = ''
let dir = ''
const filed = (id: string, run: string) => {
  createApproval({ id, agent_id: 'fejleszto', category: CAT, action_description: 'x', content_hash: HASH, timeout_at: Math.floor(Date.now() / 1000) + 1800, run_ref: run })
  decideApproval({ approvalId: id, status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: HASH, decidedEvent: { actor: 'owner', reason: 'approved dashboard_owner', ref: HASH } })
}
const spend = (id: string) => consumeCategoryApproval({ id, category: CAT, contentHash: HASH, consumer: 'fejleszto', windowSeconds: 1800, tvmiAdvance: () => {} })
const run = (answer: string, over: Record<string, unknown> = {}) => runReconcile({ dir, isTTY: true, ask: async () => answer, out: () => {}, ...over })

beforeEach(() => { root = mkdtempSync(join(tmpdir(), 'tvmi-reconcile-')); dir = join(root, 'rec'); initDatabase(join(root, 'test.db')); mkdirSync(dir, { mode: 0o700 }) })
afterEach(() => { rmSync(root, { recursive: true, force: true }) })

describe('tvmi high-water reconcile (owner CLI)', () => {
  it('refuses without tty or confirmation', async () => {
    filed('a', 'run-1')
    expect(await run('RECONCILE 1', { isTTY: false })).toMatchObject({ ok: false, reason: 'no_tty' })
    for (const bad of ['', 'RECONCILE 2', 'reconcile 1', 'yes']) expect(await run(bad)).toMatchObject({ ok: false, reason: 'not_confirmed' })
    expect(readdirSync(dir)).toEqual([])
    expect(getApproval('a')!.status).toBe('approved')
  })
  it('dry-run writes nothing', async () => {
    filed('a', 'run-1')
    expect(await run('RECONCILE 1', { dryRun: true, isTTY: false })).toMatchObject({ ok: true, generation: 1 })
    expect(readdirSync(dir)).toEqual([])
    expect(getApproval('a')!.status).toBe('approved')
  })
  it('reconcile voids old rows; fresh run consumes; old run refused', async () => {
    filed('a', 'run-1'); filed('b', 'run-2')
    expect(spend('a').ok).toBe(true)
    expect(await run('RECONCILE 1')).toEqual({ ok: true, voided: 1, generation: 1 })
    const hw = readTvmiHighwater(dir)
    if (!hw.ok) throw new Error('record missing')
    expect(hw.rec).toMatchObject({ generation: 1, consumed: 1, head: { id: 'a', binding: HASH, run_ref: 'run-1' }, runs: ['run-1', 'run-2'] })
    expect(classifyTvmiHighwater(hw.rec, tvmiConsumedState(hw.rec.head))).toBe('ok')
    expect(statSync(join(dir, TVMI_HIGHWATER_FILE)).mode & 0o777).toBe(0o600)
    expect(readFileSync(join(dir, TVMI_HIGHWATER_FILE + '.log'), 'utf8')).toMatch(/generation=1 voided=1\n$/)
    expect(getApproval('b')).toMatchObject({ status: 'timeout', consumed_at: null })
    expect(listApprovalEvents('b').map((e) => e.reason ?? '')).toContain('reconcile_void: highwater generation 1')
    expect(spend('b')).toMatchObject({ ok: false, reason: 'not_approved' })
    filed('c', 'run-3')
    expect(spend('c').ok).toBe(true)
    expect(await run('RECONCILE 2')).toMatchObject({ ok: true, voided: 0, generation: 2 }) // an existing record advances
  })
  it('pre-reconcile DB restored again: voided row still refused', async () => {
    filed('b', 'run-2')
    expect(await run('RECONCILE 1')).toMatchObject({ ok: true, voided: 1 })
    getDb().prepare(`UPDATE approvals SET status = 'approved' WHERE id = 'b'`).run() // the old snapshot's row comes back
    const hw = readTvmiHighwater(dir)
    expect(hw.ok && hw.rec.runs.includes(getApproval('b')!.run_ref!)).toBe(true) // the consume route 409s a run in record.runs
  })
})
