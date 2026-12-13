// Card 06497daa (2b N2): the OWNER's reconcile of the tvmi high-water record (src/web/tvmi-candidate/highwater.ts).
// Run by hand in an interactive terminal: `npx tsx scripts/tvmi-highwater-reconcile.ts [--dry-run]`. Never an endpoint,
// never automatic. It VOIDS every open (pending/approved, unconsumed) tvmi row, never resurrects one, and writes the
// record to match the DB (genesis when the record is missing). After it a fresh request + owner decision is needed.
import { appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { pathToFileURL } from 'node:url'
import { getDb, initDatabase, tvmiConsumedState } from '../src/db.js'
import { TVMI_CANDIDATE_CATEGORY as CAT, TVMI_RUN_REF_RE } from '../src/web/tvmi-candidate/approval.js'
import { tvmiSecureDir } from '../src/web/tvmi-candidate/receipt-key.js'
import {
  TVMI_HIGHWATER_FILE, advanceTvmiHighwater, classifyTvmiHighwater, genesisTvmiHighwater, readTvmiHighwater,
} from '../src/web/tvmi-candidate/highwater.js'

export interface ReconcileOpts { dir?: string; dryRun?: boolean; isTTY: boolean; ask: (q: string) => Promise<string>; out?: (s: string) => void; nowS?: number }
type Row = { id: string; run_ref: string | null; content_hash: string | null }

export async function runReconcile(o: ReconcileOpts): Promise<{ ok: boolean; reason?: string; voided?: number; generation?: number }> {
  const out = o.out ?? ((s: string) => process.stdout.write(s + '\n'))
  const db = getDb()
  const dir = tvmiSecureDir(o.dir)
  if (!dir) return { ok: false, reason: 'no_dir' }
  const cur = readTvmiHighwater(dir)
  // A broken record cannot be advanced or created over (link keeps it): the owner moves it aside first.
  if (!cur.ok && cur.state === 'unparsable') return { ok: false, reason: 'unparsable_record' }
  const open = () => db.prepare(`SELECT id, run_ref, content_hash FROM approvals WHERE category = ? AND consumed_at IS NULL AND status IN ('pending', 'approved')`).all(CAT) as Row[]
  const gen = cur.ok ? cur.rec.generation + 1 : 1
  const state = cur.ok ? classifyTvmiHighwater(cur.rec, tvmiConsumedState(cur.rec.head)) : cur.state
  out(`record: ${state}; consumed tvmi rows in the DB: ${tvmiConsumedState(null).count}; open rows to void: ${open().length}; next generation: ${gen}`)
  if (o.dryRun) return { ok: true, generation: gen }
  if (!o.isTTY) return { ok: false, reason: 'no_tty' }
  if ((await o.ask(`Type RECONCILE ${gen} to continue: `)).trim() !== `RECONCILE ${gen}`) return { ok: false, reason: 'not_confirmed' }
  const now = o.nowS ?? Math.floor(Date.now() / 1000)
  let voided = 0
  db.transaction(() => {
    const rows = open()
    const ev = db.prepare(`INSERT INTO approval_events (approval_id, event, reason, actor, ref, created_at) VALUES (?, 'decided', ?, 'owner_cli', NULL, ?)`)
    for (const r of rows) {
      db.prepare(`UPDATE approvals SET status = 'timeout', resolved_at = ? WHERE id = ?`).run(now, r.id)
      ev.run(r.id, `reconcile_void: highwater generation ${gen}`, now)
    }
    voided = rows.length
    const spent = db.prepare(`SELECT id, run_ref, content_hash FROM approvals WHERE category = ? AND consumed_at IS NOT NULL ORDER BY consumed_at DESC, rowid DESC`).all(CAT) as Row[]
    // The voided rows' runs go in too: a later restore of the pre-reconcile DB still cannot spend them.
    const runs = [...new Set([...(cur.ok ? cur.rec.runs : []), ...spent.map((r) => r.run_ref), ...rows.map((r) => r.run_ref)]
      .filter((r): r is string => typeof r === 'string' && TVMI_RUN_REF_RE.test(r)))]
    const h = spent[0]
    const next = { v: 1 as const, generation: gen, consumed: spent.length, head: h ? { id: h.id, binding: h.content_hash ?? '', run_ref: h.run_ref ?? '' } : null, runs, reconciled_at: now }
    if (cur.ok) advanceTvmiHighwater(cur.rec, next, dir)
    else genesisTvmiHighwater(next, dir)
  }).immediate()
  appendFileSync(join(dir, TVMI_HIGHWATER_FILE + '.log'), `${new Date(now * 1000).toISOString()} state=${state} generation=${gen} voided=${voided}\n`, { mode: 0o600 })
  return { ok: true, voided, generation: gen }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  initDatabase()
  runReconcile({ dryRun: process.argv.includes('--dry-run'), isTTY: !!(process.stdin.isTTY && process.stdout.isTTY), ask: (q) => rl.question(q) })
    .then((r) => { rl.close(); process.stdout.write(JSON.stringify(r) + '\n'); process.exit(r.ok ? 0 : 1) })
    .catch((e) => { process.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`); process.exit(1) })
}
