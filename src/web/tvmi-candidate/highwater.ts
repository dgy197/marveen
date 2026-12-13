import { randomBytes } from 'node:crypto'
import { closeSync, fsyncSync, linkSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { TVMI_RUN_REF_RE } from './approval.js'
import { TVMI_RECEIPT_ID_RE, tvmiSecureDir } from './receipt-key.js'

// Card 06497daa (part 2b): the consume high-water record, OUTSIDE the DB and store/ (in the 2a key dir). A consume is
// allowed only while DB and record agree; the record is written BEFORE the DB commit, so every crash point freezes.
// Never cached: it is read on every consume. Genesis is the owner script's job, never the consume path's.
export const TVMI_HIGHWATER_FILE = '.tvmi' + '-high' + 'water'

export interface TvmiHighwater {
  v: 1; generation: number; consumed: number
  head: { id: string; binding: string; run_ref: string } | null
  runs: string[]; reconciled_at: number
}
export type TvmiHighwaterRead = { ok: true; rec: TvmiHighwater } | { ok: false; state: 'missing' | 'unparsable' }
export type TvmiHighwaterState = 'ok' | 'stale' | 'ahead' | 'forked'
export class TvmiHighwaterError extends Error { name = 'TvmiHighwaterError' }

const isInt = (n: unknown): boolean => Number.isSafeInteger(n) && (n as number) >= 0
const isRun = (s: unknown): boolean => typeof s === 'string' && TVMI_RUN_REF_RE.test(s)
const keysOf = (o: object): string => Object.keys(o).sort().join()

function parse(j: unknown): TvmiHighwater | null {
  const r = j as Record<string, unknown> | null
  if (!r || typeof r !== 'object' || Array.isArray(r) || keysOf(r) !== 'consumed,generation,head,reconciled_at,runs,v') return null
  const h = r.head as Record<string, unknown> | null
  const headOk = h === null || (typeof h === 'object' && !Array.isArray(h) && keysOf(h) === 'binding,id,run_ref'
    && TVMI_RECEIPT_ID_RE.test(String(h.id)) && /^[0-9a-f]{64}$/.test(String(h.binding)) && isRun(h.run_ref))
  const ok = r.v === 1 && isInt(r.generation) && isInt(r.consumed) && isInt(r.reconciled_at) && headOk && Array.isArray(r.runs) && r.runs.every(isRun)
  return ok ? (r as unknown as TvmiHighwater) : null
}

/** The record, strictly parsed: a regular 0600 file (never a symlink) of at most 256 KiB. */
export function readTvmiHighwater(dir?: string): TvmiHighwaterRead {
  const d = tvmiSecureDir(dir)
  if (!d) return { ok: false, state: 'missing' }
  const path = join(d, TVMI_HIGHWATER_FILE)
  try {
    const st = lstatSync(path)
    if (!st.isFile() || (st.mode & 0o077) !== 0 || st.size > 256 * 1024) return { ok: false, state: 'unparsable' }
    const rec = parse(JSON.parse(readFileSync(path, 'utf8')))
    return rec ? { ok: true, rec } : { ok: false, state: 'unparsable' }
  } catch (err) {
    return { ok: false, state: (err as NodeJS.ErrnoException).code === 'ENOENT' ? 'missing' : 'unparsable' }
  }
}

/** db = the consumed tvmi count and whether record.head is a consumed row with the recorded binding. */
export function classifyTvmiHighwater(rec: TvmiHighwater, db: { count: number; headOk: boolean }): TvmiHighwaterState {
  if (db.count < rec.consumed) return 'stale'
  if (db.count > rec.consumed) return 'ahead'
  return (rec.head === null ? rec.consumed === 0 : db.headOk) ? 'ok' : 'forked'
}

function writeTmp(rec: TvmiHighwater, d: string): string {
  const tmp = join(d, `${TVMI_HIGHWATER_FILE}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`)
  const fd = openSync(tmp, 'wx', 0o600)
  try { writeSync(fd, JSON.stringify(rec)); fsyncSync(fd) } finally { closeSync(fd) }
  return tmp
}

function fsyncDir(d: string): void {
  const fd = openSync(d, 'r')
  try { fsyncSync(fd) } finally { closeSync(fd) }
}

/** prev -> next, generation strictly +1, only while the file still equals prev (the recheck inside the DB tx). Throws TvmiHighwaterError. */
export function advanceTvmiHighwater(prev: TvmiHighwater, next: TvmiHighwater, dir?: string): void {
  let tmp = ''
  try {
    const d = tvmiSecureDir(dir)
    if (!d) throw new Error('no record dir')
    if (next.generation !== prev.generation + 1) throw new Error('generation is not current+1')
    const cur = readTvmiHighwater(d)
    if (!cur.ok || !isDeepStrictEqual(cur.rec, prev)) throw new Error('record changed since the check')
    tmp = writeTmp(next, d)
    renameSync(tmp, join(d, TVMI_HIGHWATER_FILE))
    tmp = ''
    fsyncDir(d)
  } catch (err) {
    if (tmp) try { unlinkSync(tmp) } catch { /* best effort */ }
    throw new TvmiHighwaterError(err instanceof Error ? err.message : 'record write failed')
  }
}

/** First record, written with link(): an existing record is never overwritten (throws 'exists'). Owner script only. */
export function genesisTvmiHighwater(rec: TvmiHighwater, dir?: string): void {
  const d = tvmiSecureDir(dir)
  if (!d) throw new TvmiHighwaterError('no record dir')
  const tmp = writeTmp(rec, d)
  try {
    linkSync(tmp, join(d, TVMI_HIGHWATER_FILE))
    fsyncDir(d)
  } catch (err) {
    throw new TvmiHighwaterError((err as NodeJS.ErrnoException).code === 'EEXIST' ? 'exists' : 'genesis failed')
  } finally {
    unlinkSync(tmp)
  }
}
