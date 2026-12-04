import { readFileSync, unlinkSync } from 'node:fs'
import { getDb } from '../../db.js'
import { logger } from '../../logger.js'
import { notifyOwner } from '../../notify.js'
import { PROD_MERGE_CATEGORY } from './approval-payload.js'
import { ownerMergeLockPath, pidAlive } from './executor.js'
import { inProgressMarkers, isCleanTracked } from './repo-state.js'

// Card 4e0013c8 (owner-button prod merge), node N4: the startup check of spec D10 / E23 (BE B4).
// Called once from src/index.ts after initDatabase(), fire-and-forget. It only REPORTS:
//   (a) a consumed prod_merge with a `merge_started` row and no closing event (last 7 days);
//   (b) index.lock or MERGE_HEAD in the repo (git's own paths, through the hardened runner);
//   (c) an owner-merge.lock left by a previous process: dead pid -> reported and removed; a live
//       pid that is not ours -> reported only; our own (pid and a start after this process began)
//       -> untouched;
//   (d) a dirty tracked tree: in the alert only next to (a) or (b), otherwise a log line.
// It never consumes an approval, never merges, never writes git (pinned by a test). Recovery is
// the owner's, in a terminal.

const LOOKBACK_S = 7 * 24 * 3600
const CLOSING_EVENTS = ['merge_done', 'merge_refused', 'merge_failed'] as const
const ALERT_MARKERS = ['MERGE_HEAD', 'index.lock']
// A lock written by this process is never older than the process (small slack for clock steps).
const OWN_LOCK_SLACK_MS = 5_000

export type StartupLockState = 'none' | 'own' | 'removed' | 'live_foreign' | 'unreadable'

export interface OwnerMergeStartupReport {
  unfinished: string[]
  markers: string[]
  lock: StartupLockState
  /** null: the tree could not be read */
  dirty: boolean | null
  alerted: boolean
}

/** Test seam only: production passes nothing. */
export interface OwnerMergeStartupDeps {
  notify?: (text: string) => Promise<boolean>
  isProcessAlive?: (pid: number) => boolean
  /** epoch ms */
  now?: () => number
  /** epoch ms this process started */
  processStartMs?: number
}

function unfinishedMerges(nowS: number): string[] {
  const rows = getDb().prepare(`
    SELECT a.id FROM approvals a
     WHERE a.category = ? AND a.consumed_at IS NOT NULL
       AND EXISTS (SELECT 1 FROM owner_merge_events s
                    WHERE s.approval_id = a.id AND s.event = 'merge_started' AND s.created_at >= ?)
       AND NOT EXISTS (SELECT 1 FROM owner_merge_events c
                        WHERE c.approval_id = a.id AND c.event IN (${CLOSING_EVENTS.map(() => '?').join(', ')}))
     ORDER BY a.consumed_at, a.id
  `).all(PROD_MERGE_CATEGORY, nowS - LOOKBACK_S, ...CLOSING_EVENTS) as Array<{ id: string }>
  return rows.map((r) => r.id)
}

function checkLock(isAlive: (pid: number) => boolean, processStartMs: number): { state: StartupLockState; pid?: number } {
  let path: string
  let raw: string
  try {
    path = ownerMergeLockPath()
    raw = readFileSync(path, 'utf-8')
  } catch {
    return { state: 'none' }
  }
  const m = raw.match(/^(\d+)\n(\d+)\n?$/)
  if (!m) return { state: 'unreadable' }
  const pid = Number.parseInt(m[1], 10)
  const startMs = Number.parseInt(m[2], 10)
  if (pid === process.pid && startMs >= processStartMs - OWN_LOCK_SLACK_MS) return { state: 'own', pid }
  if (pid !== process.pid && pid > 1 && isAlive(pid)) return { state: 'live_foreign', pid }
  // Left by a dead process (or by an earlier process that had our pid): remove it, but only if it
  // is still exactly what was read.
  try {
    if (readFileSync(path, 'utf-8') === raw) unlinkSync(path)
  } catch { /* already gone */ }
  return { state: 'removed', pid }
}

export async function runOwnerMergeStartupCheck(deps: OwnerMergeStartupDeps = {}): Promise<OwnerMergeStartupReport> {
  const notify = deps.notify ?? ((text: string) => notifyOwner(text))
  const isAlive = deps.isProcessAlive ?? pidAlive
  const now = deps.now ?? Date.now
  const processStartMs = deps.processStartMs ?? Math.floor(Date.now() - process.uptime() * 1000)
  const report: OwnerMergeStartupReport = { unfinished: [], markers: [], lock: 'none', dirty: null, alerted: false }
  const parts: string[] = []

  try {
    report.unfinished = unfinishedMerges(Math.floor(now() / 1000))
  } catch (err) {
    logger.warn({ err }, 'owner-merge startup check: the event trail could not be read')
  }
  if (report.unfinished.length > 0) {
    parts.push(`félbeszakadt merge (merge_started, záró esemény nélkül): ${report.unfinished.join(', ')}`)
  }

  let repoNote: string | null = null
  const markers = await inProgressMarkers()
  if (markers.ok) {
    report.markers = markers.value.filter((n) => ALERT_MARKERS.includes(n))
    if (report.markers.length > 0) parts.push(`a repóban: ${report.markers.join(', ')}`)
  } else {
    repoNote = markers.reason === 'repo_config' ? `repo_config: ${markers.key}` : `${markers.reason}: ${markers.detail}`
    logger.warn({ reason: repoNote }, 'owner-merge startup check: the repo state could not be read')
  }

  const lock = checkLock(isAlive, processStartMs)
  report.lock = lock.state
  if (lock.state === 'removed') parts.push(`egy korábbi folyamat owner-merge.lock-ja (pid ${lock.pid}, nem él): eltávolítva`)
  if (lock.state === 'live_foreign') parts.push(`owner-merge.lock egy másik, élő folyamattól (pid ${lock.pid}): nem nyúltam hozzá`)
  if (lock.state === 'unreadable') parts.push('owner-merge.lock olvashatatlan tartalommal: nem nyúltam hozzá')

  const clean = await isCleanTracked()
  if (clean.ok) {
    report.dirty = !clean.value
    if (report.dirty) {
      if (report.unfinished.length > 0 || report.markers.length > 0) parts.push('a követett fa piszkos')
      else logger.info('owner-merge startup check: the tracked tree is dirty (no unfinished merge; log only)')
    }
  }
  if (parts.length > 0 && repoNote) parts.push(`a repó állapota nem olvasható (${repoNote})`)

  if (parts.length === 0) return report
  const text = `Prod merge indulási ellenőrzés: ${parts.join('; ')}. Helyreállítás a terminálon (docs/db-write-gate.md).`
  logger.warn({ unfinished: report.unfinished, markers: report.markers, lock: report.lock, dirty: report.dirty }, 'owner-merge startup check: alert')
  try {
    await notify(text)
    report.alerted = true
  } catch (err) {
    logger.warn({ err }, 'owner-merge startup check: the alert could not be sent')
  }
  return report
}
