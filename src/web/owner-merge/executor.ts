import { readFileSync, realpathSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { PROJECT_ROOT } from '../../config.js'
import { getApproval, type Approval } from '../../db.js'
import { logger } from '../../logger.js'
import { notifyOwner } from '../../notify.js'
import { checkNoConcurrentUpdate, type PidfileRunner } from '../../update-preflight.js'
import { PROD_MERGE_CATEGORY, prodMergeBinding, type ProdMergePayload } from './approval-payload.js'
import { checkRepoConfig, runGit, type GitOptions, type GitResult } from './git.js'
import { commitExists, currentBranch, head, inProgressMarkers, isAncestor, isCleanTracked } from './repo-state.js'
import { addOwnerMergeEvent, listOwnerMergeEvents } from './store.js'

// Card 4e0013c8 (owner-button prod merge), node N4: the server-side merge executor (spec D3, D9,
// D10, E10-E15, E22). It runs only after a won consumeProdMergeApproval (N5 wires the single call
// site), on the server's own checkout: the repo is PROJECT_ROOT, read at call time, never an input.
// Order: approval re-read -> own lock (wx) -> live update.pid? -> config allowlist and repo state
// (E11) -> `merge_started` (E22) -> ONE `merge --ff-only` (E12) -> HEAD == tip (E13) -> closing
// event (E15) -> message to the owner -> lock released. No retry, no reset, no --no-ff (E14).
//
// The lock (D9): store/owner-merge.lock, "<pid>\n<start-epoch-ms>\n" (the update.pid format, so the
// same liveness rule reads both). Taking it and looking at update.pid happen in ONE synchronous
// stretch (no await); /api/updates/apply does the mirror image after its own wx. An existing lock is
// never taken over at run time: a lock left by a previous process is the startup check's job (D10).

export const OWNER_MERGE_LOCK_NAME = 'owner-merge.lock'
const MERGE_TIMEOUT_MS = 60_000
const NOTIFY_TIMEOUT_MS = 30_000
const SHA_RE = /^[0-9a-f]{40}$/
const ACTOR = 'dashboard'

/** store/owner-merge.lock of the live checkout (PROJECT_ROOT read at call time). */
export function ownerMergeLockPath(): string {
  return join(realpathSync(PROJECT_ROOT), 'store', OWNER_MERGE_LOCK_NAME)
}

function updatePidPath(): string {
  return join(realpathSync(PROJECT_ROOT), 'store', 'update.pid')
}

/** kill(pid, 0): ESRCH is dead, EPERM is alive under another uid, anything else alive for safety. */
export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code !== 'ESRCH'
  }
}

function pidfileRunner(path: string, isAlive: (pid: number) => boolean, now: () => number): PidfileRunner {
  return {
    readPidfile: () => {
      try {
        const st = statSync(path)
        if (!st.isFile() || st.size > 256) return null
        return readFileSync(path, 'utf-8')
      } catch {
        return null
      }
    },
    isProcessAlive: isAlive,
    now,
  }
}

/**
 * E21: whether a merge holds store/owner-merge.lock right now, by the update.pid rule
 * (checkNoConcurrentUpdate: a live pid, a start within the hour). Synchronous; never throws.
 */
export function ownerMergeLockLive(isAlive: (pid: number) => boolean = pidAlive, now: () => number = Date.now): boolean {
  let path: string
  try { path = ownerMergeLockPath() } catch { return false }
  return !checkNoConcurrentUpdate(pidfileRunner(path, isAlive, now)).ok
}

export type ProdMergeRefusal =
  | 'not_consumed' | 'already_run' | 'locked' | 'locked_update' | 'lock_failed'
  | 'repo_config' | 'git_failed' | 'bad_argument' | 'branch_mismatch' | 'base_not_head' | 'dirty_tree'
  | 'in_progress' | 'tip_unknown' | 'not_descendant'
export type ProdMergeFailure = 'merge_error' | 'timeout' | 'head_mismatch' | 'head_unreadable' | 'internal_error'

export type ProdMergeOutcome =
  | { status: 'merge_done'; base: string; tip: string; head: string; buildNeeded: boolean }
  | { status: 'merge_refused'; reason: ProdMergeRefusal; detail?: string }
  | { status: 'merge_failed'; reason: ProdMergeFailure; detail?: string; head?: string }

/** Test seam only: production passes nothing. The repo root is not part of it (PROJECT_ROOT). */
export interface ProdMergeDeps {
  /** the one write call; receives the exact argv and options */
  git?: (argv: string[], opts: GitOptions) => Promise<GitResult>
  notify?: (text: string) => Promise<boolean>
  isProcessAlive?: (pid: number) => boolean
  /** epoch ms */
  now?: () => number
}

// Git output in an audit row or a message: the first lines, no control characters, bounded.
function firstLines(text: string, lines = 3, max = 300): string {
  // eslint-disable-next-line no-control-regex
  return text.split('\n').map((l) => l.replace(/[\u0000-\u001f\u007f]/g, ' ').trim()).filter((l) => l !== '')
    .slice(0, lines).join(' | ').slice(0, max)
}

function readBuiltCommit(): string | null {
  try {
    const raw = readFileSync(join(realpathSync(PROJECT_ROOT), 'dist', '.built-commit'), 'utf-8').trim()
    return SHA_RE.test(raw) ? raw : null
  } catch {
    return null
  }
}

function outcomeText(o: ProdMergeOutcome, approvalId: string, payload: ProdMergePayload | null): string {
  const id = approvalId.slice(0, 8)
  if (o.status === 'merge_done') {
    return `Prod merge kész (${id}): a HEAD most ${o.head}. ` +
      (o.buildNeeded ? 'Build kell: a dist/.built-commit nem ez a commit. ' : 'A dist/.built-commit már ez a commit. ') +
      `Visszaállítási cél: ${o.base}.`
  }
  const what = o.status === 'merge_refused' ? 'nem indult el' : 'HIBÁVAL állt meg'
  const detail = o.detail ? ` (${o.detail})` : ''
  const base = payload ? ` Az alap: ${payload.base_sha}.` : ''
  const headNote = o.status === 'merge_failed' && o.head ? ` A HEAD most: ${o.head}.` : ''
  return `Prod merge ${what} (${id}): ${o.reason}${detail}.${headNote}${base}`
}

async function notifyBounded(notify: (text: string) => Promise<boolean>, text: string): Promise<void> {
  let timer: NodeJS.Timeout | undefined
  try {
    await Promise.race([
      notify(text),
      new Promise<void>((resolve) => { timer = setTimeout(resolve, NOTIFY_TIMEOUT_MS); timer.unref?.() }),
    ])
  } catch (err) {
    logger.warn({ err }, 'owner-merge: the result message could not be sent')
  } finally {
    if (timer) clearTimeout(timer)
  }
}

/**
 * Merge the consumed prod_merge approval's tip into the live checkout, fast-forward only. Never
 * rejects: every path ends in a closing owner_merge_events row and (once the approval is known to
 * be a consumed prod_merge) a message to the owner.
 */
export async function runProdMerge(approval: Pick<Approval, 'id'>, deps: ProdMergeDeps = {}): Promise<ProdMergeOutcome> {
  const git = deps.git ?? runGit
  const notify = deps.notify ?? ((text: string) => notifyOwner(text))
  const isAlive = deps.isProcessAlive ?? pidAlive
  const now = deps.now ?? Date.now
  const approvalId = typeof approval?.id === 'string' ? approval.id : ''

  let payload: ProdMergePayload | null = null
  let started = false
  let lockPath: string | null = null
  let lockContent = ''

  const close = (o: ProdMergeOutcome): ProdMergeOutcome => {
    const range = payload ? `${payload.base_sha}..${payload.tip_sha}` : null
    const headSha = o.status === 'merge_done' ? o.head : o.status === 'merge_failed' ? o.head : undefined
    const reason = o.status === 'merge_done' ? 'ok' : o.detail ? `${o.reason}: ${o.detail}`.slice(0, 400) : o.reason
    try {
      if (approvalId !== '') {
        addOwnerMergeEvent({
          approvalId, event: o.status, reason, actor: ACTOR,
          ref: range ? (headSha ? `${range} head=${headSha}` : range) : null,
          nowS: Math.floor(now() / 1000),
        })
      }
    } catch (err) {
      logger.error({ err, approvalId, status: o.status }, 'owner-merge: the closing event could not be written')
    }
    logger.info({ approvalId, status: o.status, reason }, 'owner-merge: run finished')
    return o
  }

  const attempt = async (): Promise<ProdMergeOutcome> => {
    // --- synchronous part: the approval, the own lock, the update.pid look (D9). No await here. ---
    const row = approvalId !== '' ? getApproval(approvalId) : undefined
    if (!row || row.category !== PROD_MERGE_CATEGORY || row.status !== 'approved' || row.consumed_at == null) {
      return { status: 'merge_refused', reason: 'not_consumed' }
    }
    const binding = prodMergeBinding(row)
    if (!binding.bound) return { status: 'merge_refused', reason: 'not_consumed', detail: binding.reason }
    payload = binding.payload
    if (!SHA_RE.test(payload.tip_sha) || !SHA_RE.test(payload.base_sha) || row.consumed_ref !== payload.tip_sha) {
      return { status: 'merge_refused', reason: 'bad_argument' }
    }

    try {
      const path = ownerMergeLockPath()
      lockContent = `${process.pid}\n${now()}\n`
      writeFileSync(path, lockContent, { flag: 'wx' })
      lockPath = path
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code
      if (code === 'EEXIST') return { status: 'merge_refused', reason: 'locked' }
      return { status: 'merge_refused', reason: 'lock_failed', detail: String(code ?? 'error') }
    }
    if (!checkNoConcurrentUpdate(pidfileRunner(updatePidPath(), isAlive, now)).ok) {
      releaseLock(lockPath, lockContent)
      lockPath = null
      return { status: 'merge_refused', reason: 'locked_update' }
    }
    // A consumed approval runs at most once, even if a second caller got hold of it.
    if (listOwnerMergeEvents(approvalId).some((e) => e.event === 'merge_started')) {
      return { status: 'merge_refused', reason: 'already_run' }
    }

    // --- E11: under the lock, right before the merge. Each repo-state call re-runs the allowlist. ---
    const refused = await checkRepoUnderLock(payload)
    if (refused) return refused
    return mergeUnderLock(payload, approvalId, git, now, () => { started = true })
  }

  let outcome: ProdMergeOutcome
  try {
    outcome = close(await attempt())
  } catch (err) {
    logger.error({ err, approvalId }, 'owner-merge: unexpected error')
    outcome = close(started
      ? { status: 'merge_failed', reason: 'internal_error' }
      : { status: 'merge_refused', reason: 'git_failed', detail: 'internal error' })
  }

  // D3 order: closing event -> message to the owner -> lock released. A row that is not a consumed
  // prod_merge gets no message (nothing the owner pressed is behind it).
  try {
    if (!(outcome.status === 'merge_refused' && outcome.reason === 'not_consumed')) {
      await notifyBounded(notify, outcomeText(outcome, approvalId, payload))
    }
  } finally {
    if (lockPath !== null) releaseLock(lockPath, lockContent)
  }
  return outcome
}

// Only our own lock is removed: the content must still be the one this run wrote.
function releaseLock(path: string, content: string): void {
  try {
    if (readFileSync(path, 'utf-8') === content) unlinkSync(path)
  } catch { /* already gone */ }
}

async function checkRepoUnderLock(p: ProdMergePayload): Promise<ProdMergeOutcome | null> {
  const refused = (reason: ProdMergeRefusal, detail?: string): ProdMergeOutcome =>
    ({ status: 'merge_refused', reason, ...(detail ? { detail } : {}) })
  const fail = (f: { reason: 'repo_config'; key: string } | { reason: 'git_failed' | 'bad_argument'; detail: string }) =>
    f.reason === 'repo_config' ? refused('repo_config', f.key) : refused(f.reason, f.detail)

  const config = await checkRepoConfig()
  if (!config.ok) return refused('repo_config', config.key)
  const branch = await currentBranch()
  if (!branch.ok) return fail(branch)
  if (branch.value !== p.branch) return refused('branch_mismatch')
  const h = await head()
  if (!h.ok) return fail(h)
  if (h.value !== p.base_sha) return refused('base_not_head', `HEAD ${h.value}`)
  const clean = await isCleanTracked()
  if (!clean.ok) return fail(clean)
  if (!clean.value) return refused('dirty_tree')
  const markers = await inProgressMarkers()
  if (!markers.ok) return fail(markers)
  if (markers.value.length > 0) return refused('in_progress', markers.value.join(','))
  const exists = await commitExists(p.tip_sha)
  if (!exists.ok) return fail(exists)
  if (!exists.value) return refused('tip_unknown')
  const anc = await isAncestor(p.base_sha, p.tip_sha)
  if (!anc.ok) return fail(anc)
  if (!anc.value) return refused('not_descendant')
  return null
}

// After a failed merge: what is left in the tree, in Hungarian for the owner. Empty when nothing is
// wrong or a check itself failed to run (that is itself noted); never throws.
async function leftoverNote(): Promise<string> {
  const parts: string[] = []
  try {
    const markers = await inProgressMarkers()
    if (!markers.ok) parts.push('a fa állapota nem ellenőrizhető')
    else if (markers.value.length > 0) parts.push(`${markers.value.join(',')} maradt`)
    const clean = await isCleanTracked()
    if (clean.ok && !clean.value) parts.push('a fa nem tiszta')
    else if (!clean.ok && markers.ok) parts.push('a fa állapota nem ellenőrizhető')
  } catch {
    parts.push('a fa állapota nem ellenőrizhető')
  }
  return parts.length > 0 ? `${parts.join(' / ')}: kézi helyreállítás kell` : ''
}

async function mergeUnderLock(
  p: ProdMergePayload, approvalId: string,
  git: (argv: string[], opts: GitOptions) => Promise<GitResult>, now: () => number, markStarted: () => void,
): Promise<ProdMergeOutcome> {
  // E22: the trail of the attempt exists before git writes anything (its own statement/transaction).
  addOwnerMergeEvent({
    approvalId, event: 'merge_started', actor: ACTOR, ref: `${p.base_sha}..${p.tip_sha}`, nowS: Math.floor(now() / 1000),
  })
  markStarted()
  // E12: the one git write. A 40 hex sha, never a ref name; argv, no shell (runGit).
  const r = await git(['merge', '--ff-only', '--no-edit', p.tip_sha], { write: true, timeoutMs: MERGE_TIMEOUT_MS })
  const after = await head()
  const headNow = after.ok ? after.value : undefined
  if (!r.ok) {
    // E14: no retry, no reset, no --no-ff; the tree stays where git left it. F2/S2b: report what it
    // left behind (read-only checks, never thrown out of this path).
    const left = await leftoverNote()
    if (r.timedOut) {
      return { status: 'merge_failed', reason: 'timeout', ...(left ? { detail: left } : {}), ...(headNow ? { head: headNow } : {}) }
    }
    const base = firstLines(r.stderr || r.stdout) || (r.code !== null ? `exit ${r.code}` : (r.error ?? 'error'))
    const detail = left ? `${base} | ${left}` : base
    return { status: 'merge_failed', reason: 'merge_error', detail, ...(headNow ? { head: headNow } : {}) }
  }
  // E13
  if (!headNow) return { status: 'merge_failed', reason: 'head_unreadable' }
  if (headNow !== p.tip_sha) return { status: 'merge_failed', reason: 'head_mismatch', head: headNow }
  const built = readBuiltCommit()
  return { status: 'merge_done', base: p.base_sha, tip: p.tip_sha, head: headNow, buildNeeded: built !== headNow }
}
