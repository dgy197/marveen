import { lstatSync, realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { PROJECT_ROOT } from '../../config.js'
import { checkRepoConfig, runGit, type GitResult } from './git.js'

// Read-only repo state for the owner-merge flow (card 4e0013c8, spec D6/D7). Every function runs
// the config allowlist FIRST (checkRepoConfig), then its git calls on the hardened runner. Shas are
// always 40 lowercase hex and are checked before they reach argv.

export type RepoFailure =
  | { ok: false; reason: 'repo_config'; key: string }
  | { ok: false; reason: 'git_failed'; detail: string }
  | { ok: false; reason: 'bad_argument'; detail: string }
export type RepoResult<T> = { ok: true; value: T } | RepoFailure

const SHA_RE = /^[0-9a-f]{40}$/

function failed(sub: string, r: GitResult): RepoFailure {
  const what = r.code !== null ? `exit ${r.code}` : (r.error ?? 'error')
  return { ok: false, reason: 'git_failed', detail: `${sub}: ${what}`.slice(0, 200) }
}

function badSha(name: string): RepoFailure {
  return { ok: false, reason: 'bad_argument', detail: `${name} is not a 40 digit lowercase hex sha` }
}

export async function currentBranch(): Promise<RepoResult<string | null>> {
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const r = await runGit(['symbolic-ref', '-q', '--short', 'HEAD'])
  if (r.ok) return { ok: true, value: r.stdout.trim() || null }
  if (r.code === 1) return { ok: true, value: null } // detached HEAD
  return failed('symbolic-ref', r)
}

export async function head(): Promise<RepoResult<string>> {
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const r = await runGit(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}'])
  if (!r.ok) return failed('rev-parse', r)
  const sha = r.stdout.trim()
  if (!SHA_RE.test(sha)) return failed('rev-parse', { ...r, code: null, error: 'unexpected output' })
  return { ok: true, value: sha }
}

export async function commitExists(sha: string): Promise<RepoResult<boolean>> {
  if (!SHA_RE.test(sha)) return badSha('sha')
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const r = await runGit(['rev-parse', '--verify', '--quiet', `${sha}^{commit}`])
  if (r.ok) return { ok: true, value: true }
  if (r.code === 1) return { ok: true, value: false }
  return failed('rev-parse', r)
}

export async function isAncestor(ancestor: string, descendant: string): Promise<RepoResult<boolean>> {
  if (!SHA_RE.test(ancestor)) return badSha('ancestor')
  if (!SHA_RE.test(descendant)) return badSha('descendant')
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const r = await runGit(['merge-base', '--is-ancestor', ancestor, descendant])
  if (r.ok) return { ok: true, value: true }
  if (r.code === 1) return { ok: true, value: false }
  return failed('merge-base', r)
}

/** No modified, staged or conflicted TRACKED file (untracked files do not count). */
export async function isCleanTracked(): Promise<RepoResult<boolean>> {
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const r = await runGit(['status', '--porcelain=v1', '-z', '--untracked-files=no', '--no-renames'], { timeoutMs: 30_000 })
  if (!r.ok) return failed('status', r)
  return { ok: true, value: r.stdout === '' }
}

// In-progress operation markers, as git itself resolves their paths (worktree-aware).
const PROGRESS_MARKERS = ['MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply', 'index.lock']

/** The names of the markers that exist right now (empty list: nothing in progress). */
export async function inProgressMarkers(): Promise<RepoResult<string[]>> {
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const argv = ['rev-parse']
  for (const m of PROGRESS_MARKERS) argv.push('--git-path', m)
  const r = await runGit(argv)
  if (!r.ok) return failed('rev-parse', r)
  const lines = r.stdout.split('\n').filter((l) => l !== '')
  if (lines.length !== PROGRESS_MARKERS.length) return failed('rev-parse', { ...r, code: null, error: 'unexpected output' })
  let root: string
  try { root = realpathSync(PROJECT_ROOT) } catch { return failed('rev-parse', { ...r, code: null, error: 'cwd' }) }
  const present: string[] = []
  PROGRESS_MARKERS.forEach((name, i) => {
    try {
      lstatSync(resolve(root, lines[i]))
      present.push(name)
    } catch { /* absent */ }
  })
  return { ok: true, value: present }
}

/** Number of commits in base..tip. */
export async function revCount(base: string, tip: string): Promise<RepoResult<number>> {
  if (!SHA_RE.test(base)) return badSha('base')
  if (!SHA_RE.test(tip)) return badSha('tip')
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const r = await runGit(['rev-list', '--count', `${base}..${tip}`])
  if (!r.ok) return failed('rev-list', r)
  const n = r.stdout.trim()
  if (!/^\d+$/.test(n)) return failed('rev-list', { ...r, code: null, error: 'unexpected output' })
  return { ok: true, value: Number(n) }
}

// ---- diff summary (spec D6) -------------------------------------------------------------------

export interface ModeEntry { path: string; oldMode: string; newMode: string }
export interface DiffSummary {
  files: number
  additions: number
  deletions: number
  /** numstat reported "-" (binary): such files add no +/- lines */
  binaryFiles: number
  /** paths matching the D6 sensitive globs, sorted, all of them (the 15-item cap is the text builder's) */
  sensitive: string[]
  /** a symlink on either side (mode 120000) */
  symlinks: ModeEntry[]
  /** the executable bit switched (100644 <-> 100755), including a new file added as 100755 */
  modeChanges: ModeEntry[]
  /** a gitlink on either side (mode 160000) */
  gitlinks: ModeEntry[]
}

/**
 * Whether a repo-relative path is on the D6 sensitive list: everything outside src/ and docs/
 * (so web/**, plugins/**, root files), and always scripts/**, **\/.claude/** (any depth),
 * agents/**\/.claude/**, **\/CLAUDE.md, .mcp.json, .gitattributes, .gitmodules, package.json,
 * package-lock.json, update.sh. Matched case-insensitively (the install runs on a case-insensitive
 * filesystem, where `Scripts/x` lands on `scripts/x`). .mcp.json and .gitattributes also count in
 * a subdirectory (both are honoured there).
 */
export function isSensitivePath(path: string): boolean {
  const p = path.toLowerCase()
  const base = p.slice(p.lastIndexOf('/') + 1)
  // Inverted (F2/S1a): web/** is served live and plugins/** loads at agent start, both without a
  // build, so a path is sensitive unless it is plain source (src/, built before it goes live) or docs.
  // The explicit entries below stay: they also hold for a nested path under src/ or docs/.
  const plain = p.startsWith('src/') || p.startsWith('docs/')
  return !plain
    || p.startsWith('scripts/')
    || /(?:^|\/)\.claude\//.test(p)
    || /^agents\/(?:.*\/)?\.claude\//.test(p)
    || base === 'claude.md'
    || base === '.mcp.json'
    || base === '.gitattributes'
    || p === '.gitmodules'
    || p === 'package.json'
    || p === 'package-lock.json'
    || p === 'update.sh'
}

const RAW_META_RE = /^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z])\d*$/
const NUMSTAT_RE = /^(\d+|-)\t(\d+|-)\t([\s\S]*)$/

function byPath(a: { path: string }, b: { path: string }): number {
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0
}

// The tip is foreign input: no external diff driver, no textconv, no rename detection, NUL
// separated output so a path with a newline, quote, `<` or `&` is parsed as exactly that path.
// Exported for the test that proves the flags (git 2.50 runs no textconv for --raw/--numstat, so the
// flags there are defence in depth).
export function diffArgv(kind: '--raw' | '--numstat', base: string, tip: string): string[] {
  return ['diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--no-color', kind, '-z', base, tip, '--']
}

export async function diffSummary(base: string, tip: string): Promise<RepoResult<DiffSummary>> {
  if (!SHA_RE.test(base)) return badSha('base')
  if (!SHA_RE.test(tip)) return badSha('tip')
  const c = await checkRepoConfig()
  if (!c.ok) return c
  const raw = await runGit(diffArgv('--raw', base, tip), { timeoutMs: 30_000 })
  if (!raw.ok) return failed('diff --raw', raw)
  const num = await runGit(diffArgv('--numstat', base, tip), { timeoutMs: 30_000 })
  if (!num.ok) return failed('diff --numstat', num)

  const unparsable = (sub: string): RepoFailure => failed(sub, { ...raw, code: null, error: 'unparsable output' })
  const sensitive = new Set<string>()
  const symlinks: ModeEntry[] = []
  const modeChanges: ModeEntry[] = []
  const gitlinks: ModeEntry[] = []
  let files = 0

  const rawTokens = raw.stdout.split('\0')
  for (let i = 0; i < rawTokens.length; i += 2) {
    const meta = rawTokens[i]
    if (meta === '' && i === rawTokens.length - 1) break
    const m = RAW_META_RE.exec(meta)
    const path = rawTokens[i + 1]
    if (!m || path === undefined || path === '') return unparsable('diff --raw')
    const entry: ModeEntry = { path, oldMode: m[1], newMode: m[2] }
    files++
    if (isSensitivePath(path)) sensitive.add(path)
    if (entry.oldMode === '120000' || entry.newMode === '120000') symlinks.push(entry)
    if (entry.oldMode === '160000' || entry.newMode === '160000') gitlinks.push(entry)
    if ((entry.newMode === '100644' || entry.newMode === '100755') && (entry.oldMode === '100755') !== (entry.newMode === '100755')) {
      modeChanges.push(entry)
    }
  }

  let additions = 0
  let deletions = 0
  let binaryFiles = 0
  for (const rec of num.stdout.split('\0')) {
    if (rec === '') continue
    const m = NUMSTAT_RE.exec(rec)
    if (!m) return unparsable('diff --numstat')
    if (m[1] === '-' || m[2] === '-') { binaryFiles++; continue }
    additions += Number(m[1])
    deletions += Number(m[2])
  }

  return {
    ok: true,
    value: {
      files, additions, deletions, binaryFiles,
      sensitive: [...sensitive].sort(),
      symlinks: symlinks.sort(byPath),
      modeChanges: modeChanges.sort(byPath),
      gitlinks: gitlinks.sort(byPath),
    },
  }
}
