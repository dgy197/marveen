import { execFile } from 'node:child_process'

// Read-only access to the website repo through the git CLI. execFile only, never
// a shell: every argument is its own argv entry. Reads go by COMMIT id, so one
// request sees one consistent version even while the branch moves.

export const MD_MAX_BYTES = 512 * 1024
export const IMAGE_MAX_BYTES = 8 * 1024 * 1024
const GIT_TIMEOUT_MS = 10_000
const DIFF_MAX_BYTES = 256 * 1024

export type ArticleReadErrorCode =
  | 'bad_branch'
  | 'bad_commit'
  | 'bad_path'
  | 'branch_not_found'
  | 'not_found'
  | 'not_a_file'
  | 'too_large'
  | 'git_failed'
  | 'frontmatter_invalid'

export class ArticleReadError extends Error {
  constructor(public readonly code: ArticleReadErrorCode, message?: string) {
    super(message ?? code)
    this.name = 'ArticleReadError'
  }
}

const COMMIT_RE = /^[0-9a-f]{40}$/
const PATH_RE = /^[A-Za-z0-9._\/-]+$/
const BRANCH_RE = /^[A-Za-z0-9._\/-]{1,120}$/

/** A repo-relative path git may be asked for: strict charset, no `..`, not absolute. */
export function isSafeRepoPath(path: unknown): path is string {
  if (typeof path !== 'string' || path.length === 0 || path.length > 300) return false
  if (!PATH_RE.test(path) || path.startsWith('/')) return false
  return !path.split('/').some((seg) => seg === '..' || seg === '.' || seg === '')
}

export function isSafeBranch(branch: unknown): branch is string {
  if (typeof branch !== 'string' || !BRANCH_RE.test(branch)) return false
  if (branch.startsWith('-') || branch.endsWith('/') || branch.endsWith('.lock')) return false
  return !branch.includes('..') && !branch.includes('//')
}

interface GitOut { ok: boolean; stdout: Buffer }

function git(repo: string, args: string[], maxBuffer: number): Promise<GitOut> {
  return new Promise((resolve) => {
    execFile(
      'git',
      ['-C', repo, ...args],
      {
        encoding: 'buffer',
        timeout: GIT_TIMEOUT_MS,
        maxBuffer,
        windowsHide: true,
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', LC_ALL: 'C' },
      },
      (err, stdout) => resolve({ ok: !err, stdout: Buffer.isBuffer(stdout) ? stdout : Buffer.alloc(0) }),
    )
  })
}

/** The 40-hex commit a local branch points at, or null when the branch does not exist. */
export async function resolveCommit(repo: string, branch: string): Promise<string | null> {
  if (!isSafeBranch(branch)) throw new ArticleReadError('bad_branch')
  const out = await git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`], 4096)
  if (!out.ok) return null
  const sha = out.stdout.toString('utf8').trim()
  return COMMIT_RE.test(sha) ? sha : null
}

export interface ChangedFile {
  path: string
  /** The git status letter: A, M, D, T (type change), ... */
  status: string
  /** The file mode after the change as 6 octal digits ('000000' for a deletion). */
  newMode: string
}

const RAW_META_RE = /^:([0-7]{6}) ([0-7]{6}) [0-9a-f]{40} [0-9a-f]{40} ([A-Z])$/

/**
 * The files that differ between the merge base of `liveCommit`/`tipCommit` and `tipCommit`
 * (`git diff --raw -z live...tip`): what merging the tip would change, with the status letter and the new mode
 * of each (a symlink is 120000, a submodule 160000). Both arguments must be 40-hex commit ids, checked BEFORE git
 * is spawned. Renames are listed as delete + add (--no-renames), so a moved file shows both of its paths.
 * Throws git_failed when git fails, the output does not parse, or the list exceeds the cap.
 */
export async function changedFilesSince(repo: string, liveCommit: string, tipCommit: string): Promise<ChangedFile[]> {
  if (typeof liveCommit !== 'string' || !COMMIT_RE.test(liveCommit)) throw new ArticleReadError('bad_commit')
  if (typeof tipCommit !== 'string' || !COMMIT_RE.test(tipCommit)) throw new ArticleReadError('bad_commit')
  const out = await git(repo, ['diff', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--ignore-submodules=none', `${liveCommit}...${tipCommit}`, '--'], DIFF_MAX_BYTES)
  if (!out.ok) throw new ArticleReadError('git_failed')
  const parts = out.stdout.toString('utf8').split('\0')
  if (parts.length > 0 && parts[parts.length - 1] === '') parts.pop()
  const files: ChangedFile[] = []
  for (let i = 0; i < parts.length; i += 2) {
    const m = RAW_META_RE.exec(parts[i]!)
    const path = parts[i + 1]
    if (!m || path === undefined || path.length === 0) throw new ArticleReadError('git_failed')
    files.push({ path, status: m[3]!, newMode: m[2]! })
  }
  return files
}

/** The bytes of `path` at `commit`. Size is checked BEFORE the content is read. */
export async function showFile(repo: string, commit: string, path: string, maxBytes: number): Promise<Buffer> {
  if (typeof commit !== 'string' || !COMMIT_RE.test(commit)) throw new ArticleReadError('bad_commit')
  if (!isSafeRepoPath(path)) throw new ArticleReadError('bad_path')
  const spec = `${commit}:${path}`
  const type = await git(repo, ['cat-file', '-t', spec], 64)
  if (!type.ok) throw new ArticleReadError('not_found', `not_found: ${path}`)
  if (type.stdout.toString('utf8').trim() !== 'blob') throw new ArticleReadError('not_a_file', `not_a_file: ${path}`)
  const sizeOut = await git(repo, ['cat-file', '-s', spec], 64)
  const size = Number(sizeOut.stdout.toString('utf8').trim())
  if (!sizeOut.ok || !Number.isSafeInteger(size) || size < 0) throw new ArticleReadError('git_failed')
  if (size > maxBytes) throw new ArticleReadError('too_large', `too_large: ${path} (${size} > ${maxBytes})`)
  const body = await git(repo, ['show', spec], maxBytes + 1024)
  if (!body.ok) throw new ArticleReadError('git_failed')
  return body.stdout
}
