import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { deflateSync } from 'node:zlib'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'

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
  | 'unsafe_repo'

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

interface GitOut { ok: boolean; code: number; stdout: Buffer }

// The dashboard's environment minus every GIT_* variable: an inherited GIT_DIR, GIT_CONFIG*, GIT_INDEX_FILE or
// GIT_NAMESPACE would point the reads (and the driver check) at something other than the repo the merge measures.
function inheritedEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  return env
}

function git(repo: string, args: string[], maxBuffer: number, extraEnv: Record<string, string> = {}): Promise<GitOut> {
  return new Promise((resolve) => {
    execFile(
      'git',
      ['-C', repo, ...args],
      {
        encoding: 'buffer',
        timeout: GIT_TIMEOUT_MS,
        maxBuffer,
        windowsHide: true,
        env: { ...inheritedEnv(), GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', GIT_NO_REPLACE_OBJECTS: '1', LC_ALL: 'C', ...extraEnv },
      },
      (err, stdout) => {
        // A non-zero exit carries a numeric code; a spawn failure, a timeout or an overflow does not (-1).
        const raw = err ? (err as { code?: unknown }).code : 0
        const code = typeof raw === 'number' ? raw : -1
        resolve({ ok: !err, code, stdout: Buffer.isBuffer(stdout) ? stdout : Buffer.alloc(0) })
      },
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

export type MergeChanges =
  | { readonly kind: 'conflict' }
  | { readonly kind: 'merged'; readonly files: ChangedFile[]; readonly drift: string[] }

function parseRaw(buf: Buffer): ChangedFile[] {
  const parts = buf.toString('utf8').split('\0')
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

// git's well-known empty tree (SHA-1): as the attribute source it means "no attributes at all".
const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'

async function nonEmptyFile(path: string): Promise<boolean> {
  try {
    return (await stat(path)).size > 0
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw new ArticleReadError('git_failed')
  }
}

const RAW_DIFF = ['diff', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--ignore-submodules=none']

/**
 * What merging `tipCommit` into `liveCommit` would change on the live branch, computed from the merge git itself would
 * make (`git merge-tree --write-tree`), never from a single merge base: with several merge bases (a criss-cross
 * history) `live...tip` picks one and can hide a change the real merge makes. `files` is `git diff --raw live <merged
 * tree>`: the status letter and the new mode of each path (a symlink is 120000, a submodule 160000; a rename is a
 * delete + an add). `drift` names the changed paths whose merged content is not the tip's own (git combined both
 * sides), so the bytes that would land are not the bytes read at the tip. A conflicting merge answers `conflict`.
 * merge-tree writes into a throwaway object directory (the repo's objects are read as an alternate), so the website
 * repo itself is never written. Both arguments must be 40-hex commit ids, checked BEFORE git is spawned.
 * Throws git_failed when git fails, the output does not parse, or a list exceeds the cap.
 */
export async function mergeChangedFiles(repo: string, liveCommit: string, tipCommit: string): Promise<MergeChanges> {
  if (typeof liveCommit !== 'string' || !COMMIT_RE.test(liveCommit)) throw new ArticleReadError('bad_commit')
  if (typeof tipCommit !== 'string' || !COMMIT_RE.test(tipCommit)) throw new ArticleReadError('bad_commit')
  const dirOut = await git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir'], 4096)
  const commonDir = dirOut.stdout.toString('utf8').trim()
  if (!dirOut.ok || !isAbsolute(commonDir)) throw new ArticleReadError('git_failed')
  // The merge must be git's plain one, the one a driver-less merge (GitHub's) makes: no system or global config, no
  // attributes from the work tree, the global attributes file or the repo config. What these switches cannot shut off is
  // refused instead (fail closed): a merge driver or merge.default in the repo config, a non-empty .git/info/attributes.
  const isolated = { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_ATTR_NOSYSTEM: '1' }
  const drivers = await git(repo, ['config', '--get-regexp', '^merge\\.(default|.*\\.driver)$'], 4096, isolated)
  if (drivers.code !== 1) throw new ArticleReadError(drivers.ok ? 'unsafe_repo' : 'git_failed')
  if (await nonEmptyFile(join(commonDir, 'info', 'attributes'))) throw new ArticleReadError('unsafe_repo')
  const scratch = await mkdtemp(join(tmpdir(), 'articles-merge-'))
  try {
    // The empty tree is not stored in every repo, and --attr-source needs the object: write it (a loose object is the
    // zlib-deflated "tree 0\0", and git checks it against its id when read).
    await mkdir(join(scratch, EMPTY_TREE.slice(0, 2)))
    await writeFile(join(scratch, EMPTY_TREE.slice(0, 2), EMPTY_TREE.slice(2)), deflateSync(Buffer.from('tree 0\0', 'latin1')))
    const env = { ...isolated, GIT_OBJECT_DIRECTORY: scratch, GIT_ALTERNATE_OBJECT_DIRECTORIES: join(commonDir, 'objects'), GIT_LITERAL_PATHSPECS: '1' }
    const merged = await git(repo, [`--attr-source=${EMPTY_TREE}`, '-c', 'core.attributesFile=/dev/null', 'merge-tree', '--write-tree', '--no-messages', '-z', liveCommit, tipCommit], DIFF_MAX_BYTES, env)
    if (merged.code === 1) return { kind: 'conflict' }
    const tree = merged.stdout.toString('utf8').split('\0')[0] ?? ''
    if (!merged.ok || !COMMIT_RE.test(tree)) throw new ArticleReadError('git_failed')
    const out = await git(repo, [...RAW_DIFF, liveCommit, tree, '--'], DIFF_MAX_BYTES, env)
    if (!out.ok) throw new ArticleReadError('git_failed')
    const files = parseRaw(out.stdout)
    if (files.length === 0) return { kind: 'merged', files, drift: [] }
    const vsTip = await git(repo, [...RAW_DIFF, tipCommit, tree, '--', ...files.map((f) => f.path)], DIFF_MAX_BYTES, env)
    if (!vsTip.ok) throw new ArticleReadError('git_failed')
    return { kind: 'merged', files, drift: parseRaw(vsTip.stdout).map((f) => f.path) }
  } finally {
    await rm(scratch, { recursive: true, force: true })
  }
}

/** Whether `ancestor` is `descendant` itself or one of its ancestors (`git merge-base --is-ancestor`). Throws git_failed. */
export async function isAncestor(repo: string, ancestor: string, descendant: string): Promise<boolean> {
  if (typeof ancestor !== 'string' || !COMMIT_RE.test(ancestor)) throw new ArticleReadError('bad_commit')
  if (typeof descendant !== 'string' || !COMMIT_RE.test(descendant)) throw new ArticleReadError('bad_commit')
  const out = await git(repo, ['merge-base', '--is-ancestor', ancestor, descendant], 64)
  if (out.code === 0) return true
  if (out.code === 1) return false
  throw new ArticleReadError('git_failed')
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
