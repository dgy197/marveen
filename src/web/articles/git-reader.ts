import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { deflateSync } from 'node:zlib'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { logger } from '../../logger.js'
import { isCmsBranch } from './branches.js'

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

interface GitOut { ok: boolean; code: number; stdout: Buffer; stderr: Buffer }

const STDERR_CAP = 4096

// The dashboard's environment minus every GIT_* variable: an inherited GIT_DIR, GIT_CONFIG*, GIT_INDEX_FILE or
// GIT_NAMESPACE would point the reads (and the driver check) at something other than the repo the merge measures.
function inheritedEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  return env
}

function git(repo: string, args: string[], maxBuffer: number, extraEnv: Record<string, string> = {}, timeoutMs: number = GIT_TIMEOUT_MS): Promise<GitOut> {
  return new Promise((resolve) => {
    execFile(
      'git',
      ['-C', repo, ...args],
      {
        encoding: 'buffer',
        timeout: timeoutMs,
        maxBuffer,
        windowsHide: true,
        env: { ...inheritedEnv(), GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', GIT_NO_REPLACE_OBJECTS: '1', LC_ALL: 'C', ...extraEnv },
      },
      (err, stdout, stderr) => {
        // A non-zero exit carries a numeric code; a spawn failure, a timeout or an overflow does not (-1).
        const raw = err ? (err as { code?: unknown }).code : 0
        const code = typeof raw === 'number' ? raw : -1
        resolve({ ok: !err, code, stdout: Buffer.isBuffer(stdout) ? stdout : Buffer.alloc(0), stderr: Buffer.isBuffer(stderr) ? stderr.subarray(0, STDERR_CAP) : Buffer.alloc(0) })
      },
    )
  })
}

async function revParseCommit(repo: string, branch: string, refBase: string): Promise<string | null> {
  if (!isSafeBranch(branch)) throw new ArticleReadError('bad_branch')
  const out = await git(repo, ['rev-parse', '--verify', '--quiet', `${refBase}${branch}^{commit}`], 4096)
  if (!out.ok) return null
  const sha = out.stdout.toString('utf8').trim()
  return COMMIT_RE.test(sha) ? sha : null
}

/** The 40-hex commit a local branch points at, or null when the branch does not exist. */
export function resolveCommit(repo: string, branch: string): Promise<string | null> {
  return revParseCommit(repo, branch, 'refs/heads/')
}

/** The commit refs/remotes/origin/<branch> holds after an earlier fetch, or null. No fetch, no network (the list uses it). */
export function readRemoteRef(repo: string, branch: string): Promise<string | null> {
  return revParseCommit(repo, branch, 'refs/remotes/origin/')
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

/**
 * The article md files under src/content/blog (HU and EN) at `commit` whose frontmatter names translationKey `key`
 * (a line `translationKey: key`, bare or quoted, a space before the colon or a trailing # comment allowed; a
 * folded or block scalar is not matched, Sveltia writes such a key on one line). `key` must be a registry key (lowercase, digits, hyphens), so it is
 * a literal in the pattern. -z keeps odd file names unquoted. Throws git_failed when git fails.
 */
export async function filesWithTranslationKey(repo: string, commit: string, key: string): Promise<string[]> {
  if (!COMMIT_RE.test(commit) || !/^[a-z0-9][a-z0-9-]{0,79}$/.test(key)) throw new ArticleReadError('bad_commit')
  const out = await git(repo, ['grep', '-l', '-z', '-I', '-E', '-e', `^translationKey[[:space:]]*:[[:space:]]*["']?${key}["']?[[:space:]]*(#.*)?$`, commit, '--', 'src/content/blog'], 1 << 20)
  if (out.code === 1) return []
  if (!out.ok) throw new ArticleReadError('git_failed')
  const pre = `${commit}:`
  return out.stdout.toString('utf8').split('\0').filter((l) => l.startsWith(pre)).map((l) => l.slice(pre.length))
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

// --- live branch from origin -------------------------------------------------------

const FETCH_TIMEOUT_MS = 20_000
const LIVE_CACHE_MS = 30_000

export type LiveFetchResult =
  | { ok: true; commit: string }
  | { ok: false; error: 'live_fetch_failed' | 'live_branch_missing' | 'unsafe_repo' }

const liveCache = new Map<string, { at: number; commit: string }>()
const liveInflight = new Map<string, Promise<LiveFetchResult>>()
const liveInflightFresh = new Map<string, Promise<LiveFetchResult>>()
let liveNow: () => number = () => Date.now()
let liveTestPolicy: { allowFile: boolean } | null = null

/** Test-only: empties the live-fetch cache and in-flight map; an optional clock replaces Date.now. */
export function __resetLiveFetchCache(now?: () => number): void {
  liveCache.clear()
  liveInflight.clear()
  liveInflightFresh.clear()
  liveNow = now ?? (() => Date.now())
}

/** Test-only: lets the fetch use a local file origin (transport `file`, absolute-path URL). null = production policy. */
export function __setLiveFetchTestPolicy(p: { allowFile: boolean } | null): void {
  liveTestPolicy = p
}

const GITHUB_ORIGIN_RE = /^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+?(\.git)?$/
const LOCAL_ORIGIN_RE = /^\/[^\0]+$/

/** Production: a plain https GitHub repo URL (no userinfo, no query). With allowFile (tests only) an absolute local path too. */
export function isAllowedOriginUrl(url: string, allowFile: boolean): boolean {
  if (GITHUB_ORIGIN_RE.test(url)) return true
  return allowFile && LOCAL_ORIGIN_RE.test(url)
}

// ALLOWLIST of repo-level config keys (a deny-list does not converge: fetch.bundleURI, core.alternateRefsCommand, ...).
// git lowercases section and variable names and keeps a subsection's case. Only scopes named here are the owner's own
// setup and skip the check; local, worktree, command and any future scope must pass it.
const TRUSTED_SCOPES: ReadonlySet<string> = new Set(['global', 'system', 'unknown'])
const ALLOWED_REPO_KEYS: ReadonlySet<string> = new Set([
  'core.repositoryformatversion', 'core.filemode', 'core.bare', 'core.logallrefupdates', 'core.ignorecase', 'core.precomposeunicode',
  'remote.origin.url', 'remote.origin.fetch',
  'user.name', 'user.email',
])
const ALLOWED_BRANCH_KEY_RE = /^branch\..+\.(remote|merge)$/

/** The extra environment of the live fetch: https only in production, https and file under the test policy. */
export function liveFetchEnv(policy: { allowFile: boolean } | null): Record<string, string> {
  return { GIT_ALLOW_PROTOCOL: policy?.allowFile === true ? 'https:file' : 'https' }
}

// A key name goes to the log: bounded, no control characters, never a value. Same rule as owner-merge/git.ts safeKeyName.
function safeKeyName(key: string): string {
  // A key with a subsection (url.<url>.insteadof, http.<url>.*, credential.<url>.*) can carry a
  // secret in the subsection: it is never printed, only <section>.<…>.<variable>.
  const first = key.indexOf('.')
  const last = key.lastIndexOf('.')
  const shown = first !== -1 && last > first ? `${key.slice(0, first)}.<…>.${key.slice(last + 1)}` : key
  // eslint-disable-next-line no-control-regex
  return shown.replace(/[\u0000-\u001f\u007f]/g, '�').slice(0, 200)
}

function firstStderrLine(buf: Buffer): string {
  const line = buf.toString('utf8').split('\n').find((l) => l.trim() !== '') ?? ''
  return line.replace(/:\/\/[^\s/@]*@/g, '://***@').slice(0, 200)
}

async function doLiveFetch(repo: string, branch: string): Promise<LiveFetchResult> {
  const allowFile = liveTestPolicy?.allowFile === true
  // The origin URL must be a plain GitHub https URL: a repo-local config cannot be trusted with anything else.
  const urlOut = await git(repo, ['config', '--get-all', 'remote.origin.url'], 4096)
  if (!urlOut.ok) {
    if (urlOut.code !== 1) logger.warn({ branch, code: urlOut.code }, 'Article live branch: origin url read failed')
    return { ok: false, error: 'live_fetch_failed' }
  }
  const urls = urlOut.stdout.toString('utf8').split('\n').filter((l) => l !== '')
  if (urls.length === 0) return { ok: false, error: 'live_fetch_failed' }
  if (urls.length !== 1 || !isAllowedOriginUrl(urls[0]!, allowFile)) {
    logger.warn({ branch }, 'Article live branch fetch refused: origin url is not an allowed https GitHub url')
    return { ok: false, error: 'unsafe_repo' }
  }
  // Every non-trusted-scope key must be on the allowlist; global and system config is the owner's own setup (e.g. the
  // keychain credential helper) and stays allowed.
  // -z with --name-only gives NUL-terminated records `<scope>\0<key>\0`, so a `=` or a newline inside a subsection name
  // cannot shift where the key ends (the line format split on the first `=`).
  const cfg = await git(repo, ['config', '--show-scope', '--includes', '--name-only', '--list', '-z'], 65536)
  if (!cfg.ok) {
    logger.warn({ branch, code: cfg.code }, 'Article live branch: config scan failed')
    return { ok: false, error: 'live_fetch_failed' }
  }
  const parts = cfg.stdout.toString('utf8').split('\0')
  // Every record ends with a NUL: exactly one trailing empty element, and scope/key pairs after it. Anything else is not
  // parsed, it is refused.
  if (parts.pop() !== '' || parts.length % 2 !== 0) {
    logger.warn({ branch }, 'Article live branch fetch refused: git config listing is malformed')
    return { ok: false, error: 'unsafe_repo' }
  }
  const bad: string[] = []
  for (let i = 0; i < parts.length; i += 2) {
    const scope = parts[i]!
    const key = parts[i + 1]!
    // eslint-disable-next-line no-control-regex
    if (scope === '' || key === '' || /[\u0000-\u001f\u007f]/.test(key)) { bad.push(safeKeyName(key)); continue }
    if (TRUSTED_SCOPES.has(scope)) continue
    if (!ALLOWED_REPO_KEYS.has(key) && !ALLOWED_BRANCH_KEY_RE.test(key)) bad.push(safeKeyName(key))
  }
  if (bad.length > 0) {
    // Key names only (safeKeyName hides a subsection), never values: a value can hold a credential or a command.
    logger.warn({ branch, keys: [...new Set(bad)].slice(0, 10) }, 'Article live branch fetch refused: git config key outside the allowlist')
    return { ok: false, error: 'unsafe_repo' }
  }
  // An alternates file makes git read objects (and run nothing, but trust refs) from elsewhere: refuse it.
  const alt = await git(repo, ['rev-parse', '--git-path', 'objects/info/alternates'], 4096)
  if (!alt.ok) {
    logger.warn({ branch, code: alt.code }, 'Article live branch: alternates path lookup failed')
    return { ok: false, error: 'live_fetch_failed' }
  }
  const altRel = alt.stdout.toString('utf8').trim()
  if (altRel === '') return { ok: false, error: 'live_fetch_failed' }
  const altStat = await stat(isAbsolute(altRel) ? altRel : join(repo, altRel)).then(() => true, (e: NodeJS.ErrnoException) => (e.code === 'ENOENT' ? false : null))
  if (altStat !== false) {
    logger.warn({ branch }, 'Article live branch fetch refused: objects/info/alternates present')
    return { ok: false, error: altStat === null ? 'live_fetch_failed' : 'unsafe_repo' }
  }
  const ref = `refs/remotes/origin/${branch}`
  // The fetch goes to the validated literal URL, not the name `origin` (so no remote-name config can redirect it).
  const out = await git(
    repo,
    ['-c', 'core.hooksPath=/dev/null',
      'fetch', '--no-tags', '--no-recurse-submodules', '--no-write-fetch-head', '--no-auto-maintenance', '--quiet', urls[0]!, `+refs/heads/${branch}:${ref}`],
    65536, liveFetchEnv(liveTestPolicy), FETCH_TIMEOUT_MS,
  )
  // The remote answered but has no such branch: git exits 128 with this fixed English line (LC_ALL=C), not a transport failure.
  if (!out.ok && out.code === 128 && /couldn't find remote ref/.test(out.stderr.toString('utf8'))) return { ok: false, error: 'live_branch_missing' }
  if (!out.ok) {
    logger.warn({ branch, code: out.code, stderr: firstStderrLine(out.stderr) }, 'Article live branch fetch failed')
    return { ok: false, error: 'live_fetch_failed' }
  }
  const rev = await git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], 4096)
  const sha = rev.ok ? rev.stdout.toString('utf8').trim() : ''
  if (!COMMIT_RE.test(sha)) {
    logger.warn({ branch, code: rev.code }, 'Article live branch: rev-parse after a good fetch gave no commit')
    return { ok: false, error: 'live_fetch_failed' }
  }
  return { ok: true, commit: sha }
}

/**
 * The commit the live branch has on `origin`, fetched into refs/remotes/origin/<branch> (the local branch of the same
 * name goes stale). A success is reused for 30 s, concurrent callers share one fetch, a failure is never cached.
 * `fresh` skips the cache hit and never joins a non-fresh fetch already in flight (it starts, and shares with other
 * fresh callers, its own); a success still refreshes the cache.
 */
export function fetchLiveCommit(repo: string, branch: string, opts?: { fresh?: boolean }): Promise<LiveFetchResult> {
  if (!isSafeBranch(branch)) throw new ArticleReadError('bad_branch')
  const key = `${repo}\0${branch}`
  const fresh = opts?.fresh === true
  const hit = fresh ? undefined : liveCache.get(key)
  if (hit && liveNow() - hit.at < LIVE_CACHE_MS) return Promise.resolve({ ok: true, commit: hit.commit })
  const flights = fresh ? liveInflightFresh : liveInflight
  const pending = flights.get(key)
  if (pending) return pending
  const p = doLiveFetch(repo, branch).then((r) => {
    if (r.ok) liveCache.set(key, { at: liveNow(), commit: r.commit })
    return r
  }).finally(() => { flights.delete(key) })
  flights.set(key, p)
  return p
}

const LIVE_ERROR_CODE = { live_branch_missing: 'branch_not_found', live_fetch_failed: 'git_failed', unsafe_repo: 'unsafe_repo' } as const

/**
 * The tip an article is read at, resolved once per request. A content branch is the local ref; a cms branch is what
 * `origin` has (a local refs/heads of the same name is ignored, it goes stale). Any failure throws: no tip, no version.
 */
export async function resolveArticleTip(repo: string, branch: string, opts?: { fresh?: boolean }): Promise<string> {
  if (!isCmsBranch(branch)) {
    const commit = await resolveCommit(repo, branch)
    if (!commit) throw new ArticleReadError('branch_not_found', `branch_not_found: ${branch}`)
    return commit
  }
  const r = await fetchLiveCommit(repo, branch, opts)
  if (!r.ok) throw new ArticleReadError(LIVE_ERROR_CODE[r.error], `${LIVE_ERROR_CODE[r.error]}: ${branch}`)
  return r.commit
}
