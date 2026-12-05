import { execFile } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname } from 'node:path'
import { PROJECT_ROOT } from '../../config.js'

// Hardened git runner of the owner-merge module (card 4e0013c8, spec D7). EVERY git call of
// src/web/owner-merge/ goes through runGit(); this file holds the module's only child-process
// call (a test pins that). The repo is attacker-influenced input (the tip may carry
// .gitattributes, the local config may carry fsmonitor/filter/textconv/include entries), so:
//   - the environment is built from scratch: nothing inherited, no GIT_DIR / GIT_WORK_TREE /
//     GIT_CONFIG_* / GIT_CONFIG_PARAMETERS from the caller;
//   - global and system config and attributes are switched off, hooks and fsmonitor are
//     overridden on the command line, auto gc/maintenance is off;
//   - checkRepoConfig() refuses any local config key outside a short allowlist, BEFORE any git work.

const GIT_BIN = '/usr/bin/git'
const DEFAULT_TIMEOUT_MS = 15_000
const MAX_BUFFER = 32 * 1024 * 1024

// Command-line overrides, always first (they beat the repo-local config).
const HARDENING_ARGS = [
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'gc.auto=0',
  '-c', 'maintenance.auto=false',
]

export interface GitOptions {
  /** true only for the one executor write; read calls get GIT_OPTIONAL_LOCKS=0. */
  write?: boolean
  timeoutMs?: number
}

export interface GitResult {
  /** exit code 0 */
  ok: boolean
  /** exit code, null when git did not run to an exit (spawn error, timeout, output over the cap) */
  code: number | null
  stdout: string
  stderr: string
  timedOut: boolean
  /** set when code is null */
  error?: string
}

function gitEnv(cwd: string, write: boolean): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
    HOME: '/var/empty',
    LC_ALL: 'C',
    // git's own temp files go to the process temp dir, not a shared /tmp (and a sandboxed run refuses /tmp).
    TMPDIR: tmpdir(),
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_ATTR_NOSYSTEM: '1',
    // refs/replace must not make a read (diff, rev-list) differ from what the merge itself sees.
    GIT_NO_REPLACE_OBJECTS: '1',
    // The repo must be the cwd itself: git never walks up into a parent repository.
    GIT_CEILING_DIRECTORIES: dirname(cwd),
  }
  if (!write) env.GIT_OPTIONAL_LOCKS = '0'
  return env
}

/**
 * Run git on the live repo root (read at call time) with the D7 hardening. Never throws on a
 * non-zero exit; callers read `code`. The first argv element must be the subcommand: a leading
 * option would let a caller smuggle global options (-c, -C, --git-dir) past the hardening.
 */
export function runGit(argv: string[], opts: GitOptions = {}): Promise<GitResult> {
  if (argv.length === 0 || argv[0].startsWith('-')) {
    return Promise.reject(new TypeError('runGit: the first argument must be a git subcommand'))
  }
  const write = opts.write === true
  const timeout = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS
  return new Promise((resolve) => {
    let cwd: string
    try {
      cwd = realpathSync(PROJECT_ROOT)
    } catch (e) {
      resolve({ ok: false, code: null, stdout: '', stderr: '', timedOut: false, error: `cwd: ${(e as Error).message}` })
      return
    }
    const child = execFile(
      GIT_BIN,
      [...HARDENING_ARGS, ...argv],
      { cwd, env: gitEnv(cwd, write), timeout, killSignal: 'SIGKILL', maxBuffer: MAX_BUFFER, encoding: 'utf8' },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ ok: true, code: 0, stdout, stderr, timedOut: false })
          return
        }
        const e = err as NodeJS.ErrnoException & { killed?: boolean }
        const code = typeof e.code === 'number' ? e.code : null
        const timedOut = e.killed === true && code === null && typeof e.code !== 'string'
        resolve({
          ok: false,
          code,
          stdout: stdout ?? '',
          stderr: stderr ?? '',
          timedOut,
          ...(code === null ? { error: timedOut ? 'timeout' : String(e.code ?? e.message) } : {}),
        })
      },
    )
    child.stdin?.end()
  })
}

// Local config keys the owner-merge flow tolerates (spec D7), as an exact list: no prefix wildcard
// (branch.<b>.mergeoptions and remote.<n>.vcs|proxy|uploadpack|receivepack|promisor|partialclonefilter
// all change what git runs or how it merges). `git config --local` does not follow includes, so an
// include.path shows up as a key and is refused like everything else. Git prints section and
// variable names lowercased (the subsection keeps its case), so the keys are compared as printed.
const ALLOWED_CONFIG_KEY = [
  /^core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode)$/,
  /^remote\..+\.(url|pushurl|fetch)$/,
  /^branch\..+\.(remote|merge|pushremote|description)$/,
  /^user\.(name|email)$/,
]

export type RepoConfigCheck = { ok: true } | { ok: false; reason: 'repo_config'; key: string }

// The key name goes into an audit row and a message: bounded, no control characters, never a value.
function safeKeyName(key: string): string {
  // A key with a subsection (url.<url>.insteadof, http.<url>.*, credential.<url>.*) can carry a
  // secret in the subsection: it is never printed, only <section>.<…>.<variable>.
  const first = key.indexOf('.')
  const last = key.lastIndexOf('.')
  const shown = first !== -1 && last > first ? `${key.slice(0, first)}.<…>.${key.slice(last + 1)}` : key
  // eslint-disable-next-line no-control-regex
  return shown.replace(/[\u0000-\u001f\u007f]/g, '�').slice(0, 200)
}

/**
 * The config allowlist. Fails closed: an unreadable config (git exits non-zero, times out) is a
 * refusal too. Section and variable names come back lowercased (`includeif.<cond>.path`).
 */
export async function checkRepoConfig(): Promise<RepoConfigCheck> {
  const r = await runGit(['config', '--local', '--name-only', '--list', '-z'])
  if (!r.ok) return { ok: false, reason: 'repo_config', key: '(config unreadable)' }
  for (const raw of r.stdout.split('\0')) {
    const key = raw.split('\n')[0]
    if (key === '') continue
    if (!ALLOWED_CONFIG_KEY.some((re) => re.test(key))) {
      return { ok: false, reason: 'repo_config', key: safeKeyName(key) }
    }
  }
  return { ok: true }
}
