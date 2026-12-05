import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest'
import net from 'node:net'
import { execFileSync } from 'node:child_process'
import {
  appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync,
  rmSync, symlinkSync, writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// Owner-merge node N2 (card 4e0013c8, spec D6/D7): the hardened git runner and the read-only repo
// state. Every case builds a throwaway repo under an absolute mkdtemp path (never the live tree);
// PROJECT_ROOT is mocked to point at it. The poisoning cases follow one pattern: a marker script
// proves whether the poisoned hook/filter/textconv ran. Each is first shown to run under PLAIN git
// (positive control, so "no marker" means something), and is absent through the hardened runner.
//
// Network: no network is used. A process-level guard refuses every non-loopback connect() and the
// live CDP ports (18800, 18899) BEFORE the connect, self-tested against this file's own blocked
// port 18997 (never 18800).

const state = vi.hoisted(() => ({ root: '' }))

vi.mock('../config.js', () => ({
  get PROJECT_ROOT() { return state.root },
}))

import { checkRepoConfig, runGit } from '../web/owner-merge/git.js'
import {
  commitExists, currentBranch, diffArgv, diffSummary, head, inProgressMarkers, isAncestor, isCleanTracked,
  isSensitivePath, revCount,
} from '../web/owner-merge/repo-state.js'

vi.setConfig({ testTimeout: 60_000 })

// --- network guard (self-tested) ----------------------------------------------------

const BLOCKED_PORTS = new Set([18800, 18899, 18997])
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost'])
const origConnect = net.Socket.prototype.connect
const origFetch = globalThis.fetch

function guardTarget(args: unknown[]): { host: string; port: number } | null {
  const first = Array.isArray(args[0]) ? (args[0] as unknown[])[0] : args[0]
  if (typeof first === 'object' && first !== null) {
    const o = first as { host?: unknown; port?: unknown; path?: unknown }
    if (typeof o.path === 'string') return { host: 'unix', port: 0 }
    const port = Number(o.port)
    if (o.host !== undefined && typeof o.host !== 'string') return null
    return Number.isInteger(port) ? { host: (o.host as string | undefined) ?? 'localhost', port } : null
  }
  const port = Number(first)
  if (!Number.isInteger(port)) return null
  return { host: typeof args[1] === 'string' ? args[1] : 'localhost', port }
}

// --- scratch, git helpers -------------------------------------------------------------

const GIT = '/usr/bin/git'
let scratch = ''
let setupHome = ''
let counter = 0

beforeAll(() => {
  net.Socket.prototype.connect = function guarded(this: net.Socket, ...args: unknown[]) {
    const t = guardTarget(args)
    if (t === null || (t.host !== 'unix' && (!LOOPBACK.has(t.host) || BLOCKED_PORTS.has(t.port)))) {
      throw new Error(`owner-merge N2 test guard: connect to ${t ? `${t.host}:${t.port}` : 'an unreadable target'} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
  globalThis.fetch = (() => { throw new Error('owner-merge N2 test guard: fetch is not allowed') }) as typeof fetch
  scratch = realpathSync(mkdtempSync(join(tmpdir(), 'owner-merge-git-')))
  setupHome = join(scratch, 'setup-home')
  mkdirSync(setupHome)
})

afterAll(() => {
  net.Socket.prototype.connect = origConnect
  globalThis.fetch = origFetch
  if (scratch) rmSync(scratch, { recursive: true, force: true })
})

describe('the network guard of this file (self-test)', () => {
  it('refuses a non-loopback address and the blocked test port before any connect', () => {
    expect(() => net.connect({ host: '127.0.0.1', port: 18997 })).toThrow(/refused/)
    expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
    expect(() => fetch('https://example.invalid/')).toThrow(/not allowed/)
  })
})

// Plain git: reads $HOME/.gitconfig, which is what the controls need. Never the real HOME.
function plainEnv(home: string): NodeJS.ProcessEnv {
  return {
    PATH: '/usr/bin:/bin',
    HOME: home,
    // git writes textconv temp files under $TMPDIR (else /tmp, which a sandboxed run may refuse).
    TMPDIR: tmpdir(),
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0',
    GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
}

// Setup git: a temp HOME and no global config at all.
function setupEnv(): NodeJS.ProcessEnv {
  return { ...plainEnv(setupHome), GIT_CONFIG_GLOBAL: '/dev/null' }
}

function g(cwd: string, args: string[], env: NodeJS.ProcessEnv = setupEnv()): string {
  return execFileSync(GIT, args, { cwd, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
}

function makeRepo(): string {
  const dir = join(scratch, `repo${++counter}`)
  mkdirSync(dir)
  g(dir, ['init', '-q', '-b', 'main'])
  writeFileSync(join(dir, 'README'), 'r\n')
  g(dir, ['add', '-A'])
  g(dir, ['commit', '-q', '-m', 'init'])
  state.root = dir
  return dir
}

function commitAll(dir: string, msg: string): string {
  g(dir, ['add', '-A'])
  g(dir, ['commit', '-q', '--allow-empty', '-m', msg])
  return g(dir, ['rev-parse', 'HEAD']).trim()
}

function put(dir: string, rel: string, content: string | Buffer): void {
  const p = join(dir, rel)
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, content)
}

// An executable that appends to a marker file, then runs `body` (fsmonitor: exit 0, clean filter:
// cat, textconv: cat "$1").
function markerScript(name: string, body: string): { path: string; marker: string } {
  const marker = join(scratch, `${name}.marker`)
  const path = join(scratch, `${name}.sh`)
  writeFileSync(path, `#!/bin/sh\necho ran >> '${marker}'\n${body}\n`)
  chmodSync(path, 0o755)
  return { path, marker }
}

function appendConfig(dir: string, text: string): void {
  appendFileSync(join(dir, '.git', 'config'), text)
}

async function withEnv<T>(vars: Record<string, string>, fn: () => Promise<T>): Promise<T> {
  const saved: Record<string, string | undefined> = {}
  for (const k of Object.keys(vars)) { saved[k] = process.env[k]; process.env[k] = vars[k] }
  try {
    return await fn()
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

// --- the runner -----------------------------------------------------------------------

describe('runGit', () => {
  it('refuses a leading option, so a caller cannot smuggle global options past the hardening', async () => {
    makeRepo()
    await expect(runGit(['-c', 'core.fsmonitor=x', 'status'])).rejects.toThrow(TypeError)
    await expect(runGit(['--git-dir=/tmp', 'status'])).rejects.toThrow(TypeError)
    await expect(runGit([])).rejects.toThrow(TypeError)
  })

  it('reports a non-zero exit as a result, not an exception', async () => {
    makeRepo()
    const r = await runGit(['rev-parse', '--verify', '--quiet', 'refs/heads/nope'])
    expect(r.ok).toBe(false)
    expect(r.code).toBe(1)
    expect(r.timedOut).toBe(false)
  })

  it('ignores GIT_DIR, GIT_WORK_TREE, GIT_CONFIG_* and GIT_CONFIG_PARAMETERS of the caller', async () => {
    const dir = makeRepo()
    const headSha = g(dir, ['rev-parse', 'HEAD']).trim()
    const decoy = join(scratch, 'decoy')
    mkdirSync(decoy)
    g(decoy, ['init', '-q', '-b', 'main'])
    writeFileSync(join(decoy, 'other'), 'decoy\n')
    commitAll(decoy, 'decoy commit')

    const control = markerScript('env-control', 'exit 0')
    const poison = markerScript('env-poison', 'exit 0')
    const badGlobal = join(scratch, 'bad-global-gitconfig')
    writeFileSync(badGlobal, `[core]\n\tfsmonitor = ${poison.path}\n`)

    // Positive controls: the same poison works on plain git.
    g(dir, ['status', '--short'], {
      ...setupEnv(), GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.fsmonitor', GIT_CONFIG_VALUE_0: control.path,
    })
    expect(existsSync(control.marker)).toBe(true)
    expect(g(dir, ['rev-parse', '--git-dir'], { ...setupEnv(), GIT_DIR: join(decoy, '.git') }).trim())
      .toBe(join(decoy, '.git'))

    await withEnv({
      GIT_DIR: join(decoy, '.git'),
      GIT_WORK_TREE: decoy,
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'core.fsmonitor',
      GIT_CONFIG_VALUE_0: poison.path,
      GIT_CONFIG_PARAMETERS: `'core.fsmonitor'='${poison.path}'`,
      GIT_CONFIG_GLOBAL: badGlobal,
    }, async () => {
      expect(await head()).toEqual({ ok: true, value: headSha })
      expect(await currentBranch()).toEqual({ ok: true, value: 'main' })
      expect(await isCleanTracked()).toEqual({ ok: true, value: true })
    })
    expect(existsSync(poison.marker)).toBe(false)
  })

  it('overrides a local core.fsmonitor on the command line (runGit itself, past the allowlist)', async () => {
    const dir = makeRepo()
    const fsm = markerScript('runner-fsm', 'exit 0')
    appendConfig(dir, `[core]\n\tfsmonitor = ${fsm.path}\n`)
    const r = await runGit(['status', '--porcelain'])
    expect(r.ok).toBe(true)
    expect(existsSync(fsm.marker)).toBe(false)
    // Positive control: plain git runs it.
    g(dir, ['status', '--short'])
    expect(existsSync(fsm.marker)).toBe(true)
  })

  it('overrides core.hooksPath and the repo hooks: a pre-commit hook does not run through runGit', async () => {
    const dir = makeRepo()
    const hook = markerScript('runner-hook', 'exit 0')
    mkdirSync(join(dir, '.git', 'hooks'), { recursive: true })
    writeFileSync(join(dir, '.git', 'hooks', 'pre-commit'), readFileSync(hook.path, 'utf8'))
    chmodSync(join(dir, '.git', 'hooks', 'pre-commit'), 0o755)
    appendConfig(dir, '[user]\n\tname = T\n\temail = t@example.invalid\n')
    put(dir, 'x.txt', 'x\n')
    g(dir, ['add', 'x.txt'])
    const r = await runGit(['commit', '-q', '-m', 'via runner'], { write: true })
    expect(r.ok).toBe(true)
    expect(existsSync(hook.marker)).toBe(false)
    // Positive control: plain git runs the hook.
    put(dir, 'y.txt', 'y\n')
    g(dir, ['add', 'y.txt'])
    g(dir, ['commit', '-q', '-m', 'plain'])
    expect(existsSync(hook.marker)).toBe(true)
  })

  it('does not read the HOME gitconfig of the caller: no fsmonitor, no textconv', async () => {
    const home = join(scratch, 'home-e')
    mkdirSync(home)
    const fsm = markerScript('home-fsm', 'exit 0')
    const tc = markerScript('home-textconv', 'cat "$1"')
    writeFileSync(join(home, '.gitconfig'),
      `[core]\n\tfsmonitor = ${fsm.path}\n[diff "x"]\n\ttextconv = ${tc.path}\n`)
    const dir = makeRepo()
    put(dir, '.gitattributes', '*.txt diff=x\n')
    put(dir, 'a.txt', 'one\n')
    const base = commitAll(dir, 'base')
    put(dir, 'a.txt', 'two\n')
    const tip = commitAll(dir, 'tip')

    await withEnv({ HOME: home }, async () => {
      const s = await diffSummary(base, tip)
      expect(s.ok).toBe(true)
      if (s.ok) expect(s.value).toMatchObject({ files: 1, additions: 1, deletions: 1 })
      expect(await isCleanTracked()).toEqual({ ok: true, value: true })
    })
    expect(existsSync(fsm.marker)).toBe(false)
    expect(existsSync(tc.marker)).toBe(false)

    // Positive control: plain git with that HOME runs both.
    g(dir, ['diff', base, tip], plainEnv(home))
    g(dir, ['status', '--short'], plainEnv(home))
    expect(existsSync(tc.marker)).toBe(true)
    expect(existsSync(fsm.marker)).toBe(true)
  })

  it('pin: git.ts is the only file of the module that imports child_process, with exactly one call', () => {
    const modDir = fileURLToPath(new URL('../web/owner-merge/', import.meta.url))
    const importers: string[] = []
    let calls = 0
    for (const f of readdirSync(modDir).filter((n) => n.endsWith('.ts'))) {
      const text = readFileSync(join(modDir, f), 'utf8')
      if (/child_process/.test(text)) importers.push(f)
      const code = text.replace(/\/\*[\s\S]*?\*\//g, '').split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')
      calls += (code.match(/(?<![.\w$])(?:execFile|execFileSync|spawn|spawnSync|exec|execSync|fork)\s*\(/g) ?? []).length
    }
    expect(importers).toEqual(['git.ts'])
    expect(calls).toBe(1)
  })
})

// --- the config allowlist --------------------------------------------------------------

describe('checkRepoConfig', () => {
  it('accepts a plain repo and the allowed core/remote/branch/user keys', async () => {
    const dir = makeRepo()
    expect(await checkRepoConfig()).toEqual({ ok: true })
    appendConfig(dir,
      '[remote "origin"]\n\turl = https://example.invalid/x.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
      + '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n'
      + '[user]\n\tname = T\n\temail = t@example.invalid\n')
    expect(await checkRepoConfig()).toEqual({ ok: true })
    expect(await head()).toMatchObject({ ok: true })
  })

  it('refuses a local core.fsmonitor with the key name, and the hook never runs', async () => {
    const dir = makeRepo()
    const fsm = markerScript('local-fsm', 'exit 0')
    appendConfig(dir, `[core]\n\tfsmonitor = ${fsm.path}\n`)
    const res = await checkRepoConfig()
    expect(res).toEqual({ ok: false, reason: 'repo_config', key: 'core.fsmonitor' })
    expect(JSON.stringify(res)).not.toContain(fsm.path)
    expect(await head()).toEqual({ ok: false, reason: 'repo_config', key: 'core.fsmonitor' })
    expect(await isCleanTracked()).toEqual({ ok: false, reason: 'repo_config', key: 'core.fsmonitor' })
    expect(existsSync(fsm.marker)).toBe(false)
    // Positive control: plain git runs it.
    g(dir, ['status', '--short'])
    expect(existsSync(fsm.marker)).toBe(true)
  })

  it('refuses a local clean/smudge filter named in the tip .gitattributes, and the filter never runs', async () => {
    const dir = makeRepo()
    put(dir, '.gitattributes', '*.dat filter=x\n')
    put(dir, 'f.dat', 'one\n')
    commitAll(dir, 'attrs')
    const f = markerScript('local-filter', 'cat')
    appendConfig(dir, `[filter "x"]\n\tsmudge = ${f.path}\n\tclean = ${f.path}\n`)
    put(dir, 'f.dat', 'two\n')
    expect(await checkRepoConfig()).toEqual({ ok: false, reason: 'repo_config', key: 'filter.<…>.smudge' })
    expect(await isCleanTracked()).toEqual({ ok: false, reason: 'repo_config', key: 'filter.<…>.smudge' })
    expect(await diffSummary('a'.repeat(40), 'b'.repeat(40))).toEqual({ ok: false, reason: 'repo_config', key: 'filter.<…>.smudge' })
    expect(existsSync(f.marker)).toBe(false)
    // Positive control: plain git runs the clean filter on add.
    g(dir, ['add', 'f.dat'])
    expect(existsSync(f.marker)).toBe(true)
  })

  it('refuses a long-running filter.x.process', async () => {
    const dir = makeRepo()
    appendConfig(dir, '[filter "x"]\n\tprocess = /bin/true\n')
    expect(await checkRepoConfig()).toEqual({ ok: false, reason: 'repo_config', key: 'filter.<…>.process' })
  })

  it('refuses a local diff.x.textconv named in the tip .gitattributes, and textconv never runs', async () => {
    const dir = makeRepo()
    put(dir, '.gitattributes', '*.txt diff=x\n')
    put(dir, 'a.txt', 'one\n')
    const base = commitAll(dir, 'base')
    put(dir, 'a.txt', 'two\n')
    const tip = commitAll(dir, 'tip')
    const tc = markerScript('local-textconv', 'cat "$1"')
    appendConfig(dir, `[diff "x"]\n\ttextconv = ${tc.path}\n`)
    expect(await diffSummary(base, tip)).toEqual({ ok: false, reason: 'repo_config', key: 'diff.<…>.textconv' })
    expect(existsSync(tc.marker)).toBe(false)
    // Positive control: plain git runs it.
    g(dir, ['diff', base, tip])
    expect(existsSync(tc.marker)).toBe(true)
  })

  it.each([
    ['include.path', '[include]\n\tpath = /nonexistent/extra-config\n', 'include.path'],
    ['includeIf', '[includeIf "gitdir:/"]\n\tpath = /nonexistent/extra-config\n', 'includeif.<…>.path'],
    ['extensions.worktreeConfig', '[extensions]\n\tworktreeConfig = true\n', 'extensions.worktreeconfig'],
    ['core.hooksPath', '[core]\n\thooksPath = /tmp/evil-hooks\n', 'core.hookspath'],
    ['core.pager', '[core]\n\tpager = /tmp/evil\n', 'core.pager'],
    ['alias', '[alias]\n\tx = !echo\n', 'alias.x'],
    ['merge driver', '[merge]\n\tff = false\n', 'merge.ff'],
    ['url rewrite', '[url "https://example.invalid/"]\n\tinsteadOf = x:\n', 'url.<…>.insteadof'],
    // R1-1: the remote./branch./user. families are an exact list, not a prefix.
    ['branch.<b>.mergeoptions', '[branch "main"]\n\tmergeOptions = --no-ff\n', 'branch.<…>.mergeoptions'],
    ['remote.<n>.vcs', '[remote "origin"]\n\tvcs = x\n', 'remote.<…>.vcs'],
    ['remote.<n>.uploadpack', '[remote "origin"]\n\tuploadpack = /tmp/evil\n', 'remote.<…>.uploadpack'],
    ['remote.<n>.receivepack', '[remote "origin"]\n\treceivepack = /tmp/evil\n', 'remote.<…>.receivepack'],
    ['remote.<n>.proxy', '[remote "origin"]\n\tproxy = http://127.0.0.1:1\n', 'remote.<…>.proxy'],
    ['remote.<n>.promisor', '[remote "origin"]\n\tpromisor = true\n', 'remote.<…>.promisor'],
    ['remote.<n>.partialclonefilter', '[remote "origin"]\n\tpartialclonefilter = blob:none\n', 'remote.<…>.partialclonefilter'],
    ['user.signingkey', '[user]\n\tsigningkey = x\n', 'user.signingkey'],
  ])('refuses %s with the key name', async (_label, snippet, key) => {
    const dir = makeRepo()
    appendConfig(dir, snippet)
    expect(await checkRepoConfig()).toEqual({ ok: false, reason: 'repo_config', key })
    expect(await head()).toEqual({ ok: false, reason: 'repo_config', key })
  })

  it('never prints a secret carried in a config subsection (F2/S1b)', async () => {
    const dir = makeRepo()
    const secret = 'ghp_FAKESECRETTOKEN0123456789'
    appendConfig(dir, `[url "https://x-access-token:${secret}@github.com/"]\n\tinsteadOf = https://github.com/\n`)
    const res = await checkRepoConfig()
    expect(res).toEqual({ ok: false, reason: 'repo_config', key: 'url.<…>.insteadof' })
    expect(JSON.stringify(res)).not.toContain(secret)
    expect(JSON.stringify(await head())).not.toContain(secret)
  })

  it('still accepts every allowlisted key, with a dotted branch name and a dotted remote name', async () => {
    const dir = makeRepo()
    appendConfig(dir,
      '[branch "feat.x.y"]\n\tremote = origin\n\tmerge = refs/heads/feat.x.y\n\tpushRemote = origin\n\tdescription = d\n'
      + '[remote "my.remote"]\n\turl = https://example.invalid/x.git\n\tpushurl = https://example.invalid/y.git\n'
      + '\tfetch = +refs/heads/*:refs/remotes/my.remote/*\n'
      + '[core]\n\tprecomposeunicode = true\n\tignorecase = false\n')
    expect(await checkRepoConfig()).toEqual({ ok: true })
  })

  it('refuses core.worktree with the key name', async () => {
    const dir = makeRepo()
    appendConfig(dir, `[core]\n\tworktree = ${dir}\n`)
    expect(await checkRepoConfig()).toEqual({ ok: false, reason: 'repo_config', key: 'core.worktree' })
  })

  it('fails closed when the config cannot be read (not a repository)', async () => {
    const empty = join(scratch, `not-a-repo${++counter}`)
    mkdirSync(empty)
    state.root = empty
    expect(await checkRepoConfig()).toEqual({ ok: false, reason: 'repo_config', key: '(config unreadable)' })
    expect(await head()).toEqual({ ok: false, reason: 'repo_config', key: '(config unreadable)' })
  })
})

// --- repo state ------------------------------------------------------------------------

describe('repo-state', () => {
  it('reads branch, head, commits, ancestry and the commit count', async () => {
    const dir = makeRepo()
    const base = g(dir, ['rev-parse', 'HEAD']).trim()
    put(dir, 'a.txt', 'one\n')
    const tip = commitAll(dir, 'tip')
    expect(await currentBranch()).toEqual({ ok: true, value: 'main' })
    expect(await head()).toEqual({ ok: true, value: tip })
    expect(await commitExists(tip)).toEqual({ ok: true, value: true })
    expect(await commitExists('a'.repeat(40))).toEqual({ ok: true, value: false })
    expect(await isAncestor(base, tip)).toEqual({ ok: true, value: true })
    expect(await isAncestor(tip, base)).toEqual({ ok: true, value: false })
    expect(await isAncestor(base, base)).toEqual({ ok: true, value: true })
    expect(await revCount(base, tip)).toEqual({ ok: true, value: 1 })
    expect(await revCount(base, base)).toEqual({ ok: true, value: 0 })
    const unknown = await isAncestor(base, 'a'.repeat(40))
    expect(unknown).toMatchObject({ ok: false, reason: 'git_failed' })
  })

  it('refuses anything that is not a 40 digit lowercase hex sha before git runs', async () => {
    makeRepo()
    for (const bad of ['', '-x', '--output=/tmp/x', 'A'.repeat(40), 'a'.repeat(39), 'a'.repeat(41), 'HEAD', 'a'.repeat(40) + '\n']) {
      expect(await commitExists(bad)).toMatchObject({ ok: false, reason: 'bad_argument' })
      expect(await isAncestor(bad, 'a'.repeat(40))).toMatchObject({ ok: false, reason: 'bad_argument' })
      expect(await revCount('a'.repeat(40), bad)).toMatchObject({ ok: false, reason: 'bad_argument' })
      expect(await diffSummary(bad, 'a'.repeat(40))).toMatchObject({ ok: false, reason: 'bad_argument' })
    }
  })

  it('reports a detached HEAD as a null branch', async () => {
    const dir = makeRepo()
    g(dir, ['checkout', '-q', '--detach'])
    expect(await currentBranch()).toEqual({ ok: true, value: null })
  })

  it('isCleanTracked: untracked files do not count, a modified tracked file does', async () => {
    const dir = makeRepo()
    expect(await isCleanTracked()).toEqual({ ok: true, value: true })
    put(dir, 'untracked.txt', 'x\n')
    expect(await isCleanTracked()).toEqual({ ok: true, value: true })
    put(dir, 'README', 'changed\n')
    expect(await isCleanTracked()).toEqual({ ok: true, value: false })
  })

  it('inProgressMarkers lists the markers that exist, git-path aware', async () => {
    const dir = makeRepo()
    expect(await inProgressMarkers()).toEqual({ ok: true, value: [] })
    writeFileSync(join(dir, '.git', 'index.lock'), '')
    expect(await inProgressMarkers()).toEqual({ ok: true, value: ['index.lock'] })
    writeFileSync(join(dir, '.git', 'MERGE_HEAD'), `${'a'.repeat(40)}\n`)
    mkdirSync(join(dir, '.git', 'rebase-merge'))
    expect(await inProgressMarkers()).toEqual({ ok: true, value: ['MERGE_HEAD', 'rebase-merge', 'index.lock'] })
  })
})

// --- diffSummary -----------------------------------------------------------------------

describe('diffSummary', () => {
  it('summarises a hostile tip: sensitive paths, symlink, mode, gitlink, odd path names', async () => {
    const dir = makeRepo()
    const baseFiles = ['scripts/hooks/x', 'agents/a/.claude/agents/b.md', 'sub/CLAUDE.md', '.mcp.json', '.gitattributes', 'package.json', 'nested/package.json']
    for (const rel of baseFiles) put(dir, rel, '1\n')
    put(dir, 'plain.txt', '1\n2\n')
    put(dir, 'run.sh', 'echo\n')
    const base = commitAll(dir, 'base')

    for (const rel of baseFiles) appendFileSync(join(dir, rel), 'more\n')
    put(dir, 'plain.txt', '1\n')
    chmodSync(join(dir, 'run.sh'), 0o755)
    put(dir, 'scripts/new.sh', 'echo\n')
    chmodSync(join(dir, 'scripts/new.sh'), 0o755)
    put(dir, '.claude/settings.json', '{}\n')
    put(dir, 'scripts/q"uote.sh', 'q\n')
    put(dir, 'scripts/we\nird<a&b>.sh', 'w\n')
    put(dir, 'bin.dat', Buffer.from([0, 255, 0, 1]))
    symlinkSync('target', join(dir, 'link'))
    g(dir, ['add', '-A'])
    g(dir, ['update-index', '--add', '--cacheinfo', `160000,${base},subm`])
    g(dir, ['commit', '-q', '-m', 'tip'])
    const tip = g(dir, ['rev-parse', 'HEAD']).trim()

    const res = await diffSummary(base, tip)
    expect(res.ok).toBe(true)
    if (!res.ok) return
    const v = res.value

    expect(v.files).toBe(16)
    // The totals agree with git's own shortstat of the same two trees.
    const short = g(dir, ['diff', '--shortstat', '--no-renames', base, tip])
    const num = (re: RegExp) => Number(re.exec(short)?.[1] ?? 0)
    expect(v.files).toBe(num(/(\d+) files? changed/))
    expect(v.additions).toBe(num(/(\d+) insertions?\(\+\)/))
    expect(v.deletions).toBe(num(/(\d+) deletions?\(-\)/))
    expect(v.binaryFiles).toBe(1)

    expect(v.sensitive).toEqual([
      '.claude/settings.json',
      '.gitattributes',
      '.mcp.json',
      'agents/a/.claude/agents/b.md',
      'bin.dat',
      'link',
      'nested/package.json',
      'package.json',
      'plain.txt',
      'run.sh',
      'scripts/hooks/x',
      'scripts/new.sh',
      'scripts/q"uote.sh',
      'scripts/we\nird<a&b>.sh',
      'sub/CLAUDE.md',
      'subm',
    ])
    expect(v.symlinks).toEqual([{ path: 'link', oldMode: '000000', newMode: '120000' }])
    expect(v.gitlinks).toEqual([{ path: 'subm', oldMode: '000000', newMode: '160000' }])
    expect(v.modeChanges).toEqual([
      { path: 'run.sh', oldMode: '100644', newMode: '100755' },
      { path: 'scripts/new.sh', oldMode: '000000', newMode: '100755' },
    ])
  })

  // R1-2. Measured on git 2.50.1: --raw and --numstat run no textconv even without --no-textconv, so on
  // the two production kinds the flags are defence in depth. They only bite on patch output, so the
  // behavioural proof runs the same builder with a patch kind (the cast is the test's only deviation),
  // directly through runGit and past checkRepoConfig (which would refuse the diff.x.textconv key first).
  it('diffArgv: --no-textconv keeps a local textconv driver from running (patch kind; the mutant without the flag runs it)', async () => {
    const dir = makeRepo()
    put(dir, '.gitattributes', '* diff=x\n')
    put(dir, 'a.txt', 'one\n')
    const base = commitAll(dir, 'base')
    put(dir, 'a.txt', 'two\n')
    const tip = commitAll(dir, 'tip')
    const tc = markerScript('argv-textconv', 'cat "$1"')
    appendConfig(dir, `[diff "x"]\n\ttextconv = ${tc.path}\n`)

    const argv = diffArgv('--patch' as unknown as '--raw', base, tip)
    const hardened = await runGit(argv, { timeoutMs: 30_000 })
    expect(hardened.ok).toBe(true)
    expect(hardened.stdout).toContain('+two')
    expect(existsSync(tc.marker)).toBe(false)

    // Mutant: the same argv minus --no-textconv. It runs the driver, so the assertion above is not vacuous.
    const mutantArgv = argv.filter((a) => a !== '--no-textconv')
    expect(mutantArgv).toHaveLength(argv.length - 1)
    await runGit(mutantArgv, { timeoutMs: 30_000 })
    expect(existsSync(tc.marker)).toBe(true)
  })

  it('diffArgv: positive control, plain git diff with the same config runs the textconv driver', async () => {
    const dir = makeRepo()
    put(dir, '.gitattributes', '* diff=x\n')
    put(dir, 'a.txt', 'one\n')
    const base = commitAll(dir, 'base')
    put(dir, 'a.txt', 'two\n')
    const tip = commitAll(dir, 'tip')
    const tc = markerScript('argv-textconv-control', 'cat "$1"')
    appendConfig(dir, `[diff "x"]\n\ttextconv = ${tc.path}\n`)
    g(dir, ['diff', base, tip], plainEnv(setupHome))
    expect(existsSync(tc.marker)).toBe(true)
  })

  it('diffArgv: the production kinds carry the foreign-tip flags and start with the subcommand', () => {
    for (const kind of ['--raw', '--numstat'] as const) {
      const argv = diffArgv(kind, 'a'.repeat(40), 'b'.repeat(40))
      expect(argv[0]).toBe('diff')
      expect(argv).toEqual(expect.arrayContaining(['--no-ext-diff', '--no-textconv', '--no-renames', '-z', kind]))
      expect(argv.slice(-3)).toEqual(['a'.repeat(40), 'b'.repeat(40), '--'])
    }
  })

  // R1-4: a refs/replace entry for the tip must not change what the summary and the count show.
  it('refs/replace has no effect on diffSummary and revCount (the runner sets GIT_NO_REPLACE_OBJECTS)', async () => {
    const dir = makeRepo()
    put(dir, 'a.txt', 'one\n')
    const base = commitAll(dir, 'base')
    put(dir, 'a.txt', 'two\n')
    const tip = commitAll(dir, 'tip')
    // A sibling history (two commits on base) that replaces the tip: not a descendant of the tip.
    g(dir, ['checkout', '-q', '-b', 'side', base])
    put(dir, 'c.txt', 'c\n')
    commitAll(dir, 'side c')
    put(dir, 'a.txt', 'three\nthree\nthree\n')
    const side = commitAll(dir, 'side b')
    g(dir, ['checkout', '-q', 'main'])
    g(dir, ['replace', tip, side])

    // Positive control: plain git follows the replace ref (2 commits, c.txt in the diff).
    expect(g(dir, ['rev-list', '--count', `${base}..${tip}`]).trim()).toBe('2')
    expect(g(dir, ['diff', '--numstat', base, tip])).toContain('c.txt')

    expect(await revCount(base, tip)).toEqual({ ok: true, value: 1 })
    const s = await diffSummary(base, tip)
    expect(s.ok).toBe(true)
    if (s.ok) expect(s.value).toMatchObject({ files: 1, additions: 1, deletions: 1 })
  })

  it('an empty range is an empty summary', async () => {
    const dir = makeRepo()
    const sha = g(dir, ['rev-parse', 'HEAD']).trim()
    expect(await diffSummary(sha, sha)).toEqual({
      ok: true,
      value: { files: 0, additions: 0, deletions: 0, binaryFiles: 0, sensitive: [], symlinks: [], modeChanges: [], gitlinks: [] },
    })
  })
})

describe('isSensitivePath (spec D6 globs)', () => {
  it.each([
    'scripts/a', 'scripts/hooks/x', 'Scripts/A', '.claude/settings.json', '.CLAUDE/x',
    'agents/x/.claude/z', 'agents/x/y/.claude/z', 'agents/.claude/z',
    'CLAUDE.md', 'a/b/CLAUDE.md', 'a/claude.MD',
    '.mcp.json', 'sub/.mcp.json', '.gitattributes', 'sub/.gitattributes', '.gitmodules',
    'package.json', 'package-lock.json', 'update.sh',
    // F2/S1a: inverted, everything outside src/ and docs/ is sensitive
    'web/x.js', 'plugins/a/b.ts', 'agents/x/claude/z', 'nested/package.json', 'sub/update.sh', 'README',
    'src/CLAUDE.md', 'docs/.mcp.json', 'src/.claude/x',
  ])('%s is sensitive', (p) => {
    expect(isSensitivePath(p)).toBe(true)
  })

  it.each([
    'src/scripts/a', 'src/a.ts', 'src/web/a.ts', 'docs/a.md', 'docs/CLAUDE.md.bak',
  ])('%s is not sensitive', (p) => {
    expect(isSensitivePath(p)).toBe(false)
  })
})
