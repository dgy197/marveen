import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import net from 'node:net'
import { randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { Readable } from 'node:stream'
import { join } from 'node:path'

// Owner-merge node N4 (card 4e0013c8, spec D3, D9, E10-E15, E21, E22; BE B1, B3, B4): the server-side
// merge executor and its own lock. Every case runs on a throwaway repo under an absolute mkdtemp path;
// PROJECT_ROOT is mocked to point at it (the executor reads it at call time, as runGit does), so the
// lock, update.pid and dist/.built-commit of a case all live inside that throwaway repo. The DB is
// in-memory; the owner message goes to an injected notifier (notifyOwner is never reached).
//
// Network: none is used. A process-level guard refuses every non-loopback connect() and the live CDP
// ports (18800, 18899) BEFORE the connect, self-tested against this file's own blocked port 18995
// (never 18800); fetch throws.

// The scratch dir exists before any app module loads, so a module-level PROJECT_ROOT read (updates.ts
// computes its update.pid path at import) never sees an empty, cwd-relative path.
const state = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'owner-merge-n4-')))
  const routeRoot = path.join(scratch, 'route-root')
  fs.mkdirSync(path.join(routeRoot, 'store'), { recursive: true })
  return { scratch, routeRoot, root: routeRoot, owner: '1000000001' }
})

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    MAIN_AGENT_ID: 'marveen',
    get PROJECT_ROOT() { return state.root },
    get STORE_DIR() { return join(state.routeRoot, 'store-dir') },
    get TELEGRAM_BOT_TOKEN() { return '' },
    get ALLOWED_CHAT_ID() { return state.owner },
  }
})

vi.mock('../owner-chat.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-chat.js')>()
  const read = () => { throw new Error('ENOENT') }
  return {
    ...real,
    resolveOwnerChatId: vi.fn((_read?: unknown, configured?: string | null) => real.resolveOwnerChatId(read, configured)),
    resolveAlertOwnerChat: vi.fn((_read?: unknown, configured?: string | null) => real.resolveAlertOwnerChat(read, configured)),
  }
})

// The live bot token and the live channel state dir are never read (no token -> no owner send).
vi.mock('../channel-provider.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../channel-provider.js')>()
  return {
    ...real,
    channelStateDir: vi.fn(() => state.routeRoot),
    readChannelToken: vi.fn(() => null),
  }
})

import {
  initDatabase, getApproval, resolveApprovalFromTelegram, setApprovalCallbackNonceHashes, setApprovalTelegramMessageId,
} from '../db.js'
import { canonicalJson } from '../approval-envelope.js'
import { prodMergeContentHash } from '../web/owner-merge/approval-payload.js'
import { consumeProdMergeApproval, createProdMergeApproval, listOwnerMergeEvents } from '../web/owner-merge/store.js'
import { newCallbackNonce, nonceHash } from '../web/approval-callback-data.js'
import { runGit, type GitOptions, type GitResult } from '../web/owner-merge/git.js'
import {
  OWNER_MERGE_LOCK_NAME, ownerMergeLockLive, runProdMerge, type ProdMergeDeps,
} from '../web/owner-merge/executor.js'
import * as config from '../config.js'

const { tryHandleUpdates } = await import('../web/routes/updates.js')

vi.setConfig({ testTimeout: 60_000 })

const SRC = join(__dirname, '..')
const OWNER = '1000000001'
const GIT = '/usr/bin/git'

// --- network guard (self-tested) ----------------------------------------------------

const BLOCKED_PORTS = new Set([18800, 18899, 18995])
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

beforeAll(() => {
  net.Socket.prototype.connect = function guarded(this: net.Socket, ...args: unknown[]) {
    const t = guardTarget(args)
    if (t === null || (t.host !== 'unix' && (!LOOPBACK.has(t.host) || BLOCKED_PORTS.has(t.port)))) {
      throw new Error(`owner-merge N4 test guard: connect to ${t ? `${t.host}:${t.port}` : 'an unreadable target'} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
  globalThis.fetch = (() => { throw new Error('owner-merge N4 test guard: fetch is not allowed') }) as typeof fetch
})

afterAll(() => {
  net.Socket.prototype.connect = origConnect
  globalThis.fetch = origFetch
  if (state.scratch) rmSync(state.scratch, { recursive: true, force: true })
})

beforeEach(() => {
  initDatabase(':memory:')
  state.root = state.routeRoot
})

/** Refuse to go on unless the mocked root is inside this file's scratch dir (never the worktree). */
function assertScratchRoot(): void {
  if (!config.PROJECT_ROOT.startsWith(`${state.scratch}/`)) throw new Error('refusing to run: PROJECT_ROOT is not under the scratch dir')
}

describe('the network guard of this file (self-test)', () => {
  it('refuses a non-loopback address and the blocked test port before any connect', () => {
    expect(() => net.connect({ host: '127.0.0.1', port: 18995 })).toThrow(/refused/)
    expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
    expect(() => fetch('https://example.invalid/')).toThrow(/not allowed/)
  })

  it('runs against the scratch root, not a real checkout', () => {
    assertScratchRoot()
    expect(config.PROJECT_ROOT).toBe(state.routeRoot)
  })
})

// --- git fixtures ------------------------------------------------------------------------

let repoCounter = 0

function setupEnv(home = join(state.scratch, 'setup-home')): NodeJS.ProcessEnv {
  mkdirSync(home, { recursive: true })
  return {
    PATH: '/usr/bin:/bin', HOME: home, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0',
    GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid',
    ...(process.env.TMPDIR ? { TMPDIR: process.env.TMPDIR } : {}),
  }
}

function g(cwd: string, args: string[], env: NodeJS.ProcessEnv = setupEnv()): string {
  return execFileSync(GIT, args, { cwd, encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

interface Repo { dir: string; first: string; base: string; tip: string }

/**
 * A throwaway repo on `main`: first -> base (HEAD), tip = one commit ahead of base on deploy/x.
 * `tipFiles` go into the tip commit. The repo becomes PROJECT_ROOT; store/ exists (untracked).
 */
function makeRepo(tipFiles: Record<string, string> = { 'a.txt': 'tip\n' }): Repo {
  const dir = join(state.scratch, `repo-${++repoCounter}`)
  mkdirSync(dir)
  g(dir, ['init', '-q', '-b', 'main'])
  writeFileSync(join(dir, 'a.txt'), 'first\n')
  g(dir, ['add', 'a.txt'])
  g(dir, ['commit', '-q', '-m', 'first'])
  const first = g(dir, ['rev-parse', 'HEAD'])
  writeFileSync(join(dir, 'a.txt'), 'base\n')
  g(dir, ['commit', '-q', '-am', 'base'])
  const base = g(dir, ['rev-parse', 'HEAD'])
  g(dir, ['checkout', '-q', '-b', 'deploy/x'])
  for (const [rel, content] of Object.entries(tipFiles)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true })
    writeFileSync(join(dir, rel), content)
  }
  g(dir, ['add', '-A'])
  g(dir, ['commit', '-q', '-m', 'tip'])
  const tip = g(dir, ['rev-parse', 'HEAD'])
  g(dir, ['checkout', '-q', 'main'])
  mkdirSync(join(dir, 'store'))
  state.root = dir
  assertScratchRoot()
  return { dir, first, base, tip }
}

function headOf(dir: string): string {
  return g(dir, ['rev-parse', 'HEAD'])
}

function lockFile(dir: string): string {
  return join(dir, 'store', OWNER_MERGE_LOCK_NAME)
}

// --- approval fixtures ---------------------------------------------------------------------

let msgId = 100

function payloadText(r: { base: string; tip: string }, over: Partial<Record<string, unknown>> = {}): string {
  return canonicalJson({ base_sha: r.base, branch: 'main', kind: 'prod_merge', source_ref: 'deploy/x', tip_sha: r.tip, v: 1, ...over }) as string
}

/** A prod_merge row (with its `requested` event) the owner approved with the button (not consumed yet). */
function approvedRow(r: { base: string; tip: string }, over: Partial<Record<string, unknown>> = {}): string {
  const id = randomUUID()
  const payload = payloadText(r, over)
  const made = createProdMergeApproval({
    id, agentId: 'ezermester', actionDescription: 'merge deploy/x', actionPayload: payload,
    contentHash: prodMergeContentHash(payload), timeoutAt: Math.floor(Date.now() / 1000) + 1800,
    actor: 'declared:ezermester', tipSha: String(over.tip_sha ?? r.tip),
  })
  expect(made.ok).toBe(true)
  const approve = newCallbackNonce()
  const reject = newCallbackNonce()
  expect(setApprovalCallbackNonceHashes(id, { approved: nonceHash(approve), rejected: nonceHash(reject) })).toBe(true)
  const messageId = ++msgId
  expect(setApprovalTelegramMessageId(id, messageId)).toBe(true)
  const pressed = resolveApprovalFromTelegram({ id, status: 'approved', ownerId: OWNER, messageId, nonceHash: nonceHash(approve) })
  expect(pressed.ok).toBe(true)
  return id
}

/** Approved and consumed, as the button path hands it to runProdMerge. */
function consumedRow(r: { base: string; tip: string }, over: Partial<Record<string, unknown>> = {}): string {
  const id = approvedRow(r, over)
  const c = consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'test' })
  expect(c.ok).toBe(true)
  return id
}

interface Harness {
  deps: ProdMergeDeps
  writes: Array<{ argv: string[]; opts: GitOptions; eventsAtCall: string[] }>
  messages: string[]
}

/** The real hardened runner behind a spy; the notifier records the owner messages. */
function harness(approvalId: () => string, over: Partial<ProdMergeDeps> = {}): Harness {
  const writes: Harness['writes'] = []
  const messages: string[] = []
  const deps: ProdMergeDeps = {
    git: async (argv, opts) => {
      writes.push({ argv: [...argv], opts: { ...opts }, eventsAtCall: listOwnerMergeEvents(approvalId()).map((e) => e.event) })
      return runGit(argv, opts)
    },
    notify: async (text) => { messages.push(text); return true },
    isProcessAlive: () => false,
    ...over,
  }
  return { deps, writes, messages }
}

function events(id: string): string[] {
  return listOwnerMergeEvents(id).map((e) => e.event)
}

// --- success ---------------------------------------------------------------------------

describe('runProdMerge: the fast-forward', () => {
  it('merges the tip, HEAD == tip, merge_started is written before the git call and merge_done after', async () => {
    const r = makeRepo()
    mkdirSync(join(r.dir, 'dist'))
    writeFileSync(join(r.dir, 'dist', '.built-commit'), `${r.base}\n`)
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)

    expect(out).toEqual({ status: 'merge_done', base: r.base, tip: r.tip, head: r.tip, buildNeeded: true })
    expect(headOf(r.dir)).toBe(r.tip)
    expect(h.writes).toHaveLength(1)
    // argv: the subcommand first, exactly these flags, the 40 hex tip, never a ref name; the write flag and 60 s.
    expect(h.writes[0].argv).toEqual(['merge', '--ff-only', '--no-edit', r.tip])
    expect(h.writes[0].argv[3]).toMatch(/^[0-9a-f]{40}$/)
    expect(h.writes[0].opts).toEqual({ write: true, timeoutMs: 60_000 })
    expect(h.writes[0].eventsAtCall).toEqual(['requested', 'merge_started'])
    expect(events(id)).toEqual(['requested', 'merge_started', 'merge_done'])
    const done = listOwnerMergeEvents(id).find((e) => e.event === 'merge_done')!
    expect(done.ref).toBe(`${r.base}..${r.tip} head=${r.tip}`)
    expect(done.actor).toBe('dashboard')
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(h.messages).toHaveLength(1)
    expect(h.messages[0]).toContain(r.tip)
    expect(h.messages[0]).toContain('Build kell')
    expect(h.messages[0]).toContain(`Visszaállítási cél: ${r.base}`)
  })

  it('says no build is needed when dist/.built-commit is already the new HEAD', async () => {
    const r = makeRepo()
    mkdirSync(join(r.dir, 'dist'))
    writeFileSync(join(r.dir, 'dist', '.built-commit'), `${r.tip}\n`)
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status).toBe('merge_done')
    expect(out.status === 'merge_done' && out.buildNeeded).toBe(false)
  })

  it('an untracked file does not block the merge', async () => {
    const r = makeRepo()
    writeFileSync(join(r.dir, 'notes.local'), 'mine\n')
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status).toBe('merge_done')
    expect(headOf(r.dir)).toBe(r.tip)
    expect(readFileSync(join(r.dir, 'notes.local'), 'utf8')).toBe('mine\n')
  })
})

// --- E11 refusals ---------------------------------------------------------------------------

describe('runProdMerge: the checks under the lock (E11)', () => {
  async function expectRefused(r: Repo, id: string, h: Harness, reason: string): Promise<void> {
    const before = headOf(r.dir)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status).toBe('merge_refused')
    expect(out.status === 'merge_refused' && out.reason).toBe(reason)
    expect(headOf(r.dir)).toBe(before)
    expect(h.writes).toHaveLength(0)
    expect(events(id)).toEqual(['requested', 'merge_refused'])
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(h.messages).toHaveLength(1)
    expect(h.messages[0]).toContain(reason)
  }

  it('a tip sha that names no commit -> tip_unknown', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r, { tip_sha: 'c'.repeat(40) })
    await expectRefused(r, id, h, 'tip_unknown')
  })

  it('HEAD moved after the approval -> base_not_head', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    writeFileSync(join(r.dir, 'b.txt'), 'moved\n')
    g(r.dir, ['add', 'b.txt'])
    g(r.dir, ['commit', '-q', '-m', 'moved'])
    await expectRefused(r, id, h, 'base_not_head')
  })

  it('a modified tracked file -> dirty_tree', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    writeFileSync(join(r.dir, 'a.txt'), 'edited by hand\n')
    await expectRefused(r, id, h, 'dirty_tree')
  })

  it('a tip that does not descend from base -> not_descendant', async () => {
    const r = makeRepo()
    g(r.dir, ['checkout', '-q', '-b', 'side', r.first])
    writeFileSync(join(r.dir, 'side.txt'), 'side\n')
    g(r.dir, ['add', 'side.txt'])
    g(r.dir, ['commit', '-q', '-m', 'side'])
    const side = headOf(r.dir)
    g(r.dir, ['checkout', '-q', 'main'])
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r, { tip_sha: side })
    await expectRefused(r, id, h, 'not_descendant')
  })

  it('a branch other than the payload names -> branch_mismatch', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    g(r.dir, ['checkout', '-q', '-b', 'other'])
    await expectRefused(r, id, h, 'branch_mismatch')
  })

  it('MERGE_HEAD present -> in_progress', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    writeFileSync(join(r.dir, '.git', 'MERGE_HEAD'), `${r.tip}\n`)
    await expectRefused(r, id, h, 'in_progress')
  })

  it('index.lock present -> in_progress', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    writeFileSync(join(r.dir, '.git', 'index.lock'), '')
    await expectRefused(r, id, h, 'in_progress')
  })

  it('a local config key outside the allowlist written after the request -> repo_config, no merge', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    g(r.dir, ['config', '--local', 'filter.evil.smudge', 'cat'])
    await expectRefused(r, id, h, 'repo_config')
    const refused = listOwnerMergeEvents(id).find((e) => e.event === 'merge_refused')!
    expect(refused.reason).toBe('repo_config: filter.<…>.smudge')
  })
})

// --- the approval itself ------------------------------------------------------------------------

describe('runProdMerge: only a consumed prod_merge runs, and only once', () => {
  it('an approved but unconsumed row -> not_consumed: no lock, no git, no message', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = approvedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out).toEqual({ status: 'merge_refused', reason: 'not_consumed' })
    expect(headOf(r.dir)).toBe(r.base)
    expect(h.writes).toHaveLength(0)
    expect(h.messages).toHaveLength(0)
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(getApproval(id)!.consumed_at).toBeNull()
  })

  it('an unknown id -> not_consumed', async () => {
    makeRepo()
    const h = harness(() => 'nope')
    const out = await runProdMerge({ id: randomUUID() }, h.deps)
    expect(out).toEqual({ status: 'merge_refused', reason: 'not_consumed' })
    expect(h.writes).toHaveLength(0)
  })

  it('a second run of the same consumed approval -> already_run, no second write', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    expect((await runProdMerge(getApproval(id)!, h.deps)).status).toBe('merge_done')
    const again = await runProdMerge(getApproval(id)!, h.deps)
    expect(again).toEqual({ status: 'merge_refused', reason: 'already_run' })
    expect(h.writes).toHaveLength(1)
    expect(existsSync(lockFile(r.dir))).toBe(false)
  })
})

// --- the lock (D9, E10, E21) -------------------------------------------------------------------

describe('runProdMerge: its own lock and the update exclusion', () => {
  it('an existing owner-merge.lock -> locked, never taken over (dead pid too)', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id, { isProcessAlive: () => false })
    id = consumedRow(r)
    const foreign = `999999\n${Date.now() - 10 * 3600_000}\n`
    writeFileSync(lockFile(r.dir), foreign)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out).toEqual({ status: 'merge_refused', reason: 'locked' })
    expect(readFileSync(lockFile(r.dir), 'utf8')).toBe(foreign)
    expect(headOf(r.dir)).toBe(r.base)
    expect(h.writes).toHaveLength(0)
    expect(events(id)).toEqual(['requested', 'merge_refused'])
  })

  it('a live foreign pid in update.pid -> locked_update, and owner-merge.lock does not stay', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id, { isProcessAlive: (pid) => pid === 424242 })
    id = consumedRow(r)
    const pidfile = `424242\n${Date.now()}\n`
    writeFileSync(join(r.dir, 'store', 'update.pid'), pidfile)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out).toEqual({ status: 'merge_refused', reason: 'locked_update' })
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(readFileSync(join(r.dir, 'store', 'update.pid'), 'utf8')).toBe(pidfile)
    expect(headOf(r.dir)).toBe(r.base)
    expect(h.writes).toHaveLength(0)
  })

  it('a dead pid in update.pid does not block', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id, { isProcessAlive: () => false })
    id = consumedRow(r)
    writeFileSync(join(r.dir, 'store', 'update.pid'), `424242\n${Date.now()}\n`)
    expect((await runProdMerge(getApproval(id)!, h.deps)).status).toBe('merge_done')
  })

  it('the lock is held during the git call and holds "<pid>\\n<epoch ms>\\n"', async () => {
    const r = makeRepo()
    let id = ''
    let seen = ''
    const h = harness(() => id)
    h.deps.git = async (argv, opts) => {
      seen = readFileSync(lockFile(r.dir), 'utf8')
      return runGit(argv, opts)
    }
    id = consumedRow(r)
    expect((await runProdMerge(getApproval(id)!, h.deps)).status).toBe('merge_done')
    const [pid, epoch] = seen.split('\n')
    expect(Number(pid)).toBe(process.pid)
    expect(epoch).toMatch(/^\d{13}$/)
    expect(existsSync(lockFile(r.dir))).toBe(false)
  })

  it('ownerMergeLockLive follows the update.pid rule: live pid within the hour', () => {
    const r = makeRepo()
    expect(ownerMergeLockLive(() => true)).toBe(false)
    writeFileSync(lockFile(r.dir), `${process.pid}\n${Date.now()}\n`)
    expect(ownerMergeLockLive(() => true)).toBe(true)
    expect(ownerMergeLockLive(() => false)).toBe(false)
    writeFileSync(lockFile(r.dir), `${process.pid}\n${Date.now() - 2 * 3600_000}\n`)
    expect(ownerMergeLockLive(() => true)).toBe(false)
  })

  it('POST /api/updates/apply with a live owner-merge.lock -> 409 owner_merge_running, update.pid does not stay', async () => {
    // updates.ts fixed its update.pid path at import, under routeRoot (the beforeEach root).
    expect(config.PROJECT_ROOT).toBe(state.routeRoot)
    const lock = join(state.routeRoot, 'store', OWNER_MERGE_LOCK_NAME)
    const pidPath = join(state.routeRoot, 'store', 'update.pid')
    writeFileSync(lock, `${process.pid}\n${Date.now()}\n`)
    try {
      const req = Object.assign(Readable.from([Buffer.from('{}')]), { headers: { 'content-type': 'application/json' } })
      let status = 0
      let out = ''
      const res = { setHeader() {}, writeHead(s: number) { status = s }, end(b?: string) { out = b ?? '' } }
      await tryHandleUpdates({
        req, res, path: '/api/updates/apply', method: 'POST', url: new URL('http://localhost/api/updates/apply'),
      } as never)
      expect(status).toBe(409)
      expect(JSON.parse(out).reason).toBe('owner_merge_running')
      expect(existsSync(pidPath)).toBe(false)
      expect(readFileSync(lock, 'utf8')).toMatch(new RegExp(`^${process.pid}\\n`))
    } finally {
      writeFileSync(lock, '')
    }
  })
})

// --- git failures (E13, E14) ---------------------------------------------------------------------

describe('runProdMerge: git failures', () => {
  it('a git timeout -> merge_failed timeout, no second attempt, lock released', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    let calls = 0
    h.deps.git = async () => {
      calls++
      return { ok: false, code: null, stdout: '', stderr: '', timedOut: true, error: 'timeout' } satisfies GitResult
    }
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status).toBe('merge_failed')
    expect(out.status === 'merge_failed' && out.reason).toBe('timeout')
    expect(calls).toBe(1)
    expect(events(id)).toEqual(['requested', 'merge_started', 'merge_failed'])
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(h.messages[0]).toContain('timeout')
  })

  it('git exits non-zero -> merge_failed merge_error with the first lines of its output, nothing retried', async () => {
    const r = makeRepo({ 'new.txt': 'from the tip\n' })
    // An untracked file the merge would overwrite: git refuses the fast-forward itself.
    writeFileSync(join(r.dir, 'new.txt'), 'local untracked\n')
    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status).toBe('merge_failed')
    expect(out.status === 'merge_failed' && out.reason).toBe('merge_error')
    expect(out.status === 'merge_failed' && out.detail).toMatch(/untracked|overwritten/)
    expect(h.writes).toHaveLength(1)
    expect(headOf(r.dir)).toBe(r.base)
    expect(readFileSync(join(r.dir, 'new.txt'), 'utf8')).toBe('local untracked\n')
    expect(events(id)).toEqual(['requested', 'merge_started', 'merge_failed'])
    expect(existsSync(lockFile(r.dir))).toBe(false)
  })

  it('a failed merge that leaves index.lock reports it to the audit row and the owner (F2/S2b)', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    h.deps.git = async () => {
      writeFileSync(join(r.dir, '.git', 'index.lock'), '')
      return { ok: false, code: 128, stdout: '', stderr: 'fatal: boom', timedOut: false } satisfies GitResult
    }
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status === 'merge_failed' && out.detail).toMatch(/fatal: boom.*index\.lock maradt.*kézi helyreállítás kell/)
    expect(h.messages[0]).toContain('index.lock maradt')
    expect(h.messages[0]).toContain('kézi helyreállítás kell')
  })

  it('git says ok but HEAD is not the tip -> merge_failed head_mismatch and a message', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id)
    h.deps.git = async () => ({ ok: true, code: 0, stdout: '', stderr: '', timedOut: false })
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out).toEqual({ status: 'merge_failed', reason: 'head_mismatch', head: r.base })
    expect(h.messages).toHaveLength(1)
    expect(h.messages[0]).toContain('head_mismatch')
  })

  it('a notifier that throws does not keep the lock or reject', async () => {
    const r = makeRepo()
    let id = ''
    const h = harness(() => id, { notify: async () => { throw new Error('down') } })
    id = consumedRow(r)
    const out = await runProdMerge(getApproval(id)!, h.deps)
    expect(out.status).toBe('merge_done')
    expect(existsSync(lockFile(r.dir))).toBe(false)
  })
})

// --- the tip's content and the repo's hooks cannot run code (B1) -----------------------------------

function markerScript(name: string, body: string): { path: string; marker: string } {
  const marker = join(state.scratch, `${name}-${++repoCounter}.marker`)
  const path = join(state.scratch, `${name}-${repoCounter}.sh`)
  writeFileSync(path, `#!/bin/sh\necho ran >> '${marker}'\n${body}\n`)
  chmodSync(path, 0o755)
  return { path, marker }
}

/** A plain-git twin of the repo (same objects, same history): the positive control. */
function twin(r: Repo): string {
  const dir = join(state.scratch, `twin-${++repoCounter}`)
  g(state.scratch, ['clone', '-q', '--no-local', r.dir, dir])
  g(dir, ['checkout', '-q', 'main'])
  return dir
}

describe('runProdMerge: no filter, no hook', () => {
  it('a .gitattributes filter in the tip, defined only outside the repo config, does not run', async () => {
    const r = makeRepo({ '.gitattributes': '*.txt filter=evil\n', 'a.txt': 'tip\n', 'b.txt': 'new\n' })
    const smudge = markerScript('smudge', 'cat')
    const poisonHome = join(state.scratch, `poison-home-${repoCounter}`)
    mkdirSync(poisonHome)
    writeFileSync(join(poisonHome, '.gitconfig'), `[filter "evil"]\n\tsmudge = ${smudge.path}\n\tclean = cat\n`)

    // Positive control: plain git that reads that config runs the filter on the same fast-forward.
    const control = twin(r)
    const plain = { ...setupEnv(poisonHome), GIT_CONFIG_GLOBAL: join(poisonHome, '.gitconfig') }
    g(control, ['merge', '--ff-only', '--no-edit', r.tip], plain)
    expect(existsSync(smudge.marker)).toBe(true)
    const smudgeRuns = readFileSync(smudge.marker, 'utf8')

    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    const prevHome = process.env.HOME
    process.env.HOME = poisonHome
    try {
      expect((await runProdMerge(getApproval(id)!, h.deps)).status).toBe('merge_done')
    } finally {
      process.env.HOME = prevHome
    }
    expect(headOf(r.dir)).toBe(r.tip)
    expect(readFileSync(smudge.marker, 'utf8')).toBe(smudgeRuns)
  })

  it('post-merge and reference-transaction hooks in the repo do not run', async () => {
    const r = makeRepo()
    const hook = markerScript('hook', 'exit 0')
    const control = twin(r)
    for (const dir of [r.dir, control]) {
      for (const name of ['post-merge', 'reference-transaction', 'post-checkout']) {
        writeFileSync(join(dir, '.git', 'hooks', name), readFileSync(hook.path, 'utf8'))
        chmodSync(join(dir, '.git', 'hooks', name), 0o755)
      }
    }
    // Positive control: plain git fires them on the same fast-forward.
    g(control, ['merge', '--ff-only', '--no-edit', r.tip])
    expect(existsSync(hook.marker)).toBe(true)
    const hookRuns = readFileSync(hook.marker, 'utf8')

    let id = ''
    const h = harness(() => id)
    id = consumedRow(r)
    expect((await runProdMerge(getApproval(id)!, h.deps)).status).toBe('merge_done')
    expect(headOf(r.dir)).toBe(r.tip)
    expect(readFileSync(hook.marker, 'utf8')).toBe(hookRuns)
  })
})

// --- source pins -------------------------------------------------------------------------------

describe('source pins', () => {
  it('executor.ts spawns nothing itself: no child_process, the one write goes through the runner', () => {
    const src = readFileSync(join(SRC, 'web', 'owner-merge', 'executor.ts'), 'utf8')
    expect(src).not.toMatch(/child_process/)
    expect(src.match(/write: true/g)).toHaveLength(1)
    expect(src).toContain("['merge', '--ff-only', '--no-edit', p.tip_sha]")
    expect(src).not.toMatch(/'reset'|'--no-ff'|'push'|'fetch'/)
  })

  it('updates.ts checks the owner-merge lock once, right after its own lock block', () => {
    const src = readFileSync(join(SRC, 'web', 'routes', 'updates.ts'), 'utf8')
    expect(src.match(/ownerMergeLockLive\(/g)).toHaveLength(1)
    const releaseDef = src.indexOf('const releaseLock = () => {')
    const check = src.indexOf('ownerMergeLockLive(')
    const firstAwaitAfter = src.indexOf('await ', releaseDef)
    expect(releaseDef).toBeGreaterThan(0)
    expect(check).toBeGreaterThan(releaseDef)
    expect(check).toBeLessThan(firstAwaitAfter)
  })
})
