import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import net from 'node:net'
import { randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// Owner-merge node N4 (card 4e0013c8, spec D10, E23; BE B4, B5): the startup check. It reports an
// unfinished merge, git's own in-progress markers and a lock left by a previous process; it never
// consumes, merges or writes git. Every case runs on a throwaway repo under an absolute mkdtemp path
// (PROJECT_ROOT is mocked to point at it, so the lock lives there too); the DB is in-memory; the
// alert goes to an injected notifier.
//
// Network: none is used. A process-level guard refuses every non-loopback connect() and the live CDP
// ports (18800, 18899) BEFORE the connect, self-tested against this file's own blocked port 18994
// (never 18800); fetch throws.

const state = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'owner-merge-n4s-')))
  const empty = path.join(scratch, 'not-a-repo')
  fs.mkdirSync(empty)
  return { scratch, empty, root: empty, owner: '1000000001' }
})

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    MAIN_AGENT_ID: 'marveen',
    get PROJECT_ROOT() { return state.root },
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

vi.mock('../channel-provider.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../channel-provider.js')>()
  return {
    ...real,
    channelStateDir: vi.fn(() => state.empty),
    readChannelToken: vi.fn(() => null),
  }
})

// A spy on the hardened runner as repo-state.ts sees it: no call may carry write: true.
vi.mock('../web/owner-merge/git.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/owner-merge/git.js')>()
  return { ...real, runGit: vi.fn(real.runGit) }
})

// The consume must never be reached from the startup check.
vi.mock('../web/owner-merge/store.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../web/owner-merge/store.js')>()
  return { ...real, consumeProdMergeApproval: vi.fn(real.consumeProdMergeApproval) }
})

import {
  initDatabase, createApproval, getApproval, resolveApprovalFromTelegram, setApprovalCallbackNonceHashes,
  setApprovalTelegramMessageId,
} from '../db.js'
import { canonicalJson } from '../approval-envelope.js'
import { PROD_MERGE_CATEGORY, prodMergeContentHash } from '../web/owner-merge/approval-payload.js'
import { addOwnerMergeEvent, consumeProdMergeApproval } from '../web/owner-merge/store.js'
import { newCallbackNonce, nonceHash } from '../web/approval-callback-data.js'
import { runGit } from '../web/owner-merge/git.js'
import { OWNER_MERGE_LOCK_NAME } from '../web/owner-merge/executor.js'
import { runOwnerMergeStartupCheck, type OwnerMergeStartupDeps } from '../web/owner-merge/startup-check.js'
import * as config from '../config.js'

vi.setConfig({ testTimeout: 60_000 })

const SRC = join(__dirname, '..')
const OWNER = '1000000001'
const GIT = '/usr/bin/git'

// --- network guard (self-tested) ----------------------------------------------------

const BLOCKED_PORTS = new Set([18800, 18899, 18994])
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
      throw new Error(`owner-merge N4 startup test guard: connect to ${t ? `${t.host}:${t.port}` : 'an unreadable target'} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
  globalThis.fetch = (() => { throw new Error('owner-merge N4 startup test guard: fetch is not allowed') }) as typeof fetch
})

afterAll(() => {
  net.Socket.prototype.connect = origConnect
  globalThis.fetch = origFetch
  if (state.scratch) rmSync(state.scratch, { recursive: true, force: true })
})

beforeEach(() => {
  initDatabase(':memory:')
  state.root = state.empty
  vi.mocked(runGit).mockClear()
  vi.mocked(consumeProdMergeApproval).mockClear()
})

describe('the network guard of this file (self-test)', () => {
  it('refuses a non-loopback address and the blocked test port before any connect', () => {
    expect(() => net.connect({ host: '127.0.0.1', port: 18994 })).toThrow(/refused/)
    expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
    expect(() => fetch('https://example.invalid/')).toThrow(/not allowed/)
  })
})

// --- fixtures ---------------------------------------------------------------------------------

let repoCounter = 0

function g(cwd: string, args: string[]): string {
  const home = join(state.scratch, 'setup-home')
  mkdirSync(home, { recursive: true })
  return execFileSync(GIT, args, {
    cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: '/usr/bin:/bin', HOME: home, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid',
      ...(process.env.TMPDIR ? { TMPDIR: process.env.TMPDIR } : {}),
    },
  }).trim()
}

/** A clean throwaway repo on main (base) with a tip on deploy/x; it becomes PROJECT_ROOT. */
function makeRepo(): { dir: string; base: string; tip: string } {
  const dir = join(state.scratch, `repo-${++repoCounter}`)
  mkdirSync(dir)
  g(dir, ['init', '-q', '-b', 'main'])
  writeFileSync(join(dir, 'a.txt'), 'base\n')
  g(dir, ['add', 'a.txt'])
  g(dir, ['commit', '-q', '-m', 'base'])
  const base = g(dir, ['rev-parse', 'HEAD'])
  g(dir, ['checkout', '-q', '-b', 'deploy/x'])
  writeFileSync(join(dir, 'a.txt'), 'tip\n')
  g(dir, ['commit', '-q', '-am', 'tip'])
  const tip = g(dir, ['rev-parse', 'HEAD'])
  g(dir, ['checkout', '-q', 'main'])
  mkdirSync(join(dir, 'store'))
  state.root = dir
  if (!config.PROJECT_ROOT.startsWith(`${state.scratch}/`)) throw new Error('refusing to run: PROJECT_ROOT is not under the scratch dir')
  return { dir, base, tip }
}

let msgId = 100

function approvedRow(r: { base: string; tip: string }): string {
  const id = randomUUID()
  const payload = canonicalJson({ base_sha: r.base, branch: 'main', kind: 'prod_merge', source_ref: 'deploy/x', tip_sha: r.tip, v: 1 }) as string
  createApproval({
    id, agent_id: 'ezermester', category: PROD_MERGE_CATEGORY, action_description: 'merge deploy/x',
    action_payload: payload, content_hash: prodMergeContentHash(payload), timeout_at: Math.floor(Date.now() / 1000) + 1800,
  })
  const approve = newCallbackNonce()
  const reject = newCallbackNonce()
  expect(setApprovalCallbackNonceHashes(id, { approved: nonceHash(approve), rejected: nonceHash(reject) })).toBe(true)
  const messageId = ++msgId
  expect(setApprovalTelegramMessageId(id, messageId)).toBe(true)
  expect(resolveApprovalFromTelegram({ id, status: 'approved', ownerId: OWNER, messageId, nonceHash: nonceHash(approve) }).ok).toBe(true)
  return id
}

function consumedRow(r: { base: string; tip: string }): string {
  const id = approvedRow(r)
  expect(consumeProdMergeApproval({ id, ownerId: OWNER, consumer: 'test' }).ok).toBe(true)
  vi.mocked(consumeProdMergeApproval).mockClear()
  return id
}

function harness(over: Partial<OwnerMergeStartupDeps> = {}): { deps: OwnerMergeStartupDeps; alerts: string[] } {
  const alerts: string[] = []
  return {
    alerts,
    deps: { notify: async (t) => { alerts.push(t); return true }, isProcessAlive: () => false, ...over },
  }
}

function lockFile(dir: string): string {
  return join(dir, 'store', OWNER_MERGE_LOCK_NAME)
}

// --- (a) the unfinished merge ----------------------------------------------------------------------

describe('startup check (a): a merge_started without a closing event', () => {
  it('alerts with the approval id', async () => {
    const r = makeRepo()
    const id = consumedRow(r)
    addOwnerMergeEvent({ approvalId: id, event: 'merge_started', actor: 'dashboard', ref: `${r.base}..${r.tip}` })
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.unfinished).toEqual([id])
    expect(rep.alerted).toBe(true)
    expect(h.alerts).toHaveLength(1)
    expect(h.alerts[0]).toContain(id)
  })

  it('with a closing event: no alert', async () => {
    const r = makeRepo()
    for (const closing of ['merge_done', 'merge_refused', 'merge_failed'] as const) {
      const id = consumedRow(r)
      addOwnerMergeEvent({ approvalId: id, event: 'merge_started', actor: 'dashboard' })
      addOwnerMergeEvent({ approvalId: id, event: closing, actor: 'dashboard' })
    }
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.unfinished).toEqual([])
    expect(h.alerts).toHaveLength(0)
  })

  it('a merge_started older than 7 days: no alert', async () => {
    const r = makeRepo()
    const id = consumedRow(r)
    addOwnerMergeEvent({ approvalId: id, event: 'merge_started', actor: 'dashboard', nowS: Math.floor(Date.now() / 1000) - 8 * 86400 })
    const h = harness()
    expect((await runOwnerMergeStartupCheck(h.deps)).unfinished).toEqual([])
    expect(h.alerts).toHaveLength(0)
  })
})

// --- (b) git markers ---------------------------------------------------------------------------------

describe('startup check (b): index.lock or MERGE_HEAD', () => {
  it('index.lock -> alert', async () => {
    const r = makeRepo()
    writeFileSync(join(r.dir, '.git', 'index.lock'), '')
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.markers).toEqual(['index.lock'])
    expect(h.alerts).toHaveLength(1)
    expect(h.alerts[0]).toContain('index.lock')
  })

  it('MERGE_HEAD -> alert', async () => {
    const r = makeRepo()
    writeFileSync(join(r.dir, '.git', 'MERGE_HEAD'), `${r.tip}\n`)
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.markers).toEqual(['MERGE_HEAD'])
    expect(h.alerts[0]).toContain('MERGE_HEAD')
  })

  it('a clean repo with nothing left over: no alert', async () => {
    makeRepo()
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep).toEqual({ unfinished: [], markers: [], lock: 'none', dirty: false, alerted: false })
    expect(h.alerts).toHaveLength(0)
  })
})

// --- (c) the lock of a previous process ------------------------------------------------------------

describe('startup check (c): owner-merge.lock', () => {
  it('a dead pid\'s lock -> alert and removed', async () => {
    const r = makeRepo()
    writeFileSync(lockFile(r.dir), `999999\n${Date.now() - 60_000}\n`)
    const h = harness({ isProcessAlive: () => false })
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.lock).toBe('removed')
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(h.alerts).toHaveLength(1)
    expect(h.alerts[0]).toContain('999999')
  })

  it('a live foreign pid\'s lock -> alert only, the file stays', async () => {
    const r = makeRepo()
    const content = `424242\n${Date.now()}\n`
    writeFileSync(lockFile(r.dir), content)
    const h = harness({ isProcessAlive: (pid) => pid === 424242 })
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.lock).toBe('live_foreign')
    expect(readFileSync(lockFile(r.dir), 'utf8')).toBe(content)
    expect(h.alerts).toHaveLength(1)
  })

  it('this process\'s own lock is not touched and not reported', async () => {
    const r = makeRepo()
    const content = `${process.pid}\n${Date.now()}\n`
    writeFileSync(lockFile(r.dir), content)
    const h = harness({ isProcessAlive: () => true })
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.lock).toBe('own')
    expect(readFileSync(lockFile(r.dir), 'utf8')).toBe(content)
    expect(h.alerts).toHaveLength(0)
  })

  it('a lock with our pid but older than this process (pid reuse) -> removed', async () => {
    const r = makeRepo()
    writeFileSync(lockFile(r.dir), `${process.pid}\n${Date.now() - 3600_000}\n`)
    const h = harness({ isProcessAlive: () => true, processStartMs: Date.now() - 60_000 })
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.lock).toBe('removed')
    expect(existsSync(lockFile(r.dir))).toBe(false)
    expect(h.alerts).toHaveLength(1)
  })

  it('an unreadable lock -> alert only, the file stays', async () => {
    const r = makeRepo()
    writeFileSync(lockFile(r.dir), 'garbage')
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.lock).toBe('unreadable')
    expect(readFileSync(lockFile(r.dir), 'utf8')).toBe('garbage')
    expect(h.alerts).toHaveLength(1)
  })
})

// --- (d) the dirty tree ---------------------------------------------------------------------------

describe('startup check (d): a dirty tracked tree', () => {
  it('alone: log only, no alert', async () => {
    const r = makeRepo()
    writeFileSync(join(r.dir, 'a.txt'), 'hand edit\n')
    const h = harness()
    const rep = await runOwnerMergeStartupCheck(h.deps)
    expect(rep.dirty).toBe(true)
    expect(rep.alerted).toBe(false)
    expect(h.alerts).toHaveLength(0)
  })

  it('next to (a): in the alert', async () => {
    const r = makeRepo()
    const id = consumedRow(r)
    addOwnerMergeEvent({ approvalId: id, event: 'merge_started', actor: 'dashboard' })
    writeFileSync(join(r.dir, 'a.txt'), 'half merged\n')
    const h = harness()
    await runOwnerMergeStartupCheck(h.deps)
    expect(h.alerts).toHaveLength(1)
    expect(h.alerts[0]).toContain('piszkos')
  })
})

// --- B5: a stop between the decision and the consume ------------------------------------------------

describe('startup check: no consume, no merge, no git write (B5, E23)', () => {
  it('an approved, unconsumed prod_merge stays unconsumed and unmerged', async () => {
    const r = makeRepo()
    const id = approvedRow(r)
    const h = harness()
    await runOwnerMergeStartupCheck(h.deps)
    expect(getApproval(id)!.consumed_at).toBeNull()
    expect(g(r.dir, ['rev-parse', 'HEAD'])).toBe(r.base)
    expect(vi.mocked(consumeProdMergeApproval)).not.toHaveBeenCalled()
    expect(vi.mocked(runGit).mock.calls.length).toBeGreaterThan(0)
    for (const [argv, opts] of vi.mocked(runGit).mock.calls) {
      expect(opts?.write).not.toBe(true)
      expect(argv[0]).not.toBe('merge')
    }
    expect(h.alerts).toHaveLength(0)
  })

  it('pin: startup-check.ts imports neither the consume nor the executor run, spawns nothing, writes no git', () => {
    const src = readFileSync(join(SRC, 'web', 'owner-merge', 'startup-check.ts'), 'utf8')
    expect(src).not.toMatch(/consumeProdMergeApproval|runProdMerge|child_process|write: true|runGit/)
  })

  it('pin: index.ts starts it once, fire-and-forget, after initDatabase()', () => {
    const src = readFileSync(join(SRC, 'index.ts'), 'utf8')
    const calls = src.match(/runOwnerMergeStartupCheck\(\)/g) ?? []
    expect(calls).toHaveLength(1)
    const at = src.indexOf('runOwnerMergeStartupCheck().catch(')
    expect(at).toBeGreaterThan(src.indexOf('  initDatabase()\n'))
    expect(src.slice(at - 10, at)).not.toMatch(/await\s*$/)
  })
})
