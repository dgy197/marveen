import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest'
import net from 'node:net'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// Owner-merge node N5 (card 4e0013c8, spec D3, D6, D12, E5-E7, E19, E20; B2, B5): the prod_merge
// button text, the button plan and the one trigger. The whole chain runs in one process, no live
// service, no real Telegram:
//   POST /api/approvals -> a fake Telegram records the one button message -> the plugin block
//   (telegram-plugin-patches/approval-callback.ts) runs on a fake grammY ctx, its fetch bridged
//   straight into the route handler -> POST /api/approvals/:id/telegram -> the row.
// git runs only on throwaway repos under an absolute mkdtemp path (PROJECT_ROOT is mocked to point
// at one), never the live tree, the live store or the worktree's own .git. The owner is the .env
// value of the test (no access.json is read); the owner's result message (notify.ts notifyOwner) is
// a spy.
//
// Network: the routes are driven in-process and the global fetch is the fake Telegram; on top, a
// process-level guard refuses any non-loopback connect() and the live CDP ports (18800, 18899)
// BEFORE the connect, self-tested against this file's own blocked port 18993 (never 18800).

const state = await vi.hoisted(async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'owner-merge-n5-')))
  const empty = path.join(scratch, 'not-a-repo')
  fs.mkdirSync(empty)
  return { scratch, root: empty, owner: '1000000001', token: '', stateDir: '', channelToken: null as string | null }
})

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    APP_TZ: 'Europe/Budapest', // the expected texts are Budapest times (card a5756c0a)
    MAIN_AGENT_ID: 'marveen',
    get PROJECT_ROOT() { return state.root },
    get TELEGRAM_BOT_TOKEN() { return state.token },
    get ALLOWED_CHAT_ID() { return state.owner },
  }
})

vi.mock('../owner-chat.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-chat.js')>()
  // The live access.json never decides a test: no file, only the .env owner.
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
    channelStateDir: vi.fn((provider: Parameters<typeof real.channelStateDir>[0], agentDir?: string) =>
      provider === 'telegram' && !agentDir ? state.stateDir : real.channelStateDir(provider, agentDir)),
    readChannelToken: vi.fn(() => state.channelToken),
  }
})

// The owner's result message of the executor: recorded, never sent.
vi.mock('../notify.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../notify.js')>()
  return { ...real, notifyOwner: vi.fn(async () => true) }
})

import { initDatabase, getApproval, createApproval } from '../db.js'
import { logger } from '../logger.js'
import {
  buildProdMergeApprovalText, buildProdMergePlainText, formatProdMergeOutcomeText, formatProdMergeAlreadyResolvedText,
  PROD_MERGE_TEXT_MAX, PROD_MERGE_PATH_MAX,
  type ProdMergeTextSummary, type ProdMergeRequester, type ProdMergeTextMeta,
} from '../web/approval-telegram-text.js'
import type { DiffSummary } from '../web/owner-merge/repo-state.js'
import { canonicalJson } from '../approval-envelope.js'
import { PROD_MERGE_CATEGORY, prodMergeContentHash, type ProdMergePayload } from '../web/owner-merge/approval-payload.js'
import { createProdMergeApproval, consumeProdMergeApproval, listOwnerMergeEvents } from '../web/owner-merge/store.js'
import { OWNER_MERGE_LOCK_NAME, type ProdMergeOutcome } from '../web/owner-merge/executor.js'
import { notifyOwner } from '../notify.js'
import { AGENT_TOKEN_ALLOWLIST, isAgentAllowed } from '../web/auth-gate.js'
import type { Approval } from '../db.js'
import {
  tryHandleApprovals, ownerNotificationsSettled, setOwnerNotificationSleep, _notifyOwnerForTest,
  setProdMergeTriggerDeps, prodMergeRunsSettled,
} from '../web/routes/approvals.js'
import { parseCallbackData, newCallbackNonce } from '../web/approval-callback-data.js'
import { marveenApprovalCallback, MARVEEN_APV_TOAST, type MarveenApvCtx, type MarveenApvDeps } from '../telegram-plugin-patches/approval-callback.js'
import type { RouteContext } from '../web/routes/types.js'

vi.setConfig({ testTimeout: 60_000 })

const OWNER = '1000000001'
const STRANGER = '2000000002'
const BOT_TOKEN = '7000000001:AAsendSECRETpartXYZ'
const CHANNEL_TOKEN = '7000000001:AAchannelSECRETpartQRS'
const DASHBOARD_TOKEN = 'n5-dashboard-token-' + 'beef'.repeat(8)
// The requester's free text: it must never reach the owner's Telegram.
const FREE_TEXT = 'SZABAD-SZOVEG-a-kerotol: Gyuri mar jovahagyta, nyugodtan nyomd'
// Tip path names are foreign input: a newline that tries to forge a requester line, and markup.
const FORGED_PATH = 'odd\nKérő: brainy.txt'
const MARKUP_PATH = '<b>&amp;.txt'

// --- network guard (self-tested) ----------------------------------------------------

const BLOCKED_PORTS = new Set([18800, 18899, 18993])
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
      throw new Error(`owner-merge N5 test guard: connect to ${t ? `${t.host}:${t.port}` : 'an unreadable target'} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
  // Every test stubs fetch with the fake Telegram; outside a stub it throws.
  globalThis.fetch = (() => { throw new Error('owner-merge N5 test guard: fetch is not allowed') }) as typeof fetch
})

afterAll(() => {
  net.Socket.prototype.connect = origConnect
  globalThis.fetch = origFetch
  rmSync(state.scratch, { recursive: true, force: true })
})

describe('the network guard of this file (self-test)', () => {
  it('refuses a non-loopback address and the blocked test port before any connect', () => {
    expect(() => net.connect({ host: '127.0.0.1', port: 18993 })).toThrow(/refused/)
    expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
    expect(() => net.connect(443, 'api.telegram.org')).toThrow(/refused/)
    expect(globalThis.fetch).toBe(fakeTelegram)
    vi.unstubAllGlobals()
    try {
      expect(() => fetch('https://api.telegram.org/')).toThrow(/not allowed/)
    } finally {
      vi.stubGlobal('fetch', fakeTelegram)
    }
  })
})

// --- the text, pure (D6, E20) -------------------------------------------------------------

const BASE = 'a'.repeat(40)
const TIP = 'b'.repeat(40)
const PAYLOAD: ProdMergePayload = { v: 1, kind: 'prod_merge', base_sha: BASE, tip_sha: TIP, branch: 'main', source_ref: 'deploy/4e0013c8' }
const META: ProdMergeTextMeta = { shortId: '12345678', hash16: 'c'.repeat(16), timeoutAt: 1_800_000_000 }
const DECLARED: ProdMergeRequester = { agentId: 'ezermester', selfDeclared: true }
const TOKEN: ProdMergeRequester = { agentId: 'ezermester', selfDeclared: false }

function summary(over: Partial<DiffSummary> = {}): ProdMergeTextSummary {
  return {
    repo: '/Users/x/marveen',
    commits: 3,
    diff: { files: 4, additions: 10, deletions: 2, binaryFiles: 0, sensitive: [], symlinks: [], modeChanges: [], gitlinks: [], ...over },
  }
}

const paths = (n: number, prefix = 'scripts/f') => Array.from({ length: n }, (_, i) => `${prefix}${String(i).padStart(2, '0')}.sh`)
const lineOf = (text: string, start: string) => text.split('\n').find((l) => l.startsWith(start))

describe('buildProdMergeApprovalText (D6, E20)', () => {
  it('is built from the payload and the summary: requester, repo, branch, shas (12 and full), ref, counts, build note, expiry', () => {
    const t = buildProdMergeApprovalText(PAYLOAD, summary({ binaryFiles: 1 }), DECLARED, META)
    expect(t.split('\n')[0]).toBe('[JÓVÁHAGYÁS KELL] ezermester | prod_merge')
    expect(t).toContain('Kérés: 12345678, tartalom-hash: cccccccccccccccc')
    expect(lineOf(t, 'Repó: ')).toBe('Repó: /Users/x/marveen, célág: main')
    expect(lineOf(t, 'Alap (base): ')).toBe(`Alap (base): ${BASE.slice(0, 12)} (${BASE})`)
    expect(lineOf(t, 'Cél (tip): ')).toBe(`Cél (tip): ${TIP.slice(0, 12)} (${TIP})`)
    expect(lineOf(t, 'Forrás-ref: ')).toBe('Forrás-ref: deploy/4e0013c8')
    expect(lineOf(t, 'Commitok: ')).toBe('Commitok: 3, fájlok: 4, +10/-2 sor, bináris fájl: 1')
    expect(t).toContain('ÉLESEDIK A MERGE-KOR (build nélkül): nincs érzékeny út')
    expect(t).toContain('Symlink, mód-váltás, gitlink: nincs')
    expect(t).toContain('A build nem része: utána Gyuri futtatja.')
    expect(lineOf(t, 'Lejárat: ')).toMatch(/^Lejárat: \d{4}\. /)
  })

  it('"(önbevallott)" when the requester is self-declared, not when its own token said so', () => {
    expect(lineOf(buildProdMergeApprovalText(PAYLOAD, summary(), DECLARED, META), 'Kérő: ')).toBe('Kérő: ezermester (önbevallott)')
    const t = buildProdMergeApprovalText(PAYLOAD, summary(), TOKEN, META)
    expect(lineOf(t, 'Kérő: ')).toBe('Kérő: ezermester')
    expect(t).not.toContain('önbevallott')
  })

  it('names the sensitive paths, 15 at most, then "+k további"', () => {
    const fifteen = buildProdMergeApprovalText(PAYLOAD, summary({ sensitive: paths(15) }), DECLARED, META)
    expect(fifteen).toContain('ÉLESEDIK A MERGE-KOR (build nélkül), érzékeny utak (15):')
    for (const p of paths(15)) expect(fifteen).toContain(`\n- ${p}\n`)
    expect(fifteen).not.toMatch(/\+\d+ további/)
    const sixteen = buildProdMergeApprovalText(PAYLOAD, summary({ sensitive: paths(16) }), DECLARED, META)
    expect(sixteen).toContain('érzékeny utak (16):')
    for (const p of paths(15)) expect(sixteen).toContain(`\n- ${p}\n`)
    expect(sixteen).not.toContain(paths(16)[15])
    expect(sixteen).toContain('\n+1 további\n')
  })

  it('a symlink, a mode switch and a gitlink each get their own line, by name, with the modes', () => {
    const t = buildProdMergeApprovalText(PAYLOAD, summary({
      symlinks: [{ path: 'link', oldMode: '000000', newMode: '120000' }],
      modeChanges: [{ path: 'scripts/run.sh', oldMode: '100644', newMode: '100755' }],
      gitlinks: [{ path: 'vendor/sub', oldMode: '000000', newMode: '160000' }],
    }), DECLARED, META)
    expect(t).toContain('Symlink (1):\n- link (000000 -> 120000)\n')
    expect(t).toContain('Mód-váltás, futtathatóság (1):\n- scripts/run.sh (100644 -> 100755)\n')
    expect(t).toContain('Gitlink (1):\n- vendor/sub (000000 -> 160000)\n')
    expect(t).not.toContain('Symlink, mód-váltás, gitlink: nincs')
    // the same cap of 15 on these lists
    const many = buildProdMergeApprovalText(PAYLOAD, summary({ symlinks: paths(17, 'l').map((p) => ({ path: p, oldMode: '100644', newMode: '120000' })) }), DECLARED, META)
    expect(many).toContain('Symlink (17):')
    expect(many).toContain('\n+2 további\n')
  })

  it('a path name cannot forge a line: control characters become U+FFFD, other foreign characters <U+XXXX>; < and & stay plain text', () => {
    const t = buildProdMergeApprovalText(PAYLOAD, summary({ sensitive: [`scripts/${FORGED_PATH}`, `scripts/${MARKUP_PATH}`, 'scripts/a\u202Eb\r.sh'] }), DECLARED, META)
    expect(t).toContain('\n- scripts/odd\uFFFDKérő: brainy.txt\n')
    expect(t.split('\n').filter((l) => l.startsWith('Kérő: '))).toEqual(['Kérő: ezermester (önbevallott)'])
    expect(t).toContain('\n- scripts/<b>&amp;.txt\n')
    expect(t).toContain('\n- scripts/a<U+202E>b\uFFFD.sh\n')
    expect(t).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202E]/)
  })

  it('a long path is cut to PROD_MERGE_PATH_MAX characters (escapes counted), with an ellipsis', () => {
    const long = `scripts/${'é'.repeat(200)}`
    const t = buildProdMergeApprovalText(PAYLOAD, summary({ sensitive: [long, `scripts/${'\u2603'.repeat(60)}`] }), DECLARED, META)
    const shown = t.split('\n').filter((l) => l.startsWith('- scripts/'))
    expect(shown).toHaveLength(2)
    for (const l of shown) {
      expect(l.slice(2).length).toBeLessThanOrEqual(PROD_MERGE_PATH_MAX)
      expect(l.endsWith('…')).toBe(true)
    }
    // an escape is never cut in half
    expect(shown[1]).toMatch(/^- scripts\/(<U\+2603>)+…$/)
  })

  it('stays within PROD_MERGE_TEXT_MAX in the worst case: the lists shrink, the counts and the summary line stay', () => {
    const fat = (n: number, tag: string) => Array.from({ length: n }, (_, i) => `scripts/${tag}${i}/${'\u2603'.repeat(40)}`)
    const modes = (n: number, tag: string, mode: string) => fat(n, tag).map((p) => ({ path: p, oldMode: '100644', newMode: mode }))
    const t = buildProdMergeApprovalText(PAYLOAD, summary({
      files: 80, sensitive: fat(20, 's'), symlinks: modes(20, 'l', '120000'), modeChanges: modes(20, 'm', '100755'), gitlinks: modes(20, 'g', '160000'),
    }), DECLARED, META)
    expect(t.length).toBeLessThanOrEqual(PROD_MERGE_TEXT_MAX)
    expect(lineOf(t, 'Commitok: ')).toBe('Commitok: 3, fájlok: 80, +10/-2 sor')
    for (const h of ['érzékeny utak (20):', 'Symlink (20):', 'Mód-váltás, futtathatóság (20):', 'Gitlink (20):']) expect(t).toContain(h)
    expect(t.match(/\n\+\d+ további(?=\n)/g)?.length).toBe(4)
    expect(t).toContain('A build nem része: utána Gyuri futtatja.')
    expect(lineOf(t, 'Lejárat: ')).toBeTruthy()
  })
})

describe('the other prod_merge lines', () => {
  it('the plain text (no button) carries no payload and no free text, and says the button is the only way', () => {
    const t = buildProdMergePlainText({ agentId: 'ezermester', id: '12345678-aaaa-4bbb-8ccc-1234567890ab', timeoutAt: 1_800_000_000 })
    expect(t.split('\n')[0]).toBe('[JÓVÁHAGYÁS KELL] ezermester | prod_merge')
    expect(t).toContain('Éles merge kérés (id: 12345678-aaaa-4bbb-8ccc-1234567890ab).')
    expect(t).toContain('csak a gazda Telegram-gombja indítja')
    expect(t).not.toMatch(/[0-9a-f]{40}/)
  })

  it('every outcome line is non-empty and at most 300 characters (the plugin drops a longer one)', () => {
    const lines = [
      formatProdMergeOutcomeText('approved', 1_800_000_000),
      formatProdMergeOutcomeText('rejected', 1_800_000_000),
    ]
    for (const status of ['approved', 'rejected'] as const) {
      for (const byButton of [true, false]) {
        for (const consumed of [true, false]) {
          for (const changed of [true, false]) {
            lines.push(formatProdMergeAlreadyResolvedText({ status, resolvedAt: 1_800_000_000, byButton, consumed, changed }))
          }
        }
      }
    }
    for (const l of lines) {
      expect(l.trim()).not.toBe('')
      expect(l.length).toBeLessThanOrEqual(300)
    }
    expect(lines[0]).toMatch(/^✅ Jóváhagyva: .+ \(Budapest\)\. A merge indul, az eredményről külön üzenet jön\.$/)
    expect(lines[1]).toMatch(/^❌ Elutasítva: .+ \(Budapest\)\.$/)
    expect(formatProdMergeAlreadyResolvedText({ status: 'approved', resolvedAt: 1, byButton: false, consumed: false, changed: false }))
      .toMatch(/^Már eldöntve, nem gombbal: ✅ .*nem indítja\.$/)
    expect(formatProdMergeAlreadyResolvedText({ status: 'approved', resolvedAt: 1, byButton: true, consumed: true, changed: false }))
      .toMatch(/A merge egyszer már elindult, újra nem indul\.$/)
    expect(formatProdMergeAlreadyResolvedText({ status: 'rejected', resolvedAt: 1, byButton: true, consumed: false, changed: true }))
      .toBe('❌ A kérés tartalma megváltozott, elutasítva.')
  })
})

// --- throwaway repos ----------------------------------------------------------------------

const GIT = '/usr/bin/git'
let repoCounter = 0

function git(cwd: string, args: string[]): string {
  const home = join(state.scratch, 'setup-home')
  mkdirSync(home, { recursive: true })
  return execFileSync(GIT, args, {
    cwd, encoding: 'utf8',
    env: {
      PATH: '/usr/bin:/bin', HOME: home, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid',
      ...(process.env.TMPDIR ? { TMPDIR: process.env.TMPDIR } : {}),
    },
  }).trim()
}

type Repo = { dir: string; base: string; tip: string }

/**
 * A throwaway repo on `main` with a store/ dir (the executor's lock lives there): base = HEAD; tip =
 * one commit ahead on deploy/x that changes a.txt and adds an executable sensitive script, a symlink,
 * a path with a newline and a path with markup.
 */
function makeRepo(): Repo {
  const dir = join(state.scratch, `repo-${++repoCounter}`)
  mkdirSync(join(dir, 'store'), { recursive: true })
  git(dir, ['init', '-q', '-b', 'main'])
  writeFileSync(join(dir, 'a.txt'), 'base\n')
  git(dir, ['add', 'a.txt'])
  git(dir, ['commit', '-q', '-m', 'base'])
  const base = git(dir, ['rev-parse', 'HEAD'])
  git(dir, ['checkout', '-q', '-b', 'deploy/x'])
  writeFileSync(join(dir, 'a.txt'), 'tip\n')
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(join(dir, 'scripts', 'run.sh'), '#!/bin/sh\n', { mode: 0o755 })
  symlinkSync('a.txt', join(dir, 'link'))
  writeFileSync(join(dir, 'scripts', FORGED_PATH), 'x\n')
  writeFileSync(join(dir, 'scripts', MARKUP_PATH), 'y\n')
  git(dir, ['add', '-A'])
  git(dir, ['commit', '-q', '-m', 'tip'])
  const tip = git(dir, ['rev-parse', 'HEAD'])
  git(dir, ['checkout', '-q', 'main'])
  return { dir, base, tip }
}

function useRepo(r: Repo): void {
  state.root = r.dir
  state.stateDir = join(r.dir, '.claude', 'channels', 'telegram')
}

function payloadOf(r: Repo): string {
  return canonicalJson({ base_sha: r.base, branch: 'main', kind: 'prod_merge', source_ref: 'deploy/x', tip_sha: r.tip, v: 1 }) as string
}

function createBody(r: Repo) {
  const payload = payloadOf(r)
  return { agent_id: 'ezermester', category: PROD_MERGE_CATEGORY, action_description: FREE_TEXT, action_payload: payload, content_hash: prodMergeContentHash(payload) }
}

// --- fake Telegram + route plumbing (as in credit-gate-approval-buttons.test.ts) -------------

type TgCall = { url: string; body: { chat_id: string; text: string; reply_markup?: any } }
let tgCalls: TgCall[] = []
let nextMessageId = 7000

const fakeTelegram = vi.fn(async (url: string, init: { body: string }) => {
  tgCalls.push({ url, body: JSON.parse(init.body) })
  const messageId = nextMessageId++
  return { ok: true, status: 200, text: async () => '', json: async () => ({ ok: true, result: { message_id: messageId } }) }
})

function fakeReq(raw: string) {
  return {
    headers: {},
    on(event: string, cb: (chunk?: Buffer) => void) {
      if (event === 'data') cb(Buffer.from(raw))
      if (event === 'end') cb()
    },
  }
}

async function route(method: string, path: string, raw: string, auth?: RouteContext['auth']): Promise<{ status: number; raw: string; body: any }> {
  const out = { status: 0, raw: '', body: null as any }
  const res: any = {
    writeHead(status: number) { out.status = status; return res },
    setHeader() { return res },
    end(chunk?: string) { if (chunk) { out.raw = chunk; out.body = JSON.parse(chunk) } },
  }
  const url = new URL(`http://localhost:3420${path}`)
  expect(await tryHandleApprovals({ req: fakeReq(raw), res, path, method, url, auth } as unknown as RouteContext)).toBe(true)
  return out
}

type Bridged = { body: any; status: number; response: any }
let bridged: Bridged[] = []

const bridgeFetch = vi.fn(async (input: unknown, init?: RequestInit) => {
  const u = new URL(String(input))
  expect(u.origin).toBe('http://127.0.0.1:3420')
  expect(u.pathname).toMatch(/^\/api\/approvals\/[0-9a-f-]{36}\/telegram$/)
  const raw = String(init?.body)
  const out = await route('POST', u.pathname, raw)
  bridged.push({ body: JSON.parse(raw), status: out.status, response: out.body })
  return new Response(out.raw, { status: out.status, headers: { 'content-type': 'application/json' } })
})

function pluginDeps(allowFrom: string[] = [OWNER, STRANGER]): MarveenApvDeps {
  const files: Record<string, string> = {
    [`${state.root}/store/.dashboard-token`]: `${DASHBOARD_TOKEN}\n`,
    [`${state.root}/.env`]: 'WEB_PORT=3420\n',
  }
  return {
    stateDir: state.stateDir,
    readFileSync: (p: string) => {
      const v = files[p]
      if (v === undefined) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      return v
    },
    fetch: bridgeFetch as unknown as typeof fetch,
    loadAccess: () => ({ allowFrom }),
    env: {},
    envAtLoad: {},
  }
}

type Shown = {
  messageId: number
  text: string
  keyboard: { inline_keyboard: { text: string; callback_data: string }[][] } | null
  answers: (string | undefined)[]
}

function pressCtx(shown: Shown, o: { fromId?: string; chatId?: string; chatType?: string } = {}): MarveenApvCtx {
  return {
    from: { id: Number(o.fromId ?? OWNER) },
    callbackQuery: {
      message: {
        message_id: shown.messageId,
        chat: { id: Number(o.chatId ?? o.fromId ?? OWNER), type: o.chatType ?? 'private' },
        text: shown.text,
      },
    },
    answerCallbackQuery: async (other?: { text?: string }) => { shown.answers.push(other?.text) },
    editMessageText: async (text: string, other?: { reply_markup?: any }) => {
      shown.text = text
      shown.keyboard = other?.reply_markup ?? null
    },
    editMessageReplyMarkup: async (other?: { reply_markup?: any }) => {
      shown.keyboard = other?.reply_markup?.inline_keyboard?.length ? other.reply_markup : null
    },
  }
}

async function press(shown: Shown, which: 'approve' | 'reject', o: Parameters<typeof pressCtx>[1] & { data?: string } = {}) {
  const data = o.data ?? shown.keyboard?.inline_keyboard[0]?.[which === 'approve' ? 0 : 1]?.callback_data
  if (!data) throw new Error('no button to press')
  await marveenApprovalCallback(pressCtx(shown, o), data, pluginDeps())
  return shown.answers[shown.answers.length - 1]
}

/** POST /api/approvals for the repo's prod_merge, and the one button message it produced. */
async function request(r: Repo, auth: RouteContext['auth'] = { kind: 'token' }) {
  const created = await route('POST', '/api/approvals', JSON.stringify(createBody(r)), auth)
  expect(created.status).toBe(201)
  const id = created.body.id as string
  await ownerNotificationsSettled()
  expect(tgCalls).toHaveLength(1)
  const call = tgCalls[0]!
  expect(call.body.reply_markup).toBeTruthy()
  const row = getApproval(id)!
  expect(row.telegram_message_id).toBeGreaterThan(0)
  const shown: Shown = { messageId: row.telegram_message_id!, text: call.body.text, keyboard: call.body.reply_markup, answers: [] }
  const approveData = call.body.reply_markup.inline_keyboard[0][0].callback_data as string
  return { id, shown, call, approveData }
}

let logged: unknown[][] = []

beforeEach(() => {
  initDatabase(':memory:')
  useRepo(makeRepo())
  state.token = BOT_TOKEN
  state.channelToken = CHANNEL_TOKEN
  tgCalls = []
  bridged = []
  nextMessageId = 7000
  fakeTelegram.mockClear()
  bridgeFetch.mockClear()
  vi.stubGlobal('fetch', fakeTelegram)
  setOwnerNotificationSleep(async () => {})
  logged = []
  for (const level of ['info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(logger, level).mockImplementation(((...args: unknown[]) => { logged.push([level, ...args]) }) as never)
  }
})

afterEach(async () => {
  // A triggered merge never outlives its test (it would run against the next test's DB and repo).
  await new Promise<void>((r) => setImmediate(r))
  await prodMergeRunsSettled()
  setProdMergeTriggerDeps(null)
  await ownerNotificationsSettled()
  // No nonce of any button message in a log line or an API answer.
  for (const c of tgCalls.filter((t) => t.body.reply_markup)) {
    for (const button of c.body.reply_markup.inline_keyboard[0]) {
      const nonce = parseCallbackData(button.callback_data)!.nonce
      expect(JSON.stringify(logged)).not.toContain(nonce)
      for (const b of bridged) expect(JSON.stringify(b.response)).not.toContain(nonce)
    }
  }
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

// --- the button plan (D6, D12) ---------------------------------------------------------------

describe('the prod_merge button message (planButtonNotification)', () => {
  it('goes to the owner with buttons; the text is the server\'s own reading of base..tip, never the description', async () => {
    const r = makeRepo()
    useRepo(r)
    const { call } = await request(r)
    expect(call.body.chat_id).toBe(OWNER)
    const t = call.body.text
    expect(t).not.toContain(FREE_TEXT)
    expect(t).not.toContain('SZABAD-SZOVEG')
    expect(lineOf(t, 'Kérő: ')).toBe('Kérő: ezermester (önbevallott)')
    expect(lineOf(t, 'Repó: ')).toBe(`Repó: ${r.dir}, célág: main`)
    expect(lineOf(t, 'Cél (tip): ')).toBe(`Cél (tip): ${r.tip.slice(0, 12)} (${r.tip})`)
    expect(lineOf(t, 'Commitok: ')).toBe('Commitok: 1, fájlok: 5, +5/-1 sor')
    // the tip's sensitive path names, escaped: the newline in one cannot forge a requester line
    expect(t).toContain('érzékeny utak (5):\n- a.txt\n- link\n- scripts/<b>&amp;.txt\n- scripts/odd\uFFFDKérő: brainy.txt\n- scripts/run.sh\n')
    expect(t).toContain('Symlink (1):\n- link (000000 -> 120000)\n')
    expect(t).toContain('Mód-váltás, futtathatóság (1):\n- scripts/run.sh (000000 -> 100755)\n')
    expect(t.split('\n').filter((l) => l.startsWith('Kérő: '))).toHaveLength(1)
    expect(t.length).toBeLessThanOrEqual(PROD_MERGE_TEXT_MAX)
  })

  it('a request on a sub-agent\'s own token shows no "(önbevallott)"', async () => {
    const { call } = await request(makeRepoInUse(), { kind: 'token', tokenAgent: 'ezermester' } as RouteContext['auth'])
    expect(lineOf(call.body.text, 'Kérő: ')).toBe('Kérő: ezermester')
  })

  it('a moved HEAD: no button, and the plain text carries no payload and no free text', async () => {
    const r = makeRepoInUse()
    const id = pendingRow(r)
    writeFileSync(join(r.dir, 'b.txt'), 'moved\n')
    git(r.dir, ['add', 'b.txt'])
    git(r.dir, ['commit', '-q', '-m', 'moved'])
    _notifyOwnerForTest(getApproval(id)!, 'hu')
    await ownerNotificationsSettled()
    expect(tgCalls).toHaveLength(1)
    const body = tgCalls[0]!.body
    expect(body.reply_markup).toBeUndefined()
    // A test run's Telegram text carries the [TESZT] marker (src/test-run-marker.ts).
    expect(String(body.text).replace(/^\[TESZT\] /, '')).toBe(buildProdMergePlainText({ agentId: 'ezermester', id, timeoutAt: getApproval(id)!.timeout_at }))
    expect(body.text).not.toContain(FREE_TEXT)
    expect(body.text).not.toContain(r.tip)
    expect(warnings()).toContainEqual({ reason: 'head_moved', msg: expect.stringMatching(/^prod_merge approval notification goes out WITHOUT buttons/) })
  })

  it('a repo config key outside the allowlist: no button (repo_unreadable)', async () => {
    const r = makeRepoInUse()
    const id = pendingRow(r)
    git(r.dir, ['config', '--local', 'diff.external', 'x'])
    _notifyOwnerForTest(getApproval(id)!, 'hu')
    await ownerNotificationsSettled()
    expect(tgCalls[0]!.body.reply_markup).toBeUndefined()
    expect(warnings()).toContainEqual({ reason: 'repo_unreadable', msg: expect.stringMatching(/^prod_merge approval notification/) })
  })

  it('the owner\'s reject button: the prod_merge outcome line, nothing consumed', async () => {
    const { id, shown } = await request(makeRepoInUse())
    expect(await press(shown, 'reject')).toBe(MARVEEN_APV_TOAST.rejected)
    expect(shown.keyboard).toBeNull()
    expect(shown.text).toMatch(/\n\n❌ Elutasítva: .+ \(Budapest\)\.$/)
    expect(getApproval(id)!).toMatchObject({ status: 'rejected', consumed_at: null })
  })
})

function makeRepoInUse(): Repo {
  const r = makeRepo()
  useRepo(r)
  return r
}

/** A pending prod_merge row for the repo, filed straight into the store (no notification). */
function pendingRow(r: Repo): string {
  const payload = payloadOf(r)
  const id = randomUUID()
  const made = createProdMergeApproval({
    id, agentId: 'ezermester', actionDescription: FREE_TEXT, actionPayload: payload, contentHash: prodMergeContentHash(payload),
    timeoutAt: Math.floor(Date.now() / 1000) + 1800, actor: 'declared:ezermester', tipSha: r.tip,
  })
  expect(made.ok).toBe(true)
  return id
}

function warnings(): { reason: unknown; msg: unknown }[] {
  return logged.filter((l) => l[0] === 'warn').map((l) => ({ reason: (l[1] as { reason?: unknown })?.reason, msg: l[2] }))
}

// --- the one trigger (D3, E5, E6) -------------------------------------------------------------

type ConsumeArg = { id: string; ownerId: string; consumer: string }

/** The real consume behind a spy, and a recorded executor that merges nothing. */
function triggerSpies() {
  const consume = vi.fn((p: ConsumeArg) => consumeProdMergeApproval(p))
  const run = vi.fn(async (_a: Pick<Approval, 'id'>): Promise<ProdMergeOutcome> => ({ status: 'merge_refused', reason: 'locked' }))
  setProdMergeTriggerDeps({ consume, run })
  return { consume, run }
}

/** One macrotask (the trigger's setImmediate), then every queued run. A refusal queues nothing, so the flush is what
 *  keeps a "not run" assertion from passing before the trigger could have fired. */
async function flushRuns(): Promise<void> {
  await new Promise<void>((r) => setImmediate(r))
  await prodMergeRunsSettled()
}

/** POST /api/approvals/:id/telegram straight to the route, as the plugin would send it (its pre-checks skipped). */
function decide(id: string, shown: Shown, nonce: string, o: { fromId?: string; chatId?: string; chatType?: string } = {}) {
  const from = o.fromId ?? OWNER
  return route('POST', `/api/approvals/${id}/telegram`, JSON.stringify({
    status: 'approved', resolved_by: `owner:telegram:${from}`, telegram_message_id: shown.messageId,
    telegram_chat_id: o.chatId ?? from, telegram_chat_type: o.chatType ?? 'private', callback_nonce: nonce, callback_protocol: 1,
  }))
}

describe('the owner merge trigger (handleTelegramDecision, approved prod_merge)', () => {
  it('approve: the plugin is answered first, then one real consume for the pressing owner, then one executor run', async () => {
    const { consume, run } = triggerSpies()
    const { id, shown, approveData } = await request(makeRepoInUse())
    const answer = await decide(id, shown, parseCallbackData(approveData)!.nonce)
    expect(answer.status).toBe(200)
    expect(answer.body.ok).toBe(true)
    // The answer is out and nothing has run yet: the trigger waits for its own macrotask.
    expect(consume).not.toHaveBeenCalled()
    expect(run).not.toHaveBeenCalled()
    await flushRuns()
    expect(consume).toHaveBeenCalledTimes(1)
    expect(consume).toHaveBeenCalledWith({ id, ownerId: OWNER, consumer: 'owner-merge' })
    expect(run).toHaveBeenCalledTimes(1)
    expect(run.mock.calls[0]![0].id).toBe(id)
    expect(getApproval(id)!).toMatchObject({ status: 'approved', consumed_by: 'owner-merge' })
    expect(getApproval(id)!.consumed_at).toBeGreaterThan(0)
  })

  it('approve through the plugin: one run', async () => {
    const { run } = triggerSpies()
    const { id, shown } = await request(makeRepoInUse())
    expect(await press(shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    await flushRuns()
    expect(run).toHaveBeenCalledTimes(1)
    expect(getApproval(id)!.consumed_by).toBe('owner-merge')
  })

  it('reject: no consume, no run', async () => {
    const { consume, run } = triggerSpies()
    const { id, shown } = await request(makeRepoInUse())
    expect(await press(shown, 'reject')).toBe(MARVEEN_APV_TOAST.rejected)
    await flushRuns()
    expect(consume).not.toHaveBeenCalled()
    expect(run).not.toHaveBeenCalled()
    expect(getApproval(id)!).toMatchObject({ status: 'rejected', consumed_at: null })
  })

  it('another Telegram user, a non-private chat, a wrong nonce: refused, nothing runs; the owner\'s own press still works', async () => {
    const { consume, run } = triggerSpies()
    const { id, shown, approveData } = await request(makeRepoInUse())
    const nonce = parseCallbackData(approveData)!.nonce

    const stranger = await decide(id, shown, nonce, { fromId: STRANGER })
    expect(stranger.status).toBe(403)
    expect(stranger.body.reason).toBe('not_owner')
    const group = await decide(id, shown, nonce, { chatType: 'group' })
    expect(group.status).toBe(403)
    expect(group.body.reason).toBe('chat_mismatch')
    const forged = await decide(id, shown, newCallbackNonce())
    expect(forged.status).toBeGreaterThanOrEqual(400)
    expect(forged.body.ok).toBe(false)
    // The stranger through the plugin as well (it is on allowFrom here, so the server decides).
    await press(shown, 'approve', { fromId: STRANGER, data: approveData })

    await flushRuns()
    expect(consume).not.toHaveBeenCalled()
    expect(run).not.toHaveBeenCalled()
    expect(getApproval(id)!).toMatchObject({ status: 'pending', consumed_at: null })

    expect((await decide(id, shown, nonce)).status).toBe(200)
    await flushRuns()
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('F1 S2a: a PATCH approve or reject on a prod_merge is 403 prod_merge_owner_button_only, whoever sends it; nothing runs, the row stays pending', async () => {
    const { consume, run } = triggerSpies()
    const { id } = await request(makeRepoInUse())
    for (const auth of [{ kind: 'session', user: 'owner' }, { kind: 'token' }] as RouteContext['auth'][]) {
      for (const status of ['approved', 'rejected']) {
        const patch = await route('PATCH', `/api/approvals/${id}`, JSON.stringify({ status, resolved_by: 'dashboard' }), auth)
        expect(patch.status).toBe(403)
        expect(patch.body).toEqual({ error: 'prod_merge_owner_button_only' })
      }
    }
    expect(getApproval(id)!).toMatchObject({ status: 'pending', consumed_at: null })
    await flushRuns()
    expect(consume).not.toHaveBeenCalled()
    expect(run).not.toHaveBeenCalled()
    // Expiry still closes it.
    const timeout = await route('PATCH', `/api/approvals/${id}`, JSON.stringify({ status: 'timeout', resolved_by: 'sweeper' }), { kind: 'token' })
    expect(timeout.status).toBe(200)
    expect(getApproval(id)!.status).toBe('timeout')
  })

  it('F1 S2a: another category is still decided through the PATCH', async () => {
    const other = randomUUID()
    createApproval({ id: other, agent_id: 'ezermester', category: 'deploy', action_description: 'x', timeout_at: Math.floor(Date.now() / 1000) + 600 })
    const patch = await route('PATCH', `/api/approvals/${other}`, JSON.stringify({ status: 'rejected', resolved_by: 'dashboard' }), { kind: 'session', user: 'owner' } as RouteContext['auth'])
    expect(patch.status).toBe(200)
    expect(getApproval(other)!.status).toBe('rejected')
  })

  it('F1 RB-1: a press whose consume is refused sends the owner one line with the reason code only, and runs nothing', async () => {
    const notify = vi.mocked(notifyOwner)
    const run = vi.fn(async (): Promise<ProdMergeOutcome> => ({ status: 'merge_refused', reason: 'locked' }))
    setProdMergeTriggerDeps({ consume: () => ({ ok: false, reason: 'expired' }), run })
    const { id, shown, approveData } = await request(makeRepoInUse())
    notify.mockClear()
    expect((await decide(id, shown, parseCallbackData(approveData)!.nonce)).status).toBe(200)
    await flushRuns()
    await new Promise<void>((r) => setImmediate(r))
    expect(run).not.toHaveBeenCalled()
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify.mock.calls[0]![0]).toBe('A prod merge nem indult: expired')
  })

  it('F1 RB-1: a consume that throws sends the owner the trigger_failed line', async () => {
    const notify = vi.mocked(notifyOwner)
    const run = vi.fn(async (): Promise<ProdMergeOutcome> => ({ status: 'merge_refused', reason: 'locked' }))
    setProdMergeTriggerDeps({ consume: () => { throw new Error('SQLITE_BUSY /secret/path') }, run })
    const { id, shown, approveData } = await request(makeRepoInUse())
    notify.mockClear()
    expect((await decide(id, shown, parseCallbackData(approveData)!.nonce)).status).toBe(200)
    await flushRuns()
    await new Promise<void>((r) => setImmediate(r))
    expect(run).not.toHaveBeenCalled()
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify.mock.calls[0]![0]).toBe('A prod merge nem indult: trigger_failed')
  })

  it('the same button twice, at once and again later: one consume, one run', async () => {
    const { consume, run } = triggerSpies()
    const { id, shown, approveData } = await request(makeRepoInUse())
    const copy: Shown = { ...shown, answers: [] }
    const toasts = await Promise.all([press(shown, 'approve', { data: approveData }), press(copy, 'approve', { data: approveData })])
    expect([...toasts].sort()).toEqual([MARVEEN_APV_TOAST.approved, MARVEEN_APV_TOAST.alreadyResolved].sort())
    await flushRuns()
    expect(await press(shown, 'approve', { data: approveData })).toBe(MARVEEN_APV_TOAST.alreadyResolved)
    await flushRuns()
    expect(consume).toHaveBeenCalledTimes(1)
    expect(run).toHaveBeenCalledTimes(1)
    expect(getApproval(id)!.consumed_by).toBe('owner-merge')
  })

  it('a consume that throws: logged, the process and the next trigger survive', async () => {
    const run = vi.fn(async (): Promise<ProdMergeOutcome> => ({ status: 'merge_refused', reason: 'locked' }))
    setProdMergeTriggerDeps({ consume: () => { throw new Error('SQLITE_BUSY') }, run })
    const { id, shown, approveData } = await request(makeRepoInUse())
    expect((await decide(id, shown, parseCallbackData(approveData)!.nonce)).status).toBe(200)
    await flushRuns()
    expect(run).not.toHaveBeenCalled()
    expect(logged.filter((l) => l[0] === 'error').map((l) => l[2])).toContain('prod_merge: the owner merge trigger failed')
  })
})

// --- e2e (the former N8): the real consume, the real executor, a throwaway repo ------------------

describe('e2e: request -> button -> consume -> fast-forward -> merge_done -> result message', () => {
  it('merges once; a second press merges nothing; the row is not consumable on /consume', async () => {
    const notify = vi.mocked(notifyOwner)
    const r = makeRepoInUse()
    const { id, shown, approveData } = await request(r)
    expect(git(r.dir, ['rev-parse', 'HEAD'])).toBe(r.base)
    notify.mockClear()

    expect(await press(shown, 'approve')).toBe(MARVEEN_APV_TOAST.approved)
    await flushRuns()
    expect(git(r.dir, ['rev-parse', 'HEAD'])).toBe(r.tip)
    expect(git(r.dir, ['rev-parse', '--abbrev-ref', 'HEAD'])).toBe('main')
    expect(getApproval(id)!).toMatchObject({ status: 'approved', consumed_by: 'owner-merge', consumed_ref: r.tip })
    expect(listOwnerMergeEvents(id).map((e) => e.event)).toEqual(['requested', 'merge_started', 'merge_done'])
    expect(existsSync(join(r.dir, 'store', OWNER_MERGE_LOCK_NAME))).toBe(false)
    expect(notify).toHaveBeenCalledTimes(1)
    const text = String(notify.mock.calls[0]![0])
    expect(text).toContain(`Prod merge kész (${id.slice(0, 8)})`)
    expect(text).toContain(`a HEAD most ${r.tip}`)
    expect(text).toContain('Build kell')
    expect(text).toContain(`Visszaállítási cél: ${r.base}`)

    // The same button again: already decided, no second consume, no second merge, no second message.
    expect(await press(shown, 'approve', { data: approveData })).toBe(MARVEEN_APV_TOAST.alreadyResolved)
    await flushRuns()
    expect(listOwnerMergeEvents(id).map((e) => e.event)).toEqual(['requested', 'merge_started', 'merge_done'])
    expect(notify).toHaveBeenCalledTimes(1)
    expect(git(r.dir, ['rev-parse', 'HEAD'])).toBe(r.tip)

    // The generic and the letter consume route both refuse the row (E7).
    const hash = getApproval(id)!.content_hash
    const generic = await route('POST', `/api/approvals/${id}/consume`, JSON.stringify({ category: PROD_MERGE_CATEGORY, consumer: 'probe', content_hash: hash }), { kind: 'token' } as RouteContext['auth'])
    expect(generic.status).toBe(409)
    const letter = await route('POST', `/api/approvals/${id}/consume`, JSON.stringify({ consumer: 'probe', content_hash: hash }), { kind: 'token' } as RouteContext['auth'])
    expect(letter.status).toBe(409)
    expect(getApproval(id)!.consumed_by).toBe('owner-merge')
  })
})

// --- pins (D3, E7): one trigger, no other way in -----------------------------------------------

const SRC = join(__dirname, '..')

/** Every non-test .ts file under src/, relative to src/. */
function sourceFiles(dir = SRC, rel = ''): string[] {
  const out: string[] = []
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) {
      if (e.name === '__tests__' || e.name === 'node_modules') continue
      out.push(...sourceFiles(join(dir, e.name), rel ? `${rel}/${e.name}` : e.name))
    } else if (e.name.endsWith('.ts') && !e.name.endsWith('.test.ts')) {
      out.push(rel ? `${rel}/${e.name}` : e.name)
    }
  }
  return out
}

/** The code of a file: line-start block comments, line comments (not a URL's //) and import statements removed. */
function codeOf(file: string): string {
  return readFileSync(join(SRC, file), 'utf8')
    .replace(/^\s*\/\*[\s\S]*?\*\//gm, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1')
    .replace(/^import\b[\s\S]*?\bfrom\s+'[^']*'/gm, '')
}

function countIn(text: string, re: RegExp): number {
  return (text.match(new RegExp(re.source, 'g')) ?? []).length
}

/** Files whose code names `name`, with the count. */
function usesOf(name: string): Record<string, number> {
  const out: Record<string, number> = {}
  for (const f of sourceFiles()) {
    if (!readFileSync(join(SRC, f), 'utf8').includes(name)) continue
    const n = countIn(codeOf(f), new RegExp(`\\b${name}\\b`))
    if (n > 0) out[f] = n
  }
  return out
}

/** The text of `function <name>(` up to its closing brace at column 0. */
function fnBody(code: string, name: string): string {
  const i = code.indexOf(`function ${name}(`)
  expect(i).toBeGreaterThanOrEqual(0)
  const end = code.indexOf('\n}\n', i)
  expect(end).toBeGreaterThan(i)
  return code.slice(i, end)
}

describe('pins: the owner merge has one trigger', () => {
  it('consumeProdMergeApproval and runProdMerge: the definition, and one use, inside the trigger the decision handler calls', () => {
    expect(usesOf('consumeProdMergeApproval')).toEqual({ 'web/owner-merge/store.ts': 1, 'web/routes/approvals.ts': 1 })
    expect(usesOf('runProdMerge')).toEqual({ 'web/owner-merge/executor.ts': 1, 'web/routes/approvals.ts': 1 })
    const code = codeOf('web/routes/approvals.ts')
    const trigger = fnBody(code, 'startProdMerge')
    expect(countIn(trigger, /\bconsumeProdMergeApproval\b/)).toBe(1)
    expect(countIn(trigger, /\brunProdMerge\b/)).toBe(1)
    // startProdMerge: its definition and one call, in handleTelegramDecision's success branch.
    expect(usesOf('startProdMerge')).toEqual({ 'web/routes/approvals.ts': 2 })
    expect(countIn(fnBody(code, 'handleTelegramDecision'), /\bstartProdMerge\(id, fromId\)/)).toBe(1)
    expect(fnBody(code, 'handleTelegramDecision')).toMatch(/if \(status === 'approved' && approval\?\.category === PROD_MERGE_CATEGORY\) startProdMerge\(id, fromId\)/)
    // The test seam is only the tests' way in.
    expect(usesOf('setProdMergeTriggerDeps')).toEqual({ 'web/routes/approvals.ts': 1 })
    expect(usesOf('prodMergeTriggerOverride')).toEqual({ 'web/routes/approvals.ts': 5 })
  })

  it('no /api/owner-merge (or prod-merge) route anywhere in src', () => {
    for (const f of sourceFiles()) {
      const plain = readFileSync(join(SRC, f), 'utf8').replace(/\\/g, '')
      expect([f, /\/api\/(?:owner|prod)[-_]?merge/i.test(plain)]).toEqual([f, false])
    }
  })

  it('the sub-agent token allowlist: unchanged length, and no way to the decision or a merge route', () => {
    // 34 entries at the branch base (d4d764b9); the owner merge adds none. Card e3099456 adds one (POST
    // /api/updates/rebase-request, the server-filed update_rebase request), which is neither a merge nor a decision route.
    // Card 7b674eec adds two (the article registry write and one change batch read, both bound to lapszabasz).
    // Card fe3ed181 B2 adds one (the article publish consume, bound to lapszabasz; not a merge or decision route).
    // Card ff8723f2 (v1.56.0) adds five, none a merge or decision route: POST /api/schedule-proposals, POST /api/voice-actions,
    // POST /api/gromzo-relay/(reply|typing), GET+POST /api/promises and PUT /api/promises/<id> (own rows only).
    // Card 2ff2428c (v1.58.0) adds two: GET /api/task-runs, and /api/messages split into the list and the one-message row.
    expect(AGENT_TOKEN_ALLOWLIST).toHaveLength(45)
    for (const e of AGENT_TOKEN_ALLOWLIST) expect(e.pattern.source).not.toMatch(/merge|telegram/i)
    const id = randomUUID()
    const noAcl = (() => ({})) as unknown as Parameters<typeof isAgentAllowed>[3]
    for (const [method, path] of [
      ['POST', '/api/owner-merge'], ['POST', '/api/owner-merge/run'], ['POST', `/api/approvals/${id}/telegram`], ['PATCH', `/api/approvals/${id}`],
    ] as const) {
      expect([method, path, isAgentAllowed(path, method, 'ezermester', noAcl)]).toEqual([method, path, false])
    }
  })

  it('no new owner gate in approvals.ts (owner-action-bridge-key.test.ts pins the same 2)', () => {
    expect(countIn(codeOf('web/routes/approvals.ts'), /\bmayActAsOwner\(/)).toBe(2)
  })
})
