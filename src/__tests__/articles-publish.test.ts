// Article publish approval (card fe3ed181, B2): the article_publish payload, the owner text, the owner-only approve
// route and the lapszabasz-only publish-consume route, over a real HTTP server, a temp git repo and an in-memory DB.
// The auth gate is not part of the harness: ctx.auth is injected the way the gate would set it (x-test-auth). The
// owner's Telegram decision is simulated with resolveApprovalFromTelegram (the only path that leaves the button trace).
//
// Network: none. A process-level guard refuses every non-loopback connect() and the live CDP ports (18800, 18899)
// BEFORE the connect, self-tested against this file's own blocked port 18996 (never 18800). The bot token is empty,
// so the owner notification of a filed request goes nowhere.
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest'
import http from 'node:http'
import net from 'node:net'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, realpathSync, rmSync, symlinkSync, unlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'

const base = realpathSync(mkdtempSync(join(tmpdir(), 'marveen-articles-publish-')))
const projectRoot = join(base, 'project')
const storeDir = join(projectRoot, 'store')
const repo = join(base, 'site')
mkdirSync(storeDir, { recursive: true })

const OWNER = '1000000001'
const STRANGER = '2000000002'
const h = vi.hoisted(() => ({
  env: {} as Record<string, string>,
  owner: { id: '1000000001' },
  log: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}))
vi.mock('../config.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../config.js')>()),
  PROJECT_ROOT: projectRoot,
  STORE_DIR: storeDir,
  MAIN_AGENT_ID: 'marveen',
  get TELEGRAM_BOT_TOKEN() { return '' },
  get ALLOWED_CHAT_ID() { return h.owner.id },
}))
vi.mock('../env.js', () => ({ readEnvFile: () => ({ ...h.env }) }))
vi.mock('../settings-store.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../settings-store.js')>()), getEffectiveSettingValue: () => '' }))
vi.mock('../web/agent-send-keys.js', () => ({ AGENT_SEND_KEY_MAX_LEN: 128, resolveAgentSendKey: () => null }))
vi.mock('../owner-chat.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-chat.js')>()
  const read = () => { throw new Error('ENOENT') } // the live access.json never decides a test
  return {
    ...real,
    resolveOwnerChatId: vi.fn((_r?: unknown, configured?: string | null) => real.resolveOwnerChatId(read, configured)),
    resolveAlertOwnerChat: vi.fn((_r?: unknown, configured?: string | null) => real.resolveAlertOwnerChat(read, configured)),
  }
})
vi.mock('../channel-provider.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../channel-provider.js')>()),
  channelStateDir: vi.fn(() => base),
  readChannelToken: vi.fn(() => null),
}))
vi.mock('../logger.js', () => {
  const l: any = { ...h.log }
  l.child = () => l
  return { logger: l }
})

const db = await import('../db.js')
const { tryHandleArticles } = await import('../web/routes/articles.js')
const { tryHandleApprovals, ownerNotificationsSettled } = await import('../web/routes/approvals.js')
const registry = await import('../web/articles/registry.js')
const pp = await import('../web/articles/publish-payload.js')
const ps = await import('../web/articles/publish-store.js')
const liveReader = await import('../web/articles/git-reader.js')
const { newCallbackNonce, nonceHash } = await import('../web/approval-callback-data.js')
const { isStrictOwnerCategory, strictOwnerBinding } = await import('../web/owner-merge/strict-owner.js')

vi.setConfig({ testTimeout: 60_000 })

// --- network guard (self-tested) ----------------------------------------------------
const BLOCKED_PORTS = new Set([18800, 18899, 18996])
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost'])
const origConnect = net.Socket.prototype.connect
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
      throw new Error(`articles-publish test guard: connect to ${t ? `${t.host}:${t.port}` : 'an unreadable target'} refused`)
    }
    return (origConnect as (...a: unknown[]) => net.Socket).apply(this, args)
  } as typeof net.Socket.prototype.connect
})
afterAll(() => { net.Socket.prototype.connect = origConnect })
describe('network guard', () => {
  it('refuses a non-loopback address and the blocked test port before any connect', () => {
    expect(() => net.connect({ host: '127.0.0.1', port: 18996 })).toThrow(/refused/)
    expect(() => net.connect({ host: '192.0.2.1', port: 443 })).toThrow(/refused/)
  })
})

// --- fixtures: a temp site repo, one branch per article ------------------------------
const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
  GIT_AUTHOR_NAME: 'Test', GIT_AUTHOR_EMAIL: 'test@example.invalid', GIT_COMMITTER_NAME: 'Test', GIT_COMMITTER_EMAIL: 'test@example.invalid',
}
function git(...args: string[]): string {
  return execFileSync('git', ['-C', repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}
function commit(files: Record<string, string>, msg: string): string {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
  if (Object.keys(files).length === 0) git('commit', '-q', '--no-gpg-sign', '--allow-empty', '-m', msg)
  else { git('add', '-A'); git('commit', '-q', '--no-gpg-sign', '-m', msg) }
  return git('rev-parse', 'HEAD')
}
const P1 = 'Első bekezdés szöveg.'
const md = (key: string, title: string, extra = '') =>
  ['---', `title: "${title}"`, 'publishDate: 2026-12-08', 'author: Fireeng Kft.', 'draft: true', 'lang: hu', `translationKey: ${key}`, '---', '', P1, extra, ''].join('\n')
const CARD = 'abcd1234-abcd-4abc-8abc-abcdef123456'

/** A new article on its own branch off main; returns the branch and the tip. */
function mkArticle(key: string, title = 'Publish teszt', card?: string): { branch: string; tip: string } {
  const branch = `content/blog-${key}`
  git('checkout', '-q', 'main')
  git('checkout', '-q', '-b', branch)
  const tip = commit({ [`src/content/blog/${key}.md`]: md(key, title) }, `${key} v1`)
  expect(registry.upsertEntry({ key, branch, hu_path: `src/content/blog/${key}.md`, ...(card ? { card } : {}) }, 'brainy').ok).toBe(true)
  git('checkout', '-q', 'main')
  return { branch, tip }
}
/** A commit on `branch` (an empty one moves the tip but not the version hash); the repo is back on main afterwards. */
function advance(branch: string, key: string, edit = false): string {
  git('checkout', '-q', branch)
  const sha = commit(edit ? { [`src/content/blog/${key}.md`]: md(key, 'Publish teszt', 'Új sor.') } : {}, 'advance')
  git('checkout', '-q', 'main')
  return sha
}
const tipOf = (branch: string) => git('rev-parse', branch)

let steppingNow = 0
/** A clock that moves 31 s on every read: the live-commit reuse window never holds across two reads. */
function setSteppingClock(): void { liveReader.__resetLiveFetchCache(() => (steppingNow += 31_000)) }

beforeAll(() => {
  db.initDatabase(':memory:')
  db.createKanbanCard({ id: CARD, title: 'cikk kártya' })
  mkdirSync(repo)
  git('init', '-q')
  git('symbolic-ref', 'HEAD', 'refs/heads/main')
  git('config', 'user.name', 'Test')
  git('config', 'user.email', 'test@example.invalid')
  // commit.gpgsign is not set here: the live-fetch allowlist (card 3bbe3588) refuses any other repo-local key; GIT_ENV already isolates the global config.
  commit({ 'README.md': 'site\n', 'src/styles/global.css': 'body { color: #111; }\n' }, 'init')
  // The live branch is read from `origin` (card 3bbe3588). Here origin is the repo itself (a local file remote, no
  // network), so origin/<live> always equals the local branch the older tests move; the clock below jumps past the
  // 30 s reuse window on every read so no test sees a cached commit. The origin tests further down use a bare repo.
  git('remote', 'add', 'origin', repo)
  ;(liveReader as any).__setLiveFetchTestPolicy?.({ allowFile: true })
  setSteppingClock()
  h.env['ARTICLES_REPO'] = repo
})

let server: http.Server
let origin = ''
beforeAll(async () => {
  server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const mode = String(req.headers['x-test-auth'] ?? 'token')
    const auth: any = mode === 'session' ? { kind: 'session', user: 'owner' }
      : mode === 'approver' ? { kind: 'approver', user: 'jovahagyo' }
        : mode.startsWith('agent:') ? { kind: 'token', agent: mode.slice(6), tokenAgent: mode.slice(6) }
          : { kind: 'token' }
    const ctx: any = { req, res, path: url.pathname, method: req.method ?? 'GET', url, auth }
    if (await tryHandleArticles(ctx)) return
    if (await tryHandleApprovals(ctx)) return
    res.writeHead(404); res.end()
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()))
  origin = `http://127.0.0.1:${(server.address() as any).port}`
})
afterAll(() => { server.close(); rmSync(base, { recursive: true, force: true }) })

const post = (p: string, body: unknown, mode = 'session') =>
  fetch(origin + p, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-test-auth': mode }, body: JSON.stringify(body) })
async function hashOf(key: string): Promise<string> {
  const r = await fetch(`${origin}/api/articles/${key}`, { headers: { 'x-test-auth': 'session' } })
  expect(r.status).toBe(200)
  return ((await r.json()) as any).hash
}
/** The owner asks for the publish approval; returns the answer. */
async function approve(key: string, mode = 'session', hash?: string): Promise<{ status: number; body: any }> {
  const r = await post(`/api/articles/${key}/approve`, { version_hash: hash ?? await hashOf(key) }, mode)
  await ownerNotificationsSettled()
  return { status: r.status, body: await r.json() }
}
async function consume(key: string, id: string, mode = 'agent:lapszabasz'): Promise<{ status: number; body: any }> {
  const r = await post(`/api/articles/${key}/publish-consume`, { approval_id: id }, mode)
  return { status: r.status, body: await r.json() }
}
let msgSeq = 500
/** The owner's (or `by`'s) Telegram press on the row. */
function press(id: string, status: 'approved' | 'rejected' = 'approved', by = OWNER, nowS?: number) {
  const a = newCallbackNonce()
  const r = newCallbackNonce()
  expect(db.setApprovalCallbackNonceHashes(id, { approved: nonceHash(a), rejected: nonceHash(r) })).toBe(true)
  const messageId = ++msgSeq
  expect(db.setApprovalTelegramMessageId(id, messageId)).toBe(true)
  return db.resolveApprovalFromTelegram({ id, status, ownerId: by, messageId, nonceHash: nonceHash(status === 'approved' ? a : r), ...(nowS !== undefined ? { nowS } : {}) })
}
/** An article filed and approved by the owner's button. */
async function approvedArticle(key: string): Promise<{ id: string; branch: string; tip: string }> {
  const a = mkArticle(key)
  const f = await approve(key)
  expect(f.status).toBe(200)
  expect(press(f.body.approval_id).ok).toBe(true)
  return { id: f.body.approval_id, ...a }
}
const rowsOf = (key: string) => db.getDb().prepare(`SELECT id FROM approvals WHERE category = 'article_publish' AND action_payload LIKE ?`).all(`%"key":"${key}"%`)
const consumedAt = (id: string) => db.getApproval(id)?.consumed_at ?? null

// --- the payload -----------------------------------------------------------------------
const GOOD = { key: 'my-post', branch: 'content/blog-my-post', commit: 'a'.repeat(40), liveCommit: 'f'.repeat(40), versionHash: 'b'.repeat(64) }

describe('article_publish payload', () => {
  it('builds the canonical text (sorted keys, compact) and its sha256, and parses it back', () => {
    const { canonical, contentHash } = pp.buildArticlePublishPayload(GOOD)
    expect(canonical).toBe(`{"branch":"${GOOD.branch}","commit":"${GOOD.commit}","key":"my-post","kind":"article_publish","live_commit":"ffffffffffffffffffffffffffffffffffffffff","v":1,"version_hash":"${GOOD.versionHash}"}`)
    expect(contentHash).toBe(createHash('sha256').update(canonical, 'utf8').digest('hex'))
    const parsed = pp.parseArticlePublishPayload(canonical)
    expect(parsed.ok && parsed.contentHash).toBe(contentHash)
    expect(parsed.ok && parsed.payload.commit).toBe(GOOD.commit)
  })

  it('binds the cms branch form too, and keeps the old canonical text byte-identical', () => {
    const o = JSON.parse(pp.buildArticlePublishPayload(GOOD).canonical) as Record<string, unknown>
    const field = (branch: string) => { const r = pp.parseArticlePublishPayload(JSON.stringify({ ...o, branch })); return r.ok ? 'ok' : r.field }
    expect(field('cms/blog/2026-12-11-cim')).toBe('ok')
    expect(field('cms/blog/X')).toBe('branch')
    expect(field('cms/blog/')).toBe('branch')
    const legacy = `{"branch":"content/blog-my-post","commit":"${'a'.repeat(40)}","key":"my-post","kind":"article_publish","live_commit":"${'f'.repeat(40)}","v":1,"version_hash":"${'b'.repeat(64)}"}`
    const parsed = pp.parseArticlePublishPayload(legacy)
    expect(parsed.ok && parsed.contentHash).toBe(createHash('sha256').update(legacy, 'utf8').digest('hex'))
    expect(pp.buildArticlePublishPayload(GOOD).canonical).toBe(legacy)
  })

  it('refuses a bad key, branch, commit, version hash, v, kind, extra or missing keys, a non-canonical form and an oversized text', () => {
    const o = JSON.parse(pp.buildArticlePublishPayload(GOOD).canonical) as Record<string, unknown>
    const field = (over: Record<string, unknown>) => { const r = pp.parseArticlePublishPayload(JSON.stringify({ ...o, ...over })); return r.ok ? 'ok' : r.field }
    expect(field({ key: 'Bad Key' })).toBe('key')
    expect(field({ key: '-x' })).toBe('key')
    expect(field({ branch: 'main' })).toBe('branch')
    expect(field({ branch: 'content/blog-UP' })).toBe('branch')
    expect(field({ commit: 'a'.repeat(39) })).toBe('commit')
    expect(field({ commit: 'A'.repeat(40) })).toBe('commit')
    expect(field({ version_hash: 'b'.repeat(63) })).toBe('version_hash')
    expect(field({ v: 2 })).toBe('v')
    expect(field({ kind: 'prod_merge' })).toBe('kind')
    expect(field({ extra: 1 })).toBe('keys')
    const { version_hash: _drop, ...missing } = o
    expect(pp.parseArticlePublishPayload(JSON.stringify(missing))).toEqual({ ok: false, field: 'keys' })
    // valid fields, but not the canonical text (reordered keys / whitespace)
    expect(pp.parseArticlePublishPayload(JSON.stringify(o, null, 1))).toEqual({ ok: false, field: 'canonical_form' })
    expect(pp.parseArticlePublishPayload(pp.buildArticlePublishPayload(GOOD).canonical + ' '.repeat(1100))).toEqual({ ok: false, field: 'size' })
    expect(pp.parseArticlePublishPayload('[]')).toEqual({ ok: false, field: 'json' })
    expect(pp.parseArticlePublishPayload('{')).toEqual({ ok: false, field: 'json' })
    expect(pp.parseArticlePublishPayload(null)).toEqual({ ok: false, field: 'action_payload' })
  })

  it('binds only the payload its content_hash approves; a rewritten payload or hash is unbound, strict-owner too', () => {
    const { canonical, contentHash } = pp.buildArticlePublishPayload(GOOD)
    const row = { category: 'article_publish', content_hash: contentHash, action_payload: canonical }
    expect(pp.articlePublishBinding(row)).toMatchObject({ bound: true })
    expect(strictOwnerBinding(row)).toEqual({ bound: true })
    const other = pp.buildArticlePublishPayload({ ...GOOD, commit: 'c'.repeat(40) }).canonical
    expect(pp.articlePublishBinding({ ...row, action_payload: other })).toEqual({ bound: false, reason: 'hash_mismatch' })
    expect(pp.articlePublishBinding({ ...row, content_hash: 'd'.repeat(64) })).toEqual({ bound: false, reason: 'hash_mismatch' })
    expect(pp.articlePublishBinding({ ...row, content_hash: null })).toEqual({ bound: false, reason: 'no_content_hash' })
    expect(pp.articlePublishBinding({ ...row, action_payload: null })).toEqual({ bound: false, reason: 'no_payload' })
    expect(pp.articlePublishBinding({ ...row, action_payload: '{"a":1}' })).toEqual({ bound: false, reason: 'bad_payload' })
    expect(pp.articlePublishBinding({ ...row, category: 'prod_merge' })).toEqual({ bound: false, reason: 'not_article_publish' })
    expect(strictOwnerBinding({ ...row, action_payload: other })).toMatchObject({ bound: false })
    expect(isStrictOwnerCategory('article_publish')).toBe(true)
    expect(db.TELEGRAM_BUTTON_CATEGORIES).toContain('article_publish')
  })
})

describe('owner text', () => {
  const p = { key: 'my-post', branch: 'content/blog-my-post', commit: 'abcdef0123456789'.repeat(2) + 'abcdef01' }
  const tail = '(my-post), ág content/blog-my-post @ abcdef0'

  it('turns control characters, line and paragraph separators into spaces and ends with the key, branch and 7-hex commit', () => {
    const ch = (...c: number[]) => String.fromCharCode(...c)
    const text = pp.articlePublishDescription(`Első${ch(10)}${ch(13, 10)}sor${ch(0x2028)}Második${ch(0x2029)}${ch(7)}Harmadik${ch(0x85)}vége`, p)
    expect(text).toBe(`Cikk élesítése: Első sor Második Harmadik vége ${tail}`)
    const odd = Array.from(text).filter((c) => { const n = c.codePointAt(0)!; return n < 0x20 || (n >= 0x7f && n <= 0x9f) || n === 0x2028 || n === 0x2029 })
    expect(odd).toEqual([])
    expect(pp.articlePublishDescriptionTail(p)).toBe(tail)
  })

  it('caps the title at 120 characters and falls back to the key when nothing printable is left', () => {
    expect(pp.articlePublishDescription('x'.repeat(300), p)).toBe(`Cikk élesítése: ${'x'.repeat(120)} ${tail}`)
    expect(pp.articlePublishDescription(`${String.fromCharCode(10, 0x2028)}`, p)).toBe(`Cikk élesítése: my-post ${tail}`)
  })
})

// --- the approve route -------------------------------------------------------------------
describe('POST /api/articles/:key/approve', () => {
  it('refuses the shared token, an approver and every agent token (lapszabasz included) before anything is filed', async () => {
    mkArticle('ap-guard')
    const hash = await hashOf('ap-guard')
    for (const mode of ['token', 'approver', 'agent:lapszabasz', 'agent:iroda']) {
      const r = await post('/api/articles/ap-guard/approve', { version_hash: hash }, mode)
      expect([r.status, ((await r.json()) as any).code], mode).toEqual([403, 'owner_session_required'])
    }
    expect(rowsOf('ap-guard')).toEqual([])
  })

  it('refuses a stale client hash, a malformed one, unknown fields and an unknown key', async () => {
    mkArticle('ap-stale')
    expect(await approve('ap-stale', 'session', 'f'.repeat(64))).toEqual({ status: 409, body: { error: 'stale_version' } })
    expect((await approve('ap-stale', 'session', 'nothex')).status).toBe(400)
    const extra = await post('/api/articles/ap-stale/approve', { version_hash: await hashOf('ap-stale'), commit: 'a'.repeat(40) })
    expect([extra.status, ((await extra.json()) as any).error]).toEqual([400, 'unknown_field'])
    expect((await approve('no-such-article', 'session', 'f'.repeat(64))).status).toBe(404)
    expect(rowsOf('ap-stale')).toEqual([])
  })

  it('refuses while a change batch is open', async () => {
    mkArticle('ap-open', 'Publish teszt', CARD)
    const a: any = await (await fetch(`${origin}/api/articles/ap-open`, { headers: { 'x-test-auth': 'session' } })).json()
    const anchor = a.hu.blocks.find((b: any) => b.md.includes(P1)).id
    const r = await post('/api/articles/ap-open/changes', { version_hash: a.hash, items: [{ lang: 'hu', anchor, kind: 'megjegyzes', text: 'x' }] })
    expect(r.ok).toBe(true)
    expect(await approve('ap-open')).toEqual({ status: 409, body: { error: 'open_changes' } })
    expect(rowsOf('ap-open')).toEqual([])
  })

  it('files ONE bound, server-filed row for lapszabasz; a second request for the same version is already_pending with the id', async () => {
    const { branch, tip } = mkArticle('ap-ok', 'Egy cím')
    const first = await approve('ap-ok')
    expect(first.status).toBe(200)
    const id: string = first.body.approval_id
    const row = db.getApproval(id)!
    const hash = await hashOf('ap-ok')
    const built = pp.buildArticlePublishPayload({ key: 'ap-ok', branch, commit: tip, liveCommit: git('rev-parse', 'main'), versionHash: hash })
    expect([row.agent_id, row.category, row.status]).toEqual(['lapszabasz', 'article_publish', 'pending'])
    expect([row.action_payload, row.content_hash]).toEqual([built.canonical, built.contentHash])
    expect(row.action_description).toBe(pp.articlePublishDescription('Egy cím', { key: 'ap-ok', branch, commit: tip }))
    expect(db.isServerFiledApproval(id)).toBe(true)
    expect(Math.abs((row.timeout_at as number) - (Math.floor(Date.now() / 1000) + pp.ARTICLE_PUBLISH_TIMEOUT_S))).toBeLessThan(10)
    expect(await approve('ap-ok')).toEqual({ status: 409, body: { error: 'already_pending', approval_id: id } })
    expect(rowsOf('ap-ok')).toHaveLength(1)
    // once the owner pressed, the same version is already approved, not fileable again
    expect(press(id).ok).toBe(true)
    expect(await approve('ap-ok')).toEqual({ status: 409, body: { error: 'already_approved', approval_id: id } })
    expect(rowsOf('ap-ok')).toHaveLength(1)
  })

  it('a request filed for an older tip with the same bytes does not block a new one for the new tip', async () => {
    const { branch } = mkArticle('ap-newtip')
    const first = await approve('ap-newtip')
    expect(first.status).toBe(200)
    const tip2 = advance(branch, 'ap-newtip') // empty commit: new tip, same version hash
    const second = await approve('ap-newtip')
    expect(second.status).toBe(200)
    expect(second.body.approval_id).not.toBe(first.body.approval_id)
    expect(pp.parseArticlePublishPayload(db.getApproval(second.body.approval_id)!.action_payload)).toMatchObject({ ok: true, payload: { commit: tip2 } })
    expect(rowsOf('ap-newtip')).toHaveLength(2)
  })

  it('a pending row whose payload was rewritten is rejected by the owner press (payload_mismatch), never approved', async () => {
    mkArticle('ap-tamper')
    const f = await approve('ap-tamper')
    const evil = pp.buildArticlePublishPayload({ ...GOOD, key: 'ap-tamper' }).canonical
    db.getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?').run(evil, f.body.approval_id)
    const r = press(f.body.approval_id)
    expect([r.ok, r.reason]).toEqual([false, 'payload_mismatch'])
    expect(db.getApproval(f.body.approval_id)?.status).toBe('rejected')
  })
})

// --- the publish-consume route ---------------------------------------------------------------
describe('POST /api/articles/:key/publish-consume', () => {
  it('spends an approved row once and answers the branch, the commit and the version hash; the second call is already_consumed', async () => {
    const { id, branch, tip } = await approvedArticle('pc-ok')
    const r = await consume('pc-ok', id)
    expect(r).toEqual({ status: 200, body: { ok: true, branch, commit: tip, version_hash: await hashOf('pc-ok') } })
    const row = db.getApproval(id)!
    expect([row.consumed_by, row.consumed_ref]).toEqual(['lapszabasz', tip])
    expect(row.consumed_at).not.toBeNull()
    expect(await consume('pc-ok', id)).toEqual({ status: 409, body: { error: 'already_consumed' } })
    expect(ps.publishStateFor('pc-ok', { commit: tip })).toEqual({ state: 'consumed', approval_id: id })
    // a consumed version cannot be filed again
    expect(await approve('pc-ok')).toMatchObject({ status: 409, body: { error: 'already_approved' } })
  })

  it('refuses every caller but lapszabasz (shared token, owner session, another agent) and leaves the row unconsumed', async () => {
    const { id } = await approvedArticle('pc-caller')
    for (const mode of ['token', 'session', 'approver', 'agent:iroda', 'agent:fejleszto']) {
      expect(await consume('pc-caller', id, mode), mode).toEqual({ status: 403, body: { error: 'signer_not_allowed' } })
    }
    expect(consumedAt(id)).toBeNull()
  })

  it('refuses a pending row, a button press by someone else, an expired press and an unresolved owner, without consuming', async () => {
    mkArticle('pc-pend')
    const pend = await approve('pc-pend')
    expect(await consume('pc-pend', pend.body.approval_id)).toEqual({ status: 409, body: { error: 'not_approved' } })

    mkArticle('pc-str')
    const str = await approve('pc-str')
    expect(press(str.body.approval_id, 'approved', STRANGER).ok).toBe(true)
    expect(await consume('pc-str', str.body.approval_id)).toEqual({ status: 409, body: { error: 'not_owner_verified' } })

    mkArticle('pc-exp')
    const exp = await approve('pc-exp')
    expect(press(exp.body.approval_id, 'approved', OWNER, Math.floor(Date.now() / 1000) - pp.ARTICLE_PUBLISH_CONSUME_WINDOW_S - 60).ok).toBe(true)
    expect(await consume('pc-exp', exp.body.approval_id)).toEqual({ status: 409, body: { error: 'expired' } })

    const { id } = await approvedArticle('pc-own')
    h.owner.id = ''
    try { expect(await consume('pc-own', id)).toEqual({ status: 503, body: { error: 'owner_unresolved' } }) } finally { h.owner.id = OWNER }
    for (const x of [pend.body.approval_id, str.body.approval_id, exp.body.approval_id, id]) expect(consumedAt(x)).toBeNull()
    expect((await post('/api/articles/pc-own/publish-consume', { approval_id: 'nope' }, 'agent:lapszabasz')).status).toBe(400)
  })

  it('refuses an approval of another article (key_mismatch) and a rewritten payload (unbound), without consuming', async () => {
    const a = await approvedArticle('pc-keya')
    mkArticle('pc-keyb')
    expect(await consume('pc-keyb', a.id)).toEqual({ status: 409, body: { error: 'key_mismatch' } })
    const t = await approvedArticle('pc-unb')
    db.getDb().prepare('UPDATE approvals SET action_payload = ? WHERE id = ?').run(pp.buildArticlePublishPayload({ ...GOOD, key: 'pc-unb' }).canonical, t.id)
    expect(await consume('pc-unb', t.id)).toEqual({ status: 409, body: { error: 'unbound' } })
    expect([consumedAt(a.id), consumedAt(t.id)]).toEqual([null, null])
  })

  it('refuses when the branch tip moved after the approval and does NOT consume; once the tip is back a later call succeeds', async () => {
    const { id, branch, tip } = await approvedArticle('pc-moved')
    advance(branch, 'pc-moved')
    expect(tipOf(branch)).not.toBe(tip)
    expect(await consume('pc-moved', id)).toEqual({ status: 409, body: { error: 'moved' } })
    expect(consumedAt(id)).toBeNull()
    expect(db.getDb().prepare(`SELECT reason FROM approval_events WHERE approval_id = ? AND event = 'consume_refused'`).all(id)).toEqual([{ reason: 'moved' }])
    git('update-ref', `refs/heads/${branch}`, tip)
    expect(tipOf(branch)).toBe(tip)
    expect((await consume('pc-moved', id)).status).toBe(200)
    expect(consumedAt(id)).not.toBeNull()
  })

  it('refuses a content edit as well (new tip and new version hash), and the old approval stays unconsumed', async () => {
    const { id, branch } = await approvedArticle('pc-edit')
    advance(branch, 'pc-edit', true)
    expect(await consume('pc-edit', id)).toEqual({ status: 409, body: { error: 'moved' } })
    expect(consumedAt(id)).toBeNull()
  })

  it('store: a version hash that differs from the approved one on the same tip is hash_mismatch, not consumed; the right one then passes', async () => {
    const { id, branch, tip } = await approvedArticle('pc-hash')
    const current = { branch, commit: tip, versionHash: await hashOf('pc-hash'), liveVerified: git('rev-parse', 'main') }
    const wrong = ps.consumeArticlePublishApproval({ id, key: 'pc-hash', ownerId: OWNER, consumer: 'lapszabasz', current: { ...current, versionHash: 'e'.repeat(64) } })
    expect(wrong).toMatchObject({ ok: false, reason: 'hash_mismatch' })
    expect(consumedAt(id)).toBeNull()
    expect(ps.consumeArticlePublishApproval({ id, key: 'pc-hash', ownerId: OWNER, consumer: 'lapszabasz', current })).toMatchObject({ ok: true })
    expect(consumedAt(id)).not.toBeNull()
  })
})

// --- the approval binds a commit: only the article's own files may differ from the live branch -------
/** An article branch off main holding exactly `files` (the md is added by the caller); registered, repo back on main. */
function mkScoped(key: string, files: Record<string, string>): { branch: string; tip: string } {
  const branch = `content/blog-${key}`
  git('checkout', '-q', 'main')
  git('checkout', '-q', '-b', branch)
  const tip = commit(files, `${key} v1`)
  expect(registry.upsertEntry({ key, branch, hu_path: `src/content/blog/${key}.md` }, 'brainy').ok).toBe(true)
  git('checkout', '-q', 'main')
  return { branch, tip }
}
const mdPath = (key: string) => `src/content/blog/${key}.md`

describe('publish scope: files outside the article', () => {
  it('(a) a branch that changes only the md and its image is approved and consumed', async () => {
    const key = 'sc-ok'
    mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt', '![ábra](/img/sc-ok.png)'), 'public/img/sc-ok.png': 'PNGDATA' })
    const f = await approve(key)
    expect(f.status).toBe(200)
    expect(press(f.body.approval_id).ok).toBe(true)
    expect((await consume(key, f.body.approval_id)).status).toBe(200)
    expect(consumedAt(f.body.approval_id)).not.toBeNull()
  })

  it('(b) a branch that also changes a layout file is refused at approve with foreign_files and the path listed; nothing is filed', async () => {
    const key = 'sc-foreign'
    mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt'), 'src/layouts/Layout.astro': '<slot />\n' })
    const f = await approve(key)
    expect(f.status).toBe(409)
    expect(f.body).toEqual({ error: 'foreign_files', files: ['src/layouts/Layout.astro'] })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('the foreign_files list is capped at 20 paths', async () => {
    const key = 'sc-many'
    const files: Record<string, string> = { [mdPath(key)]: md(key, 'Publish teszt') }
    for (let i = 0; i < 25; i++) files[`config/extra-${String(i).padStart(2, '0')}.json`] = '{}\n'
    mkScoped(key, files)
    const f = await approve(key)
    expect(f.status).toBe(409)
    expect(f.body.error).toBe('foreign_files')
    expect(f.body.files).toHaveLength(20)
    expect(f.body.files.every((p: string) => p.startsWith('config/extra-'))).toBe(true)
  })

  it('(c) a foreign file added AFTER the approval is refused at consume with foreign_files and the row stays unconsumed', async () => {
    const { id, branch, tip } = await approvedArticle('sc-late')
    git('checkout', '-q', branch)
    commit({ 'astro.config.mjs': 'export default {}\n' }, 'sneak')
    git('checkout', '-q', 'main')
    expect(await consume('sc-late', id)).toEqual({ status: 409, body: { error: 'foreign_files', files: ['astro.config.mjs'] } })
    expect(consumedAt(id)).toBeNull()
    // The row is still good for the approved tip once the foreign commit is gone.
    git('update-ref', `refs/heads/${branch}`, tip)
    expect((await consume('sc-late', id)).status).toBe(200)
  })

  it('(d) a missing or unsafe live branch is live_branch_missing at approve and at consume (not consumed)', async () => {
    const { id } = await approvedArticle('sc-live')
    const key = 'sc-live2'
    mkArticle(key)
    try {
      for (const bad of ['no-such-live-branch', '-live']) {
        h.env['ARTICLES_LIVE_BRANCH'] = bad
        expect(await approve(key)).toMatchObject({ status: 409, body: { error: 'live_branch_missing' } })
        expect(await consume('sc-live', id)).toEqual({ status: 409, body: { error: 'live_branch_missing' } })
        expect(consumedAt(id)).toBeNull()
      }
      // The live branch is configurable: a real, safe name works.
      git('branch', 'live-alt', 'main')
      h.env['ARTICLES_LIVE_BRANCH'] = 'live-alt'
      expect((await consume('sc-live', id)).status).toBe(200)
    } finally {
      delete h.env['ARTICLES_LIVE_BRANCH']
    }
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('(e) the diff function refuses a non-40-hex argument before any git is spawned', async () => {
    const reader = await import('../web/articles/git-reader.js')
    const ok = 'a'.repeat(40)
    // A repo path that does not exist: a spawned git would fail with git_failed, never bad_commit.
    const nowhere = join(base, 'no-such-repo')
    for (const bad of ['', 'main', 'A'.repeat(40), 'a'.repeat(39), 'a'.repeat(41), '--output=/x', `${ok}\n`, ok + ' ' + ok]) {
      await expect(reader.mergeChangedFiles(nowhere, bad, ok)).rejects.toMatchObject({ code: 'bad_commit' })
      await expect(reader.mergeChangedFiles(nowhere, ok, bad)).rejects.toMatchObject({ code: 'bad_commit' })
    }
    await expect(reader.mergeChangedFiles(nowhere, ok, ok)).rejects.toMatchObject({ code: 'git_failed' })
  })

  it('the diff function lists the changed paths with status and mode (NUL separated, spaces and non-ASCII intact) and nothing for an identical tip', async () => {
    const reader = await import('../web/articles/git-reader.js')
    const key = 'sc-diff'
    const { tip } = mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt'), 'a b/ü.txt': 'x\n' })
    const main = git('rev-parse', 'main')
    const byPath = (a: { path: string }, b: { path: string }) => (a.path < b.path ? -1 : 1)
    const r = await reader.mergeChangedFiles(repo, main, tip)
    expect(r).toMatchObject({ kind: 'merged', drift: [] })
    expect([...(r.kind === 'merged' ? r.files : [])].sort(byPath)).toEqual([
      { path: 'a b/ü.txt', status: 'A', newMode: '100644' },
      { path: mdPath(key), status: 'A', newMode: '100644' },
    ].sort(byPath))
    expect(await reader.mergeChangedFiles(repo, main, main)).toEqual({ kind: 'merged', files: [], drift: [] })
  })

  it('the diff function reports a modification (M), a deletion (D, mode 000000), a symlink (120000) and a submodule entry (160000)', async () => {
    const reader = await import('../web/articles/git-reader.js')
    const branch = 'content/blog-sc-modes'
    git('checkout', '-q', 'main')
    git('checkout', '-q', '-b', branch)
    try {
      commit({ 'README.md': 'site changed\n' }, 'modify')
      git('rm', '-q', 'src/styles/global.css')
      mkdirSync(join(repo, 'public/img'), { recursive: true })
      symlinkSync('../../README.md', join(repo, 'public/img/link.png'))
      git('add', '-A')
      git('update-index', '--add', '--cacheinfo', `160000,${'a'.repeat(40)},vendor/sub`)
      git('commit', '-q', '--no-gpg-sign', '-m', 'modes')
    } finally {
      git('checkout', '-q', 'main')
    }
    const r = await reader.mergeChangedFiles(repo, git('rev-parse', 'main'), git('rev-parse', branch))
    const got = r.kind === 'merged' ? r.files : []
    const byPath = new Map(got.map((f) => [f.path, f]))
    expect(got).toHaveLength(4)
    expect(byPath.get('README.md')).toEqual({ path: 'README.md', status: 'M', newMode: '100644' })
    expect(byPath.get('src/styles/global.css')).toEqual({ path: 'src/styles/global.css', status: 'D', newMode: '000000' })
    expect(byPath.get('public/img/link.png')).toEqual({ path: 'public/img/link.png', status: 'A', newMode: '120000' })
    expect(byPath.get('vendor/sub')).toEqual({ path: 'vendor/sub', status: 'A', newMode: '160000' })
  })
})

// --- BE3/BE4: an image reference may not smuggle a non-image path or an unread image under the approval -----
describe('publish scope: the real merge result and the bound live commit (card 2367c89e)', () => {
  const liveSha = () => git('rev-parse', 'main')

  it('R1: a criss-cross history whose single-base diff hides a live-file revert is refused with foreign_files', async () => {
    const key = 'mt-cc'
    const branch = `content/blog-${key}`
    const start = liveSha()
    try {
      git('checkout', '-q', 'main')
      commit({ 'cc-g.txt': 'a\n' }, 'cc base')
      git('checkout', '-q', '-b', branch)
      const y1 = commit({ 'cc-y.txt': 'y\n' }, 'Y1')
      git('checkout', '-q', 'main')
      const x1 = commit({ 'cc-g.txt': 'c\n' }, 'X1')
      git('merge', '-q', '--no-ff', '--no-edit', '--no-gpg-sign', y1)
      git('checkout', '-q', branch)
      git('merge', '-q', '--no-ff', '--no-edit', '--no-gpg-sign', x1)
      commit({ 'cc-g.txt': 'a\n', [mdPath(key)]: md(key, 'Publish teszt') }, 'T2')
      git('checkout', '-q', 'main')
      expect(registry.upsertEntry({ key, branch, hu_path: mdPath(key) }, 'brainy').ok).toBe(true)
      // The single-base view: two merge bases, and diffing the tip against one of them (Y1, where cc-g.txt is still `a`)
      // hides the revert. Which one `live...tip` picks depends on commit timestamps, so the test pins the existence of
      // the hiding base, not git's choice; the gate must refuse either way.
      const bases = git('merge-base', '--all', 'main', branch).split('\n')
      expect(bases).toHaveLength(2)
      expect(bases).toContain(y1)
      expect(git('diff', '--name-only', y1, branch)).not.toContain('cc-g.txt')
      const f = await approve(key)
      expect(f).toEqual({ status: 409, body: { error: 'foreign_files', files: ['cc-g.txt'] } })
      expect(rowsOf(key)).toHaveLength(0)
    } finally {
      git('checkout', '-q', 'main')
      git('update-ref', 'refs/heads/main', start)
      git('reset', '-q', '--hard', 'main')
    }
  })

  it('R4: a new image whose path appeared on the live branch after the fork is merge_conflict; nothing is filed', async () => {
    const key = 'mt-late'
    const start = liveSha()
    try {
      mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt', '![ábra](/img/mt-late.png)'), 'public/img/mt-late.png': 'TIPPNG' })
      commit({ 'public/img/mt-late.png': 'LIVEPNG' }, 'late live image')
      expect(await approve(key)).toEqual({ status: 409, body: { error: 'merge_conflict' } })
      expect(rowsOf(key)).toHaveLength(0)
    } finally {
      git('update-ref', 'refs/heads/main', start)
      git('reset', '-q', '--hard', 'main')
    }
  })

  it('merge_differs: the HU markdown edited on both sides merges cleanly, but the merged bytes are not the tip bytes', async () => {
    const key = 'mt-drift'
    const branch = `content/blog-${key}`
    const start = liveSha()
    const body = (first: string, last: string) => md(key, 'Publish teszt', [first, 'B.', 'C.', 'D.', 'E.', 'F.', 'G.', last].join('\n\n'))
    try {
      commit({ [mdPath(key)]: body('A.', 'H.') }, 'published')
      git('checkout', '-q', '-b', branch)
      commit({ [mdPath(key)]: body('A.', 'H tip.') }, 'tip edit')
      git('checkout', '-q', 'main')
      commit({ [mdPath(key)]: body('A live.', 'H.') }, 'live edit')
      expect(registry.upsertEntry({ key, branch, hu_path: mdPath(key) }, 'brainy').ok).toBe(true)
      expect(await approve(key)).toEqual({ status: 409, body: { error: 'merge_differs', files: [mdPath(key)] } })
      expect(rowsOf(key)).toHaveLength(0)
    } finally {
      git('update-ref', 'refs/heads/main', start)
      git('reset', '-q', '--hard', 'main')
    }
  })

  it('R5: a live symlink image turned into a plain file (T, 100644) is overwrites_shared_image', async () => {
    const key = 'mt-type'
    const start = liveSha()
    try {
      mkdirSync(join(repo, 'public/img'), { recursive: true })
      symlinkSync('../../README.md', join(repo, 'public/img/mt-type.png'))
      git('add', '-A')
      git('commit', '-q', '--no-gpg-sign', '-m', 'live symlink image')
      git('checkout', '-q', '-b', `content/blog-${key}`)
      unlinkSync(join(repo, 'public/img/mt-type.png'))
      commit({ 'public/img/mt-type.png': 'PNGDATA', [mdPath(key)]: md(key, 'Publish teszt', '![ábra](/img/mt-type.png)') }, 'plain file')
      git('checkout', '-q', 'main')
      expect(registry.upsertEntry({ key, branch: `content/blog-${key}`, hu_path: mdPath(key) }, 'brainy').ok).toBe(true)
      expect(await approve(key)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['public/img/mt-type.png'] } })
    } finally {
      git('checkout', '-q', 'main')
      git('update-ref', 'refs/heads/main', start)
      git('reset', '-q', '--hard', 'main')
    }
  })

  it('R5: an EN markdown that is unchanged yet unreadable (over 512 KB) is still en_unbound', async () => {
    const key = 'mt-enbig'
    const start = liveSha()
    try {
      commit({ [enPathOf(key)]: md(key, 'EN', 'x'.repeat(600 * 1024)) }, 'live big EN')
      mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt') })
      expect(registry.upsertEntry({ key, en_path: enPathOf(key) }, 'brainy').ok).toBe(true)
      expect(await approve(key)).toEqual({ status: 409, body: { error: 'en_unbound', path: enPathOf(key) } })
    } finally {
      git('update-ref', 'refs/heads/main', start)
      git('reset', '-q', '--hard', 'main')
    }
  })

  it('R2: an entry naming another entry\'s HU or EN path is path_taken; an existing clash in the file is refused at approve', async () => {
    expect(registry.upsertEntry({ key: 'mt-pa', branch: 'content/blog-mt-pa', hu_path: mdPath('mt-pa'), en_path: enPathOf('mt-pa') }, 'brainy').ok).toBe(true)
    expect(registry.upsertEntry({ key: 'mt-pb', branch: 'content/blog-mt-pb', hu_path: mdPath('mt-pa') }, 'brainy')).toEqual({ ok: false, error: 'path_taken' })
    expect(registry.upsertEntry({ key: 'mt-pb', branch: 'content/blog-mt-pb', hu_path: mdPath('mt-pb'), en_path: enPathOf('mt-pa') }, 'brainy')).toEqual({ ok: false, error: 'path_taken' })
    expect(registry.upsertEntry({ key: 'mt-pa', branch: 'content/blog-mt-pa', hu_path: mdPath('mt-pa'), en_path: enPathOf('mt-pa') }, 'brainy').ok).toBe(true)
    const key = 'mt-pc'
    mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt') })
    const { STORE_DIR } = await import('../config.js')
    const file = join(STORE_DIR, 'article-registry.json')
    const saved = readFileSync(file, 'utf8')
    try {
      const doc = JSON.parse(saved) as { entries: Array<Record<string, unknown>> }
      const mine = doc.entries.find((e) => e['key'] === key)!
      doc.entries.push({ ...mine, key: 'mt-pd', branch: 'content/blog-mt-pd' })
      writeFileSync(file, JSON.stringify(doc))
      expect(await approve(key)).toEqual({ status: 409, body: { error: 'path_taken', key: 'mt-pd' } })
      expect(rowsOf(key)).toHaveLength(0)
    } finally {
      writeFileSync(file, saved)
    }
  })

  it('live SHA (3bbe3588): the live branch moved back after the approval is live_moved and not consumed; moved forward it passes', async () => {
    const key = 'mt-live'
    const start = liveSha()
    const { branch, tip } = mkArticle(key)
    const l1 = commit({ 'mt-live-1.txt': '1\n' }, 'live 1')
    const f = await approve(key)
    expect(f.status).toBe(200)
    expect(JSON.parse(db.getApproval(f.body.approval_id)!.action_payload!).live_commit).toBe(l1)
    expect(press(f.body.approval_id).ok).toBe(true)
    git('update-ref', 'refs/heads/main', start)
    git('reset', '-q', '--hard', 'main')
    expect(await consume(key, f.body.approval_id)).toEqual({ status: 409, body: { error: 'live_moved' } })
    expect(consumedAt(f.body.approval_id)).toBeNull()
    // The store refuses a missing or foreign proof as well.
    const current = { branch, commit: tip, versionHash: await hashOf(key) }
    expect(ps.consumeArticlePublishApproval({ id: f.body.approval_id, key, ownerId: OWNER, consumer: 'lapszabasz', current: { ...current, liveVerified: null } })).toMatchObject({ ok: false, reason: 'live_moved' })
    expect(ps.consumeArticlePublishApproval({ id: f.body.approval_id, key, ownerId: OWNER, consumer: 'lapszabasz', current: { ...current, liveVerified: start } })).toMatchObject({ ok: false, reason: 'live_moved' })
    git('update-ref', 'refs/heads/main', l1)
    git('reset', '-q', '--hard', 'main')
    commit({ 'mt-live-2.txt': '2\n' }, 'live 2')
    expect((await consume(key, f.body.approval_id)).status).toBe(200)
    expect(consumedAt(f.body.approval_id)).not.toBeNull()
  })

  it('MINOR-5: an approved live commit whose object is gone (force-push, gc) is live_moved, never a pass on a git error', async () => {
    const key = 'mt-gone'
    const start = liveSha()
    mkArticle(key)
    const l1 = commit({ 'mt-gone-1.txt': '1\n' }, 'live gone')
    const f = await approve(key)
    expect(f.status).toBe(200)
    expect(press(f.body.approval_id).ok).toBe(true)
    git('update-ref', 'refs/heads/main', start)
    // origin is this repo (card 3bbe3588): its tracking ref moves back with the force-push, so no ref keeps l1.
    git('update-ref', 'refs/remotes/origin/main', start)
    git('reset', '-q', '--hard', 'main')
    // The loose commit object disappears: merge-base --is-ancestor now fails (exit 128), it does not answer "no".
    rmSync(join(repo, '.git', 'objects', l1.slice(0, 2), l1.slice(2)))
    expect(() => git('cat-file', '-e', l1)).toThrow()
    expect(await consume(key, f.body.approval_id)).toEqual({ status: 409, body: { error: 'live_moved' } })
    expect(consumedAt(f.body.approval_id)).toBeNull()
  })

  describe('MINOR-3: the measured merge is git\'s plain merge (no drivers, no attributes)', () => {
    // A small repo of its own: f.txt is `b` on main and `c` on the tip, a conflict for a plain merge.
    function mini(): { dir: string; live: string; tip: string; g: (...a: string[]) => string } {
      const dir = mkdtempSync(join(base, 'mini-'))
      const g = (...a: string[]) => execFileSync('git', ['-C', dir, ...a], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
      g('init', '-q', '-b', 'main')
      writeFileSync(join(dir, 'f.txt'), 'a\n'); g('add', '-A'); g('commit', '-q', '--no-gpg-sign', '-m', 'base')
      g('checkout', '-q', '-b', 'tip')
      writeFileSync(join(dir, 'f.txt'), 'c\n'); g('commit', '-q', '--no-gpg-sign', '-am', 'tip')
      g('checkout', '-q', 'main')
      writeFileSync(join(dir, 'f.txt'), 'b\n'); g('commit', '-q', '--no-gpg-sign', '-am', 'live')
      return { dir, live: g('rev-parse', 'main'), tip: g('rev-parse', 'tip'), g }
    }
    const appendConfig = (dir: string, text: string) => writeFileSync(join(dir, '.git', 'config'), readFileSync(join(dir, '.git', 'config'), 'utf8') + text)

    it('a work-tree .gitattributes with merge=union does not turn the conflict into a clean merge', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      writeFileSync(join(m.dir, '.gitattributes'), '* merge=union\n')
      expect(await reader.mergeChangedFiles(m.dir, m.live, m.tip)).toEqual({ kind: 'conflict' })
    })

    it('a repo core.attributesFile with merge=union is overridden: still a conflict', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      const attrs = join(m.dir, '..', `attrs-${Date.now()}`)
      writeFileSync(attrs, '* merge=union\n')
      appendConfig(m.dir, `[core]\n\tattributesFile = ${attrs}\n`)
      expect(await reader.mergeChangedFiles(m.dir, m.live, m.tip)).toEqual({ kind: 'conflict' })
    })

    it('a merge driver or merge.default in the repo config is refused (unsafe_repo), never measured', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const a = mini()
      appendConfig(a.dir, '[merge "keep"]\n\tdriver = true\n')
      await expect(reader.mergeChangedFiles(a.dir, a.live, a.tip)).rejects.toMatchObject({ code: 'unsafe_repo' })
      const b = mini()
      appendConfig(b.dir, '[merge]\n\tdefault = union\n')
      await expect(reader.mergeChangedFiles(b.dir, b.live, b.tip)).rejects.toMatchObject({ code: 'unsafe_repo' })
    })

    it('a non-empty .git/info/attributes is refused (unsafe_repo); an empty one is fine', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      mkdirSync(join(m.dir, '.git', 'info'), { recursive: true })
      writeFileSync(join(m.dir, '.git', 'info', 'attributes'), '')
      expect(await reader.mergeChangedFiles(m.dir, m.live, m.tip)).toEqual({ kind: 'conflict' })
      writeFileSync(join(m.dir, '.git', 'info', 'attributes'), '* merge=union\n')
      await expect(reader.mergeChangedFiles(m.dir, m.live, m.tip)).rejects.toMatchObject({ code: 'unsafe_repo' })
    })
    it('F3: an empty-named merge driver ([merge ""], key merge..driver) is refused as well', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      appendConfig(m.dir, '[merge ""]\n\tdriver = true\n')
      await expect(reader.mergeChangedFiles(m.dir, m.live, m.tip)).rejects.toMatchObject({ code: 'unsafe_repo' })
    })

    it('F1/F2: a global "keep" driver with merge.default (via HOME or GIT_CONFIG_GLOBAL) never reaches the merge: still a conflict', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      const home = mkdtempSync(join(base, 'home-'))
      const keep = '[merge "keep"]\n\tdriver = true\n[merge]\n\tdefault = keep\n'
      writeFileSync(join(home, '.gitconfig'), keep)
      const saved = { HOME: process.env['HOME'], XDG: process.env['XDG_CONFIG_HOME'], GLOBAL: process.env['GIT_CONFIG_GLOBAL'], DIR: process.env['GIT_DIR'] }
      // Sanity: plain git with this HOME really merges cleanly (the driver keeps the live side).
      const plain = execFileSync('git', ['-C', m.dir, 'merge-tree', '--write-tree', m.live, m.tip], { env: { ...GIT_ENV, HOME: home, XDG_CONFIG_HOME: home, GIT_CONFIG_GLOBAL: join(home, '.gitconfig') }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
      expect(plain.trim()).toMatch(/^[0-9a-f]{40}$/)
      try {
        process.env['HOME'] = home
        process.env['XDG_CONFIG_HOME'] = home
        expect(await reader.mergeChangedFiles(m.dir, m.live, m.tip)).toEqual({ kind: 'conflict' })
        // GIT_CONFIG_GLOBAL is overridden by the isolated env anyway, so this step pins the isolation, not the GIT_*
        // filter; the filter itself is pinned by the GIT_DIR here and by the GIT_CONFIG test below (D1).
        process.env['GIT_CONFIG_GLOBAL'] = join(home, '.gitconfig')
        process.env['GIT_DIR'] = join(home, 'no-such-git-dir')
        expect(await reader.mergeChangedFiles(m.dir, m.live, m.tip)).toEqual({ kind: 'conflict' })
      } finally {
        for (const [k, v] of [['HOME', saved.HOME], ['XDG_CONFIG_HOME', saved.XDG], ['GIT_CONFIG_GLOBAL', saved.GLOBAL], ['GIT_DIR', saved.DIR]] as const) {
          if (v === undefined) delete process.env[k]
          else process.env[k] = v
        }
      }
    })

    it('D1: an inherited GIT_CONFIG=/dev/null cannot blind the driver check: a repo keep driver is still unsafe_repo', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      appendConfig(m.dir, '[merge "keep"]\n\tdriver = true\n[merge]\n\tdefault = keep\n')
      const saved = process.env['GIT_CONFIG']
      try {
        process.env['GIT_CONFIG'] = '/dev/null'
        await expect(reader.mergeChangedFiles(m.dir, m.live, m.tip)).rejects.toMatchObject({ code: 'unsafe_repo' })
      } finally {
        if (saved === undefined) delete process.env['GIT_CONFIG']
        else process.env['GIT_CONFIG'] = saved
      }
    })

    it('F4: a refs/replace entry for the tip is ignored: the real tip is measured (still a conflict)', async () => {
      const reader = await import('../web/articles/git-reader.js')
      const m = mini()
      m.g('checkout', '-q', '-b', 'decoy', 'main~1')
      writeFileSync(join(m.dir, 'g.txt'), 'g\n'); m.g('add', '-A'); m.g('commit', '-q', '--no-gpg-sign', '-m', 'decoy')
      const decoy = m.g('rev-parse', 'decoy')
      m.g('checkout', '-q', 'main')
      m.g('replace', m.tip, decoy)
      expect(m.g('rev-parse', `${m.tip}^{tree}`)).toBe(m.g('rev-parse', `${decoy}^{tree}`))
      expect(await reader.mergeChangedFiles(m.dir, m.live, m.tip)).toEqual({ kind: 'conflict' })
    })
  })
})

describe('publish scope: unbound image references', () => {
  const MW_REF = '![x](/../src/middleware.ts)'

  it('BE3: an md referencing /../src/middleware.ts with that file changed on the branch is refused at approve; no row is filed', async () => {
    const key = 'ub-mw'
    mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt', MW_REF), 'src/middleware.ts': 'export {}\n' })
    const f = await approve(key)
    expect(f.status).toBe(409)
    // image_unbound is checked before the diff, so the unresolvable ref wins over the foreign middleware change.
    expect(f.body).toEqual({ error: 'image_unbound', src: '/../src/middleware.ts', srcs: ['/../src/middleware.ts'] })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('BE3 at consume: the ref plus the middleware change added AFTER a clean approval is refused (409) and the row stays unconsumed', async () => {
    const { id, branch } = await approvedArticle('ub-late')
    git('checkout', '-q', branch)
    commit({ [mdPath('ub-late')]: md('ub-late', 'Publish teszt', MW_REF), 'src/middleware.ts': 'export {}\n' }, 'sneak')
    git('checkout', '-q', 'main')
    const c = await consume('ub-late', id)
    expect(c).toEqual({ status: 409, body: { error: 'image_unbound', src: '/../src/middleware.ts', srcs: ['/../src/middleware.ts'] } })
    expect(consumedAt(id)).toBeNull()
  })

  it('BE4: a referenced public/ image deleted on the branch is refused at approve with image_unbound and that src; nothing is filed', async () => {
    const key = 'ub-del'
    git('checkout', '-q', 'main')
    commit({ 'public/img/ub-del.png': 'PNGDATA' }, 'add image on main')
    const branch = `content/blog-${key}`
    git('checkout', '-q', '-b', branch)
    git('rm', '-q', 'public/img/ub-del.png')
    commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/img/ub-del.png)') }, `${key} v1`)
    expect(registry.upsertEntry({ key, branch, hu_path: mdPath(key) }, 'brainy').ok).toBe(true)
    git('checkout', '-q', 'main')
    const f = await approve(key)
    expect(f.status).toBe(409)
    expect(f.body.error).toBe('image_unbound')
    expect(f.body.src).toBe('/img/ub-del.png')
    expect(f.body.srcs).toContain('/img/ub-del.png')
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('a valid public/ image that is read and hashed still passes approve', async () => {
    const key = 'ub-ok'
    mkScoped(key, { [mdPath(key)]: md(key, 'Publish teszt', '![ok](/img/ub-ok.webp)'), 'public/img/ub-ok.webp': 'WEBPDATA' })
    const f = await approve(key)
    expect(f.status).toBe(200)
    expect(rowsOf(key)).toHaveLength(1)
  })

  it('resolveImageSrc refuses /../src/x.png, ../../etc/passwd.png and public/x.ts and accepts /img/a.webp', async () => {
    const { resolveImageSrc } = await import('../web/articles/version.js')
    const hu = 'src/content/blog/post.md'
    expect(resolveImageSrc('/../src/x.png', hu).kind).toBe('invalid')
    expect(resolveImageSrc('../../etc/passwd.png', hu).kind).toBe('invalid')
    expect(resolveImageSrc('public/x.ts', hu).kind).toBe('invalid')
    expect(resolveImageSrc('/img/a.webp', hu)).toEqual({ kind: 'repo', repoPath: 'public/img/a.webp' })
  })
})

// --- file modes, an unreadable EN markdown, oversized files and shared images --------------------------
/** An article branch built by `build` (the repo is on the new branch while it runs, back on main afterwards); registered. */
function mkBranch(key: string, build: () => void, entry: { en_path?: string } = {}): string {
  const branch = `content/blog-${key}`
  git('checkout', '-q', 'main')
  git('checkout', '-q', '-b', branch)
  try { build() } finally { git('checkout', '-q', 'main') }
  expect(registry.upsertEntry({ key, branch, hu_path: mdPath(key), ...entry }, 'brainy').ok).toBe(true)
  return branch
}
const commitAll = (msg: string) => { git('add', '-A'); git('commit', '-q', '--no-gpg-sign', '-m', msg) }
const enPathOf = (key: string) => `src/content/blog/en/${key}.md`

describe('publish scope: file modes', () => {
  it('a referenced image committed as a symlink is refused at approve with bad_file_mode and its path; nothing is filed', async () => {
    const key = 'fm-link'
    mkBranch(key, () => {
      commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/img/fm-link.png)') }, 'md')
      mkdirSync(join(repo, 'public/img'), { recursive: true })
      symlinkSync('../../README.md', join(repo, 'public/img/fm-link.png'))
      commitAll('link')
    })
    const f = await approve(key)
    expect(f).toEqual({ status: 409, body: { error: 'bad_file_mode', files: ['public/img/fm-link.png'] } })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('an EN markdown committed as a symlink is refused at approve with bad_file_mode (the link text is read and hashed, so it is not en_unbound)', async () => {
    const key = 'fm-enlink'
    mkBranch(key, () => {
      commit({ [mdPath(key)]: md(key, 'Publish teszt') }, 'md')
      mkdirSync(join(repo, 'src/content/blog/en'), { recursive: true })
      symlinkSync('../fm-elsewhere.md', join(repo, enPathOf(key)))
      commitAll('en link')
    }, { en_path: enPathOf(key) })
    const f = await approve(key)
    expect(f).toEqual({ status: 409, body: { error: 'bad_file_mode', files: [enPathOf(key)] } })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('a symlink added AFTER a clean approval is refused at consume with bad_file_mode; the row stays unconsumed', async () => {
    const key = 'fm-late'
    const { id, branch } = await approvedArticle(key)
    git('checkout', '-q', branch)
    try {
      commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/img/fm-late.png)') }, 'ref')
      mkdirSync(join(repo, 'public/img'), { recursive: true })
      symlinkSync('../../README.md', join(repo, 'public/img/fm-late.png'))
      commitAll('link')
    } finally {
      git('checkout', '-q', 'main')
    }
    expect(await consume(key, id)).toEqual({ status: 409, body: { error: 'bad_file_mode', files: ['public/img/fm-late.png'] } })
    expect(consumedAt(id)).toBeNull()
  })

  it('a submodule entry (160000) as the EN markdown path is unreadable (not_found) yet changed, so en_unbound comes first; as a referenced image image_unbound comes first', async () => {
    const enKey = 'fm-engit'
    mkBranch(enKey, () => {
      commit({ [mdPath(enKey)]: md(enKey, 'Publish teszt') }, 'md')
      git('update-index', '--add', '--cacheinfo', `160000,${'b'.repeat(40)},${enPathOf(enKey)}`)
      git('commit', '-q', '--no-gpg-sign', '-m', 'en gitlink')
    }, { en_path: enPathOf(enKey) })
    expect(await approve(enKey)).toEqual({ status: 409, body: { error: 'en_unbound', path: enPathOf(enKey) } })
    expect(rowsOf(enKey)).toHaveLength(0)

    const imgKey = 'fm-imggit'
    mkBranch(imgKey, () => {
      commit({ [mdPath(imgKey)]: md(imgKey, 'Publish teszt', '![x](/img/fm-imggit.png)') }, 'md')
      git('update-index', '--add', '--cacheinfo', `160000,${'c'.repeat(40)},public/img/fm-imggit.png`)
      git('commit', '-q', '--no-gpg-sign', '-m', 'image gitlink')
    })
    expect(await approve(imgKey)).toEqual({ status: 409, body: { error: 'image_unbound', src: '/img/fm-imggit.png', srcs: ['/img/fm-imggit.png'] } })
    expect(rowsOf(imgKey)).toHaveLength(0)
  })
})

describe('publish scope: unreadable EN markdown and oversized files', () => {
  it('an EN markdown over 512 KB is refused with en_unbound at approve and at consume; the row is not spent', async () => {
    const { MD_MAX_BYTES } = await import('../web/articles/git-reader.js')
    const big = 'a'.repeat(MD_MAX_BYTES + 1)
    const key = 'en-big'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt'), [enPathOf(key)]: big }, 'big en') }, { en_path: enPathOf(key) })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'en_unbound', path: enPathOf(key) } })
    expect(rowsOf(key)).toHaveLength(0)

    // Approved while the EN file does not exist yet (a missing EN file is not an error), then the big one lands.
    const lateKey = 'en-late'
    const branch = mkBranch(lateKey, () => { commit({ [mdPath(lateKey)]: md(lateKey, 'Publish teszt') }, 'md') }, { en_path: enPathOf(lateKey) })
    const f = await approve(lateKey)
    expect(f.status).toBe(200)
    expect(press(f.body.approval_id).ok).toBe(true)
    git('checkout', '-q', branch)
    try { commit({ [enPathOf(lateKey)]: big }, 'big en') } finally { git('checkout', '-q', 'main') }
    expect(await consume(lateKey, f.body.approval_id)).toEqual({ status: 409, body: { error: 'en_unbound', path: enPathOf(lateKey) } })
    expect(consumedAt(f.body.approval_id)).toBeNull()
  })

  it('deleting the EN markdown that is on the live branch is refused with en_deleted at approve and at consume (B2)', async () => {
    const key = 'en-del'
    git('checkout', '-q', 'main')
    commit({ [enPathOf(key)]: md(key, 'Publish teszt') }, 'en on main')
    mkBranch(key, () => {
      commit({ [mdPath(key)]: md(key, 'Publish teszt') }, 'md')
      git('rm', '-q', enPathOf(key))
      git('commit', '-q', '--no-gpg-sign', '-m', 'drop en')
    }, { en_path: enPathOf(key) })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'en_deleted', path: enPathOf(key) } })
    expect(rowsOf(key)).toHaveLength(0)

    const lateKey = 'en-del-late'
    git('checkout', '-q', 'main')
    commit({ [enPathOf(lateKey)]: md(lateKey, 'Publish teszt') }, 'en on main')
    const branch = mkBranch(lateKey, () => { commit({ [mdPath(lateKey)]: md(lateKey, 'Publish teszt') }, 'md') }, { en_path: enPathOf(lateKey) })
    const f = await approve(lateKey)
    expect(f.status).toBe(200)
    expect(press(f.body.approval_id).ok).toBe(true)
    git('checkout', '-q', branch)
    try { git('rm', '-q', enPathOf(lateKey)); git('commit', '-q', '--no-gpg-sign', '-m', 'drop en') } finally { git('checkout', '-q', 'main') }
    expect(await consume(lateKey, f.body.approval_id)).toEqual({ status: 409, body: { error: 'en_deleted', path: enPathOf(lateKey) } })
    expect(consumedAt(f.body.approval_id)).toBeNull()
  })

  it('an EN markdown that is absent on both sides is not an error: the HU-only article is approved', async () => {
    const key = 'en-absent'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt') }, 'md') }, { en_path: enPathOf(key) })
    expect((await approve(key)).status).toBe(200)
    expect(rowsOf(key)).toHaveLength(1)
  })

  it('an image over 8 MB is refused with image_unbound and its src at approve and at consume; the row is not spent', async () => {
    const { IMAGE_MAX_BYTES } = await import('../web/articles/git-reader.js')
    const big = 'P'.repeat(IMAGE_MAX_BYTES + 1)
    const key = 'img-big'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/img/img-big.png)'), 'public/img/img-big.png': big }, 'big image') })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'image_unbound', src: '/img/img-big.png', srcs: ['/img/img-big.png'] } })
    expect(rowsOf(key)).toHaveLength(0)

    const lateKey = 'img-late'
    const branch = mkBranch(lateKey, () => {
      commit({ [mdPath(lateKey)]: md(lateKey, 'Publish teszt', '![x](/img/img-late.png)'), 'public/img/img-late.png': 'SMALL' }, 'small image')
    })
    const f = await approve(lateKey)
    expect(f.status).toBe(200)
    expect(press(f.body.approval_id).ok).toBe(true)
    git('checkout', '-q', branch)
    try { commit({ 'public/img/img-late.png': big }, 'big image') } finally { git('checkout', '-q', 'main') }
    expect(await consume(lateKey, f.body.approval_id)).toEqual({ status: 409, body: { error: 'image_unbound', src: '/img/img-late.png', srcs: ['/img/img-late.png'] } })
    expect(consumedAt(f.body.approval_id)).toBeNull()
  })
})

describe('publish scope: shared images', () => {
  // Images that already exist on the live branch: two shared ones and one inside an article's own folder.
  beforeAll(() => {
    git('checkout', '-q', 'main')
    commit({
      'public/favicon.png': 'OLD-FAVICON', 'src/assets/blog/x.webp': 'OLD-ASSET', 'public/blog/sh-own/x.png': 'OLD-OWN',
      'src/assets/blog/authors/gyuri.jpg': 'OLD-AUTHOR', 'src/content/blog/en/shared.png': 'OLD-EN-SHARED',
    }, 'shared images on main')
  })

  it('modifying a shared public/ image (public/favicon.png) that the article references is refused with overwrites_shared_image', async () => {
    const key = 'sh-fav'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/favicon.png)'), 'public/favicon.png': 'NEW-FAVICON' }, 'edit favicon') })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['public/favicon.png'] } })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('the same for a flat src/assets/blog/ image, and at consume the row stays unspent', async () => {
    const key = 'sh-asset'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](../../assets/blog/x.webp)'), 'src/assets/blog/x.webp': 'NEW-ASSET' }, 'edit asset') })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['src/assets/blog/x.webp'] } })
    expect(rowsOf(key)).toHaveLength(0)

    const { id, branch } = await approvedArticle('sh-late')
    git('checkout', '-q', branch)
    try { commit({ [mdPath('sh-late')]: md('sh-late', 'Publish teszt', '![x](/favicon.png)'), 'public/favicon.png': 'SNEAK' }, 'edit favicon') } finally { git('checkout', '-q', 'main') }
    expect(await consume('sh-late', id)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['public/favicon.png'] } })
    expect(consumedAt(id)).toBeNull()
  })

  it('modifying an image even inside a public/blog/<key>/ folder named after the article is refused: no folder is article-owned (B1)', async () => {
    const key = 'sh-own'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/blog/sh-own/x.png)'), 'public/blog/sh-own/x.png': 'NEW-OWN' }, 'edit own image') })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['public/blog/sh-own/x.png'] } })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('an article keyed `authors` cannot overwrite src/assets/blog/authors/gyuri.jpg (B1)', async () => {
    const key = 'authors'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](../../assets/blog/authors/gyuri.jpg)'), 'src/assets/blog/authors/gyuri.jpg': 'NEW-AUTHOR' }, 'edit author image') })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['src/assets/blog/authors/gyuri.jpg'] } })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('an article keyed `en` cannot overwrite an image under src/content/blog/en/ (B1)', async () => {
    const key = 'en'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](./en/shared.png)'), 'src/content/blog/en/shared.png': 'NEW-EN-SHARED' }, 'edit en image') })
    expect(await approve(key)).toEqual({ status: 409, body: { error: 'overwrites_shared_image', files: ['src/content/blog/en/shared.png'] } })
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('adding a NEW image in a flat folder is allowed', async () => {
    const key = 'sh-new'
    mkBranch(key, () => { commit({ [mdPath(key)]: md(key, 'Publish teszt', '![x](/img/sh-new.png)'), 'public/img/sh-new.png': 'NEW-IMAGE' }, 'new image') })
    const f = await approve(key)
    expect(f.status).toBe(200)
    expect(rowsOf(key)).toHaveLength(1)
  })
})

// --- the generic consume must not spend it ------------------------------------------------------
describe('POST /api/approvals/:id/consume', () => {
  it('refuses the article_publish category (wrong_category) and leaves the owner-approved row unconsumed', async () => {
    const { id } = await approvedArticle('gen-consume')
    for (const content_hash of [undefined, db.getApproval(id)!.content_hash]) {
      const r = await post(`/api/approvals/${id}/consume`, { category: 'article_publish', consumer: 'lapszabasz', ...(content_hash ? { content_hash } : {}) }, 'token')
      expect(r.status).toBe(409)
      expect(JSON.stringify(await r.json())).toContain('wrong_category')
    }
    expect(consumedAt(id)).toBeNull()
    expect((await consume('gen-consume', id)).status).toBe(200)
  })
})

// --- the live branch is read from origin, not from the local branch (card 3bbe3588) ---

describe('publish scope: the live branch comes from origin (card 3bbe3588)', () => {
  let seq = 0
  /** A local bare repo as a file remote (no network). */
  function mkBare(): string {
    const b = join(base, `live-origin-${++seq}.git`)
    mkdirSync(b)
    execFileSync('git', ['-C', b, 'init', '--bare', '-q'], { env: GIT_ENV, stdio: 'ignore' })
    return b
  }
  /** Points `origin` at `url` (null: no origin remote at all) for the body; the self-origin comes back afterwards. */
  async function withOrigin<T>(url: string | null, body: () => Promise<T>): Promise<T> {
    git('remote', 'remove', 'origin')
    if (url !== null) git('remote', 'add', 'origin', url)
    try {
      return await body()
    } finally {
      try { git('remote', 'remove', 'origin') } catch { /* already gone */ }
      git('remote', 'add', 'origin', repo)
    }
  }

  it('(a) a stale local main: approve binds the ORIGIN commit as live_commit, and the consume agrees', async () => {
    const staleMain = git('rev-parse', 'main')
    const key = 'lo-stale'
    mkArticle(key)
    git('checkout', '-q', 'main')
    const liveAhead = commit({ 'live-ahead.txt': 'on origin only\n' }, 'live ahead')
    const bare = mkBare()
    git('push', '-q', bare, 'main:main')
    git('reset', '-q', '--hard', staleMain)
    expect(git('rev-parse', 'main')).toBe(staleMain)
    await withOrigin(bare, async () => {
      const f = await approve(key)
      expect(f.status).toBe(200)
      expect(ps.approvedLiveCommit(f.body.approval_id)).toBe(liveAhead)
      expect(ps.approvedLiveCommit(f.body.approval_id)).not.toBe(staleMain)
      expect(press(f.body.approval_id).ok).toBe(true)
      expect((await consume(key, f.body.approval_id)).status).toBe(200)
    })
  })

  it('(b) no origin remote or an unreachable one: approve and consume are 409 live_fetch_failed, nothing is consumed', async () => {
    const { id } = await approvedArticle('lo-fail')
    const key = 'lo-fail2'
    mkArticle(key)
    await withOrigin(null, async () => {
      expect(await approve(key)).toMatchObject({ status: 409, body: { error: 'live_fetch_failed' } })
      expect(await consume('lo-fail', id)).toEqual({ status: 409, body: { error: 'live_fetch_failed' } })
      expect(consumedAt(id)).toBeNull()
    })
    await withOrigin(join(base, 'no-such-origin.git'), async () => {
      expect(await approve(key)).toMatchObject({ status: 409, body: { error: 'live_fetch_failed' } })
      expect(await consume('lo-fail', id)).toEqual({ status: 409, body: { error: 'live_fetch_failed' } })
      expect(consumedAt(id)).toBeNull()
    })
    expect(rowsOf(key)).toHaveLength(0)
    // The same approval is still good once origin is back.
    expect((await consume('lo-fail', id)).status).toBe(200)
  })

  it('(c) origin reachable but without the live branch: 409 live_branch_missing at approve and consume, not consumed', async () => {
    const { id } = await approvedArticle('lo-miss')
    const key = 'lo-miss2'
    mkArticle(key)
    const bare = mkBare()
    git('push', '-q', bare, 'main:some-other-branch')
    await withOrigin(bare, async () => {
      expect(await approve(key)).toMatchObject({ status: 409, body: { error: 'live_branch_missing' } })
      expect(await consume('lo-miss', id)).toEqual({ status: 409, body: { error: 'live_branch_missing' } })
      expect(consumedAt(id)).toBeNull()
    })
    expect(rowsOf(key)).toHaveLength(0)
    expect((await consume('lo-miss', id)).status).toBe(200)
  })

  it('(h) an ext:: origin is refused: 409 unsafe_repo_config, and the command it names never runs', async () => {
    const key = 'lo-ext'
    mkArticle(key)
    const marker = join(base, 'ext-ran.txt')
    await withOrigin(`ext::sh -c "touch ${marker}"`, async () => {
      expect(await approve(key)).toMatchObject({ status: 409, body: { error: 'unsafe_repo_config' } })
    })
    expect(() => readFileSync(marker)).toThrow(/ENOENT/)
    expect(rowsOf(key)).toHaveLength(0)
  })

  it('(h) repo-local url.insteadOf: 409 unsafe_repo_config at approve and at consume, the approval is not spent, marker absent', async () => {
    const { id } = await approvedArticle('lo-uns')
    const key = 'lo-uns2'
    mkArticle(key)
    const marker = join(base, 'insteadof-ran.txt')
    git('config', `url.ext::sh -c "touch ${marker}; false".insteadOf`, repo)
    try {
      expect(await approve(key)).toMatchObject({ status: 409, body: { error: 'unsafe_repo_config' } })
      expect(await consume('lo-uns', id)).toEqual({ status: 409, body: { error: 'unsafe_repo_config' } })
      expect(consumedAt(id)).toBeNull()
    } finally {
      git('config', '--unset-all', `url.ext::sh -c "touch ${marker}; false".insteadOf`)
    }
    expect(() => readFileSync(marker)).toThrow(/ENOENT/)
    expect((await consume('lo-uns', id)).status).toBe(200)
  })
})

// --- a cms entry: approve and consume read origin's tip fresh (card 735dd4d8, N4) ---
describe('a cms entry: the publish approval follows the fresh origin tip', () => {
  // origin is this repo here: a local cms/blog/<key> branch is what origin has.
  function mkCms(key: string, extra: Record<string, string> = {}): { branch: string; tip: string } {
    const branch = `cms/blog/${key}`
    git('checkout', '-q', '-b', branch, 'main')
    const tip = commit({ [mdPath(key)]: md(key, 'Cms teszt'), ...extra }, `${key} cms`)
    expect(registry.upsertEntry({ key, branch, hu_path: mdPath(key), pr: 5, base: 'main', author: 'dgy197' } as any, 'brainy').ok).toBe(true)
    git('checkout', '-q', 'main')
    return { branch, tip }
  }
  async function approvedCms(key: string): Promise<{ id: string; branch: string; tip: string }> {
    const a = mkCms(key), f = await approve(key)
    expect([f.status, press(f.body.approval_id).ok]).toEqual([200, true])
    return { id: f.body.approval_id, ...a }
  }

  it('happy path: 200 with the approved commit and the cms branch; the payload and the button text name the cms branch', async () => {
    const { id, branch, tip } = await approvedCms('cm-ok')
    const row = db.getDb().prepare('SELECT action_payload, action_description FROM approvals WHERE id = ?').get(id) as any
    const vh = await hashOf('cm-ok')
    const want = pp.buildArticlePublishPayload({ key: 'cm-ok', branch, commit: tip, liveCommit: git('rev-parse', 'main'), versionHash: vh }).canonical
    expect([row.action_payload, row.action_description.endsWith(`(cm-ok), ág ${branch} @ ${tip.slice(0, 7)}`)]).toEqual([want, true])
    expect(await consume('cm-ok', id)).toEqual({ status: 200, body: { ok: true, branch, commit: tip, version_hash: vh } })
  })

  it('a push after the approve is 409 tip_moved and nothing is spent; forced back to the approved commit the same row passes', async () => {
    const { id, branch, tip } = await approvedCms('cm-moved')
    advance(branch, 'cm-moved')
    expect([await consume('cm-moved', id), consumedAt(id)]).toEqual([{ status: 409, body: { error: 'tip_moved' } }, null])
    git('update-ref', `refs/heads/${branch}`, tip)
    expect((await consume('cm-moved', id)).status).toBe(200)
  })

  it('a push inside the 30 s reuse window of the approve-time fetch is still tip_moved: consume fetches fresh', async () => {
    liveReader.__resetLiveFetchCache(() => 1000) // frozen clock: a non-fresh read would reuse the cached tip
    const { id, branch } = await approvedCms('cm-fresh')
    advance(branch, 'cm-fresh')
    const r = await consume('cm-fresh', id)
    setSteppingClock()
    expect([r.status, r.body.error, consumedAt(id)]).toEqual([409, 'tip_moved', null])
  })

  it('a failed fetch at consume is refused (502) and spends nothing; with origin back the same row passes', async () => {
    const { id } = await approvedCms('cm-net')
    git('remote', 'set-url', 'origin', join(base, 'no-such-origin.git'))
    const down = await consume('cm-net', id)
    git('remote', 'set-url', 'origin', repo)
    expect([down.status, consumedAt(id)]).toEqual([502, null])
    expect((await consume('cm-net', id)).status).toBe(200)
  })

  it('a cms branch that also changes package.json is 409 foreign_files at approve; nothing is filed', async () => {
    mkCms('cm-foreign', { 'package.json': '{}\n' })
    const f = await approve('cm-foreign')
    expect([f.status, f.body.error, f.body.files]).toEqual([409, 'foreign_files', ['package.json']])
    expect(rowsOf('cm-foreign')).toHaveLength(0)
  })
})
