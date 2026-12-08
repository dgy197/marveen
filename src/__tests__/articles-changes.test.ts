// Article change requests (card 7b674eec, node S4) through a real HTTP server over a temp git repo with TWO commits.
// The auth gate is not part of the harness: ctx.auth is injected the way the gate would set it (x-test-auth), and the
// REAL owner gate (mayActAsOwner / refuseOwner) runs over an in-memory database. The gate-level negatives of the
// lapszabasz allowlist entries (another agent's token, the other article routes) live in agent-tokens-scope.test.ts.
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest'
import http from 'node:http'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync, rmSync, readFileSync, statSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'

const base = realpathSync(mkdtempSync(join(tmpdir(), 'marveen-articles-changes-')))
const projectRoot = join(base, 'project')
const storeDir = join(projectRoot, 'store')
const repo = join(base, 'site')
mkdirSync(storeDir, { recursive: true })

const h = vi.hoisted(() => ({
  env: {} as Record<string, string>,
  log: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}))
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), PROJECT_ROOT: projectRoot, STORE_DIR: storeDir }))
vi.mock('../env.js', () => ({ readEnvFile: () => ({ ...h.env }) }))
vi.mock('../settings-store.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../settings-store.js')>()), getEffectiveSettingValue: () => '' }))
vi.mock('../web/agent-send-keys.js', () => ({ AGENT_SEND_KEY_MAX_LEN: 128, resolveAgentSendKey: () => null }))
vi.mock('../logger.js', () => {
  const l: any = { ...h.log }
  l.child = () => l
  return { logger: l }
})

const db = await import('../db.js')
const { tryHandleArticles, clearArticleCaches } = await import('../web/routes/articles.js')
const registry = await import('../web/articles/registry.js')
const { isAgentAllowed } = await import('../web/auth-gate.js')

const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_TERMINAL_PROMPT: '0',
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.invalid',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.invalid',
}
function git(...args: string[]): string {
  return execFileSync('git', ['-C', repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}
function commit(files: Record<string, string | Buffer>, msg: string): string {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
  git('add', '-A')
  git('commit', '-q', '--no-gpg-sign', '-m', msg)
  return git('rev-parse', 'HEAD')
}

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3])
const HEAD = ['---', 'title: "Változtatás teszt"', 'publishDate: 2026-12-08', 'author: Fireeng Kft.', 'draft: true', 'lang: hu', 'translationKey: chg-post', '---', ''].join('\n')
const P1 = 'Első bekezdés szöveg.'
const P2 = 'Második bekezdés szöveg.'
const P3 = 'Harmadik bekezdés szöveg.'
const P4 = 'Negyedik bekezdés szöveg.'
const P5 = 'Ötödik bekezdés szöveg.'
const IMG = '![kép](../../assets/blog/a.png)'
const V1 = `${HEAD}\n## Címsor egy\n\n${P1}\n\n${P2}\n\n${P3}\n\n${P4}\n\n${P5}\n\n${IMG}\n`
// Second commit: P1 becomes exactly what the owner asked for (TA); P3 and P5 change.
const TA = 'Első bekezdés ÚJ szöveg.'
const TB = 'Második bekezdés másik szöveg.'
const V2 = `${HEAD}\n## Címsor egy\n\n${TA}\n\n${P2}\n\nHarmadik módosított.\n\n${P4}\n\nÖtödik váratlanul változott.\n\n${IMG}\n`
const CARD = 'abcd1234-abcd-4abc-8abc-abcdef123456'
const MARKER = 'ZZ-TITKOS-MEGJEGYZES-ZZ'

beforeAll(() => {
  db.initDatabase(':memory:')
  db.createKanbanCard({ id: CARD, title: 'cikk kártya' })
  mkdirSync(repo)
  git('init', '-q')
  git('symbolic-ref', 'HEAD', 'refs/heads/main')
  git('config', 'user.name', 'Test')
  git('config', 'user.email', 'test@example.invalid')
  git('config', 'commit.gpgsign', 'false')
  commit({ 'README.md': 'site\n' }, 'init')
  git('checkout', '-q', '-b', 'content/blog-chg')
  commit({ 'src/content/blog/chg.md': V1, 'src/assets/blog/a.png': PNG, 'src/styles/global.css': 'body { color: #111; }\n' }, 'v1')
  h.env['ARTICLES_REPO'] = repo
  expect(registry.upsertEntry({ key: 'chg-post', branch: 'content/blog-chg', hu_path: 'src/content/blog/chg.md', card: CARD }, 'brainy').ok).toBe(true)
  expect(registry.upsertEntry({ key: 'no-card', branch: 'content/blog-chg', hu_path: 'src/content/blog/chg.md' }, 'brainy').ok).toBe(true)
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
    if (!(await tryHandleArticles(ctx))) { res.writeHead(404); res.end() }
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()))
  origin = `http://127.0.0.1:${(server.address() as any).port}`
})
afterAll(() => { server.close(); rmSync(base, { recursive: true, force: true }) })

const as = (mode: string): Record<string, string> => ({ 'x-test-auth': mode })
const get = (p: string, mode = 'session') => fetch(origin + p, { headers: as(mode) })
const post = (p: string, body: unknown, mode = 'session', ct = 'application/json') =>
  fetch(origin + p, { method: 'POST', headers: { 'Content-Type': ct, ...as(mode) }, body: typeof body === 'string' ? body : JSON.stringify(body) })

async function article(key = 'chg-post'): Promise<any> {
  const r = await get(`/api/articles/${key}`)
  expect(r.status).toBe(200)
  return r.json()
}
const blockOf = (a: any, text: string): any => a.hu.blocks.find((b: any) => b.md.includes(text))

describe('owner-only writes', () => {
  it('the shared token, an approver session and an agent token are all refused before the body is read; the owner session passes', async () => {
    const a = await article()
    const body = { version_hash: a.hash, items: [{ lang: 'hu', anchor: blockOf(a, P1).id, kind: 'megjegyzes', text: 'x' }] }
    for (const mode of ['token', 'approver', 'agent:lapszabasz', 'agent:iroda']) {
      for (const [p, b] of [['/api/articles/chg-post/changes', body], ['/api/articles/changes/0123456789abcdef/items/01234567/close', {}]] as const) {
        const r = await post(p, b, mode, 'text/plain')
        expect([r.status, (await r.json()).code], `${mode} ${p}`).toEqual([403, 'owner_session_required'])
      }
    }
    // nothing was stored by any of those
    expect(readdirSync(storeDir).filter((f) => f === 'article-changes')).toEqual([])
  })

  it('wrong method on the change paths is a 405, not a fall-through', async () => {
    expect((await get('/api/articles/chg-post/changes')).status).toBe(405)
    expect((await fetch(origin + '/api/articles/changes/0123456789abcdef', { method: 'POST', headers: as('session') })).status).toBe(405)
  })
})

describe('the article answer carries the source', () => {
  it('every block has its md, and the changes list starts empty', async () => {
    const a = await article()
    for (const b of a.hu.blocks) expect(typeof b.md).toBe('string')
    expect(blockOf(a, P1).md).toBe(P1)
    expect(a.changes).toEqual([])
  })
})

describe('submit: validation', () => {
  it('415, 413, bad JSON, and unknown article', async () => {
    const a = await article()
    const ok = { version_hash: a.hash, items: [{ lang: 'hu', anchor: blockOf(a, P1).id, kind: 'megjegyzes', text: 'x' }] }
    expect((await post('/api/articles/chg-post/changes', ok, 'session', 'text/plain')).status).toBe(415)
    const big = await post('/api/articles/chg-post/changes', JSON.stringify({ ...ok, pad: 'x'.repeat(70 * 1024) }))
    expect(big.status).toBe(413)
    expect((await post('/api/articles/chg-post/changes', '{nope')).status).toBe(400)
    expect((await post('/api/articles/nincs-ilyen/changes', ok)).status).toBe(404)
  })

  it('stale version 409; anchor, kind, text and size rules 400', async () => {
    const a = await article()
    const p1 = blockOf(a, P1).id
    const img = a.images[0].id
    const item = (over: Record<string, unknown>) => ({ lang: 'hu', anchor: p1, kind: 'megjegyzes', text: 'rendben', ...over })
    const send = async (items: unknown, hash: string = a.hash) => post('/api/articles/chg-post/changes', { version_hash: hash, items })
    const stale = await send([item({})], 'f'.repeat(64))
    expect([stale.status, (await stale.json()).error]).toEqual([409, 'version_changed'])
    const cases: Array<[string, unknown]> = [
      ['anchor_not_found', [item({ anchor: 'b-000000000000' })]],
      ['kind_anchor_mismatch', [item({ kind: 'csere', anchor: img })]],
      ['kind_anchor_mismatch', [item({ kind: 'kep_megjegyzes' })]],
      ['kind_anchor_mismatch', [item({ kind: 'megjegyzes', anchor: img })]],
      ['egy_bekezdes', [item({ kind: 'csere', text: 'Egy.\n\nKettő.' })]],
      ['bad_text_chars', [item({ text: 'nul\u0000bájt' })]],
      ['bad_text_chars', [item({ text: 'kocsi\rvissza' })]],
      ['bad_text', [item({ text: '' })]],
      ['bad_text', [item({ text: 'é'.repeat(5000) })]],
      ['bad_lang', [item({ lang: 'en' })]],
      ['bad_kind', [item({ kind: 'torles' })]],
      ['unknown_item_field', [{ ...item({}), extra: 1 }]],
      ['bad_items', []],
      ['bad_items', Array.from({ length: 51 }, () => item({}))],
    ]
    for (const [error, items] of cases) {
      const r = await send(items)
      const j = await r.json()
      expect([r.status, String(j.error).split(':')[0]], JSON.stringify(items).slice(0, 80)).toEqual([400, error])
    }
    expect([(await post('/api/articles/chg-post/changes', { version_hash: a.hash, items: [item({})], x: 1 })).status]).toEqual([400])
  })
})

describe('submit: store, messages, kanban', () => {
  it('stores the batch (dir 0700, file 0600), tells lapszabasz and brainy without the text, comments on the card only when set', async () => {
    const a = await article()
    const items = [
      { lang: 'hu', anchor: blockOf(a, P1).id, kind: 'csere', text: TA },
      { lang: 'hu', anchor: blockOf(a, P2).id, kind: 'csere', text: TB },
      { lang: 'hu', anchor: blockOf(a, P3).id, kind: 'megjegyzes', text: `${MARKER} <b>"idézőjel"</b> & társai` },
      { lang: 'hu', anchor: blockOf(a, P4).id, kind: 'megjegyzes', text: 'negyedikhez\n\tbehúzva (a tab és az újsor megengedett)' },
      { lang: 'hu', anchor: a.images[0].id, kind: 'kep_megjegyzes', text: 'a kép legyen nagyobb' },
    ]
    const before = db.getPendingMessages('brainy').length
    const r = await post('/api/articles/chg-post/changes', { version_hash: a.hash, items })
    expect(r.status).toBe(200)
    const out = await r.json()
    expect(out).toMatchObject({ ok: true, items: 5, notified: { lapszabasz: true, brainy: true, kanban: true } })
    expect(out.batch_id).toMatch(/^[0-9a-f]{16}$/)

    const dir = join(storeDir, 'article-changes')
    expect(statSync(dir).mode & 0o777).toBe(0o700)
    expect(statSync(join(dir, 'chg-post.json')).mode & 0o777).toBe(0o600)

    for (const agent of ['lapszabasz', 'brainy']) {
      const msg = db.getPendingMessages(agent).find((m) => m.content.includes(out.batch_id))
      expect(msg, agent).toBeDefined()
      expect(msg!.content).toContain('[CIKK-MÓDOSÍTÁS] chg-post')
      expect(msg!.content).toContain(`GET /api/articles/changes/${out.batch_id}`)
      expect(msg!.content).not.toContain(MARKER)
      expect(msg!.content).not.toContain(TA)
    }
    expect(db.getPendingMessages('brainy').length).toBe(before + 1)
    const comments = db.getKanbanComments(CARD)
    expect(comments).toHaveLength(1)
    expect(comments[0]!.content).toContain(out.batch_id)
    expect(comments[0]!.content).not.toContain(MARKER)

    // an article without a card: messages yes, comment no
    const b = await article('no-card')
    const r2 = await post('/api/articles/no-card/changes', { version_hash: b.hash, items: [{ lang: 'hu', anchor: blockOf(b, P1).id, kind: 'megjegyzes', text: 'k' }] })
    expect((await r2.json()).notified).toEqual({ lapszabasz: true, brainy: true, kanban: false })
    expect(db.getKanbanComments(CARD)).toHaveLength(1)
  })

  it('GET /api/articles/changes/:id returns the batch verbatim; unknown or malformed id is 404', async () => {
    const a = await article()
    const id = a.changes[0].id
    const r = await get(`/api/articles/changes/${id}`, 'agent:lapszabasz')
    expect(r.status).toBe(200)
    const batch = await r.json()
    expect(batch.items.find((i: any) => i.text.includes(MARKER)).text).toBe(`${MARKER} <b>"idézőjel"</b> & társai`)
    expect(batch).toMatchObject({ key: 'chg-post', status: 'open', created_by: 'owner' })
    expect(batch.items.find((i: any) => i.kind === 'csere').text_norm_id).toMatch(/^b-[0-9a-f]{12}$/)
    expect(JSON.stringify(batch)).not.toContain(storeDir)
    expect((await get('/api/articles/changes/0123456789abcdef')).status).toBe(404)
    expect((await get('/api/articles/changes/NOPE')).status).toBe(404)
  })

  it('the allowlist entries are bound to lapszabasz by name', () => {
    expect(isAgentAllowed('/api/articles/changes/0123456789abcdef', 'GET', 'lapszabasz')).toBe(true)
    expect(isAgentAllowed('/api/articles/changes/0123456789abcdef', 'GET', 'iroda')).toBe(false)
    expect(isAgentAllowed('/api/articles/registry', 'POST', 'lapszabasz')).toBe(true)
    expect(isAgentAllowed('/api/articles/registry', 'POST', 'iroda')).toBe(false)
    expect(isAgentAllowed('/api/articles/chg-post', 'GET', 'lapszabasz')).toBe(false)
    expect(isAgentAllowed('/api/articles/chg-post/changes', 'POST', 'lapszabasz')).toBe(false)
  })
})

describe('status against a newer version', () => {
  it('bekerult, hianyzik, modositva, nyitott, plus the scope check; then close', async () => {
    const before = await article()
    const batchId = before.changes[0].id
    expect(before.changes[0].items.map((i: any) => i.status)).toEqual(['nyitott', 'nyitott', 'nyitott', 'nyitott', 'nyitott'])
    expect(before.changes[0].nem_kert).toEqual([])

    commit({ 'src/content/blog/chg.md': V2 }, 'v2')
    clearArticleCaches()
    const a = await article()
    expect(a.hash).not.toBe(before.hash)
    const view = a.changes.find((c: any) => c.id === batchId)
    expect(view.current).toBe(false)
    expect(view.items.map((i: any) => [i.kind, i.status])).toEqual([
      ['csere', 'bekerult'], ['csere', 'hianyzik'], ['megjegyzes', 'modositva'], ['megjegyzes', 'nyitott'], ['kep_megjegyzes', 'nyitott'],
    ])
    const snippets = view.nem_kert.map((n: any) => `${n.side}:${n.snippet}`)
    expect(snippets).toContain(`removed:${P5}`)
    expect(snippets).toContain('added:Ötödik váratlanul változott.')
    // the asked replacement and the replaced anchor are not scope violations
    expect(snippets.join('|')).not.toContain(TA)
    expect(snippets.join('|')).not.toContain(P1)

    // the owner closes an orphan: once, and only as the owner
    const orphan = view.items[2].id
    const path = `/api/articles/changes/${batchId}/items/${orphan}/close`
    expect((await post(path, {}, 'token')).status).toBe(403)
    expect((await post(path, {})).status).toBe(200)
    expect((await post(path, {})).status).toBe(409)
    expect((await post(`/api/articles/changes/${batchId}/items/ffffffff/close`, {})).status).toBe(404)
    const after = (await article()).changes.find((c: any) => c.id === batchId)
    expect(after.items[2].status).toBe('lezarva')
  })
})

describe('registry: card field and the lapszabasz token', () => {
  const REG = { key: 'reg-post', branch: 'content/blog-chg', hu_path: 'src/content/blog/chg.md', status: 'vazlat' }
  it('lapszabasz own token writes the registry; another agent token and the plain shared token do not', async () => {
    const ok = await post('/api/articles/registry', { ...REG, card: 'abcd1234' }, 'agent:lapszabasz')
    expect(ok.status).toBe(200)
    expect((await ok.json()).entry).toMatchObject({ card: 'abcd1234', updated_by: 'lapszabasz' })
    expect(registry.getEntry('reg-post')?.card).toBe('abcd1234')
    for (const mode of ['agent:iroda', 'token', 'approver']) {
      const r = await post('/api/articles/registry', REG, mode)
      expect([r.status, (await r.json()).error], mode).toEqual([403, 'signer_not_allowed'])
    }
  })
  it('card is validated, survives a later write, and clears with null; "changes" is a reserved key', async () => {
    expect((await post('/api/articles/registry', { ...REG, card: 'nem-kartya' }, 'agent:lapszabasz')).status).toBe(400)
    expect((await post('/api/articles/registry', { key: 'reg-post', status: 'jovahagyva' }, 'agent:lapszabasz')).status).toBe(200)
    expect(registry.getEntry('reg-post')).toMatchObject({ card: 'abcd1234', status: 'jovahagyva' })
    expect((await post('/api/articles/registry', { key: 'reg-post', card: null }, 'agent:lapszabasz')).status).toBe(200)
    expect(registry.getEntry('reg-post')?.card).toBeUndefined()
    const reserved = await post('/api/articles/registry', { ...REG, key: 'changes' }, 'agent:lapszabasz')
    expect([reserved.status, (await reserved.json()).error]).toEqual([400, 'reserved_key'])
    expect(readFileSync(join(storeDir, 'article-registry.json'), 'utf8')).not.toContain('"key": "changes"')
  })
})
