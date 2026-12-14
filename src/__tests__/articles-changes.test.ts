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
import { fileURLToPath } from 'node:url'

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
  commit({ 'src/content/blog/chg.md': V1, 'src/content/blog/chg-nc.md': V1, 'src/assets/blog/a.png': PNG, 'src/styles/global.css': 'body { color: #111; }\n' }, 'v1')
  h.env['ARTICLES_REPO'] = repo
  expect(registry.upsertEntry({ key: 'chg-post', branch: 'content/blog-chg', hu_path: 'src/content/blog/chg.md', card: CARD }, 'brainy').ok).toBe(true)
  expect(registry.upsertEntry({ key: 'no-card', branch: 'content/blog-chg', hu_path: 'src/content/blog/chg-nc.md' }, 'brainy').ok).toBe(true)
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

    // card d8e32f83: the replacement already in the article ('bekerult') does not hold the batch open. While any other
    // item is unclosed the publish request stays off; once they are all closed it is on, with the csere still unclosed.
    const canRequest = async (): Promise<boolean> => (await article()).publish.can_request
    expect(await canRequest()).toBe(false)
    for (const i of [1, 3]) expect((await post(`/api/articles/changes/${batchId}/items/${view.items[i].id}/close`, {})).status).toBe(200)
    expect(await canRequest()).toBe(false) // the image note (4) is still open
    expect((await post(`/api/articles/changes/${batchId}/items/${view.items[4].id}/close`, {})).status).toBe(200)
    const done = await article()
    const b = done.changes.find((c: any) => c.id === batchId)
    expect([b.status, b.items.map((i: any) => i.status)]).toEqual(['open', ['bekerult', 'lezarva', 'lezarva', 'lezarva', 'lezarva']])
    expect(done.publish.can_request).toBe(true)
    // the list view agrees once the version is cached
    const row = (await (await get('/api/articles')).json()).articles.find((r: any) => r.key === 'chg-post')
    expect(row.publish.can_request).toBe(true)

    // the replacement text is in, but the anchored paragraph is still there too: 'bekerult', yet it still holds
    commit({ 'src/content/blog/chg.md': V2.replace(TA, `${P1}\n\n${TA}`) }, 'v2b')
    clearArticleCaches()
    const both = await article()
    expect(both.changes.find((c: any) => c.id === batchId).items[0].status).toBe('bekerult')
    expect(both.publish.can_request).toBe(false)

    // the replacement leaves the article again: the batch holds it again
    commit({ 'src/content/blog/chg.md': V2.replace(TA, 'Egészen más mondat került ide.') }, 'v3')
    clearArticleCaches()
    const back = await article()
    expect(back.changes.find((c: any) => c.id === batchId).items[0].status).toBe('hianyzik')
    expect(back.publish.can_request).toBe(false)

    // and the page offers a close button for a bekerult item too
    expect(readFileSync(join(process.cwd(), 'web', 'articles.js'), 'utf8')).toMatch(/var CLOSABLE = \{[^}]*\bbekerult: true\b/)
  })
})

describe('registry: card field and the lapszabasz token', () => {
  const REG = { key: 'reg-post', branch: 'content/blog-chg', hu_path: 'src/content/blog/reg-post.md', status: 'vazlat' }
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

// --- byte-exact ranges (card 7b674eec, node S4b TS). Own branches off main: the commits above stay on content/blog-chg. ---

describe('byte-exact ranges in change items', () => {
  const vecDir = join(dirname(fileURLToPath(import.meta.url)), 'fixtures')
  const vecBytes = readFileSync(join(vecDir, 'articles-offset-vector.md'))
  const expected = JSON.parse(readFileSync(join(vecDir, 'articles-offset-vector.expected.json'), 'utf8')) as {
    path: string; blocks: Array<{ index: number; start: number; end: number; sha256_of_range: string }>
  }
  const IMGSRC = '../../assets/blog/a.png'
  const LONG = 'é'.repeat(5000) // 10000 bytes, over SNAPSHOT_MAX (8 KiB)
  const LONGMD = `---\ntitle: "Hosszú"\ntranslationKey: offs-long\n---\n\n${LONG} ![kép](${IMGSRC})\n\nRövid bekezdés.\n`
  const BADUTF = Buffer.concat([
    Buffer.from('---\ntitle: "T"\ntranslationKey: offs-bin\n---\n\nBájt: ', 'utf8'), Buffer.from([0xff]), Buffer.from('.\n\nMásik.\n', 'utf8'),
  ])
  const EXACT_V1 = '---\ntitle: "E"\ntranslationKey: offs-exact\n---\n\nAlfa bekezdés.\n\nBéta bekezdés.\n'
  const CSS = { 'src/styles/global.css': 'body { color: #111; }\n' }
  const VEC_PATH = expected.path

  beforeAll(() => {
    git('checkout', '-q', '-b', 'content/blog-offs', 'main')
    commit({ [VEC_PATH]: vecBytes, 'src/content/blog/offs-old.md': vecBytes, 'src/content/blog/offs-long.md': LONGMD, 'src/content/blog/offs-bin.md': BADUTF, ...CSS }, 'offs v1')
    git('checkout', '-q', '-b', 'content/blog-offs-ex', 'main')
    commit({ 'src/content/blog/offs-exact.md': EXACT_V1, ...CSS }, 'offs-exact v1')
    git('checkout', '-q', 'content/blog-chg')
    const reg = (key: string, branch: string, hu_path: string): void => {
      expect(registry.upsertEntry({ key, branch, hu_path }, 'brainy').ok, key).toBe(true)
    }
    reg('offs-post', 'content/blog-offs', VEC_PATH)
    reg('offs-old', 'content/blog-offs', 'src/content/blog/offs-old.md')
    reg('offs-long', 'content/blog-offs', 'src/content/blog/offs-long.md')
    reg('offs-bin', 'content/blog-offs', 'src/content/blog/offs-bin.md')
    reg('offs-exact', 'content/blog-offs-ex', 'src/content/blog/offs-exact.md')
  })

  const submit = (key: string, hash: string, items: unknown[]) => post(`/api/articles/${key}/changes`, { version_hash: hash, items })
  const batchOf = async (id: string): Promise<any> => (await get(`/api/articles/changes/${id}`, 'agent:lapszabasz')).json()

  it('a csere on the second duplicate stores the second range, the note on the first stores the first; bytes equal the snapshot', async () => {
    const a = await article('offs-post')
    const dups = a.hu.blocks.filter((b: any) => b.md.startsWith('Ismétlődő'))
    expect(dups).toHaveLength(2)
    expect(dups[1].id).toBe(`${dups[0].id}-2`)
    const r = await submit('offs-post', a.hash, [
      { lang: 'hu', anchor: dups[1].id, kind: 'csere', text: 'Új ismétlődő bekezdés.' },
      { lang: 'hu', anchor: dups[0].id, kind: 'megjegyzes', text: 'az első' },
    ])
    expect(r.status).toBe(200)
    const batch = await batchOf((await r.json()).batch_id)
    const [second, first] = batch.items
    expect([second.path, second.start, second.end]).toEqual([VEC_PATH, expected.blocks[4]!.start, expected.blocks[4]!.end])
    expect([first.path, first.start, first.end]).toEqual([VEC_PATH, expected.blocks[3]!.start, expected.blocks[3]!.end])
    expect(second.anchor).toBe(dups[1].id)
    for (const it of batch.items) {
      expect(vecBytes.subarray(it.start, it.end).toString('utf8')).toBe(it.snapshot)
      expect(it.snapshot).toBe(dups[0].md)
    }
  })

  it('the stored snapshot of every block equals the expected vector bytes (also the CRLF block, untouched)', async () => {
    const a = await article('offs-post')
    const crlf = a.hu.blocks[5]
    expect(crlf.md).toContain('\r\n')
    const r = await submit('offs-post', a.hash, [{ lang: 'hu', anchor: crlf.id, kind: 'megjegyzes', text: 'crlf' }])
    expect(r.status).toBe(200)
    const it = (await batchOf((await r.json()).batch_id)).items[0]
    expect([it.start, it.end]).toEqual([expected.blocks[5]!.start, expected.blocks[5]!.end])
    expect(it.snapshot).toBe(vecBytes.subarray(it.start, it.end).toString('utf8'))
    expect(it.snapshot).toBe(crlf.md)
  })

  it('csere text with a leading or trailing line break is 400 edge_newline; the one-block check stays', async () => {
    const a = await article('offs-post')
    const anchor = a.hu.blocks[1].id
    for (const text of ['Szöveg.\n', '\nSzöveg.', ' \nSzöveg.', 'Szöveg.\n  ']) {
      const r = await submit('offs-post', a.hash, [{ lang: 'hu', anchor, kind: 'csere', text }])
      expect([r.status, String((await r.json()).error).split(':')[0]], JSON.stringify(text)).toEqual([400, 'edge_newline'])
    }
    // A carriage return never reaches the edge check: the control-character check refuses it first.
    // So does an unpaired surrogate, which has no UTF-8 form (S6 B3).
    for (const text of ['Szöveg.\r\n', '\r\nSzöveg.', 'Szöveg \ud800.', '\udc00Szöveg.']) {
      const r = await submit('offs-post', a.hash, [{ lang: 'hu', anchor, kind: 'csere', text }])
      expect([r.status, String((await r.json()).error).split(':')[0]], JSON.stringify(text)).toEqual([400, 'bad_text_chars'])
    }
    const two = await submit('offs-post', a.hash, [{ lang: 'hu', anchor, kind: 'csere', text: 'Egy.\n\nKettő.' }])
    expect([two.status, String((await two.json()).error).split(':')[0]]).toEqual([400, 'egy_bekezdes'])
    const ok = await submit('offs-post', a.hash, [{ lang: 'hu', anchor, kind: 'csere', text: 'Két\nsoros.' }])
    expect(ok.status).toBe(200)
  })

  it('an over-long block (> 8 KiB) refuses megjegyzes and csere, never stores a cut-off snapshot; a short block of the same file works', async () => {
    const { imageId } = await import('../web/articles/blocks.js')
    const a = await article('offs-long')
    const [long, short] = a.hu.blocks
    expect(Buffer.byteLength(long.md, 'utf8')).toBeGreaterThan(8 * 1024)
    for (const kind of ['megjegyzes', 'csere']) {
      const r = await submit('offs-long', a.hash, [{ lang: 'hu', anchor: long.id, kind, text: 'x' }])
      expect([r.status, String((await r.json()).error).split(':')[0]], kind).toEqual([400, 'block_too_long'])
    }
    // an image note inside the long block: no range to give, so no offsets, and the snapshot is the image src
    const img = await submit('offs-long', a.hash, [{ lang: 'hu', anchor: imageId(IMGSRC), kind: 'kep_megjegyzes', text: 'kép' }])
    expect(img.status).toBe(200)
    const kep = (await batchOf((await img.json()).batch_id)).items[0]
    expect(kep.snapshot).toBe(IMGSRC)
    expect([kep.path, kep.start, kep.end]).toEqual([undefined, undefined, undefined])
    const ok = await submit('offs-long', a.hash, [{ lang: 'hu', anchor: short.id, kind: 'megjegyzes', text: 'rövid' }])
    expect(ok.status).toBe(200)
    const it = (await batchOf((await ok.json()).batch_id)).items[0]
    expect(it.snapshot).toBe(short.md)
    expect(it.end - it.start).toBe(Buffer.byteLength(short.md, 'utf8'))
  })

  it('a file without offsets (invalid UTF-8) refuses megjegyzes with offsets_unavailable', async () => {
    const a = await article('offs-bin')
    const r = await submit('offs-bin', a.hash, [{ lang: 'hu', anchor: a.hu.blocks[1].id, kind: 'megjegyzes', text: 'x' }])
    expect([r.status, String((await r.json()).error).split(':')[0]]).toEqual([400, 'offsets_unavailable'])
  })

  it('a batch on disk from before the offsets existed still views: no path/start/end, statuses computed, exact only where it applies', async () => {
    const { blockId } = await import('../web/articles/blocks.js')
    const a = await article('offs-old')
    const last = a.hu.blocks[6]
    const second = a.hu.blocks[1]
    const item = (id: string, over: Record<string, unknown>) => ({ id, lang: 'hu', anchor: last.id, kind: 'megjegyzes', text: 'régi', snapshot: 'régi pillanatkép', index: 0, ...over })
    mkdirSync(join(storeDir, 'article-changes'), { recursive: true })
    writeFileSync(join(storeDir, 'article-changes', 'offs-old.json'), JSON.stringify({
      key: 'offs-old',
      batches: [{
        id: '1111222233334444', key: 'offs-old', version_hash: 'a'.repeat(64), commit: '', created_at: '2026-12-01T10:00:00.000Z', created_by: 'owner', status: 'open',
        items: [
          item('aaaaaaaa', {}),
          item('bbbbbbbb', { kind: 'csere', text: last.md, text_norm_id: blockId(last.md), index: 1 }),
          item('cccccccc', { kind: 'csere', anchor: second.id, text: `${second.md}   `, text_norm_id: blockId(second.md), index: 2 }),
        ],
        block_index: { hu: [] },
      }],
    }))
    const view = (await article('offs-old')).changes.find((c: any) => c.id === '1111222233334444')
    expect(view).toBeDefined()
    expect(view.items.map((i: any) => [i.status, i.exact])).toEqual([['nyitott', undefined], ['bekerult', true], ['bekerult', false]])
    for (const i of view.items) expect([i.path, i.start, i.end]).toEqual([undefined, undefined, undefined])
  })

  it('exact is false when the article holds a normalized-equal but not byte-equal block, true when byte-equal, absent while open', async () => {
    const a = await article('offs-exact')
    const [alfa, beta] = a.hu.blocks
    const r = await submit('offs-exact', a.hash, [
      { lang: 'hu', anchor: alfa.id, kind: 'csere', text: 'Alfa ÚJ.' },
      { lang: 'hu', anchor: beta.id, kind: 'csere', text: 'Béta ÚJ.' },
    ])
    expect(r.status).toBe(200)
    const open = (await article('offs-exact')).changes[0]
    expect(open.items.map((i: any) => [i.status, i.exact])).toEqual([['nyitott', undefined], ['nyitott', undefined]])

    // v2: Alfa lands with trailing blanks (normalized-equal only), Béta lands byte for byte
    git('checkout', '-q', 'content/blog-offs-ex')
    commit({ 'src/content/blog/offs-exact.md': EXACT_V1.replace('Alfa bekezdés.', 'Alfa ÚJ.   ').replace('Béta bekezdés.', 'Béta ÚJ.') }, 'offs-exact v2')
    git('checkout', '-q', 'content/blog-chg')
    clearArticleCaches()
    const view = (await article('offs-exact')).changes[0]
    expect(view.items.map((i: any) => [i.status, i.exact])).toEqual([['bekerult', false], ['bekerult', true]])
  })

  it('GET /api/articles/changes/NOPE with the lapszabasz identity is a 4xx', async () => {
    const r = await get('/api/articles/changes/NOPE', 'agent:lapszabasz')
    expect(r.status).toBeGreaterThanOrEqual(400)
    expect(r.status).toBeLessThan(500)
  })
})

// --- frontmatter title and description as anchors (card 7b674eec, node fe3ed181) ---

const fmMod = await import('../web/articles/frontmatter.js')
const chg = await import('../web/articles/changes.js')

describe('frontmatter anchors fm-title and fm-description', () => {
  const HU_FILE = '---\ntitle: Régi cím\ndescription: "Régi \\"alcím\\" é"\ntranslationKey: fm-post\n---\n\nEgy bekezdés.\n'
  const EN_FILE = "---\ntitle: 'Old title'\ndescription: Old subtitle\ntranslationKey: fm-post\n---\n\nOne paragraph.\n"
  // a trailing comment on the title, no description at all
  const ODD_FILE = '---\ntitle: "Cím" # megjegyzés\ntranslationKey: fm-odd\n---\n\nEgy bekezdés.\n'
  const EX_V1 = '---\ntitle: "Első cím"\ndescription: Első alcím\ntranslationKey: fm-ex\n---\n\nEgy bekezdés.\n'
  const FILES = { hu: Buffer.from(HU_FILE), en: Buffer.from(EN_FILE) }
  const CP = (...codes: number[]): string => String.fromCharCode(...codes)

  beforeAll(() => {
    git('checkout', '-q', '-b', 'content/blog-fm', 'main')
    commit({ 'src/content/blog/fm-hu.md': HU_FILE, 'src/content/blog/en/fm-en.md': EN_FILE, 'src/content/blog/fm-odd.md': ODD_FILE }, 'fm v1')
    git('checkout', '-q', '-b', 'content/blog-fm-ex', 'main')
    commit({ 'src/content/blog/fm-ex.md': EX_V1 }, 'fm-ex v1')
    git('checkout', '-q', 'content/blog-chg')
    expect(registry.upsertEntry({ key: 'fm-post', branch: 'content/blog-fm', hu_path: 'src/content/blog/fm-hu.md', en_path: 'src/content/blog/en/fm-en.md' }, 'brainy').ok).toBe(true)
    expect(registry.upsertEntry({ key: 'fm-odd', branch: 'content/blog-fm', hu_path: 'src/content/blog/fm-odd.md' }, 'brainy').ok).toBe(true)
    expect(registry.upsertEntry({ key: 'fm-ex', branch: 'content/blog-fm-ex', hu_path: 'src/content/blog/fm-ex.md' }, 'brainy').ok).toBe(true)
  })

  const submit = (key: string, hash: string, items: unknown[]) => post(`/api/articles/${key}/changes`, { version_hash: hash, items })
  const batchOf = async (r: Response): Promise<any> => (await get(`/api/articles/changes/${(await r.json()).batch_id}`, 'agent:lapszabasz')).json()
  const errOf = async (r: Response): Promise<[number, string]> => [r.status, String((await r.json()).error).split(':')[0]!]
  const item = (over: Record<string, unknown>) => ({ lang: 'hu', anchor: 'fm-title', kind: 'csere', text: 'Új cím', ...over })
  /** The file with the stored yaml_value spliced at the stored byte range, parsed back. */
  const spliced = (file: Buffer, it: any): any => {
    const out = fmMod.parseFrontmatter(Buffer.concat([file.subarray(0, it.start), Buffer.from(it.yaml_value), file.subarray(it.end)]).toString('utf8'))
    expect(out.ok).toBe(true)
    return (out as any).data
  }

  it('the article answer lists the fm anchors that exist, per language; none when the key cannot take a change', async () => {
    const a = await article('fm-post')
    expect([a.hu.fmAnchors, a.en.fmAnchors]).toEqual([['fm-title', 'fm-description'], ['fm-title', 'fm-description']])
    expect((await article('fm-odd')).hu.fmAnchors).toEqual([])
  })

  it('csere HU and EN: the server derives field, stores the raw scalar and byte range, and yaml_value splices back to the typed text', async () => {
    const a = await article('fm-post')
    const r = await submit('fm-post', a.hash, [
      item({}),
      item({ anchor: 'fm-description', text: 'Új alcím' }),
      item({ lang: 'en' }),
      item({ lang: 'en', anchor: 'fm-description', text: 'New subtitle' }),
    ])
    expect(r.status).toBe(200)
    const [huT, huD, enT, enD] = (await batchOf(r)).items
    expect([huT.field, huD.field, enT.field, enD.field]).toEqual(['title', 'description', 'title', 'description'])
    expect([huT.snapshot, huD.snapshot, enT.snapshot, enD.snapshot]).toEqual(['Régi cím', '"Régi \\"alcím\\" é"', "'Old title'", 'Old subtitle'])
    expect([huT.yaml_value, huD.yaml_value, enT.yaml_value, enD.yaml_value]).toEqual(['"Új cím"', '"Új alcím"', '"Új cím"', '"New subtitle"'])
    expect([huT.text_norm_id, huT.path, enT.path]).toEqual([undefined, 'src/content/blog/fm-hu.md', 'src/content/blog/en/fm-en.md'])
    for (const [it, file] of [[huT, FILES.hu], [huD, FILES.hu], [enT, FILES.en], [enD, FILES.en]] as const) {
      expect(file.subarray(it.start, it.end).toString('utf8'), it.anchor).toBe(it.snapshot)
      const data = spliced(file, it)
      expect(data[it.field]).toBe(it.text)
      expect(data['translationKey']).toBe('fm-post')
    }
  })

  it('texts with a quote, backslash, colon, hash, leading dash and non-ASCII characters survive the splice and parse back exactly', async () => {
    const texts = ['a "b" c', 'back\\slash', '\\"', '"', 'x: y', 'z # w', '- lista', "it's", 'árvíztűrő 🔥', 'ends with \\', 'title: "x"']
    const a = await article('fm-post')
    // One csere per anchor and batch (duplicate_csere), so one batch per text.
    const items = []
    for (const text of texts) {
      const r = await submit('fm-post', a.hash, [item({ text })])
      expect(r.status, text).toBe(200)
      items.push(...(await batchOf(r)).items)
    }
    expect(items).toHaveLength(texts.length)
    for (const [i, it] of items.entries()) {
      expect(it.text).toBe(texts[i])
      expect(it.yaml_value).toBe(chg.yamlDoubleQuoted(texts[i]!))
      expect(spliced(FILES.hu, it)['title'], texts[i]).toBe(texts[i])
      expect(spliced(FILES.hu, it)['description']).toBe('Régi "alcím" é')
    }
  })

  it('two csere items on one anchor and language in one batch are 400 duplicate_csere (fm-title and a block); the same anchor in hu and en is allowed', async () => {
    const a = await article('fm-post')
    const block = a.hu.blocks[0].id
    expect(await errOf(await submit('fm-post', a.hash, [item({}), item({ text: 'Másik cím' })]))).toEqual([400, 'duplicate_csere'])
    expect(await errOf(await submit('fm-post', a.hash, [
      item({ anchor: block, text: 'Egy.' }), item({ anchor: block, text: 'Kettő.' }),
    ]))).toEqual([400, 'duplicate_csere'])
    // a csere and a note on one anchor, and the same anchor in the other language, are not duplicates
    const ok = await submit('fm-post', a.hash, [item({}), item({ lang: 'en' }), item({ anchor: block, kind: 'megjegyzes', text: 'Megjegyzés.' })])
    expect(ok.status).toBe(200)
  })

  it('csere text rules: line break, tab, control char, lone surrogate, line separator are bad_text_chars; blank is bad_text; 301 characters is fm_too_long, 300 passes', async () => {
    const a = await article('fm-post')
    const send = async (text: string) => errOf(await submit('fm-post', a.hash, [item({ text })]))
    for (const text of ['a\nb', 'a\r\nb', 'a\tb', `a${CP(0)}b`, `a${CP(1)}b`, `a${CP(0x7f)}b`, `a${CP(0x85)}b`, `a${CP(0xd800)}b`, `a${CP(0xdc00)}b`, `a${CP(0x2028)}b`, `a${CP(0x2029)}b`, `a${CP(0xfffe)}b`, `a${CP(0xffff)}b`]) {
      expect(await send(text), JSON.stringify(text)).toEqual([400, 'bad_text_chars'])
    }
    expect(await send('   ')).toEqual([400, 'bad_text'])
    expect(await send('é'.repeat(301))).toEqual([400, 'fm_too_long'])
    expect(await send('🔥'.repeat(301))).toEqual([400, 'fm_too_long'])
    expect((await submit('fm-post', a.hash, [item({ text: 'é'.repeat(300) })])).status).toBe(200)
    // a note is free text like on a paragraph: several lines and a tab are fine
    const note = await submit('fm-post', a.hash, [item({ kind: 'megjegyzes', text: 'több\nsoros\tmegjegyzés' })])
    expect(note.status).toBe(200)
    const it = (await batchOf(note)).items[0]
    expect([it.field, it.yaml_value, it.snapshot, it.text]).toEqual(['title', undefined, 'Régi cím', 'több\nsoros\tmegjegyzés'])
  })

  it('an anchor is absent (anchor_not_found) when the key has a trailing comment or is missing; a missing language, a kind mismatch, a client field and a made-up anchor are refused', async () => {
    const odd = await article('fm-odd')
    for (const anchor of ['fm-title', 'fm-description']) {
      expect(await errOf(await submit('fm-odd', odd.hash, [item({ anchor })])), anchor).toEqual([400, 'anchor_not_found'])
      expect(await errOf(await submit('fm-odd', odd.hash, [item({ anchor, kind: 'megjegyzes' })])), anchor).toEqual([400, 'anchor_not_found'])
    }
    const a = await article('fm-post')
    expect(await errOf(await submit('fm-post', a.hash, [item({ kind: 'kep_megjegyzes' })]))).toEqual([400, 'kind_anchor_mismatch'])
    expect(await errOf(await submit('fm-post', a.hash, [{ ...item({}), field: 'title' }]))).toEqual([400, 'unknown_item_field'])
    expect(await errOf(await submit('fm-post', a.hash, [item({ anchor: 'fm-author' })]))).toEqual([400, 'bad_anchor'])
    expect(await errOf(await submit('fm-odd', odd.hash, [item({ lang: 'en' })]))).toEqual([400, 'bad_lang'])
  })

  it('status and exact against newer commits: bekerult with exact false for another quoting, exact true for the stored bytes, hianyzik for another text, notes go modositva', async () => {
    const a = await article('fm-ex')
    const r = await submit('fm-ex', a.hash, [item({ text: 'Új cím' }), item({ anchor: 'fm-description', kind: 'megjegyzes', text: 'rövidebb legyen' })])
    expect(r.status).toBe(200)
    const view = async () => (await article('fm-ex')).changes[0].items.map((i: any) => [i.status, i.exact])
    expect(await view()).toEqual([['nyitott', undefined], ['nyitott', undefined]])
    const land = (title: string, desc: string, msg: string): void => {
      git('checkout', '-q', 'content/blog-fm-ex')
      commit({ 'src/content/blog/fm-ex.md': `---\ntitle: ${title}\ndescription: ${desc}\ntranslationKey: fm-ex\n---\n\nEgy bekezdés.\n` }, msg)
      git('checkout', '-q', 'content/blog-chg')
      clearArticleCaches()
    }
    land('Új cím', 'Első alcím', 'fm-ex plain')
    expect(await view()).toEqual([['bekerult', false], ['nyitott', undefined]])
    land('Egészen más', 'Első alcím', 'fm-ex other')
    expect(await view()).toEqual([['hianyzik', undefined], ['nyitott', undefined]])
    land('"Új cím"', 'Új alcím', 'fm-ex exact')
    expect(await view()).toEqual([['bekerult', true], ['modositva', undefined]])
  })

  it('a naive yaml_value (no escaping) fails the roundtrip check; the real quoting and a different key set are judged correctly', () => {
    const head = Buffer.from('---\ntitle: Régi\ndescription: alcím\n---\n')
    const start = head.indexOf('Régi')
    const range = { start, end: start + Buffer.byteLength('Régi') }
    const ok = (text: string, yamlValue: string): boolean => chg.fmRoundtrips(head, range, 'title', text, yamlValue)
    for (const text of ['say "hi"', 'back\\slash', 'a\nb: c', 'tail\\']) {
      expect(ok(text, `"${text}"`), `naive ${JSON.stringify(text)}`).toBe(false)
      expect(ok(text, chg.yamlDoubleQuoted(text)), `quoted ${JSON.stringify(text)}`).toBe(text.includes('\n') ? false : true)
    }
    // a value that parses but reads back differently from the typed text is refused too
    expect(ok('Más', '"Régi"')).toBe(false)
  })
})
