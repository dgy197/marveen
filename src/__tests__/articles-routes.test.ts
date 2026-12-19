// Article review routes (card 7b674eec, node S2) through a real HTTP server over a
// temp git repo built here. The auth gate is not part of the harness (as in
// video-review.test.ts): requiresAuth is asserted for every path, and ctx.auth is
// injected the way the gate would set it (a claimed X-Agent-Id on the shared
// token). vault-acl is the REAL one; only the key store behind it is stubbed.
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest'
import http from 'node:http'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync, rmSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'

const base = realpathSync(mkdtempSync(join(tmpdir(), 'marveen-articles-routes-')))
const projectRoot = join(base, 'project')
const storeDir = join(projectRoot, 'store')
const repo = join(base, 'site')
mkdirSync(join(projectRoot, 'agents', 'kommunikacio'), { recursive: true })
mkdirSync(join(projectRoot, 'agents', 'lapszabasz'), { recursive: true })
mkdirSync(storeDir, { recursive: true })
writeFileSync(join(projectRoot, 'agents', 'kommunikacio', 'linkedin.md'), 'LinkedIn szöveg\nmásodik sor')
writeFileSync(join(projectRoot, 'agents', 'lapszabasz', 'fb.md'), 'FB szöveg')

const h = vi.hoisted(() => ({
  env: {} as Record<string, string>,
  keys: { 'key-brainy': 'brainy', 'key-lapszabasz': 'lapszabasz', 'key-iroda': 'iroda' } as Record<string, string>,
  log: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}))
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), PROJECT_ROOT: projectRoot, STORE_DIR: storeDir }))
vi.mock('../env.js', () => ({ readEnvFile: () => ({ ...h.env }) }))
vi.mock('../settings-store.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../settings-store.js')>()), getEffectiveSettingValue: () => '' }))
vi.mock('../web/agent-send-keys.js', () => ({
  AGENT_SEND_KEY_MAX_LEN: 128,
  resolveAgentSendKey: (raw: unknown) => (typeof raw === 'string' && h.keys[raw] ? { agentId: h.keys[raw], which: 'current' } : null),
}))
vi.mock('../logger.js', () => {
  const l: any = { ...h.log }
  l.child = () => l
  return { logger: l }
})

const db = await import('../db.js')
const { tryHandleArticles, clearArticleCaches } = await import('../web/routes/articles.js')
const registry = await import('../web/articles/registry.js')
const { requiresAuth } = await import('../web/auth-gate.js')
const liveReader = await import('../web/articles/git-reader.js')
const { loadBatches } = await import('../web/articles/changes.js')

// --- the temp website repo --------------------------------------------------------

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

const COVER = Buffer.from('RIFF....WEBPcover-bytes')
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3])
const POST = [
  '---',
  'title: "Teszt cikk"',
  'description: "Leírás"',
  'publishDate: 2026-12-08',
  'author: Fireeng Kft.',
  'tags: [tuzvedelem, teszt]',
  'cover: ../../assets/blog/cover.webp',
  'coverAlt: "Borító"',
  'coverCaption: "Felirat"',
  'draft: true',
  'lang: hu',
  'translationKey: test-post',
  'forrasok:',
  '  - cim: "Forrás egy"',
  '    url: https://example.test/a',
  '  - cim: "Rossz url"',
  '    url: javascript:alert(1)',
  '---',
  '',
  '## Első fejezet',
  '',
  'Ez egy **félkövér** bekezdés [linkkel](https://example.test/x) és ![kép](../../assets/blog/a.png) képpel.',
  '',
  '<figure>',
  '<img src="../../assets/blog/a.png" alt="Ábra">',
  '<figcaption>Felirat</figcaption>',
  '</figure>',
  '',
  '<script>alert(1)</script>',
  '',
  '- egy',
  '- kettő',
  '',
  '| A | B |',
  '|---|---|',
  '| 1 | 2 |',
  '',
  '![hiányzó](../../assets/blog/gone.png)',
  '',
  '![svg](../../assets/blog/evil.svg)',
  '',
  '![külső](https://img.example.test/e.png)',
  '',
].join('\n')
// The EN file sits one folder deeper, so its relative image paths gain one `../`.
const POST_EN = POST.replace('title: "Teszt cikk"', 'title: "Test article"').replace('lang: hu', 'lang: en').replaceAll('../../assets/', '../../../assets/')
const BROKEN = '---\ntitle: &anchor "x"\n---\n\nbody\n'

let firstCommit = ''
const BARE = join(base, 'origin.git')
beforeAll(() => {
  // card fe3ed181 (B2): the article answers carry the publish state, read from the approvals table.
  db.initDatabase(':memory:')
  mkdirSync(repo)
  git('init', '-q')
  git('symbolic-ref', 'HEAD', 'refs/heads/main')
  git('config', 'user.name', 'Test')
  git('config', 'user.email', 'test@example.invalid')
  // commit.gpgsign is not set here: the live-fetch allowlist (card 3bbe3588) refuses any other repo-local key; GIT_ENV already isolates the global config.
  firstCommit = commit({ 'README.md': 'site\n' }, 'init')
  // The live branch is read from `origin` (card 3bbe3588): a local bare file remote, no network.
  mkdirSync(BARE)
  execFileSync('git', ['-C', BARE, 'init', '--bare', '-q'], { env: GIT_ENV, stdio: 'ignore' })
  git('remote', 'add', 'origin', BARE)
  ;(liveReader as any).__setLiveFetchTestPolicy?.({ allowFile: true })
  git('push', '-q', 'origin', 'main:main')
  git('checkout', '-q', '-b', 'content/blog-test')
  commit({
    'src/content/blog/post.md': POST,
    'src/content/blog/en/post.md': POST_EN,
    'src/content/blog/broken.md': BROKEN,
    'src/assets/blog/cover.webp': COVER,
    'src/assets/blog/a.png': PNG,
    'src/assets/blog/evil.svg': '<svg onload="alert(1)"/>',
    'src/styles/global.css': '@import "./fonts.css";\n@import url("https://fonts.example.test/x.css");\nbody { color: #111; }\n',
    'src/styles/fonts.css': '.fonts-only { font-family: X }\n',
    'src/components/BlogDetail.astro': '---\nconst x = 1\n---\n<div class="blog-detail-x"></div>\n<style>\n.blog-detail-x { margin: 0 }\n</style>\n',
  }, 'post')
  h.env['ARTICLES_REPO'] = repo
  const ok = registry.upsertEntry({
    key: 'test-post',
    branch: 'content/blog-test',
    hu_path: 'src/content/blog/post.md',
    en_path: 'src/content/blog/en/post.md',
    social: { linkedin: 'agents/kommunikacio/linkedin.md', facebook: 'agents/lapszabasz/fb.md' },
    pr: 12,
  }, 'brainy')
  expect(ok.ok).toBe(true)
  expect(registry.upsertEntry({ key: 'no-branch', branch: 'content/blog-missing', hu_path: 'src/content/blog/no-branch.md' }, 'brainy').ok).toBe(true)
  expect(registry.upsertEntry({ key: 'broken-post', branch: 'content/blog-test', hu_path: 'src/content/blog/broken.md' }, 'brainy').ok).toBe(true)
})

let server: http.Server
let origin = ''
beforeAll(async () => {
  server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    // What the gate does for the shared token: the claimed X-Agent-Id rides along, never authenticated.
    const claim = req.headers['x-agent-id']
    const kind = req.headers['x-test-auth-kind'] === 'session' ? 'session' : 'token'
    const auth = kind === 'session' ? { kind: 'session' as const, user: 'owner' } : { kind: 'token' as const, ...(typeof claim === 'string' ? { agent: claim } : {}) }
    const ctx: any = { req, res, path: url.pathname, method: req.method ?? 'GET', url, auth }
    if (!(await tryHandleArticles(ctx))) { res.writeHead(404); res.end() }
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()))
  origin = `http://127.0.0.1:${(server.address() as any).port}`
})
afterAll(() => { server.close(); rmSync(base, { recursive: true, force: true }) })

const get = (p: string, headers: Record<string, string> = {}) => fetch(origin + p, { headers })
const post = (p: string, body: unknown, headers: Record<string, string> = {}, ct = 'application/json') =>
  fetch(origin + p, { method: 'POST', headers: { 'Content-Type': ct, ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) })

const REG_BODY = { key: 'new-post', branch: 'content/blog-new', hu_path: 'src/content/blog/new.md', status: 'vazlat' }

describe('auth surface', () => {
  it('every articles path is behind the dashboard auth gate (no exemption, assets ride the session cookie)', () => {
    for (const [p, m] of [
      ['/api/articles', 'GET'], ['/api/articles/test-post', 'GET'], ['/api/articles/test-post/asset/img-cover', 'GET'],
      ['/api/articles/registry', 'POST'], ['/api/articles/registry', 'GET'], ['/api/articles/live-status', 'GET'],
    ] as const) {
      expect(requiresAuth(p, m), `${m} ${p}`).toBe(true)
    }
  })
  it('does not answer paths outside /api/articles', async () => {
    expect((await get('/api/articlesx')).status).toBe(404)
    expect((await get('/api/other')).status).toBe(404)
  })
})

describe('GET /api/articles/live-status (card 3bbe3588)', () => {
  const noCache = () => liveReader.__resetLiveFetchCache()
  it('(g) ok: the live branch commit as origin has it', async () => {
    noCache()
    const r = await get('/api/articles/live-status')
    expect(r.status).toBe(200)
    expect(await r.json()).toEqual({ ok: true, branch: 'main', live_commit: firstCommit })
  })

  it('(g) error shapes: unreachable origin, branch missing on origin, unsafe configured branch', async () => {
    try {
      git('remote', 'set-url', 'origin', join(base, 'no-such-origin.git'))
      noCache()
      let r = await get('/api/articles/live-status')
      expect(r.status).toBe(200)
      expect(await r.json()).toEqual({ ok: false, branch: 'main', error: 'live_fetch_failed' })
    } finally {
      git('remote', 'set-url', 'origin', BARE)
    }
    h.env['ARTICLES_LIVE_BRANCH'] = 'not-on-origin'
    try {
      noCache()
      let r = await get('/api/articles/live-status')
      expect(await r.json()).toEqual({ ok: false, branch: 'not-on-origin', error: 'live_branch_missing' })
      h.env['ARTICLES_LIVE_BRANCH'] = '-bad'
      r = await get('/api/articles/live-status')
      expect(r.status).toBe(200)
      expect(await r.json()).toMatchObject({ ok: false, error: 'live_branch_missing' })
    } finally {
      delete h.env['ARTICLES_LIVE_BRANCH']
    }
  })

  it('(g) the key live-status cannot be registered (it is a route segment)', async () => {
    const r = await post('/api/articles/registry', { ...REG_BODY, key: 'live-status' }, { 'X-Agent-Key': 'key-brainy' })
    expect(r.status).toBe(400)
    expect(await r.json()).toMatchObject({ error: 'reserved_key' })
  })
})

describe('503 when the feature is not configured', () => {
  it('list, article, asset and registry write all answer 503', async () => {
    const saved = h.env['ARTICLES_REPO']
    h.env['ARTICLES_REPO'] = join(base, 'not-a-repo')
    try {
      for (const r of [
        await get('/api/articles'), await get('/api/articles/test-post'), await get('/api/articles/test-post/asset/img-cover?v=x'),
        await post('/api/articles/registry', REG_BODY, { 'X-Agent-Key': 'key-brainy' }),
      ]) {
        expect(r.status).toBe(503)
        expect(await r.json()).toEqual({ error: 'articles_not_configured' })
      }
    } finally {
      h.env['ARTICLES_REPO'] = saved!
    }
  })
})

describe('read API', () => {
  it('list: key, HU title, status, 12-char commit, pr; a missing branch is reported per row', async () => {
    const r = await get('/api/articles')
    expect(r.status).toBe(200)
    const rows = (await r.json()).articles as any[]
    const row = rows.find((x) => x.key === 'test-post')
    expect(row).toMatchObject({ key: 'test-post', title: 'Teszt cikk', status: 'vazlat', pr: 12 })
    expect(row.commit).toBe(git('rev-parse', 'content/blog-test').slice(0, 12))
    expect(typeof row.updated_at).toBe('string')
    expect(rows.find((x) => x.key === 'no-branch')).toMatchObject({ title: null, commit: null, error: 'branch_not_found' })
  })

  it('article: commit, hash, HU and EN blocks with sanitised html, images, social text, site css', async () => {
    const r = await get('/api/articles/test-post')
    expect(r.status).toBe(200)
    expect(r.headers.get('cache-control')).toContain('no-store')
    const text = await r.text()
    const a = JSON.parse(text)
    expect(a.commit).toBe(git('rev-parse', 'content/blog-test'))
    expect(a.shortCommit).toBe(a.commit.slice(0, 12))
    expect(a.hash).toMatch(/^[0-9a-f]{64}$/)
    expect(a.status).toBe('vazlat')
    expect(a.pr).toBe(12)
    expect(a.hu.meta).toMatchObject({ title: 'Teszt cikk', lang: 'hu', tags: ['tuzvedelem', 'teszt'] })
    expect(a.hu.meta.forrasok).toEqual([{ cim: 'Forrás egy', url: 'https://example.test/a' }, { cim: 'Rossz url', url: '' }])
    expect(a.en.meta).toMatchObject({ title: 'Test article', lang: 'en' })
    expect(a.hu.blocks.length).toBeGreaterThanOrEqual(9)
    const kinds = a.hu.blocks.map((b: any) => b.kind)
    expect(kinds).toEqual(expect.arrayContaining(['heading', 'paragraph', 'html', 'list', 'table']))
    for (const b of a.hu.blocks) {
      expect(b.id).toMatch(/^b-[0-9a-f]{12}(?:-\d+)?$/)
      expect(b.html.startsWith(`<section class="ab" data-block="${b.id}">`)).toBe(true)
    }
    const all = a.hu.blocks.map((b: any) => b.html).join('')
    expect(all).not.toContain('<script')
    expect(all).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
    expect(all).toContain('<strong>félkövér</strong>')
    expect(all).toContain(`/api/articles/test-post/asset/`)
    expect(all).toContain(`?v=${a.hash}`)
    // the cover, an inline image, and the hostile or unreadable ones
    expect(a.hu.cover).toMatchObject({ id: 'img-cover', alt: 'Borító', caption: 'Felirat', assetUrl: `/api/articles/test-post/asset/img-cover?v=${a.hash}` })
    const bySrc = (s: string) => a.images.find((i: any) => i.src === s)
    expect(bySrc('../../assets/blog/a.png')).toMatchObject({ external: false, missing: false })
    expect(bySrc('../../assets/blog/a.png').assetUrl).toContain('/asset/img-')
    expect(bySrc('../../assets/blog/gone.png')).toMatchObject({ missing: true, assetUrl: null })
    expect(bySrc('https://img.example.test/e.png')).toMatchObject({ external: true, assetUrl: null })
    expect(a.errors.some((e: string) => e.startsWith('external_image'))).toBe(true)
    expect(a.social.linkedin).toEqual({ text: 'LinkedIn szöveg\nmásodik sor', truncated: false })
    expect(a.social.facebook).toEqual({ text: 'FB szöveg', truncated: false })
    // site css: global.css without @import, plus the BlogDetail style block; fonts.css is NOT included
    expect(a.siteCss).toContain('body { color: #111; }')
    expect(a.siteCss).toContain('.blog-detail-x { margin: 0 }')
    expect(a.siteCss).not.toContain('@import')
    expect(a.siteCss).not.toContain('fonts-only')
    expect(a.siteCss).not.toContain('const x = 1')
  })

  it('no absolute filesystem path or repo path appears in any article JSON', async () => {
    for (const p of ['/api/articles', '/api/articles/test-post']) {
      const text = await (await get(p)).text()
      expect(text).not.toContain(repo)
      expect(text).not.toContain(projectRoot)
      expect(text).not.toContain(base)
      expect(text).not.toMatch(/"\/(?:Users|private|var|tmp|home|Volumes)\//)
    }
  })

  it('404 for an unknown key and for a key that cannot exist; 405 for a write method', async () => {
    expect((await get('/api/articles/nope')).status).toBe(404)
    expect((await get('/api/articles/Bad_Key')).status).toBe(404)
    expect((await get('/api/articles/test-post/other')).status).toBe(404)
    expect((await get('/api/articles/..%2Fetc')).status).toBe(404)
    const r = await fetch(origin + '/api/articles/test-post', { method: 'DELETE' })
    expect(r.status).toBe(405)
    expect(r.headers.get('allow')).toBe('GET')
  })

  it('a registered branch that does not exist is 404, a broken frontmatter is 422', async () => {
    const a = await get('/api/articles/no-branch')
    expect(a.status).toBe(404)
    expect(await a.json()).toEqual({ error: 'branch_not_found' })
    const b = await get('/api/articles/broken-post')
    expect(b.status).toBe(422)
    expect(await b.json()).toEqual({ error: 'frontmatter_invalid' })
  })
})

describe('asset route', () => {
  async function version(): Promise<{ hash: string; images: any[] }> {
    return (await (await get('/api/articles/test-post')).json()) as { hash: string; images: any[] }
  }

  it('serves the cover bytes from git with the image type, nosniff and a private cache', async () => {
    const { hash } = await version()
    const r = await get(`/api/articles/test-post/asset/img-cover?v=${hash}`)
    expect(r.status).toBe(200)
    expect(r.headers.get('content-type')).toBe('image/webp')
    expect(r.headers.get('x-content-type-options')).toBe('nosniff')
    expect(r.headers.get('cache-control')).toContain('private')
    expect(r.headers.get('content-security-policy')).toContain("default-src 'none'")
    expect(Buffer.from(await r.arrayBuffer()).equals(COVER)).toBe(true)
  })

  it('serves an inline image by its id (png)', async () => {
    const { hash, images } = await version()
    const png = images.find((i) => i.src === '../../assets/blog/a.png')
    const r = await get(`/api/articles/test-post/asset/${png.id}?v=${hash}`)
    expect(r.status).toBe(200)
    expect(r.headers.get('content-type')).toBe('image/png')
    expect(Buffer.from(await r.arrayBuffer()).equals(PNG)).toBe(true)
  })

  it('refuses an extension outside the allowlist (svg), an external image, a missing file, an odd id', async () => {
    const { hash, images } = await version()
    const id = (src: string): string => images.find((i) => i.src === src).id
    // An svg is not an image type any more (card fe3ed181 BE3): it never resolves, so it gets no asset id at all.
    expect(images.find((i) => i.src === '../../assets/blog/evil.svg')).toBeUndefined()
    expect((await get(`/api/articles/test-post/asset/${id('https://img.example.test/e.png')}?v=${hash}`)).status).toBe(404)
    expect((await get(`/api/articles/test-post/asset/${id('../../assets/blog/gone.png')}?v=${hash}`)).status).toBe(404)
    expect((await get(`/api/articles/test-post/asset/img-000000000000?v=${hash}`)).status).toBe(404)
    for (const bad of ['..', 'img-cover.png', 'IMG-COVER', 'img-zzzzzzzzzzzz', '%2e%2e']) {
      expect((await get(`/api/articles/test-post/asset/${bad}?v=${hash}`)).status, bad).toBe(404)
    }
  })

  it('a missing ?v is 400 and a wrong ?v is 409', async () => {
    expect((await get('/api/articles/test-post/asset/img-cover')).status).toBe(400)
    const wrong = await get('/api/articles/test-post/asset/img-cover?v=' + '0'.repeat(64))
    expect(wrong.status).toBe(409)
    expect(await wrong.json()).toEqual({ error: 'version_changed' })
    expect((await get('/api/articles/test-post/asset/img-cover?v=short')).status).toBe(409)
  })

  it('after the branch moves, the old ?v is 409 and the new hash serves the new bytes (one version per request)', async () => {
    const before = await version()
    const NEW_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 9, 9, 9])
    commit({ 'src/assets/blog/a.png': NEW_PNG }, 'change image')
    clearArticleCaches()
    const after = await version()
    expect(after.hash).not.toBe(before.hash)
    expect((await get(`/api/articles/test-post/asset/img-cover?v=${before.hash}`)).status).toBe(409)
    const png = after.images.find((i) => i.src === '../../assets/blog/a.png')
    const r = await get(`/api/articles/test-post/asset/${png.id}?v=${after.hash}`)
    expect(Buffer.from(await r.arrayBuffer()).equals(NEW_PNG)).toBe(true)
  })
})

describe('POST /api/articles/registry', () => {
  const storeFile = (): string => join(storeDir, 'article-registry.json')

  it('refuses a caller without a valid key: shared token alone, a claimed id, a wrong or unknown key, the owner session', async () => {
    h.log.warn.mockClear()
    const cases: Array<[string, Record<string, string>]> = [
      ['no key, no claim', {}],
      ['claim brainy, no key', { 'X-Agent-Id': 'brainy' }],
      ['claim lapszabasz, no key', { 'X-Agent-Id': 'lapszabasz' }],
      ['key of an agent not allowed', { 'X-Agent-Key': 'key-iroda', 'X-Agent-Id': 'iroda' }],
      ['key of brainy, claim says lapszabasz (mismatch)', { 'X-Agent-Key': 'key-brainy', 'X-Agent-Id': 'lapszabasz' }],
      ['unknown key', { 'X-Agent-Key': 'key-bogus', 'X-Agent-Id': 'brainy' }],
      ['empty key', { 'X-Agent-Key': '', 'X-Agent-Id': 'brainy' }],
      ['owner session', { 'x-test-auth-kind': 'session' }],
    ]
    for (const [name, headers] of cases) {
      const r = await post('/api/articles/registry', REG_BODY, headers)
      expect(r.status, name).toBe(403)
      expect(await r.json(), name).toEqual({ error: 'signer_not_allowed' })
    }
    expect(registry.getEntry('new-post')).toBeNull()
    expect(h.log.warn).toHaveBeenCalled()
    expect(JSON.stringify(h.log.warn.mock.calls)).not.toContain('key-')
  })

  it('accepts a valid key of brainy or lapszabasz; the stored author is the SIGNED agent, not the body or the claim', async () => {
    h.log.info.mockClear()
    const r = await post('/api/articles/registry', { ...REG_BODY, updated_by: 'someone-else' }, { 'X-Agent-Key': 'key-brainy' })
    expect(r.status).toBe(400) // unknown field: the author cannot be set from the body
    expect(await r.json()).toEqual({ error: 'unknown_field: updated_by' })

    const ok = await post('/api/articles/registry', REG_BODY, { 'X-Agent-Key': 'key-brainy', 'X-Agent-Id': 'brainy' })
    expect(ok.status).toBe(200)
    const j = await ok.json()
    expect(j.ok).toBe(true)
    expect(j.entry).toMatchObject({ key: 'new-post', branch: 'content/blog-new', status: 'vazlat', updated_by: 'brainy' })
    expect(registry.getEntry('new-post')).toMatchObject({ updated_by: 'brainy' })

    const second = await post('/api/articles/registry', { key: 'new-post', status: 'langesz_atnezte', pr: 7 }, { 'X-Agent-Key': 'key-lapszabasz' })
    expect(second.status).toBe(200)
    expect((await second.json()).entry).toMatchObject({ status: 'langesz_atnezte', pr: 7, updated_by: 'lapszabasz', branch: 'content/blog-new' })

    // audit: who (the signed agent), which key, which fields; never the credential
    const lines = h.log.info.mock.calls.filter((c) => c[1] === 'Article registry write')
    expect(lines).toHaveLength(2)
    expect(lines[0]![0]).toMatchObject({ agent: 'brainy', key: 'new-post', created: true })
    expect(lines[0]![0].fields).toEqual(expect.arrayContaining(['branch', 'hu_path', 'key', 'status']))
    expect(lines[1]![0]).toMatchObject({ agent: 'lapszabasz', key: 'new-post', created: false, fields: ['pr', 'status'] })
    expect(JSON.stringify(h.log.info.mock.calls)).not.toContain('key-brainy')
    expect(JSON.stringify(h.log.info.mock.calls)).not.toContain('key-lapszabasz')
  })

  it('the registry file stays private (0600) and holds no credential', () => {
    expect(statSync(storeFile()).mode & 0o777).toBe(0o600)
    const text = readFileSync(storeFile(), 'utf8')
    expect(text).not.toContain('key-')
    expect(JSON.parse(text).entries.some((e: any) => e.key === 'new-post')).toBe(true)
  })

  it('415 for a non-JSON body (from a valid signer), 400 for bad JSON, 413 over 16 KiB', async () => {
    const hdr = { 'X-Agent-Key': 'key-brainy' }
    const r415 = await post('/api/articles/registry', JSON.stringify(REG_BODY), hdr, 'text/plain')
    expect(r415.status).toBe(415)
    expect(await r415.json()).toEqual({ error: 'content_type_must_be_json' })
    expect((await post('/api/articles/registry', '{not json', hdr)).status).toBe(400)
    const big = await post('/api/articles/registry', JSON.stringify({ key: 'big-post', pad: 'x'.repeat(17 * 1024) }), hdr)
    expect(big.status).toBe(413)
    expect(registry.getEntry('big-post')).toBeNull()
  })

  it('S1 validation errors come back as 400; the key "registry" is reserved; GET is 405', async () => {
    const hdr = { 'X-Agent-Key': 'key-brainy' }
    for (const [body, error] of [
      [{ ...REG_BODY, key: 'x', branch: 'main' }, 'bad_branch'],
      [{ ...REG_BODY, key: 'x', hu_path: '../etc/passwd' }, 'bad_hu_path'],
      [{ ...REG_BODY, key: 'x', status: 'bogus' }, 'bad_status'],
      [{ ...REG_BODY, key: 'x', social: { linkedin: 'agents/kommunikacio/../../etc/x.md' } }, 'bad_social_path: linkedin'],
      [{ ...REG_BODY, key: 'x', live_url: 'https://evil.test/' }, 'bad_live_url'],
      [['not', 'an', 'object'], 'body_not_object'],
    ] as Array<[unknown, string]>) {
      const r = await post('/api/articles/registry', body, hdr)
      expect(r.status, error).toBe(400)
      expect(await r.json()).toEqual({ error })
    }
    const reserved = await post('/api/articles/registry', { ...REG_BODY, key: 'registry' }, hdr)
    expect(reserved.status).toBe(400)
    expect(await reserved.json()).toEqual({ error: 'reserved_key' })
    const g = await get('/api/articles/registry', hdr)
    expect(g.status).toBe(405)
    expect(g.headers.get('allow')).toBe('POST')
  })
})

describe('a cms article (card 735dd4d8, N2)', () => {
  it('list: not_fetched without network; the view reads origin only; source is cms or agent', async () => {
    const b = 'cms/blog/cms-post'
    expect(registry.upsertEntry({ key: 'cms-post', branch: b, hu_path: 'src/content/blog/cms-post.md', pr: 7, base: 'main', author: 'dgy197' } as any, 'brainy').ok).toBe(true)
    const row = async () => ((await (await get('/api/articles')).json()).articles as any[]).find((x) => x.key === 'cms-post')
    expect(await row()).toMatchObject({ source: 'cms', commit: null, error: 'not_fetched' })
    expect((await get('/api/articles/cms-post')).status).toBe(404)
    // The cms entry has its own HU file (one file, one article): a side branch adds it, then goes to origin only.
    const md = git('show', 'content/blog-test:src/content/blog/post.md')
    git('checkout', '-q', '-b', 'cms-src', 'content/blog-test')
    commit({ 'src/content/blog/cms-post.md': md + '\n' }, 'cms post')
    git('checkout', '-q', 'content/blog-test')
    git('push', '-q', 'origin', `cms-src:refs/heads/${b}`)
    const a = await (await get('/api/articles/cms-post')).json()
    expect(a).toMatchObject({ source: 'cms', commit: git('rev-parse', 'cms-src') })
    expect((await row()).commit).toBe(a.commit.slice(0, 12))
    expect((await (await get('/api/articles/test-post')).json()).source).toBe('agent')
  })
})

describe('a cms entry: no change batches, cms_url (card 735dd4d8, N4)', () => {
  it('changes POST on a cms entry is 409 cms_entry_edit_in_sveltia before any read: no batch, no message', async () => {
    // Its branch is not on origin: a read first would answer 404, so the 409 shows none ran.
    expect(registry.upsertEntry({ key: 'cms-chg', branch: 'cms/blog/cms-chg', hu_path: 'src/content/blog/cms-chg.md', pr: 8, base: 'main', author: 'dgy197' } as any, 'brainy').ok).toBe(true)
    const msgs = (): unknown => db.getDb().prepare('SELECT COUNT(*) AS n FROM agent_messages').get()
    const before = msgs()
    const r = await post('/api/articles/cms-chg/changes', { version_hash: '0'.repeat(64), items: [] }, { 'x-test-auth-kind': 'session' })
    expect([r.status, await r.json()]).toEqual([409, { error: 'cms_entry_edit_in_sveltia' }])
    expect([msgs(), loadBatches('cms-chg')]).toEqual([before, []])
  })

  it('cms_url: absent when unset; an https value is on a cms entry only; javascript:, http: and quoted values are dropped', async () => {
    const url = async (key: string): Promise<unknown> => (await (await get(`/api/articles/${key}`)).json()).cms_url
    expect(await url('cms-post')).toBeUndefined()
    h.env['ARTICLES_CMS_URL'] = 'https://cms.example.test/admin/'
    expect([await url('cms-post'), await url('test-post')]).toEqual(['https://cms.example.test/admin/', undefined])
    for (const bad of ['javascript:alert(1)', 'http://cms.example.test/', '"https://cms.example.test/"', 'https://a.test/x y', 'https://a.test/<b>']) {
      h.env['ARTICLES_CMS_URL'] = bad
      expect(await url('cms-post'), bad).toBeUndefined()
    }
    delete h.env['ARTICLES_CMS_URL']
  })
})

describe('cms registry intake (card 735dd4d8, N3)', () => {
  const hdr = { 'X-Agent-Key': 'key-brainy' }
  const md = (key: string, lang = 'hu'): string => `---\ntitle: "T"\ndescription: "D"\nlang: ${lang}\ntranslationKey: ${key}\n---\n\nText\n`
  const hu = (n: string): string => `src/content/blog/${n}.md`
  const en = (n: string): string => `src/content/blog/en/${n}.md`
  const good = (n: string): Record<string, string> => ({ [hu(n)]: md(n), [en(n)]: md(n, 'en') })
  // The cms branch goes to origin only and forks from main (the live branch), like a CMS pull request does.
  const cmsBranch = (n: string, commits: Array<Record<string, string>>): void => {
    git('checkout', '-q', '-b', `side-${n}`, 'main')
    commits.forEach((files, i) => commit(files, `${n} ${i}`))
    git('push', '-q', 'origin', `HEAD:refs/heads/cms/blog/${n}`)
    git('checkout', '-q', 'content/blog-test')
  }
  const put = (n: string, over: Record<string, unknown> = {}, headers = hdr) =>
    post('/api/articles/registry', { key: n, branch: `cms/blog/${n}`, hu_path: hu(n), en_path: en(n), pr: 3, base: 'main', author: 'dgy197', ...over }, headers)
  const rows: Array<[string, Array<Record<string, string>> | null, Record<string, unknown>, number, string]> = [
    ['i-base', [good('i-base')], { base: 'develop' }, 400, 'base_mismatch'],
    ['i-author', [good('i-author')], { author: 'someone' }, 400, 'author_mismatch'],
    ['i-pkg', [{ ...good('i-pkg'), 'package.json': '{}' }], {}, 409, 'foreign_files'],
    ['i-anc', [{ 'foreign.txt': 'x' }, good('i-anc')], {}, 409, 'foreign_files'],
    ['i-hukey', [{ [hu('i-hukey')]: md('other'), [en('i-hukey')]: md('i-hukey', 'en') }], {}, 409, 'translation_key_mismatch'],
    ['i-enkey', [{ [hu('i-enkey')]: md('i-enkey'), [en('i-enkey')]: md('other', 'en') }], {}, 409, 'translation_key_mismatch'],
    ['i-enlang', [{ [hu('i-enlang')]: md('i-enlang'), [en('i-enlang')]: md('i-enlang', 'hu') }], {}, 409, 'lang_mismatch'],
    ['i-nohu', [{ [en('i-nohu')]: md('i-nohu', 'en') }], {}, 409, 'hu_missing'],
    ['i-noen', [{ [hu('i-noen')]: md('i-noen') }], {}, 409, 'en_missing'],
    ['i-nobranch', null, {}, 409, 'branch_missing'],
    // Refused before any fetch (no branch on origin), so a 400 shows the intake did not defer to upsertEntry.
    ['i-hu301', null, { hu_path: `src/content/blog/${'a'.repeat(281)}.md` }, 400, 'bad_hu_path'],
    ['i-en301', null, { en_path: `src/content/blog/en/${'a'.repeat(278)}.md` }, 400, 'bad_en_path'],
    ['i-prstr', null, { pr: '7' }, 400, 'bad_pr'],
    ['i-nopr', null, { pr: undefined }, 400, 'missing_pr'],
    ['i-nobase', null, { base: undefined }, 400, 'missing_base'],
    ['i-noauthor', null, { author: undefined }, 400, 'missing_author'],
  ]
  for (const [n, commits, over, status, reason] of rows) {
    it(`${n}: ${status} ${reason}, nothing stored`, async () => {
      if (commits) cmsBranch(n, commits)
      const r = await put(n, over)
      expect(r.status).toBe(status)
      expect(await r.json()).toMatchObject({ error: 'bad_cms_entry', reason })
      expect(registry.getEntry(n)).toBeNull()
    })
  }

  // Card 40251e20: one translationKey, one article. A live md file under another name with the same key refuses the
  // intake (quoted value, EN folder); the entry's own live file does not count.
  const onLive = (files: Record<string, string>): void => {
    git('checkout', '-q', 'main')
    commit(files, 'live')
    git('push', '-q', 'origin', 'HEAD:refs/heads/main')
    git('checkout', '-q', 'content/blog-test')
    liveReader.__resetLiveFetchCache()
  }
  it('i-dup: another live file with the same translationKey -> 409 duplicate_translation_key, nothing stored', async () => {
    onLive({ 'src/content/blog/en/regi-cikk.md': '---\ntitle: "R"\ntranslationKey: "i-dup"\n---\n\nOld\n' })
    cmsBranch('i-dup', [good('i-dup')])
    const r = await put('i-dup')
    expect(r.status).toBe(409)
    expect(await r.json()).toMatchObject({ error: 'bad_cms_entry', reason: 'duplicate_translation_key', files: ['src/content/blog/en/regi-cikk.md'] })
    expect(registry.getEntry('i-dup')).toBeNull()
  })
  it('i-dup2: the YAML forms Sveltia or a hand edit may write (space before the colon, comment, CRLF, single quotes) still count', async () => {
    onLive({ 'src/content/blog/kezi.md': "---\r\ntitle: 'K'\r\ntranslationKey : 'i-dup2' # old\r\n---\r\n\r\nOld\r\n" })
    cmsBranch('i-dup2', [good('i-dup2')])
    const r = await put('i-dup2')
    expect(r.status).toBe(409)
    expect(await r.json()).toMatchObject({ reason: 'duplicate_translation_key', files: ['src/content/blog/kezi.md'] })
  })
  it('i-own: the entry own live HU/EN files carrying the key are not duplicates', async () => {
    onLive(good('i-own'))
    cmsBranch('i-own', [{ [hu('i-own')]: md('i-own') + 'more\n' }])
    expect((await put('i-own')).status).toBe(200)
  })

  it('a good PR is stored (HU + EN under different names), the same upsert twice leaves one entry, a partial patch needs no fetch', async () => {
    cmsBranch('i-ok', [good('i-ok')])
    for (let i = 0; i < 2; i++) expect((await put('i-ok')).status).toBe(200)
    expect(registry.loadRegistry().filter((e) => e.key === 'i-ok')).toHaveLength(1)
    expect(h.log.info.mock.calls.some((c) => c[1] === 'Article registry write' && c[0].key === 'i-ok' && c[0].cms === true)).toBe(true)
    // The remote branch is gone: a fetch would answer 409 branch_missing, so a 200 shows none ran.
    git('push', 'origin', ':refs/heads/cms/blog/i-ok')
    expect((await post('/api/articles/registry', { key: 'i-ok', status: 'elo' }, hdr)).status).toBe(200)
    expect(registry.getEntry('i-ok')).toMatchObject({ status: 'elo' })
  })

  it('a row that changed after the route read it is 409 registry_changed and stays as it was (the stale read is simulated: getEntry answers null once)', async () => {
    cmsBranch('i-race', [good('i-race')])
    expect((await put('i-race')).status).toBe(200)
    const spy = vi.spyOn(registry, 'getEntry').mockReturnValueOnce(null)
    const r = await put('i-race', { pr: 4 })
    spy.mockRestore()
    expect([r.status, await r.json()]).toEqual([409, { error: 'bad_cms_entry', reason: 'registry_changed' }])
    expect(registry.getEntry('i-race')).toMatchObject({ pr: 3 })
  })

  it('an unreachable origin is 502 fetch_failed (nothing stored); a signer that is not allowed gets 403 before any fetch', async () => {
    cmsBranch('i-net', [good('i-net')])
    try {
      git('remote', 'set-url', 'origin', join(base, 'no-such-origin.git'))
      const r = await put('i-net')
      expect(r.status).toBe(502)
      expect(await r.json()).toEqual({ error: 'bad_cms_entry', reason: 'fetch_failed' })
      // With the origin unreachable a fetch would have answered 502: the 403 comes first.
      expect((await put('i-net', {}, { 'X-Agent-Key': 'key-iroda' })).status).toBe(403)
    } finally { git('remote', 'set-url', 'origin', BARE) }
    expect(registry.getEntry('i-net')).toBeNull()
  })

  it('a Sveltia fixture file passes with its own translationKey (its three images are on the branch)', async () => {
    const fx = readFileSync(new URL('./fixtures/articles/sveltia-update-faepulet.md', import.meta.url), 'utf8')
    const jpgs = ['pte-omikai-foldszint-cover', 'pte-omikai-kulso-kozti', 'faepuletek-fa-sportcsarnok'].map((f) => [`src/assets/blog/${f}.jpg`, 'jpg-bytes'])
    cmsBranch('i-sveltia', [{ [hu('i-sveltia')]: fx, ...Object.fromEntries(jpgs) }])
    expect((await put('i-sveltia', { key: 'faepuletek-tuzvedelme', en_path: undefined })).status).toBe(200)
    expect(registry.getEntry('faepuletek-tuzvedelme')).toMatchObject({ branch: 'cms/blog/i-sveltia' })
  })
})
