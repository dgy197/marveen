// Article review core (card 7b674eec, node S1): the registry, the git reader, the
// frontmatter and block parsers and the version hash. Pure logic, no HTTP. Git
// runs only against temp repos built here; nothing points at a real website tree.
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, linkSync, renameSync, closeSync, readFileSync, realpathSync, statSync, rmSync, existsSync, chmodSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const base = realpathSync(mkdtempSync(join(tmpdir(), 'marveen-articles-core-')))
const projectRoot = join(base, 'project')
const storeDir = join(projectRoot, 'store')
const outside = join(base, 'outside')
mkdirSync(join(projectRoot, 'agents', 'kommunikacio'), { recursive: true })
mkdirSync(join(projectRoot, 'agents', 'lapszabasz'), { recursive: true })
mkdirSync(join(projectRoot, 'agents', 'iroda'), { recursive: true })
mkdirSync(storeDir, { recursive: true })
mkdirSync(outside, { recursive: true })
writeFileSync(join(outside, 'secret.md'), 'SECRET')
writeFileSync(join(projectRoot, 'agents', 'kommunikacio', 'linkedin.md'), 'li text')
writeFileSync(join(projectRoot, 'agents', 'lapszabasz', 'fb.md'), 'fb text')
symlinkSync(join(outside, 'secret.md'), join(projectRoot, 'agents', 'kommunikacio', 'link.md'))
symlinkSync(outside, join(projectRoot, 'agents', 'kommunikacio', 'linkdir'))
// S6-fix2: links that stay inside the agent folder but reach its hidden folder, and a legit inner link
const kommDir = join(projectRoot, 'agents', 'kommunikacio')
mkdirSync(join(kommDir, '.claude-config', 'memory'), { recursive: true })
writeFileSync(join(kommDir, '.claude-config', 'memory', 'm.md'), 'KOMM-PRIVATE')
writeFileSync(join(kommDir, '.claude-config', 'secret.json'), 'KOMM-SECRET-JSON')
symlinkSync(join(kommDir, '.claude-config', 'memory', 'm.md'), join(kommDir, 'hidfile.md'))
symlinkSync(join(kommDir, '.claude-config'), join(kommDir, 'hiddir'))
writeFileSync(join(kommDir, 'plain.json'), 'NOT-MD')
symlinkSync(join(kommDir, 'plain.json'), join(kommDir, 'notmd.md')) // visible target, but not .md
mkdirSync(join(kommDir, 'real'), { recursive: true })
writeFileSync(join(kommDir, 'real', 'post.md'), 'REAL POST')
symlinkSync(join(kommDir, 'real'), join(kommDir, 'alias'))

const envValues: Record<string, string> = {}
vi.mock('../config.js', () => ({ PROJECT_ROOT: projectRoot, STORE_DIR: storeDir }))
vi.mock('../env.js', () => ({ readEnvFile: () => ({ ...envValues }) }))
vi.mock('../logger.js', () => {
  const l: any = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} }
  l.child = () => l
  return { logger: l }
})

const registry = await import('../web/articles/registry.js')
const reader = await import('../web/articles/git-reader.js')
const fm = await import('../web/articles/frontmatter.js')
const blocks = await import('../web/articles/blocks.js')
const version = await import('../web/articles/version.js')
const { articlesConfig } = await import('../web/articles/config.js')

afterAll(() => { rmSync(base, { recursive: true, force: true }) })

// --- temp git repos -------------------------------------------------------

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
function git(repo: string, args: string[]): string {
  return execFileSync('git', ['-C', repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}
function writeFiles(repo: string, files: Record<string, string | Buffer>): void {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
}
function commitAll(repo: string, msg: string): string {
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '--no-gpg-sign', '-m', msg])
  return git(repo, ['rev-parse', 'HEAD'])
}
let repoSeq = 0
function makeRepo(branch: string, files: Record<string, string | Buffer>): { repo: string; commit: string } {
  const repo = join(base, `repo-${++repoSeq}`)
  mkdirSync(repo)
  git(repo, ['init', '-q'])
  git(repo, ['symbolic-ref', 'HEAD', `refs/heads/${branch}`])
  git(repo, ['config', 'user.name', 'Test'])
  git(repo, ['config', 'user.email', 'test@example.invalid'])
  git(repo, ['config', 'commit.gpgsign', 'false'])
  writeFiles(repo, files)
  return { repo, commit: commitAll(repo, 'init') }
}

// A copy of a real post's header, inline (never read from a real tree).
const HEADER = [
  '---',
  'title: "Napokig parázslik: mire figyeljen bioalapú hőszigetelésnél?"',
  'description: "A farost-, cellulóz-, kender- és szalmaszigetelés rejtve, napokig parázsolhat. Mit mér a tűzvédelmi osztály, mit ír elő az OTSZ, mire figyeljen a tervező?"',
  'publishDate: 2026-12-08',
  'author: Fireeng Kft.',
  'tags: [hőszigetelés, bioalapú építőanyag, parázslás, tűzvédelmi osztály, tetőtér-beépítés, homlokzat, tűzveszélyes tevékenység, felújítás, OTSZ, TvMI]',
  'cover: ../../assets/blog/bioalapu-hoszigeteles-parazslas-cover.webp',
  'coverAlt: "Félhomályos tetőtér közelről: a fa szarufák között laza, szürkésbarna, szálas hőszigetelés tölti ki a mezőket. Láng nem látszik."',
  'coverCaption: "Szemléltető, mesterséges intelligenciával generált kép; nem konkrét épület vagy projektreferencia."',
  'draft: false',
  'lang: hu',
  'translationKey: bioalapu-hoszigeteles-parazslas',
  'miTamogatott: true',
  'forrasok:',
  '  - cim: "54/2014. (XII. 5.) BM rendelet az Országos Tűzvédelmi Szabályzatról, 4. § (2) 170. pont"',
  '    url: https://njt.hu/jogszabaly/2014-54-20-0A',
  '  - cim: "TvMI 11.3:2022.06.13. Építményszerkezetek tűzvédelmi jellemzői, 3.2., 3.5.5."',
  '    url: https://www.katasztrofavedelem.hu/213/tuzvedelmi-muszaki-iranyelvek',
  '  - cim: "DBI - Dansk Brand- og sikringsteknisk Institut: Biobaseret isolering kan ulme i dagevis, 2026.12.03."',
  '    url: https://brandogsikring.dk/nyheder/2026/biobaseret-isolering-ulmebrande/',
  '---',
  '',
].join('\n')
const BODY = '\n2025 júliusában egy kisvárosi svéd tűzoltóság négy nap alatt ötször vonult ki.\n'

// --- config ---------------------------------------------------------------

describe('articlesConfig', () => {
  it('accepts an absolute dir with a .git directory and returns its realpath', () => {
    const { repo } = makeRepo('content/blog-demo', { 'a.txt': 'x' })
    envValues['ARTICLES_REPO'] = repo
    expect(articlesConfig()).toEqual({ repo: realpathSync(repo) })
  })
  it('accepts a linked-worktree style .git file', () => {
    const dir = join(base, 'wt-like')
    mkdirSync(dir)
    writeFileSync(join(dir, '.git'), 'gitdir: /nowhere\n')
    envValues['ARTICLES_REPO'] = dir
    expect(articlesConfig()).toEqual({ repo: realpathSync(dir) })
  })
  it('is off (null) for unset, relative, missing, file and non-repo values', () => {
    const plain = join(base, 'plain-dir')
    mkdirSync(plain)
    const aFile = join(base, 'a-file')
    writeFileSync(aFile, 'x')
    delete envValues['ARTICLES_REPO']
    expect(articlesConfig()).toBeNull()
    for (const v of ['', '   ', 'relative/path', join(base, 'does-not-exist'), aFile, plain]) {
      envValues['ARTICLES_REPO'] = v
      expect(articlesConfig(), JSON.stringify(v)).toBeNull()
    }
  })
})

// --- registry -------------------------------------------------------------

const REG = join(storeDir, 'article-registry.json')
const valid = { key: 'demo', branch: 'content/blog-demo', hu_path: 'src/content/blog/post.md' }
beforeEach(() => { writeFileSync(REG, JSON.stringify({ version: 1, entries: [] })) })

describe('article registry', () => {
  it('creates an entry at mode 0600 with defaults, and reads it back', () => {
    const r = registry.upsertEntry(valid, 'lapszabasz')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.entry).toMatchObject({ key: 'demo', status: 'vazlat', updated_by: 'lapszabasz', branch: 'content/blog-demo' })
    expect(statSync(REG).mode & 0o777).toBe(0o600)
    expect(registry.getEntry('demo')).toEqual(r.entry)
    expect(registry.loadRegistry()).toHaveLength(1)
    expect(registry.getEntry('nope')).toBeNull()
  })

  it('refuses a bad key, branch, hu_path, en_path, pr, status and live_url', () => {
    const bad = (patch: Record<string, unknown>, error: string) => {
      const r = registry.upsertEntry({ ...valid, ...patch }, 'lapszabasz')
      expect(r, JSON.stringify(patch)).toEqual({ ok: false, error })
    }
    for (const key of ['Demo', '-x', '', 'a'.repeat(81), 'a b', 'a/b', 'a_b']) bad({ key }, 'bad_key')
    for (const branch of ['main', 'content/blog-', 'content/blog-A', 'content/blog-x/../y', 'content/blog-x y', 'x/content/blog-x']) bad({ branch }, 'bad_branch')
    for (const hu_path of [`src/content/blog/${'a'.repeat(281)}.md`, '../x.md', 'src/content/blog/../x.md', 'src/content/blog/en/x.md', 'src/content/blog/x.txt', '/src/content/blog/x.md', 'src/content/blog/x y.md']) bad({ hu_path }, 'bad_hu_path')
    for (const en_path of [`src/content/blog/en/${'a'.repeat(278)}.md`, 'src/content/blog/x.md','src/content/blog/en/../x.md', 'src/content/blog/en/x.txt', 'src/content/blog/en/a/b.md']) bad({ en_path }, 'bad_en_path')
    for (const pr of [0, -1, 1.5, '7', Number.NaN, 2 ** 60]) bad({ pr }, 'bad_pr')
    bad({ status: 'kesz' }, 'bad_status')
    for (const live_url of ['http://www.fireeng.hu/x', 'https://evil.com/', 'https://www.fireeng.hu.evil.com/x', 'https://www.fireeng.hu/a b', 'https://www.fireeng.hu']) bad({ live_url }, 'bad_live_url')
  })

  it('accepts paths of exactly 300 chars (the isSafeRepoPath cap)', () => {
    const hu_path = `src/content/blog/${'a'.repeat(280)}.md`
    const en_path = `src/content/blog/en/${'a'.repeat(277)}.md`
    expect([hu_path.length, en_path.length]).toEqual([300, 300])
    expect(registry.upsertEntry({ ...valid, hu_path, en_path }, 'brainy').ok).toBe(true)
  })

  it('with an expect snapshot, a row that no longer matches is registry_changed and stays as it was; a matching snapshot writes', () => {
    const first = registry.upsertEntry(valid, 'lapszabasz')
    if (!first.ok) throw new Error('setup')
    expect(registry.upsertEntry({ key: 'demo', status: 'elo' }, 'brainy', { expect: null })).toEqual({ ok: false, error: 'registry_changed' })
    registry.upsertEntry({ key: 'demo', hu_path: 'src/content/blog/moved.md' }, 'brainy')
    expect(registry.upsertEntry({ key: 'demo', status: 'elo' }, 'brainy', { expect: first.entry })).toEqual({ ok: false, error: 'registry_changed' })
    expect(registry.getEntry('demo')).toMatchObject({ status: 'vazlat', hu_path: 'src/content/blog/moved.md' })
    expect(registry.upsertEntry({ key: 'demo', status: 'elo' }, 'brainy', { expect: registry.getEntry('demo') }).ok).toBe(true)
    expect(registry.upsertEntry({ ...valid, key: 'fresh', hu_path: 'src/content/blog/fresh.md' }, 'brainy', { expect: null }).ok).toBe(true)
  })

  it('accepts good optional fields', () => {
    const r = registry.upsertEntry({ ...valid, en_path: 'src/content/blog/en/post.md', pr: 12, live_url: 'https://www.fireeng.hu/blog/post/', status: 'jovahagyasra_var' }, 'brainy')
    expect(r.ok).toBe(true)
    if (r.ok) expect(r.entry).toMatchObject({ pr: 12, en_path: 'src/content/blog/en/post.md', live_url: 'https://www.fireeng.hu/blog/post/', status: 'jovahagyasra_var' })
  })

  it('rejects unknown fields, also inside social, and non-object bodies', () => {
    expect(registry.upsertEntry({ ...valid, extra: 1 }, 'brainy')).toEqual({ ok: false, error: 'unknown_field: extra' })
    expect(registry.upsertEntry({ ...valid, updated_by: 'x' }, 'brainy')).toEqual({ ok: false, error: 'unknown_field: updated_by' })
    expect(registry.upsertEntry({ ...valid, social: { twitter: 'agents/kommunikacio/linkedin.md' } }, 'brainy')).toEqual({ ok: false, error: 'unknown_social_field: twitter' })
    for (const body of [null, 'x', 5, [], undefined]) expect(registry.upsertEntry(body, 'brainy')).toEqual({ ok: false, error: 'body_not_object' })
    expect(registry.loadRegistry()).toHaveLength(0)
  })

  it('rejects a bad agent id', () => {
    for (const a of ['', 'bad agent', '../x', 'a'.repeat(65)]) expect(registry.upsertEntry(valid, a)).toEqual({ ok: false, error: 'bad_agent' })
  })

  describe('cms/blog branches', () => {
    const cms = { key: 'cms-demo', branch: 'cms/blog/2026-12-11-cim', hu_path: 'src/content/blog/cms.md', pr: 5, base: 'main', author: 'dgy197' }
    const put = (patch: Record<string, unknown>, from: Record<string, unknown> = cms) => registry.upsertEntry({ ...from, ...patch }, 'lapszabasz')
    const without = (...names: string[]) => Object.fromEntries(Object.entries(cms).filter(([k]) => !names.includes(k)))

    it('stores the cms branch without base or author', () => {
      const r = put({})
      expect(r.ok).toBe(true)
      if (!r.ok) return
      expect(r.entry.branch).toBe(cms.branch)
      expect(Object.keys(r.entry)).not.toContain('base')
      expect(Object.keys(r.entry)).not.toContain('author')
      expect(readFileSync(REG, 'utf8')).not.toMatch(/"(base|author)"/)
    })

    it('refuses a malformed cms branch as bad_cms_entry and a non-cms one as bad_branch', () => {
      for (const branch of ['cms/blog/', 'cms/blog/A', 'cms/blog/x/y', 'cms/other/x', 'cms/blog/-x', 'cms/blog/x..y', 'cms/blog/' + 'a'.repeat(101)]) {
        expect(put({ branch }), branch).toEqual({ ok: false, error: 'bad_cms_entry: bad_branch' })
      }
      expect(put({ branch: 'feature/x' })).toEqual({ ok: false, error: 'bad_branch' })
    })

    it('requires pr, base and author when a cms entry is created, and refuses base or author on a content branch', () => {
      for (const n of ['pr', 'base', 'author']) expect(registry.upsertEntry(without(n), 'lapszabasz'), n).toEqual({ ok: false, error: `bad_cms_entry: missing_${n}` })
      expect(put({ base: 'main' }, valid)).toEqual({ ok: false, error: 'unknown_field: base' })
      expect(put({ author: 'dgy197' }, valid)).toEqual({ ok: false, error: 'unknown_field: author' })
    })

    it('drops a stored row that carries base, and accepts a partial patch on a stored cms row', () => {
      expect(put({}).ok).toBe(true)
      const stored = registry.getEntry('cms-demo')!
      writeFileSync(REG, JSON.stringify({ version: 1, entries: [{ ...stored, base: 'main' }] }))
      expect(registry.loadRegistry()).toHaveLength(0)
      writeFileSync(REG, JSON.stringify({ version: 1, entries: [stored] }))
      const r = registry.upsertEntry({ key: 'cms-demo', status: 'elo' }, 'lapszabasz')
      expect(r.ok && r.entry.status).toBe('elo')
    })

    it('moves a key between branches only by the D2 rules', () => {
      const old = (status: string, branch = valid.branch) => writeFileSync(REG, JSON.stringify({ version: 1, entries: [{ ...valid, key: cms.key, hu_path: cms.hu_path, branch, status, updated_at: '2026-12-11T00:00:00Z', updated_by: 'x' }] }))
      const toCms = (patch: Record<string, unknown> = {}) => put(patch)
      old('elo')
      const ok = toCms()
      expect(ok.ok && [ok.entry.branch, ok.entry.status]).toEqual([cms.branch, 'vazlat'])
      old('jovahagyasra_var')
      expect(toCms()).toEqual({ ok: false, error: 'key_taken' })
      old('elo')
      expect(toCms({ hu_path: 'src/content/blog/other.md' })).toEqual({ ok: false, error: 'key_taken' })
      old('elo', cms.branch)
      expect(put({ branch: valid.branch }, { key: cms.key, hu_path: cms.hu_path })).toEqual({ ok: false, error: 'key_taken' })
      old('vazlat')
      expect(put({ branch: 'content/blog-other' }, { key: cms.key, hu_path: cms.hu_path }).ok).toBe(true)
    })
  })

  it('accepts social paths under the right agent folder (existing or not yet written)', () => {
    const r = registry.upsertEntry({ ...valid, social: { linkedin: 'agents/kommunikacio/linkedin.md', facebook: 'agents/lapszabasz/fb.md' } }, 'kommunikacio')
    expect(r.ok).toBe(true)
    const later = registry.upsertEntry({ ...valid, key: 'later', hu_path: 'src/content/blog/later.md', social: { linkedin: 'agents/kommunikacio/not-written-yet.md' } }, 'kommunikacio')
    expect(later.ok).toBe(true)
    expect(registry.resolveSocialFile('agents/kommunikacio/linkedin.md')).toBe(join(realpathSync(projectRoot), 'agents', 'kommunikacio', 'linkedin.md'))
    expect(registry.resolveSocialFile('agents/kommunikacio/not-written-yet.md')).toBeNull()
  })

  it('rejects social paths: other agent, dot segments, bad extension, absolute, NUL', () => {
    const bad = (p: string) => {
      const r = registry.upsertEntry({ ...valid, social: { linkedin: p } }, 'kommunikacio')
      expect(r, p).toEqual({ ok: false, error: 'bad_social_path: linkedin' })
    }
    for (const p of [
      'agents/iroda/x.md',
      'agents/kommunikacio/../iroda/x.md',
      'agents/tuzvedelem/.claude-config/projects/p/memory/m.md',
      'agents/kommunikacio/.claude/x.md',
      'agents/lapszabasz/.git/x.md',
      'agents/kommunikacio/./x.md',
      'agents/kommunikacio//x.md',
      'agents/kommunikacio/x.txt',
      '/etc/passwd.md',
      'agents/kommunikacio/x.md\0.txt',
      'store/x.md',
    ]) bad(p)
  })

  it('rejects social paths that escape through a symlink (file link, dir link, new file under a dir link)', () => {
    const bad = (p: string) => {
      const r = registry.upsertEntry({ ...valid, social: { facebook: p } }, 'kommunikacio')
      expect(r, p).toEqual({ ok: false, error: 'bad_social_path: facebook' })
    }
    bad('agents/kommunikacio/link.md')
    bad('agents/kommunikacio/linkdir/secret.md')
    bad('agents/kommunikacio/linkdir/not-there.md')
    expect(registry.resolveSocialFile('agents/kommunikacio/link.md')).toBeNull()
    expect(registry.resolveSocialFile('agents/kommunikacio/linkdir/secret.md')).toBeNull()
  })

  it('rejects a symlink INSIDE the agent folder that reaches its hidden folder or a non-.md target (R1)', () => {
    const bad = (p: string) => {
      expect(registry.upsertEntry({ ...valid, social: { facebook: p } }, 'kommunikacio'), p).toEqual({ ok: false, error: 'bad_social_path: facebook' })
      expect(registry.resolveSocialFile(p), p).toBeNull()
      expect(registry.openSocialFile(p), p).toBeNull()
    }
    bad('agents/kommunikacio/hidfile.md') // file link -> .claude-config/memory/m.md
    bad('agents/kommunikacio/hiddir/memory/m.md') // intermediate dir link -> .claude-config
    bad('agents/kommunikacio/hiddir/memory/not-there.md') // not yet written, under a hidden dir link
    bad('agents/kommunikacio/notmd.md') // visible target plain.json: only the .md rule stops it
  })

  it('still accepts a symlink to a non-hidden place inside the agent folder, and opens it', () => {
    const p = 'agents/kommunikacio/alias/post.md'
    expect(registry.upsertEntry({ ...valid, social: { linkedin: p } }, 'kommunikacio').ok).toBe(true)
    const fd = registry.openSocialFile(p)
    expect(fd).not.toBeNull()
    expect(readFileSync(fd!, 'utf8')).toBe('REAL POST')
    closeSync(fd!)
  })

  it('refuses a file whose dev+ino changed between resolve and open (R2, file swap)', () => {
    const p = 'agents/kommunikacio/swapfile.md'
    writeFileSync(join(kommDir, 'swapfile.md'), 'ORIGINAL')
    writeFileSync(join(base, 'replacement.md'), 'REPLACEMENT')
    let hooked = false
    const fd = registry.openSocialFile(p, () => {
      hooked = true
      renameSync(join(base, 'replacement.md'), join(kommDir, 'swapfile.md'))
    })
    expect(hooked).toBe(true)
    expect(fd).toBeNull()
  })

  it('refuses an intermediate directory swapped for a symlink into a hidden folder (R2)', () => {
    mkdirSync(join(kommDir, 'drafts', 'v1'), { recursive: true })
    writeFileSync(join(kommDir, 'drafts', 'v1', 'post.md'), 'GOOD')
    writeFileSync(join(kommDir, '.claude-config', 'memory', 'post.md'), 'KOMM-PRIVATE-2')
    const p = 'agents/kommunikacio/drafts/v1/post.md'
    expect(registry.resolveSocialFile(p)).not.toBeNull()
    const fd = registry.openSocialFile(p, () => {
      renameSync(join(kommDir, 'drafts', 'v1'), join(kommDir, 'drafts', 'v1.old'))
      symlinkSync(join(kommDir, '.claude-config', 'memory'), join(kommDir, 'drafts', 'v1'))
    })
    expect(fd).toBeNull()
  })

  it('refuses a directory swapped between the realpath and the stat of the resolve (R2 remainder)', () => {
    mkdirSync(join(kommDir, 'drafts', 'v2'), { recursive: true })
    writeFileSync(join(kommDir, 'drafts', 'v2', 'post.md'), 'GOOD')
    writeFileSync(join(kommDir, '.claude-config', 'memory', 'post.md'), 'KOMM-PRIVATE-3')
    const p = 'agents/kommunikacio/drafts/v2/post.md'
    registry.socialTestHooks.afterRealpath = () => {
      registry.socialTestHooks.afterRealpath = undefined
      renameSync(join(kommDir, 'drafts', 'v2'), join(kommDir, 'drafts', 'v2.old'))
      symlinkSync(join(kommDir, '.claude-config', 'memory'), join(kommDir, 'drafts', 'v2'))
    }
    try {
      expect(registry.openSocialFile(p)).toBeNull()
    } finally {
      registry.socialTestHooks.afterRealpath = undefined
    }
  })

  it('does not block on a FIFO: present from the start, or swapped in after the check (R3)', () => {
    execFileSync('mkfifo', [join(kommDir, 'fifo.md')])
    expect(registry.resolveSocialFile('agents/kommunikacio/fifo.md')).toBeNull()
    expect(registry.openSocialFile('agents/kommunikacio/fifo.md')).toBeNull()
    expect(registry.upsertEntry({ ...valid, social: { facebook: 'agents/kommunikacio/fifo.md' } }, 'kommunikacio')).toEqual({ ok: false, error: 'bad_social_path: facebook' })

    writeFileSync(join(kommDir, 'fifoswap.md'), 'ORIGINAL')
    execFileSync('mkfifo', [join(base, 'fifo-swap')])
    const fd = registry.openSocialFile('agents/kommunikacio/fifoswap.md', () => {
      renameSync(join(base, 'fifo-swap'), join(kommDir, 'fifoswap.md'))
    })
    expect(fd).toBeNull()
  })

  it('refuses a hard-linked file, at registration and at open (R4)', () => {
    writeFileSync(join(projectRoot, 'agents', 'iroda', 'orig.md'), 'IRODA-PRIVATE')
    linkSync(join(projectRoot, 'agents', 'iroda', 'orig.md'), join(kommDir, 'hard.md'))
    const p = 'agents/kommunikacio/hard.md'
    expect(registry.upsertEntry({ ...valid, social: { facebook: p } }, 'kommunikacio')).toEqual({ ok: false, error: 'bad_social_path: facebook' })
    expect(registry.resolveSocialFile(p)).toBeNull()
    expect(registry.openSocialFile(p)).toBeNull()

    // link appears after the resolve: the fstat nlink check catches it
    writeFileSync(join(kommDir, 'late.md'), 'LATE')
    const fd = registry.openSocialFile('agents/kommunikacio/late.md', () => {
      linkSync(join(kommDir, 'late.md'), join(base, 'late-extra.md'))
    })
    expect(fd).toBeNull()
  })

  it('updates keep absent fields, null clears an optional field', () => {
    expect(registry.upsertEntry({ ...valid, pr: 5, live_url: 'https://www.fireeng.hu/x/' }, 'lapszabasz').ok).toBe(true)
    const r2 = registry.upsertEntry({ key: 'demo', status: 'modositas_kerve' }, 'brainy')
    expect(r2.ok).toBe(true)
    if (r2.ok) expect(r2.entry).toMatchObject({ branch: valid.branch, hu_path: valid.hu_path, pr: 5, status: 'modositas_kerve', updated_by: 'brainy' })
    const r3 = registry.upsertEntry({ key: 'demo', pr: null, live_url: null }, 'brainy')
    expect(r3.ok).toBe(true)
    if (r3.ok) {
      expect(r3.entry.pr).toBeUndefined()
      expect(r3.entry.live_url).toBeUndefined()
    }
    expect(registry.loadRegistry()).toHaveLength(1)
  })

  it('a new entry needs a branch and a hu_path', () => {
    expect(registry.upsertEntry({ key: 'fresh' }, 'brainy')).toEqual({ ok: false, error: 'bad_branch' })
    expect(registry.upsertEntry({ key: 'fresh', branch: 'content/blog-fresh' }, 'brainy')).toEqual({ ok: false, error: 'bad_hu_path' })
  })

  it('setStatus validates the status, the agent and the key', () => {
    registry.upsertEntry(valid, 'lapszabasz')
    const ok = registry.setStatus('demo', 'jovahagyva', 'brainy')
    expect(ok.ok).toBe(true)
    if (ok.ok) expect(ok.entry).toMatchObject({ status: 'jovahagyva', updated_by: 'brainy' })
    expect(registry.setStatus('demo', 'nope', 'brainy')).toEqual({ ok: false, error: 'bad_status' })
    expect(registry.setStatus('demo', 'elo', 'bad agent')).toEqual({ ok: false, error: 'bad_agent' })
    expect(registry.setStatus('missing', 'elo', 'brainy')).toEqual({ ok: false, error: 'not_found' })
    expect(registry.getEntry('demo')?.status).toBe('jovahagyva')
  })

  it('skips tampered stored entries when loading', () => {
    const good = { ...valid, status: 'vazlat', updated_at: '2026-12-08T10:00:00.000Z', updated_by: 'brainy' }
    writeFileSync(REG, JSON.stringify({
      version: 1,
      entries: [
        good,
        { ...good, key: 'evil', hu_path: '../../etc/passwd.md' },
        { ...good, key: 'evil2', social: { linkedin: 'agents/kommunikacio/../iroda/x.md' } },
        { ...good, key: 'evil3', extra: 1 },
        good,
      ],
    }))
    expect(registry.loadRegistry().map((e) => e.key)).toEqual(['demo'])
  })

  it('caps the registry at 500 entries but still updates existing ones', () => {
    const entries = Array.from({ length: 500 }, (_, i) => ({ ...valid, key: `k${i}`, hu_path: `src/content/blog/k${i}.md`, status: 'vazlat', updated_at: '2026-12-08T10:00:00.000Z', updated_by: 'brainy' }))
    writeFileSync(REG, JSON.stringify({ version: 1, entries }))
    expect(registry.upsertEntry({ ...valid, key: 'one-too-many', hu_path: 'src/content/blog/one-too-many.md' }, 'brainy')).toEqual({ ok: false, error: 'registry_full' })
    expect(registry.upsertEntry({ key: 'k7', status: 'elo' }, 'brainy').ok).toBe(true)
    expect(registry.loadRegistry()).toHaveLength(500)
  })

  it('an unreadable registry file reads as empty and is never overwritten', () => {
    writeFileSync(REG, '{ not json')
    expect(registry.loadRegistry()).toEqual([])
    expect(registry.upsertEntry(valid, 'brainy')).toEqual({ ok: false, error: 'registry_unreadable' })
    expect(registry.setStatus('demo', 'elo', 'brainy')).toEqual({ ok: false, error: 'registry_unreadable' })
    expect(readFileSync(REG, 'utf8')).toBe('{ not json')
  })
})

// --- git reader -----------------------------------------------------------

describe('git reader', () => {
  const big = Buffer.alloc(600 * 1024, 'a')
  const fx = makeRepo('content/blog-demo', {
    'src/content/blog/post.md': 'hello v1\n',
    'src/content/blog/big.md': big,
    'src/assets/blog/pic.bin': Buffer.from([0, 1, 2, 255]),
  })

  it('resolves a branch to the 40-hex commit it points at', async () => {
    const sha = await reader.resolveCommit(fx.repo, 'content/blog-demo')
    expect(sha).toMatch(/^[0-9a-f]{40}$/)
    expect(sha).toBe(fx.commit)
  })

  it('returns null for a branch that does not exist (refs/heads only, so HEAD is not a branch)', async () => {
    expect(await reader.resolveCommit(fx.repo, 'content/blog-missing')).toBeNull()
    expect(await reader.resolveCommit(fx.repo, 'HEAD')).toBeNull()
  })

  it('refuses unsafe branch names before running git', async () => {
    for (const b of ['../x', '-x', 'a b', 'a..b', '', 'a;b', '$(x)']) {
      await expect(reader.resolveCommit(fx.repo, b), b).rejects.toMatchObject({ code: 'bad_branch' })
    }
  })

  it('reads a file by commit id, bytes intact', async () => {
    expect((await reader.showFile(fx.repo, fx.commit, 'src/content/blog/post.md', reader.MD_MAX_BYTES)).toString('utf8')).toBe('hello v1\n')
    expect(await reader.showFile(fx.repo, fx.commit, 'src/assets/blog/pic.bin', reader.IMAGE_MAX_BYTES)).toEqual(Buffer.from([0, 1, 2, 255]))
  })

  it('a request pinned to a commit sees one consistent version while the branch moves', async () => {
    writeFiles(fx.repo, { 'src/content/blog/post.md': 'hello v2\n' })
    const c2 = commitAll(fx.repo, 'v2')
    expect(c2).not.toBe(fx.commit)
    expect((await reader.showFile(fx.repo, fx.commit, 'src/content/blog/post.md', 1000)).toString()).toBe('hello v1\n')
    expect((await reader.showFile(fx.repo, c2, 'src/content/blog/post.md', 1000)).toString()).toBe('hello v2\n')
    expect(await reader.resolveCommit(fx.repo, 'content/blog-demo')).toBe(c2)
  })

  it('enforces the size limit before reading', async () => {
    await expect(reader.showFile(fx.repo, fx.commit, 'src/content/blog/big.md', reader.MD_MAX_BYTES)).rejects.toMatchObject({ code: 'too_large' })
    expect((await reader.showFile(fx.repo, fx.commit, 'src/content/blog/big.md', reader.IMAGE_MAX_BYTES)).length).toBe(big.length)
    await expect(reader.showFile(fx.repo, fx.commit, 'src/content/blog/post.md', 3)).rejects.toMatchObject({ code: 'too_large' })
  })

  it('refuses bad paths, a bad commit, a missing file and a directory', async () => {
    for (const p of ['../x', '/etc/passwd', 'a/../b', 'a b', 'a;b', '', 'a//b', 'a\0b', '$(x)', 'a\nb']) {
      await expect(reader.showFile(fx.repo, fx.commit, p, 1000), JSON.stringify(p)).rejects.toMatchObject({ code: 'bad_path' })
    }
    for (const c of ['HEAD', 'content/blog-demo', fx.commit.slice(0, 39), fx.commit.toUpperCase(), '--help']) {
      await expect(reader.showFile(fx.repo, c, 'src/content/blog/post.md', 1000), c).rejects.toMatchObject({ code: 'bad_commit' })
    }
    await expect(reader.showFile(fx.repo, fx.commit, 'src/content/blog/nope.md', 1000)).rejects.toMatchObject({ code: 'not_found' })
    await expect(reader.showFile(fx.repo, fx.commit, 'src/content/blog', 1000)).rejects.toMatchObject({ code: 'not_a_file' })
  })

  it('isSafeRepoPath is strict', () => {
    expect(reader.isSafeRepoPath('src/content/blog/a-b_c.1.md')).toBe(true)
    for (const p of ['', '/a', 'a/..', '../a', 'a/./b', 'a b', 'á.md', 'a\\b', 5, null]) expect(reader.isSafeRepoPath(p), String(p)).toBe(false)
  })
})

// --- live branch from origin (card 3bbe3588) --------------------------------

describe('fetchLiveCommit', () => {
  let clock = 0
  let bareSeq = 0
  const LIVE = 'live'
  beforeEach(() => { clock = 1_000_000; reader.__resetLiveFetchCache(() => clock); (reader as any).__setLiveFetchTestPolicy?.({ allowFile: true }) })
  afterAll(() => { (reader as any).__setLiveFetchTestPolicy?.(null) })

  /** A repo whose `live` branch is also on a local bare `origin` (a file remote, no network). */
  function withOrigin(): { repo: string; bare: string; first: string } {
    const { repo, commit } = makeRepo(LIVE, { 'a.txt': '1\n' })
    const bare = join(base, `bare-${++bareSeq}.git`)
    mkdirSync(bare)
    git(bare, ['init', '--bare', '-q'])
    git(repo, ['remote', 'add', 'origin', bare])
    git(repo, ['push', '-q', 'origin', `${LIVE}:${LIVE}`])
    // makeRepo's commit.gpgsign is not on the live-fetch config allowlist.
    git(repo, ['config', '--unset', 'commit.gpgsign'])
    return { repo, bare, first: commit }
  }
  /** A new commit on the live branch, pushed to origin. */
  function advance(repo: string, n: number): string {
    writeFiles(repo, { 'a.txt': `${n}\n` })
    const sha = commitAll(repo, `live ${n}`)
    git(repo, ['push', '-q', 'origin', `${LIVE}:${LIVE}`])
    return sha
  }

  it('resolves the origin commit, not the local branch (c: the local one is stale)', async () => {
    const fx = withOrigin()
    const ahead = advance(fx.repo, 2)
    git(fx.repo, ['reset', '-q', '--hard', fx.first])
    expect(await reader.resolveCommit(fx.repo, LIVE)).toBe(fx.first)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: ahead })
  })

  it('refuses an unsafe branch name before running git', () => {
    const fx = withOrigin()
    for (const b of ['../x', '-x', 'a b', '']) expect(() => reader.fetchLiveCommit(fx.repo, b), b).toThrow(/bad_branch/)
  })

  it('answers live_branch_missing when origin has no such branch', async () => {
    const fx = withOrigin()
    expect(await reader.fetchLiveCommit(fx.repo, 'not-on-origin')).toEqual({ ok: false, error: 'live_branch_missing' })
  })

  it('answers live_fetch_failed when there is no origin remote or it is unreachable', async () => {
    const fx = withOrigin()
    git(fx.repo, ['remote', 'set-url', 'origin', join(base, 'no-such-origin.git')])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'live_fetch_failed' })
    git(fx.repo, ['remote', 'remove', 'origin'])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'live_fetch_failed' })
  })

  it('(d) a success is reused for 30 s, then fetched again', async () => {
    const fx = withOrigin()
    const c1 = fx.first
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c1 })
    const c2 = advance(fx.repo, 2)
    clock += 29_999
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c1 })
    clock += 1
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c2 })
  })

  it('(d) a failure is not cached: the next call fetches again', async () => {
    const fx = withOrigin()
    git(fx.repo, ['remote', 'set-url', 'origin', join(base, 'not-yet.git')])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'live_fetch_failed' })
    git(fx.repo, ['remote', 'set-url', 'origin', fx.bare])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: fx.first })
  })

  it('(e) concurrent callers share one in-flight fetch', async () => {
    const fx = withOrigin()
    const p1 = reader.fetchLiveCommit(fx.repo, LIVE)
    const p2 = reader.fetchLiveCommit(fx.repo, LIVE)
    expect(p2).toBe(p1)
    expect(await p1).toEqual({ ok: true, commit: fx.first })
    // Another branch of the same repo is its own key.
    const other = reader.fetchLiveCommit(fx.repo, 'other')
    expect(other).not.toBe(p1)
    await other
  })

  it('(f) a repo-local reference-transaction hook does not run during the fetch', async () => {
    const fx = withOrigin()
    const marker = join(base, `hook-ran-${bareSeq}.txt`)
    writeFileSync(marker, '')
    const hook = join(fx.repo, '.git', 'hooks', 'reference-transaction')
    writeFileSync(hook, `#!/bin/sh\necho ran >> "${marker}"\n`)
    chmodSync(hook, 0o755)
    // New commits reach origin through a separate clone, so nothing here touches a ref of `fx.repo` itself.
    const advanceViaClone = (n: number): string => {
      const clone = join(base, `clone-${++bareSeq}`)
      git(base, ['clone', '-q', '-b', LIVE, fx.bare, clone])
      writeFiles(clone, { 'a.txt': `${n}\n` })
      const sha = commitAll(clone, `live ${n}`)
      git(clone, ['push', '-q', 'origin', `HEAD:refs/heads/${LIVE}`])
      return sha
    }
    // Control: a plain fetch of a new commit does fire the hook, so an unchanged marker below is meaningful.
    advanceViaClone(2)
    git(fx.repo, ['fetch', '-q', 'origin'])
    const ran = readFileSync(marker, 'utf8').length
    expect(ran).toBeGreaterThan(0)
    const c3 = advanceViaClone(3)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c3 })
    expect(readFileSync(marker, 'utf8').length).toBe(ran)
  })

  it('(h) an ext:: origin is refused by the URL rule and runs no command', async () => {
    const fx = withOrigin()
    const marker = join(base, `ext-ran-${bareSeq}.txt`)
    git(fx.repo, ['remote', 'set-url', 'origin', `ext::sh -c "touch ${marker}"`])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(marker)).toBe(false)
  })

  // --- B1: repo-local config must not redirect or arm the fetch (each case: unsafe result AND no marker) ---
  const EXT = (marker: string): string => `ext::sh -c "touch ${marker}; false"`
  const markerOf = (name: string): string => join(base, `${name}-${++bareSeq}.marker`)

  it('(a) repo config protocol.ext.allow=always with an ext origin: unsafe_repo, marker absent', async () => {
    const fx = withOrigin()
    const marker = markerOf('a')
    git(fx.repo, ['config', 'protocol.ext.allow', 'always'])
    git(fx.repo, ['remote', 'set-url', 'origin', EXT(marker)])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(marker)).toBe(false)
  })

  it('(b) remote.origin.uploadpack script on a file origin: unsafe_repo, marker absent', async () => {
    const fx = withOrigin()
    const marker = markerOf('b')
    const script = join(base, `upload-${bareSeq}.sh`)
    writeFileSync(script, `#!/bin/sh\ntouch "${marker}"\nexec git-upload-pack "$@"\n`)
    chmodSync(script, 0o755)
    git(fx.repo, ['config', 'remote.origin.uploadpack', script])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(marker)).toBe(false)
  })

  it('(c) url.<ext>.insteadOf rewriting the file origin: unsafe_repo, marker absent', async () => {
    const fx = withOrigin()
    const marker = markerOf('c')
    git(fx.repo, ['config', `url.${EXT(marker)}.insteadOf`, fx.bare])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(marker)).toBe(false)
  })

  it('(d) repo credential.helper: unsafe_repo (a file transport never asks a credential, so the marker check is only a sanity check)', async () => {
    const fx = withOrigin()
    const marker = markerOf('d')
    git(fx.repo, ['config', 'credential.helper', `!touch ${marker}`])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(marker)).toBe(false)
  })

  it('(e) repo http.proxy: unsafe_repo', async () => {
    const fx = withOrigin()
    git(fx.repo, ['config', 'http.proxy', 'http://127.0.0.1:9'])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
  })

  it('(e) an unsafe result is never cached', async () => {
    const fx = withOrigin()
    git(fx.repo, ['config', 'http.proxy', 'http://127.0.0.1:9'])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    git(fx.repo, ['config', '--unset', 'http.proxy'])
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: fx.first })
  })

  it('(f) production policy: a file origin is unsafe_repo', async () => {
    const fx = withOrigin()
    ;(reader as any).__setLiveFetchTestPolicy?.(null)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
  })

  it('(f) isAllowedOriginUrl: https GitHub only in production, a local path only with allowFile', () => {
    const f = (reader as any).isAllowedOriginUrl as ((u: string, a: boolean) => boolean) | undefined
    expect(typeof f).toBe('function')
    for (const u of ['https://github.com/a/b', 'https://github.com/a/b.git', 'https://github.com/Fireeng-x/site_1.git']) expect(f?.(u, false), u).toBe(true)
    for (const u of ['https://user:tok@github.com/a/b', 'https://github.com.evil/a/b', 'http://github.com/a/b', 'ext::x', '/tmp/x', 'https://github.com/a/b?x=1', 'https://github.com/a', 'git@github.com:a/b.git', '']) {
      expect(f?.(u, false), u).toBe(false)
    }
    expect(f?.('/tmp/x', true)).toBe(true)
    for (const u of ['ext::x', 'file:///tmp/x', 'relative/path', 'https://user:tok@github.com/a/b']) expect(f?.(u, true), u).toBe(false)
  })

  it('(g) a GLOBAL credential.helper (the owner own setup) does not make the repo unsafe', async () => {
    const fx = withOrigin()
    const home = join(base, `home-${++bareSeq}`)
    mkdirSync(home)
    writeFileSync(join(home, '.gitconfig'), '[credential]\n\thelper = osxkeychain\n')
    const saved = { HOME: process.env['HOME'], XDG: process.env['XDG_CONFIG_HOME'] }
    process.env['HOME'] = home
    process.env['XDG_CONFIG_HOME'] = join(home, '.config')
    try {
      expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: fx.first })
    } finally {
      if (saved.HOME === undefined) delete process.env['HOME']; else process.env['HOME'] = saved.HOME
      if (saved.XDG === undefined) delete process.env['XDG_CONFIG_HOME']; else process.env['XDG_CONFIG_HOME'] = saved.XDG
    }
  })

  // --- N3: allowlist instead of deny-list ---
  const trackingRef = (repo: string): string => git(repo, ['rev-parse', `refs/remotes/origin/${LIVE}`])
  /** A new commit on the bare origin pushed from a separate clone, so the repo under test sees nothing until it fetches. */
  function advanceBare(bare: string, n: number): string {
    const clone = join(base, `clone-${++bareSeq}`)
    git(base, ['clone', '-q', '-b', LIVE, bare, clone])
    writeFiles(clone, { 'a.txt': `${n}\n` })
    const sha = commitAll(clone, `live ${n}`)
    git(clone, ['push', '-q', 'origin', `HEAD:refs/heads/${LIVE}`])
    return sha
  }

  it('(a) B6: repo-local fetch.bundleURI (file or http) is unsafe_repo and nothing is fetched', async () => {
    for (const uri of [`file://${join(base, 'no-bundle.bundle')}`, 'http://127.0.0.1:9/x.bundle']) {
      const fx = withOrigin()
      const before = trackingRef(fx.repo)
      advanceBare(fx.bare, 2)
      git(fx.repo, ['config', 'fetch.bundleURI', uri])
      expect(await reader.fetchLiveCommit(fx.repo, LIVE), uri).toEqual({ ok: false, error: 'unsafe_repo' })
      expect(trackingRef(fx.repo), uri).toBe(before)
    }
  })

  it('(b) core.alternateRefsCommand (with and without an alternates file) and an alternates file alone: unsafe_repo, marker absent', async () => {
    const withAlt = (fx: { repo: string; bare: string }): void => {
      mkdirSync(join(fx.repo, '.git', 'objects', 'info'), { recursive: true })
      writeFileSync(join(fx.repo, '.git', 'objects', 'info', 'alternates'), `${join(fx.bare, 'objects')}\n`)
    }
    const m1 = markerOf('b1')
    const f1 = withOrigin()
    git(f1.repo, ['config', 'core.alternateRefsCommand', `touch ${m1}`])
    expect(await reader.fetchLiveCommit(f1.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(m1)).toBe(false)
    const m2 = markerOf('b2')
    const f2 = withOrigin()
    withAlt(f2)
    git(f2.repo, ['config', 'core.alternateRefsCommand', `touch ${m2}`])
    expect(await reader.fetchLiveCommit(f2.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(existsSync(m2)).toBe(false)
    const f3 = withOrigin()
    withAlt(f3)
    expect(await reader.fetchLiveCommit(f3.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
  })

  it('(c) include.path to a file with an allowed key only, and includeIf, are unsafe_repo', async () => {
    const f1 = withOrigin()
    const inc = join(base, `inc-${++bareSeq}.cfg`)
    writeFileSync(inc, '[user]\n\tname = Included\n')
    git(f1.repo, ['config', 'include.path', inc])
    expect(await reader.fetchLiveCommit(f1.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    const f2 = withOrigin()
    git(f2.repo, ['config', `includeIf.gitdir:${f2.repo}/.path`, inc])
    expect(await reader.fetchLiveCommit(f2.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
  })

  it('(d) a repo config with exactly the allowed keys fetches fine', async () => {
    const fx = withOrigin()
    git(fx.repo, ['config', 'core.ignorecase', 'false'])
    git(fx.repo, ['config', 'core.precomposeunicode', 'true'])
    git(fx.repo, ['config', 'user.name', 'Test'])
    git(fx.repo, ['config', 'user.email', 'test@example.invalid'])
    git(fx.repo, ['config', `branch.${LIVE}.remote`, 'origin'])
    git(fx.repo, ['config', `branch.${LIVE}.merge`, `refs/heads/${LIVE}`])
    const keys = git(fx.repo, ['config', '--local', '--list', '--name-only']).split('\n')
    for (const k of ['core.repositoryformatversion', 'core.filemode', 'core.bare', 'core.logallrefupdates', 'core.ignorecase', 'core.precomposeunicode', 'remote.origin.url', 'remote.origin.fetch', 'user.name', 'user.email', `branch.${LIVE}.remote`, `branch.${LIVE}.merge`]) {
      expect(keys, k).toContain(k)
    }
    const c2 = advanceBare(fx.bare, 2)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c2 })
  })

  it('(e) B7: the transport allowlist env is pinned at the helper level (prod https, test policy https:file)', () => {
    expect(reader.liveFetchEnv(null)).toEqual({ GIT_ALLOW_PROTOCOL: 'https' })
    expect(reader.liveFetchEnv({ allowFile: false })).toEqual({ GIT_ALLOW_PROTOCOL: 'https' })
    expect(reader.liveFetchEnv({ allowFile: true })).toEqual({ GIT_ALLOW_PROTOCOL: 'https:file' })
  })

  it('(f) B8: the fetch reads the validated literal origin URL (a second bare repo is never touched; origin config unchanged)', async () => {
    const fx = withOrigin()
    const other = withOrigin()
    const c2 = advanceBare(fx.bare, 2)
    advanceBare(other.bare, 3)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c2 })
    expect(git(fx.repo, ['config', '--get', 'remote.origin.url'])).toBe(fx.bare)
    // pushurl is outside the allowlist, so there is no second URL knob to exploit.
    git(fx.repo, ['config', 'remote.origin.pushurl', other.bare])
    reader.__resetLiveFetchCache(() => clock)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
  })

  // --- N4 (review round 3): config parser bypass, log hygiene, call-site pins ---
  /** True when `repo` has the object WITHOUT any lazy fetch from a promisor remote. */
  function hasObject(repo: string, oid: string): boolean {
    try {
      execFileSync('git', ['-C', repo, 'cat-file', '-e', oid], { env: { ...GIT_ENV, GIT_NO_LAZY_FETCH: '1' }, stdio: 'ignore' })
      return true
    } catch {
      return false
    }
  }
  /** A fresh HOME whose ~/.gitconfig is `text` (global scope = the owner's own setup, trusted by the key scan). Returns the restore function. */
  function useGlobalGitconfig(text: string): () => void {
    const home = join(base, `home-${++bareSeq}`)
    mkdirSync(home)
    writeFileSync(join(home, '.gitconfig'), text)
    const saved = { HOME: process.env['HOME'], XDG: process.env['XDG_CONFIG_HOME'] }
    process.env['HOME'] = home
    process.env['XDG_CONFIG_HOME'] = join(home, '.config')
    return () => {
      if (saved.HOME === undefined) delete process.env['HOME']; else process.env['HOME'] = saved.HOME
      if (saved.XDG === undefined) delete process.env['XDG_CONFIG_HOME']; else process.env['XDG_CONFIG_HOME'] = saved.XDG
    }
  }

  // Catches: the old line parser (`/^([^\t]+)\t([^=]+?)(?:=|$)/`), which cut the key at the first `=` of a subsection name, so
  // `remote.origin.url=x.promisor` was read as the allowed `remote.origin.url`. Also any prefix/regex shortcut on the key.
  it('(a) N4 C1: a "=" inside a subsection name cannot pass as an allowed key', async () => {
    const second = makeRepo(LIVE, { 'b.txt': '2\n' }).repo
    const f1 = withOrigin()
    git(f1.repo, ['config', 'remote.origin.url=x.promisor', 'true'])
    git(f1.repo, ['config', 'remote.origin.url=x.url', second])
    expect(git(f1.repo, ['config', '--local', '--list', '--name-only'])).toContain('remote.origin.url=x.promisor')
    expect(await reader.fetchLiveCommit(f1.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    const f2 = withOrigin()
    git(f2.repo, ['config', 'branch.a.remote=b.rebase', 'true'])
    expect(await reader.fetchLiveCommit(f2.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
  })

  // Promisor question (review round 3). Setup: the repo holds only a child commit whose parent exists only in a second repo,
  // and the bypass key makes that second repo a promisor remote. Measured with git 2.50: the setup IS live (the control below
  // lazy-fetches the parent through the `remote.origin.url=x.*` keys), but the fetch git runs inside fetchLiveCommit did NOT
  // contact the second repo in a scratch run ("could not parse commit", exit 128, no lazy fetch). So: "promisor contact via
  // the fetch itself not demonstrated"; what is pinned here is that the refusal comes first and nothing is contacted.
  // Catches: the same parser bypass as (a), with the contact observable (the parent object appearing in the repo).
  it('(b) N4 C1: a bypass-keyed promisor remote is refused and the second repo is never contacted', async () => {
    const s = makeRepo(LIVE, { 's.txt': '1\n' })
    writeFiles(s.repo, { 's.txt': '2\n' })
    const child = commitAll(s.repo, 'child')
    const fx = withOrigin()
    const raw = execFileSync('git', ['-C', s.repo, 'cat-file', 'commit', child], { env: GIT_ENV })
    const written = execFileSync('git', ['-C', fx.repo, 'hash-object', '-w', '-t', 'commit', '--stdin'], { env: GIT_ENV, input: raw, encoding: 'utf8' }).trim()
    expect(written).toBe(child)
    mkdirSync(join(fx.repo, '.git', 'refs', 'remotes', 'origin'), { recursive: true })
    writeFileSync(join(fx.repo, '.git', 'refs', 'remotes', 'origin', LIVE), `${child}\n`)
    git(fx.repo, ['config', 'remote.origin.url=x.promisor', 'true'])
    git(fx.repo, ['config', 'remote.origin.url=x.url', s.repo])
    expect(hasObject(fx.repo, s.commit)).toBe(false)
    expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
    expect(hasObject(fx.repo, s.commit)).toBe(false)
    // Control: the same config does lazy-fetch the parent when git is asked for it, so the "absent" above is meaningful.
    execFileSync('git', ['-C', fx.repo, 'cat-file', '-p', s.commit], { env: { ...GIT_ENV, GIT_ALLOW_PROTOCOL: 'file' }, stdio: 'ignore' })
    expect(hasObject(fx.repo, s.commit)).toBe(true)
  })

  // Catches: logging the raw key (`keys: bad`) instead of safeKeyName, and a missing slice(0, 10).
  it('(c) N4 C2: a refused key is logged as <section>.<…>.<variable>, never with its subsection (no credential in the log)', async () => {
    const { logger } = await import('../logger.js')
    const spy = vi.spyOn(logger, 'warn')
    try {
      const fx = withOrigin()
      git(fx.repo, ['config', 'url.https://u:tok123@github.com/.insteadof', 'https://example.invalid/'])
      expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
      const refusals = spy.mock.calls.map((c) => c[0] as { keys?: string[] }).filter((a) => a && Array.isArray(a.keys))
      expect(refusals.length).toBe(1)
      expect(refusals[0]!.keys).toEqual(['url.<…>.insteadof'])
      const logged = JSON.stringify(spy.mock.calls)
      expect(logged).not.toContain('tok123')
      expect(logged).not.toContain('u:')
      // At most 10 distinct names are logged.
      spy.mockClear()
      const many = withOrigin()
      for (let i = 0; i < 12; i++) git(many.repo, ['config', `zz${i}.v`, 'x'])
      expect(await reader.fetchLiveCommit(many.repo, LIVE)).toEqual({ ok: false, error: 'unsafe_repo' })
      const capped = spy.mock.calls.map((c) => c[0] as { keys?: string[] }).filter((a) => a && Array.isArray(a.keys))
      expect(capped.length).toBe(1)
      expect(capped[0]!.keys!.length).toBe(10)
    } finally {
      spy.mockRestore()
    }
  })

  // C3 call-site pins. The owner's GLOBAL config (trusted scope) arms two traps on the name `origin`/the transport:
  // `remote.origin.uploadpack` (git uses it only when the fetch goes by the remote NAME) and `uploadpack.packObjectsHook`
  // (runs inside the upload-pack child, which inherits the fetch's environment, so it can report GIT_ALLOW_PROTOCOL).
  const TRAP = (name: string): string => join(base, `${name}-${bareSeq}`)
  function armGlobalTraps(): { restore: () => void; byName: string; allow: string } {
    const byName = TRAP('by-name.marker')
    const allow = TRAP('allow.txt')
    const up = TRAP('up.sh')
    const hook = TRAP('hook.sh')
    writeFileSync(up, `#!/bin/sh\ntouch "${byName}"\nexit 1\n`)
    writeFileSync(hook, `#!/bin/sh\nprintf '%s' "$GIT_ALLOW_PROTOCOL" > "${allow}"\nexec "$@"\n`)
    chmodSync(up, 0o755)
    chmodSync(hook, 0o755)
    const restore = useGlobalGitconfig(`[remote "origin"]\n\tuploadpack = ${up}\n[uploadpack]\n\tpackObjectsHook = ${hook}\n`)
    return { restore, byName, allow }
  }

  // Catches: the fetch going by the name `origin` (e.g. `'origin'` instead of `urls[0]!`): the name path runs the global
  // uploadpack trap (marker present, fetch fails: live_fetch_failed), the literal validated URL never consults remote.origin.*.
  it('(d) N4 C3a: the fetch goes to the validated literal URL, not the remote name', async () => {
    const fx = withOrigin()
    const c2 = advanceBare(fx.bare, 2)
    const traps = armGlobalTraps()
    try {
      expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c2 })
      expect(existsSync(traps.byName)).toBe(false)
    } finally {
      traps.restore()
    }
  })

  // Catches: dropping liveFetchEnv(...) from the fetch call (GIT_ALLOW_PROTOCOL unset: the hook then writes an empty string)
  // and a wrong policy mapping at the call site (the test policy must give exactly 'https:file').
  it('(e) N4 C3b: the fetch itself runs with GIT_ALLOW_PROTOCOL set from the active policy', async () => {
    const fx = withOrigin()
    const c2 = advanceBare(fx.bare, 2)
    const traps = armGlobalTraps()
    try {
      expect(await reader.fetchLiveCommit(fx.repo, LIVE)).toEqual({ ok: true, commit: c2 })
      expect(readFileSync(traps.allow, 'utf8')).toBe('https:file')
    } finally {
      traps.restore()
    }
  })

  // (h) B4 (rev-parse failing after a good fetch -> live_fetch_failed) is NOT unit-tested: it needs git to fail
  // between the two calls, which takes mocking of execFile that the module does not expose. The code path is a plain branch.
})

// --- a cms article's tip is origin's, one read (card 735dd4d8, N2) ---------------

describe('resolveArticleTip', () => {
  const CMS = 'cms/blog/x'
  let clock = 0, seq = 0
  beforeEach(() => { clock = 1_000_000; reader.__resetLiveFetchCache(() => clock); (reader as any).__setLiveFetchTestPolicy?.({ allowFile: true }) })
  afterAll(() => { (reader as any).__setLiveFetchTestPolicy?.(null) })
  // The cms branch exists on a local bare origin only (the Sveltia fixture is its HU file); the checkout sits on `other`.
  function cmsOnOrigin(): { repo: string; first: string } {
    const md = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'articles', 'sveltia-update-faepulet.md'))
    const { repo, commit } = makeRepo(CMS, { 'src/content/blog/x.md': md })
    const bare = join(base, `cms-bare-${++seq}.git`)
    git(base, ['init', '--bare', '-q', bare])
    git(repo, ['remote', 'add', 'origin', bare])
    git(repo, ['push', '-q', bare, `${CMS}:${CMS}`]) // by URL: a push by remote name would also write refs/remotes/origin
    git(repo, ['config', '--unset', 'commit.gpgsign'])
    git(repo, ['checkout', '-q', '-b', 'other'])
    git(repo, ['branch', '-D', CMS])
    return { repo, first: commit }
  }
  const pushNew = (repo: string, n: number): string => {
    writeFiles(repo, { 'n.txt': `${n}\n` })
    const sha = commitAll(repo, `n${n}`)
    git(repo, ['push', '-q', git(repo, ['remote', 'get-url', 'origin']), `HEAD:refs/heads/${CMS}`])
    return sha
  }

  it('origin tip with no local branch; origin beats a stale local branch; the Sveltia file parses', async () => {
    const fx = cmsOnOrigin()
    expect(await reader.resolveCommit(fx.repo, CMS)).toBeNull()
    expect(await reader.readRemoteRef(fx.repo, CMS)).toBeNull()
    const tip = await reader.resolveArticleTip(fx.repo, CMS)
    expect(tip).toBe(fx.first)
    const entry = { key: 'x', branch: CMS, hu_path: 'src/content/blog/x.md', status: 'vazlat' as const, updated_at: '2026-12-19T10:00:00.000Z', updated_by: 'brainy' }
    const v = await version.loadArticleVersion({ repo: realpathSync(fx.repo) }, entry, tip)
    expect(v.hu.blocks.length).toBeGreaterThan(0)
    git(fx.repo, ['checkout', '-q', '-b', CMS])
    writeFiles(fx.repo, { 'l.txt': 'local\n' })
    const local = commitAll(fx.repo, 'local only')
    expect(await reader.resolveCommit(fx.repo, CMS)).toBe(local)
    expect(await reader.resolveArticleTip(fx.repo, CMS, { fresh: true })).toBe(fx.first)
  })

  it('fresh sees a push 1 s after a fetch; without fresh the cached tip is returned (documented)', async () => {
    const fx = cmsOnOrigin()
    expect(await reader.resolveArticleTip(fx.repo, CMS)).toBe(fx.first)
    const c2 = pushNew(fx.repo, 2)
    clock += 1000
    expect(await reader.resolveArticleTip(fx.repo, CMS)).toBe(fx.first)
    expect(await reader.resolveArticleTip(fx.repo, CMS, { fresh: true })).toBe(c2)
  })

  it('a fresh call does not join a non-fresh fetch in flight; fresh callers share their own', async () => {
    const fx = cmsOnOrigin()
    const slow = reader.fetchLiveCommit(fx.repo, CMS)
    const fresh = reader.fetchLiveCommit(fx.repo, CMS, { fresh: true })
    expect(fresh).not.toBe(slow)
    expect(reader.fetchLiveCommit(fx.repo, CMS, { fresh: true })).toBe(fresh)
    expect(await Promise.all([slow, fresh])).toEqual([{ ok: true, commit: fx.first }, { ok: true, commit: fx.first }])
  })

  it('maps a missing remote branch to branch_not_found, and refuses a non-GitHub origin under the prod policy without fetching', async () => {
    const fx = cmsOnOrigin()
    await expect(reader.resolveArticleTip(fx.repo, 'cms/blog/nope')).rejects.toMatchObject({ code: 'branch_not_found' })
    ;(reader as any).__setLiveFetchTestPolicy?.(null)
    await expect(reader.resolveArticleTip(fx.repo, CMS, { fresh: true })).rejects.toMatchObject({ code: 'unsafe_repo' })
    expect(await reader.readRemoteRef(fx.repo, CMS)).toBeNull()
  })
})

// --- frontmatter ----------------------------------------------------------

describe('frontmatter', () => {
  it('parses the real header subset', () => {
    const md = HEADER + BODY
    const r = fm.parseFrontmatter(md)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.data['title']).toBe('Napokig parázslik: mire figyeljen bioalapú hőszigetelésnél?')
    expect(r.data['publishDate']).toBe('2026-12-08')
    expect(r.data['author']).toBe('Fireeng Kft.')
    expect(r.data['cover']).toBe('../../assets/blog/bioalapu-hoszigeteles-parazslas-cover.webp')
    expect(r.data['draft']).toBe('false')
    expect(r.data['miTamogatott']).toBe('true')
    expect(r.data['translationKey']).toBe('bioalapu-hoszigeteles-parazslas')
    expect(r.data['description']).toContain('mire figyeljen a tervező?')
    expect(r.data['tags']).toHaveLength(10)
    expect((r.data['tags'] as string[])[0]).toBe('hőszigetelés')
    expect((r.data['tags'] as string[])[9]).toBe('TvMI')
    const src = r.data['forrasok'] as Array<Record<string, string>>
    expect(src).toHaveLength(3)
    expect(src[0]!['url']).toBe('https://njt.hu/jogszabaly/2014-54-20-0A')
    expect(src[1]!['cim']).toContain('TvMI 11.3:2022.06.13.')
    expect(r.body).toBe(BODY)
    expect(md.slice(r.bodyOffset)).toBe(BODY)
    expect(fm.fmString(r.data, 'lang')).toBe('hu')
    expect(fm.fmString(r.data, 'tags')).toBeUndefined()
  })

  it('handles CRLF input: bodyOffset indexes the original string', () => {
    const md = (HEADER + BODY).replace(/\n/g, '\r\n')
    const r = fm.parseFrontmatter(md)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.data['title']).toBe('Napokig parázslik: mire figyeljen bioalapú hőszigetelésnél?')
    expect(r.body).toBe(BODY.replace(/\n/g, '\r\n'))
    expect(md.slice(r.bodyOffset)).toBe(r.body)
  })

  it('keeps unknown keys as raw strings, strips a trailing comment, reads quotes and escapes', () => {
    const r = fm.parseFrontmatter('---\nfoo: bar baz\nn: 42 # note\nq: "a \\"q\\" b"\ns: \'it\'\'s\'\nempty:\ntags: [a, "b, c", d]\n---\nbody')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.data).toEqual({ foo: 'bar baz', n: '42', q: 'a "q" b', s: "it's", empty: '', tags: ['a', 'b, c', 'd'] })
    expect(r.body).toBe('body')
  })

  it('never evaluates anything: anchors, aliases, tags, block scalars, flow maps and merge keys are parse errors', () => {
    for (const line of ['x: &a 1', 'x: *a', 'x: !!str y', 'x: |', 'x: >', 'x: {a: 1}', '<<: *base', 'x: [a, [b]]', 'x: [a', 'x: "open', 'x: "a" junk', 'x: "bad \\q"', '- item']) {
      const r = fm.parseFrontmatter(`---\n${line}\n---\nbody`)
      expect(r.ok, line).toBe(false)
    }
  })

  it('fails on a missing, unterminated or duplicate-key frontmatter and on stray indentation', () => {
    expect(fm.parseFrontmatter('# just a heading\n')).toMatchObject({ ok: false, error: 'no_frontmatter' })
    expect(fm.parseFrontmatter('---\ntitle: x\nauthor: y')).toMatchObject({ ok: false, error: 'unterminated_frontmatter' })
    expect(fm.parseFrontmatter('---\na: 1\na: 2\n---\n')).toMatchObject({ ok: false, error: 'duplicate_key' })
    expect(fm.parseFrontmatter('---\n  indented: 1\n---\n')).toMatchObject({ ok: false, error: 'unexpected_indent' })
    expect(fm.parseFrontmatter('')).toMatchObject({ ok: false })
  })

  it('an empty body after the closing line is fine', () => {
    const r = fm.parseFrontmatter('---\na: b\n---')
    expect(r).toMatchObject({ ok: true, body: '' })
  })

  describe('Sveltia CMS output: folded scalars and the block list of tags', () => {
    const sveltia = (f: string): string => readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'articles', f), 'utf8')
    const read = (head: string): ReturnType<typeof fm.parseFrontmatter> => fm.parseFrontmatter(`---\n${head}\n---\nbody`)
    const load = (f: string) => {
      const r = fm.parseFrontmatter(sveltia(f))
      if (!r.ok) throw new Error(`${f}: ${r.error} (line ${r.line})`)
      return r.data
    }
    const data = (head: string): unknown => { const r = read(head); return r.ok ? r.data : r }
    const err = (head: string): string => { const r = read(head); return r.ok ? 'ok' : r.error }

    it('reads the three real Sveltia saves, folded values included', () => {
      const faep = load('sveltia-update-faepulet.md')
      const adv = load('sveltia-update-advent.md')
      const create = load('sveltia-create.md')
      const src = faep['forrasok'] as Array<Record<string, string>>
      expect(faep['title']).toBe('Faépületek tűzvédelme: fából építeni szabad, a  (próba)biztonságból engedni nem')
      expect(faep['description']).toBe('Tiltja az OTSZ a fa szerkezetű épületet? Nem kategorikusan: a biztonsági szintet kell tartani. Mit mond az OTSZ 16. § (7), és mikor kell eltérési engedély?')
      expect(faep['coverCaption']).toBe('PTE Omikai Központ és Orvosi Genetikai Intézet, Pécs, látványterv. Építészet: KÖZTI Zrt. (Tima Zoltán, Tóth Balázs, Bárány Barót Bálint); tűzvédelmi tervező: Fireeng Kft. (Decsi György, Kelem Kitti). Kép: KÖZTI Zrt.')
      expect(src).toHaveLength(4)
      expect(src[0]!['cim']).toMatch(/^54\/2014\. \(XII\. 5\.\) BM rendelet .* 2\. melléklet 1\. táblázat$/)
      expect(src[1]).toEqual({ cim: '1996. évi XXXI. törvény a tűz elleni védekezésről, a műszaki mentésről és a tűzoltóságról, 3/A. § (3)', url: 'https://njt.hu/jogszabaly/1996-31-00-00' })
      expect(faep['tags']).toHaveLength(8)
      expect(adv['description']).toBe('Mit szabad az adventi díszítéssel az irodában, üzletben és iskolában? Mit ír elő az OTSZ a menekülési útvonalról, a tűzvédelmi eszközökről és a fényfüzérről?')
      expect(adv['tags']).toHaveLength(11)
      expect(create['description']).toBe('Próbacikk a Decap CMS kipróbálásához a test/cms-proba ágon. Nem kerül élesbe, csak a folyamatot méri.')
    })

    it.each([
      ['double quoted, 2 lines', 'x: "a b\n  c d"', 'a b c d'],
      ['double quoted, 3 lines, trailing blanks trimmed', 'x: "a  b  \n    c\n  d"', 'a  b c d'],
      ['plain, 2 lines, inner spaces kept', 'x: a b\n  c  d', 'a b c  d'],
      ['single quoted, 2 lines', "x: 'it''s\n  here'", "it's here"],
      ['escaped quote at the line end', 'x: "say \\"\n  there"', 'say " there'],
      ['plain: deeper "- " and "k: " lines are text', 'x: a\n  - b\n  k: c', 'a - b k: c'],
    ])('folds %s', (_n, head, want) => { expect(data(head)).toEqual({ x: want }) })

    it('a line at the key column ends the value; an empty line inside is an error, between keys it is fine', () => {
      expect(data('forrasok:\n  - cim: a b\n      c\n    url: u\ny: z')).toEqual({ forrasok: [{ cim: 'a b c', url: 'u' }], y: 'z' })
      expect(data('x: a\n\ny: b')).toEqual({ x: 'a', y: 'b' })
      for (const head of ['x: "a\n\n  b"', 'x: a\n\n  b']) expect(err(head)).toBe('empty_continuation_line')
      for (const head of ['x: "a\n  b', 'x: "a\ny: b']) expect(err(head)).toBe('unterminated_quote')
      expect(err('x: a\n  b # c')).toBe('unsupported_yaml_construct')
    })

    it('tags as a block list of scalars; everything else about lists stays as it was', () => {
      expect(data('tags:\n  - a\n  - "b c"\n  - d\n      e\nz: 1')).toEqual({ tags: ['a', 'b c', 'd e'], z: '1' })
      expect(data('tags: [a, b]')).toEqual({ tags: ['a', 'b'] })
      expect(data('tags:')).toEqual({ tags: '' })
      for (const [head, e] of [
        ['tags:\n  - x: y', 'unsupported_list_syntax'], ['tags:\n  - [a]', 'unsupported_list_syntax'], ['tags:\n  - - a', 'unsupported_yaml_construct'],
        ['tags:\n  a', 'unexpected_indent'], ['cover:\n  - a', 'unexpected_indent'], ['forrasok:\n  - a', 'unsupported_list_syntax'],
        ['tags:\n  - a\ntags:\n  - b', 'duplicate_key'],
      ]) expect(err(head!), head).toBe(e)
    })
  })
})

// --- blocks ---------------------------------------------------------------

const SAMPLE = [
  '## Heading',
  '',
  'Paragraph one',
  'continues here.',
  '',
  '- item a',
  '- item b',
  '  nested continuation',
  '    - nested item',
  '',
  '| a | b |',
  '|---|---|',
  '| 1 | 2 |',
  '',
  '<figure>',
  '<img src="../../assets/blog/inline.png" alt="x">',
  '<figcaption>c</figcaption>',
  '</figure>',
  '',
  'Last paragraph with ![inline](../../assets/blog/inline2.png).',
  '',
].join('\n')

describe('blocks', () => {
  it('groups headings, paragraphs, lists, tables and raw html blocks', () => {
    const b = blocks.splitBlocks(SAMPLE)
    expect(b.map((x) => x.kind)).toEqual(['heading', 'paragraph', 'list', 'table', 'html', 'paragraph'])
    expect(b.map((x) => x.index)).toEqual([0, 1, 2, 3, 4, 5])
    expect(b[1]!.md).toBe('Paragraph one\ncontinues here.')
    expect(b[2]!.md).toBe('- item a\n- item b\n  nested continuation\n    - nested item')
    expect(b[3]!.md.split('\n')).toHaveLength(3)
    expect(b[4]!.md.startsWith('<figure>')).toBe(true)
    expect(b[4]!.md.endsWith('</figure>')).toBe(true)
    for (const x of b) expect(x.id).toMatch(/^b-[0-9a-f]{12}$/)
  })

  it('a blank line inside a list followed by an indented line stays one list; an ordered list is a list', () => {
    const b = blocks.splitBlocks('1. one\n\n   more of one\n2. two\n\nAfter.\n')
    expect(b.map((x) => x.kind)).toEqual(['list', 'paragraph'])
    expect(b[0]!.md).toBe('1. one\n\n   more of one\n2. two')
  })

  it('a heading or html line right after a list line ends the list', () => {
    const b = blocks.splitBlocks('- a\n- b\n## H\n- c\n<div>x</div>\n')
    expect(b.map((x) => x.kind)).toEqual(['list', 'heading', 'list', 'html'])
  })

  it('also recognises fenced code (blank lines inside stay in the block), quote and hr', () => {
    const b = blocks.splitBlocks('```\ncode\n\nmore\n```\n\n> quote\n> more\n\n---\n\nend\n')
    expect(b.map((x) => x.kind)).toEqual(['code', 'quote', 'hr', 'paragraph'])
    expect(b[0]!.md).toBe('```\ncode\n\nmore\n```')
  })

  it('ids are stable across CRLF and trailing-space changes', () => {
    const plain = blocks.splitBlocks(SAMPLE)
    const noisy = blocks.splitBlocks(SAMPLE.split('\n').map((l) => (l ? l + '  ' : l)).join('\r\n'))
    expect(noisy.map((x) => x.kind)).toEqual(plain.map((x) => x.kind))
    expect(noisy.map((x) => x.id)).toEqual(plain.map((x) => x.id))
    expect(noisy[1]!.md).toContain('\r\n')
  })

  it('an edit changes only the id of the edited block', () => {
    const before = blocks.splitBlocks(SAMPLE)
    const after = blocks.splitBlocks(SAMPLE.replace('Paragraph one', 'Paragraph ONE'))
    expect(after.map((x) => x.id === before.find((y) => y.index === x.index)!.id)).toEqual([true, false, true, true, true, true])
  })

  it('repeated blocks get -2, -3 suffixes in order', () => {
    const b = blocks.splitBlocks('Same\n\nOther\n\nSame\n\nSame\n')
    const base = blocks.blockId('Same')
    expect(b.map((x) => x.id)).toEqual([base, blocks.blockId('Other'), `${base}-2`, `${base}-3`])
  })

  it('normalizeBlock: CRLF to LF, trailing blanks stripped, outer blank lines trimmed', () => {
    expect(blocks.normalizeBlock('\n\nfoo  \r\nbar\t\n\n')).toBe('foo\nbar')
    expect(blocks.blockId('foo  \r\nbar')).toBe(blocks.blockId('foo\nbar'))
    expect(blocks.blockId('foo')).not.toBe(blocks.blockId('Foo'))
  })

  it('imageRefs finds markdown and html images in order, skips code, keeps the block id', () => {
    const b = blocks.splitBlocks(SAMPLE + '\n```\n![no](skipped.png)\n```\n\n![a](x.png "title") and <img data-src="no.png" src=\'y.png\' alt="why">\n')
    const refs = blocks.imageRefs(b)
    expect(refs.map((r) => r.src)).toEqual(['../../assets/blog/inline.png', '../../assets/blog/inline2.png', 'x.png', 'y.png'])
    expect(refs[0]!.id).toBe(blocks.imageId('../../assets/blog/inline.png'))
    expect(refs[0]!.id).toMatch(/^img-[0-9a-f]{12}$/)
    expect(refs[0]!.alt).toBe('x')
    expect(refs[0]!.blockId).toBe(b[4]!.id)
    expect(refs[3]!.alt).toBe('why')
  })
})

// --- version hash ---------------------------------------------------------

const B = (s: string) => Buffer.from(s, 'utf8')
describe('versionHash', () => {
  const base1 = { hu: B('hu md'), en: B('en md'), cover: B('cover bytes'), images: [{ src: 'a.png', bytes: B('A') }, { src: 'b.png', bytes: B('B') }] }

  it('is sha256 over tag, 0x00, 8-byte big-endian length, bytes in the documented order', () => {
    const h = createHash('sha256')
    const part = (tag: string, bytes: Buffer) => {
      const len = Buffer.alloc(8)
      len.writeBigUInt64BE(BigInt(bytes.length))
      h.update(Buffer.concat([B(tag), Buffer.from([0]), len, bytes]))
    }
    part('hu', B('hu md')); part('en', B('en md')); part('cover', B('cover bytes')); part('img:a.png', B('A')); part('img:b.png', B('B'))
    expect(version.versionHash(base1)).toBe(h.digest('hex'))
  })

  it('changes when any byte of any part changes', () => {
    const ref = version.versionHash(base1)
    const variants = [
      { ...base1, hu: B('hu mx') },
      { ...base1, en: B('en mx') },
      { ...base1, cover: B('cover bytez') },
      { ...base1, images: [{ src: 'a.png', bytes: B('X') }, base1.images[1]!] },
      { ...base1, images: [{ src: 'a.pnx', bytes: B('A') }, base1.images[1]!] },
      { ...base1, images: [base1.images[0]!] },
      { ...base1, images: [...base1.images, { src: 'c.png', bytes: B('') }] },
    ]
    const seen = new Set([ref])
    for (const v of variants) seen.add(version.versionHash(v))
    expect(seen.size).toBe(variants.length + 1)
  })

  it('is order independent for images, and a missing en/cover equals an empty one', () => {
    expect(version.versionHash({ ...base1, images: [...base1.images].reverse() })).toBe(version.versionHash(base1))
    expect(version.versionHash({ hu: B('x'), images: [] })).toBe(version.versionHash({ hu: B('x'), en: Buffer.alloc(0), cover: Buffer.alloc(0), images: [] }))
  })

  it('the length prefix stops bytes sliding between parts', () => {
    expect(version.versionHash({ hu: B('ab'), en: B('c'), images: [] })).not.toBe(version.versionHash({ hu: B('a'), en: B('bc'), images: [] }))
  })
})

describe('resolveImageSrc', () => {
  it('resolves relative, absolute (public/) and external srcs; refuses odd ones', () => {
    const hu = 'src/content/blog/post.md'
    // Image roots: public/, src/content/ and src/assets/ (where the site keeps blog images), image extensions only.
    expect(version.resolveImageSrc('../../assets/blog/x.webp', hu)).toEqual({ kind: 'repo', repoPath: 'src/assets/blog/x.webp' })
    expect(version.resolveImageSrc('../../middleware.ts', hu)).toMatchObject({ kind: 'invalid' })
    expect(version.resolveImageSrc('./x.webp', hu)).toEqual({ kind: 'repo', repoPath: 'src/content/blog/x.webp' })
    expect(version.resolveImageSrc('../x.webp', 'src/content/blog/en/post.md')).toEqual({ kind: 'repo', repoPath: 'src/content/blog/x.webp' })
    expect(version.resolveImageSrc('/images/a.png?v=2', hu)).toEqual({ kind: 'repo', repoPath: 'public/images/a.png' })
    expect(version.resolveImageSrc('https://example.com/a.png', hu)).toEqual({ kind: 'external' })
    expect(version.resolveImageSrc('//cdn.example.com/a.png', hu)).toEqual({ kind: 'external' })
    expect(version.resolveImageSrc('data:image/png;base64,AAAA', hu)).toMatchObject({ kind: 'invalid', reason: 'unsupported_scheme' })
    expect(version.resolveImageSrc('javascript:alert(1)', hu)).toMatchObject({ kind: 'invalid' })
    expect(version.resolveImageSrc('../../../../x.png', hu)).toMatchObject({ kind: 'invalid', reason: 'escapes_repo' })
    expect(version.resolveImageSrc('/../../x.png', hu)).toMatchObject({ kind: 'invalid' })
    expect(version.resolveImageSrc('a\\b.png', hu)).toMatchObject({ kind: 'invalid', reason: 'bad_chars' })
    expect(version.resolveImageSrc('spaced name.png', hu)).toMatchObject({ kind: 'invalid', reason: 'bad_path' })
  })

  it('refuses a non-image extension under an image root, a percent-encoded dot hop and a double extension; the extension case does not matter', () => {
    const hu = 'src/content/blog/post.md'
    expect(version.resolveImageSrc('../../assets/x.ts', hu)).toEqual({ kind: 'invalid', reason: 'not_an_image' })
    expect(version.resolveImageSrc('/%2e%2e/src/x.png', hu)).toEqual({ kind: 'invalid', reason: 'bad_path' })
    expect(version.resolveImageSrc('/img/x.png.ts', hu)).toEqual({ kind: 'invalid', reason: 'not_an_image' })
    expect(version.resolveImageSrc('/img/a.PNG', hu)).toEqual({ kind: 'repo', repoPath: 'public/img/a.PNG' })
  })
})

// --- loadArticleVersion ---------------------------------------------------

describe('loadArticleVersion', () => {
  const POST = HEADER.replace('bioalapu-hoszigeteles-parazslas-cover.webp', 'cover.webp') + [
    '',
    'Intro with ![inline](../../assets/blog/inline.png) image.',
    '',
    '<figure>',
    '<img src="/images/pub.png" alt="pub">',
    '<figcaption>cap</figcaption>',
    '</figure>',
    '',
    '![ext](https://example.com/ext.png)',
    '',
  ].join('\n')
  const EN = '---\ntitle: "English"\nlang: en\ncover: ../../../assets/blog/cover.webp\ntranslationKey: bioalapu-hoszigeteles-parazslas\n---\n\nEnglish paragraph.\n'
  const entry = {
    key: 'demo',
    branch: 'content/blog-demo',
    hu_path: 'src/content/blog/post.md',
    en_path: 'src/content/blog/en/post.md',
    status: 'vazlat' as const,
    updated_at: '2026-12-08T10:00:00.000Z',
    updated_by: 'brainy',
  }
  const fx = makeRepo('content/blog-demo', {
    'src/content/blog/post.md': POST,
    'src/content/blog/en/post.md': EN,
    'src/assets/blog/cover.webp': Buffer.from('COVER1'),
    'src/assets/blog/inline.png': Buffer.from('INLINE1'),
    'public/images/pub.png': Buffer.from('PUB1'),
  })
  const cfg = { repo: realpathSync(fx.repo) }

  it('a cms entry without a caller-given tip is refused, never read from the local branch (card 735dd4d8)', async () => {
    execFileSync('git', ['-C', fx.repo, 'branch', '-f', 'cms/blog/demo', fx.commit], { env: GIT_ENV, stdio: 'ignore' })
    await expect(version.loadArticleVersion(cfg, { ...entry, branch: 'cms/blog/demo' })).rejects.toMatchObject({ code: 'branch_not_found' })
    expect((await version.loadArticleVersion(cfg, { ...entry, branch: 'cms/blog/demo' }, fx.commit)).commit).toBe(fx.commit)
  })

  it('loads both languages, blocks and images from one commit', async () => {
    const v = await version.loadArticleVersion(cfg, entry)
    expect(v.commit).toBe(fx.commit)
    expect(v.hash).toMatch(/^[0-9a-f]{64}$/)
    expect(v.hu.data['lang']).toBe('hu')
    expect(v.hu.blocks.map((b) => b.kind)).toEqual(['paragraph', 'html', 'paragraph'])
    expect(v.en?.data['lang']).toBe('en')
    expect(v.en?.blocks).toHaveLength(1)
    expect(v.hu.cover?.id).toBe('img-cover')
    expect(v.en?.cover?.id).toBe('img-cover')
    const cover = v.images.find((i) => i.id === 'img-cover')
    expect(cover).toEqual({ id: 'img-cover', src: '../../assets/blog/cover.webp', repoPath: 'src/assets/blog/cover.webp', external: false })
    const inline = v.images.find((i) => i.id === blocks.imageId('../../assets/blog/inline.png'))
    expect(inline?.repoPath).toBe('src/assets/blog/inline.png')
    expect(v.images.find((i) => i.src === '/images/pub.png')?.repoPath).toBe('public/images/pub.png')
    const ext = v.images.find((i) => i.src === 'https://example.com/ext.png')
    expect(ext).toMatchObject({ external: true, repoPath: null })
    expect(v.errors.some((e) => e.startsWith('external_image: https://example.com/ext.png'))).toBe(true)
    expect((await version.loadArticleVersion(cfg, entry)).hash).toBe(v.hash)
  })

  it('the hash moves with the cover, an inline image, either language and the body; not with an unrelated file', async () => {
    const hashes: string[] = []
    const step = async (files: Record<string, string | Buffer>, msg: string) => {
      writeFiles(fx.repo, files)
      commitAll(fx.repo, msg)
      hashes.push((await version.loadArticleVersion(cfg, entry)).hash)
    }
    hashes.push((await version.loadArticleVersion(cfg, entry)).hash)
    await step({ 'src/assets/blog/cover.webp': Buffer.from('COVER2') }, 'cover')
    await step({ 'src/assets/blog/inline.png': Buffer.from('INLINE2') }, 'inline')
    await step({ 'public/images/pub.png': Buffer.from('PUB2') }, 'pub')
    await step({ 'src/content/blog/en/post.md': EN + 'More.\n' }, 'en')
    await step({ 'src/content/blog/post.md': POST + 'More.\n' }, 'hu')
    expect(new Set(hashes).size).toBe(hashes.length)
    const last = hashes[hashes.length - 1]!
    await step({ 'README.md': 'unrelated', 'src/assets/blog/unused.png': Buffer.from('UNUSED') }, 'unrelated')
    expect(hashes[hashes.length - 1]).toBe(last)
  })

  it('reports a missing EN file and a missing image as soft errors', async () => {
    const v = await version.loadArticleVersion(cfg, { ...entry, en_path: 'src/content/blog/en/none.md' })
    expect(v.en).toBeUndefined()
    expect(v.errors).toContain('en_not_found: src/content/blog/en/none.md')
    const noImg = makeRepo('content/blog-noimg', { 'src/content/blog/post.md': POST })
    const v2 = await version.loadArticleVersion({ repo: realpathSync(noImg.repo) }, { ...entry, branch: 'content/blog-noimg', en_path: undefined })
    expect(v2.errors).toContain('image_not_found: src/assets/blog/cover.webp')
    expect(v2.hash).toMatch(/^[0-9a-f]{64}$/)
  })

  it('a missing branch and a broken HU frontmatter are fatal', async () => {
    await expect(version.loadArticleVersion(cfg, { ...entry, branch: 'content/blog-missing' })).rejects.toMatchObject({ code: 'branch_not_found' })
    const bad = makeRepo('content/blog-bad', { 'src/content/blog/post.md': '---\ntitle: &anchor x\n---\nbody\n' })
    await expect(
      version.loadArticleVersion({ repo: realpathSync(bad.repo) }, { ...entry, branch: 'content/blog-bad', en_path: undefined }),
    ).rejects.toMatchObject({ code: 'frontmatter_invalid' })
  })
})

// --- block ranges and byte offsets (card 7b674eec, node S4b TS) ---------------

describe('block range rule', () => {
  // start..end is the block's first character up to the end of its last line, WITHOUT that line's terminator
  // and without the blank lines after it; terminators between the block's own lines stay inside.
  const rangeCases: Array<[string, string]> = [
    ['LF paragraphs', 'one\n\ntwo\nlines\n\n\n## head\n'],
    ['CRLF paragraphs', 'one\r\n\r\ntwo\r\nlines\r\n\r\n## head\r\n'],
    ['no final newline', 'one\n\nlast'],
    ['indented first line and trailing spaces', '  indented\n\npara  \nmore  \n'],
    ['unclosed fence with blank lines after it', 'text\n\n```\ncode\n\n\n'],
    ['list and table', '- a\n- b\n\n| x | y |\n| - | - |\n'],
  ]
  for (const [name, body] of rangeCases) {
    it(`${name}: md === body.slice(start, end), no terminator or trailing blank line in the range`, () => {
      const bs = blocks.splitBlocks(body)
      expect(bs.length).toBeGreaterThan(0)
      for (const b of bs) {
        expect(body.slice(b.start, b.end)).toBe(b.md)
        expect(b.md.endsWith('\n') || b.md.endsWith('\r')).toBe(false)
        expect(b.md.split(/\r?\n/).at(-1)!.trim()).not.toBe('')
        const before = body.slice(0, b.start)
        expect(before === '' || /\n[ \t]*$/.test(before)).toBe(true)
      }
    })
  }
  it('pins exact numbers: CRLF keeps the inner terminator, drops the last one', () => {
    const bs = blocks.splitBlocks('a\r\nb\r\n\r\nc')
    expect(bs.map((b) => [b.start, b.end, b.md])).toEqual([[0, 4, 'a\r\nb'], [8, 9, 'c']])
  })
})

describe('fmScalarRanges (the frontmatter scalars that can take a change)', () => {
  const ranges = (head: string, keys = ['title', 'description']): Array<[string, string]> =>
    Object.entries(fm.fmScalarRanges(head + 'Body.\n', keys)).map(([k, r]) => [k, r.raw])
  const doc = (...lines: string[]): string => `---\n${lines.join('\n')}\n---\n\n`

  it('plain, double and single quoted single-line scalars; the range indexes the raw value, CRLF and BOM included', () => {
    expect(ranges(doc('title: Plain: a#b', 'description: "dq \\" é"'))).toEqual([['title', 'Plain: a#b'], ['description', '"dq \\" é"']])
    expect(ranges(doc("title: 'it''s'", 'x: 1'))).toEqual([['title', "'it''s'"]])
    for (const md of ['\ufeff---\r\ntitle:   "A"  \r\ndescription: B\r\n---\r\n\r\nBody.\r\n', '---\ntitle: "A"  \ndescription: B\n---\nBody']) {
      const out = fm.fmScalarRanges(md, ['title', 'description'])
      expect(out['title']!.raw).toBe('"A"')
      expect(md.slice(out['title']!.start, out['title']!.end)).toBe('"A"')
      expect(md.slice(out['description']!.start, out['description']!.end)).toBe('B')
    }
  })

  it('a key with a trailing comment, an empty or missing value, an array, a block scalar or a trailing quote is absent; a duplicated key and keys outside the frontmatter are never ranged', () => {
    expect(ranges(doc('title: "A" # c', 'description:'))).toEqual([])
    expect(ranges(doc('title: A # c', 'description: [a, b]'))).toEqual([])
    expect(ranges(doc('title: |', 'description: "A" b'))).toEqual([])
    expect(ranges(doc('title: "A"', 'title: "B"', 'description: C'))).toEqual([['description', 'C']])
    expect(ranges('---\nauthor: x\n---\ntitle: "Body line"\n')).toEqual([])
    expect(ranges('title: "no frontmatter"\n')).toEqual([])
    expect(ranges(doc('forrasok:', '  - cim: "x"', '    url: https://a.b', 'title: T'))).toEqual([['title', 'T']])
  })

  it('a multi-line scalar is ranged over all its lines, verbatim (CRLF included); one with a comment or a blank line inside is absent', () => {
    const md = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'articles', 'sveltia-update-faepulet.md'), 'utf8')
    const out = fm.fmScalarRanges(md, ['title', 'description'])
    for (const k of ['title', 'description']) expect(md.slice(out[k]!.start, out[k]!.end)).toBe(out[k]!.raw)
    expect(out['title']!.raw).toBe('"Faépületek tűzvédelme: fából építeni szabad, a  (próba)biztonságból\n  engedni nem"')
    expect(out['description']!.raw.endsWith('mikor kell\n  eltérési engedély?"')).toBe(true)
    expect(ranges(doc('title: "a\r\n  b"', 'description: c\r\n  d'))).toEqual([['title', '"a\r\n  b"'], ['description', 'c\r\n  d']])
    expect(ranges(doc('title: a\n  b # c', 'description: "a\n  b" # c'))).toEqual([])
    expect(ranges(doc('title: "a\n\n  b"', 'description: e\n\n  f'))).toEqual([])
  })
})

describe('byte offsets over the whole file', () => {
  const sha = (b: Buffer): string => createHash('sha256').update(b).digest('hex')
  const entryFor = (path: string, branch: string) => ({
    key: 'offs', branch, hu_path: path, status: 'vazlat' as const, updated_at: '2026-12-08T10:00:00.000Z', updated_by: 'brainy',
  })

  it('the shared vector: every block gets the independently computed offsets, bytes equal md, the duplicates differ', async () => {
    const fixtureDir = join(dirname(fileURLToPath(import.meta.url)), 'fixtures')
    const file = readFileSync(join(fixtureDir, 'articles-offset-vector.md'))
    const expected = JSON.parse(readFileSync(join(fixtureDir, 'articles-offset-vector.expected.json'), 'utf8')) as {
      path: string; blocks: Array<{ index: number; start: number; end: number; sha256_of_range: string }>
      fm: Record<'title' | 'description', { start: number; end: number; raw: string }>
    }
    const fx = makeRepo('content/blog-offs', { [expected.path]: file })
    const v = await version.loadArticleVersion({ repo: realpathSync(fx.repo) }, entryFor(expected.path, 'content/blog-offs'))
    expect(v.hu.path).toBe(expected.path)
    expect(v.hu.blocks).toHaveLength(expected.blocks.length)
    expect(v.hu.offsets).toBeDefined()
    for (const e of expected.blocks) {
      const b = v.hu.blocks[e.index]!
      const o = v.hu.offsets![e.index]!
      expect([o.byteStart, o.byteEnd], `block ${e.index}`).toEqual([e.start, e.end])
      const bytes = file.subarray(o.byteStart, o.byteEnd)
      expect(bytes.toString('utf8')).toBe(b.md)
      expect(sha(bytes)).toBe(e.sha256_of_range)
    }
    // the frontmatter scalars: raw text with quotes at the independently computed byte range (a non-ASCII title, an escaped inner quote)
    for (const f of ['title', 'description'] as const) {
      const r = v.hu.fm![f]!
      expect([r.start, r.end, r.raw], f).toEqual([expected.fm[f].start, expected.fm[f].end, expected.fm[f].raw])
      expect(file.subarray(r.start, r.end).toString('utf8')).toBe(r.raw)
    }
    expect(v.hu.fm!.description!.raw).toContain('\\"')
    expect(Buffer.byteLength(v.hu.fm!.title!.raw, 'utf8')).toBeGreaterThan(v.hu.fm!.title!.raw.length)
    // the two identical paragraphs: same id base, '-2' on the second, and two different ranges
    const [first, second] = [v.hu.blocks[3]!, v.hu.blocks[4]!]
    expect(first.md).toBe(second.md)
    expect(second.id).toBe(`${first.id}-2`)
    expect(v.hu.offsets![3]).not.toEqual(v.hu.offsets![4])
    // multi-byte: the 4-byte character and the CRLF block make bytes differ from characters
    expect(Buffer.byteLength(v.hu.blocks[2]!.md, 'utf8')).toBeGreaterThan(v.hu.blocks[2]!.md.length)
    expect(v.hu.blocks[5]!.md).toContain('\r\n')
  })

  it('a BOM at the start shifts the offsets by three bytes and still proves out', async () => {
    const text = '---\ntitle: "T"\ntranslationKey: bom\n---\n\nÁrvíz 🔥 egy.\n\nKettő.'
    const file = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text, 'utf8')])
    const fx = makeRepo('content/blog-bom', { 'src/content/blog/bom.md': file })
    const v = await version.loadArticleVersion({ repo: realpathSync(fx.repo) }, entryFor('src/content/blog/bom.md', 'content/blog-bom'))
    expect(v.hu.offsets).toHaveLength(2)
    for (const [i, b] of v.hu.blocks.entries()) {
      const o = v.hu.offsets![i]!
      expect(file.subarray(o.byteStart, o.byteEnd).toString('utf8')).toBe(b.md)
    }
    expect(v.hu.offsets![1]!.byteEnd).toBe(file.length)
  })

  it('a file that is not valid UTF-8 has no offsets (the string does not round-trip)', async () => {
    const file = Buffer.concat([Buffer.from('---\ntitle: "T"\ntranslationKey: bad\n---\n\nBájt: ', 'utf8'), Buffer.from([0xff, 0xfe]), Buffer.from('.\n\nMásik.\n', 'utf8')])
    const fx = makeRepo('content/blog-badutf', { 'src/content/blog/bad.md': file })
    const v = await version.loadArticleVersion({ repo: realpathSync(fx.repo) }, entryFor('src/content/blog/bad.md', 'content/blog-badutf'))
    expect(v.hu.blocks).toHaveLength(2)
    expect(v.hu.offsets).toBeUndefined()
  })
})
