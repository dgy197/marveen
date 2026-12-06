// EMAILMAX3-1115 raised the email_send ceiling to 3 upstream; card 95042da9 pins it at 2 on this install
// (owner decision: level 3 lets the mail approval gate wave every send through). The seed ships 2, the merge
// no longer raises 2 -> 3, and it LOWERS a drifted 3 (or 99, or a non-integer / missing ceiling) back to 2.
// Narrowing only: a lower ceiling stays, the level is never touched, locked rows are pinned too. The merge is
// idempotent. Raising the level itself stays the owner's step (an owner session on the dashboard).
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, chmodSync, symlinkSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const SEED_PATH = join(ROOT, 'seed-config', 'autonomy-config.json')
const SCRIPT = join(ROOT, 'scripts', 'lib', 'autonomy-config-merge.mjs')
const SEED = JSON.parse(readFileSync(SEED_PATH, 'utf8')) as { categories: Array<Record<string, unknown>> }
type Merged = { config: { categories: Array<Record<string, unknown>> }; added: number; raised: string[]; lowered: string[] }
const { mergeAutonomyConfig, MAX_LEVEL_RAISES, CEILING_PINS, describeMerge } = (await import(pathToFileURL(SCRIPT).href)) as {
  mergeAutonomyConfig: (seed: unknown, live: unknown, raises?: unknown) => Merged
  MAX_LEVEL_RAISES: ReadonlyArray<{ key: string; from: number; to: number }>
  CEILING_PINS: Readonly<Record<string, number>>
  describeMerge: (r: { added: number; raised: string[]; lowered?: string[] }) => string
}

type Cat = Record<string, unknown>
const emailOf = (cfg: { categories: Cat[] }) => cfg.categories.find((c) => c.key === 'email_send')!
/** An install with email_send at the pinned ceiling 2, or a given category override. */
function liveWith(email: Partial<Cat>): { version: number; updated_at: number; categories: Cat[] } {
  const cats = SEED.categories.map((c) => (c.key === 'email_send' ? { ...c, maxLevel: 2, ...email } : { ...c }))
  return { version: 1, updated_at: 0, categories: cats }
}

describe('the seed', () => {
  it('ships email_send with ceiling 2 and starting level 1, not locked', () => {
    const e = SEED.categories.find((c) => c.key === 'email_send')!
    expect(e.maxLevel).toBe(2)
    expect(e.level).toBe(1)
    expect(e.locked).toBe(false)
  })

  it('the merge knows no raise (the upstream 2 -> 3 is dropped) and pins email_send at 2', () => {
    expect(MAX_LEVEL_RAISES).toEqual([])
    expect(CEILING_PINS).toEqual({ email_send: 2 })
  })
})

describe('mergeAutonomyConfig', () => {
  it('a drifted ceiling 3 or 99 is lowered to 2; the level stays what it was (level 3 too)', () => {
    for (const maxLevel of [3, 99]) {
      for (const level of [1, 2, 3]) {
        const r = mergeAutonomyConfig(SEED, liveWith({ maxLevel, level }))
        expect(r.lowered, `${maxLevel}/${level}`).toEqual(['email_send'])
        expect(r.raised).toEqual([])
        expect(emailOf(r.config).maxLevel).toBe(2)
        expect(emailOf(r.config).level).toBe(level)
      }
    }
  })

  it('a ceiling that is not an integer (missing, null, "3", "2") is set to 2 and reported as lowered', () => {
    for (const maxLevel of [undefined, null, '3', '2', 2.5]) {
      const live = liveWith({ maxLevel })
      if (maxLevel === undefined) delete (emailOf(live) as Cat).maxLevel
      const r = mergeAutonomyConfig(SEED, live)
      expect(r.lowered, String(maxLevel)).toEqual(['email_send'])
      expect(emailOf(r.config).maxLevel, String(maxLevel)).toBe(2)
    }
  })

  it('a ceiling narrowed to 1 stays 1 (narrowing only), a ceiling 2 stays 2; neither is lowered', () => {
    for (const maxLevel of [1, 2]) {
      const r = mergeAutonomyConfig(SEED, liveWith({ maxLevel, level: 1 }))
      expect(r.lowered).toEqual([])
      expect(r.raised).toEqual([])
      expect(emailOf(r.config).maxLevel).toBe(maxLevel)
    }
  })

  it('a locked email_send is pinned too', () => {
    const r = mergeAutonomyConfig(SEED, liveWith({ locked: true, maxLevel: 3, level: 1 }))
    expect(r.lowered).toEqual(['email_send'])
    expect(emailOf(r.config).maxLevel).toBe(2)
    expect(emailOf(r.config).locked).toBe(true)
  })

  it('a seed that ships 3 raises nothing and a fresh email_send from it lands at 2 (added, then pinned)', () => {
    const seed3 = { ...SEED, categories: SEED.categories.map((c) => (c.key === 'email_send' ? { ...c, maxLevel: 3 } : c)) }
    const r1 = mergeAutonomyConfig(seed3, liveWith({}))
    expect(r1.raised).toEqual([])
    expect(r1.lowered).toEqual([])
    expect(emailOf(r1.config).maxLevel).toBe(2)
    const live = liveWith({})
    live.categories = live.categories.filter((c) => c.key !== 'email_send')
    const r2 = mergeAutonomyConfig(seed3, live)
    expect(r2.added).toBe(1)
    expect(r2.lowered).toEqual(['email_send'])
    expect(emailOf(r2.config).maxLevel).toBe(2)
    expect(emailOf(r2.config).level).toBe(1)
  })

  it('a raise rule can never lift a pinned key above its pin (pins apply after raises)', () => {
    const seed3 = { ...SEED, categories: SEED.categories.map((c) => (c.key === 'email_send' ? { ...c, maxLevel: 3 } : c)) }
    const r = mergeAutonomyConfig(seed3, liveWith({ maxLevel: 2 }), [{ key: 'email_send', from: 2, to: 3 }])
    expect(r.raised).toEqual(['email_send'])
    expect(r.lowered).toEqual(['email_send'])
    expect(emailOf(r.config).maxLevel).toBe(2)
  })

  it('a second merge of the result changes nothing', () => {
    const first = mergeAutonomyConfig(SEED, liveWith({ maxLevel: 3, level: 3 }))
    const second = mergeAutonomyConfig(SEED, first.config)
    expect(second.lowered).toEqual([])
    expect(second.raised).toEqual([])
    expect(second.added).toBe(0)
    expect(second.config).toEqual(first.config)
  })

  it('other categories keep their ceiling (only pinned keys are narrowed)', () => {
    const live = liveWith({})
    const other = live.categories.find((c) => c.key !== 'email_send' && c.maxLevel === 3)
    if (other) {
      const r = mergeAutonomyConfig(SEED, live)
      expect(r.config.categories.find((c) => c.key === other.key)!.maxLevel).toBe(3)
    }
  })

  it('a category the install lacks is still added from the seed (the old merge), and nothing else changes', () => {
    const live = liveWith({ maxLevel: 2 })
    live.categories = live.categories.filter((c) => c.key !== 'deploy_retry')
    const r = mergeAutonomyConfig(SEED, live)
    expect(r.added).toBe(1)
    expect(r.lowered).toEqual([])
    expect(r.config.categories.find((c) => c.key === 'deploy_retry')).toEqual(SEED.categories.find((c) => c.key === 'deploy_retry'))
  })
})

describe('describeMerge', () => {
  it('the line is exactly `added=<n> raised=<keys or ->` when nothing was lowered (update.sh matches added=0 raised=-)', () => {
    expect(describeMerge({ added: 0, raised: [], lowered: [] })).toBe('added=0 raised=-')
    expect(describeMerge({ added: 0, raised: [] })).toBe('added=0 raised=-')
    expect(describeMerge({ added: 1, raised: ['x'], lowered: [] })).toBe('added=1 raised=x')
  })
  it('appends ` lowered=<keys>` only when something was lowered', () => {
    expect(describeMerge({ added: 0, raised: [], lowered: ['email_send'] })).toBe('added=0 raised=- lowered=email_send')
  })
})

describe('the command line update.sh runs', () => {
  let dir = ''
  let target = ''
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'emailmax2-')); target = join(dir, 'autonomy-config.json') })
  afterEach(() => rmSync(dir, { recursive: true, force: true }))
  const run = () => spawnSync(process.execPath, [SCRIPT, SEED_PATH, target], { encoding: 'utf8', timeout: 10_000 })

  it('lowers 3 -> 2 once, keeps the file mode and the level, and a second run writes nothing (idempotent)', () => {
    writeFileSync(target, JSON.stringify(liveWith({ level: 3, maxLevel: 3 }), null, 2) + '\n')
    chmodSync(target, 0o640)
    const first = run()
    expect(first.status).toBe(0)
    expect(first.stdout).toBe('added=0 raised=- lowered=email_send\n')
    const after = JSON.parse(readFileSync(target, 'utf8'))
    expect(emailOf(after).maxLevel).toBe(2)
    expect(emailOf(after).level).toBe(3)
    expect(statSync(target).mode & 0o777).toBe(0o640)
    const bytes = readFileSync(target)
    const mtime = statSync(target).mtimeMs
    const second = run()
    expect(second.stdout).toBe('added=0 raised=-\n')
    expect(readFileSync(target).equals(bytes)).toBe(true)
    expect(statSync(target).mtimeMs).toBe(mtime)
  })

  it('a ceiling already at 2 or narrowed to 1 is left byte for byte as it was (no write)', () => {
    for (const maxLevel of [1, 2]) {
      const text = JSON.stringify(liveWith({ maxLevel }))
      writeFileSync(target, text)
      expect(run().stdout).toBe('added=0 raised=-\n')
      expect(readFileSync(target, 'utf8')).toBe(text)
    }
  })

  it('runs when started through a path with a link in it (an install root reached through a symlink)', () => {
    const linkDir = join(dir, 'linked-root')
    symlinkSync(ROOT, linkDir)
    writeFileSync(target, JSON.stringify(liveWith({ maxLevel: 3 })))
    const r = spawnSync(process.execPath, [join(linkDir, 'scripts', 'lib', 'autonomy-config-merge.mjs'), SEED_PATH, target], { encoding: 'utf8', timeout: 10_000 })
    expect(r.stdout).toBe('added=0 raised=- lowered=email_send\n')
    expect(emailOf(JSON.parse(readFileSync(target, 'utf8'))).maxLevel).toBe(2)
  })

  it('a config that does not parse is left alone: exit 1, nothing written', () => {
    writeFileSync(target, '{ not json')
    const r = run()
    expect(r.status).toBe(1)
    expect(r.stdout).toBe('')
    expect(readFileSync(target, 'utf8')).toBe('{ not json')
  })
})

describe('update.sh', () => {
  const UPDATE = readFileSync(join(ROOT, 'update.sh'), 'utf8')
  it('runs the merge ABOVE the up-to-date exit, and at the seed-config place through the same function', () => {
    const def = UPDATE.indexOf('autonomy_config_merge() {')
    const firstCall = UPDATE.indexOf('\nautonomy_config_merge\n')
    const upToDateExit = UPDATE.indexOf('Már a legfrissebb verzión vagy')
    expect(def).toBeGreaterThan(-1)
    expect(firstCall).toBeGreaterThan(def)
    expect(upToDateExit).toBeGreaterThan(firstCall)
    const seedBlock = UPDATE.slice(UPDATE.indexOf('SEED_CONFIG_DIR="$INSTALL_DIR/seed-config"'))
    expect(seedBlock.slice(0, 1500)).toContain('autonomy_config_merge')
    expect(UPDATE).toContain('node "$INSTALL_DIR/scripts/lib/autonomy-config-merge.mjs" "$seed" "$target"')
  })

  it('still matches the literal quiet line `added=0 raised=-` (the lowered suffix only appears when it happened)', () => {
    expect(UPDATE).toContain('"added=0 raised=-") ;;')
  })

  it('the old inline merge is gone (one merge, one place to change)', () => {
    expect(UPDATE).not.toContain("const existing = new Set(live.categories.map(c => c.key));")
  })
})

describe('the dashboard start (src/web/autonomy-config-boot.ts)', () => {
  let store = ''
  beforeEach(() => { store = mkdtempSync(join(tmpdir(), 'emailmax2-boot-')) })
  afterEach(() => rmSync(store, { recursive: true, force: true }))
  const boot = async () => (await import('../web/autonomy-config-boot.js')).mergeAutonomyConfigAtBoot({ root: ROOT, store })

  it('lowers a drifted 3 to 2 on the first start, writes nothing on the next (the same script update.sh runs)', async () => {
    writeFileSync(join(store, 'autonomy-config.json'), JSON.stringify(liveWith({ level: 1, maxLevel: 3 })))
    const first = await boot()
    expect(first).toMatchObject({ added: 0, raised: [], lowered: ['email_send'], wrote: true, line: 'added=0 raised=- lowered=email_send' })
    const after = JSON.parse(readFileSync(join(store, 'autonomy-config.json'), 'utf8'))
    expect([emailOf(after).level, emailOf(after).maxLevel]).toEqual([1, 2])
    const bytes = readFileSync(join(store, 'autonomy-config.json'))
    expect(await boot()).toMatchObject({ wrote: false, line: 'added=0 raised=-' })
    expect(readFileSync(join(store, 'autonomy-config.json')).equals(bytes)).toBe(true)
  })

  it('a narrowed ceiling stays, and no config yet means nothing to do (the installer seeds it)', async () => {
    expect(await boot()).toBeNull()
    writeFileSync(join(store, 'autonomy-config.json'), JSON.stringify(liveWith({ maxLevel: 1 })))
    expect(await boot()).toMatchObject({ wrote: false, raised: [], lowered: [] })
  })

  it('leaves no temp file behind, and its temp name is one the store watcher counts as a system file', async () => {
    writeFileSync(join(store, 'autonomy-config.json'), JSON.stringify(liveWith({ maxLevel: 3 })))
    await boot()
    expect(readdirSync(store)).toEqual(['autonomy-config.json'])
    expect(readFileSync(SCRIPT, 'utf8')).toMatch(/\.tmp`/)
  })

  it("the temp file is created exclusively (flag 'wx') under a random name: a link planted at that name is an error, not a path", () => {
    const src = readFileSync(SCRIPT, 'utf8')
    expect(src).toMatch(/writeFileSync\(tmp, [^\n]*flag: 'wx'/)
    expect(src).toMatch(/randomBytes\(4\)\.toString\('hex'\)/)
    // What 'wx' does with a link already at the name: EEXIST, and the link's target is not written.
    const victim = join(store, 'victim.txt')
    writeFileSync(victim, 'untouched')
    const planted = join(store, 'planted.tmp')
    symlinkSync(victim, planted)
    expect(() => writeFileSync(planted, 'x', { flag: 'wx' })).toThrow(/EEXIST/)
    expect(readFileSync(victim, 'utf8')).toBe('untouched')
  })

  it('index.ts runs it at start, before the web server, and a failure only logs', () => {
    const idx = readFileSync(join(ROOT, 'src', 'index.ts'), 'utf8')
    const at = idx.indexOf('await mergeAutonomyConfigAtBoot()')
    expect(at).toBeGreaterThan(idx.indexOf('initDatabase()'))
    expect(at).toBeLessThan(idx.indexOf('startWebServer(WEB_PORT)'))
    expect(idx.slice(at - 200, at + 400)).toMatch(/try \{[\s\S]*catch \(err\) \{\s*logger\.warn/)
  })
})
