// An agent moved from a Claude login to a custom provider runs on the shared
// ~/.claude again while its old isolated dir stays behind. A reader that takes
// the isolated dir for its mere presence measures a dead session, and the
// context guard never fires (measured 2026-12-24).
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const FIXTURE = vi.hoisted(() => ({ root: '' }))
const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'config-dir-live-root-')))
FIXTURE.root = ROOT
const HOME = join(ROOT, 'home')
const PROJECT = join(ROOT, 'marveen')
const AGENT = 'moved'
const AGENT_PATH = join(PROJECT, 'agents', AGENT)
const ISOLATED = join(AGENT_PATH, '.claude-config')
const SHARED = join(HOME, '.claude')

vi.mock('node:os', async (orig) => ({
  ...(await orig<typeof import('node:os')>()),
  homedir: () => join(FIXTURE.root, 'home'),
}))
// mainConfigRoots() reads process.env.HOME before homedir(); keep the two in agreement.
const ORIGINAL_HOME = process.env.HOME
process.env.HOME = HOME

vi.mock('../config.js', async (orig) => ({
  ...(await orig<typeof import('../config.js')>()),
  MAIN_AGENT_ID: 'marveen',
  PROJECT_ROOT: join(FIXTURE.root, 'marveen'),
}))
vi.mock('../logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), debug: vi.fn(), error: vi.fn() },
}))

const { resolveAgentConfigDirForRead } = await import('../web/claude-plans.js')
const { projectsDirFor, readContextTokensFromProjectDir, resetTranscriptScansForTests } = await import('../web/active-model.js')
const { discoverAgentSources } = await import('../web/token-usage.js')

const OLD = new Date('2026-01-01T00:00:00Z')
const NEW = new Date('2026-01-02T00:00:00Z')

function transcript(configDir: string, workingDir: string, mtime: Date, tokens: number): string {
  const dir = projectsDirFor(workingDir, configDir)
  mkdirSync(dir, { recursive: true })
  const file = join(dir, 'session.jsonl')
  writeFileSync(file, `${JSON.stringify({ type: 'assistant', message: { usage: { input_tokens: tokens } } })}\n`)
  utimesSync(file, mtime, mtime)
  return dir
}

const resolved = () => resolveAgentConfigDirForRead(AGENT, PROJECT, HOME)

describe('resolveAgentConfigDirForRead: the live config root wins over a leftover isolated dir', () => {
  beforeEach(() => {
    rmSync(PROJECT, { recursive: true, force: true })
    rmSync(HOME, { recursive: true, force: true })
    mkdirSync(AGENT_PATH, { recursive: true })
    mkdirSync(join(SHARED, 'projects'), { recursive: true })
    resetTranscriptScansForTests()
  })

  afterAll(() => {
    process.env.HOME = ORIGINAL_HOME
    rmSync(ROOT, { recursive: true, force: true })
  })

  it('1. stale isolated, newer shared: null, and the context read gives the shared number', () => {
    transcript(ISOLATED, AGENT_PATH, OLD, 129_633)
    transcript(SHARED, AGENT_PATH, NEW, 285_000)
    expect(resolved()).toBeNull()
    expect(readContextTokensFromProjectDir(AGENT_PATH, resolved() ?? undefined)).toBe(285_000)
  })

  it('2. stale shared, newer isolated: isolated', () => {
    transcript(ISOLATED, AGENT_PATH, NEW, 1)
    transcript(SHARED, AGENT_PATH, OLD, 2)
    expect(resolved()).toBe(ISOLATED)
  })

  it('3. isolated projects symlinked to the shared one: isolated', () => {
    mkdirSync(ISOLATED, { recursive: true })
    symlinkSync(join(SHARED, 'projects'), join(ISOLATED, 'projects'))
    transcript(SHARED, AGENT_PATH, NEW, 1)
    expect(resolved()).toBe(ISOLATED)
  })

  it('4. only shared: null', () => {
    transcript(SHARED, AGENT_PATH, NEW, 1)
    expect(resolved()).toBeNull()
  })

  it('5. isolated without a transcript for this agent, shared with one: null', () => {
    mkdirSync(join(ISOLATED, 'projects'), { recursive: true })
    transcript(SHARED, AGENT_PATH, OLD, 1)
    expect(resolved()).toBeNull()
  })

  it('6. neither has a transcript: isolated', () => {
    mkdirSync(join(ISOLATED, 'projects'), { recursive: true })
    expect(resolved()).toBe(ISOLATED)
  })

  it('7. a newer transcript of another agent in the shared root does not count', () => {
    transcript(ISOLATED, AGENT_PATH, OLD, 1)
    transcript(SHARED, join(PROJECT, 'agents', 'other'), NEW, 2)
    expect(resolved()).toBe(ISOLATED)
  })

  it('8. a configured dir wins over a newer shared transcript', () => {
    writeFileSync(join(AGENT_PATH, 'agent-config.json'), JSON.stringify({ claudeConfigDir: '~/own-login' }))
    transcript(ISOLATED, AGENT_PATH, OLD, 1)
    transcript(SHARED, AGENT_PATH, NEW, 2)
    expect(resolved()).toBe(join(HOME, 'own-login'))
  })

  it('9. token discovery still lists both roots when the reader has moved to the shared one', () => {
    const isolatedDir = transcript(ISOLATED, AGENT_PATH, OLD, 1)
    const sharedDir = transcript(SHARED, AGENT_PATH, NEW, 2)
    expect(resolved()).toBeNull()
    const dirs = discoverAgentSources(PROJECT).filter((s) => s.agent === AGENT).map((s) => s.projectDir)
    expect(dirs.sort()).toEqual([isolatedDir, sharedDir].sort())
  })
})
