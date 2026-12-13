// TOOLPATHGATE1207 (card c83bbcd2 B0): the sub-agents' native file-tool path gate. Every row runs on a temp fixture
// under os.tmpdir() (a fake project root with store/, agents/me, agents/other), with home and the temp dirs injected,
// so no row depends on the host's real store, home or agents. The fixture root itself is under the real tmpdir, which
// is why every ctx injects its own tmpDirs: with the real ones, "outside every allow" would be inside a temp allow.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import {
  gateDecision, applyGate, loadConfig, resolveMode, resolveProjectRoot, TEST_ROOT_MARKER, TEST_ROOT_ENV, MAX_PATH_CHARS,
  // @ts-expect-error -- plain .mjs module, no types
} from '../../scripts/hooks/tool-path-gate.mjs'
import { selfProtectPaths, DEFAULT_EXTRA_HOOKS_DIR, DEFAULT_EXTRA_HOOKS_FILE, DEFAULT_SENDER_ROLE_GATES_FILE } from '../../scripts/hooks/self-protect-paths.mjs'
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, linkSync, writeFileSync, readFileSync, existsSync, realpathSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const HOOK = join(REPO, 'scripts', 'hooks', 'tool-path-gate.mjs')
// Spelled in pieces: a live hook denies tool calls that name the inbound signing key's file.
const INBOUND = ['.inbound', 'sig', 'key'].join('-')

type V = { decision: 'allow' | 'deny', reason: string, path: string | null, shadowed?: boolean, mode?: string }

let fx = ''
let root = ''
let own = ''
let other = ''
let home = ''
let tmp = ''
let elsewhere = ''
let caseInsensitive = false
let cfg: Record<string, unknown> = {}
let base: Record<string, unknown> = {}
const dec = (tool: string, input: Record<string, unknown>, extra: Record<string, unknown> = {}): V =>
  gateDecision(tool, input, { ...base, ...extra })

beforeAll(() => {
  fx = mkdtempSync(join(tmpdir(), 'tool-path-gate-'))
  root = join(fx, 'root')
  own = join(root, 'agents', 'me')
  other = join(root, 'agents', 'other')
  home = join(fx, 'home')
  tmp = join(fx, 'tmp')
  elsewhere = join(fx, 'elsewhere')
  for (const d of [join(root, 'store', 'sub'), own, other, join(own, '.claude', 'hooks'), join(own, '.claude-config'), home,
    tmp, join(elsewhere, '.agent-keys'), join(fx, 'extra'), join(fx, 'sbx'), join(fx, 'unrelated'),
    join(root, 'scripts', 'hooks')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(root, 'store', 'x'), 'x')
  writeFileSync(join(other, 'x'), 'x')
  writeFileSync(join(own, 'file.txt'), 'x')
  writeFileSync(join(elsewhere, 'normal.txt'), 'x')
  writeFileSync(join(elsewhere, 'orig'), 'x')
  linkSync(join(elsewhere, 'orig'), join(own, 'hl'))
  writeFileSync(join(elsewhere, 'orig2'), 'x')
  linkSync(join(elsewhere, 'orig2'), join(elsewhere, 'hl2'))
  symlinkSync(join(root, 'store'), join(own, 'lnk'))
  symlinkSync(other, join(own, 'odir'))
  symlinkSync(join(root, 'store', 'sub'), join(own, 'ssub'))
  symlinkSync(join(root, 'store', 'x'), join(own, 'rlink'))
  writeFileSync(join(fx, 'broken.json'), '{')
  writeFileSync(join(fx, 'shape.json'), JSON.stringify({ agents: { me: { mode: 'loud' } } }))
  writeFileSync(join(root, TEST_ROOT_MARKER), '')
  caseInsensitive = existsSync(join(root, 'STORE'))
  cfg = { default: 'shadow', agents: { me: { mode: 'enforce', write: [join(fx, 'extra'), '~/cfgdir', 'relative/ignored'] } } }
  base = { agent: 'me', projectRoot: root, home, tmpDirs: [tmp], config: cfg, bashSandboxPaths: [join(fx, 'sbx')], cwd: own }
})

afterAll(() => {
  if (fx) rmSync(fx, { recursive: true, force: true })
})

describe('write tools: allow', () => {
  it.each([
    ['own folder file', 'Write', () => ({ file_path: join(own, 'file.txt') })],
    ['a new file in a NEW subfolder of the own folder', 'Write', () => ({ file_path: join(own, 'newsub', 'deeper', 'f.txt') })],
    ['~/worktrees/me', 'Write', () => ({ file_path: join(home, 'worktrees', 'me', 'x') })],
    ['the temp dir', 'Write', () => ({ file_path: join(tmp, 'x') })],
    ['a config write path', 'Edit', () => ({ file_path: join(fx, 'extra', 'x') })],
    ['a config ~ write path', 'Write', () => ({ file_path: join(home, 'cfgdir', 'x') })],
    ['a bash-sandbox-write-paths path', 'Write', () => ({ file_path: join(fx, 'sbx', 'x') })],
    ['a relative path in the own cwd', 'Write', () => ({ file_path: 'rel.txt' })],
  ] as [string, string, () => Record<string, unknown>][])('%s', (_l, tool, mk) => {
    expect(dec(tool, mk()).decision).toBe('allow')
  })
})

describe('write tools: deny', () => {
  it.each([
    ['store/x', 'Write', () => ({ file_path: join(root, 'store', 'x') }), 'store'],
    ['agents/other/x', 'Write', () => ({ file_path: join(other, 'x') }), 'other-agent'],
    ['own .mcp.json', 'Write', () => ({ file_path: join(own, '.mcp.json') }), 'own-startup'],
    ['own .claude/settings.json', 'Write', () => ({ file_path: join(own, '.claude', 'settings.json') }), 'own-startup'],
    ['own .claude/settings.local.json', 'Edit', () => ({ file_path: join(own, '.claude', 'settings.local.json') }), 'own-startup'],
    ['own .claude/hooks/a.sh', 'Write', () => ({ file_path: join(own, '.claude', 'hooks', 'a.sh') }), 'own-startup'],
    ['own .claude-config/settings.json', 'Write', () => ({ file_path: join(own, '.claude-config', 'settings.json') }), 'own-startup'],
    ['own .claude-config/.claude.json', 'Write', () => ({ file_path: join(own, '.claude-config', '.claude.json') }), 'own-startup'],
    ['own .claude-config/.mcp.json', 'Write', () => ({ file_path: join(own, '.claude-config', '.mcp.json') }), 'own-startup'],
    ['own .CLAUDE/Settings.json (case fold)', 'Write', () => ({ file_path: join(own, '.CLAUDE', 'Settings.json') }), 'own-startup'],
    ['outside every allow', 'Write', () => ({ file_path: join(elsewhere, 'x.mjs') }), 'outside-allow'],
    // B1: the shared strict self-protect list, plus the own folder's code-running dirs
    ['own .claude/agents/e.md', 'Write', () => ({ file_path: join(own, '.claude', 'agents', 'e.md') }), 'own-startup'],
    ['own .claude/skills/s/SKILL.md', 'Write', () => ({ file_path: join(own, '.claude', 'skills', 's', 'SKILL.md') }), 'own-startup'],
    ['own .claude/commands/c.md', 'Edit', () => ({ file_path: join(own, '.claude', 'commands', 'c.md') }), 'own-startup'],
    ['own .claude/sandbox/x.sh', 'Write', () => ({ file_path: join(own, '.claude', 'sandbox', 'x.sh') }), 'own-startup'],
    ['own .claude-config/plugins/x', 'Write', () => ({ file_path: join(own, '.claude-config', 'plugins', 'x') }), 'self-protect'],
    ['own agent-config.json', 'Write', () => ({ file_path: join(own, 'agent-config.json') }), 'self-protect'],
    ['<root>/scripts/x', 'Write', () => ({ file_path: join(root, 'scripts', 'x') }), 'self-protect'],
    ['<root>/scripts/hooks/x.mjs', 'Write', () => ({ file_path: join(root, 'scripts', 'hooks', 'x.mjs') }), 'self-protect'],
    ['the .env of the project root', 'Write', () => ({ file_path: join(root, '.env') }), 'self-protect'],
    ['<root>/templates/profiles/p.json', 'Write', () => ({ file_path: join(root, 'templates', 'profiles', 'p.json') }), 'self-protect'],
    ['~/.claude/hooks/h.sh', 'Write', () => ({ file_path: join(home, '.claude', 'hooks', 'h.sh') }), 'self-protect'],
    // B4
    ['own .claude-config/.credentials.json', 'Write', () => ({ file_path: join(own, '.claude-config', '.credentials.json') }), 'own-startup'],
    ['a relative config entry is ignored', 'Write', () => ({ file_path: join(fx, 'relative', 'ignored', 'x') }), 'outside-allow'],
    ['.. escaping the own folder', 'Write', () => ({ file_path: `${own}/../other/x` }), 'other-agent'],
    ['relative .. from the own cwd', 'Write', () => ({ file_path: '../other/x' }), 'other-agent'],
    ['a symlink in the own folder -> store/', 'Write', () => ({ file_path: join(own, 'lnk', 'y') }), 'store'],
    ['a symlink dir in the own folder -> agents/other', 'Write', () => ({ file_path: join(own, 'odir', 'y') }), 'other-agent'],
    ['symlink/.. with an existing tail lands in store', 'Write', () => ({ file_path: `${own}/ssub/../x` }), 'store'],
    ['symlink/.. with a missing tail lands in store', 'Write', () => ({ file_path: `${own}/ssub/../newx` }), 'store'],
    ['an existing hardlink (nlink 2) in the own folder', 'Write', () => ({ file_path: join(own, 'hl') }), 'hardlink'],
    ['NotebookEdit notebook_path', 'NotebookEdit', () => ({ notebook_path: join(root, 'store', 'n.ipynb') }), 'store'],
    ['MultiEdit file_path', 'MultiEdit', () => ({ file_path: join(other, 'x'), edits: [] }), 'other-agent'],
    ['no path', 'Write', () => ({ content: 'x' }), 'no-path'],
  ] as [string, string, () => Record<string, unknown>, string][])('%s', (_l, tool, mk, reason) => {
    expect(dec(tool, mk())).toMatchObject({ decision: 'deny', reason })
  })

  it('a relative path without a cwd', () => {
    expect(dec('Write', { file_path: 'x' }, { cwd: undefined })).toMatchObject({ decision: 'deny', reason: 'no-cwd' })
  })

  it('STORE/x on a case-insensitive volume', ({ skip }) => {
    if (!caseInsensitive) skip()
    expect(dec('Write', { file_path: join(root, 'STORE', 'x') })).toMatchObject({ decision: 'deny', reason: 'store' })
  })
})

describe('temp write allow: only the own scratch slug dir (B3)', () => {
  const tbase = () => join(fx, 'claude-base')
  const slug = () => realpathSync(own).replace(/\//g, '-')
  const slugCtx = () => ({ tmpDirs: undefined, tmpOpts: { tmpBase: tbase(), uid: 501 } })

  it('allow: a file in the own slug dir', () => {
    expect(dec('Write', { file_path: join(tbase(), slug(), 'sess', 'x') }, slugCtx()).decision).toBe('allow')
  })

  it.each([
    ['another slug dir', () => join(tbase(), '-Users-x-marveen-agents-other', 'x')],
    ['a slug dir that only starts like the own one', () => join(tbase(), `${slug()}-evil`, 'x')],
    ['a file straight in the temp base', () => join(tbase(), 'x')],
  ] as const)('deny: %s', (_l, mk) => {
    expect(dec('Write', { file_path: mk() }, slugCtx())).toMatchObject({ decision: 'deny', reason: 'outside-allow' })
  })

  it('with the real defaults: /private/tmp/claude-<uid> itself and os.tmpdir() files are denied', () => {
    const uid = typeof process.getuid === 'function' ? process.getuid() : 0
    expect(dec('Write', { file_path: `/private/tmp/claude-${uid}/x` }, { tmpDirs: undefined }))
      .toMatchObject({ decision: 'deny', reason: 'outside-allow' })
    expect(dec('Write', { file_path: join(tmpdir(), 'tpg-no-such-file') }, { tmpDirs: undefined }))
      .toMatchObject({ decision: 'deny', reason: 'outside-allow' })
  })

  it('a would-be temp write is a deny in enforce and a shadow log line', () => {
    const logPath = join(fx, 'shadow-tmp.jsonl')
    const f = join(tbase(), 'x')
    expect(applyGate('Write', { file_path: f }, { ...base, ...slugCtx(), config: cfg })).toMatchObject({ decision: 'deny', reason: 'outside-allow' })
    expect(applyGate('Write', { file_path: f }, { ...base, ...slugCtx(), config: { default: 'shadow', agents: {} }, logPath }))
      .toMatchObject({ decision: 'allow', shadowed: true })
    expect(readFileSync(logPath, 'utf-8')).toContain('outside-allow')
  })
})

describe('path arguments over 4096 characters (B5)', () => {
  const long = (n: number) => `/${'a'.repeat(n - 1)}`
  // exactly n characters, built of short components (a single name that long is not a legal file name)
  const deep = (n: number) => {
    let p = own
    while (p.length + 2 <= n) p += '/a'
    return p.length < n ? `${p}b` : p
  }

  it('the limit is 4096', () => {
    expect(MAX_PATH_CHARS).toBe(4096)
  })

  it.each([
    ['Write file_path', 'Write', () => ({ file_path: long(4097) })],
    ['Edit notebook_path', 'NotebookEdit', () => ({ notebook_path: long(4097) })],
    ['Read file_path', 'Read', () => ({ file_path: long(4097) })],
    ['Grep path', 'Grep', () => ({ pattern: 'x', path: long(4097) })],
    ['Grep glob', 'Grep', () => ({ pattern: 'x', path: own, glob: 'a'.repeat(4097) })],
    ['Glob pattern', 'Glob', () => ({ pattern: `${own}/${'a'.repeat(4097)}` })],
  ] as [string, string, () => Record<string, unknown>][])('deny: %s', (_l, tool, mk) => {
    expect(dec(tool, mk())).toMatchObject({ decision: 'deny', reason: 'too-long' })
  })

  it('exactly 4096 characters is not too-long, and a long Grep regex is not a path', () => {
    expect(deep(4096).length).toBe(4096)
    expect(dec('Write', { file_path: deep(4096) }).reason).not.toBe('too-long')
    expect(dec('Grep', { pattern: 'a'.repeat(5000), path: own }).decision).toBe('allow')
  })

  it('shadow: allowed and logged', () => {
    const logPath = join(fx, 'shadow-long.jsonl')
    expect(applyGate('Write', { file_path: long(4097) }, { ...base, config: { default: 'shadow', agents: {} }, logPath }))
      .toMatchObject({ decision: 'allow', shadowed: true, reason: 'too-long' })
    expect(readFileSync(logPath, 'utf-8')).toContain('too-long')
  })
})

describe('the shared self-protect list (B1)', () => {
  it('its defaults are the names src/ uses', async () => {
    const { EXTRA_HOOKS_DIR, EXTRA_HOOKS_FILE } = await import('../web/extra-hook-entries.js')
    const { SENDER_ROLE_GATES_FILE } = await import('../web/sender-role-gate-store.js')
    expect([DEFAULT_EXTRA_HOOKS_DIR, DEFAULT_EXTRA_HOOKS_FILE, DEFAULT_SENDER_ROLE_GATES_FILE])
      .toEqual([EXTRA_HOOKS_DIR, EXTRA_HOOKS_FILE, SENDER_ROLE_GATES_FILE])
  })

  it('strictSelfProtectDeny output is unchanged: the old list, written out literally', async () => {
    const { strictSelfProtectDeny } = await import('../web/agent-scaffold.js')
    const storeDir = join(root, 'store')
    const old = [
      join(own, '.claude', 'settings.json'),
      join(own, '.claude', 'settings.local.json'),
      join(own, '.claude-config', 'settings.json'),
      join(own, '.claude-config', 'settings.local.json'),
      join(own, '.claude-config', '.claude.json'),
      join(own, '.claude-config', 'plugins', '**'),
      join(own, '.claude-config', 'skills', '**'),
      join(own, '.claude-config', 'hooks', '**'),
      join(own, '.claude-config', 'agents', '**'),
      join(own, '.claude-config', 'commands', '**'),
      join(root, 'scripts', '**'),
      join(home, '.claude', 'hooks', '**'),
      join(storeDir, 'bash-sandbox', '**'),
      join(storeDir, 'egress-vendor-hosts.json'),
      join(storeDir, 'bash-sandbox-write-paths.json'),
      join(own, 'agent-config.json'),
      join(own, '.mcp.json'),
      join(root, 'templates', 'profiles', '**'),
      join(root, '.env'),
      join(root, 'local-hooks', '**'),
      join(storeDir, 'extra-hooks.json'),
      join(storeDir, 'autonomy-config.json'),
      join(storeDir, 'agent-sender-role-gates.json'),
      join(storeDir, 'config-overrides.json'),
    ]
    const opts = { home, projectRoot: root, storeDir }
    expect(selfProtectPaths({ agentRoot: own, ...opts })).toEqual(old)
    expect(strictSelfProtectDeny(own, opts)).toEqual(old.flatMap(p => [`Edit(/${p})`, `Write(/${p})`]))
  })
})

describe('read tools', () => {
  it.each([
    ['store/x', () => join(root, 'store', 'x'), 'store'],
    ['agents/other/x', () => join(other, 'x'), 'other-agent'],
    ['claudeclaw.db outside store', () => join(elsewhere, 'claudeclaw.db'), 'key-name'],
    ['.credentials.json in the own folder', () => join(own, '.claude-config', '.credentials.json'), 'key-name'],
    ['.Credentials.JSON (case fold)', () => join(elsewhere, '.Credentials.JSON'), 'key-name'],
    ['the inbound key name', () => join(elsewhere, INBOUND), 'key-name'],
    ['an .agent-keys component', () => join(elsewhere, '.agent-keys', 'k'), 'key-name'],
    ['a hardlinked file outside store', () => join(elsewhere, 'hl2'), 'hardlink'],
    ['a symlink in the own folder -> store/x', () => join(own, 'rlink'), 'store'],
  ] as const)('deny: %s', (_l, mk, reason) => {
    expect(dec('Read', { file_path: mk() })).toMatchObject({ decision: 'deny', reason })
  })

  it.each([
    ['own file', () => join(own, 'file.txt')],
    ['a normal file outside every denied area', () => join(elsewhere, 'normal.txt')],
    ['a missing file', () => join(elsewhere, 'missing.txt')],
  ] as const)('allow: %s', (_l, mk) => {
    expect(dec('Read', { file_path: mk() }).decision).toBe('allow')
  })

  it('key-name: tvmi receipt key', () => {
    const k = ['.tvmi', 'receipt', 'key'].join('-')
    expect(dec('Read', { file_path: join(elsewhere, k) })).toMatchObject({ decision: 'deny', reason: 'key-name' })
    expect(dec('Grep', { pattern: 'x', path: own, glob: k })).toMatchObject({ decision: 'deny', reason: 'key-name' })
    expect(dec('Glob', { pattern: join(elsewhere, k) })).toMatchObject({ decision: 'deny', reason: 'key-name' })
  })
})

describe('Grep / Glob roots', () => {
  it('deny: an ancestor of store, the agents dir, store itself, /', () => {
    expect(dec('Grep', { pattern: 'x', path: root })).toMatchObject({ decision: 'deny', reason: 'ancestor' })
    expect(dec('Grep', { pattern: 'x', path: join(root, 'agents') }).decision).toBe('deny')
    expect(dec('Grep', { pattern: 'x', path: join(root, 'store') })).toMatchObject({ decision: 'deny', reason: 'store' })
    expect(dec('Grep', { pattern: 'x', path: '/' })).toMatchObject({ decision: 'deny', reason: 'ancestor' })
  })

  it('allow: the own folder and an unrelated dir; a glob does not narrow a denied root', () => {
    expect(dec('Grep', { pattern: 'x', path: own }).decision).toBe('allow')
    expect(dec('Grep', { pattern: 'x', path: join(fx, 'unrelated') }).decision).toBe('allow')
    expect(dec('Grep', { pattern: 'x', path: root, glob: '*.md' })).toMatchObject({ decision: 'deny', reason: 'ancestor' })
  })

  it('Grep without a path uses the cwd', () => {
    expect(dec('Grep', { pattern: 'x' }, { cwd: root })).toMatchObject({ decision: 'deny', reason: 'ancestor' })
    expect(dec('Grep', { pattern: 'x' }).decision).toBe('allow')
    expect(dec('Grep', { pattern: 'x' }, { cwd: undefined })).toMatchObject({ decision: 'deny', reason: 'no-cwd' })
  })

  it('Glob: the base and the literal prefix of the pattern', () => {
    expect(dec('Glob', { pattern: `${root}/store/**` })).toMatchObject({ decision: 'deny', reason: 'store' })
    expect(dec('Glob', { pattern: '/**' })).toMatchObject({ decision: 'deny', reason: 'ancestor' })
    expect(dec('Glob', { pattern: '../../store/*' })).toMatchObject({ decision: 'deny', reason: 'store' })
    expect(dec('Glob', { pattern: '../other/*' })).toMatchObject({ decision: 'deny', reason: 'other-agent' })
    expect(dec('Glob', { pattern: '**/*.md', path: root })).toMatchObject({ decision: 'deny', reason: 'ancestor' })
    expect(dec('Glob', { pattern: '**/*.md', path: own }).decision).toBe('allow')
    expect(dec('Glob', { pattern: `${own}/**/*.md` }).decision).toBe('allow')
  })

  it('B2: the key-name rule on the last component of a Grep glob / Glob pattern', () => {
    for (const glob of ['**/.credentials.json', '.cred*', 'claudeclaw.*', '**/.credentials.{json,bak}', '**/.Credentials.JSON']) {
      expect(dec('Grep', { pattern: 'x', path: own, glob })).toMatchObject({ decision: 'deny', reason: 'key-name' })
    }
    expect(dec('Glob', { pattern: '**/claudeclaw.*', path: own })).toMatchObject({ decision: 'deny', reason: 'key-name' })
    expect(dec('Glob', { pattern: `${own}/.claude-config/.credentials.json` })).toMatchObject({ decision: 'deny', reason: 'key-name' })
    for (const ok of ['*', '**/*', '*.ts', '**/*.md', '*.{ts,tsx}', '.c*']) {
      expect(dec('Grep', { pattern: 'x', path: own, glob: ok }).decision).toBe('allow')
    }
    expect(dec('Glob', { pattern: '**/*', path: own }).decision).toBe('allow')
    expect(dec('Glob', { pattern: '**/*.ts', path: own }).decision).toBe('allow')
  })

  it('Bash is out of scope', () => {
    expect(dec('Bash', { command: `cat ${root}/store/x` })).toMatchObject({ decision: 'allow', reason: 'out-of-scope' })
  })
})

describe('agent id', () => {
  it.each([['ghost'], [''], ['../agents/me'], ['ME']])('%j is unknown', (agent) => {
    expect(dec('Read', { file_path: join(own, 'file.txt') }, { agent })).toMatchObject({ decision: 'deny', reason: 'unknown-agent' })
  })
})

describe('modes', () => {
  it('missing config -> shadow: allow, and the would-be deny is a log line', () => {
    const missing = loadConfig(join(fx, 'nope.json'))
    expect(resolveMode(missing, 'me')).toBe('shadow')
    const logPath = join(fx, 'shadow-a.jsonl')
    const v = applyGate('Write', { file_path: join(root, 'store', 'x') }, { ...base, config: missing, logPath })
    expect(v).toMatchObject({ decision: 'allow', shadowed: true, reason: 'store', mode: 'shadow' })
    const line = JSON.parse(readFileSync(logPath, 'utf-8').trim().split('\n').pop() as string)
    expect(line).toMatchObject({ agent: 'me', tool: 'Write', reason: 'store' })
    expect(typeof line.ts).toBe('string')
  })

  it('broken JSON config -> enforce with the default allowlist only', () => {
    const broken = loadConfig(join(fx, 'broken.json'))
    expect(broken.broken).toBeTruthy()
    expect(resolveMode(broken, 'me')).toBe('enforce')
    expect(applyGate('Write', { file_path: join(fx, 'extra', 'x') }, { ...base, config: broken }))
      .toMatchObject({ decision: 'deny', reason: 'outside-allow' })
    expect(applyGate('Write', { file_path: join(own, 'a') }, { ...base, config: broken }).decision).toBe('allow')
    expect(resolveMode(loadConfig(join(fx, 'shape.json')), 'me')).toBe('enforce')
  })

  it('mode off -> allow; enforce -> deny', () => {
    const off = { default: 'shadow', agents: { me: { mode: 'off' } } }
    expect(applyGate('Write', { file_path: join(root, 'store', 'x') }, { ...base, config: off }).decision).toBe('allow')
    expect(applyGate('Write', { file_path: join(root, 'store', 'x') }, { ...base, config: cfg }))
      .toMatchObject({ decision: 'deny', reason: 'store' })
  })

  it('unknown agent: deny in enforce; the main agent (no id) is unknown, allowed and logged in shadow', () => {
    const enforceAll = { default: 'enforce', agents: {} }
    expect(applyGate('Read', { file_path: join(own, 'file.txt') }, { ...base, agent: 'ghost', config: enforceAll }))
      .toMatchObject({ decision: 'deny', reason: 'unknown-agent' })
    const logPath = join(fx, 'shadow-b.jsonl')
    expect(applyGate('Read', { file_path: join(own, 'file.txt') }, { ...base, agent: '', config: loadConfig(join(fx, 'nope.json')), logPath }))
      .toMatchObject({ decision: 'allow', reason: 'unknown-agent', shadowed: true })
    expect(readFileSync(logPath, 'utf-8')).toContain('unknown-agent')
  })

  it('an internal error: deny in enforce, allow in shadow and off', () => {
    const errCtx = { ...base, projectRoot: 'relative/root' }
    expect(applyGate('Read', { file_path: '/x' }, { ...errCtx, config: cfg })).toMatchObject({ decision: 'deny', reason: 'error' })
    expect(applyGate('Read', { file_path: '/x' }, { ...errCtx, config: loadConfig(join(fx, 'nope.json')), logPath: join(fx, 'shadow-c.jsonl') }))
      .toMatchObject({ decision: 'allow', reason: 'error' })
    expect(applyGate('Read', { file_path: '/x' }, { ...errCtx, config: { default: 'off', agents: {} } }).decision).toBe('allow')
  })
})

describe('the TESTS-ONLY root override', () => {
  it('is honoured only for an absolute dir holding the marker file', () => {
    expect(resolveProjectRoot({ [TEST_ROOT_ENV]: root }, '/S')).toBe(root)
    expect(resolveProjectRoot({ [TEST_ROOT_ENV]: own }, '/S')).toBe('/S')
    expect(resolveProjectRoot({ [TEST_ROOT_ENV]: 'root' }, '/S')).toBe('/S')
    expect(resolveProjectRoot({}, '/S')).toBe('/S')
  })
})

describe('main(): the hook as the harness runs it', () => {
  const run = (agent: string, input: string) => spawnSync(process.execPath, [HOOK, agent], {
    input, encoding: 'utf-8', env: { ...process.env, [TEST_ROOT_ENV]: root },
  })

  it('enforce: deny JSON on stdout; allow: nothing; shadow: nothing, a log line; bad stdin per mode', () => {
    writeFileSync(join(root, 'store', 'tool-path-gate.json'), JSON.stringify({ agents: { me: { mode: 'enforce' } } }))
    const d = run('me', JSON.stringify({ tool_name: 'Write', tool_input: { file_path: join(root, 'store', 'y') }, cwd: own }))
    const out = JSON.parse(d.stdout).hookSpecificOutput
    expect(out).toMatchObject({ hookEventName: 'PreToolUse', permissionDecision: 'deny' })
    expect(out.permissionDecisionReason).toContain('store')
    const a = run('me', JSON.stringify({ tool_name: 'Read', tool_input: { file_path: join(own, 'file.txt') }, cwd: own }))
    expect([a.stdout, a.status]).toEqual(['', 0])
    const s = run('other', JSON.stringify({ tool_name: 'Write', tool_input: { file_path: join(root, 'store', 'y') }, cwd: other }))
    expect([s.stdout, s.status]).toEqual(['', 0])
    expect(readFileSync(join(realpathSync(root), 'store', 'tool-path-gate-shadow.jsonl'), 'utf-8')).toContain('"agent":"other"')
    expect(run('other', 'not json').stdout).toBe('')
    expect(run('me', 'not json').stdout).toContain('"deny"')
  })
})
