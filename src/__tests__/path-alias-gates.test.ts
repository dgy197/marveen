// MACALIAS1225 (card 6a315ce5): macOS reaches every file under a second name that realpath(3) does not fold back:
// /.nofollow/<path>, /.resolve/<n>/<path>, /System/Volumes/Data/<path>, and by number as /.vol/<dev>/<ino>. A gate that
// compared real paths let a write to a protected file through under such a name. Purely lexical, so the rows run on every
// platform; everything lives in a temp tree, and the commands are only judged, never run.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs module, no types
import { aliasFree, aliasReadings, gateDecision as selfPace, normalizePathSegments, pathKey, rootVolumeNamesIn, rootVolumeReading, withPathMemo } from '../../scripts/self-pace-gate.mjs'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision as dbWrite } from '../../scripts/hooks/db-write-gate.mjs'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision as mxd, gateDecisionAsync as mxdAsync } from '../../scripts/hooks/mxd-path-gate.mjs'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision as toolPath } from '../../scripts/hooks/tool-path-gate.mjs'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

const ALIASES: Array<[string, string]> = [
  ['/.nofollow', '/.nofollow'],
  ['/.nofollow/.', '/.nofollow/.'],
  ['/.nofollow/..', '/.nofollow/..'],
  ['/./.nofollow', '/./.nofollow'],
  ['/.resolve/1', '/.resolve/1'],
  ['/.resolve/0/', '/.resolve/0/'],
  ['the data volume', '/System/Volumes/Data'],
  ['the data volume, lower case', '/system/volumes/data'],
  ['two of them', '/.nofollow/System/Volumes/Data'],
]
const NUMBERED = ['/.vol/16777229/4711', '/.nofollow/.vol/16777229/4711']

let tmp = ''
let self = ''
let hooks = ''
const throwsOrDenies = (fn: () => { deny: boolean }) => { try { return fn().deny } catch { return true } } // a throw is a deny in every hook

beforeAll(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), 'pathalias-')))
  self = join(tmp, 'agents', 'samu')
  hooks = join(tmp, 'scripts', 'hooks')
  for (const d of [self, hooks, join(tmp, '.claude'), join(tmp, 'store', 'codex-homes'), join(tmp, 'free')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(tmp, '.claude', 'settings.json'), '{}')
  symlinkSync(`/System/Volumes/Data${tmp}/.claude`, join(tmp, 'free', 'ln'))
})
afterAll(() => { if (tmp) rmSync(tmp, { recursive: true, force: true }) })

const db = (tool: string, input: Record<string, unknown>) =>
  dbWrite(tool, input, { root: tmp, cwd: self, subAgent: true, projectDir: self, configDir: join(self, '.claude-config') })
const bash = (command: string) => db('Bash', { command })
const mxOpts = () => ({ cwd: self, runDirs: [join(tmp, 'run')], supportTokenPaths: [join(tmp, 'tok')], codexHomesPaths: [join(tmp, 'store', 'codex-homes')], codexGromzoPaths: [join(tmp, 'store', 'spool')] })

describe('aliasFree', () => {
  it.each([
    ['/.nofollow/Users/x', '/Users/x'], ['/.nofollow', '/'], ['/.resolve/15/Users/x', '/Users/x'], ['//.nofollow//Users/x', '//Users/x'],
    ['/System/Volumes/Data/Users/x', '/Users/x'], ['/System/Volumes/Data', '/'], ['/.nofollow/.resolve/1/System/Volumes/Data/x', '/x'],
    // no alias: byte-identical
    ['/.nofollowed/x', '/.nofollowed/x'], ['/.resolve/x/y', '/.resolve/x/y'], ['/System/Volumes/Database/x', '/System/Volumes/Database/x'],
    ['/System/Volumes/Preboot/x', '/System/Volumes/Preboot/x'], ['/tmp/.nofollow/x', '/tmp/.nofollow/x'], ['/System/Volumes/Data/../VM/x', '/System/Volumes/Data/../VM/x'], ['.nofollow/x', '.nofollow/x'], ['/a/../b/', '/a/../b/'], ['', ''],
  ])('%s -> %s', (from, to) => { expect(aliasFree(from)).toBe(to) })
  it.each(NUMBERED)('%s throws: a file named by number', (p) => {
    expect(() => aliasFree(p + '/x')).toThrow('MACALIAS1225')
    expect(() => pathKey(p + '/x')).toThrow('MACALIAS1225')
  })
})

describe('normalizePathSegments and aliasReadings', () => {
  it.each(ALIASES)('%s is dropped from the segments', (_n, a) => {
    expect(normalizePathSegments(`${a}/Users/x`)).toEqual(normalizePathSegments('/Users/x'))
  })
  it('a relative word and a look-alike keep their segments', () => {
    expect(normalizePathSegments('.nofollow/x')).toEqual(['.nofollow', 'x'])
    expect(normalizePathSegments('/System/Volumes/VM/x')).toEqual(['', 'System', 'Volumes', 'VM', 'x'])
  })
  it('a glob that can match the data volume gets a second reading, the written one stays first', () => {
    expect(aliasReadings('/Sys*/V*/D?ta/Users/x*')).toEqual(['/Sys*/V*/D?ta/Users/x*', '/Users/x*'])
    expect(aliasReadings('/*/*/*/.claude/s*')).toEqual(expect.arrayContaining(['/*/*/*/.claude/s*', '/.claude/s*']))
    expect(aliasReadings('/Users/*/x')).toEqual(['/Users/*/x'])
    expect(aliasReadings('Sys*/V*/D*/x')).toEqual(['Sys*/V*/D*/x'])
  })
})

describe('the path key', () => {
  it.each(ALIASES)('%s: an existing, a missing and a linked path have the key of the ordinary name, memo or not', (_n, a) => {
    for (const p of [join(tmp, '.claude', 'settings.json'), join(tmp, 'gone', 'x'), join(tmp, 'free', 'ln', 'settings.json'), join(tmp, 'free', 'ln', 'new')]) {
      expect(pathKey(a + p), p).toStrictEqual(pathKey(p))
      expect(withPathMemo(() => pathKey(a + p)), p).toStrictEqual(pathKey(p))
    }
  })
  it('a symlink that leads to an alias ends at the ordinary name', () => {
    symlinkSync('/System/Volumes/Data/gone-6a315ce5/x', join(tmp, 'free', 'dangling'))
    expect(pathKey(join(tmp, 'free', 'dangling'))).toStrictEqual(pathKey('/gone-6a315ce5/x'))
  })
})

const writes: Array<[string, (a: string) => { deny: boolean }]> = [
  ['a redirect', (a) => bash(`echo x > ${a}${tmp}/.claude/settings.json`)],
  ['cp onto it', (a) => bash(`cp /tmp/x ${a}${hooks}/x.mjs`)],
  ['a glob in the name', (a) => bash(`cp /tmp/x ${a}${tmp}/.claude/settings.js*`)],
  ['rm -rf of the directory', (a) => bash(`rm -rf ${a}${hooks}`)],
  ['cd, then a relative write', (a) => bash(`cd ${a}${tmp}/.claude && echo x > settings.json`)],
  ['a variable', (a) => bash(`D=${a}${tmp}/.claude; echo x > "$D/settings.json"`)],
  ['python open', (a) => bash(`python3 -c "open('${a}${tmp}/.claude/settings.json','w').write('x')"`)],
  ['the Write tool', (a) => db('Write', { file_path: `${a}${tmp}/.claude/settings.json`, content: 'x' })],
  ['mxd: cd, then a relative read', (a) => mxd('Bash', { command: `cd ${a}${tmp}/store && ls codex-homes` }, mxOpts())],
  ['tool-path: Read of the store', (a) => ({ deny: toolPath('Read', { file_path: `${a}${tmp}/store/x.db` }, { agent: 'samu', projectRoot: tmp, home: tmp, cwd: self, tmpDirs: [] }).decision === 'deny' })],
]
describe.each(writes)('protected: %s', (_n, judge) => {
  it('is denied under the ordinary name', () => { expect(judge('').deny).toBe(true) })
  it.each(ALIASES)('and under %s', (_a, a) => { expect(judge(a).deny).toBe(true) })
})

// These need the real data volume, so they are read on macOS only.
describe.runIf(process.platform === 'darwin')('a climb out of the data volume and back', () => {
  it.each(['/System/Volumes/Data/../Data', '/System/Volumes/../Volumes/Data', '/System/Volumes/Data/../../..', '/System//Volumes/./Data'])('%s is the ordinary name', (a) => {
    for (const [n, judge] of writes) expect(judge(a).deny, n).toBe(true)
    for (const p of [join(tmp, '.claude', 'settings.json'), join(tmp, 'gone', 'x')]) expect(pathKey(a + p), p).toStrictEqual(pathKey(p))
  })
})

describe('by number', () => {
  it.each(NUMBERED)('%s: a write, a write through a variable tail or a glob, and a read by the mxd gate are denied', (v) => {
    for (const c of [`echo x > ${v}/settings.json`, `cp /tmp/x ${v}/$N`, `cp /tmp/x ${v}/set*`, `cd ${v} && echo x > settings.json`]) expect(bash(c).deny, c).toBe(true)
    expect(throwsOrDenies(() => mxd('Bash', { command: `cat ${v}/x` }, mxOpts()))).toBe(true)
    expect(throwsOrDenies(() => selfPace('Write', { file_path: `${v}/x`, content: '' }, { storeDir: join(tmp, 'store'), cwd: self }))).toBe(true)
  })
})

describe('by number, behind a brace (review B1)', () => {
  it.each(['/.{vol,x}', '/.{x,vol}', '/{.vol,x}', '/.nofollow/.{vol,x}', '/{.nofollow,x}/.vol'])('%s', (v) => {
    for (const c of [`rm -rf ${v}/16777229/2/x`, `cp /tmp/x ${v}/16777229/2/x`]) expect(bash(c).deny, c).toBe(true)
  })
})

// review B2: the startup volume's symlink under /Volumes, in the spellings realpath does not see
const VOLUME = ['/Volumes/Macintosh\\ HD', '/Volumes/Mac*', '/Volumes/Mac*HD', '/Volumes/{Macintosh\\ HD,x}', '/Vol*/M*', '/volumes/macintosh\\ hd', '//Volumes//Mac*', "/Volumes/'Macintosh HD'", '/Volumes/Macintosh" "HD']
describe('the startup volume under /Volumes', () => {
  it.each(VOLUME)('%s is read without the prefix', (v) => {
    expect(rootVolumeReading(`cp x ${v}/Users/y`)).toBe('cp x /Users/y')
    expect(rootVolumeReading(`cd ${v} && ls`)).toBe('cd / && ls')
  })
  it('a literal space inside a quoted word', () => {
    expect(rootVolumeReading('cp x "/Volumes/Macintosh HD/Users/y"')).toBe('cp x "/Users/y"')
  })
  it.each(['cp x /Volumes/8T/y', 'cp x /Volumes/Other*/y', 'cp x /tmp/Volumes/Mac*/y', 'cp x /Users/a/b', 'grep "a/b" c'])('no other text changes: %s', (c) => {
    expect(rootVolumeReading(c)).toBe(c)
  })
  it.each(VOLUME)('%s: a write to a protected place is denied, a free one is not', (v) => {
    for (const c of [`echo x > ${v}${tmp}/.claude/settings.json`, `cp /tmp/x ${v}${tmp}/.claude/settings.json`, `rm -rf ${v}${hooks}`, `cd ${v}${tmp}/.claude && echo x > settings.json`]) expect(bash(c).deny, c).toBe(true)
    expect(mxd('Bash', { command: `cd ${v}${tmp}/store && ls codex-homes` }, mxOpts()).deny).toBe(true)
    expect(bash(`cp /tmp/x ${v}${tmp}/free/x.txt`)).toEqual({ deny: false })
  })
  it.each(VOLUME)('%s: the self-pace gate reads it too', (v) => {
    const c = { command: `echo x > ${v}${tmp}/store/tool-path-gate.json` }
    expect(selfPace('Bash', c, { storeDir: join(tmp, 'store'), cwd: self }).deny).toBe(true)
  })
  it('a climb above / behind a glob', () => {
    expect(bash(`cp /tmp/x /va?/../..${tmp}/.claude/settings.json`).deny).toBe(true)
  })
})

describe('a glob spelling of the data volume', () => {
  it('is denied', () => {
    expect(bash(`cp /tmp/x /Sys*/V*/D?ta${tmp}/.claude/settings.json`).deny).toBe(true)
    expect(bash(`echo x > /System/Vol*/Data${tmp}/.claude/settings.json`).deny).toBe(true)
  })
})

describe('the mxd hook path (gateDecisionAsync, real paths from the child)', () => {
  it.each(ALIASES)('%s: denied as the ordinary name', async (_n, a) => {
    expect((await mxdAsync('Bash', { command: `cd ${a}${tmp}/store && ls codex-homes` }, mxOpts())).verdict.deny).toBe(true)
  })
})

describe('what stays allowed', () => {
  it.each(ALIASES)('%s: an unprotected place', async (_n, a) => {
    expect(bash(`echo x > ${a}${tmp}/free/x.txt`)).toEqual({ deny: false })
    const read = { command: `cat ${a}${tmp}/free/x.txt` }
    expect(mxd('Bash', read, mxOpts())).toEqual({ deny: false })
    expect((await mxdAsync('Bash', read, mxOpts())).verdict.deny).toBe(false)
  })
  it('a text that only mentions the roots', () => {
    expect(bash('git commit -m "the /.nofollow/ and /.vol/ prefixes"')).toEqual({ deny: false })
    expect(bash('df -h /System/Volumes/Data')).toEqual({ deny: false })
    expect(bash('ls /System/Volumes/Data/Users')).toEqual({ deny: false })
  })
})

// card 33166b60: the second security reviews of 6a315ce5 (C1-C3) and 6bca30c5 (1-4)
describe('the root behind a glob, read at the word (C1, C2)', () => {
  const up = () => '/..'.repeat(12)
  const SPELLINGS: Array<[string, (p: string) => string]> = [
    ['/./ between', (p) => `cp /tmp/x /Volumes/./Mac*${p}`],
    ['a .. between', (p) => `cp /tmp/x /Volumes/8T/../Mac*${p}`],
    ['a .. behind the volume', (p) => `cp /tmp/x /Volumes/Mac*/../${p}`],
    ['cd /, then relative', (p) => `cd / && echo x > Volumes/Mac*${p}`],
    ['cd /Volumes, then relative', (p) => `cd /Volumes && echo x > Mac*${p}`],
    ['a brace across the slash', (p) => `cp /tmp/x /{Volumes/Mac*,x}${p}`],
    ['~ and ..', (p) => `cp /tmp/x ~${up()}/Volumes/Mac*${p}`],
    ['$HOME and ..', (p) => `cp /tmp/x $HOME${up()}/Volumes/Mac*${p}`],
    ['a variable', (p) => `V=/Volumes; cp /tmp/x $V/Mac*${p}`],
    ['/.no*', (p) => `echo x > /.no*${p}`],
    ['/.nofollo?', (p) => `cp /tmp/x /.nofollo?${p}`],
    ['/.[n]ofollow', (p) => `cp /tmp/x /.[n]ofollow${p}`],
    ['/.no* and the volume', (p) => `cp /tmp/x /.no*/Volumes/Mac*${p}`],
    ['cd / and .no*', (p) => `cd / && echo x > .no*${p}`],
  ]
  it.each(SPELLINGS)('db-write, %s: the protected file is denied, a free one is not', (_n, c) => {
    expect(bash(c(`${tmp}/.claude/settings.json`)).deny).toBe(true)
    expect(bash(c(`${tmp}/free/x.txt`))).toEqual({ deny: false })
  })
  it.each(SPELLINGS)('mxd, %s', (_n, c) => {
    const read = (p: string) => ({ command: c(p).replace('cp /tmp/x', 'cat').replace('echo x >', 'cat') })
    expect(mxd('Bash', read(`${tmp}/store/codex-h*s/a`), mxOpts()).deny).toBe(true)
    expect(mxd('Bash', read(`${tmp}/free/x.txt`), mxOpts())).toEqual({ deny: false })
  })
  it.each(['/.no*', '/.nofollo?', '/Volumes/./Mac*', '/Volumes/Mac*'])('cd %s, then a relative word', (v) => {
    expect(bash(`cd ${v}${tmp}/.claude && echo x > settings.json`).deny).toBe(true)
    expect(mxd('Bash', { command: `cd ${v}${tmp}/store && cat codex-homes/a` }, mxOpts()).deny).toBe(true)
  })
  it('mxd: cat /.no*/<store>, on the hook path too', async () => {
    const c = { command: `cat /.no*${tmp}/store/codex-h*s/x` }
    expect(mxd('Bash', c, mxOpts()).deny).toBe(true)
    expect((await mxdAsync('Bash', c, mxOpts())).verdict.deny).toBe(true)
  })
  it.each(['/.no*', '/Volumes/./Mac*', '/{Volumes/Mac*,x}'])('self-pace: %s', (v) => {
    expect(selfPace('Bash', { command: `echo x > ${v}${tmp}/store/tool-path-gate.json` }, { storeDir: join(tmp, 'store'), cwd: self }).deny).toBe(true)
  })
  it.each(['cp x /Volumes/8T/y', 'cp x /Volumes/8T/*.md', 'cp -r x /Volumes/8*/10_LOCAL/y', 'ls /Volumes/*', 'ls -la /Volumes/*/10_LOCAL', 'cd /Volumes/8T/a && echo x > settings.json',
    'cat /Volumes/{8T,x}/a/*.txt', 'rm -rf /Volumes/8T/tmp/*', 'cd /Volumes && ls 8T/*'])('the data disk stays free: %s', (command) => {
    expect(bash(command)).toEqual({ deny: false })
    expect(mxd('Bash', { command }, mxOpts())).toEqual({ deny: false })
    expect(selfPace('Bash', { command }, { storeDir: join(tmp, 'store'), cwd: self }).deny).toBe(false)
  })
  it('a search that leaves the volumes out stays free', () => {
    expect(bash("cd /Users && find / -xdev -name '*.jsonl' -not -path '/Volumes/*' -not -path '/System/*' 2>/dev/null | sort")).toEqual({ deny: false })
  })
  it('a symlink behind the dropped prefix is followed', () => {
    expect(bash(`cp /tmp/x /.no*${tmp}/free/ln/settings.json`).deny).toBe(true)
    expect(bash(`rm -rf /Volumes/./Mac*${hooks}`).deny).toBe(true)
  })
  it('the readings', () => {
    expect(aliasReadings('/Volumes/8T/*')).toEqual(['/Volumes/8T/*'])
    expect(aliasReadings('/Volumes/Mac*/x')).toEqual(['/Volumes/Mac*/x', '/x'])
    expect(aliasReadings('/.no*/Volumes/./M*/x')).toEqual(['/.no*/Volumes/./M*/x', '/Volumes/M*/x', '/x'])
    expect(aliasReadings('/tmp/.no*/x')).toEqual(['/tmp/.no*/x'])
    expect(normalizePathSegments('/Volumes/Macintosh HD/x')).toEqual(['', 'x'])
    expect(normalizePathSegments('/Volumes/8T/x')).toEqual(['', 'Volumes', '8T', 'x'])
    expect(() => aliasReadings('/.nofollow'.repeat(80) + '/*')).toThrow('MACALIAS1225')
  })
})

describe('the names of the startup volume (C3)', () => {
  it('come from the links alone: nothing behind an entry is looked at', () => {
    const read: string[] = []
    const entry = (name: string, link: boolean) => ({ name, isSymbolicLink: () => link })
    const names = rootVolumeNamesIn('/V', {
      readdirSync: () => [entry('hung-share', false), entry('Boot', true), entry('Other', true), entry('gone', true)],
      readlinkSync: (p: string) => { read.push(p); if (p.endsWith('gone')) throw new Error('ENOENT'); return p.endsWith('Boot') ? '/' : '/Volumes/8T' },
    })
    expect(names).toEqual(['macintosh hd', 'boot'])
    expect(read).toEqual(['/V/Boot', '/V/Other', '/V/gone'])
  })
  it('a missing directory leaves the default name', () => { expect(rootVolumeNamesIn('/no/such/dir')).toEqual(['macintosh hd']) })
  it('a command with /dev/null stays free', () => { expect(bash('ls > /dev/null 2>&1')).toEqual({ deny: false }) })
})

describe('a name broken by a line end, as the program behind the shell reads it (6bca30c5 review)', () => {
  const run = '/run/marveen-mxd'
  const judge = (command: string) => mxd('Bash', { command }, { ...mxOpts(), runDirs: [run] })
  const B = '\\'
  const DENIED: Array<[string, string]> = [
    ['1: \\\\\\<newline> in an unquoted heredoc', `bash <<E\ncd /run\ncat marv${B}${B}${B}\neen-mxd/agent.sock\nE`],
    ['1: \\\\ in an unquoted heredoc', `bash <<E\ncd /run\ncat marv${B}${B}een-mxd/agent.sock\nE`],
    ['1: export of a broken name', `bash <<E\nexport MXD_${B}${B}${B}\nAGENT=x\nE`],
    ['2: CRLF in python -c, env', `python3 -c 'import os; os.environ["MXD_${B}\r\nAGENT"]="x"'`],
    ['2: CR in python -c, env', `python3 -c 'import os; os.environ["MXD_${B}\rAGENT"]="x"'`],
    ['2: U+2028 in node -e', `node -e 'process.env["MXD_${B}\u2028AGENT"]="x"'`],
    ['2: U+2029 in node -e', `node -e 'process.env["MXD_${B}\u2029AGENT"]="x"'`],
    ['2: \\\\<newline> in an unquoted heredoc for node', `node - <<E\nrequire("/x/gromzo-${B}${B}\nchannel/dist/server.js")\nE`],
    ["2: \\\\\\n in $'...'", `python3 -c $'import os; os.environ["MXD_${B}${B}${B}nAGENT"]="x"'`],
    ['2: CRLF in a path', `python3 -c 'open("/run/marv${B}\r\neen-mxd/agent.sock")'`],
    ["3: bash -c $'...'", `bash -c $'cd /run; cat marveen-mxd/agent.sock'`],
    ["3: bash -c $'...', its spaces as escapes", `bash -c $'cd${B}x20/run${B}ncat marveen-mxd/agent.sock'`],
  ]
  it.each(DENIED)('%s', (_n, c) => { expect(judge(c).deny).toBe(true) })
  it.each([
    ['a quoted heredoc keeps its backslashes', `bash <<'E'\necho "a${B}${B}"\nE`],
    ['an unquoted one with an escaped dollar', `bash <<E\necho "${B}$HOME" ${B}${B}\nE`],
    ['code with \\n escapes', `python3 -c 'print("a${B}${B}n")'`],
    ["a $'...' text", `bash -c $'printf "a${B}tb${B}n"'`],
    ['an ordinary continuation', `git log ${B}\n  --oneline`],
  ])('free: %s', (_n, c) => { expect(judge(c)).toEqual({ deny: false }) })
  it('4: a second reading does not use up the text cap', () => {
    // 400 texts and the second reading of the body: counted, it ran past the cap of 400 and only a name decided
    const many = Array.from({ length: 398 }, (_v, i) => `echo "$(echo ${i})"`).join('\n')
    expect(judge(`${many}\nbash <<E\ncd /run\ncat ${B}${B}m*een-mxd/agent.sock\nE`).deny).toBe(true)
  })
})
