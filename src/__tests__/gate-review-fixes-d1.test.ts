// Card ff8723f2 D1: the security review's fix round on our own gates. Decisions only (the root is a temp dir; nothing
// here starts a hook, a shell or the network).
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/hooks/db-write-gate.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import { peelWrappers } from '../../scripts/hooks/lib/command-carriers.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision as mxdDecision, RESOLVE_BUDGET_MS } from '../../scripts/hooks/mxd-path-gate.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision as paceDecision } from '../../scripts/self-pace-gate.mjs'
import { injectDbWriteGate, DB_WRITE_GATE_HOOK_TIMEOUT_SEC, hookCommand, gateHookHandler } from '../web/agent-scaffold.js'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir, userInfo } from 'node:os'
import { join, resolve } from 'node:path'

let base: string
let root: string
beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'gate-d1-')))
  root = join(base, 'Install')
  for (const d of ['.claude', 'scripts/hooks', 'store']) mkdirSync(join(root, d), { recursive: true })
  writeFileSync(join(root, '.claude', 'settings.json'), '{}')
  writeFileSync(join(root, 'store', 'claudeclaw.db'), '')
})
afterEach(() => { rmSync(base, { recursive: true, force: true }) })
const deny = (c: string) => Boolean(gateDecision('Bash', { command: c }, { root, cwd: root }).deny)

describe('B1: the perl watchdog exception needs a clean front and a real program behind', () => {
  it.each([
    ['an env assignment before the pipe stage perl', "find . -name x | PERL5OPT=-Mx perl -e 'alarm 5; exec @ARGV' cat"],
    ['an assignment-shaped program word', "find . -name x | perl -e 'alarm 5; exec @ARGV' PATH=/x cat"],
    ['an env carrier assignment', "find . -name x | env PERL5OPT=-Mx perl -e 'alarm 5; exec @ARGV' cat"],
  ])('%s: DENY', (_n, cmd) => { expect(deny(cmd)).toBe(true) })
  it('the daily form follows the verdict of the command behind it', () => {
    expect(deny("perl -e 'alarm 300; exec @ARGV' npm ls")).toBe(deny('npm ls'))
  })
})

describe('B2: an assignment of a start-up / search-path variable makes a pipe stage no reader', () => {
  it.each([
    'find . -name x | PERL5OPT=-Mx cat', 'find . -name x | PATH=/x sort', 'find . -name x | IFS=: sort',
    'find . -name x | NODE_OPTIONS=--require=x sort', 'find . -name x | LD_PRELOAD=x sort', 'find . -name x | BASH_ENV=x sort',
  ])('%s: DENY', (cmd) => { expect(deny(cmd)).toBe(true) })
  it('a harmless assignment keeps the verdict of the same stage without it', () => {
    expect(deny('find . -name x | LC_ALL=C sort')).toBe(deny('find . -name x | sort'))
  })
})

describe('B3: the wrapper peel limit', () => {
  const peel = (n: number) => peelWrappers(Array.from({ length: n }, () => ({ value: 'nohup' })).concat([{ value: 'cat' }]))
  it('17 nohup in front is undecidable', () => { expect(peel(17).undecidable).toBe(true) })
  it('a few nohup are decided, down to the program', () => {
    for (const n of [1, 3, 15, 16]) { const r = peel(n); expect(r.undecidable, String(n)).toBe(false); expect(r.words).toHaveLength(1) }
  })
})

describe('B1 + B5 (BE-3): ~<own name>/ is the home dir as ~/ is', () => {
  const me = userInfo().username
  const homes = join(homedir(), 'd1-homes-probe')
  const mxd = (c: string) => Boolean(mxdDecision('Bash', { command: c }, { cwd: '/tmp', codexHomesPaths: [homes] }).deny)
  it('mxd gate: both forms give the same (deny) verdict; another user\'s name keeps the old reading', () => {
    expect(mxd('cat ~/d1-homes-probe/cx/f')).toBe(true)
    expect(mxd(`cat ~${me}/d1-homes-probe/cx/f`)).toBe(true)
    expect(mxd(`env -C ~${me}/d1-homes-probe/cx true`)).toBe(true)
    expect(mxd('cat ~root/d1-homes-probe/cx/f')).toBe(false)
  })
  it('self-pace gate: a directory move of the install store, both forms the same verdict', () => {
    const store = resolve(__dirname, '..', '..', 'store')
    const rel = store.slice(homedir().length)
    const pace = (c: string) => Boolean(paceDecision('Bash', { command: c }, { cwd: '/tmp' }).deny)
    expect(store.startsWith(homedir())).toBe(true)
    expect(pace(`mv ~${rel} /tmp/x`)).toBe(true)
    expect(pace(`mv ~${me}${rel} /tmp/x`)).toBe(true)
    expect(pace(`mv ~root${rel} /tmp/x`)).toBe(false)
  })
})

describe('B2 (BE-3): the resolver child deadline', () => {
  it('is 5000 ms, inside the launcher 7 s and the hook entry 8 s limits', () => {
    expect(RESOLVE_BUDGET_MS).toBe(5000)
    expect(RESOLVE_BUDGET_MS + 1000).toBeLessThan(7000)
  })
})

describe('B3 (BE-3): the db-write-gate hook is a 15 s gate (timeout -k 1 13, launcher mark 12)', () => {
  const entries = (s: Record<string, unknown>) => ((s.hooks as { PreToolUse: { hooks: { command: string, timeout: number }[] }[] }).PreToolUse)
    .filter((e) => JSON.stringify(e).includes('db-write-gate.mjs'))
  it('the injected entry carries the 15 s formula', () => {
    expect(DB_WRITE_GATE_HOOK_TIMEOUT_SEC).toBe(15)
    const s: Record<string, unknown> = {}
    injectDbWriteGate(s)
    const [e] = entries(s)
    expect(e.hooks[0].timeout).toBe(15)
    expect(e.hooks[0].command).toContain('timeout -k 1 13 ')
    expect(e.hooks[0].command).toContain('mark 12 ')
  })
  it('an existing install\'s old 10 s entry is REPLACED, not duplicated', () => {
    const script = join(resolve(__dirname, '..', '..'), 'scripts', 'hooks', 'db-write-gate.mjs')
    const old = { matcher: 'x', hooks: [gateHookHandler(hookCommand(script), 10)] }
    const s: Record<string, unknown> = { hooks: { PreToolUse: [old] } }
    injectDbWriteGate(s)
    const found = entries(s)
    expect(found).toHaveLength(1)
    expect(found[0].hooks[0].timeout).toBe(15)
    expect(found[0].hooks[0].command).not.toBe(old.hooks[0].command)
    injectDbWriteGate(s)
    expect(entries(s)).toHaveLength(1)
  })
})
