// card ff8723f2 A3a: scripts/hooks/lib/command-carriers.mjs, the getopt reader and the carrier reader the Keychain and
// dashboard-user rules share. Pure functions: nothing here starts a process or reads a file; the commands are words.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook library, no types
import { getoptRead, optValues, lastOpt, xargsRead, peelWrappers, carrierRead, securityCallVerdict, GETOPT_SPECS, securitySpec, opaqueWord } from '../../scripts/hooks/lib/command-carriers.mjs'

const L = ['Claude', 'Code-credentials'].join(' ')
const sum = (r: any) => r.opts.map((o: any) => (o.value === null ? o.name : `${o.name}=${o.value}`)).join(',')

describe('getoptRead: one table per program', () => {
  const sec = (v: string) => securitySpec(v)
  // [label, args, spec, opts, operands, undecidable]
  const ROWS: Array<[string, string[], any, string, string, boolean]> = [
    ['clustered -Us X', ['-Us', 'X'], sec('add-generic-password'), 'U,s=X', '', false],
    ['-as -s X: a swallows the rest of its cluster', ['-as', '-s', 'X'], sec('add-generic-password'), 'a=s,s=X', '', false],
    ['-a value may look like an option', ['-a', '-s', '-s', L], sec('delete-generic-password'), `a=-s,s=${L}`, '', false],
    ['every -s is kept, the last wins', ['-s', 'a', '-s', 'b'], sec('delete-generic-password'), 's=a,s=b', '', false],
    ['-- closes the options', ['-s', 'x', '--', '-s', 'y'], sec('delete-generic-password'), 's=x', '-s y', false],
    ['a missing value is null', ['-s'], sec('delete-generic-password'), 's', '', false],
    ['glued value -sX', ['-sfoo', '-a', 'me'], sec('delete-generic-password'), 's=foo,a=me', '', false],
    ['unknown short option', ['-Z'], sec('delete-generic-password'), 'Z', '', true],
    ['-w is no option of delete', ['-w', 'x'], sec('delete-generic-password'), 'w', 'x', true],
    ['npm: a value option before --', ['--cache', '/tmp/c', '--', 'totp:off', 'admin'], GETOPT_SPECS.npm, 'cache=/tmp/c', 'totp:off admin', false],
    ['npm: --opt=value', ['--prefix=/x', 'a'], GETOPT_SPECS.npm, 'prefix=/x', 'a', false],
    ['npm: --no-* is a flag', ['--no-audit', 'a'], GETOPT_SPECS.npm, 'no-audit', 'a', false],
    ['npm: unknown long option', ['--frobnicate', 'x'], GETOPT_SPECS.npm, 'frobnicate', 'x', true],
    ['node: -pe takes the next word', ['-pe', '1+1'], GETOPT_SPECS.node, 'e=1+1', '', false],
    ['node: --eval=code', ['--eval=x'], GETOPT_SPECS.node, 'eval=x', '', false],
    ['node: an unknown long option is a flag, the scan goes on', ['--frob', '-e', 'c'], GETOPT_SPECS.node, 'frob,e=c', '', false],
    ['xargs: stops at the first operand', ['-n1', '-0', 'cmd', '-x'], GETOPT_SPECS.xargs, 'n=1,0', 'cmd -x', false],
    ['xargs: -L 1', ['-L', '1', 'cmd'], GETOPT_SPECS.xargs, 'L=1', 'cmd', false],
    ['env: -S value', ['-S', 'a b', 'x'], GETOPT_SPECS.env, 'S=a b', 'x', false],
  ]
  for (const [label, args, spec, opts, operands, und] of ROWS) {
    it(label, () => {
      const r = getoptRead(args, spec)
      expect([sum(r), r.operands.join(' '), r.undecidable]).toEqual([opts, operands, und])
    })
  }
  it('optValues and lastOpt', () => {
    const r = getoptRead(['-s', 'a', '-s', 'b'], sec('delete-generic-password'))
    expect(optValues(r, 's')).toEqual(['a', 'b'])
    expect(lastOpt(r, 's')).toBe('b')
    expect(lastOpt(r, 'q')).toBeUndefined()
  })
  it('xargs facts: replace token and arg file', () => {
    expect(xargsRead(['-I{}', 'echo', '{}']).replace).toBe('{}')
    expect(xargsRead(['-i', 'echo']).replace).toBe('{}')
    expect(xargsRead(['--rep=@', 'echo']).replace).toBe('@')
    expect(xargsRead(['-a', 'f', 'echo']).fileArg).toBe(true)
    expect(xargsRead(['echo']).replace).toBeNull()
  })
})

describe('carrierRead: what a command hands on', () => {
  const inner = (words: string[]) => carrierRead(words).inner.map((i: any) => [i.words.map((w: any) => w.value ?? w).join(' '), i.stdinFed, i.via])
  // [label, words, program, texts, code, inner, undecidable]
  const ROWS: Array<[string, string[], string, string[], string[], any[], boolean]> = [
    ['xargs runs its operands with stdin words appended', ['xargs', 'node', 'a.js'], 'xargs', [], [], [['node a.js', true, 'xargs']], false],
    ['xargs -I{} sh -c {}', ['xargs', '-I{}', 'sh', '-c', '{}'], 'xargs', [], [], [['sh -c {}', true, 'xargs']], false],
    ['xargs -a file', ['xargs', '-a', '/tmp/a', 'node', 'c.js'], 'xargs', [], [], [['node c.js', true, 'xargs']], false],
    ['timeout and nohup are peeled', ['timeout', '5', 'nohup', 'xargs', 'x'], 'xargs', [], [], [['x', true, 'xargs']], false],
    ['nice -n and env assignments are peeled', ['nice', '-n', '5', 'env', 'FOO=1', 'prog', 'a'], 'prog', [], [], [], false],
    ['an upper-case program is the same program', ['SECURITY', 'x'], 'security', [], [], [], false],
    ['an absolute path is the same program', ['/usr/bin/Security', 'x'], 'security', [], [], [], false],
    ['xcrun is peeled', ['xcrun', '--sdk', 'macosx', 'security', 'x'], 'security', [], [], [], false],
    ['sudo -u is peeled', ['sudo', '-u', 'me', 'prog'], 'prog', [], [], [], false],
    ['env -S is shell text', ['env', '-S', 'node a.js b'], '', ['node a.js b'], [], [], false],
    ['command -v runs nothing', ['command', '-v', 'security'], '', [], [], [], false],
    ['bash -c', ['bash', '-c', 'echo hi', 'name'], 'bash', ['echo hi'], [], [], false],
    ['sh -lc with an option value before the text', ['sh', '-o', 'pipefail', '-c', 'x y'], 'sh', ['x y'], [], [], false],
    ['python -c is code', ['python3', '-c', 'print(1)'], 'python3', [], ['print(1)'], [], false],
    ['node -e is code', ['node', '-e', 'run()'], 'node', [], ['run()'], [], false],
    ['perl -e is code', ['perl', '-e', 'system(1)'], 'perl', [], ['system(1)'], [], false],
    ['npx -c is text', ['npx', '-c', 'cmd a'], 'npx', ['cmd a'], [], [], false],
    ['npm exec -c is text', ['npm', 'exec', '-c', 'cmd a'], 'npm', ['cmd a'], [], [], false],
    ['npm exec -- cmd args', ['npm', 'exec', '--', 'tsx', 'a.ts'], 'npm', [], [], [['tsx a.ts', false, 'npm']], false],
    ['npx cmd args', ['npx', 'tsx', 'a.ts'], 'npx', [], [], [['tsx a.ts', false, 'npx']], false],
    ['tmux new -d text', ['tmux', 'new', '-d', 'a b'], 'tmux', ['a b'], [], [], false],
    ['tmux new -d unquoted words', ['tmux', 'new', '-d', 'a', 'b'], 'tmux', ['a', 'b', 'a b'], [], [], false],
    ['tmux send-keys', ['tmux', 'send-keys', 'run it', 'Enter'], 'tmux', ['run it', 'Enter', 'run it Enter'], [], [], false],
    ['tmux list-sessions runs nothing', ['tmux', 'list-sessions'], 'tmux', [], [], [], false],
    ['ssh host command', ['ssh', '-p', '22', 'host', 'cmd arg'], 'ssh', ['cmd arg'], [], [], false],
    ['ssh with an unknown flag is undecidable', ['ssh', '-@', 'host', 'cmd'], 'ssh', ['cmd'], [], [], true],
    ['find -exec ... ;', ['find', '.', '-exec', 'a', 'b', ';'], 'find', [], [], [['a b', false, 'find']], false],
    ['find -execdir ... +', ['find', '.', '-execdir', 'a', '{}', '+', '-name', 'x'], 'find', [], [], [['a {}', false, 'find']], false],
    ['two -exec parts', ['find', '.', '-exec', 'a', ';', '-exec', 'b', ';'], 'find', [], [], [['a', false, 'find'], ['b', false, 'find']], false],
    ['a plain command carries nothing', ['ls', '-la'], 'ls', [], [], [], false],
  ]
  for (const [label, words, program, texts, code, innerRows, und] of ROWS) {
    it(label, () => {
      const r = carrierRead(words)
      expect([r.program, r.texts, r.code, r.undecidable]).toEqual([program, texts, code, und])
      if (innerRows.length || r.inner.length === 0) expect(inner(words)).toEqual(innerRows)
    })
  }
  it('peelWrappers returns the program words and the env -S strings', () => {
    const p = peelWrappers(['env', '-i', 'A=1', 'timeout', '-s', 'KILL', '9', 'prog', 'x'])
    expect(p.words).toEqual(['prog', 'x'])
    expect(p.wrapped).toBe(true)
    expect(peelWrappers(['env', '-S', 'a b']).texts).toEqual(['a b'])
  })
  it('word objects work like strings', () => {
    const r = carrierRead([{ value: 'xargs' }, { value: 'node' }, { value: 'a.js' }])
    expect(r.inner[0].words.map((w: any) => w.value)).toEqual(['node', 'a.js'])
  })
})

// card 70b60f90: forms that hid the command. They only ADD to texts, code, inner and undecidable.
describe('carrierRead: forms that hid the command', () => {
  const read = (words: string[]) => {
    const r = carrierRead(words)
    return { inner: r.inner.map((i: any) => `${i.via}: ${i.words.map((w: any) => w.value ?? w).join(' ')}`), code: r.code, undecidable: r.undecidable }
  }
  const WD = 'alarm 5; exec @ARGV'
  // [label, words, inner, code, undecidable]
  const ROWS: Array<[string, string[], string[], string[], boolean]> = [
    ['env -S: the words left on the line follow the split text', ['env', '-S', 'npm run', 'x'], ['env -S: env npm run x'], [], false],
    ['env -S glued', ['env', '-Snpm', 'run'], ['env -S: env npm run'], [], false],
    ['env -iS', ['env', '-iS', 'npm', 'run'], ['env -S: env npm run'], [], false],
    ['env --split-string with a word', ['genv', '--split-string', 'npm', 'run'], ['env -S: env npm run'], [], false],
    ['env --split-string=', ['env', '--split-string=npm', 'run'], ['env -S: env npm run'], [], false],
    ['env -S with quoting and words after is undecidable', ['env', '-S', 'np"m"', 'run'], ['env -S: env np"m" run'], [], true],
    ['env -S with quoting and nothing after stays text only', ['env', '-S', 'grep "x" f'], [], [], false],
    ['caffeinate', ['caffeinate', '-i', '-t', '60', 'npm', 'run'], ['caffeinate: npm run'], [], false],
    ['caffeinate alone runs nothing', ['caffeinate', '-d'], [], [], false],
    ['caffeinate with an option it does not have is undecidable', ['caffeinate', '-Z', 'npm'], ['caffeinate: npm'], [], true],
    ['arch with a single-dash architecture', ['arch', '-arm64', 'brew', 'list'], ['arch: brew list'], [], false],
    ['arch -arch, -e and -d take a value', ['arch', '-arch', 'x86_64', '-e', 'A=1', '-d', 'B', '-c', 'prog'], ['arch: prog'], [], false],
    ['the perl watchdog runs the words after its code', ['perl', '-e', WD, 'xargs', 'x'], ['perl: xargs x'], [WD], false],
    ['other perl code runs no words', ['perl', '-e', '1', 'xargs'], [], ['1'], false],
    ['perl code glued to -e', ['perl', '-esystem(1)'], [], ['system(1)'], false],
    ['perl code glued to a cluster with digits', ['perl', '-0777nesystem(1)', 'f'], [], ['system(1)'], false],
    ['ruby glued', ['ruby', '-ex(1)'], [], ['x(1)'], false],
    ['osascript glued', ['osascript', '-ebeep'], [], ['beep'], false],
    ['php -r glued', ['php', '-rx();'], [], ['x();'], false],
    ['lua glued', ['lua', '-ex()'], [], ['x()'], false],
    ['bun -e is code', ['bun', '-e', 'run()'], [], ['run()'], false],
    ['bun --print= is code', ['bun', '--print=run()'], [], ['run()'], false],
    ['bun run carries no code', ['bun', 'run', 'test'], [], [], false],
    ['sh -c of a substitution running inline code is undecidable', ['sh', '-c', '$(python3 -c "print(1)")'], [], [], true],
    ['the same, split loosely into words', ['sh', '-c', '$(python3', '-c', 'x)'], [], [], true],
    ['backticks with node -p', ['bash', '-lc', '`node -p 1`'], [], [], true],
    ['a substitution after another command', ['sh', '-c', 'true; $(python3 -B -c 1)'], [], [], true],
    ['sh -c "$(cat f)" keeps its reading', ['sh', '-c', '$(cat f)'], [], [], false],
    ['a substitution that is only an argument', ['sh', '-c', 'echo $(python3 -c 1)'], [], [], false],
  ]
  for (const [label, words, inner, code, undecidable] of ROWS) {
    it(label, () => { expect(read(words)).toEqual({ inner, code, undecidable }) })
  }
})

describe('securityCallVerdict', () => {
  const sv = (s: string, stdin = false) => securityCallVerdict(s === '' ? [] : s.split(' ').map((x) => (x === '@L@' ? L : x)), { stdinFed: stdin }).deny
  // [args, stdinFed, deny]
  const ROWS: Array<[string, boolean, boolean]> = [
    ['delete-generic-password -s @L@', false, true],
    ['delete-generic-password -s other -a me', false, false],
    ['add-generic-password -s other -a me -w x -Us @L@', false, true],
    ['add-generic-password -as -s @L@ -w x', false, true],
    ['add-generic-password -a -Us -s @L@ -w x', false, true],
    ['delete-generic-password -a -s -s @L@', false, true],
    ['delete-generic-password -s', false, true],
    ['delete-generic-password -a me', false, true],
    ['delete-generic-password -Cs @L@', false, true],
    ['delete-generic-password -w -s other', false, true],
    ['delete-generic-password -s $S', false, true],
    ['delete-generic-password -s other', true, true],
    ['find-generic-password -s @L@ -a me', false, false],
    ['find-generic-password -gs @L@', false, false],
    ['find-generic-password -s @L@', true, false],
    ['{} -s @L@', false, true],
    ['', true, true],
    ['', false, false],
    ['delete-keychain', false, true],
    ['delete-keychain login', false, true],
    ['delete-keychain ~/Library/Keychains/login.keychain-db', false, true],
    ['delete-keychain "$K"', false, true],
    ['delete-keychain /tmp/build.keychain-db', false, false],
    ['list-keychains', false, false],
    ['add-generic-password -U -s my-build-signing -a me -w x', false, false],
    ['add-generic-password -s other -a me -w x -l @L@', false, true],
  ]
  for (const [args, stdin, deny] of ROWS) {
    it(`${args || '(no args)'}${stdin ? ' [stdin]' : ''} -> ${deny ? 'deny' : 'pass'}`, () => { expect(sv(args, stdin)).toBe(deny) })
  }
})

describe('robustness', () => {
  const ODD = ['', '\u0000', '"', "'", '$(', '`', '-', '--', '-s', '--=', '{}', '\u0000-s']
  it('never throws on empty, NUL and odd-quote input', () => {
    expect(() => carrierRead([])).not.toThrow()
    expect(() => getoptRead([], GETOPT_SPECS.npm)).not.toThrow()
    expect(() => securityCallVerdict([])).not.toThrow()
    for (const a of ODD) {
      for (const f of ['xargs', 'env', 'find', 'ssh', 'tmux', 'python3', 'node', 'bash', 'npm', 'security', 'timeout']) {
        expect(() => carrierRead([f, a, a])).not.toThrow()
        expect(() => carrierRead([a, f, a])).not.toThrow()
      }
      expect(() => securityCallVerdict([a, a, a])).not.toThrow()
      expect(() => securityCallVerdict(['delete-generic-password', a, a])).not.toThrow()
      expect(() => getoptRead([a, a], GETOPT_SPECS.xargs)).not.toThrow()
      expect(opaqueWord(a)).toBeTypeOf('boolean')
    }
  })
  it('reads 10 000 characters in under 100 ms (after a warm-up call)', () => {
    const many = Array.from({ length: 2000 }, (_, i) => `w${i}`)
    const long = 'x'.repeat(10000)
    carrierRead(['xargs', 'a']); securityCallVerdict(['delete-generic-password', '-s', 'o'])
    const t0 = performance.now()
    carrierRead(['xargs', '-n1', ...many])
    carrierRead(['find', '.', '-exec', ...many, ';'])
    securityCallVerdict(['delete-generic-password', '-s', long])
    securityCallVerdict(['add-generic-password', ...many])
    expect(performance.now() - t0).toBeLessThan(100)
  })
})
