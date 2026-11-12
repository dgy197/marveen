import { describe, it, expect } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

// GLUEDREDIR1108 perf guard (card 2f25840f, quick fix step 5): the redirection-aware head-word finder of the
// sub-agent send gate (scripts/email-send-gate.mjs) must stay linear on long runs of redirections. Step 4 had
// super-linear paths: afterRedirs for every index, both readings per value slot without a bound, one list copy per
// stripped leading redirection, a backward look into a growing string. At 200 KB the gate went from ~0.1 s to over
// 20 s, and a hook that outlasts its deadline is denied (or, without a deadline, never answers).
// Every shape is ~200 KB (except the 28-unit nested sudo one) and must answer within one second, isSendInvocation
// and scriptRunSends alike, with the expected verdict. The python twin has the same rows in
// scripts/__tests__/email-approval-gate-script-file.test.py. TEXT ONLY: the strings go to the gate functions, nothing runs.

const ROOT = join(__dirname, '..', '..')
const GATE = join(ROOT, 'scripts', 'email-send-gate.mjs')
const CASES = join(ROOT, 'scripts', 'hooks', 'send-invocation-cases.json')
const N = 200_000
const LIMIT_MS = 1000

const fill = (prefix: string, unit: string, suffix: string) =>
  prefix + unit.repeat(Math.max(1, Math.floor((N - prefix.length - suffix.length) / unit.length))) + suffix

// [name, command, expected isSendInvocation verdict]
const SHAPES: Array<[string, string, boolean]> = [
  ['bash -c, >x run', fill('bash -c ', '>x ', "'echo hi'"), false],
  ['bash >x run, no -c', fill('bash ', '>x ', 's.sh'), false],
  ['bash -c, 2>&1 run', fill('bash -c ', '2>&1 ', "'ls'"), false],
  ['bash -c, >&2 run', fill('bash -c ', '>&2 ', "'ls'"), false],
  ['python3 -c, >x run', fill('python3 -c ', '>x ', "'print(1)'"), false],
  ['python3 >x run, -c after', fill('python3 ', '>x ', "-c 'print(1)'"), false],
  ['node -e, >x run', fill('node -e ', '>x ', "'1'"), false],
  ['flock -c, >x run', fill('flock f -c ', '>x ', "'ls'"), false],
  ['sudo -u, >x run', fill('sudo -u ', '>x ', 'root ls'), false],
  ['sudo -u, >&2 run', fill('sudo -u ', '>&2 ', 'root ls'), false],
  ['sudo, 2>&1 run', fill('sudo ', '2>&1 ', 'ls'), false],
  // a value-slot redirection in every option: too many readings to follow, audited (fail-closed)
  ['sudo -u>x value run', fill('sudo ', '-u>x root ', 'ls'), true],
  ['nice -n>x value run', fill('nice ', '-n>x 5 ', 'ls'), true],
  ['leading >x run', fill('', '>x ', 'ls'), false],
  ['trailing 2>&1 run', fill('ls ', '2>&1 ', ''), false],
  ['2>&1 run', fill('', '2>&1 ', ''), false],
  ['>&2 run', fill('', '>&2 ', ''), false],
  ['&>&> chain', fill('', '&>', ''), false],
  ['>x>x glued chain', fill('', '>x', ''), false],
  ['&>x run', fill('', '&>x ', ''), false],
  ['&> run', fill('', '&> ', ''), false],
  ['bash -c >x run, sender tail', fill('bash -c ', '>x ', "'sendmail a@b.hu < m.txt'"), true],
  ['nested chain, 4 redirections per level', fill('', 'sudo -u >x sudo -u >x sudo -u >x sudo -u >x root ', 'ls'), true],
  ['nested chain, 3 redirections per level', fill('', 'sudo -u >x sudo -u >x sudo -u >x root ', 'ls'), true],
  ['segments of a 3-redirection chain', fill('', 'sudo -u >x sudo -u >x sudo -u >x root ls; ', 'true'), false],
  // 315 characters: the wrapper chain used to branch twice per level (exponential, then a RangeError)
  ['sudo -u >x x28, then root ls', 'sudo -u >x '.repeat(28) + 'root ls', true],
]

// One child process per shape, so a shape that never returns costs its timeout, not the whole run.
// The command goes to the child in a temp file, not on stdin: with ~200 KB piped through execFileSync's `input`,
// the child sometimes never got past readFileSync(0) and the run hit the 6 s timeout with empty output
// (card 6e70950c: 7 of 10 runs of this file failed on the base, on varying shapes, while a passing shape took ~150 ms).
const CHILD = `
import { readFileSync } from 'node:fs'
const [gate, cases, cwd, cmdFile] = process.argv.slice(1)
const g = await import(gate)
g.setKnownAgentsOverride(JSON.parse(readFileSync(cases, 'utf-8')).known_agents)
const cmd = JSON.parse(readFileSync(cmdFile, 'utf-8'))
const run = (f) => { const t = performance.now(); let v; try { v = f() } catch (e) { v = 'E:' + String(e.message).slice(0, 40) } return [v, performance.now() - t] }
console.log(JSON.stringify({ si: run(() => g.isSendInvocation(cmd)), sr: run(() => g.scriptRunSends(cmd, cwd)) }))
`

function measure(cmd: string): { si: [boolean | string, number]; sr: [boolean | string, number] } | 'timeout' {
  const dir = mkdtempSync(join(tmpdir(), 'glued-redir-perf-'))
  const cmdFile = join(dir, 'cmd.json')
  writeFileSync(cmdFile, JSON.stringify(cmd))
  try {
    const out = execFileSync(process.execPath, ['--input-type=module', '-e', CHILD, pathToFileURL(GATE).href, CASES, tmpdir(), cmdFile],
      { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 6000, maxBuffer: 1 << 20 })
    return JSON.parse(out.trim())
  } catch (e) {
    if ((e as { code?: string }).code === 'ETIMEDOUT') return 'timeout'
    throw e
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('glued-redirection perf guard: ~200 KB of redirections answers within a second (sub-agent gate)', () => {
  for (const [name, cmd, want] of SHAPES) {
    it(`${name} (${cmd.length} chars) -> ${want ? 'send' : 'no send'} under ${LIMIT_MS} ms`, () => {
      const r = measure(cmd)
      expect(r, `no answer within 6 s for: ${name}`).not.toBe('timeout')
      if (r === 'timeout') return
      expect(r.si[0], `isSendInvocation verdict for: ${name}`).toBe(want)
      expect(r.si[1], `isSendInvocation ms for: ${name}`).toBeLessThan(LIMIT_MS)
      expect(typeof r.sr[0], `scriptRunSends threw for: ${name}`).toBe('boolean')
      expect(r.sr[1], `scriptRunSends ms for: ${name}`).toBeLessThan(LIMIT_MS)
    }, 15000)
  }
})
