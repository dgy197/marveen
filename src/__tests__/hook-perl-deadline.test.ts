import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { spawnSync } from 'node:child_process'
import { chmodSync, cpSync, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  hookCommand,
  pythonHookCommand,
  failClosedGateRun,
  GATE_FAIL_CLOSED_TAG,
  GATE_PERL_BIN,
  GATE_TIMEOUT_BIN,
} from '../web/agent-scaffold.js'
import { PROJECT_ROOT } from '../config.js'

// Card 1af04dde: on Claude Code 2.1.319 a PreToolUse hook that outlives its own timeout is FAIL-OPEN (the
// tool call runs). A stock macOS has neither `timeout` nor `gtimeout`, so the wrapper's coreutils deadline
// never applied there, and a slow input (a long run of unbalanced "(" in both gate twins, a long backtick or
// heredoc body in the python twin) let the call through. The wrapper now falls back to a perl `alarm`
// deadline (exit 142), which the rc check turns into a deny.
//
// Which branch runs is decided by `-x` on two absolute paths, not by the PATH. So that the perl branch is the one
// under test on every host (a Linux has /usr/bin/timeout), run() points the `timeout` test at a path that does not
// exist. The probed commands are only TEXT inside the hook JSON; what executes is the generated wrapper and the
// real gate script on a disposable copy of scripts/.

const HOOK_TIMEOUT = 3 // seconds -> the gate's own deadline is 1 s
const BIG = 200_000

let tmp: string
let root: string
let shimPath: string
let env: NodeJS.ProcessEnv

function which(bin: string): string | null {
  const r = spawnSync('/bin/sh', ['-c', `command -v ${bin}`], { encoding: 'utf-8' })
  return r.status === 0 ? r.stdout.trim() : null
}
const HAVE_PERL = existsSync(GATE_PERL_BIN)
const HAVE_PY = which('python3') !== null

beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), 'hook-perl-deadline-'))
  root = join(tmp, 'install')
  mkdirSync(join(root, 'store'), { recursive: true })
  cpSync(join(PROJECT_ROOT, 'scripts'), join(root, 'scripts'), { recursive: true })
  mkdirSync(join(tmp, 'home'), { recursive: true })
  mkdirSync(join(tmp, 'cwd'), { recursive: true })
  shimPath = join(tmp, 'bin')
  mkdirSync(shimPath)
  for (const b of ['perl', 'python3']) {
    const real = which(b)
    if (real) symlinkSync(real, join(shimPath, b))
  }
  env = { PATH: shimPath, HOME: join(tmp, 'home'), CLAUDE_PROJECT_DIR: root, PYTHONDONTWRITEBYTECODE: '1' }
})
afterAll(() => { rmSync(tmp, { recursive: true, force: true }) })

/** The same command as on a host without /usr/bin/timeout: the perl branch runs. */
const perlBranch = (command: string) => command.split(`[ -x ${GATE_TIMEOUT_BIN} ]`).join('[ -x /nonexistent/timeout ]')

function run(command: string, input = '{}', extraEnv: NodeJS.ProcessEnv = {}) {
  const t0 = Date.now()
  const r = spawnSync('/bin/sh', ['-c', perlBranch(command)], { input, env: { ...env, ...extraEnv }, cwd: join(tmp, 'cwd'), encoding: 'utf-8', timeout: 30_000, maxBuffer: 64 * 1024 * 1024 })
  return { rc: r.status, stdout: r.stdout, stderr: r.stderr, ms: Date.now() - t0 }
}

function hookJson(command: string): string {
  return JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 'hook-perl-deadline-test', cwd: join(tmp, 'cwd'), tool_name: 'Bash', tool_input: { command } })
}

const blocked = (r: { rc: number | null; stdout: string }) => r.rc === 2 || /"permissionDecision"\s*:\s*"deny"/.test(r.stdout)

it('perlBranch() switches the timeout branch off in a built command (else the perl branch would not be under test)', () => {
  const cmd = hookCommand('/d/g.mjs', [], 15)
  expect(perlBranch(cmd)).not.toBe(cmd)
  expect(perlBranch(cmd)).not.toContain(`[ -x ${GATE_TIMEOUT_BIN} ]`)
})

describe('the wrapper text', () => {
  it('tries coreutils timeout first, perl second, the bare run last; same deadline in the first two', () => {
    const cmd = hookCommand('/d/g.mjs', [], 15)
    const iT = cmd.indexOf('if [ -x /usr/bin/timeout ]; then /usr/bin/timeout -k 1 13 ')
    const iP = cmd.indexOf(`elif [ -x /usr/bin/perl ]; then /usr/bin/perl -e 'use POSIX (); $SIG{ALRM}="DEFAULT"; POSIX::sigprocmask(POSIX::SIG_UNBLOCK(), POSIX::SigSet->new(POSIX::SIGALRM())); alarm 13; exec @ARGV or die "exec failed\\n"' `)
    const iB = cmd.indexOf('; else ')
    expect(iT).toBeGreaterThan(-1)
    expect(iP).toBeGreaterThan(iT)
    expect(iB).toBeGreaterThan(iP)
    expect(cmd.endsWith('exit "$rc"')).toBe(true)
  })

  it('survives a JSON round trip (the settings files carry it as a JSON string)', () => {
    const cmd = pythonHookCommand('/d/g.py', ['--policy', 'abc'], 10)
    expect(JSON.parse(JSON.stringify({ command: cmd })).command).toBe(cmd)
  })
})

describe.skipIf(!HAVE_PERL)('the checked-in main settings carry exactly what the builder emits', () => {
  it('every wrapped PreToolUse entry of .claude/settings.json: the run-and-map tail equals failClosedGateRun()', () => {
    const settings = JSON.parse(readFileSync(join(PROJECT_ROOT, '.claude', 'settings.json'), 'utf-8'))
    const entries = (settings.hooks.PreToolUse as { hooks: { command: string; timeout: number }[] }[]).flatMap((e) => e.hooks)
    const wrapped = entries.filter((h) => h.command.includes(GATE_FAIL_CLOSED_TAG))
    // 24 fail-closed gates in the fork's settings: upstream's 23 and test-run-gate (card ff8723f2); download-exec-gate since a3ca0dd7.
    // 25 since card 2ff2428c: calendar-invite-gate
    expect(wrapped.length).toBe(25)
    expect(entries.filter((h) => h.command.includes('gate-run.sh'))).toEqual(wrapped)
    for (const h of wrapped) {
      // The builder adds the launcher itself, so the invocation is what follows the launcher's deadline.
      const m = h.command.match(/(if \[ -x \/usr\/bin\/timeout \]; then \/usr\/bin\/timeout -k 1 (\d+) \/bin\/sh "\$CLAUDE_PROJECT_DIR\/scripts\/hooks\/gate-run\.sh" gate=(\S+) (mark )?\d+ (.+?); elif .*)$/)
      expect(m, h.command.slice(0, 120)).not.toBeNull()
      const [, tail, t, label, mark, invocation] = m!
      // Every shipped gate is a marked one, labelled with the file it runs (not with whatever the text says).
      expect(mark, h.command.slice(0, 120)).toBe('mark ')
      expect(label).toBe(invocation.match(/\/([^"/]+)"$/)?.[1])
      expect(Number(t)).toBe(h.timeout - 2)
      expect(tail).toBe(failClosedGateRun(invocation, label, h.timeout, '$CLAUDE_PROJECT_DIR', { verdictMark: mark !== undefined }))
    }
  })
})

describe.skipIf(!HAVE_PERL)('perl fallback: stand-in gates', () => {
  it('a hung gate ends at the deadline inside the hook timeout and blocks (rc 142 -> 2)', () => {
    const g = join(tmp, 'hang.mjs')
    writeFileSync(g, 'setTimeout(() => {}, 60_000)')
    const r = run(hookCommand(g, [], HOOK_TIMEOUT))
    expect(r.rc).toBe(2)
    expect(r.stderr).toContain(GATE_FAIL_CLOSED_TAG)
    expect(r.stderr).toContain('rc=142')
    expect(r.ms).toBeLessThan(HOOK_TIMEOUT * 1000)
  })

  it('a gate that finishes in time is untouched: rc 0 with its stdout, stdin reaches it', () => {
    const g = join(tmp, 'echo.mjs')
    writeFileSync(g, 'let s = ""; process.stdin.on("data", (d) => { s += d }); process.stdin.on("end", () => { process.stdout.write("len=" + s.length) })')
    const r = run(hookCommand(g, [], HOOK_TIMEOUT), 'abcdef')
    expect(r.rc).toBe(0)
    expect(r.stdout).toBe('len=6')
    expect(r.stderr).toBe('')
  })

  it('exit 2 stays 2 and exit 1 becomes 2 under the perl branch too', () => {
    const two = join(tmp, 'two.mjs'); writeFileSync(two, 'process.exit(2)')
    const one = join(tmp, 'one.mjs'); writeFileSync(one, 'process.exit(1)')
    expect(run(hookCommand(two, [], HOOK_TIMEOUT)).rc).toBe(2)
    const r = run(hookCommand(one, [], HOOK_TIMEOUT))
    expect(r.rc).toBe(2)
    expect(r.stderr).toContain('rc=1')
  })

  // Review WD-B1: a parent that ignores or blocks SIGALRM passes that state through exec, and a python gate then
  // never died at the deadline (measured: rc 0 after 10 s). The perl prologue resets SIGALRM to the default action
  // and unblocks it before `alarm`, so the deadline fires whatever the parent did.
  for (const [mode, prep] of [
    ['ignores', '$SIG{ALRM} = "IGNORE";'],
    ['blocks', 'use POSIX (); POSIX::sigprocmask(POSIX::SIG_BLOCK(), POSIX::SigSet->new(POSIX::SIGALRM()));'],
  ] as const) {
    it.skipIf(!HAVE_PY)(`a hung python gate still ends at the deadline when the parent ${mode} SIGALRM`, () => {
      const g = join(tmp, 'hang.py')
      writeFileSync(g, 'import time\ntime.sleep(60)\n')
      const inner = perlBranch(pythonHookCommand(g, [], HOOK_TIMEOUT))
      const t0 = Date.now()
      const r = spawnSync('perl', ['-e', `${prep} exec "/bin/sh", "-c", $ARGV[0] or die "exec failed\\n"`, inner],
        { env, cwd: join(tmp, 'cwd'), encoding: 'utf-8', timeout: 30_000 })
      expect(r.status).toBe(2)
      expect(r.stderr).toContain('rc=142')
      expect(Date.now() - t0).toBeLessThan(HOOK_TIMEOUT * 1000)
    })
  }

  it('no shipped gate script arms or handles SIGALRM itself (it would collide with the wrapper deadline)', () => {
    const files = [join(PROJECT_ROOT, 'scripts', 'email-send-gate.mjs')]
    const hooks = join(PROJECT_ROOT, 'scripts', 'hooks')
    for (const f of readdirSync(hooks)) if (/\.(py|mjs|js)$/.test(f)) files.push(join(hooks, f))
    // The one exempt line: email-send-gate.mjs builds the scaffold's wrapper command TEXT in ONE template-literal line,
    // `export const emailApprovalGateCommand = (root) => ...` (the perl deadline branch names SIGALRM; card ff8723f2 A5d,
    // the gate had one `export const EMAIL_APPROVAL_GATE_COMMAND = "..."` line before). It is a string the gate never
    // runs; any other hit still fails (card 31fbe508 GO7). The exemption is pinned to that single line: it must match
    // exactly once in email-send-gate.mjs (so it cannot go stale or widen) and nowhere else.
    const EXEMPT_LINE = /^export const emailApprovalGateCommand = \(root\) => `[^\n]*`\n/gm
    const strip = (t: string) => t.replace(EXEMPT_LINE, '')
    const exemptCount = (t: string) => (t.match(EXEMPT_LINE) ?? []).length
    expect(exemptCount(readFileSync(files[0], 'utf-8'))).toBe(1)
    for (const f of files.slice(1)) expect(exemptCount(readFileSync(f, 'utf-8'))).toBe(0)
    const hits = files.filter((f) => /signal\.alarm|setitimer|SIGALRM/.test(strip(readFileSync(f, 'utf-8'))))
    expect(hits).toEqual([])
  })

  it('an interpreter that cannot be executed is a deny, not a silent pass (the `or die` after exec)', () => {
    const notExec = join(tmp, 'not-executable')
    writeFileSync(notExec, '#!/bin/sh\necho ran\n')
    chmodSync(notExec, 0o644)
    const r = run(failClosedGateRun(`"${notExec}" arg`, 'not-executable', HOOK_TIMEOUT))
    expect(r.rc).toBe(2)
    expect(r.stdout).not.toContain('ran')
    // card ff8723f2: the launcher (gate-run.sh) now execs the interpreter, so the deny comes from its `exec "$@"` (rc 126,
    // "cannot execute") mapped to exit 2 by the tail; the perl `or die "exec failed"` still covers a non-executable /bin/sh.
    expect(r.stderr).toMatch(/exec failed|rc=126/)
  })
})

// A slow case: [label, command text, extra env for the gate process (or none)].
type Slow = [string, string, (() => NodeJS.ProcessEnv)?]
type Gen = { name: string; build: (rel: string) => string }

// Card 1af04dde (deploy check 11178): the JS gate is linear now (200 KB of "(" in about 0.2 s, its ceiling test is
// src/__tests__/email-send-gate-ceiling.test.ts), so no input text makes it slow any more, and a test that relied on one
// would lose its point at the next speed-up. The REAL gate is made slow here by the test itself: a preload loaded through
// the node options of the gate process busy-waits 20 s before the gate's own code runs, whatever the input is. Same
// wrapper, same gate file, same innocent input that the gate otherwise allows at once (the 'innocent command' case above):
// only the watchdog can turn this run into a deny.
function busyGateEnv(): NodeJS.ProcessEnv {
  const pre = join(tmp, 'busy-wait-20s.cjs')
  writeFileSync(pre, 'const end = Date.now() + 20000\nwhile (Date.now() < end) { /* synchronous: no timer, no event loop */ }\n')
  return { NODE_OPTIONS: `--require ${pre}` }
}

const GATES: { gen: Gen; rel: string; skip: boolean; slow: Slow[] }[] = [
  {
    gen: { name: 'sub-agent JS gate wrapper (hookCommand)', build: (p) => hookCommand(p, [], HOOK_TIMEOUT) },
    rel: 'email-send-gate.mjs',
    skip: !HAVE_PERL,
    slow: [['a gate kept busy for 20 s by a test preload (not by the parser)', 'echo hello', busyGateEnv]],
  },
  {
    gen: { name: 'main/py gate wrapper (pythonHookCommand)', build: (p) => pythonHookCommand(p, [], HOOK_TIMEOUT) },
    rel: 'hooks/outgoing-copy-gate.py',
    skip: !HAVE_PERL || !HAVE_PY,
    slow: [
      ['unbalanced "(" (_arith_close)', 'echo ' + '('.repeat(BIG)],
      ['backtick run', 'echo ' + '`'.repeat(BIG)],
      ['heredoc run', 'cat ' + '<<EOF\n'.repeat(Math.floor(BIG / 6))],
    ],
  },
]

for (const { gen, rel, skip, slow } of GATES) {
  describe.skipIf(skip)(`perl fallback, real gate: ${gen.name}`, () => {
    const cmd = () => gen.build(join(root, 'scripts', rel))

    it('an innocent command is allowed, and quickly', () => {
      const r = run(cmd(), hookJson('echo hello'))
      expect(blocked(r)).toBe(false)
      expect(r.rc).toBe(0)
      expect(r.ms).toBeLessThan(HOOK_TIMEOUT * 1000)
    })

    it('a plain send command (text in the JSON, nothing executed) is denied', () => {
      const r = run(cmd(), hookJson('sendmail a@b.hu < m.txt'))
      expect(blocked(r)).toBe(true)
      expect(r.ms).toBeLessThan(HOOK_TIMEOUT * 1000)
    })

    for (const [label, text, extraEnv] of slow) {
      it(`slow input (${label}): denied with rc 2 at the deadline, before the hook timeout`, () => {
        const r = run(cmd(), hookJson(text), extraEnv ? extraEnv() : {})
        expect(r.rc).toBe(2)
        expect(r.stderr).toContain(GATE_FAIL_CLOSED_TAG)
        expect(r.stderr).toContain('rc=142')
        expect(r.ms).toBeLessThan(HOOK_TIMEOUT * 1000)
      }, 30_000)
    }
  })
}
