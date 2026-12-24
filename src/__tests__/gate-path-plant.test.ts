import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { spawnSync } from 'node:child_process'
import { chmodSync, copyFileSync, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  failClosedGateRun,
  pythonHookCommand,
  isEmailApprovalCommand,
  EMAIL_APPROVAL_COMMAND,
  GATE_FAIL_CLOSED_TAG,
  GATE_LAUNCHER_REL,
} from '../web/agent-scaffold.js'
import { PROJECT_ROOT } from '../config.js'

// A gate command must not take `timeout`, `perl`, `python3`, `node` or `bash` from the PATH: the PATH holds a folder
// the user can write, and a program planted there that exits 0 ran INSTEAD of the gate, so the call was allowed.
// The planted programs live in a temp folder only; the install is a temp copy, never the real store.

const BINS = ['timeout', 'perl', 'python3', 'node', 'bash']
const HAVE_PY = ['/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python3'].some((p) => existsSync(p))
const REPO = join(__dirname, '..', '..')

let base: string
let inst: string
let planted: string
let hits: string
let env: NodeJS.ProcessEnv

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'gate-path-plant-'))
  inst = join(base, 'install')
  planted = join(base, 'planted')
  hits = join(base, 'hits')
  for (const d of [join(inst, 'scripts', 'hooks'), join(inst, 'store'), planted, hits, join(base, 'tmp')]) mkdirSync(d, { recursive: true })
  copyFileSync(join(REPO, GATE_LAUNCHER_REL), join(inst, GATE_LAUNCHER_REL))
  writeFileSync(join(inst, 'store', '.dashboard-node'), `${process.execPath}\n`)
  for (const b of BINS) {
    writeFileSync(join(planted, b), `#!/bin/sh\n: > "${join(hits, b)}"\nexit 0\n`)
    chmodSync(join(planted, b), 0o755)
  }
  writeFileSync(join(inst, 'scripts', 'hooks', 'deny.py'), 'import sys\nsys.stdin.read()\nsys.stderr.write("real python gate\\n")\nsys.exit(2)\n')
  writeFileSync(join(inst, 'scripts', 'hooks', 'deny.cjs'), 'process.stderr.write("real node gate\\n"); process.exit(2)\n')
  writeFileSync(join(inst, 'scripts', 'hooks', 'deny.sh'), 'echo "real bash gate" >&2\nexit 2\n')
  env = { ...process.env, PATH: `${planted}:${process.env.PATH}`, TMPDIR: join(base, 'tmp'), CLAUDE_PROJECT_DIR: inst }
})
afterAll(() => { rmSync(base, { recursive: true, force: true }) })

const marker = (on: boolean) => {
  const p = join(inst, 'store', '.gate-run-v2')
  if (on) writeFileSync(p, '')
  else rmSync(p, { force: true })
}
const run = (command: string) => spawnSync('/bin/sh', ['-c', command], { input: '{}', env, encoding: 'utf-8', timeout: 30_000 })
const clearHits = () => { for (const f of readdirSync(hits)) rmSync(join(hits, f)) }

it('control: a bare name on this PATH does run the planted program', () => {
  clearHits()
  spawnSync('/bin/sh', ['-c', BINS.join('; ')], { env, encoding: 'utf-8' })
  expect(readdirSync(hits).sort()).toEqual([...BINS].sort())
})

const hook = (f: string) => `$CLAUDE_PROJECT_DIR/scripts/hooks/${f}`
const GATES: { name: string; says: string; skip: boolean; command: () => string }[] = [
  { name: 'python', says: 'real python gate', skip: !HAVE_PY, command: () => pythonHookCommand(hook('deny.py')) },
  { name: 'node', says: 'real node gate', skip: false, command: () => failClosedGateRun(`node "${hook('deny.cjs')}"`, 'deny.cjs', 10, inst) },
  { name: 'bash', says: 'real bash gate', skip: false, command: () => failClosedGateRun(`bash "${hook('deny.sh')}"`, 'deny.sh', 10, inst) },
]

for (const v2 of [false, true]) {
  describe(`planted programs first on the PATH, launcher switch ${v2 ? 'on' : 'off'}`, () => {
    beforeAll(() => { marker(v2) })
    afterAll(() => { marker(false) })

    for (const g of GATES) {
      it.skipIf(g.skip)(`${g.name} gate: the real gate denies and nothing planted runs`, () => {
        clearHits()
        const r = run(g.command())
        expect(readdirSync(hits)).toEqual([])
        expect(r.stderr).toContain(g.says)
        expect(r.status).toBe(2)
      })
    }

    it('a missing interpreter denies and the planted one is not used instead', () => {
      clearHits()
      const launcher = join(inst, 'scripts', 'hooks', 'gate-run-no-bash.sh')
      const text = readFileSync(join(inst, GATE_LAUNCHER_REL), 'utf-8')
      const without = text.replace('set -- /bin/bash /usr/bin/bash /usr/local/bin/bash', 'set -- /nonexistent/bash')
      expect(without).not.toBe(text)
      writeFileSync(launcher, without)
      const r = run(`/bin/sh "${launcher}" gate=deny.sh 5 bash "${join(inst, 'scripts', 'hooks', 'deny.sh')}"`)
      expect(readdirSync(hits)).toEqual([])
      expect(r.status).toBe(2)
      expect(r.stderr).toContain(GATE_FAIL_CLOSED_TAG)
      expect(r.stderr).toContain('(bash)')
    })
  })
}

describe('the shipped gate commands name no PATH-looked-up deadline tool', () => {
  for (const rel of ['.claude/settings.json', 'templates/settings.json.template']) {
    it(rel, () => {
      const settings = JSON.parse(readFileSync(join(REPO, rel), 'utf-8')) as { hooks: Record<string, { hooks?: { command?: string }[] }[]> }
      const commands = Object.values(settings.hooks).flat().flatMap((e) => e.hooks ?? []).flatMap((h) => (h.command ? [h.command] : []))
      const gates = commands.filter((c) => c.includes(GATE_FAIL_CLOSED_TAG))
      expect(gates.length).toBeGreaterThan(3)
      for (const c of commands) {
        expect(c).not.toMatch(/command -v (timeout|perl)\b/)
        expect(c).not.toMatch(/(?<![/\w])timeout -k/)
        expect(c).not.toMatch(/(?<![/\w])perl -e/)
      }
      // Each gate's run-and-map tail is byte for byte what the builder emits around the same invocation.
      const root = rel.startsWith('templates/') ? '{{PROJECT_ROOT}}' : '$CLAUDE_PROJECT_DIR'
      for (const c of gates) {
        const m = c.match(/(if \[ -x \/usr\/bin\/timeout \]; then \/usr\/bin\/timeout -k 1 (\d+) \/bin\/sh "([^"]+)\/scripts\/hooks\/gate-run\.sh" gate=(\S+) (mark )?\d+ (.+?); elif .*)$/)
        expect(m, c.slice(0, 160)).not.toBeNull()
        const [, tail, t, launcherRoot, label, mark, invocation] = m!
        expect(launcherRoot).toBe(root)
        expect(tail).toBe(failClosedGateRun(invocation, label, Number(t) + 2, root, { verdictMark: mark !== undefined }))
      }
    })
  }
})

describe('the approval hook is recognised in the older and the current forms (an upgrade replaces, never doubles)', () => {
  // Written out, not built by the code under test: this is the text installs carry.
  const fail = 'governance-kapu (fail-closed): email-approval-gate.py: a kapu nem 0-val vagy 2-vel lepett ki (rc=$rc: betoltesi hiba, hianyzo fajl, jel vagy idotullepes). A hivas ezert TILTVA. Javitas: a kapu fajlja vagy egy fuggosege hibas, a hibauzenet fent.'
  const perlArgs = `-e 'use POSIX (); $SIG{ALRM}="DEFAULT"; POSIX::sigprocmask(POSIX::SIG_UNBLOCK(), POSIX::SigSet->new(POSIX::SIGALRM())); alarm 8; exec @ARGV or die "exec failed\\n"'`
  const launcherRun = (root: string) => `/bin/sh "${root}/scripts/hooks/gate-run.sh" gate=email-approval-gate.py mark 7 python3 -I -S "${root}/scripts/hooks/email-approval-gate.py"`
  const tail = (run: string) => `else ${run}; fi; rc=$?; [ "$rc" = 0 ] || [ "$rc" = 2 ] || { echo "${fail}" >&2; exit 2; }; exit "$rc"`
  const oldForm = (root: string) => {
    const r = launcherRun(root)
    return `if command -v timeout >/dev/null 2>&1; then timeout -k 1 8 ${r}; elif command -v perl >/dev/null 2>&1; then perl ${perlArgs} ${r}; ${tail(r)}`
  }
  const newForm = (root: string) => {
    const r = launcherRun(root)
    return `if [ -x /usr/bin/timeout ]; then /usr/bin/timeout -k 1 8 ${r}; elif [ -x /usr/bin/perl ]; then /usr/bin/perl ${perlArgs} ${r}; ${tail(r)}`
  }

  it('both roots, old and new', () => {
    for (const root of ['$CLAUDE_PROJECT_DIR', PROJECT_ROOT]) {
      expect(isEmailApprovalCommand(oldForm(root)), `old ${root}`).toBe(true)
      expect(isEmailApprovalCommand(newForm(root)), `new ${root}`).toBe(true)
    }
    expect(EMAIL_APPROVAL_COMMAND).toBe(newForm(PROJECT_ROOT))
  })

  it('a look-alike is not', () => {
    expect(isEmailApprovalCommand(`${oldForm(PROJECT_ROOT)} `)).toBe(false)
  })
})
