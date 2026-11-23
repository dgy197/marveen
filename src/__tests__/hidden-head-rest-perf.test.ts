import { describe, it, expect } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

// card 86bd9a81 (F1) perf guard: the hidden-head rest test of both mail-gate twins (_code_hid_head in
// scripts/hooks/outgoing-copy-gate.py, codeHidHead in scripts/email-send-gate.mjs) must stay linear. With M1 the rest
// crossed quotes and was matched again from every start (every quote, every hidden prefix word such as `>$x`), so each
// doubling cost x4: over 20 s at 32 KB in the Python twin, and a benign python heredoc with many "$v" words took 8.9 s in
// the approval gate, past its 8 s hook limit (fail-closed: a valid command was denied). The rest answer is now kept per
// position. Each shape runs in its own child process (a regression costs its timeout, not the run), and the gate call
// itself must answer within LIMIT_MS: Python at 32 KB, JS at 128 KB (the JS twin was 0.4-0.9 s at 32 KB before the fix,
// so 32 KB would not pin it). Positive rows end in a send and must stay a send: no cap on the number of rest words
// (a cap would turn padding into a bypass). TEXT ONLY: the strings go to the gate functions, nothing runs.

const ROOT = join(__dirname, '..', '..')
const GATE_JS = join(ROOT, 'scripts', 'email-send-gate.mjs')
const GATE_PY = join(ROOT, 'scripts', 'hooks', 'outgoing-copy-gate.py')
const CASES = join(ROOT, 'scripts', 'hooks', 'send-invocation-cases.json')
const LIMIT_MS = 1000
const SEND = '${X:-gog} gmail send --to t@example.invalid --subject s --body b'

// python3 -c 'import os; os.system("<body>")'
const pyc = (body: string) => `python3 -c 'import os; os.system("${body}")'`
// python3 heredoc, the body in a raw triple-quoted string
const pyh = (body: string) => `python3 <<'EOF'\nimport subprocess\nsubprocess.run(r'''${body}''', shell=True)\nEOF`
const run = (pre: string, unit: string, suf: string, size: number) =>
  pre + unit.repeat(Math.max(1, Math.floor(size / unit.length))) + suf

// [name, (size) => command, expected isSendInvocation verdict]
const SHAPES: Array<[string, (size: number) => string, boolean]> = [
  ['exec, then a run of >$x', (n) => pyc(run('exec ', '>$x ', ':', n)), false],
  ['exec, then a run of -$x', (n) => pyc(run('exec ', '-$x ', ':', n)), false],
  ['exec, then a run of -$x=1', (n) => pyc(run('exec ', '-$x=1 ', ':', n)), false],
  ['a run of \\"$a (open quote)', (n) => pyc(run('', '\\"$a ', ':', n)), false],
  ['a run of \\"$a\\" (closed quote)', (n) => pyc(run('', '\\"$a\\" ', ':', n)), false],
  ["a run of '$a in a heredoc", (n) => pyh(run('', "'$a ", ':', n)), false],
  ['benign heredoc: echo "$v" "$v" ...', (n) => pyh(run('echo ', '"$v" ', '', n)), false],
  ['exec, a run of >$x, then a hidden-head send', (n) => pyc(run('exec ', '>$x ', SEND, n)), true],
  ['a run of \\"$a\\", then gmail send', (n) => pyc(run('', '\\"$a\\" ', 'gmail send --to t@example.invalid', n)), true],
  ['hidden head, padding words, then send (no word cap)', (n) => pyc(run('${X:-gog} ', 'a ', 'send --to t@example.invalid', n)), true],
]

const JS_CHILD = `
import { readFileSync } from 'node:fs'
const [gate, cases, cmdFile, mode, cwd] = process.argv.slice(1)
const g = await import(gate)
g.setKnownAgentsOverride(JSON.parse(readFileSync(cases, 'utf-8')).known_agents)
const cmd = JSON.parse(readFileSync(cmdFile, 'utf-8'))
const t = performance.now(); const v = mode === 'srs' ? g.scriptRunSends(cmd, cwd) : g.isSendInvocation(cmd)
console.log(JSON.stringify([v, performance.now() - t]))
`
const PY_CHILD = `
import importlib.util, json, sys, time
gate, cases, cmd_file, mode, cwd = sys.argv[1:6]
spec = importlib.util.spec_from_file_location("gate", gate)
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
g.KNOWN_AGENTS_OVERRIDE = set(json.load(open(cases))["known_agents"])
cmd = json.load(open(cmd_file))
t = time.perf_counter(); v = g.script_run_sends(cmd, cwd) if mode == "srs" else g.is_send_invocation(cmd)
print(json.dumps([v, (time.perf_counter() - t) * 1000]))
`

function measure(twin: 'py' | 'js', cmd: string, mode: 'inv' | 'srs' = 'inv'): [boolean, number] | 'timeout' {
  const dir = mkdtempSync(join(tmpdir(), 'hidden-head-rest-perf-'))
  const cmdFile = join(dir, 'cmd.json')
  writeFileSync(cmdFile, JSON.stringify(cmd))
  try {
    const [bin, args] = twin === 'js'
      ? [process.execPath, ['--input-type=module', '-e', JS_CHILD, pathToFileURL(GATE_JS).href, CASES, cmdFile, mode, dir]]
      : ['python3', ['-B', '-c', PY_CHILD, GATE_PY, CASES, cmdFile, mode, dir]]
    const out = execFileSync(bin, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10000, maxBuffer: 1 << 20 })
    return JSON.parse(out.trim())
  } catch (e) {
    if ((e as { code?: string }).code === 'ETIMEDOUT') return 'timeout'
    throw e
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('card 86bd9a81 F1: the hidden-head rest test is linear in both twins', () => {
  for (const [twin, size] of [['py', 32_000], ['js', 128_000]] as const) {
    for (const [name, make, want] of SHAPES) {
      const cmd = make(size)
      it(`${twin}: ${name} (${cmd.length} chars) -> ${want ? 'send' : 'no send'} under ${LIMIT_MS} ms`, () => {
        const r = measure(twin, cmd)
        expect(r, `no answer within 10 s for: ${name}`).not.toBe('timeout')
        if (r === 'timeout') return
        expect(r[0], `${twin} verdict for: ${name}`).toBe(want)
        expect(r[1], `${twin} ms for: ${name}`).toBeLessThan(LIMIT_MS)
      }, 20000)
    }
  }
})

// card 1db8bc72 (2ad06215 BE 3): the script-run judgement on many deno eval segments. The kept original head made every
// segment resolve its `eval` operand against the cd targets of the whole command (one full scan per segment: 1.4 s at
// 32 KB in the Python twin, x3.5 per doubling). The cd targets are now computed once per command.
const SRS_SHAPES: Array<[string, (size: number) => string]> = [
  ['many `deno eval x;` segments', (n) => run('', 'deno eval x; ', 'true', n)],
  ['many `env deno eval x eval |` segments', (n) => run('', 'env deno eval x eval | ', 'cat', n)],
  // 32c01e2d BE 1: with a relative cd in every segment the bases grow (a, a/a, ...) and `eval` was resolved against all
  // of them (cubic in the Python twin: 5.8 s at 8 KB). `deno eval` now resolves no script.
  ['many `cd a; deno eval x;` segments', (n) => run('', 'cd a; deno eval x; ', 'true', n)],
]
describe('card 1db8bc72 (2ad06215 BE 3): the script-run judgement stays linear on many deno eval segments', () => {
  for (const [twin, size] of [['py', 32_000], ['js', 128_000]] as const) {
    for (const [name, make] of SRS_SHAPES) {
      const cmd = make(size)
      it(`${twin}: ${name} (${cmd.length} chars) answers under ${LIMIT_MS} ms`, () => {
        const r = measure(twin, cmd, 'srs')
        expect(r, `no answer within 10 s for: ${name}`).not.toBe('timeout')
        if (r === 'timeout') return
        expect(typeof r[0], `${twin} verdict type for: ${name}`).toBe('boolean')
        expect(r[1], `${twin} ms for: ${name}`).toBeLessThan(LIMIT_MS)
      }, 20000)
    }
  }
})
