import { describe, it, expect } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

// card daaae666 (M5) perf guard: the any-position gog rule of both mail-gate twins (_gog_any_position_sends in
// scripts/hooks/outgoing-copy-gate.py, gogAnyPositionSends in scripts/email-send-gate.mjs) runs the gog path walk from
// EVERY gog word of a head. Done naively (a slice and a fresh walk per start, a "send later" rescan per unknown
// option) a run of `gog -a ` or `gog -z ` words is quadratic. Every (index, path length) state, every tail start and
// the "send/post later" test are decided once, so the call stays linear. Each shape runs in its own child process
// (a regression costs its timeout, not the run): Python at 32 KB, JS at 128 KB, under LIMIT_MS. Positive rows end in
// a send and must stay a send. TEXT ONLY: the strings go to the gate functions, nothing runs.

const ROOT = join(__dirname, '..', '..')
const GATE_JS = join(ROOT, 'scripts', 'email-send-gate.mjs')
const GATE_PY = join(ROOT, 'scripts', 'hooks', 'outgoing-copy-gate.py')
const CASES = join(ROOT, 'scripts', 'hooks', 'send-invocation-cases.json')
const LIMIT_MS = 1000
const G = 'gog'
const SEND = ' gmail send --to t@example.invalid'

const run = (pre: string, unit: string, suf: string, size: number) =>
  pre + unit.repeat(Math.max(1, Math.floor(size / unit.length))) + suf

// [name, (size) => command, expected isSendInvocation verdict]
const SHAPES: Array<[string, (size: number) => string, boolean]> = [
  ['a run of gog words', (n) => run('', `${G} `, ':', n), false],
  ['a run of gog -z (unknown option, no send word)', (n) => run('', `${G} -z `, ':', n), false],
  ['a run of gog -a (value option)', (n) => run('', `${G} -a `, ':', n), false],
  ['a run of gog gmail', (n) => run('', `${G} gmail `, ':', n), false],
  ['a run of x gog', (n) => run('', `x ${G} `, ':', n), false],
  ['arch, gog send, a run of -v, then --help', (n) => run(`arch ${G} send `, '-v ', '--help', n), false],
  ['a run of gog -z, then send', (n) => run('', `${G} -z `, 'send', n), true],
  ['a run of gog -a, then the send path', (n) => run('', `${G} -a `, G + SEND, n), true],
  ['a run of arch, then the send path', (n) => run('', 'arch ', G + SEND, n), true],
  // card a1b53633 (M8): a hidden start word (`$x`, `g?g`) reads the strict entries of the same table
  // card 71750834 (M9): `arch $x $x` is a send by itself now (a hidden program and a hidden argument); the shape stays a
  // linearity guard
  ['arch, then a run of $x words, then --to an agent', (n) => run('arch ', '$x ', '--to brainy', n), true],
  ['arch, then a run of $x -z', (n) => run('arch ', '$x -z ', ':', n), false],
  ['arch, then a run of g?g, then gmail send', (n) => run('arch ', 'g?g ', 'gmail send', n), true],
  // card 1f664dd1 (BE b344b936): a value option reads its value both ways
  ['a run of gog -a 2>/dev/null', (n) => run('', `${G} -a 2>/dev/null `, ':', n), false],
  // card ead3e80b (BE e16a28d2): the recipient value read after redirections was one afterRedirs per --to: quadratic
  ['a hidden head, then a run of --to >', (n) => run('$G ', '--to > ', ':', n), true],
  ['arch, a hidden head, then a run of --reply-all >', (n) => run('arch $G ', '--reply-all > ', ':', n), true],
]

const JS_CHILD = `
import { readFileSync } from 'node:fs'
const [gate, cases, cmdFile] = process.argv.slice(1)
const g = await import(gate)
g.setKnownAgentsOverride(JSON.parse(readFileSync(cases, 'utf-8')).known_agents)
const cmd = JSON.parse(readFileSync(cmdFile, 'utf-8'))
const t = performance.now(); const v = g.isSendInvocation(cmd)
console.log(JSON.stringify([v, performance.now() - t]))
`
const PY_CHILD = `
import importlib.util, json, sys, time
gate, cases, cmd_file = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("gate", gate)
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
g.KNOWN_AGENTS_OVERRIDE = set(json.load(open(cases))["known_agents"])
cmd = json.load(open(cmd_file))
t = time.perf_counter(); v = g.is_send_invocation(cmd)
print(json.dumps([v, (time.perf_counter() - t) * 1000]))
`

function measure(twin: 'py' | 'js', cmd: string): [boolean, number] | 'timeout' {
  const dir = mkdtempSync(join(tmpdir(), 'gog-any-position-perf-'))
  const cmdFile = join(dir, 'cmd.json')
  writeFileSync(cmdFile, JSON.stringify(cmd))
  try {
    const [bin, args] = twin === 'js'
      ? [process.execPath, ['--input-type=module', '-e', JS_CHILD, pathToFileURL(GATE_JS).href, CASES, cmdFile]]
      : ['python3', ['-B', '-c', PY_CHILD, GATE_PY, CASES, cmdFile]]
    const out = execFileSync(bin, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10000, maxBuffer: 1 << 20 })
    return JSON.parse(out.trim())
  } catch (e) {
    if ((e as { code?: string }).code === 'ETIMEDOUT') return 'timeout'
    throw e
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('card daaae666 M5: the any-position gog rule is linear in both twins', () => {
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
