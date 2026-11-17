import { describe, it, expect } from 'vitest'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'

// Card 1af04dde / 08c4ad47 (N1): the mail gates fail CLOSED on slowness (a hook that does not answer in time denies), so a gate that
// is slow on a long innocent command wrongly refuses it. Brainy (11164) set the ceiling: one gate decision on a 200 KB input takes
// under 2 s, both twins. This is the JS twin (scripts/email-send-gate.mjs, gateDecision); the python twin is
// scripts/__tests__/outgoing-copy-gate-ceiling.test.py.
//
// One case per worst-case input of the inventory (tests/perf/mail-gate-inputs.json, measured in
// /Volumes/8T/10_LOCAL/Brainy/_ezermester/1af04dde/inventory-js-partial.md, measure-js-*.txt). The gate runs in a CHILD process (tests/perf/mail-gate-worker-js.mjs)
// that is killed after 20 s, so a slow gate turns the test red, it never hangs the suite. Each case asserts BOTH the time and that the
// decision is the one the gate gives today: a gate made fast by changing its verdict is not a fix. Text only: the gate reads the
// string, nothing is executed.

const ROOT = join(__dirname, '..', '..')
const WORKER = join(ROOT, 'tests', 'perf', 'mail-gate-worker-js.mjs')
const REPEAT = join(ROOT, 'tests', 'perf', 'mail-gate-repeat-js.mjs')
const SIZE = 200000
const CEILING_MS = 2000
const KILL_MS = 20000

type Decision = { deny: boolean; kind?: string; reason?: string; threw?: string }
// The decision of the d884e317 parser: recorded at 200 KB on the new parser, and checked equal to the OLD parser at 50 KB for
// every row (the old one needs up to 16.6 s there and is killed at 200 KB on the nested rows; measure-js-old50.txt on the
// card). The comment is the time measured when the table was made. REPEATS: one unit repeated to the size (the shape of the
// H1-H4 measurements, tests/perf/mail-gate-repeat-js.mjs), the forms that were quadratic before card 1af04dde.
const CASES: Array<{ id: string; decision: Decision }> = [
  { id: "paren", decision: {"deny":false} }, // 160 ms
  { id: "dollar-dparen", decision: {"deny":true} }, // 143 ms
  { id: "dparen", decision: {"deny":false} }, // 158 ms
  { id: "backtick", decision: {"deny":true} }, // 237 ms
  { id: "heredoc-open", decision: {"deny":false} }, // 118 ms
  { id: "heredoc-long-word", decision: {"deny":false} }, // 49 ms
  { id: "heredoc-dash-long-word", decision: {"deny":false} }, // 49 ms
  { id: "heredoc-long-word-many-closers", decision: {"deny":false} }, // 193 ms
  { id: "bash-c", decision: {"deny":true} }, // 75 ms
  { id: "sh-c-quote", decision: {"deny":true} }, // 58 ms
  { id: "semicolon", decision: {"deny":false} }, // 235 ms
  { id: "amp-redirect", decision: {"deny":false} }, // 161 ms
  { id: "pipe", decision: {"deny":false} }, // 269 ms
  { id: "env-s", decision: {"deny":false} }, // 172 ms
  { id: "nested-subst-open", decision: {"deny":true} }, // 45 ms
  { id: "nested-subst-balanced", decision: {"deny":true} }, // 70 ms
  { id: "nested-paren-balanced", decision: {"deny":false} }, // 126 ms
  { id: "nested-backtick-pairs", decision: {"deny":true} }, // 306 ms
  { id: "long-dq-string", decision: {"deny":false} }, // 38 ms
  { id: "long-sq-string", decision: {"deny":false} }, // 37 ms
  { id: "long-word", decision: {"deny":false} }, // 43 ms
  { id: "long-blanks", decision: {"deny":false} }, // 34 ms
  { id: "many-lines", decision: {"deny":false} }, // 144 ms
  { id: "comment-lines", decision: {"deny":false} }, // 68 ms
  { id: "case-esac", decision: {"deny":false} }, // 141 ms
  { id: "mail-big-subject", decision: {"deny":true} }, // 23 ms
  { id: "mail-big-body", decision: {"deny":true} }, // 23 ms
  { id: "mail-many-recipients", decision: {"deny":true} }, // 30 ms
  { id: "sendmail-heredoc-body", decision: {"deny":true} }, // 13 ms
  { id: "curl-graph-json", decision: {"deny":true} }, // 37 ms; MAILAPICURL1116 (card 6618665d): a curl POST to the real Graph sendMail is a send now (was allow)
  { id: "mail-big-subject-prose", decision: {"deny":true} }, // 27 ms
  { id: "mail-big-body-prose", decision: {"deny":true} }, // 26 ms
  { id: "mcp-big-body-prose", decision: {"deny":false} }, // 4 ms
  { id: "manage-email-big-body-prose", decision: {"deny":false} }, // 4 ms
  { id: "mcp-big-body", decision: {"deny":true,"kind":"header-injection","reason":"header injection: input.body: a base64 run above the decode cap"} }, // 2 ms
  { id: "mcp-many-recipients", decision: {"deny":true,"kind":"mail-rule-forward"} }, // 2 ms
  { id: "mcp-deep-object", decision: {"deny":true,"kind":"mail-rule-forward"} }, // 3 ms
  { id: "mcp-deep-array", decision: {"deny":true,"kind":"mail-rule-forward"} }, // 6 ms
  { id: "mcp-many-keys", decision: {"deny":true,"kind":"mail-rule-forward"} }, // 5 ms
  { id: "manage-email-big-body", decision: {"deny":true,"kind":"header-injection","reason":"header injection: input.body: a base64 run above the decode cap"} }, // 2 ms
]
const REPEATS: Array<{ unit: string; decision: Decision }> = [
  { unit: "(", decision: {"deny":false} }, // 156 ms
  { unit: ")", decision: {"deny":false} }, // 42 ms
  { unit: "((", decision: {"deny":false} }, // 161 ms
  { unit: "$((", decision: {"deny":true} }, // 142 ms
  { unit: "$(", decision: {"deny":true} }, // 45 ms
  { unit: "`", decision: {"deny":true} }, // 237 ms
  { unit: "((a))", decision: {"deny":false} }, // 182 ms
  { unit: "$((1))", decision: {"deny":true} }, // 206 ms
  { unit: "(\"", decision: {"deny":false} }, // 143 ms
  { unit: "<<EOF\n", decision: {"deny":false} }, // 119 ms
  { unit: "a;", decision: {"deny":false} }, // 235 ms
  { unit: "<(", decision: {"deny":true} }, // 177 ms
  { unit: "$[(", decision: {"deny":false} }, // 301 ms
  { unit: "case x in a) ", decision: {"deny":false} }, // 122 ms
  { unit: "#(\n", decision: {"deny":false} }, // 101 ms
  { unit: "${", decision: {"deny":true} }, // 53 ms
  { unit: "[", decision: {"deny":false} }, // 41 ms
  { unit: "$[", decision: {"deny":false} }, // 68 ms
  { unit: "<<<", decision: {"deny":false} }, // 55 ms
  { unit: "\"$(", decision: {"deny":true} }, // 174 ms
  { unit: "\"`", decision: {"deny":true} }, // 119 ms
  { unit: "<<-EOF\n\t", decision: {"deny":false} }, // 103 ms
  { unit: "<<EOFX\nE\n", decision: {"deny":false} }, // 110 ms
  { unit: "x<<<", decision: {"deny":false} }, // 106 ms
  { unit: "1<", decision: {"deny":false} }, // 69 ms
]

function decide(args: string[]): { killed: boolean; ms: number; verdict: Decision | null } {
  const r = spawnSync(process.execPath, args, {
    encoding: 'utf-8', timeout: KILL_MS, killSignal: 'SIGKILL', maxBuffer: 1 << 26, env: { ...process.env, MAIL_GATE_ROOT: ROOT },
  })
  if (r.error || r.signal) return { killed: true, ms: KILL_MS, verdict: null }
  const rec = JSON.parse(String(r.stdout).trim().split('\n').pop() as string)
  return { killed: false, ms: rec.ms, verdict: rec.verdict }
}

describe(`email-send-gate: a gate decision on a ${SIZE / 1000} KB input takes under ${CEILING_MS} ms`, () => {
  it('the case tables are not empty', () => {
    expect(CASES.length).toBeGreaterThan(30)
    expect(REPEATS.length).toBeGreaterThan(20)
  })

  it.each(CASES)('$id: under the ceiling, same decision as before', ({ id, decision }) => {
    const r = decide([WORKER, id, String(SIZE), 'gateDecision'])
    expect(r.killed, `${id} was still running after ${KILL_MS} ms and was killed`).toBe(false)
    expect(r.ms, `${id}: gateDecision took ${r.ms} ms`).toBeLessThan(CEILING_MS)
    expect(r.verdict).toEqual(decision)
  }, KILL_MS + 15000)

  it.each(REPEATS)('$unit repeated: under the ceiling, same decision as before', ({ unit, decision }) => {
    const r = decide([REPEAT, JSON.stringify(unit), String(SIZE)])
    expect(r.killed, `${JSON.stringify(unit)} was still running after ${KILL_MS} ms and was killed`).toBe(false)
    expect(r.ms, `${JSON.stringify(unit)}: gateDecision took ${r.ms} ms`).toBeLessThan(CEILING_MS)
    expect(r.verdict).toEqual(decision)
  }, KILL_MS + 15000)
})
