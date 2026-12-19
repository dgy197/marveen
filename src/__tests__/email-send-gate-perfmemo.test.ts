import { describe, it, expect } from 'vitest'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'

// PERFMEMO502 (card 502aae6b U1b, Brainy 11855): the v1.50.0 merge made the JS gate quadratic in the number of command heads
// (headRunsSenderScript recomputed the whole command's address / substitution-cd / cdBases readings per head: 'a;' at 20 KB took
// 1475 ms, at 200 KB past 20 s; db495a22: 36 ms) and the unanchored e-mail regex took 18.8 s on one 200 KB word. These pin the
// linear form with a tight ceiling at the sizes Brainy named. The gate runs in a child process killed after 20 s, so a regression
// turns the test red instead of hanging the suite. Text only: the gate reads the string, nothing runs it.

const ROOT = join(__dirname, '..', '..')
const REPEAT = join(ROOT, 'tests', 'perf', 'mail-gate-repeat-js.mjs')
const KILL_MS = 20000

function decide(unit: string, size: number, prefix = '', numbered = false): { killed: boolean; ms: number; verdict: unknown } {
  const r = spawnSync(process.execPath, [REPEAT, JSON.stringify(unit), String(size)], {
    encoding: 'utf-8', timeout: KILL_MS, killSignal: 'SIGKILL', maxBuffer: 1 << 26,
    env: { ...process.env, MAIL_GATE_ROOT: ROOT, MAIL_GATE_PREFIX: prefix, MAIL_GATE_NUMBERED: numbered ? '1' : '0' },
  })
  if (r.error || r.signal) return { killed: true, ms: KILL_MS, verdict: null }
  const rec = JSON.parse(String(r.stdout).trim().split('\n').pop() as string)
  return { killed: false, ms: rec.ms, verdict: rec.verdict }
}

// 9c19cb70 A4: the x20000 ceilings 500 -> 1000 ms and WORKCAP502 1000 -> 2000 ms are the price of the dual reading (every
// send detector reads a command twice, ~1.9x measured); both stay far under the hook's 8 s timeout.
const CASES: Array<{ unit: string; size: number; ceiling: number; verdict: unknown }> = [
  { unit: 'a;', size: 20000, ceiling: 1000, verdict: { deny: false } }, // many heads, one shared cmdWords array
  { unit: 'a;', size: 200000, ceiling: 2000, verdict: { deny: false } },
  { unit: 'a', size: 200000, ceiling: 500, verdict: { deny: false } }, // one long word: the address search is linear
  { unit: 'a@', size: 200000, ceiling: 500, verdict: { deny: false } }, // many @, none an address
  { unit: 'cd d; python3 x.py; ', size: 20000, ceiling: 1000, verdict: { deny: false } }, // cdBases + judge per head, cached (24 s before)
  { unit: 'cd d; ./x.sh; ', size: 20000, ceiling: 1000, verdict: { deny: false } }, // direct-file candidates per head, cached
  { unit: 'cd d; python3 -m m; ', size: 20000, ceiling: 1000, verdict: { deny: false } }, // review E1: module candidates (68.6 s before)
  { unit: 'cd d; bash -c "python3 x.py"; ', size: 20000, ceiling: 1000, verdict: { deny: false } }, // review E1: nested run per head
  // EMPTYBODY502: an empty heredoc body (`<<EOF\nEOF`) gave bindScan the span [s, s]; the gate looped for ever on 27 bytes
  // (the differential suite's generated#459 hung the same way). Verdicts as db495a22 gives them.
  { unit: 'X=1; cat <<EOF\nEOF\necho $X\n', size: 1, ceiling: 500, verdict: { deny: false } },
  { unit: 'X=1; cat <<EOF\nEOF\necho $X\n', size: 20000, ceiling: 1000, verdict: { deny: false } },
  { unit: 'X=1; cat <<EOF\nEOF\nsendmail -t < /tmp/x\n', size: 1, ceiling: 500, verdict: { deny: true } },
  { unit: 'cat <<EOF\nEOF\nX=1 sendmail -t a@fireeng.hu $X\n', size: 20000, ceiling: 1000, verdict: { deny: true } },
]

describe('email-send-gate PERFMEMO502: per-command readings are computed once, the address search is linear', () => {
  it.each(CASES)('$unit x $size: under $ceiling ms, same decision', ({ unit, size, ceiling, verdict }) => {
    const r = decide(unit, size)
    expect(r.killed, `${JSON.stringify(unit)} x ${size} still running after ${KILL_MS} ms`).toBe(false)
    expect(r.ms, `${JSON.stringify(unit)} x ${size}: gateDecision took ${r.ms} ms`).toBeLessThan(ceiling)
    expect(r.verdict).toEqual(verdict)
  }, KILL_MS + 15000)
})

// WORKCAP502 (Brainy 11914): one head with many nested `-c` runs rescanned the whole command per run (200 KB: past the
// hook's 8 s alarm, where the wrapper denies by timing). The work cap makes it a deny within 1 s on every machine; the
// harness sets (160 612 commands) peak at 2154 work units against the 2 000 000 cap.
const CAPPED: Array<{ prefix: string; unit: string; size: number }> = [
  { prefix: 'bash', unit: ' -c x', size: 200000 },
  { prefix: 'cd d; bash', unit: ' -c x', size: 200000 },
  { prefix: 'env -S x; bash', unit: ' -c x', size: 200000 },
  { prefix: 'bash', unit: ' -c x', size: 100000 },
  { prefix: 'sudo -D d bash', unit: ' -c x', size: 200000 },
]
describe('email-send-gate WORKCAP502: an over-budget script-run reading is a deny, in bounded time', () => {
  it.each(CAPPED)('$prefix + $unit x $size: deny (script-send) under 2000 ms', ({ prefix, unit, size }) => {
    const r = decide(unit, size, prefix, true) // distinct runs (x0 x1 ...): identical ones share one memo entry
    expect(r.killed, `${prefix}${unit} x ${size} still running after ${KILL_MS} ms`).toBe(false)
    expect(r.ms, `${prefix}${unit} x ${size}: gateDecision took ${r.ms} ms`).toBeLessThan(2000)
    expect(r.verdict).toEqual({ deny: true, kind: 'script-send' })
  }, KILL_MS + 15000)
})
