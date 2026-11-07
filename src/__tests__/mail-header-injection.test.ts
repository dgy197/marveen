import { describe, it, expect } from 'vitest'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
// @ts-expect-error -- plain .mjs hook script, no types
import * as gateNs from '../../scripts/email-send-gate.mjs'
import { parseForwardArgv, parseSendArgv } from '../graph-forward-validate.js'
import { OUTBOX_ENV } from '../graph-forward-comment-file.js'
import { makeCliRoot } from './graph-cli-root.js'

// Card 4407c5bb (N0, written RED first): header injection and raw MIME in the mail gates (spec A1-A15).
// The JS twin of scripts/__tests__/mail-header-injection.test.py, on the SAME vectors
// (scripts/hooks/mail-header-cases.json). Layers:
//   - headerInjectionReason (email-send-gate.mjs) on every case: verdict and field name;
//   - parity: the python header_injection_reason (email_extract.py) gives the same verdict on every case;
//   - the sub-agent hard gate (gateDecision) on the draft cases that name the `subagent` path;
//   - the Graph CLI argv parsers (parseSendArgv / parseForwardArgv), in-process;
//   - the real graph-mail CLI as a subprocess (stubbed fetch, fake credentials, stub authorizer): the refusal
//     comes BEFORE the authorizer is spawned and before any fetch (gate-enforce-at-executor).
// No network, no real credentials, no real mail tool.

const REPO = join(__dirname, '..', '..')
const HOOKS = join(REPO, 'scripts', 'hooks')

interface HeaderCase {
  label: string
  tool: string
  input: Record<string, unknown>
  expect: 'deny' | 'allow'
  paths: string[]
  field?: string
  gen?: { key?: string; repeat?: [string, number]; nest?: number; wide?: number }
}
interface CliCase {
  label: string
  verb: 'send' | 'forward'
  argv: string[]
  expect: 'refuse' | 'accept'
}
const DOC = JSON.parse(readFileSync(join(HOOKS, 'mail-header-cases.json'), 'utf-8')) as {
  cases: HeaderCase[]
  graph_cli: CliCase[]
}

function expand(c: HeaderCase): Record<string, unknown> {
  const inp = JSON.parse(JSON.stringify(c.input)) as Record<string, unknown>
  const g = c.gen
  if (g) {
    if (g.repeat && g.key) inp[g.key] = g.repeat[0].repeat(g.repeat[1])
    else if (g.nest) {
      let v: unknown = 'x'
      for (let i = 0; i < g.nest; i++) v = { a: v }
      inp.ctx = v
    } else if (g.wide) inp.items = Array.from({ length: g.wide }, () => 'x')
  }
  return inp
}
const norm = (s: string): string => s.replace(/[_-]/g, '').toLowerCase()
const ns = gateNs as Record<string, any>
const jsReason = (tool: string, input: unknown): string | null => {
  const fn = ns.headerInjectionReason
  expect(typeof fn, 'email-send-gate.mjs must export headerInjectionReason').toBe('function')
  return fn(tool, input) ?? null
}

// One python process for every case: stdin carries [tool, input] pairs, stdout the reasons. It never throws: a
// missing function, a broken import or a crashed process comes back as a string ('missing' or 'error: ...'), so the
// parity cases below fail one by one instead of the whole file failing at load.
function pythonReasons(calls: Array<[string, unknown]>): Array<string | null> | string {
  try {
    const out = execFileSync(
      'python3',
      [
        '-I',
        '-c',
        `
import json, sys
calls = json.load(sys.stdin)
sys.path.insert(0, ${JSON.stringify(HOOKS)})
import email_extract as m
fn = getattr(m, 'header_injection_reason', None)
if fn is None:
    print(json.dumps('missing'))
else:
    res = []
    for tool, inp in calls:
        try:
            res.append(fn(tool, inp) or None)
        except Exception as exc:
            res.append('CRASH ' + type(exc).__name__)
    print(json.dumps(res))
`,
      ],
      { encoding: 'utf-8', input: JSON.stringify(calls), maxBuffer: 64 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'] },
    )
    return JSON.parse(out.trim())
  } catch (err) {
    return `error: ${err instanceof Error ? err.message.slice(0, 300) : String(err)}`
  }
}

describe('headerInjectionReason (JS twin): verdict and field on the shared vectors', () => {
  it('is exported', () => {
    expect(typeof ns.headerInjectionReason).toBe('function')
  })
  for (const c of DOC.cases) {
    it(`${c.expect}: ${c.label}`, () => {
      const r = jsReason(c.tool, expand(c))
      if (c.expect === 'deny') {
        expect(typeof r === 'string' && r.length > 0, `returned ${JSON.stringify(r)}`).toBe(true)
        if (c.field) expect(norm(r as string), 'the reason names the field').toContain(norm(c.field))
      } else {
        expect(r, 'an allowed call has no reason').toBeNull()
      }
    })
  }
})

describe('python/JS parity on the shared vectors (A12)', () => {
  const py = pythonReasons(DOC.cases.map((c): [string, unknown] => [c.tool, expand(c)]))
  it('email_extract.header_injection_reason exists', () => {
    expect(py).not.toBe('missing')
    expect(Array.isArray(py), `python side: ${String(py)}`).toBe(true)
  })
  DOC.cases.forEach((c, i) => {
    it(`${c.label}`, () => {
      expect(Array.isArray(py), `python twin missing or broken: ${String(py)}`).toBe(true)
      const p = (py as Array<string | null>)[i]
      const j = jsReason(c.tool, expand(c))
      expect(typeof p === 'string' && !p.startsWith('CRASH'), `python: ${JSON.stringify(p)}`).toBe(c.expect === 'deny')
      expect(typeof j === 'string', `js: ${JSON.stringify(j)}`).toBe(c.expect === 'deny')
    })
  })
})

// Fix round 2, BE-B1: a field of N backslashes must not stall the literal-escape regex (it backtracked O(N^2): 80k took
// 14.8 s in Python, 160k 11.6 s in JS, against a 10 s hook timeout). Each call must return within 1 s in BOTH twins,
// with the same verdict.
describe('a run of backslashes returns fast and gives the same verdict in both twins (BE-B1)', () => {
  const BS = String.fromCharCode(92)
  const lengths = [100_000, 200_000]
  const fields: Array<[string, (v: string) => Record<string, unknown>]> = [
    ['subject (single-line field)', (v) => ({ to: ['ok@fireeng.hu'], subject: v, body: 'Szia' })],
    ['body (text-body field)', (v) => ({ to: ['ok@fireeng.hu'], subject: 'Ajanlat', body: v })],
  ]
  const tool = 'mcp__gmail__create_draft'
  // one python process, the clock inside it: [verdict-is-deny, milliseconds] per call
  function pythonTimed(inputs: unknown[]): Array<[boolean, number]> | string {
    try {
      const out = execFileSync(
        'python3',
        [
          '-I',
          '-c',
          `
import json, sys, time
inputs = json.load(sys.stdin)
sys.path.insert(0, ${JSON.stringify(HOOKS)})
import email_extract as m
res = []
for inp in inputs:
    t0 = time.monotonic()
    r = m.header_injection_reason(${JSON.stringify(tool)}, inp)
    res.append([bool(r), (time.monotonic() - t0) * 1000])
print(json.dumps(res))
`,
        ],
        { encoding: 'utf-8', input: JSON.stringify(inputs), maxBuffer: 64 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'], timeout: 120_000 },
      )
      return JSON.parse(out.trim())
    } catch (err) {
      return `error: ${err instanceof Error ? err.message.slice(0, 300) : String(err)}`
    }
  }
  const inputs: Array<[string, Record<string, unknown>]> = []
  for (const [fname, build] of fields) for (const n of lengths) inputs.push([`${fname}, ${n} backslashes`, build(BS.repeat(n))])
  const py = pythonTimed(inputs.map(([, i]) => i))
  inputs.forEach(([label, input], i) => {
    it(`${label}: under 1 s, same verdict`, () => {
      expect(Array.isArray(py), `python side: ${String(py)}`).toBe(true)
      const t0 = performance.now()
      const j = jsReason(tool, input)
      const jsMs = performance.now() - t0
      const [pyDeny, pyMs] = (py as Array<[boolean, number]>)[i]
      expect(jsMs, 'JS twin took too long').toBeLessThan(1000)
      expect(pyMs, 'Python twin took too long').toBeLessThan(1000)
      expect(pyDeny, 'python and JS verdicts differ').toBe(typeof j === 'string')
    })
  })
  it('two backslashes then n in a subject is still refused, in both twins', () => {
    const input = { to: ['ok@fireeng.hu'], subject: `x${BS}${BS}ny`, body: 'Szia' }
    expect(typeof jsReason(tool, input)).toBe('string')
    const p = pythonReasons([[tool, input]])
    expect(Array.isArray(p), `python side: ${String(p)}`).toBe(true)
    expect(typeof (p as Array<string | null>)[0]).toBe('string')
  })
})

describe('sub-agent hard gate (gateDecision): header injection in a draft is refused', () => {
  for (const c of DOC.cases.filter((x) => x.paths.includes('subagent'))) {
    it(`${c.expect}: ${c.label}`, () => {
      const v = ns.gateDecision(c.tool, expand(c), () => true)
      if (c.expect === 'deny') expect(v).toMatchObject({ deny: true, kind: 'header-injection' })
      else expect(v).toEqual({ deny: false })
    })
  }
})

describe('Graph CLI argv (A9): parseSendArgv / parseForwardArgv refuse a line break or an encoded word', () => {
  for (const c of DOC.graph_cli) {
    it(`${c.expect}: ${c.label}`, () => {
      const r = c.verb === 'send' ? parseSendArgv(c.argv) : parseForwardArgv(c.argv)
      expect(r.ok, r.ok ? 'accepted' : r.error).toBe(c.expect === 'accept')
    })
  }
})

// ---------------------------------------------------------------------------
// The real CLI as a subprocess: refusal before the authorizer and before any fetch
// ---------------------------------------------------------------------------

const TSX = join(REPO, 'node_modules', '.bin', 'tsx')
const BASE = realpathSync(mkdtempSync(join(tmpdir(), 'hdr-n0-')))
const ROOT = makeCliRoot(REPO, BASE) // a throwaway root whose authorizer is a LOGGING stub (stub-requests.jsonl)
const AUTH_LOG = join(ROOT, 'scripts', 'hooks', 'stub-requests.jsonl')
const CREDS = join(BASE, 'fake-mail-creds')
writeFileSync(
  CREDS,
  [
    'TENANT_ID=00000000-0000-4000-8000-000000000001',
    'CLIENT_ID=00000000-0000-4000-8000-000000000002',
    `CLIENT_SECRET=FAKE-hdr-client-secret-${'k3m7'.repeat(4)}`,
    'MAILBOX=hdr-test-box@example.invalid',
  ].join('\n'),
  { mode: 0o600 },
)
const FETCH_STUB = [
  "import { appendFileSync } from 'node:fs'",
  'globalThis.fetch = async (input) => {',
  '  appendFileSync(process.env.HDR_FETCH_LOG, String(input) + "\\n")',
  "  throw new Error('fetch stub: no call is expected')",
  '}',
  '',
].join('\n')
const STUB = join(BASE, 'fetch-stub.mjs')
writeFileSync(STUB, FETCH_STUB)
const OUTBOX = join(BASE, 'outbox')
let seq = 0

function runCli(args: string[]): { status: number | null; signal: NodeJS.Signals | null; stderr: string; fetches: string[] } {
  const logPath = join(BASE, `fetch-${++seq}.log`)
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    NODE_ENV: 'production',
    MARVEEN_MAIL_CREDS: CREDS,
    HDR_FETCH_LOG: logPath,
    NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ''} --import=${pathToFileURL(STUB).href}`.trim(),
  }
  if (!existsSync(OUTBOX)) {
    mkdirSync(OUTBOX, { mode: 0o700 })
    chmodSync(OUTBOX, 0o700)
  }
  env[OUTBOX_ENV] = OUTBOX
  const r = spawnSync(TSX, [join(ROOT, 'scripts', 'graph-mail.ts'), ...args], { cwd: ROOT, env, encoding: 'utf-8', timeout: 60_000 })
  const fetches = existsSync(logPath) ? readFileSync(logPath, 'utf-8').split('\n').filter(Boolean) : []
  return { status: r.status, signal: r.signal, stderr: r.stderr, fetches }
}

const LF = String.fromCharCode(10)
const CR = String.fromCharCode(13)
const LS = String.fromCharCode(0x2028)
const INJ = 'Bcc: x@evil.example'
const MSGID = 'AAMkAGFmZXN0MDEyMzQ1Njc4OQ=='

describe('graph-mail CLI as a subprocess (A9): refused before the authorizer and before any fetch', () => {
  const sends: Array<[string, string]> = [
    ['CRLF', `Hi${CR}${LF}${INJ}`],
    ['LF', `Hi${LF}${INJ}`],
    ['U+2028', `Hi${LS}${INJ}`],
    ['encoded word', '=?utf-8?B?SGkNCkJjYzogeEBldmlsLmV4YW1wbGU=?='],
  ]
  for (const [name, subject] of sends) {
    it(`send --subject with ${name}: exit 2, Nothing was sent, no fetch, no authorizer`, () => {
      const r = runCli(['send', '--to', 'ok@fireeng.hu', '--subject', subject, '--body', 'Szia'])
      expect(r.signal, 'the CLI hung and was killed').toBeNull()
      expect(r.status).toBe(2)
      expect(r.stderr).toContain('Nothing was sent')
      expect(r.fetches).toEqual([])
      expect(existsSync(AUTH_LOG), 'the authorizer was spawned').toBe(false)
    })
  }
  it('forward --orig-subject with LF: exit 2, Nothing was sent, no fetch, no authorizer', () => {
    const r = runCli(['forward', '--id', MSGID, '--to', 'a@fireeng.hu', '--comment', 'Szia', '--orig-subject', `Targy${LF}${INJ}`])
    expect(r.signal, 'the CLI hung and was killed').toBeNull()
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('Nothing was sent')
    expect(r.fetches).toEqual([])
    expect(existsSync(AUTH_LOG), 'the authorizer was spawned').toBe(false)
  })
})
