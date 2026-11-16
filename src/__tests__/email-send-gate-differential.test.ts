import { describe, it, expect, beforeAll } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'

// Card 1af04dde / 08c4ad47 (N1): the JS mail gate (scripts/email-send-gate.mjs) is being made linear. The decision it gives must
// not change by one bit: this test runs the OLD parser (the file at d884e317, read out of git with the sibling module it imports,
// at the same relative paths) and the NEW one (this checkout) on the same inputs and requires the same answer from every
// decision function: gateDecision (allow/deny + kind + reason), isSendInvocation, wrapperDepthHit, flattenSubstitutions,
// segmentsTokens, maskSubshellMarkers, maskProseLiterals and scriptRunSends. Green today (the new IS the old); it must stay
// green after the rewrite. Inputs: (a) the shared gate corpora under scripts/hooks, (b) every string literal of the existing
// email-send-gate*.test.ts files, (c) a seeded generator (<= 2 KB each, small enough for the OLD parser). Text only: the gate
// functions read the strings, nothing is executed.

const ROOT = join(__dirname, '..', '..')
const BASE = 'd884e317'
const HOOKS = join(ROOT, 'scripts', 'hooks')
const TS_FILES = ['email-send-gate.test.ts', 'email-send-gate-script.test.ts', 'email-send-gate-scope.test.ts']
const GENERATED = 3000
const SEED = 20261115

type Case = { src: string; text: string; lang?: string | null; cwd?: string }

// -- the old tree: git archive of the gate and its sibling module, extracted to a temp root ----------------------------
function extractOldTree(): string {
  const dir = mkdtempSync(join(tmpdir(), 'gate-old-'))
  const tarball = execFileSync('git', ['archive', '--format=tar', BASE, 'scripts/email-send-gate.mjs', 'scripts/recipient-ledger.mjs'],
    { cwd: ROOT, maxBuffer: 1 << 28 })
  execFileSync('tar', ['-x', '-C', dir], { input: tarball })
  return dir
}

// -- decision functions, called the same way on both trees -------------------------------------------------------------
function ser(v: unknown): string {
  return JSON.stringify(v, (_k, x) => {
    if (x instanceof Set) return { __set: [...x] }
    if (x instanceof Map) return { __map: [...x] }
    if (x instanceof RegExp) return { __re: String(x) }
    if (x === undefined) return '__undefined'
    if (typeof x === 'bigint') return String(x)
    return x
  })
}
function guarded(f: () => unknown): string {
  try { return ser(f()) } catch (e) { return `THREW ${(e as Error)?.name}: ${(e as Error)?.message}` }
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function decisions(g: any, c: Case, cwd: string): Record<string, string> {
  const dir = c.cwd ?? cwd
  const out: Record<string, string> = {
    gateDecision: guarded(() => g.gateDecision('Bash', { command: c.text }, () => true, dir)),
    isSendInvocation: guarded(() => g.isSendInvocation(c.text)),
    wrapperDepthHit: guarded(() => g.wrapperDepthHit(c.text)),
    flattenSubstitutions: guarded(() => g.flattenSubstitutions(c.text)),
    segmentsTokens: guarded(() => g.segmentsTokens(c.text)),
    maskSubshellMarkers: guarded(() => g.maskSubshellMarkers(c.text)),
    scriptRunSends: guarded(() => g.scriptRunSends(c.text, dir)),
  }
  if (c.lang !== undefined) out.maskProseLiterals = guarded(() => g.maskProseLiterals(c.text, c.lang))
  return out
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function diffs(oldG: any, newG: any, cases: Case[], cwd: string): string[] {
  const bad: string[] = []
  for (const c of cases) {
    const a = decisions(oldG, c, cwd)
    const b = decisions(newG, c, cwd)
    for (const k of Object.keys(a)) {
      if (k === 'segmentsTokens' && PARSE_ONLY.has(c.text)) continue // "[parse-change]": every decision still compares
      if (a[k] !== b[k]) bad.push(`${c.src} :: ${k} :: ${JSON.stringify(c.text.slice(0, 160))}\n  old ${a[k].slice(0, 200)}\n  new ${b[k].slice(0, 200)}`)
    }
  }
  return bad
}

// -- corpus (a): the shared JSON files ---------------------------------------------------------------------------------
function readJson(name: string): any { // eslint-disable-line @typescript-eslint/no-explicit-any
  return JSON.parse(readFileSync(join(HOOKS, name), 'utf-8'))
}
const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

// The send-invocation cases left out of the comparison as intended decision changes (filled by jsonCorpora).
const INTENDED_CHANGES: Case[] = []
const INTENDED_CHANGE_COUNT = 24 // card 508227e5: the stdin-exec denies (13); card 36478d30: +6 zsh clobber `>! target head` denies; card 9b8e0141: +5 NFKC python identifier denies; a new "[decision-change]" case must bump this
// "[parse-change]" (card 36478d30 r2): same verdict, but segmentsTokens also returns the bash reading of a bare `>!`.
// These stay in the comparison for every decision function; only their segmentsTokens key is skipped (see diffs).
const PARSE_ONLY = new Set<string>()
const PARSE_ONLY_COUNT = 6
// MAILAPICURL1116 (card 6618665d): the generated inputs whose only change is the intended tightening (see the generated test)
const MAIL_API_HOST = /graph\.microsoft\.(?:com|us)|microsoftgraph\.chinacloudapi\.cn|googleapis\.com|sendgrid\.com|mailgun\.net|postmarkapp\.com/i
const GENERATED_INTENDED_COUNT = 34

function jsonCorpora(scratch: string): Record<string, Case[]> {
  const fill = (s: string) => s.replace(/\{ROOT\}/g, scratch)
  const out: Record<string, Case[]> = {}
  const si = readJson('send-invocation-cases.json')
  // SENDGATESTDINEXEC1116 (card 508227e5): cases named "[decision-change]" pin an INTENDED decision change (an interpreter
  // whose -c/-e code executes stdin now reads its program from stdin), so they cannot equal the d884e317 parser. Their
  // verdicts are pinned per twin by send-invocation-conformance.test.ts; every other case (the card's unchanged allow and
  // here-doc cases too), and the generated and literal corpora, still compare. The count is pinned below.
  const changed = (c: { name?: string }) => (c.name ?? '').includes('[decision-change]')
  PARSE_ONLY.clear()
  for (const c of si.cases as Array<{ name?: string; cmd: string }>) if ((c.name ?? '').includes('[parse-change]')) PARSE_ONLY.add(c.cmd)
  INTENDED_CHANGES.splice(0, INTENDED_CHANGES.length,
    ...si.cases.filter(changed).map((c: { cmd: string }) => ({ src: 'send-invocation', text: c.cmd })))
  out['send-invocation-cases.json cases[].cmd'] = si.cases
    .filter((c: { name?: string }) => !changed(c))
    .map((c: { cmd: string }) => ({ src: 'send-invocation', text: c.cmd }))
  const gf = readJson('graph-forward-cases.json')
  for (const k of ['gate_commands', 'copy_gate', 'comment_file_gate_commands', 'comment_file_copy_gate']) {
    out[`graph-forward-cases.json ${k}[].cmd`] = gf[k].map((c: { cmd: string }) => ({ src: `graph-forward.${k}`, text: fill(c.cmd) }))
  }
  const gs = readJson('graph-forward-gs1-cases.json')
  out['graph-forward-gs1-cases.json gs1[].cmd + gr2[].cmd'] = [...gs.gs1, ...gs.gr2].map((c: { cmd: string }) => ({ src: 'graph-forward-gs1', text: c.cmd }))
  const gg = readJson('graph-mail-grammar-cases.json')
  out['graph-mail-grammar-cases.json cases[].cmd'] = gg.cases.map((c: { cmd: string }) => ({ src: 'graph-mail-grammar', text: c.cmd }))
  const mh = readJson('mail-header-cases.json')
  out['mail-header-cases.json graph_grammar[].cmd'] = mh.graph_grammar.map((c: { cmd: string }) => ({ src: 'mail-header.graph_grammar', text: c.cmd }))
  const pl = readJson('prose-literal-cases.json')
  out['prose-literal-cases.json cases[].input (as text, as command, with its lang)'] = pl.cases.flatMap(
    (c: { input: string; lang: string | null }) => [{ src: 'prose-literal', text: c.input, lang: c.lang }, { src: 'prose-literal-cmd', text: c.input }])
  // mail-api-send-cases.json: the body as a bare string, as a -c / -e code string, and as a script FILE the command runs
  // (written under `scratch/mailapi`, helpers next to it, so scriptRunSends reads it).
  const ma = readJson('mail-api-send-cases.json')
  const apiDir = join(scratch, 'mailapi')
  mkdirSync(apiDir, { recursive: true })
  const apiCases: Case[] = []
  for (const c of ma.cases as Array<{ file: string; body: string; helpers?: Record<string, string> }>) {
    writeFileSync(join(apiDir, c.file), c.body)
    for (const [h, body] of Object.entries(c.helpers ?? {})) writeFileSync(join(apiDir, h), body)
    const py = c.file.endsWith('.py')
    apiCases.push({ src: 'mail-api.body', text: c.body })
    apiCases.push({ src: 'mail-api.code-string', text: `${py ? 'python3 -c' : 'node -e'} ${q(c.body)}` })
    apiCases.push({ src: 'mail-api.script-file', text: `${py ? 'python3' : 'node'} ${c.file}`, cwd: apiDir })
  }
  out['mail-api-send-cases.json cases[].body (bare, -c/-e, script file)'] = apiCases
  return out
}

// -- corpus (b): every string literal of the existing gate test files, read with the TypeScript parser ------------------
function tsLiterals(file: string): string[] {
  const text = readFileSync(join(ROOT, 'src', '__tests__', file), 'utf-8')
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true)
  const found: string[] = []
  const visit = (n: ts.Node) => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) found.push(n.text)
    else if (ts.isTemplateExpression(n)) { found.push(n.head.text); for (const s of n.templateSpans) found.push(s.literal.text) }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return found
}
function testLiteralCorpus(): Case[] {
  const seen = new Set<string>()
  const cases: Case[] = []
  for (const f of TS_FILES) {
    for (const s of tsLiterals(f)) {
      if (s.length < 3 || s.length > 3000 || seen.has(s)) continue
      seen.add(s)
      cases.push({ src: f, text: s })
    }
  }
  return cases
}

// -- corpus (c): the seeded generator ----------------------------------------------------------------------------------
function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const TOKENS = [
  '(', ')', '((', '))', '$((', '$(', '`', "'", '"', '\\', '\\\n', '<<EOF\n', 'EOF\n', "<<'EOF'\n", '<<-EOF\n', '<<"EOF"\n',
  'bash -c ', 'sh -c ', "sh -c '", 'bash -lc "', 'case x in ', 'a) ', ';; ', 'esac', '# ', '#', '\n', ';', '&&', '||', '|', '&',
  ' ', '  ', '\t', 'echo ', 'a', 'foo=bar ', 'env -S ', 'env ', 'sudo ', 'time ', 'nohup ', 'xargs ', 'eval ', 'exec ',
  'python3 -c ', 'node -e ', 'python3 ', 'node ', '{', '}', '[[', ']]', '<(', '>(', '<', '>', '&>', '2>&1', "$'", '$"', '${', '${x:-',
  'sendmail', 'sendmail -t ', 'mail -s x a@fireeng.hu', 'curl -s -X POST ', 'https://graph.microsoft.com/v1.0/me/sendMail',
  'https://gmail.googleapis.com/gmail/v1/users/me/messages/send', 'npx tsx scripts/graph-mail.ts send --to a@fireeng.hu ',
  'scripts/graph-mail.ts forward --id X ', '--subject ', '--body ', '--to ', 'a@fireeng.hu', 'scripts/support-mail/send.py ',
  '$F message post --to neo --content-stdin ', 'http://localhost:3420/api/messages ', 'smtplib', 'sendMail', 'x.py', 'rm -rf x',
  'git commit -m ', 'cat <<', '<<<', 'if x; then ', 'fi', 'for i in 1; do ', 'done', 'function f { ', 'f() { ', 'é', '—',
  // R1-E2: the legacy `$[` brackets and the heredoc marker forms (a marker that gives back characters, `\`, a newline opener)
  '$[', '[', ']', '<<EOFX\n', 'EOFX\n', 'EO\n', '<<\\EOF\n', '<<\n', '<<-\tEOF\n', '\tEOF\n',
]
function generate(count: number, seed: number): Case[] {
  const rnd = mulberry32(seed)
  const pick = <T,>(xs: T[]): T => xs[Math.floor(rnd() * xs.length)]
  const cases: Case[] = []
  for (let i = 0; i < count; i++) {
    const long = rnd() < 0.08
    const n = 1 + Math.floor(rnd() * (long ? 220 : 36))
    let s = ''
    for (let j = 0; j < n; j++) s += pick(TOKENS) + pick(['', '', ' ', '\n'])
    cases.push({ src: `generated#${i}`, text: s.slice(0, 2000) })
  }
  return cases
}

// -- the test ---------------------------------------------------------------------------------------------------------
describe('email-send-gate: the new parser decides exactly like the old one (d884e317)', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let oldG: any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let newG: any
  let scratch = ''
  let corpora: Record<string, Case[]> = {}
  let literals: Case[] = []
  let generated: Case[] = []

  beforeAll(async () => {
    const oldRoot = extractOldTree()
    scratch = mkdtempSync(join(tmpdir(), 'gate-diff-'))
    oldG = await import(pathToFileURL(join(oldRoot, 'scripts', 'email-send-gate.mjs')).href)
    newG = await import(pathToFileURL(join(ROOT, 'scripts', 'email-send-gate.mjs')).href)
    // both twins get the same agent list, whatever agents/ and .env hold on this machine (as send-invocation-conformance does)
    const known = readJson('send-invocation-cases.json').known_agents
    oldG.setKnownAgentsOverride(known)
    newG.setKnownAgentsOverride(known)
    corpora = jsonCorpora(scratch)
    literals = testLiteralCorpus()
    generated = generate(GENERATED, SEED)
  }, 120000)

  it('the old tree really is the old file (a copy of the base commit, not this checkout)', () => {
    expect(oldG).not.toBe(newG)
    expect(typeof oldG.gateDecision).toBe('function')
    expect(typeof newG.gateDecision).toBe('function')
    const oldSrc = execFileSync('git', ['show', `${BASE}:scripts/email-send-gate.mjs`], { cwd: ROOT, maxBuffer: 1 << 28 }).toString()
    expect(oldSrc).toContain('export function gateDecision')
  })

  it('the comparison can fail (control): a verdict that differs by one field is reported', () => {
    const flipped = { ...newG, gateDecision: (...a: unknown[]) => ({ ...newG.gateDecision(...a), kind: 'tampered' }) }
    const one: Case[] = [{ src: 'control', text: 'sendmail -t < /tmp/x' }]
    expect(diffs(oldG, flipped, one, scratch).length).toBeGreaterThan(0)
    expect(diffs(oldG, newG, one, scratch).length).toBe(0)
  })

  it('the shared corpora are non-trivial in both directions (allow and deny)', () => {
    const all = Object.values(corpora).flat()
    expect(all.length).toBeGreaterThan(2000)
    let deny = 0
    let allow = 0
    for (const c of all) {
      const v = oldG.gateDecision('Bash', { command: c.text }, () => true, c.cwd ?? scratch)
      if (v.deny) deny++; else allow++
    }
    expect(deny).toBeGreaterThan(100)
    expect(allow).toBeGreaterThan(100)
  })

  it('the cases left out as intended decision changes: exactly the pinned count, and each one really differs', () => {
    expect(INTENDED_CHANGES.length).toBe(INTENDED_CHANGE_COUNT)
    for (const c of INTENDED_CHANGES) expect(diffs(oldG, newG, [c], scratch).length).toBeGreaterThan(0)
  })

  it('the "[parse-change]" cases: exactly the pinned count, and each one really differs in segmentsTokens', () => {
    expect(PARSE_ONLY.size).toBe(PARSE_ONLY_COUNT)
    for (const text of PARSE_ONLY) {
      const c: Case = { src: 'send-invocation', text }
      expect(decisions(newG, c, scratch).segmentsTokens).not.toBe(decisions(oldG, c, scratch).segmentsTokens)
    }
  })

  it('shared JSON corpora under scripts/hooks: every decision equal', () => {
    const all: string[] = []
    for (const [name, cases] of Object.entries(corpora)) {
      const bad = diffs(oldG, newG, cases, scratch)
      if (bad.length) all.push(`${name}: ${bad.length} differ, first:\n${bad.slice(0, 3).join('\n')}`)
    }
    expect(all).toEqual([])
  }, 300000)

  it('string literals of email-send-gate*.test.ts: every decision equal', () => {
    expect(literals.length).toBeGreaterThan(200)
    const bad = diffs(oldG, newG, literals, scratch)
    expect(bad.length, bad.slice(0, 3).join('\n')).toBe(0)
  }, 300000)

  it(`${GENERATED} generated inputs (seed ${SEED}, <= 2 KB): every decision equal`, () => {
    expect(generated.length).toBe(GENERATED)
    // MAILAPICURL1116 (card 6618665d): a generated input that names a real mail-API host may now be refused (the curl
    // target rule, or the parse-failure fallback on the raw text). Such an input is left out only when the change is a
    // pure tightening: gateDecision allow -> deny and isSendInvocation false -> true, every other decision equal. The
    // count is pinned, so a new difference of any kind still fails here.
    const intended = generated.filter((c) => {
      if (!MAIL_API_HOST.test(c.text)) return false
      const a = decisions(oldG, c, scratch)
      const b = decisions(newG, c, scratch)
      const changedKeys = Object.keys(a).filter((k) => a[k] !== b[k])
      if (changedKeys.length === 0) return false
      return changedKeys.every((k) =>
        (k === 'gateDecision' && JSON.parse(a[k]).deny === false && JSON.parse(b[k]).deny === true) ||
        (k === 'isSendInvocation' && a[k] === 'false' && b[k] === 'true'))
    })
    expect(intended.length).toBe(GENERATED_INTENDED_COUNT)
    const rest = generated.filter((c) => !intended.includes(c))
    const bad = diffs(oldG, newG, rest, scratch)
    expect(bad.length, bad.slice(0, 3).join('\n')).toBe(0)
  }, 300000)

  it('the generated inputs reach both verdicts of gateDecision (not an all-allow run)', () => {
    let deny = 0
    for (const c of generated) if (oldG.gateDecision('Bash', { command: c.text }, () => true, scratch).deny) deny++
    expect(deny).toBeGreaterThan(50)
    expect(deny).toBeLessThan(GENERATED - 50)
  }, 300000)
})
