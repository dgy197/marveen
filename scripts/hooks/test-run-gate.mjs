// PreToolUse hook (Bash): the test-run gate (card d6d2d686).
//
// Why: on 2026-10-24 a full vitest run inside a /Volumes worktree executed a test cleanup that built a
// path from an empty variable (`rmSync(join('', '..'))`) and deleted the parent of the working directory.
// scripts/safe-vitest.sh runs vitest in a write-restricted sandbox and refuses /Volumes itself; this gate
// makes it the ONLY way a JS test run can start, and stops every test runner (JS and Python) whose
// effective cwd is under /Volumes.
//
// Rules (spec.md of the card):
//   R1 a JS test runner is denied: vitest, jest, mocha, `node --test`, npm|pnpm|yarn|bun test / t / run test*,
//      npx | pnpm exec | pnpm dlx | yarn vitest ..., */node_modules/.bin/vitest -- through any wrapper
//      (env, bash -c, sh -c, eval, command, exec, time, nice, timeout, gtimeout, run-sandboxed.sh,
//      sandbox-exec, perl -e 'exec @ARGV', script, xargs, find -exec, subshell, substitution, heredoc /
//      here-string fed shell, a function or alias the text itself defines). ssh is not unwrapped (remote).
//      Also (review R1): npm|pnpm it / cit / sit / install-test ..., node --run test*, bun <runner file>,
//      env -S '<cmd>', code on the command line (node -e|-p, python -c, osascript -e, perl -e) that holds a
//      runner word, and a shell reading its program from a pipe / file when the text holds a runner word.
//      fe439f0e: node -e|-p, python -c and osascript -e count only when the code starts a process or calls a
//      runner in process (a runner word as data -- a file name, a JSON key, a message -- is no runner);
//      perl -e keeps the word rule.
//      A plain variable as the command word with a python test shape (`"$PY" -m pytest`, `${PY} a.test.py`)
//      is a Python runner (Brainy N1b D2). fe439f0e: a parameter path as the command word (`$N`, `${N}`,
//      `$N/literal`) is judged by its own words (lint modules and tools, a wrapper such as `$SB env A=1 $PY ...`,
//      a definition of N in the text), not by a runner word elsewhere in the text; any other computed command
//      word stays "unknown". fe439f0e (R3, review B2): a runner word anywhere after the first `<<` of the text
//      switches both relaxations off and the decision is the strict one of the first version.
//   R2 except safe-vitest.sh: the one under the live root (derived from this file's place, like
//      egress-gate.mjs REPO_ROOT), or a copy whose safe-vitest.sh AND sibling safe-vitest.sb are
//      byte-identical (sha256) to the live ones. Unreadable -> deny.
//   R3 any test run (R1, R2, Python: pytest, python -m pytest|unittest, python <x>.test.py | *_test.py |
//      test_*.py) is denied when the effective cwd is under /Volumes (compared case-insensitively): the hook
//      cwd followed through the cd / pushd steps of the command, symlinks resolved. A cd inside a subshell,
//      a pipeline element, a background job, a substitution or `bash -c` does not move the outer cwd; an
//      assigned HOME / CDPATH makes ~, $HOME, a bare cd and a relative cd unresolvable; a missing or
//      relative hook cwd is unresolvable too. The same for --root / --dir / --prefix / -C /
//      --cwd / --rootdir pointing there. A cwd that cannot be resolved (variable, missing path) next to
//      a runner denies. A Python runner is otherwise allowed (Brainy decision D2).
//   R4 fail-closed inside its own class only: when the parser throws (or the text is unparseable), the
//      raw text decides -- a runner word (RUNNER_WORD_RE) denies, anything else is allowed. (fe439f0e: the
//      parse fallback and the stdin-shell rule are unchanged; only the "unknown" command word was narrowed.)
//
// Quoted argument text is not a runner (`echo "npm test"`, `git commit -m "vitest"`); the body of
// `bash -c '...'`, `eval '...'` and of a heredoc / here-string fed to a shell IS parsed.
// Stated residual (Brainy): a test run wrapped into a shell script (`bash run-tests.sh`) is not read.
// Stated residual: the hash is checked when the command is judged, not when it runs (TOCTOU).
//
// Test seams are FUNCTION PARAMETERS of gateDecision (opts.liveRoot, opts.volumesRoot, opts.parser),
// never environment variables: an env override would be a way to loosen the gate from outside.
//
// Parser reuse (scripts/hooks/bash-egress-parser.mjs, scripts/self-pace-gate.mjs, scripts/shell-line-join.mjs):
// joinShellLines, liftSubstitutions, maskInertLiterals, functionDefs, subshellParens, shellWords, commandIndex.
// New here: the command splitter over the masked text (the parser's spans() is not exported), the
// shell -c / xargs / find -exec / package-manager peeling, and the runner classification.

import { readFileSync, realpathSync, writeSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve, basename, isAbsolute } from 'node:path'
import { homedir } from 'node:os'
import { shellWords, commandIndex, liftSubstitutions, functionDefs, subshellParens } from './bash-egress-parser.mjs'
import { aliasFree, maskInertLiterals } from '../self-pace-gate.mjs'
import { joinShellLines } from '../shell-line-join.mjs'

// Derive the live root from this script's location (scripts/hooks/test-run-gate.mjs).
const LIVE_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const DEFAULT_VOLUMES_ROOT = '/Volumes'
const MAX_DEPTH = 8
const MAX_COMMAND_LENGTH = 200000

// The runner words of the R4 fallback (raw text, no parsing). Not global: no lastIndex state.
// The gaps between words are bounded ({0,500}): an unbounded `[^\n;&|]*` made a 200k-char run of
// "node node node ..." quadratic (measured 5-8 s, review N1).
const JS_RUNNER_PARTS = [
  '\\b(?:vitest|jest|mocha)\\b',
  '\\bnode\\b[^\\n;&|]{0,500}\\s--test\\b',
  '\\bnode\\b[^\\n;&|]{0,500}\\s--run[=\\s]+(?:test|t|tst)\\b',
  '\\b(?:npm|pnpm|yarn|bun)\\b[^\\n;&|]{0,500}?\\b(?:test|t|tst)\\b',
  '\\b(?:npm|pnpm)\\s+(?:-\\S+\\s+)*(?:it|cit|sit)\\b',
]
const PY_RUNNER_PARTS = [
  '\\b(?:pytest|unittest)\\b',
  '\\.test\\.py\\b',
  '_test\\.py\\b',
  '\\btest_[\\w.-]*\\.py\\b',
]
const JS_RUNNER_RE = new RegExp(JS_RUNNER_PARTS.join('|'))
const PY_RUNNER_RE = new RegExp(PY_RUNNER_PARTS.join('|'))
export const RUNNER_WORD_RE = new RegExp([...JS_RUNNER_PARTS, ...PY_RUNNER_PARTS].join('|'))

const MSG_JS = 'Teszt-kapu: JS tesztfuttató csak a scripts/safe-vitest.sh-n keresztül indítható (write-korlátozott sandbox). ' +
  'Futtasd egy belső lemezes worktree gyökeréből: bash scripts/safe-vitest.sh <tesztfájl>. (card d6d2d686)'
const MSG_VOLUMES = 'Teszt-kapu: /Volumes alatti munkakönyvtárban tesztfuttatás nem indulhat (a 10-24-i adatvesztés miatt). ' +
  'Dolgozz belső lemezes klónban vagy worktree-ben (pl. ~/marveen-wt). (card d6d2d686)'
const MSG_CWD = 'Teszt-kapu: a tesztfuttató munkakönyvtára nem feloldható (változó, nem létező vagy ismeretlen cd/pushd/popd cél), ' +
  'ezért nem zárható ki a /Volumes. Adj abszolút, létező munkakönyvtárat. (card d6d2d686)'
const MSG_SAFE = 'Teszt-kapu: a safe-vitest.sh másolata nem egyezik az élővel (safe-vitest.sh és safe-vitest.sb sha256), ' +
  'vagy nem olvasható. Csak az élő scripts/safe-vitest.sh vagy bájtra azonos másolata futhat. (card d6d2d686)'
const MSG_UNKNOWN = 'Teszt-kapu: a parancsszó futásidőben számolódik, és a szöveg tesztfuttató szót tartalmaz; nem ellenőrizhető. ' +
  'Írd ki a parancsot szó szerint. (card d6d2d686)'
const MSG_STDIN = 'Teszt-kapu: egy shell a programját stdin-ről olvassa, és a szöveg tesztfuttató szót tartalmaz; nem ellenőrizhető. ' +
  'Írd ki a parancsot szó szerint, vagy futtasd a scripts/safe-vitest.sh-t. (card d6d2d686)'
const MSG_PARSE ='Teszt-kapu: a parancs nem elemezhető, és tesztfuttató szót tartalmaz (fail-closed). (card d6d2d686)'

const ALLOW = Object.freeze({ deny: false })
const deny = (reason) => ({ deny: true, reason })

// ---------------------------------------------------------------- small helpers

const SHELL_NAME = /^(?:bash|sh|zsh|dash|ksh|ash|mksh)$/
const PY_NAME = /^(?:python|python\d+(?:\.\d+)*|pypy\d*)$/
const PYTEST_NAME = /^py\.?test(?:-?\d+(?:\.\d+)*)?$/
const NODE_NAME = /^(?:node|nodejs|tsx|ts-node)$/
const JS_BINS = new Set(['vitest', 'jest', 'mocha', '_mocha', 'jest-cli'])
const TEST_VERB = /^(?:t|tst|test(?:[:-].*)?)$/
// npm | pnpm: install, then run the test script (`npm it` = install-test, `cit` = install-ci-test, `sit` = clean-install-test).
const INSTALL_TEST_VERB = /^(?:it|cit|sit|install-test|install-ci-test|clean-install-test)$/
const NODE_EVAL_OPT = /^(?:-e|-p|-pe|-ep|--eval|--print)$/
const LAUNCHERS = new Set(['npx', 'pnpx', 'bunx'])
const PM_NAMES = new Set(['npm', 'pnpm', 'yarn', 'bun'])
const SIMPLE_WRAPPERS = new Set(['caffeinate', 'arch', 'ionice', 'unbuffer', 'doas', 'corepack'])
const PY_RUNNER_LAUNCHERS = new Set(['uv', 'poetry', 'pipenv', 'hatch', 'pdm', 'rye'])
const PM_VALUE_OPTS = new Set(['--prefix', '-C', '--dir', '--cwd', '--workspace', '-w', '--filter', '-F', '--registry',
  '--userconfig', '--loglevel', '--cache', '--reporter', '--config', '-p', '--package'])
const NODE_VALUE_OPTS = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader', '--env-file',
  '--input-type', '-C', '--conditions', '--title', '--stack-size'])
const XARGS_VALUE_OPTS = new Set(['-a', '-d', '-E', '-I', '-J', '-L', '-n', '-P', '-R', '-S', '-s', '--arg-file',
  '--delimiter', '--eof', '--max-args', '--max-procs', '--max-lines', '--max-chars'])
const SANDBOX_EXEC_VALUE_OPTS = new Set(['-f', '-p', '-n', '-D'])
const TIMEOUT_VALUE_OPTS = new Set(['-s', '--signal', '-k', '--kill-after'])
// fe439f0e: a parameter path: `$N`, `${N}`, `$N/literal`, `${N}/literal` (no further expansion in the path).
const PARAM_PATH = /^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})(?:\/([^$`*?[{]*))?$/
const LINT_MODS = new Set(['ruff', 'mypy', 'black', 'flake8', 'isort', 'pyright', 'pylint', 'pyflakes', 'pycodestyle',
  'json.tool', 'py_compile', 'compileall', 'pip'])
const LINT_BINS = new Set(['ruff', 'mypy', 'black', 'flake8', 'isort', 'pyright', 'pylint'])
const PY_FLAGS = 'BIEsSuOqvbdxPRit3'
const PY_PLAIN_OPT = new RegExp(`^-[${PY_FLAGS}]+$`)
const PY_M_OPT = new RegExp(`^-([${PY_FLAGS}]*)m([\\s\\S]*)$`)
const PY_C_OPT = new RegExp(`^-([${PY_FLAGS}]*)c([\\s\\S]*)$`)
const PY_VERSION_OPT = /^(?:-V+|--version|-h|--help)$/
// A variable defined as one of these is no python, whatever its name says.
const NON_PY_INTERP = /(?<![A-Za-z0-9_.-])(?:bash|sh|zsh|dash|ksh|ash|mksh|node|nodejs|tsx|ts-node|perl|osascript|env|eval)(?![A-Za-z0-9_])/
const DIR_OPTS = new Set(['--root', '--dir', '--prefix', '--cwd', '--rootdir', '-C'])
const DIR_OPT_EQ = /^(--root|--dir|--prefix|--cwd|--rootdir)=([\s\S]*)$/
const REDIR_OP = /^(?:\d+|&)?(?:<<<|<<-?|<>|>>|>\||>&?|<&?|&>>?)/

const baseName = (w) => basename(String(w))
// `vitest@1.2` / `jest@latest`: the package spec of an npx-style call, without the version.
const stripVersion = (w) => (String(w).startsWith('@') ? String(w) : String(w).replace(/@[^/]*$/, ''))
const isJsBin = (w) => JS_BINS.has(stripVersion(baseName(w)))
const shq = (w) => `'${String(w).replace(/'/g, "'\\''")}'`

function blankRanges(text, ranges) {
  let out = text
  for (const [s, e] of ranges) out = out.slice(0, s) + out.slice(s, e).replace(/[^\n]/g, ' ') + out.slice(e)
  return out
}

// Command separators over the masked text (the parser's own spans() is not exported). A lone `&` ends a
// command, the `&` of a redirection does not; a backslash-escaped separator is a literal character.
// Each span is [start, end, pipeBefore, pipeAfter, background]: a pipeline element and a background job run
// in their own process (the `&` of `|&` belongs to the pipe).
function spans(masked) {
  const out = []; let start = 0; let prev = ''
  const re = /&&|\|\||;|(?<!>)\||\n|(?<![<>])&(?!>)/g; let m
  while ((m = re.exec(masked))) {
    let bs = 0
    while (m.index - bs > 0 && masked[m.index - bs - 1] === '\\') bs++
    if (bs % 2 === 1 && m[0] !== '\n') { re.lastIndex = m.index + 1; continue }
    if (m[0] === '&' && prev === '|' && m.index === start) { start = m.index + 1; continue }
    out.push([start, m.index, prev === '|', m[0] === '|', m[0] === '&']); start = m.index + m[0].length; prev = m[0]
  }
  out.push([start, masked.length, prev === '|', false, false])
  return out
}

// Redirections out of a word list: `2>&1`, `>out`, `<<EOF` go; a bare operator takes the next word with it.
function stripRedirections(words) {
  const out = []
  for (let k = 0; k < words.length; k++) {
    const m = REDIR_OP.exec(words[k])
    if (!m) { out.push(words[k]); continue }
    if (m[0] === words[k] && !/&$/.test(words[k]) && k + 1 < words.length) k++
  }
  return out
}

// A path word as the shell would hand it over, or null where it is only known at run time.
// homeTainted: the command text assigns HOME, so ~ and $HOME are no longer the home of this process (B8).
function expandPath(word, homeTainted = false) {
  if (typeof word !== 'string' || word === '') return null
  let s = word
  if (s === '~' || s.startsWith('~/')) {
    if (homeTainted) return null
    s = homedir() + s.slice(1)
  } else if (s.startsWith('~')) return null
  if (!homeTainted) s = s.replace(/^\$\{HOME\}|^\$HOME(?![A-Za-z0-9_])/, homedir())
  if (/[$`*?[{]/.test(s)) return null
  return s
}

// The text itself assigns HOME / CDPATH (`HOME=x`, `export HOME=x`, `CDPATH+=x`): from there on ~, $HOME,
// a bare cd and (CDPATH) a relative cd cannot be resolved without running the text (B8).
const ASSIGNS_HOME = /(?:^|[^A-Za-z0-9_])HOME\+?=/
const ASSIGNS_CDPATH = /(?:^|[^A-Za-z0-9_])CDPATH\+?=/

// A command list that runs in its own process (a subshell, a pipeline element, a substitution, bash -c):
// a cd inside it does not move the cwd of what follows.
const scope = (steps, last = false) => ({ type: 'scope', steps, last })

// ---------------------------------------------------------------- parser: text -> ordered steps
//
// Steps, in execution order:
//   { type: 'cd', kind: 'cd'|'pushd'|'popd', target }        a directory change
//   { type: 'run', kind: 'js'|'safe'|'py', script?, args }   a test run
//   { type: 'unknown', word }                               a command word computed at run time
// opts.parser(command) replaces parseCommand in tests; it must return that array or throw.

function newContext(raw) {
  return { raw, funcs: new Map(), aliases: new Map(), active: new Set() }
}

export function parseCommand(command) {
  return parseSteps(String(command ?? ''), newContext(String(command ?? '')), 0)
}

function parseSteps(text, ctx, depth) {
  if (depth > MAX_DEPTH) throw new Error('nesting-too-deep')
  const norm = joinShellLines(text)
  const lifted = liftSubstitutions(norm)
  const { inners, innerAts, herestrings, heredocs, bodies } = lifted
  const stripped = lifted.stripped
  let orig = stripped
  let masked = maskInertLiterals(orig)
  if (masked === null || masked.length !== orig.length) throw new Error('unparseable')

  // Shell functions: cut out of the text, judged per call (an uncalled function runs nothing).
  const defs = functionDefs(masked)
  for (const d of defs) ctx.funcs.set(d.name, [...(ctx.funcs.get(d.name) ?? []), norm.slice(d.bodyStart, d.bodyEnd)])
  if (defs.length) {
    const ranges = defs.map((d) => [d.start, d.end])
    orig = blankRanges(orig, ranges); masked = blankRanges(masked, ranges)
  }
  const parens = subshellParens(masked)
  const parenKinds = parens.map((k) => masked[k]) // '(' opens a subshell, ')' closes it
  if (parens.length) {
    const ranges = parens.map((k) => [k, k + 1])
    orig = blankRanges(orig, ranges); masked = blankRanges(masked, ranges)
  }
  const inDef = (at) => defs.some((d) => at >= d.start && at < d.end)
  // Heredoc bodies are data for the command that owns them: they are not words of the span.
  const wordSource = bodies.length ? blankRanges(orig, bodies) : orig

  const steps = []
  let pi = 0 // parens are in ascending order: a moving index, not a filter per span
  let ii = 0
  const innerOrder = inners.map((_, n) => n).sort((x, y) => innerAts[x] - innerAts[y])
  for (const [a, b, pipeBefore, pipeAfter, background] of spans(masked)) {
    let opens = 0; let closes = 0
    while (pi < parens.length && parens[pi] < b) { if (parenKinds[pi] === '(') opens++; else closes++; pi++ }
    const own = []
    // Substitutions run (in a subshell) before the command they sit in; a moving index over them, in
    // text order, keeps this linear (a filter per span was quadratic: 39000 spans x 39000 substitutions).
    while (ii < innerOrder.length && innerAts[innerOrder[ii]] < a) ii++
    for (; ii < innerOrder.length && innerAts[innerOrder[ii]] < b; ii++) {
      const n = innerOrder[ii]; const inner = inners[n]
      if (inDef(innerAts[n])) continue
      if (/^\(.*\)$/s.test(inner)) { // $(( ... )) is arithmetic: only the substitutions inside it run
        for (const t of liftSubstitutions(inner.slice(1, -1)).inners) own.push(scope(parseSteps(t, ctx, depth + 1)))
        continue
      }
      own.push(scope(parseSteps(inner, ctx, depth + 1)))
    }
    const words = shellWords(wordSource.slice(a, b))
    if (words.length) {
      const extra = {
        heredocs: heredocs.filter((h) => h.opStart >= a && h.opStart < b && !inDef(h.opStart))
          .map((h) => stripped.slice(h.bodyStart, h.bodyEnd)),
        herestring: herestrings.some((p) => p >= a && p < b),
      }
      analyzeWords(words, extra, ctx, depth, own)
    }
    for (let n = 0; n < opens; n++) steps.push({ type: 'enter' })
    if (pipeBefore || pipeAfter || background) steps.push(scope(own, pipeBefore && !pipeAfter && !background))
    else steps.push(...own)
    for (let n = 0; n < closes; n++) steps.push({ type: 'exit' })
  }
  return steps
}

// Options of a launcher / package manager up to its first positional word: the rest is the command.
// `-c <string>` (npm exec -c) carries a shell command of its own.
function peelLauncherOptions(args, steps, ctx, depth) {
  let k = 0
  while (k < args.length) {
    const w = args[k]
    if (w === '--') { k++; continue }
    if (!(w.startsWith('-') && w.length > 1)) break
    if (w === '-c' || w === '--call') { if (args[k + 1] !== undefined) steps.push(scope(parseSteps(args[k + 1], ctx, depth + 1))); k += 2; continue }
    k += PM_VALUE_OPTS.has(w) ? 2 : 1
  }
  return args.slice(k)
}

// `bash [options] -c BODY [name args...]` / `bash [options] SCRIPT [args...]`.
function shellInvocation(args) {
  let sawC = false
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (w === '--' || w === '-') return sawC && k + 1 < args.length ? { body: args[k + 1] } : (k + 1 < args.length ? { script: args[k + 1] } : {})
    if (!w.startsWith('-') && !w.startsWith('+')) return sawC ? { body: w } : { script: w }
    if (/^[-+][A-Za-z]+$/.test(w) && w.includes('c')) sawC = true
    if (w === '-o' || w === '+o' || w === '-O' || w === '+O' || w === '--rcfile' || w === '--init-file') k++
  }
  return {}
}

function analyzeWords(rawWords, extra, ctx, depth, steps) {
  if (depth > MAX_DEPTH) throw new Error('nesting-too-deep')
  const words = stripRedirections(rawWords)
  const i = commandIndex(words)
  // B5: `env -S 'cmd args'` / `env --split-string=...` is a command line of its own; commandIndex skips it
  // as an option value, so it is read here, before the (possibly empty) command word is looked at.
  for (let k = words.findIndex((p) => baseName(p) === 'env') + 1; k > 0 && k < i; k++) {
    const w = words[k]
    let value
    if (/^-[A-Za-z]*S$/.test(w) || w === '--split-string') { value = words[k + 1]; k++ }
    else if (/^-S[\s\S]+$/.test(w)) value = w.slice(2)
    else if (w.startsWith('--split-string=')) value = w.slice('--split-string='.length)
    if (value !== undefined) steps.push(scope(parseSteps(value, ctx, depth + 1)))
  }
  if (i >= words.length) return
  const prefix = words.slice(0, i)
  const cmd = words[i]
  const args = words.slice(i + 1)
  const name = baseName(cmd)

  // `command -v vitest` / `command -V` looks a command up, it does not run it.
  const ci = prefix.findIndex((p) => baseName(p) === 'command')
  if (ci !== -1 && prefix.slice(ci + 1).some((p) => /^-[A-Za-z]*[vV]/.test(p))) return

  // A word computed at run time ($X, $(...), a glob or brace pattern) may be anything.
  if (/[$`*?[{]/.test(cmd) && !/^(?:\[|\[\[|\{|\})$/.test(cmd)) {
    // fe439f0e: a parameter path (`$N`, `${N}`, `$N/literal`) is judged by its own words (D2 is part of it);
    // every other computed word stays unknown.
    const pp = PARAM_PATH.exec(cmd)
    if (pp) { computedParamPath(cmd, pp, args, ctx, depth, steps); return }
    steps.push({ type: 'unknown', word: cmd })
    return
  }

  if (name === 'alias') {
    for (const a of args) {
      const eq = a.indexOf('=')
      if (eq > 0 && !a.startsWith('-')) ctx.aliases.set(a.slice(0, eq), a.slice(eq + 1))
    }
    return
  }
  if (ctx.aliases.has(name) && !ctx.active.has(`a:${name}`)) {
    ctx.active.add(`a:${name}`)
    try { steps.push(...parseSteps(`${ctx.aliases.get(name)} ${args.map(shq).join(' ')}`, ctx, depth + 1)) } finally { ctx.active.delete(`a:${name}`) }
    return
  }
  if (ctx.funcs.has(name) && !ctx.active.has(`f:${name}`)) {
    ctx.active.add(`f:${name}`)
    try { for (const body of ctx.funcs.get(name)) steps.push(...parseSteps(body, ctx, depth + 1)) } finally { ctx.active.delete(`f:${name}`) }
    return
  }

  if (name === 'cd' || name === 'pushd' || name === 'popd' || name === 'chdir') {
    let k = 0
    while (k < args.length && args[k].startsWith('-') && args[k] !== '-' && args[k] !== '--') k++
    if (args[k] === '--') k++
    steps.push({ type: 'cd', kind: name === 'chdir' ? 'cd' : name, target: args[k] })
    return
  }

  if (name === 'eval') { steps.push(...parseSteps(args.join(' '), ctx, depth + 1)); return }

  if (SHELL_NAME.test(name)) {
    const inv = shellInvocation(args)
    if (inv.body !== undefined) { steps.push(scope(parseSteps(inv.body, ctx, depth + 1))); return }
    if (inv.script !== undefined && baseName(inv.script) === 'safe-vitest.sh' && !extra.herestring) {
      steps.push({ type: 'run', kind: 'safe', script: inv.script, args: args.filter((w) => w !== inv.script) })
      return
    }
    // A shell reading its program from stdin: the heredoc / here-string body is that program.
    if (inv.script === undefined || args.includes('-s') || extra.herestring) {
      for (const body of extra.heredocs) steps.push(scope(parseSteps(body, ctx, depth + 1)))
      if (extra.herestring && args.length) steps.push(scope(parseSteps(args[args.length - 1], ctx, depth + 1)))
      // B3: no heredoc / here-string of its own -- the program comes from a pipe or a file redirect
      // (`echo 'npx vitest' | bash`): the text of the producer is not read, the raw text decides.
      if (!extra.heredocs.length && !extra.herestring) steps.push({ type: 'stdin-shell' })
    }
    return
  }
  if (name === 'safe-vitest.sh') { steps.push({ type: 'run', kind: 'safe', script: cmd, args }); return }

  if (name === 'xargs') {
    let k = 0
    while (k < args.length && args[k].startsWith('-') && args[k] !== '--') k += XARGS_VALUE_OPTS.has(args[k]) ? 2 : 1
    if (args[k] === '--') k++
    analyzeWords(args.slice(k), { heredocs: [], herestring: false }, ctx, depth + 1, steps)
    return
  }
  if (name === 'find') {
    for (let k = 0; k < args.length; k++) {
      if (!/^-(?:exec|execdir|ok|okdir)$/.test(args[k])) continue
      let e = k + 1
      while (e < args.length && args[e] !== ';' && args[e] !== '+') e++
      analyzeWords(args.slice(k + 1, e), { heredocs: [], herestring: false }, ctx, depth + 1, steps)
      k = e
    }
    return
  }
  if (SIMPLE_WRAPPERS.has(name)) {
    let k = 0
    while (k < args.length && args[k].startsWith('-')) k++
    analyzeWords(args.slice(k), { heredocs: [], herestring: false }, ctx, depth + 1, steps)
    return
  }
  // B4: code on the command line of an interpreter that can start a process.
  if (name === 'osascript') {
    for (let k = 0; k < args.length; k++) if (args[k] === '-e') embeddedCode(args[++k], steps, 'osascript', strictRaw(ctx))
    return
  }
  if (name === 'perl') {
    const { code } = perlParts(args)
    if (/\b(?:exec|system|qx|popen|open)\b|`/.test(code)) embeddedCode(code, steps)
  }
  // D1: sandbox-style wrappers run the rest of the line; judge it like a bare command. ssh is NOT here (remote).
  const wrapped = wrappedCommand(name, args)
  if (wrapped !== null) {
    analyzeWords(wrapped, { heredocs: [], herestring: false }, ctx, depth + 1, steps)
    return
  }
  if (PY_RUNNER_LAUNCHERS.has(name)) {
    const rest = peelLauncherOptions(args, steps, ctx, depth)
    if (rest[0] === 'run') analyzeWords(peelLauncherOptions(rest.slice(1), steps, ctx, depth), { heredocs: [], herestring: false }, ctx, depth + 1, steps)
    return
  }

  // ---- runners
  if (isJsBin(cmd)) { steps.push({ type: 'run', kind: 'js', args }); return }
  if (PYTEST_NAME.test(name)) { steps.push({ type: 'run', kind: 'py', args }); return }
  if (PY_NAME.test(name)) { pythonRun(args, steps, strictRaw(ctx)); return }
  if (NODE_NAME.test(name)) { nodeRun(args, steps, strictRaw(ctx)); return }
  if (LAUNCHERS.has(name)) {
    analyzeWords(peelLauncherOptions(args, steps, ctx, depth), { heredocs: [], herestring: false }, ctx, depth + 1, steps)
    return
  }
  if (PM_NAMES.has(name)) packageManagerRun(name, args, steps, ctx, depth)
}

// The words a D1 wrapper hands to the command it runs, or null when `name` is not such a wrapper.
// A wrapper with no command after its options yields [] (nothing runs).
//   run-sandboxed.sh <cmd...>                       (any path: basename match)
//   sandbox-exec [-f file | -p profile | -n name | -D k=v] <cmd...>
//   perl -e '<code with exec / system>' <cmd...>    (argv after the code; without exec / system, nothing runs)
//   script [-aeFkqr] [-t time] <file> [<cmd...>]    (macOS form)
//   gtimeout [opts] <duration> <cmd...>             (GNU timeout, like timeout in commandIndex)
function wrappedCommand(name, args) {
  if (name === 'run-sandboxed.sh') return args
  if (name === 'sandbox-exec') {
    let k = 0
    while (k < args.length && args[k].startsWith('-') && args[k] !== '--') k += SANDBOX_EXEC_VALUE_OPTS.has(args[k]) ? 2 : 1
    if (args[k] === '--') k++
    return args.slice(k)
  }
  if (name === 'perl') {
    const { code, rest } = perlParts(args)
    return /\b(?:exec|system)\b/.test(code) ? rest : []
  }
  if (name === 'script') {
    let k = 0
    while (k < args.length && args[k].startsWith('-') && args[k] !== '--') k += args[k] === '-t' ? 2 : 1
    if (args[k] === '--') k++
    return args.slice(k + 1) // args[k] is the typescript file
  }
  if (name === 'gtimeout') {
    let k = 0
    while (k < args.length && args[k].startsWith('-') && args[k] !== '--' && args[k].length > 1) k += TIMEOUT_VALUE_OPTS.has(args[k]) ? 2 : 1
    if (args[k] === '--') k++
    return args.slice(k + 1) // args[k] is the duration
  }
  return null
}

// `perl [-I dir] -e CODE [args...]`: the code, and the words after the options (what `exec @ARGV` would run).
function perlParts(args) {
  let k = 0
  let code = ''
  while (k < args.length) {
    const w = args[k]
    if (w === '--') { k++; break }
    if (!w.startsWith('-') || w === '-') break
    if (/^-[A-Za-z]*[eE]$/.test(w)) { code += `${args[k + 1] ?? ''}\n`; k += 2; continue }
    k += w === '-I' ? 2 : 1
  }
  return { code, rest: args.slice(k) }
}

// B4: code string of an interpreter's command line (node -e, python -c, osascript -e, perl -e). A JS runner
// word in it is a JS runner; a Python runner word (pytest.main, unittest.main) is a Python runner, so the
// /Volumes cwd rule applies to it. The code is not parsed any further (a computed name stays a residual).
//
// fe439f0e (R2, review B1/B3/B4): for node -e/-p, python -c and osascript -e (kind 'node' | 'python' | 'osascript')
// the word rule runs over the code with its DATA shapes blanked out -- an allowlist, not a list of runner calls:
// a data file name (vitest-pkg-I.json, pytest.out, vitest.config.ts), node_modules/<runner>/package.json, an ES
// import specifier (from 'vitest'), unittest.mock, pytest.__version__ / __file__, and a plain `import a, pytest`
// statement. Any runner word left over (pytest.main, require('jest').run(), 'npx vitest' in any call) keeps the
// code a runner. Code that starts a process (PROC) keeps the plain word rule. perl and any other kind keep it too.
const RUNNER_NAMES = '(?:vitest|jest|mocha|pytest|py\\.test|unittest)'
const DATA_SHAPES = [
  new RegExp(`[\\w./-]*\\b${RUNNER_NAMES}(?:[-_.][\\w.-]*)?\\.(?:json|txt|log|out|ini|cfg|toml|md|xml|html|csv|yaml|yml|stdout|stderr)\\b`, 'g'),
  new RegExp(`[\\w./-]*\\b${RUNNER_NAMES}\\.config\\.[cm]?[jt]s\\b`, 'g'),
  /node_modules\/(?:vitest|jest|jest-cli|mocha)\/package\.json/g,
  /\bfrom\s+\\?(['"])(?:vitest|@jest\/globals|mocha)\\?\1/g, // a shell-escaped quote (\") too
  /\bunittest\.mock\b/g,
  /\b(?:pytest|unittest)\.(?:__version__|__file__|version_tuple)\b/g,
  /\bfind_spec\(\s*(['"])(?:pytest|unittest)\1\s*\)/g,
  /^[ \t]*import[ \t]+(?:[\w.]+[ \t]*,[ \t]*)*(?:pytest|unittest)(?:[ \t]*,[ \t]*[\w.]+)*[ \t]*(?=;|$)/gm,
  /;[ \t]*import[ \t]+(?:[\w.]+[ \t]*,[ \t]*)*(?:pytest|unittest)(?:[ \t]*,[ \t]*[\w.]+)*[ \t]*(?=;|$)/gm,
]
// A quoted test file path is data too, unless the code can run a file in process (exec, runpy, import_module ...).
const TEST_FILE_LITERAL = /(['"])[\w./-]*(?:\btest_[\w.-]*\.py|[\w.-]*[._]test\.py)\1/g
const RUNS_FILE_PY = /\bexec(?:file)?\s*\(|\bcompile\s*\(|runpy|run_path|run_module|import_module|__import__|\bimp\.|\bload_module\b|exec_module/
const maskDataShapes = (code) => {
  const t = DATA_SHAPES.reduce((x, re) => x.replace(re, ' '), code)
  return RUNS_FILE_PY.test(code) ? t : t.replace(TEST_FILE_LITERAL, ' ')
}
const PROC_JS = /child_process|\b(?:execSync|execFileSync|spawnSync)\b|\b(?:exec|execFile|spawn|fork)\s*\(|\bexeca\b|\bBun\.spawn|\bDeno\.(?:Command|run)\b|`/
const PROC_PY = /\bsubprocess\b|\bos\.(?:system|popen|exec|spawn|posix_spawn)\w*|\bPopen\b|\bpty\.|\bcommands\.|\b(?:popen|execv|execl|spawnv|spawnl|posix_spawn)\w*\s*\(/
const PROC_OSA = /\bdo\s+(?:shell\s+)?script\b/i
const PROC_ANY = /\bsystem\s*\(/
const INPROC_JS = /\bstartVitest\b|\bcreateVitest\b|\bvitest\/(?:node|cli|dist)|\brunCLI\b|\bjest-cli\b|@jest\/core|\bjest\.run\b|\bnew\s+Mocha\b|\bmocha\.run\b|\bmocha\/(?:bin|lib)|node:test|\b(?:require\s*\(|import\s*\(?)\s*['"]test['"]/
const INPROC_PY_API = /main\s*\(|\bimport\s+(?:console_)?main\b|\bmain\s+as\b|Runner|TestProgram|TestLoader|discover|runpy|run_module|run_path|\bexec\s*\(|\bexecfile\b|import_module|__import__|getattr\s*\(|\beval\s*\(/

// fe439f0e: a test command line inside code text (npx vitest, vitest run, node_modules/.bin/jest, npm test, node --test,
// -m pytest, pytest -q): the code builds a runner, whether or not it starts a process itself.
const RUN_LINE_RE = /\b(?:npx|pnpx|bunx|yarn|pnpm\s+(?:exec|dlx))\s+(?:vitest|jest|mocha)\b|\b(?:vitest|jest|mocha)\s+(?:run|watch|--)|node_modules\/\.bin\/(?:vitest|jest|_?mocha)\b|node_modules\/(?:vitest|jest|jest-cli|mocha)\/\S*\.[cm]?js\b|\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|t)\b|\bnode\b[^\n;&|]{0,200}\s--test\b|-m\s*(?:pytest|unittest)\b|\bpy\.?test\s+(?:-|\S+\.py\b|tests?\b)/
function embeddedCode(code, steps, kind = 'perl', strict = false) {
  if (typeof code !== 'string' || code === '') return
  const js = { type: 'run', kind: 'js', args: [] }
  const py = { type: 'run', kind: 'py', args: [] }
  const wordRule = () => { if (JS_RUNNER_RE.test(code)) steps.push(js); else if (PY_RUNNER_RE.test(code)) steps.push(py) }
  if (strict || (kind !== 'node' && kind !== 'python' && kind !== 'osascript')) { wordRule(); return }
  const procRe = kind === 'node' ? PROC_JS : kind === 'python' ? PROC_PY : PROC_OSA
  if (PROC_ANY.test(code) || procRe.test(code)) { wordRule(); return }
  const rest = maskDataShapes(code)
  if (JS_RUNNER_RE.test(rest)) steps.push(js)
  else if (PY_RUNNER_RE.test(rest)) steps.push(py)
}

// ---- fe439f0e: a command word that is a parameter path ($N, ${N}, $N/literal)
//
// The old rule: any computed word + a runner word anywhere in the text = 'unknown' (denied). Now the word is
// judged by its own words, in this order: V where the text defines N, A the python shape of the arguments,
// L a lint tool, C a wrapper (`$SB env A=1 $PY ...`), O the step's own words. Only V and O produce 'unknown'.

// One shell segment from `from`: up to the next unquoted ; & | or newline outside parentheses, max 500 chars.
function defSegment(raw, from) {
  const end = Math.min(raw.length, from + 500)
  let q = ''; let paren = 0
  for (let k = from; k < end; k++) {
    const c = raw[k]
    if (c === '\\' && q !== "'") { k++; continue }
    if (q) { if (c === q) q = ''; continue }
    if (c === '"' || c === "'" || c === '`') q = c
    else if (c === '(') paren++
    else if (c === ')') { if (paren > 0) paren-- }
    else if (paren === 0 && (c === ';' || c === '&' || c === '|' || c === '\n')) return raw.slice(from, k)
  }
  return raw.slice(from, end)
}

// Every place the text defines a variable, indexed once per decision:
// N= / N+= / N[i]= (also after export, local, declare...), for|select N in, printf -v N, read|mapfile|readarray|getopts N.
// `whole`: the value comes from elsewhere (read, mapfile), so any runner word in the text may be it.
function varDefs(ctx) {
  if (ctx.varDefs) return ctx.varDefs
  const map = new Map(); const out = { map, overflow: false }
  ctx.varDefs = out
  const raw = ctx.raw
  const add = (name, seg, whole = false) => { if (!map.has(name)) map.set(name, []); map.get(name).push({ seg, whole }) }
  let n = 0
  const scan = (re, onMatch) => {
    let m
    while (!out.overflow && (m = re.exec(raw))) {
      if (++n > 20000) { out.overflow = true; return }
      onMatch(m)
    }
  }
  scan(/(?<![A-Za-z0-9_-])([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]\n]{0,100}\])?\+?=/g, (m) => add(m[1], defSegment(raw, m.index)))
  scan(/(?<![A-Za-z0-9_])(?:for|select)\s+([A-Za-z_][A-Za-z0-9_]*)\s+in(?![A-Za-z0-9_])/g, (m) => add(m[1], defSegment(raw, m.index)))
  scan(/(?<![A-Za-z0-9_])printf\s+-v\s+([A-Za-z_][A-Za-z0-9_]*)/g, (m) => add(m[1], defSegment(raw, m.index)))
  scan(/(?<![A-Za-z0-9_.-])(?:read|mapfile|readarray|getopts)(?![A-Za-z0-9_])/g, (m) => {
    const seg = defSegment(raw, m.index)
    for (const w of seg.split(/\s+/)) if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(w)) add(w, seg, true)
  })
  return out
}

// V: N is defined with a runner word (directly, or through the variables its definition mentions).
function varHoldsRunner(ctx, name, seen = new Set()) {
  const defs = varDefs(ctx)
  if (defs.overflow || seen.size > 50) return true
  if (seen.has(name)) return false
  seen.add(name)
  for (const { seg, whole } of defs.map.get(name) ?? []) {
    if (whole) { ctx.rawRunner ??= RUNNER_WORD_RE.test(ctx.raw); if (ctx.rawRunner) return true }
    else if (RUNNER_WORD_RE.test(seg)) return true
    for (const r of seg.matchAll(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))/g)) {
      if (varHoldsRunner(ctx, r[1] ?? r[2], seen)) return true
    }
  }
  return false
}

// The python-shaped argument list: [python options] then -m MOD | -c CODE | - | x.py, or options only.
// null = not python-shaped (the first word is something else, or an option python does not have).
function pyShape(args) {
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (PY_PLAIN_OPT.test(w)) continue
    if (w === '-W' || w === '-X' || w === '-Q') { k++; continue }
    if (/^-[WXQ]./.test(w)) continue
    if (PY_VERSION_OPT.test(w)) return { kind: 'opts' }
    let m = PY_M_OPT.exec(w)
    if (m) return { kind: 'm', mod: m[2] || args[k + 1] || '' }
    m = PY_C_OPT.exec(w)
    if (m) return { kind: 'c' }
    if (w === '-') return { kind: 'stdin' }
    if (!w.startsWith('-') && w.endsWith('.py')) return { kind: 'script' }
    return null
  }
  return { kind: 'opts' }
}

// The text writes a script that runs tests (`cat > $S/run.sh <<EOF ... vitest run ... EOF; $S/run.sh`): a heredoc
// body that holds a runner as code (RUN_LINE_RE, a runner API) or, read as a shell program, a test run (or a computed
// word next to a runner word). Computed once per decision over the top-level heredocs; a body that does not parse
// counts as a runner (it holds a runner word).
const flatSteps = (steps, out = []) => { for (const s of steps) { if (s.type === 'scope') flatSteps(s.steps, out); else out.push(s) } return out }
function heredocWritesRunner(ctx, depth) {
  if (ctx.heredocRunner !== undefined) return ctx.heredocRunner
  ctx.heredocRunner = false
  let lifted
  try { lifted = liftSubstitutions(joinShellLines(ctx.raw)) } catch { ctx.heredocRunner = RUNNER_WORD_RE.test(ctx.raw); return ctx.heredocRunner }
  const bodies = lifted.heredocs.map((h) => lifted.stripped.slice(h.bodyStart, h.bodyEnd))
  // R2 (review B2): a heredoc nested in `bash -c '...'`, eval or $(...) is not a top-level heredoc. Every `<<WORD`
  // of the raw text is read too: its body runs to a line that is WORD (a closing quote may follow) or to the end.
  const marker = /(?<!<)<<(?!<)-?[ \t]*(['"]?)([A-Za-z_][\w-]*)\1/g
  let m; let count = 0
  while ((m = marker.exec(ctx.raw)) && count++ < 500) {
    const start = ctx.raw.indexOf('\n', m.index)
    if (start === -1) break
    const close = new RegExp(`\\n[ \\t]*${m[2]}[ \\t'"\\\\)]*(?:\\n|$)`, 'g')
    close.lastIndex = start
    const end = close.exec(ctx.raw)
    bodies.push(ctx.raw.slice(start + 1, end ? end.index : ctx.raw.length))
  }
  if (count > 500) { ctx.heredocRunner = RUNNER_WORD_RE.test(ctx.raw); return ctx.heredocRunner }
  for (const body of bodies) {
    if (!RUNNER_WORD_RE.test(body)) continue
    // A runner written in code (a python unittest / pytest driver, a JS runner API call, a test command line).
    const bare = body.replace(/unittest\.mock/g, '')
    if (RUN_LINE_RE.test(body) || INPROC_JS.test(body) || (PY_RUNNER_RE.test(bare) && INPROC_PY_API.test(bare))) { ctx.heredocRunner = true; break }
    let runs
    try {
      runs = flatSteps(parseSteps(body, newContext(body), depth + 1))
        .some((s) => s.type === 'run' || s.type === 'unknown' || s.type === 'stdin-shell')
    } catch { runs = true }
    if (runs) { ctx.heredocRunner = true; break }
  }
  return ctx.heredocRunner
}

// fe439f0e (R3, review B2): a runner word after the first `<<` (any heredoc or here-string) of the whole text
// (ctx.raw also covers nested bash -c / eval) puts the decision back on the strict rule: no parameter-path
// judging, no data-shape allowlist for embedded code.
function strictRaw(ctx) {
  if (ctx.strict === undefined) { const i = ctx.raw.indexOf('<<'); ctx.strict = i !== -1 && RUNNER_WORD_RE.test(ctx.raw.slice(i + 2)) }
  return ctx.strict
}

function computedParamPath(cmd, pp, args, ctx, depth, steps) {
  const name = pp[1] ?? pp[2]
  const path = pp[3] // undefined: a bare `$N`
  const bare = path === undefined
  const unknown = () => steps.push({ type: 'unknown', word: cmd })
  if (strictRaw(ctx)) {
    if (bare) { const py = []; pythonRun(args, py, true); if (py.length) { steps.push(...py); return } }
    unknown()
    return
  }
  if (varHoldsRunner(ctx, name) || heredocWritesRunner(ctx, depth)) { unknown(); return }
  const shape = pyShape(args)
  if (shape) {
    const mod = shape.kind === 'm' ? shape.mod : ''
    if (shape.kind === 'm' && (LINT_MODS.has(mod) || LINT_MODS.has(mod.split('.')[0]))) return
    if (/py|python/i.test(bare ? name : baseName(path))) {
      // A name is no proof: `PY=bash; $PY -c '...'` is a shell, so a definition as another interpreter stays unknown.
      if (shape.kind === 'c' && bare && (varDefs(ctx).map.get(name) ?? []).some((d) => NON_PY_INTERP.test(d.seg))) { unknown(); return }
      pythonRun(args, steps)
      return
    }
    if (shape.kind !== 'c') { // not py-ish, `-c` stays open (it may be a shell's -c)
      pythonRun(args, steps)
      if (RUNNER_WORD_RE.test([cmd, ...args].join(' '))) unknown()
      return
    }
  }
  if (!bare && LINT_BINS.has(baseName(path))) return
  if (bare && args.length && !args[0].startsWith('-') && !/[$`*?[{]/.test(args[0])) {
    analyzeWords(args, { heredocs: [], herestring: false }, ctx, depth + 1, steps)
    return
  }
  if (RUNNER_WORD_RE.test([cmd, ...args].join(' '))) unknown()
}

// A JS file that is a test runner: `vitest.mjs`, `node_modules/vitest/...`, `.bin/jest`.
const isJsRunnerFile = (w) => isJsBin(String(w).replace(/\.(?:m?js|cjs)$/, '')) || /node_modules\/(?:vitest|jest|jest-cli|mocha)\//.test(w)

function nodeRun(args, steps, strict = false) {
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (w.startsWith('-')) {
      if (w === '--test' || w.startsWith('--test-')) { steps.push({ type: 'run', kind: 'js', args }); return }
      // B2: node --run <script> / --run=<script> runs the package.json script, like `npm run <script>`.
      if (w === '--run' || w.startsWith('--run=')) {
        const script = w === '--run' ? args[k + 1] : w.slice('--run='.length)
        if (script !== undefined && (TEST_VERB.test(script) || isJsBin(script))) steps.push({ type: 'run', kind: 'js', args })
        return
      }
      const ev = /^(--eval|--print)=([\s\S]*)$/.exec(w)
      if (ev) { embeddedCode(ev[2], steps, 'node', strict); return }
      if (NODE_EVAL_OPT.test(w)) { embeddedCode(args[k + 1], steps, 'node', strict); return }
      if (NODE_VALUE_OPTS.has(w)) k++
      continue
    }
    if (isJsRunnerFile(w)) steps.push({ type: 'run', kind: 'js', args })
    return
  }
}

function pythonRun(args, steps, strict = false) {
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (/^-[A-Za-z]*c$/.test(w)) { embeddedCode(args[k + 1], steps, 'python', strict); return } // B4: python -c CODE / -Ic CODE
    if (/^-c./.test(w)) { embeddedCode(w.slice(2), steps, 'python', strict); return }
    let mod
    if (/^-[A-Za-z]*m$/.test(w)) mod = args[k + 1]
    else if (/^-m./.test(w)) mod = w.slice(2)
    if (mod !== undefined || /^-[A-Za-z]*m$/.test(w)) {
      if (mod !== undefined && /^(?:pytest|py\.test|unittest)(?:\.|$)/.test(mod)) steps.push({ type: 'run', kind: 'py', args })
      return
    }
    if (w.startsWith('-')) { if (w === '-W' || w === '-X' || w === '-Q') k++; continue }
    if (/(?:\.test\.py|_test\.py)$/.test(baseName(w)) || /^test_.*\.py$/.test(baseName(w))) steps.push({ type: 'run', kind: 'py', args })
    return
  }
}

function packageManagerRun(pm, args, steps, ctx, depth) {
  const pos = []
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (w === '--') continue
    if (w.startsWith('-') && w.length > 1) {
      if (w === '-c' || w === '--call') { if (args[k + 1] !== undefined) steps.push(scope(parseSteps(args[k + 1], ctx, depth + 1))); k++; continue }
      if (PM_VALUE_OPTS.has(w)) k++
      continue
    }
    pos.push({ w, k })
  }
  for (let j = 0; j < pos.length; j++) {
    const p = pos[j].w
    if (p === 'exec' || p === 'dlx' || p === 'x') {
      const rest = peelLauncherOptions(args.slice(pos[j].k + 1), steps, ctx, depth)
      analyzeWords(rest, { heredocs: [], herestring: false }, ctx, depth + 1, steps)
      return
    }
    if (p === 'run' || p === 'run-script') {
      const q = pos[j + 1]?.w
      if (q !== undefined && (TEST_VERB.test(q) || isJsBin(q) || isJsRunnerFile(q))) steps.push({ type: 'run', kind: 'js', args })
      return
    }
    if (p === 'workspace') { j++; continue }
    if (p === 'workspaces' || p === 'foreach' || p === 'recursive') continue
    // B1: npm | pnpm `it` / `cit` / `sit` / `install-test` ... install, then run the test script.
    // B4: `bun <file>` runs the file like node does.
    if (TEST_VERB.test(p) || isJsBin(p) || ((pm === 'npm' || pm === 'pnpm') && INSTALL_TEST_VERB.test(p)) ||
        (pm === 'bun' && isJsRunnerFile(p))) steps.push({ type: 'run', kind: 'js', args })
    return
  }
}

// ---------------------------------------------------------------- decision

// realpath(3) (the .native form) returns the on-disk spelling on a case-insensitive volume; the JS
// implementation keeps the case it was given (B7).
function realOrNull(p) {
  try { return realpathSync.native(p) } catch { return null }
}
// Compared case-insensitively: /volumes and /VOLUMES are the same directory on APFS / HFS+ (B7).
function isUnder(p, root) {
  if (!root) return false
  const r = (root.length > 1 && root.endsWith('/') ? root.slice(0, -1) : root).toLowerCase()
  const q = p.toLowerCase()
  return q === r || q.startsWith(`${r}/`)
}
// The textual path AND its realpath are both judged: a symlink into the volume, or a path written under
// it that resolves elsewhere, is stopped either way.
function underVolumes(p, volumesRoot) {
  const roots = [volumesRoot]
  const rr = realOrNull(volumesRoot)
  if (rr) roots.push(rr)
  let free
  try { free = aliasFree(p) } catch { return true } // named by number: it may be on the volume
  // MACALIAS1225: /System/Volumes/Data/..., /.nofollow/... are second names of the same path
  const cands = [p, free]
  const real = realOrNull(free)
  if (real) cands.push(aliasFree(real))
  return cands.some((c) => roots.some((r) => isUnder(c, r)))
}

const sha256File = (path) => createHash('sha256').update(readFileSync(path)).digest('hex')

function safeVitestMatchesLive(script, cwd, liveRoot, homeTainted) {
  const wanted = expandPath(script, homeTainted)
  if (wanted === null) return false
  try {
    const abs = resolve(cwd, wanted)
    const shReal = realpathSync(abs)
    // safe-vitest.sh reads the profile from `cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P`.
    const dirReal = realpathSync(dirname(abs))
    const liveSh = join(liveRoot, 'scripts', 'safe-vitest.sh')
    const liveSb = join(liveRoot, 'scripts', 'safe-vitest.sb')
    return sha256File(shReal) === sha256File(liveSh) && sha256File(join(dirReal, 'safe-vitest.sb')) === sha256File(liveSb)
  } catch {
    return false
  }
}

function fallbackDecision(raw, why) {
  return RUNNER_WORD_RE.test(raw) ? deny(`${MSG_PARSE} [${String(why).slice(0, 120)}]`) : ALLOW
}

// opts: { liveRoot, volumesRoot, parser } -- test seams, function parameters only.
export function gateDecision(command, cwd, opts = {}) {
  const raw = String(command ?? '')
  if (!raw.trim()) return ALLOW
  if (raw.length > MAX_COMMAND_LENGTH) return fallbackDecision(raw, 'command too long')
  const liveRoot = opts.liveRoot ?? LIVE_ROOT
  const volumesRoot = opts.volumesRoot ?? DEFAULT_VOLUMES_ROOT
  const parser = opts.parser ?? parseCommand
  let steps
  try {
    steps = parser(raw)
    if (!Array.isArray(steps)) throw new Error('parser returned no step list')
  } catch (e) {
    return fallbackDecision(raw, e?.message)
  }
  try {
    // A missing or relative hook cwd is unknown: a Python / safe-vitest runner is then denied (unresolvable),
    // a command without a runner is not affected (an absolute cd in the text gives it a cwd of its own).
    return evaluate(steps, raw, typeof cwd === 'string' && isAbsolute(cwd) ? cwd : null, liveRoot, volumesRoot)
  } catch (e) {
    return fallbackDecision(raw, e?.message)
  }
}

function evaluate(steps, raw, startCwd, liveRoot, volumesRoot) {
  const st = {
    cur: startCwd, // null = not resolvable
    stack: [], // cwds saved by '(' and restored by ')'
    raw, liveRoot, volumesRoot,
    homeTainted: ASSIGNS_HOME.test(raw),
    cdpathTainted: ASSIGNS_CDPATH.test(raw),
  }
  return evalSteps(steps, st) ?? ALLOW
}

// The raw-text rule of R4 for one decision, computed once (a 150k-char text with 30000 `bash` words
// scanned the whole text per step: 5 s).
function rawHasRunner(st) {
  st.rawRunner ??= RUNNER_WORD_RE.test(st.raw)
  return st.rawRunner
}

// The decision for the steps in order, or null when nothing in them is denied. st.cur follows the cd steps.
function evalSteps(steps, st) {
  const { raw, liveRoot, volumesRoot } = st
  for (const step of steps) {
    if (step.type === 'scope') { // B6: its own process: what a cd does inside stays inside
      const saved = st.cur
      const verdict = evalSteps(step.steps, st)
      if (verdict) return verdict
      // The last element of a pipeline runs in the current shell in zsh and in a subshell in bash: unknown.
      st.cur = step.last && st.cur !== saved ? null : saved
      continue
    }
    if (step.type === 'enter') { st.stack.push(st.cur); continue }
    if (step.type === 'exit') { if (st.stack.length) st.cur = st.stack.pop(); continue }
    if (step.type === 'cd') {
      if (step.kind === 'popd' || (step.kind === 'pushd' && step.target === undefined) || step.target === '-') { st.cur = null; continue }
      let target = step.target === undefined ? (st.homeTainted ? null : homedir()) : expandPath(step.target, st.homeTainted)
      // B8: with an assigned CDPATH a relative target (not ./ or ../) may be found elsewhere.
      if (target !== null && st.cdpathTainted && !isAbsolute(target) && !/^\.\.?(?:\/|$)/.test(target)) target = null
      st.cur = target === null ? null : (isAbsolute(target) ? resolve(target) : (st.cur === null ? null : resolve(st.cur, target)))
      continue
    }
    if (step.type === 'unknown') {
      if (rawHasRunner(st)) return deny(MSG_UNKNOWN)
      continue
    }
    if (step.type === 'stdin-shell') { // B3
      if (rawHasRunner(st)) return deny(MSG_STDIN)
      continue
    }
    if (step.type !== 'run') continue
    if (step.kind === 'js') return deny(MSG_JS)
    // From here on: safe-vitest.sh or a Python runner. Both must not start under /Volumes.
    const cur = st.cur
    if (cur === null || realOrNull(cur) === null) return deny(MSG_CWD)
    if (underVolumes(cur, volumesRoot)) return deny(MSG_VOLUMES)
    for (let k = 0; k < step.args.length; k++) {
      const w = step.args[k]
      let val
      if (DIR_OPTS.has(w)) val = step.args[k + 1]
      else {
        const m = DIR_OPT_EQ.exec(w)
        if (m) val = m[2]
        else if (/^-C./.test(w)) val = w.slice(2)
        else continue
      }
      if (val === undefined) continue
      const p = expandPath(val, st.homeTainted)
      if (p === null) return deny(MSG_CWD)
      if (underVolumes(resolve(cur, p), volumesRoot)) return deny(MSG_VOLUMES)
    }
    if (step.kind === 'safe' && !safeVitestMatchesLive(step.script, cur, liveRoot, st.homeTainted)) return deny(MSG_SAFE)
  }
  return null
}

// ---------------------------------------------------------------- hook entry (stdin JSON -> exit 0 / 2)

function isInvokedDirectly() {
  try {
    const self = realpathSync(fileURLToPath(import.meta.url))
    const entry = process.argv[1] ? realpathSync(process.argv[1]) : ''
    return self === entry
  } catch {
    return false
  }
}

if (isInvokedDirectly()) {
  // HOOKVERDICT1202: the main branch ran. The launcher lets an exit 0 through only with this mark. Loaded here, not
  // statically: a missing helper leaves no mark (the launcher then denies), it never breaks the gate itself.
  try { (await import('./gate-verdict.mjs')).markGateEntered() } catch { /* no helper, no mark */ }
  let payload
  try {
    payload = JSON.parse(readFileSync(0, 'utf-8'))
  } catch {
    process.exit(0) // malformed or empty input comes from the harness: it must never block the agent
  }
  if (payload?.tool_name !== 'Bash') process.exit(0)
  const command = payload?.tool_input?.command
  if (typeof command !== 'string' || !command.trim()) process.exit(0)
  let decision
  try {
    decision = gateDecision(command, payload?.cwd)
  } catch (e) {
    decision = fallbackDecision(command, e?.message)
  }
  if (decision.deny) {
    try { writeSync(2, `${decision.reason}\n`) } catch { /* the exit code still blocks */ }
    process.exit(2)
  }
  process.exit(0)
}
