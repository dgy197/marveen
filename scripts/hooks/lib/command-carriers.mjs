// Shared command-carrier reading for the text gates (card ff8723f2, A3a). PURE functions: no file system, no process
// start, no imports. A "word" is a string or a shell-word object ({ value, dollar, dqDollar, star, ansi, brace }) as
// self-pace-gate.mjs's shellWords gives it; the callers split the text, this module reads the words.
//
// Two jobs:
//  1. getoptRead(args, spec): one getopt-style option reader, one SPEC table per program (security, npm, node, xargs,
//     env, and the carriers below). A clustered switch (`-Us X`, `-as -s X`) is split, a switch that takes a value
//     swallows the next word (also a word that starts with `-`), `--` closes the options, every occurrence is kept (the
//     LAST one wins in the real program; a gate reads ALL of them). An option the table does not know sets
//     `undecidable`: the caller denies.
//  2. carrierRead(words): what a command hands on to ANOTHER program. xargs (stdin, -a, -I{}), env -S, sh -c,
//     python -c, node -e, perl/ruby/osascript/php -e, npm exec -c, npx, tmux new/run/send-keys, ssh, find -exec, and the
//     wrappers timeout/nice/nohup/env/command/exec/time/setsid/stdbuf/sudo/xcrun. The result lists the SHELL TEXTS the
//     command runs (texts), the interpreter CODE it runs (code: nothing is known about what it builds), the INNER
//     COMMANDS with their words (inner; stdinFed = xargs appends words from stdin the gate cannot see) and
//     `undecidable` where an option was not understood. Where the run text is not provably known the caller denies.
//
// Program names are compared in lower case: the host's file system ignores case (`SECURITY`, `/usr/bin/Security`).
// self-pace-gate.mjs and db-write-gate.mjs have private equivalents (scanShellCode, argumentRunnerCommand,
// commandWordIndex: not exported, and self-pace-gate.mjs is not changed here); this module does not import either.

const val = (w) => (typeof w === 'string' ? w : String(w?.value ?? ''))
const baseLower = (w) => { const s = val(w); return s.slice(s.lastIndexOf('/') + 1).toLowerCase() }
export const wordValue = val
export const programName = baseLower

// A word whose value the shell builds at run time (an expansion, a glob, a brace, an ANSI-C quote, a placeholder).
export function opaqueWord(w) {
  if (w && typeof w === 'object' && (w.dollar || w.dqDollar || w.star || w.brace || w.ansi)) return true
  return /[$`\u0000{}*?[]/.test(val(w))
}

// ---------------------------------------------------------------------------------------------------------------
// getopt reader
// spec: { flags, values, optional (short letters), longFlags, longValues, longOptional (long names, with --),
//         longFlagRx, shortWords (exact single-dash words that are flags: -ws), numeric (-5 is a flag),
//         codeLetters (a cluster made only of these takes the NEXT word: node -pe), stopAtOperand, unknownLong,
//         longPrefix }
// -> { opts: [{ name, value, long, unknown? }], operands, operandAt (index in args or -1), dashdash, undecidable }
export function getoptRead(args, spec = {}) {
  const out = { opts: [], operands: [], operandAt: -1, dashdash: false, undecidable: false }
  const words = Array.from(args ?? [])
  const F = spec.flags ?? ''
  const V = spec.values ?? ''
  const O = spec.optional ?? ''
  const LF = spec.longFlags ?? []
  const LV = spec.longValues ?? []
  const LO = spec.longOptional ?? []
  const longKind = (name) => {
    if (LV.includes(name)) return ['value', name]
    if (LF.includes(name)) return ['flag', name]
    if (LO.includes(name)) return ['optional', name]
    if (spec.longFlagRx?.test(name)) return ['flag', name]
    if (spec.longPrefix && name.length >= 5) {
      const hits = [...LV.map((n) => ['value', n]), ...LF.map((n) => ['flag', n]), ...LO.map((n) => ['optional', n])].filter(([, n]) => n.startsWith(name))
      if (hits.length === 1) return hits[0]
      if (hits.length > 1) return ['ambiguous', name]
    }
    return [spec.unknownLong === 'flag' ? 'flag' : 'unknown', name]
  }
  for (let i = 0; i < words.length; i++) {
    const a = val(words[i])
    if (a === '--') {
      out.dashdash = true
      if (i + 1 < words.length) { out.operandAt = out.operandAt < 0 ? i + 1 : out.operandAt; out.operands.push(...words.slice(i + 1)) }
      break
    }
    if (a.length < 2 || a[0] !== '-') {
      if (spec.stopAtOperand) { out.operandAt = i; out.operands.push(...words.slice(i)); break }
      if (out.operandAt < 0) out.operandAt = i
      out.operands.push(words[i])
      continue
    }
    if (a[1] === '-') {
      const eq = a.indexOf('=')
      const name = eq > 0 ? a.slice(0, eq) : a
      const [kind, full] = longKind(name)
      if (kind === 'value') {
        if (eq > 0) out.opts.push({ name: full.slice(2), value: a.slice(eq + 1), long: true })
        else if (i + 1 < words.length) { out.opts.push({ name: full.slice(2), value: val(words[i + 1]), long: true }); i++ }
        else out.opts.push({ name: full.slice(2), value: null, long: true })
      } else if (kind === 'optional') out.opts.push({ name: full.slice(2), value: eq > 0 ? a.slice(eq + 1) : null, long: true })
      else if (kind === 'flag') out.opts.push({ name: full.slice(2), value: eq > 0 ? a.slice(eq + 1) : null, long: true })
      else { out.undecidable = true; out.opts.push({ name: name.slice(2), value: null, long: true, unknown: true }) }
      continue
    }
    if (spec.shortWords?.includes(a)) { out.opts.push({ name: a.slice(1), value: null, long: false }); continue }
    if (spec.numeric && /^-\d+$/.test(a)) { out.opts.push({ name: a.slice(1), value: null, long: false }); continue }
    if (spec.codeLetters && new RegExp(`^-[${spec.codeLetters}]+$`).test(a)) {
      out.opts.push({ name: a[a.length - 1], value: i + 1 < words.length ? val(words[i + 1]) : null, long: false })
      if (i + 1 < words.length) i++
      continue
    }
    for (let k = 1; k < a.length; k++) {
      const ch = a[k]
      if (V.includes(ch)) {
        const rest = a.slice(k + 1)
        if (rest) out.opts.push({ name: ch, value: rest, long: false })
        else if (i + 1 < words.length) { out.opts.push({ name: ch, value: val(words[i + 1]), long: false }); i++ }
        else out.opts.push({ name: ch, value: null, long: false })
        break
      }
      if (O.includes(ch)) { out.opts.push({ name: ch, value: a.slice(k + 1) || null, long: false }); break }
      if (F.includes(ch)) { out.opts.push({ name: ch, value: null, long: false }); continue }
      out.undecidable = true
      out.opts.push({ name: ch, value: null, long: false, unknown: true })
    }
  }
  return out
}
export const optValues = (read, name) => read.opts.filter((o) => o.name === name).map((o) => o.value)
export const lastOpt = (read, name) => { const v = optValues(read, name); return v.length ? v[v.length - 1] : undefined }

// ---------------------------------------------------------------------------------------------------------------
// Tables, one per program (from the man pages and from the fleet's own calls; an unknown option is "undecidable")
const SECURITY_VERBS = {
  'add-generic-password': { flags: 'AU', values: 'aCcDGjlpstTwXY' },
  'delete-generic-password': { flags: '', values: 'aCcDGjlst' },
  'set-generic-password-partition-list': { flags: '', values: 'aCcDGjklsStT' },
  'find-generic-password': { flags: 'gw', values: 'aCcDGjlst' },
}
export const SECURITY_WRITE_VERBS = new Set(['add-generic-password', 'delete-generic-password', 'set-generic-password-partition-list'])
export const securitySpec = (verb) => SECURITY_VERBS[String(verb).toLowerCase()] ?? null

const NPM_SPEC = {
  values: 'wCcp',
  flags: 'sdqgfynh',
  shortWords: ['-ws', '-dd', '-ddd', '-?'],
  longValues: ['--prefix', '--cache', '--userconfig', '--globalconfig', '--registry', '--loglevel', '--workspace', '--script-shell', '--tag',
    '--otp', '--scope', '--access', '--node-options', '--call', '--package', '--filter', '--dir', '--cwd', '--workspace-root', '--shell', '--cpus'],
  longFlags: ['--silent', '--if-present', '--ignore-scripts', '--workspaces', '--include-workspace-root', '--verbose', '--quiet', '--global',
    '--force', '--json', '--foreground-scripts', '--offline', '--prefer-offline', '--prefer-online', '--yes', '--dry-run',
    '--legacy-peer-deps', '--production', '--help', '--recursive', '--stream', '--parallel', '--no-color', '--color'],
  longFlagRx: /^--no-[\w-]+$/,
}
const NODE_SPEC = {
  flags: 'icvhT', values: 'rC', codeLetters: 'ep',
  longValues: ['--eval', '--print', '--require', '--import', '--loader', '--experimental-loader', '--input-type', '--conditions', '--env-file'],
  unknownLong: 'flag',
}
const XARGS_SPEC = {
  flags: 'ptrxo0', values: 'InLPsEdaJRS', optional: 'ile', stopAtOperand: true, longPrefix: true,
  longValues: ['--arg-file', '--max-args', '--max-procs', '--delimiter', '--max-chars', '--process-slot-var'],
  longOptional: ['--replace', '--eof', '--max-lines'],
  longFlags: ['--null', '--interactive', '--no-run-if-empty', '--verbose', '--exit', '--open-tty', '--show-limits', '--help', '--version'],
}
const ENV_SPEC = { flags: 'i0v', values: 'uCSP', stopAtOperand: true, longValues: ['--unset', '--chdir', '--split-string'], longFlags: ['--ignore-environment', '--null', '--debug', '--help'] }
const PYTHON_SPEC = { flags: 'bBdEhiIOqsSuvVx', values: 'cmWXQ' }
const SSH_SPEC = { flags: '1246AaCfGgKkMNnqsTtVvXxYy', values: 'bcDEeFIiJLlmOopQRSWw', stopAtOperand: true }
const TMUX_SPEC = { flags: '2CDlNuvV', values: 'fLScT', stopAtOperand: true }
export const GETOPT_SPECS = { npm: NPM_SPEC, node: NODE_SPEC, xargs: XARGS_SPEC, env: ENV_SPEC, python: PYTHON_SPEC, ssh: SSH_SPEC, tmux: TMUX_SPEC }

// xargs facts the option scan carries: the replace token (-I X, -IX, -i, -iX, --replace[=X]) and the arg file
export function xargsRead(args) {
  const r = getoptRead(args, XARGS_SPEC)
  let replace = null
  for (const o of r.opts) {
    if (o.name === 'I' || o.name === 'J' || o.name === 'R') replace = o.value ?? '{}'
    if (o.name === 'i' || o.name === 'replace') replace = o.value ?? '{}'
  }
  return { ...r, replace, fileArg: r.opts.some((o) => o.name === 'a' || o.name === 'arg-file') }
}

// ---------------------------------------------------------------------------------------------------------------
// Wrappers: a program that only runs the command after its own options.
// duration: timeout's DURATION operand; assigns: env's NAME=value words; lookup: `command -v` runs nothing
const WRAPPERS = {
  nohup: {}, nice: { values: 'n', longValues: ['--adjustment'], numeric: true }, time: { flags: 'pl', values: 'fo' }, setsid: { flags: 'cfw' },
  command: { flags: 'pvV', lookup: 'vV' }, builtin: {}, exec: { flags: 'cl', values: 'a' }, stdbuf: { values: 'ioe', longValues: ['--input', '--output', '--error'] },
  timeout: { flags: 'pv', values: 'sk', longValues: ['--signal', '--kill-after'], longFlags: ['--foreground', '--preserve-status', '--verbose'], duration: true },
  sudo: { flags: 'EHPSVbikns', values: 'uCghpDrtTU', longValues: ['--user', '--group', '--host', '--prompt', '--close-from', '--chdir', '--role', '--type', '--command-timeout', '--other-user'] },
  xcrun: { flags: 'vlnkr', longValues: ['--sdk', '--toolchain'], longFlags: ['--verbose', '--log', '--no-cache', '--kill-cache', '--find', '--run', '--show-sdk-path'] },
  env: ENV_SPEC,
}
WRAPPERS.gtimeout = WRAPPERS.timeout
WRAPPERS.genv = WRAPPERS.env
const ASSIGN = /^[A-Za-z_]\w*=/

// -> { words (starting at the program the wrappers run), texts (env -S strings), wrapped, undecidable }
export function peelWrappers(words) {
  let cur = Array.from(words ?? [])
  const texts = []
  let wrapped = false
  let undecidable = false
  let settled = false
  for (let guard = 0; guard < 16; guard++) {
    while (cur.length && ASSIGN.test(val(cur[0]))) { cur = cur.slice(1); wrapped = true }
    if (!cur.length) { settled = true; break }
    const name = baseLower(cur[0])
    const spec = WRAPPERS[name]
    if (!spec) { settled = true; break }
    wrapped = true
    const r = getoptRead(cur.slice(1), { ...spec, stopAtOperand: true })
    if (r.undecidable) undecidable = true
    if (spec.lookup && r.opts.some((o) => spec.lookup.includes(o.name))) return { words: [], texts, wrapped, undecidable }
    for (const o of r.opts) if ((o.name === 'S' || o.name === 'split-string') && o.value) texts.push(o.value)
    let rest = r.operandAt >= 0 ? cur.slice(1).slice(r.operandAt) : []
    if (spec.duration && rest.length) rest = rest.slice(1)
    if (name === 'env' || name === 'genv') while (rest.length && ASSIGN.test(val(rest[0]))) rest = rest.slice(1)
    cur = rest
  }
  // Card ff8723f2 D1 (review B3): the peel limit reached with a wrapper still in front (17 `nohup`) is undecidable, not a program.
  if (!settled && cur.length && (ASSIGN.test(val(cur[0])) || WRAPPERS[baseLower(cur[0])])) undecidable = true
  return { words: cur, texts, wrapped, undecidable }
}

// ---------------------------------------------------------------------------------------------------------------
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish', 'csh', 'tcsh', 'rbash', 'yash'])
const CODE_FLAG = { perl: /^-[A-Za-z]*[eE]$/, ruby: /^-[A-Za-z]*e$/, osascript: /^-[A-Za-z]*e$/, php: /^-[A-Za-z]*r$/, lua: /^-e$/ }
const TMUX_RUNS = new Set(['new-session', 'new', 'new-window', 'neww', 'split-window', 'splitw', 'respawn-pane', 'respawnp', 'respawn-window',
  'respawnw', 'run-shell', 'run', 'if-shell', 'if', 'display-popup', 'popup', 'pipe-pane', 'pipep', 'send-keys', 'send', 'command-prompt',
  'confirm-before', 'confirm', 'set-hook', 'bind-key', 'bind', 'source-file', 'source'])
const FIND_EXEC = new Set(['-exec', '-execdir', '-ok', '-okdir'])

// -> { program, words, texts, code, inner: [{ words, stdinFed, via }], undecidable }
export function carrierRead(words) {
  const peeled = peelWrappers(words)
  const out = { program: '', words: peeled.words, texts: [...peeled.texts], code: [], inner: [], undecidable: peeled.undecidable }
  const w = peeled.words
  if (!w.length) return out
  const name = baseLower(w[0])
  const args = w.slice(1)
  out.program = name
  if (name === 'xargs' || name === 'gxargs') {
    const r = xargsRead(args)
    if (r.undecidable) out.undecidable = true
    if (r.operandAt >= 0) out.inner.push({ words: args.slice(r.operandAt), stdinFed: true, via: 'xargs' })
  } else if (name === 'find' || name === 'gfind') {
    for (let i = 0; i < args.length; i++) {
      if (!FIND_EXEC.has(val(args[i]))) continue
      let j = i + 1
      while (j < args.length && !(val(args[j]) === ';' || val(args[j]) === '\\;' || val(args[j]) === '+')) j++
      out.inner.push({ words: args.slice(i + 1, j), stdinFed: false, via: 'find' })
      i = j
    }
  } else if (SHELLS.has(name)) {
    const at = args.findIndex((a) => /^-[A-Za-z]*c[A-Za-z]*$/.test(val(a)))
    if (at >= 0) {
      let j = at + 1
      while (j < args.length && /^[-+]/.test(val(args[j]))) j += /^[-+][oO]$/.test(val(args[j])) ? 2 : 1
      if (j < args.length) out.texts.push(val(args[j]))
      else out.undecidable = true
    }
  } else if (/^(?:python[\d.]*|pypy[\d.]*)$/.test(name)) {
    const r = getoptRead(args, PYTHON_SPEC)
    if (r.undecidable) out.undecidable = true
    for (const c of optValues(r, 'c')) { if (c === null) out.undecidable = true; else out.code.push(c) }
  } else if (name === 'node' || name === 'nodejs') {
    const r = getoptRead(args, NODE_SPEC)
    for (const o of r.opts) if (o.name === 'e' || o.name === 'p' || o.name === 'eval' || o.name === 'print') { if (o.value === null) out.undecidable = true; else out.code.push(o.value) }
  } else if (CODE_FLAG[name]) {
    for (let i = 0; i < args.length; i++) if (CODE_FLAG[name].test(val(args[i])) && i + 1 < args.length) out.code.push(val(args[i + 1]))
  } else if (name === 'npx' || name === 'npm' || name === 'pnpm' || name === 'yarn' || name === 'bunx') {
    // npx [opts] [--] cmd args / npm exec [opts] [--] cmd args / -c|--call "text"
    let rest = args
    if (name !== 'npx' && name !== 'bunx') {
      const sub = rest.findIndex((a) => !val(a).startsWith('-'))
      if (sub < 0 || !['exec', 'x', 'dlx'].includes(val(rest[sub]))) return out
      rest = rest.slice(sub + 1)
    }
    // npx's own options end at the first operand: what follows belongs to the command it runs (`npx vitest run f --reporter x`)
    const r = getoptRead(rest, { ...NPM_SPEC, stopAtOperand: true })
    if (r.undecidable) out.undecidable = true
    for (const c of [...optValues(r, 'c'), ...optValues(r, 'call')]) { if (c === null) out.undecidable = true; else out.texts.push(c) }
    if (r.operandAt >= 0) out.inner.push({ words: rest.slice(r.operandAt), stdinFed: false, via: name })
  } else if (name === 'tmux') {
    const r = getoptRead(args, TMUX_SPEC)
    if (r.undecidable) out.undecidable = true
    const sub = r.operands.length ? val(r.operands[0]).toLowerCase() : ''
    if (TMUX_RUNS.has(sub)) {
      const ops = r.operands.slice(1).map(val).filter((a) => !a.startsWith('-'))
      out.texts.push(...ops)
      if (ops.length > 1) out.texts.push(ops.join(' '))
    }
  } else if (name === 'ssh') {
    const r = getoptRead(args, SSH_SPEC)
    if (r.undecidable) out.undecidable = true
    const ops = r.operands.slice(1).map(val)
    if (ops.length) { out.texts.push(ops.join(' ')); if (ops.length > 1) out.texts.push(...ops) }
  }
  return out
}

// ---------------------------------------------------------------------------------------------------------------
// Keychain: the Claude login's service (prefix, any case) and a reading of one `security` call.
export const CLAUDE_LOGIN_SERVICE_RX = /^claude code-credentials/i
export const CLAUDE_LOGIN_ANYWHERE_RX = /claude\s*code-credentials/i
export const isLoginService = (s) => CLAUDE_LOGIN_SERVICE_RX.test(String(s ?? '').trim())

// args: the words after `security`. stdinFed: xargs appends words from stdin (the last `-s` may come from there).
// -> { deny: boolean, why }  (why is for tests and messages; a missing value, an unknown option and an unreadable verb deny)
export function securityCallVerdict(args, { stdinFed = false } = {}) {
  let i = 0
  while (i < args.length && val(args[i]).startsWith('-')) { i += /^-[hilqv]*p$/.test(val(args[i])) ? 2 : 1 }
  if (i >= args.length) return stdinFed ? { deny: true, why: 'verb-from-stdin' } : { deny: false, why: 'no-verb' }
  const verbWord = args[i]
  const verb = val(verbWord).toLowerCase()
  if (opaqueWord(verbWord)) return { deny: true, why: 'opaque-verb' }
  const rest = args.slice(i + 1)
  if (verb === 'delete-keychain') {
    if (!rest.length) return { deny: true, why: 'default-keychain' }
    for (const k of rest) {
      if (opaqueWord(k)) return { deny: true, why: 'opaque-keychain' }
      const base = val(k).replace(/\/+$/, '')
      const last = base.slice(base.lastIndexOf('/') + 1).toLowerCase()
      if (last === 'login' || last.startsWith('login.keychain')) return { deny: true, why: 'login-keychain' }
    }
    return { deny: false, why: 'other-keychain' }
  }
  const spec = securitySpec(verb)
  if (!SECURITY_WRITE_VERBS.has(verb) || !spec) return { deny: false, why: 'not-a-write' }
  if (stdinFed) return { deny: true, why: 'stdin-appended' }
  const r = getoptRead(rest, spec)
  if (r.undecidable) return { deny: true, why: 'unknown-option' }
  const services = optValues(r, 's')
  if (!services.length) return { deny: true, why: 'no-service' }
  for (const s of services) {
    if (s === null) return { deny: true, why: 'missing-service-value' }
    if (/[$`\u0000{}*?[]/.test(s) || isLoginService(s)) return { deny: true, why: 'login-or-opaque-service' }
  }
  // belt and braces: the login named anywhere in the call is a deny, whichever option the table says it belongs to
  if (rest.some((a) => CLAUDE_LOGIN_ANYWHERE_RX.test(val(a).replace(/["'\\]/g, '')))) return { deny: true, why: 'login-named' }
  return { deny: false, why: 'other-service' }
}
