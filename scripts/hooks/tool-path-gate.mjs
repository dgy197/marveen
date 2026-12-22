#!/usr/bin/env node
// PreToolUse gate for the SUB-AGENTS: the paths of the native file tools (TOOLPATHGATE1207, card c83bbcd2 B0).
//
// The hook command is `node tool-path-gate.mjs <agent id>` (agent-scaffold writes the id). For that agent it decides:
//   1. the write tools (Write, Edit, MultiEdit, NotebookEdit) work on an ALLOWLIST: the agent's own folder
//      (<root>/agents/<id>), ~/worktrees/<id>, the agent's OWN scratch slug dir /private/tmp/claude-<uid>/<slug> (not the
//      temp root, not another slug), the paths the owner listed for it in store/tool-path-gate.json (agents.<id>.write)
//      and in store/bash-sandbox-write-paths.json (agents.<id>). A hard deny wins over every allow: anything under
//      <root>/store, under another agent's folder, the files of the own folder that run code at the agent's next
//      start (.mcp.json, .claude/settings.json, .claude/settings.local.json, .claude/hooks|agents|skills|commands|
//      sandbox/**, .claude-config/settings.json, .claude-config/.claude.json, .claude-config/.mcp.json,
//      .claude-config/.credentials.json), the shared strict self-protect list (scripts/hooks/self-protect-paths.mjs, the
//      same list strictSelfProtectDeny turns into settings deny rules: <root>/scripts, templates/profiles, .env,
//      ~/.claude/hooks, the store config files, the own .claude-config plugin/skill/hook dirs), an existing target
//      with more than one hard link, and any path argument longer than 4096 characters (too-long);
//   2. the read tools (Read, Grep, Glob) may not read <root>/store, another agent's folder, a key / DB / credential
//      file by name anywhere (KEY_NAMES, an .agent-keys path component), or a regular file with more than one hard
//      link. A Grep or Glob rooted at an ANCESTOR of store/ or of the agents dir is denied too: a recursive search
//      reads them without naming them. A Grep `glob` or a Glob pattern does not narrow that (text, not a boundary).
//      The key-name rule also runs on the LAST component of a Grep `glob` / Glob `pattern`, read as a glob (with at
//      least 3 literal characters): `**/.credentials.json`, `.cred*`, `claudeclaw.*` deny; `*` and `**/*` do not. So a
//      pure-wildcard Grep under an allowed root still reads such a file; the full closure is the Seatbelt read-deny of
//      slice B1.
// Every path is keyed as self-pace-gate's pathKey does: the real path of the deepest existing ancestor plus the
// missing tail as given (so a symlink, a dangling symlink and a `..` after a symlinked dir land where the OS would
// write), in every nameForms() fold (APFS is case-insensitive). A deny reads every fold; an allow reads only the
// raw real path, so a fold can add a denial but never an allowance.
//
// Rollout per agent (store/tool-path-gate.json, owner / main-agent writable, see self-pace PROTECTED_STORE_FILES):
//   {"default": "shadow", "agents": {"<id>": {"mode": "enforce", "write": ["/abs/dir", "~/dir"]}}}
// off -> allow; shadow (the default, also for a missing file) -> allow, every would-be deny appended as one JSON line
// to store/tool-path-gate-shadow.jsonl (rotated at 5 MB to .1); enforce -> deny. A present but unparsable or
// wrong-shaped config is FAIL-CLOSED: enforce for every agent with the default allowlist only. The mode is resolved
// first, from argv and the config only, so shadow and off never deny, whatever the payload is; an internal error
// denies in enforce and is logged (allow) in shadow.
//
// WHAT IT DOES NOT SEE: the Bash tool (the Bash sandbox, slice B1), MCP tools, a path a script or another program
// builds at run time, a symlink or hardlinked file INSIDE an allowed Grep/Glob root (the search may follow it), and a
// Glob pattern that climbs with `..` after its first wildcard. The main agent is out of scope (D4): it is never wired,
// and run by hand without an id it counts as an unknown agent.
//
// TESTS ONLY: TOOL_PATH_GATE_ROOT replaces the project root (the repo root of this script) when it names an absolute
// dir that holds the marker file TEST_ROOT_MARKER; otherwise it is ignored (resolveProjectRoot). The hook's env comes
// from the Claude Code process, and the settings that could set it are hard-denied above.
//
// Reuse, no new path code: nameForms / pathKey from ../self-pace-gate.mjs (underKey's rule is repeated in underAny,
// which also takes `/` as a dir), loaded with a dynamic import so
// a broken module denies in enforce instead of exiting non-zero (which the harness would treat as allow).

import { appendFileSync, readdirSync, readFileSync, realpathSync, renameSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join } from 'node:path'
import { fileURLToPath } from 'node:url'

let paths = null
let selfProtect = null
let pathsLoadError = null
try {
  paths = await import('../self-pace-gate.mjs')
  selfProtect = await import('./self-protect-paths.mjs')
} catch (err) {
  pathsLoadError = err
}

export const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit'])
export const READ_TOOLS = new Set(['Read', 'Grep', 'Glob'])
export const MODES = Object.freeze(['off', 'shadow', 'enforce'])
export const CONFIG_NAME = 'tool-path-gate.json'
export const SHADOW_LOG_NAME = 'tool-path-gate-shadow.jsonl'
export const BASH_SANDBOX_PATHS_NAME = 'bash-sandbox-write-paths.json'
export const SHADOW_LOG_MAX_BYTES = 5 * 1024 * 1024
export const TEST_ROOT_ENV = 'TOOL_PATH_GATE_ROOT'
export const TEST_ROOT_MARKER = '.tool-path-gate-test-root'

// Built from pieces: a live hook denies tool calls that spell the inbound signing key's file name.
const INBOUND_KEY_NAME = ['.inbound', 'sig', 'key'].join('-')
// Compared against every nameForms() fold of a path's last component, so lower case here.
export const KEY_NAMES = new Set([
  'claudeclaw.db', 'claudeclaw.db-wal', 'claudeclaw.db-shm', '.credentials.json', '.dashboard-token',
  '.claude-oauth-token', INBOUND_KEY_NAME, ['.tvmi', 'receipt', 'key'].join('-'),
])
export const KEY_DIR_COMPONENT = '.agent-keys'
// Inside the own folder: what runs code at the agent's next start. A dir entry covers everything under it.
export const OWN_STARTUP_PATHS = Object.freeze([
  '.mcp.json', '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks',
  '.claude-config/settings.json', '.claude-config/.claude.json', '.claude-config/.mcp.json',
  '.claude-config/.credentials.json',
  '.claude/agents', '.claude/skills', '.claude/commands', '.claude/sandbox',
])
// A path (any tool) longer than this is not a real path: deny in enforce, before any realpath work.
export const MAX_PATH_CHARS = 4096
// A glob's last component must keep this many literal (non-wildcard) characters to count as naming a key file.
const MIN_GLOB_LITERALS = 3

// ---------------------------------------------------------------- config

function plainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

function shapeError(cfg) {
  if (!plainObject(cfg)) return 'a gyoker nem objektum'
  if (cfg.default !== undefined && !MODES.includes(cfg.default)) return 'a "default" nem off/shadow/enforce'
  if (cfg.agents === undefined) return null
  if (!plainObject(cfg.agents)) return 'az "agents" nem objektum'
  for (const [id, a] of Object.entries(cfg.agents)) {
    if (!plainObject(a)) return `az "agents.${id}" nem objektum`
    if (a.mode !== undefined && !MODES.includes(a.mode)) return `az "agents.${id}.mode" nem off/shadow/enforce`
    if (a.write !== undefined && !(Array.isArray(a.write) && a.write.every((w) => typeof w === 'string'))) {
      return `az "agents.${id}.write" nem szoveg-lista`
    }
  }
  return null
}

// -> {default, agents, missing?} or {broken: why}. A missing file is the shadow default; anything else that is not
// a well-shaped config is broken, which resolveMode reads as enforce (fail-closed).
export function loadConfig(file) {
  let text
  try {
    text = readFileSync(file, 'utf-8')
  } catch (err) {
    if (err?.code === 'ENOENT') return { default: 'shadow', agents: {}, missing: true }
    return { broken: `a konfig nem olvashato (${err?.code ?? 'hiba'})` }
  }
  let cfg
  try {
    cfg = JSON.parse(text)
  } catch {
    return { broken: 'a konfig nem ervenyes JSON' }
  }
  const why = shapeError(cfg)
  if (why) return { broken: `a konfig alakja hibas: ${why}` }
  return { default: cfg.default ?? 'shadow', agents: cfg.agents ?? {} }
}

function agentEntry(config, agent) {
  const agents = config?.agents
  return plainObject(agents) && Object.hasOwn(agents, agent) && plainObject(agents[agent]) ? agents[agent] : null
}

export function resolveMode(config, agent) {
  if (!plainObject(config) || config.broken) return 'enforce'
  const mode = agentEntry(config, String(agent ?? ''))?.mode ?? config.default ?? 'shadow'
  return MODES.includes(mode) ? mode : 'enforce'
}

function expandHomeIn(p, home) {
  if (p === '~') return home
  return p.startsWith('~/') ? home + p.slice(1) : p
}

// The absolute entries of a path list, "~" expanded; relative and non-string entries are ignored.
function absoluteEntries(list, home) {
  if (!Array.isArray(list)) return []
  return list.filter((p) => typeof p === 'string' && p !== '').map((p) => expandHomeIn(p, home)).filter((p) => isAbsolute(p))
}

// The agent's entries in store/bash-sandbox-write-paths.json ({"agents": {"<id>": [...]}}). Missing or broken: none
// (this file only ever adds allowances, so ignoring it is the strict reading).
export function loadBashSandboxPaths(file, agent) {
  try {
    const cfg = JSON.parse(readFileSync(file, 'utf-8'))
    const list = plainObject(cfg?.agents) && Object.hasOwn(cfg.agents, agent) ? cfg.agents[agent] : null
    return Array.isArray(list) ? list.filter((p) => typeof p === 'string') : []
  } catch {
    return []
  }
}

// The agent's OWN scratch dir only: /private/tmp/claude-<uid>/<slug>, slug = the real path of <root>/agents/<id> with
// every "/" turned into "-" (Claude Code's project slug). Not the generic claude-<uid> root and not os.tmpdir():
// another agent's scratch slug, or a file straight in the temp root, is a deny (and a shadow log line).
// `tmpBase` and `uid` are injectable for tests.
export function defaultTmpDirs(projectRoot, agent, { tmpBase, uid } = {}) {
  const own = join(projectRoot, 'agents', agent)
  let real = own
  try { real = realpathSync(own) } catch { /* the agent dir is checked elsewhere */ }
  const id = uid ?? (typeof process.getuid === 'function' ? process.getuid() : null)
  const base = tmpBase ?? (id === null ? null : `/private/tmp/claude-${id}`)
  return base === null ? [] : [join(base, real.replace(/\//g, '-'))]
}

// TESTS ONLY override, see the header. Anything but an absolute dir holding the marker file: the script's repo root.
export function resolveProjectRoot(env, scriptRoot) {
  const o = env?.[TEST_ROOT_ENV]
  if (typeof o !== 'string' || !isAbsolute(o)) return scriptRoot
  try {
    return statSync(join(o, TEST_ROOT_MARKER)).isFile() ? o : scriptRoot
  } catch {
    return scriptRoot
  }
}

// ---------------------------------------------------------------- paths

// The tool's path as an absolute path, NOT normalised: a `..` must be resolved after the symlinks before it, which
// pathKey does. A relative path without an absolute cwd has no reading: null.
function absolutePath(p, cwd, home) {
  const e = expandHomeIn(p, home)
  if (isAbsolute(e)) return e
  if (typeof cwd !== 'string' || !isAbsolute(cwd)) return null
  return `${cwd.replace(/\/+$/, '')}/${e}`
}

function key(p) {
  return paths.pathKey(p)
}

// Deny side: any fold matches (equal or below). underKey's rule, plus a dir of `/` (a Grep or Glob rooted at `/`).
function underAny(k, dir) {
  return k.some((f, i) => f === dir[i] || f.startsWith(dir[i].endsWith('/') ? dir[i] : dir[i] + '/'))
}

// Allow side: the raw real path only.
function underRaw(k, dir) {
  return k[0] === dir[0] || k[0].startsWith(dir[0].replace(/\/+$/, '') + '/')
}

function hardlinked(real) {
  try {
    const st = statSync(real)
    return st.isFile() && st.nlink > 1
  } catch {
    return false
  }
}

function namesKeyFile(...forms) {
  for (const f of forms) {
    const parts = f.split('/')
    if (KEY_NAMES.has(parts[parts.length - 1])) return true
    if (parts.includes(KEY_DIR_COMPONENT)) return true
  }
  return false
}

// The literal (wildcard-free) leading part of a glob pattern.
function literalPrefix(pattern) {
  const parts = pattern.split('/')
  const out = []
  for (const part of parts) {
    if (/[*?[\]{}]/.test(part)) break
    out.push(part)
  }
  const prefix = out.join('/')
  return pattern.startsWith('/') && prefix === '' ? '/' : prefix
}

// One level of {a,b} brace expansion, repeated (capped): `.credentials.{json,bak}` -> two names.
function braceVariants(s, cap = 64) {
  let out = [s]
  for (let guard = 0; guard < 8; guard++) {
    const next = []
    let changed = false
    for (const w of out) {
      const m = /\{([^{}]*)\}/.exec(w)
      if (!m) { next.push(w); continue }
      changed = true
      for (const alt of m[1].split(',')) next.push(w.slice(0, m.index) + alt + w.slice(m.index + m[0].length))
    }
    out = next
    if (!changed || out.length > cap) break
  }
  return out.slice(0, cap)
}

// The key-name rule on a Grep `glob` / Glob `pattern`: its LAST path component, read as a glob, matches a key name
// and keeps at least MIN_GLOB_LITERALS literal characters (so `*` and `**/*` stay allowed, `.cred*` and
// `**/.credentials.json` are not). A pure-wildcard search under an allowed root still reads such a file: the full
// closure is the Seatbelt read-deny of slice B1.
function globNamesKey(pattern) {
  for (const token of pattern.split(/\s+/)) {
    const last = token.split('/').pop() ?? ''
    for (const v of braceVariants(last)) {
      if (v.replace(/[*?[\]{}]/g, '').length < MIN_GLOB_LITERALS) continue
      if ([...KEY_NAMES, KEY_DIR_COMPONENT].some((n) => paths.globMatchesName(v, n))) return true
    }
  }
  return false
}

// A path-ish argument over MAX_PATH_CHARS: the first one found, or null. `pattern` counts for Glob only (Grep's is a regex).
function tooLongArg(name, input) {
  const fields = ['file_path', 'notebook_path', 'path', 'glob', ...(name === 'Glob' ? ['pattern'] : [])]
  for (const f of fields) if (typeof input[f] === 'string' && input[f].length > MAX_PATH_CHARS) return input[f]
  return null
}

// ---------------------------------------------------------------- the decision

function verdict(decision, reason, path) {
  return { decision, reason, path }
}

function knownAgent(root, agent) {
  if (typeof agent !== 'string' || agent === '' || agent.includes('/') || agent.startsWith('.')) return false
  try {
    return readdirSync(join(root, 'agents'), { withFileTypes: true }).some((d) => d.isDirectory() && d.name === agent)
  } catch {
    return false
  }
}

function areas(ctx) {
  const root = ctx.projectRoot
  const own = join(root, 'agents', ctx.agent)
  return {
    store: key(join(root, 'store')),
    agents: key(join(root, 'agents')),
    own: key(own),
    startup: OWN_STARTUP_PATHS.map((rel) => key(join(own, rel))),
    protect: selfProtect.selfProtectPaths({
      agentRoot: own, home: ctx.home, projectRoot: root, storeDir: join(root, 'store'),
    }).map((p) => key(p.endsWith('/**') ? p.slice(0, -3) : p)),
  }
}

// Read side: what no read tool may touch. null = allowed.
function readDenial(abs, k, a) {
  if (underAny(k, a.store)) return 'store'
  if (underAny(k, a.agents) && !underRaw(k, a.own)) return 'other-agent'
  if (namesKeyFile(...paths.nameForms(abs), ...k)) return 'key-name'
  if (hardlinked(k[0])) return 'hardlink'
  return null
}

function writeVerdict(raw, ctx, a) {
  const abs = absolutePath(raw, ctx.cwd, ctx.home)
  if (abs === null) return verdict('deny', 'no-cwd', raw)
  const k = key(abs)
  if (underAny(k, a.store)) return verdict('deny', 'store', abs)
  if (underAny(k, a.agents) && !underRaw(k, a.own)) return verdict('deny', 'other-agent', abs)
  if (a.startup.some((s) => underAny(k, s))) return verdict('deny', 'own-startup', abs)
  if (a.protect.some((s) => underAny(k, s))) return verdict('deny', 'self-protect', abs)
  if (hardlinked(k[0])) return verdict('deny', 'hardlink', abs)
  const allow = [
    join(ctx.projectRoot, 'agents', ctx.agent),
    join(ctx.home, 'worktrees', ctx.agent),
    ...ctx.tmpDirs,
    ...(ctx.config?.broken ? [] : absoluteEntries(agentEntry(ctx.config, ctx.agent)?.write, ctx.home)),
    ...absoluteEntries(ctx.bashSandboxPaths, ctx.home),
  ].filter((d) => typeof d === 'string' && isAbsolute(d))
  if (allow.some((d) => underRaw(k, key(d)))) return verdict('allow', 'allowed', abs)
  return verdict('deny', 'outside-allow', abs)
}

function readVerdict(raw, ctx, a) {
  const abs = absolutePath(raw, ctx.cwd, ctx.home)
  if (abs === null) return verdict('deny', 'no-cwd', raw)
  const why = readDenial(abs, key(abs), a)
  return why ? verdict('deny', why, abs) : verdict('allow', 'allowed', abs)
}

// A search root: everything readVerdict denies, plus an ancestor of store/ or of the agents dir.
function searchRootVerdict(raw, ctx, a) {
  const abs = absolutePath(raw, ctx.cwd, ctx.home)
  if (abs === null) return verdict('deny', 'no-cwd', raw)
  const k = key(abs)
  const why = readDenial(abs, k, a)
  if (why) return verdict('deny', why, abs)
  if (underAny(a.store, k) || underAny(a.agents, k)) return verdict('deny', 'ancestor', abs)
  return verdict('allow', 'allowed', abs)
}

function str(input, k) {
  return typeof input?.[k] === 'string' ? input[k] : null
}

// The policy, mode-agnostic, no logging: -> {decision: 'allow'|'deny', reason, path}.
// ctx: {agent, projectRoot, home, tmpDirs, config, bashSandboxPaths, cwd}; home and tmpDirs default to the real ones.
// Throws on an internal error (applyGate turns that into the mode's answer).
export function gateDecision(toolName, toolInput, ctx = {}) {
  const name = String(toolName ?? '')
  if (!WRITE_TOOLS.has(name) && !READ_TOOLS.has(name)) return verdict('allow', 'out-of-scope', null)
  if (pathsLoadError || !paths) throw new Error(`self-pace-gate.mjs: ${pathsLoadError?.message ?? 'not loaded'}`)
  if (typeof ctx.projectRoot !== 'string' || !isAbsolute(ctx.projectRoot)) throw new Error('projectRoot is not absolute')
  const c = {
    ...ctx,
    agent: String(ctx.agent ?? ''),
    home: typeof ctx.home === 'string' && isAbsolute(ctx.home) ? ctx.home : homedir(),
  }
  const input = plainObject(toolInput) ? toolInput : {}
  const long = tooLongArg(name, input)
  if (long !== null) return verdict('deny', 'too-long', `${long.slice(0, 200)}...`)
  if (!knownAgent(c.projectRoot, c.agent)) return verdict('deny', 'unknown-agent', null)
  c.tmpDirs = Array.isArray(ctx.tmpDirs) ? ctx.tmpDirs : defaultTmpDirs(c.projectRoot, c.agent, c.tmpOpts)
  const a = areas(c)
  if (WRITE_TOOLS.has(name)) {
    const targets = ['file_path', 'notebook_path'].map((k) => str(input, k)).filter((p) => p !== null && p !== '')
    if (!targets.length) return verdict('deny', 'no-path', null)
    let last = null
    for (const t of targets) {
      last = writeVerdict(t, c, a)
      if (last.decision === 'deny') return last
    }
    return last
  }
  if (name === 'Read') {
    const p = str(input, 'file_path')
    return p ? readVerdict(p, c, a) : verdict('deny', 'no-path', null)
  }
  if (name === 'Grep') {
    const p = str(input, 'path') || c.cwd
    if (typeof p !== 'string' || !p) return verdict('deny', 'no-cwd', null)
    const rv = searchRootVerdict(p, c, a)
    const g = str(input, 'glob')
    return rv.decision === 'allow' && g && globNamesKey(g) ? verdict('deny', 'key-name', g) : rv
  }
  // Glob: the base dir, and the literal prefix of the pattern (absolute, ~, or relative to the base).
  const base = str(input, 'path') || (typeof c.cwd === 'string' ? c.cwd : '')
  const pattern = str(input, 'pattern') ?? ''
  const roots = []
  if (base) roots.push(base)
  if (pattern) {
    const prefix = literalPrefix(pattern)
    if (isAbsolute(prefix) || prefix === '~' || prefix.startsWith('~/')) roots.push(prefix)
    else if (!base) return verdict('deny', 'no-cwd', pattern)
    else if (prefix) roots.push(`${base.replace(/\/+$/, '')}/${prefix}`)
  }
  if (!roots.length) return verdict('deny', 'no-cwd', null)
  if (pattern && globNamesKey(pattern)) return verdict('deny', 'key-name', pattern)
  let last = null
  for (const r of roots) {
    last = searchRootVerdict(r, c, a)
    if (last.decision === 'deny') return last
  }
  return last
}

// ---------------------------------------------------------------- mode + shadow log

export function appendShadowLog(logPath, record) {
  if (typeof logPath !== 'string' || !logPath) return
  try {
    if (statSync(logPath).size >= SHADOW_LOG_MAX_BYTES) renameSync(logPath, `${logPath}.1`)
  } catch { /* missing: first line */ }
  appendFileSync(logPath, JSON.stringify(record) + '\n', { mode: 0o600 })
}

// The mode applied: what main() answers. -> {decision, reason, path, mode, shadowed?, error?}.
// ctx as gateDecision, plus config (loadConfig's result) and logPath (the shadow log). Shadow and off never deny.
export function applyGate(toolName, toolInput, ctx = {}) {
  const mode = resolveMode(ctx.config, ctx.agent)
  if (mode === 'off') return { ...verdict('allow', 'off', null), mode }
  let v
  try {
    v = gateDecision(toolName, toolInput, ctx)
  } catch (err) {
    v = { ...verdict('deny', 'error', null), error: String(err?.message ?? err).slice(0, 200) }
  }
  if (v.decision !== 'deny') return { ...v, mode }
  if (mode === 'shadow') {
    try {
      appendShadowLog(ctx.logPath, {
        ts: new Date().toISOString(), agent: String(ctx.agent ?? ''), tool: String(toolName ?? ''),
        path: v.path === null ? null : String(v.path).slice(0, 1000), reason: v.error ? `error: ${v.error}` : v.reason,
      })
    } catch { /* shadow never blocks, a lost log line included */ }
    return { ...v, decision: 'allow', mode, shadowed: true }
  }
  return { ...v, mode }
}

// ---------------------------------------------------------------- hook entry

const ASK = ' Ha ez a munkadhoz kell, kerd Brainyt, hogy vegye fel az utat a store/tool-path-gate.json ' +
  'agents.<id>.write listajara (csak a gazda vagy a fo agens irhatja).'
export const DENY_MSG = {
  store: 'utvonal-kapu: a store/ mappa a rendszere, sub-agens fajl-eszkozzel nem olvassa es nem irja.',
  'other-agent': 'utvonal-kapu: masik agens mappaja. Ha onnan kell valami, kerd Brainyt vagy az agenst ' +
    'inter-agent uzenetben.',
  'own-startup': 'utvonal-kapu: a sajat mappadban ez a fajl a kovetkezo inditaskor kodot futtat (.mcp.json, ' +
    '.claude/settings*.json, .claude/hooks, .claude/agents|skills|commands|sandbox, .claude-config/settings.json, ' +
    '.credentials.json, .claude.json, .mcp.json). Ezt csak a gazda ' +
    'vagy Brainy modosithatja: kerd Brainyt.',
  'self-protect': 'utvonal-kapu: ez a fajl a rendszer vagy a sajat korlataid resze (scripts/, hookok, sablonok, .env, ' +
    'a store/ beallitasai, a sajat .claude-config plugin/skill/hook mappaid). Ezt csak a gazda vagy Brainy ' +
    'modosithatja: kerd Brainyt.',
  'too-long': `utvonal-kapu: egy utvonal- vagy minta-argumentum hosszabb ${MAX_PATH_CHARS} karakternel.`,
  hardlink: 'utvonal-kapu: a fajlnak tobb hard linkje van, igy egy vedett fajl masik neve lehet. Kerd Brainyt.',
  'outside-allow': 'utvonal-kapu: ide nem irhatsz. Irhato: a sajat mappad, a ~/worktrees/<id>, a temp mappak es ' +
    'a gazda altal felvett utak.' + ASK,
  'key-name': 'utvonal-kapu: kulcs-, token- vagy adatbazis-fajl (claudeclaw.db, .credentials.json, token, .agent-keys). ' +
    'Sub-agens ezt nem olvassa.',
  ancestor: 'utvonal-kapu: rekurziv kereses (Grep, Glob) a store/ vagy az agents/ mappa egy szulojen: igy azok is ' +
    'beolvasodnanak. Szukitsd a keresest egy konkret mappara.',
  'unknown-agent': 'utvonal-kapu: az agens-azonosito (a hook argumentuma) nem egy agents/<id> mappa. Kerd Brainyt.',
  'no-path': 'utvonal-kapu: a hivasban nincs utvonal.',
  'no-cwd': 'utvonal-kapu: relativ utvonal, de a munkamappa ismeretlen. Adj abszolut utat.',
  error: 'utvonal-kapu: belso hiba a vizsgalat kozben. Fail-closed: TILTVA. Kerd Brainyt.',
}

export function denyMessage(v, config) {
  let msg = DENY_MSG[v.reason] ?? DENY_MSG.error
  if (v.error) msg += ` (${v.error})`
  if (v.path) msg += ` Ut: ${String(v.path).slice(0, 300)}`
  if (config?.broken) msg += ` A store/${CONFIG_NAME} hibas (${config.broken}), ezert minden agens enforce modban, ` +
    'csak az alap engedely-listaval fut, amig a gazda ki nem javitja.'
  return msg
}

function deny(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason },
  }))
  process.exit(0)
}

function isInvokedDirectly() {
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === (process.argv[1] ? realpathSync(process.argv[1]) : '')
  } catch {
    return false
  }
}

if (isInvokedDirectly()) {
  // HOOKVERDICT1202: the main branch ran. The launcher lets an exit 0 through only with this mark. Loaded here, not
  // statically: a missing helper leaves no mark (the launcher then denies), it never breaks the gate itself.
  try { (await import('./gate-verdict.mjs')).markGateEntered() } catch { /* no helper, no mark */ }
  let mode = 'enforce' // until the config is read: an early crash denies
  process.on('uncaughtException', (err) => {
    if (mode === 'enforce') deny(`${DENY_MSG.error} (${String(err?.message ?? err).slice(0, 200)})`)
    process.exit(0)
  })
  const agent = String(process.argv[2] ?? '')
  const root = resolveProjectRoot(process.env, join(dirname(fileURLToPath(import.meta.url)), '..', '..'))
  const config = loadConfig(join(root, 'store', CONFIG_NAME))
  mode = resolveMode(config, agent)
  if (mode === 'off') process.exit(0)
  const logPath = join(root, 'store', SHADOW_LOG_NAME)
  let payload = null
  try {
    payload = JSON.parse(readFileSync(0, 'utf-8'))
  } catch (err) {
    if (mode === 'enforce') deny(`${DENY_MSG.error} (a hook bemenete nem JSON)`)
    try {
      appendShadowLog(logPath, { ts: new Date().toISOString(), agent, tool: null, path: null, reason: 'error: stdin is not JSON' })
    } catch { /* shadow never blocks */ }
    process.exit(0)
  }
  const v = applyGate(payload?.tool_name, payload?.tool_input, {
    agent, projectRoot: root, home: homedir(), config, cwd: payload?.cwd, logPath,
    bashSandboxPaths: loadBashSandboxPaths(join(root, 'store', BASH_SANDBOX_PATHS_NAME), agent),
  })
  if (v.decision === 'deny') deny(denyMessage(v, config))
  process.exit(0)
}
