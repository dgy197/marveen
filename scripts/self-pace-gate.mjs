#!/usr/bin/env node
// PreToolUse hard-gate: blocks SELF-PACE for sub-agents.
//
// Governance control (2026-06-26, after the autonom-kor incident: a sub-agent
// scheduled its own wakeups via ScheduleWakeup, fed itself prompts, and acted
// on a SELF-GENERATED "A) zárjuk le" decision -- dispatching real development
// -- while the operator slept. Two independent adversarial audits confirmed the
// root cause is the agent's own self-pace loop, not an external vector).
//
// A sub-agent must be INPUT-DRIVEN: it acts on operator / peer messages, never
// on prompts it scheduled for itself. This gate blocks every self-pace path:
//   - the Claude Code runtime tools ScheduleWakeup / CronCreate / CronList /
//     CronDelete / RemoteTrigger (the autonomous-loop machinery), AND
//   - the Bash escape routes that achieve the same self-injection: writing the
//     Claude scheduled_tasks.json directly, tmux send-keys into a session, or
//     creating/changing a dashboard schedule -- through /api/schedules with ANY
//     client, or by writing the scheduled-tasks store it lives in (Bash or the
//     native Write/Edit/NotebookEdit tools). See scheduleSurfaceDeny.
//
// Why a hook and not only a permissions deny-list: permissive profiles launch
// with --dangerously-skip-permissions. A whole-tool-name deny DOES survive that
// (deny is checked before the bypass allow), so the scaffold also adds these
// names to permissions.deny -- but the Bash-command routes can ONLY be caught
// by a PreToolUse hook, which runs regardless of permission mode. Defense in
// depth: deny-list for the tool names, this hook for the Bash routes (+ the
// names again, redundantly fail-closed).
//
// Wired into every sub-agent's .claude/settings.json by
// writeAgentSettingsFromProfile() (agent-scaffold.ts), guarded by
// name !== MAIN_AGENT_ID, re-applied on every spawn (respawn-safe).

import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { homedir, userInfo } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads'
import { joinShellLines, shellContext, CTX_CLASS } from './shell-line-join.mjs'
import { mcpFileTargets } from './hooks/mcp-file-targets.mjs'

// The allowlist this install's egress-gate.mjs reads (scripts/ -> repo root -> store/).
const DEFAULT_ALLOWLIST_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', 'store', 'egress-allowlist.json')

// Claude Code runtime self-pace / scheduling tools. A sub-agent has no
// legitimate need to schedule its own future turns -- it is input-driven.
const SELF_PACE_TOOLS = new Set([
  'ScheduleWakeup',
  'CronCreate',
  'CronDelete',
  'CronList',
  'RemoteTrigger',
])

// Bash command patterns that achieve self-pace by another route. These are
// tested per COMMAND SEGMENT (see splitSegments), so a token in one part of a
// compound command never trips a pattern that belongs to another part.
const SELF_PACE_BASH_PATTERNS = [
  // tmux pane injection -- every write-subcommand that can push keys/text/commands
  // into a pane (the actual incident vector), not just send-keys. [\s\S] (not
  // [^\n]) so an intra-segment newline cannot split the match.
  /\btmux\b[\s\S]*\b(send-keys|paste-buffer|run-shell|set-buffer)\b/i,
  // self-backgrounding that relaunches claude (nohup/setsid/disown + claude)
  /\b(nohup|setsid|disown)\b[\s\S]*\bclaude\b/i,
  // the loop slash-skill driven from a shell. `/loop` must be in SLASH-COMMAND
  // position -- a standalone token (segment-start / whitespace / quote before it,
  // whitespace / quote / end after it) -- never a PATH segment. The old
  // `\/loop\b` fired on any `loop`-prefixed path component whenever `.claude` was
  // in the same command (\bclaude\b matches the `.claude` in every memory/skill
  // path), so reading `.../memory/loop-stop-...md` or `~/.claude/skills/loop/...`
  // was denied (measured 2026-07-26, found by pg: Heli denied a harmless memory
  // read). Same bug class as the at/batch and launchctl fixes below: a keyword in
  // a PATH collided with a call pattern; the fix is to match the invocation SHAPE.
  // Every real form stays denied: `claude /loop 5m`, `claude -p "/loop x"`,
  // `claude '/loop'`, bare `claude /loop`.
  /\bclaude\b[\s\S]*(?:^|[\s'"])\/loop(?=[\s'"]|$)/i,
]

// OS-level schedulers + delayed exec (cron / launchd / systemd / at / batch): the
// shell route to the same self-pace the CronCreate tool-deny blocks at the runtime
// layer. Anchored to command position (segment start), but a leading wrapper is
// allowed before the binary -- sudo/env/command/nice, a VAR=val environment, and
// an absolute/relative path -- so `sudo crontab -r`, `/usr/bin/at now`,
// `PATH=/bin crontab -` are all caught. Trailing \b(?!-) so it never fires on
// "netstat" / "crontab-helper.sh"; (?!\s*=) so a bare NAME=value assignment
// (`at=$(...)`) is not mistaken for the `at` binary.
// The path-prefix branch must not START with an assignment (SELFPACEASSIGN1109). As
// `(?:\S*/)?` it swallowed a VARIABLE ASSIGNMENT too, because an assignment to an
// absolute path ends in a slash-separated word: in `SP=/tmp/.../scratchpad/batch;
// ls "$SP"` the prefix ate `SP=/tmp/.../scratchpad/` and left `batch` sitting at
// what looked like a command position -- AT_INVOCATION's end-of-segment branch then
// read it as a real batch(1) submit. Measured: the same `ls` was denied with the
// variable and allowed with the literal path, so an agent's choice of shell style
// had become a security decision. Same bug class as the at/batch, launchctl and
// /loop fixes above -- a keyword inside a PATH collided with a call pattern. An
// assignment prefix is already handled by the `[A-Za-z_]\w*=\S*\s+` alternative,
// which correctly demands the whitespace bash needs before the binary. Only a
// LEADING `NAME=` is refused: a directory name may contain `=` anywhere else, and
// `/tmp/d=1/at now` or `./a=b/crontab -` is a real scheduler call that must stay
// denied (excluding every `=` from the path, as a first draft did, let those through).
const SCHED_PREFIX = String.raw`(?:(?:[A-Za-z_]\w*=\S*|sudo|env|command|exec|nice|builtin|time)\s+)*(?:(?![A-Za-z_]\w*=)\S*/)?`
// The command-boundary anchor includes `(` so a $(...) command substitution
// (`X=$(crontab -)`) is caught, AND a backtick so a legacy `...` substitution
// (`X=`crontab -r``) is caught too -- both run the enclosed command in a shell
// context, so a scheduler binary immediately inside either is a real self-pace.
const SCHED_BOUNDARY = '[;&|(`]'
// `at` and `batch` are also ordinary English words, and splitSegments splits on
// NEWLINES -- so a PROSE line inside a multi-line commit body ("at least 80% of
// entries", "batch size is 50") lands at a segment start and looked exactly like
// the at(1)/batch(1) binaries. Measured 2026-07-25 (found by JogAsz): a heredoc
// commit message was denied for the words "at least"; the identical command
// passed after rewording that one line. The `-m "$(...)"` form is deliberately
// NOT blanked by stripGitCommitMessages (a real substitution could hide there),
// so the body does reach the splitter -- the fix belongs here, not there.
//
// For these two words ONLY, also require something that looks like an actual
// invocation: end of segment (a bare `batch` reads stdin -- still a real vector),
// a flag, an input redirect, or an at(1) TIMESPEC (which at(1) requires anyway,
// so a real submit can never omit it). crontab/launchctl/systemd-run keep the
// plain match: they are not English words, so prose cannot collide with them.
const AT_INVOCATION = String.raw`(?=\s*$|\s+-|\s*<|\s+(?:now|noon|midnight|teatime|today|tomorrow|next\b|\+\s*\d|\d{1,2}:\d{2}|\d{3,4}\b|\d{1,2}\s*(?:am|pm)\b|\d{1,2}[./]\d{1,2}|(?:mon|tue|wed|thu|fri|sat|sun)|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)))`
// `launchctl` needed the SAME narrowing, for a different reason than at/batch, and
// the comment above ("not English words, so prose cannot collide") was measured
// wrong on 2026-07-26 (found by Hacker). It is not an English word -- but the
// fleet's own heartbeats ORDER every agent to report `launchctl list | grep
// com.jarvis.channels` output, so a launchd JOB LABEL appears in prose constantly.
// splitSegments splits on `;`, so a report line "...; launchctl com.jarvis.channels
// PID 555" put `launchctl <label>` at a segment start and it read as a real
// invocation. His status message was denied; the finding is systemic, not his.
//
// The narrowing mirrors AT_INVOCATION: instead of enumerating dangerous
// subcommands (a denylist -- miss one and it is a hole), require the SHAPE of a
// real invocation. Every launchctl self-pace vector (load/bootstrap/submit/
// kickstart/start/enable/...) takes a SUBCOMMAND word first, so demand that the
// next token could be one: a bare lowercase word, no dot and no slash. A job
// label (`com.jarvis.channels`) and a path both fail that and pass through as
// prose. End-of-segment and a flag stay DENIED -- a bare `launchctl` is
// interactive, still a real vector.
const LAUNCHCTL_SUBCOMMAND = String.raw`(?=\s*$|\s+-|\s+[a-z][a-z-]*(?:\s|$))`
const SCHEDULER_RX = new RegExp(
  String.raw`(^|${SCHED_BOUNDARY}\s*)${SCHED_PREFIX}(?:(?:crontab|systemd-run)\b(?!-)(?!\s*=)|launchctl\b(?!-)(?!\s*=)${LAUNCHCTL_SUBCOMMAND}|(?:batch|at)\b(?!-)(?!\s*=)${AT_INVOCATION})`,
  'i',
)
// ...but allow a pure READ-listing of one's own schedule (parity with the store /
// schedule-API read exemptions): crontab -l, launchctl list/print, atq.
const SCHEDULER_READ_RX = new RegExp(String.raw`(^|${SCHED_BOUNDARY}\s*)${SCHED_PREFIX}(crontab\s+-l\b|launchctl\s+(?:list|print|dumpstate|blame|examine)\b|atq\b)`, 'i')

// Transient user unit exemption. A sub-agent's long test run started with setsid
// stays in the tmux-spawn scope cgroup, so a session restart kills it; a transient
// user unit (systemd-run --user --collect ...) runs outside that cgroup and
// survives. What the gate guards against is a SELF-TIMED FUTURE TURN, and an
// immediate unit with no timer option schedules nothing. So exactly ONE such
// invocation is allowed. The option check is an ALLOWLIST, not a denylist (same
// reasoning as the LAUNCHCTL_SUBCOMMAND comment: miss one dangerous option in a
// denylist and it is a hole). maskInertLiterals blanks quoted text, so the payload
// of `sh -c '...'` is invisible in the masked segments; the payload check therefore
// reads the RAW command text, never the masked text.
// Known limit: a deliberately hidden payload (a name assembled from variables, an
// encoded command, a script file) is not seen; the same is true of the existing
// setsid/nohup branch. The gate's threat model (see KNOWN LIMITATIONS near
// splitSegments) is a sub-agent that must not casually self-pace.
// StandardOutput/StandardError are left out on purpose: `file:PATH` makes systemd write
// PATH, and the store-write checks above only recognise a shell redirect as a write.
// A log goes through the payload instead: sh -c 'npm test > /tmp/x.log 2>&1'.
// RuntimeMaxSec is mandatory and bounded (whole seconds, 1 to TRANSIENT_UNIT_RUNTIME_MAX_SEC):
// without it, or with `infinity` or an empty value (which resets it to infinity),
// the unit is a process with no end the gate can see.
// TimeoutStopSec is left out for the same reason: when RuntimeMaxSec expires systemd sends
// SIGTERM and waits TimeoutStopSec before SIGKILL, so `infinity` lets a payload that
// ignores SIGTERM run on. Without it the user manager's default stop timeout applies.
// Environment, --setenv and -E are left out on purpose: they pass any variable name,
// and names such as BASH_ENV, ENV, NODE_OPTIONS, LD_PRELOAD, DYLD_*, PYTHONSTARTUP,
// PYTHONPATH or PATH make the payload's interpreter load code the payload check never reads.
// This puts the option channel in line with the existing known limit: a payload
// that runs a script file is not read either.
const TRANSIENT_UNIT_PROPERTIES = new Set([
  'WorkingDirectory', 'Nice', 'IOSchedulingClass', 'IOSchedulingPriority', 'CPUWeight', 'IOWeight',
  'CPUQuota', 'MemoryMax', 'MemoryHigh', 'TasksMax', 'RuntimeMaxSec',
])
const TRANSIENT_UNIT_RUNTIME_MAX_SEC = 7200
// A word ends at any character that cannot be part of a command name, so `${X}claude`
// is caught here as it is by the setsid/nohup branch's \bclaude\b.
const TRANSIENT_PAYLOAD_DENY_WORD_RX =
  /(?:^|[^A-Za-z0-9_-])(?:claude(?:-code)?|crontab|launchctl|systemd-run|at|batch|tmux|nohup|setsid|disown|sleep|watch|eval)(?=$|[^A-Za-z0-9_-])/i

// Split a string into shell words: [{ value (quotes removed), start (index of the
// word's first character, including an opening quote), expands (the word bash runs
// is not this text: `$` or a backtick outside single quotes, or a brace, glob or
// redirection character outside any quotes) }]; null if unterminated.
function transientShellWords(command) {
  const words = []
  const n = command.length
  let i = 0
  while (i < n) {
    if (command[i] === ' ' || command[i] === '\t') { i++; continue }
    const start = i
    let value = ''
    let expands = false
    while (i < n && command[i] !== ' ' && command[i] !== '\t') {
      const c = command[i]
      if (c === "'") {
        const end = command.indexOf("'", i + 1)
        if (end < 0) return null
        value += command.slice(i + 1, end)
        i = end + 1
      } else if (c === '"') {
        i++
        let closed = false
        while (i < n) {
          const d = command[i]
          if (d === '"') { closed = true; i++; break }
          if (d === '\\' && i + 1 < n && '"\\$`'.includes(command[i + 1])) {
            value += command[i + 1]
            i += 2
          } else {
            if (d === '$' || d === '`') expands = true
            value += d
            i++
          }
        }
        if (!closed) return null
      } else if (c === '\\') {
        if (i + 1 >= n) return null
        value += command[i + 1]
        i += 2
      } else {
        if ('$`{}*?[<>'.includes(c)) expands = true
        value += c
        i++
      }
    }
    words.push({ value, start, expands })
  }
  return words
}

export function transientUserUnitAllowed(command) {
  if (typeof command !== 'string' || /[\r\n]/.test(command)) return false
  // $'...' (ANSI-C) and $"..." quoting are not modelled by the word splitter below:
  // bash turns $'cl\x61ude' into `claude`, so a payload in that quoting gets no exemption.
  if (/\$['"]/.test(command)) return false
  const masked = maskInertLiterals(command)
  if (masked == null) return false
  if (/[;&|`<]|\$\(|>\(/.test(masked.replace(/\d*>&\d+/g, ' '))) return false
  const words = transientShellWords(command)
  if (words == null || words.length === 0) return false
  if (words[0].value !== 'systemd-run' || command.slice(words[0].start, words[0].start + 11) !== 'systemd-run') return false
  const FLAGS = new Set(['--user', '--collect', '-G', '--quiet', '-q', '--same-dir', '-d', '--wait', '--pipe', '-P'])
  const LONG_VALUE = new Set(['--unit', '--description', '--working-directory', '--nice', '--property'])
  const SHORT_VALUE = { '-u': '--unit', '-p': '--property' }
  let user = false
  let runtimeMax = false
  let collect = false
  let i = 1
  while (i < words.length && words[i].value.startsWith('-')) {
    const w = words[i].value
    i++
    if (w === '--') break
    if (FLAGS.has(w)) {
      if (w === '--user') user = true
      if (w === '--collect' || w === '-G') collect = true
      continue
    }
    let opt
    let val
    if (SHORT_VALUE[w] !== undefined) {
      opt = SHORT_VALUE[w]
    } else if (w.startsWith('--')) {
      const eq = w.indexOf('=')
      opt = eq < 0 ? w : w.slice(0, eq)
      if (!LONG_VALUE.has(opt)) return false
      if (eq >= 0) val = w.slice(eq + 1)
    } else {
      return false
    }
    if (val === undefined) {
      if (i >= words.length) return false
      val = words[i].value
      i++
    }
    if (opt === '--unit') {
      if (!/^[A-Za-z0-9][A-Za-z0-9_@:-]*(?:\.service)?$/.test(val)) return false
    } else if (opt === '--description' || opt === '--working-directory') {
      if (val === '') return false
    } else if (opt === '--nice') {
      if (!/^-?\d{1,2}$/.test(val)) return false
    } else {
      const m = /^([A-Za-z]+)=[\s\S]*$/.exec(val)
      if (!m || !TRANSIENT_UNIT_PROPERTIES.has(m[1])) return false
      if (m[1] === 'RuntimeMaxSec') {
        const text = val.slice(val.indexOf('=') + 1)
        if (!/^[1-9][0-9]{0,3}$/.test(text) || Number(text) > TRANSIENT_UNIT_RUNTIME_MAX_SEC) return false
        runtimeMax = true
      }
    }
  }
  if (!user || !collect || !runtimeMax || i >= words.length) return false
  // systemd-run reads options up to its first non-option argument ("+" getopt), so a
  // word bash still splits or expands there can turn into an option this loop never
  // saw: --description=x${IFS}--on-active=5m, {--on-active=5m,true}, an empty $X, or a
  // redirection that bash drops from argv (>/tmp/l --on-active=5m).
  if (words.slice(0, i + 1).some((w) => w.expands)) return false
  const rawPayload = command.slice(words[i].start)
  const joined = words.slice(i).map((w) => w.value).join(' ')
  for (const s of [rawPayload, joined]) {
    if (TRANSIENT_PAYLOAD_DENY_WORD_RX.test(s) || /\/api\//i.test(s) || /\$\(|`|</.test(s)) return false
  }
  return true
}

// The Claude self-schedule store. Blocked for WRITE on any route (a Bash write,
// or the native Write/Edit/NotebookEdit tool); a read/grep is legit diagnostics.
const SCHEDULE_STORE_RX = /scheduled_tasks\.json/i
// Write-intent shell tokens (redirect / tee / in-place edit / dd / copy-move).
const WRITE_INTENT_RX = /(>>?|\btee\b|\bsed\b[\s\S]*\s-i|\bdd\b|\bcp\b|\bmv\b)/i
// Dashboard schedule API, curl spelling only. A WRITE method (POST/PUT/PATCH/
// DELETE) creates/edits a self-paced cron; a GET is legit diagnostics. This pair
// never saw any other HTTP client -- see scheduleSurfaceDeny,
// which covers the API and its on-disk store for every client.
const SCHEDULE_API_RX = /\/api\/schedules\b/i
const HTTP_WRITE_RX = /(-X\s*(POST|PUT|PATCH|DELETE)|--request\s+(POST|PUT|PATCH|DELETE)|(^|\s)(--data\b|--data-\w+\b|-d\b))/i

// THE EGRESS ALLOWLIST IS A GATE ON THE SUB-AGENT ITSELF (EGRESSSELFEDIT824).
// store/egress-allowlist.json decides which hosts egress-gate.mjs lets through, and it
// was a plain writable file in the sub-agent's own tree: on 2026-08-24 a nested
// sub-agent added a domain to reach it and removed it afterwards. Its legitimate
// writers are the MAIN agent (on the owner's go) and the owner by hand -- neither runs
// this gate (it is wired for sub-agents only), so neither is affected.
//
// Native file tools: denied on the file name AND on the resolved real path, so a
// relative path or a symlink created earlier does not walk past the name check.
// Bash: FAIL-CLOSED. A segment that mentions the file may only be a plain READ
// (cat/grep/jq/...), and an output redirect in it may not point at the file. An
// interpreter (python/node/...), cp/mv/tee/sed/ln/... or anything else that names the
// file is denied, because whether it writes cannot be read off the command string.
//
// The same rule, same message, for store/extra-hooks.json and the local-hooks/ scripts it
// may name: the scaffold wires those into EVERY sub-agent's settings, so a sub-agent that
// could write either would run its code in the other agents' sessions.
//
// WHAT "MENTIONS" MEANS (EXTRAHOOKSGATE1020, review #2001). The Bash check is a text
// check, so it holds only for a command that SPELLS a protected name. "Spells" covers
// (protectedMention):
//   - the plain name, and the name after the shell's quote, backslash and $IFS removal,
//     after \xHH / \uHHHH / octal / %HH decoding and after literal string concatenation
//     in any language (lo''cal-hooks, ext""ra-hooks.json, 'extra-'+'hooks.json'), the
//     same spellings the schedule surface reads (scheduleSurfaceVariants);
//   - a variable assigned a literal in the same command ($D-hooks after D=local);
//   - a glob or brace word, or a word with an expansion this check cannot resolve (read
//     as `*`), that can match a protected name with at least three of its own literal
//     characters (*-hooks, ext*-hooks.json, $X-hooks), or that can match it at all
//     right under the real project root (local-hooks) or the real store dir (the json
//     files) -- the parent resolved through symlinks, relative to the hook's cwd and to
//     any literal cd earlier in the command (with the cwd AT the root or the store dir,
//     a word that starts with an unresolved expansion is read relative to it too);
//   - a program that names the files it creates itself (cp/mv/ln/install/rsync/tar/
//     unzip/cpio/patch, DIR_WRITERS) given the project root or the store dir itself as
//     an argument: the name it creates there is not in the command.
// Every one of these comparisons, and every path comparison in the file-tool branch,
// reads every nameForms() form of the text and denies if any matches: the raw text, and
// the folds a case-insensitive volume reads as the same name (see nameForms).
//
// WHAT IT DOES NOT COVER, and cannot from a command's text: a name the command never
// spells -- built at run time (chr(), base64, a `$(...)` that prints it, os.path.join of
// computed pieces), held in a script file the agent wrote in an earlier call or with the
// native Write tool and then runs, or written by a program not on that list (an
// interpreter, git apply / checkout, a build tool) into a directory under the root it
// picks itself. A sub-agent that WANTS to write one of these files can, because every
// agent runs as the same OS user: the files are in the same trust domain as every
// agent's own settings.json. This gate stops the casual and the spelled-out route. What
// it misses is made visible after the fact: the dashboard keeps a hash baseline of the
// egress allowlist and reports every change (src/egress-allowlist-baseline.ts), and it
// logs the sha256 of store/extra-hooks.json and of every script it names whenever it
// syncs the extras (logExtraHooksDigest in agent-scaffold.ts).
const ALLOWLIST_BASENAME = 'egress-allowlist.json'
const PROTECTED_BASENAMES = new Set([ALLOWLIST_BASENAME, 'extra-hooks.json'])
// The STORE objects, not the concept: the file and its history directory, or a glob that
// starts on the name (egress-allow*, egress-allowlist.*). A plain /egress[-_]?allow/ also
// matched this gate's own source and test names (egress-allowlist-baseline.ts), so no
// sub-agent could run, stage or diff them -- review on #1678.
// local-hooks as a whole path segment or word: not part of a longer name
// (my-local-hooks, local-hooks.md), but after any separator a language puts between
// pieces (`,` `(` `[` `+`), as in os.path.join(root, 'local-hooks', 'a.py').
const ALLOWLIST_MENTION_RX = /egress[-_]?allowlist(?:\.json|\.history)|egress[-_]?allow[\w.]*[*?[]|extra[-_]?hooks\.json|(?<![\w.-])local-hooks(?![\w.-])/i

// The fold every comparison of a protected name ALSO goes through (nameForms): the
// raw-text mention check, the glob match, the file-tool basename and path checks, and
// pathKey(). A case-insensitive volume (macOS APFS default) matches more than ASCII
// case: it reads U+017F LATIN SMALL LETTER LONG S as `s` and U+212A KELVIN SIGN as `k`
// (measured on APFS in U+0080..U+FFFF, review #2001 round 4: the only two code points
// there it treats as an ASCII letter; the astral planes were not measured).
// toLowerCase() maps the Kelvin sign but not the long s, which is already lower case,
// and a non-unicode /i regex matches neither, so extra-hook<U+017F>.json passed and
// landed as extra-hooks.json. NFKC maps both, and the lower-casing then folds ASCII case.
export function foldName(s) {
  return String(s ?? '').normalize('NFKC').toLowerCase()
}

// Every form a protected-name decision reads, and it denies if ANY of them matches. The
// fold only ADDS denials, it never replaces the raw reading, because a fold also takes
// spellings away: NFKC composes a combining mark into the letter before it
// (extra-hooks.json + U+0301 ends in U+0144, which `${V%?}` or [:-1] strips again at run
// time), and lower-casing shifts a bracket range's endpoints ([Z-z] covers `k`, [z-z]
// does not). In this order, fixed, so two keys compare form by form (sameKey):
//   0. the text as given;
//   1. lower-cased (the case-insensitive reading the round-3 fix compared);
//   2. foldName(), for the letters a case-insensitive volume reads as ASCII;
//   3. NFKD with the combining marks removed, lower-cased: a mark next to a name
//      (composed or not) does not hide it.
// On a case-sensitive volume the extra denials are look-alike names a sub-agent has no
// business writing either.
const COMBINING_MARK_RX = /\p{M}/gu
export function nameForms(s) {
  const raw = String(s ?? '')
  return [raw, raw.toLowerCase(), foldName(raw), raw.normalize('NFKD').replace(COMBINING_MARK_RX, '').toLowerCase()]
}
function mentionsProtectedName(text) {
  return nameForms(text).some((f) => ALLOWLIST_MENTION_RX.test(f))
}
const ALLOWLIST_READERS = new Set([
  'cat', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'jq', 'wc', 'ls', 'stat',
  'file', 'shasum', 'sha256sum', 'md5', 'md5sum', 'diff', 'cmp', 'echo', 'printf',
])
// Output redirects: `>`, `>>`, `>|`, `>&`, `>>&`, `&>`, `&>>`, `N>`. The target is the next word.
// `>&word` writes the file `word` (bash/zsh); `>&2`, `2>&1`, `>&-` match too, with a digit or `-` as the
// target, which no caller treats as a file.
const OUTPUT_REDIRECT_RX = /(?:&>>?|\d*>>?[|&]?)\s*([^\s;&|<>]+)/g

// `ctx` (optional): what protectedMention needs beyond the segment's own text, see
// protectedContext. Without it only the spelling variants are read.
// The mention is measured from EVERY cwd the command has passed, the caller's included (ctx.cwds, Samu 57529/57656):
// the segments follow each cd unconditionally, also one after || or && that may not run (`false && cd /tmp; cp a $f`
// passed from the root), so a cd followed wrongly can only make it stricter.
export function allowlistBashSegmentAllowed(seg, ctx) {
  const cwds = ctx?.cwds?.length ? ctx.cwds : [ctx?.cwd ?? null]
  return readOnlyMentionAllowed(seg, (text) => cwds.some((cwd) => protectedMention(text, ctx ? { ...ctx, cwd } : ctx)), ctx?.rgConfigNamed, ctx?.shadowed === true)
}

// MORE STORE FILES ARE GATES ON THE SUB-AGENT ITSELF (kanban c556a35a), and get the same
// treatment as the allowlist above:
//   egress-vendor-hosts-<agent>.json -- per-agent additions to the global list (AGENTEGRESS1111)
//   egress-vendor-hosts.json       -- the hosts bash-egress-parser lets curl/wget reach
//   config-overrides.json          -- dashboard settings; BASH_SANDBOX_AGENTS is one of them
//   bash-sandbox-write-paths.json  -- where a sandboxed agent may write (#2149)
//   email-standing-recipients.json -- an address on it (once activated) takes letters with
//                                     no per-letter approval (email-approval-gate.py)
//   email-standing-templates.json  -- the fixed letter texts (and their recipient binding) that such
//                                     an address may take on that route (card 8e800916)
//   .approval-bot-token, .approval-bot-key -- the owner's approval bot and the key its button data is
//                                     signed with (src/approval-bot.ts, #2160)
//   seeme-internal-numbers.json    -- numbers an SMS goes to without approval (scripts/sms/seeme-send.py,
//                                     card bba8ca34)
//   tool-path-gate.json            -- per-agent mode and write paths of the native file-tool gate
//                                     (scripts/hooks/tool-path-gate.mjs, card c83bbcd2 B0)
//   agent-send-exceptions.json     -- the named-script draft/send grants themselves, which a
//                                     sub-agent must not write for itself (card f2ccb0bb; v1.54.0 merge, U3)
// Their writers are the owner, the main agent and, for config-overrides.json, the dashboard
// process; none of them runs this gate. Unlike the allowlist, these have no hash baseline yet,
// so what this gate cannot see (a path built at runtime) is not reported after the fact.
const DEFAULT_STORE_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'store')
export const AGENT_VENDOR_HOSTS_RX = /^egress[-_]?vendor[-_]?hosts[-_][\w.-]+\.json$/i
export const PROTECTED_STORE_FILES = new Set([
  'egress-vendor-hosts.json',
  'config-overrides.json',
  'bash-sandbox-write-paths.json',
  'bash-sandbox-hosts.json',
  'email-standing-recipients.json',
  'email-standing-templates.json',
  'agent-send-exceptions.json',
  '.approval-bot-token',
  '.approval-bot-key',
  'seeme-internal-numbers.json',
  'tool-path-gate.json',
])
// The file, or a glob that starts on its name. The prefixes are long enough that this gate's
// and the features' own sources (bash-sandbox.ts, config-registry.ts) stay out of it; the
// approval-bot files need their leading dot, so a source or doc named approval-bot-key-*.md or a
// glob over src/approval-bot* stays out too.
const PROTECTED_MENTION_RX =
  /(?:egress[-_]?vendor[-_]?hosts(?:[-_][\w.-]*)?|config[-_]?overrides|bash[-_]?sandbox[-_]?write[-_]?paths|bash[-_]?sandbox[-_]?hosts|email[-_]?standing[-_]?(?:recipients|templates)|seeme[-_]?internal[-_]?numbers|agent[-_]?send[-_]?exceptions|tool[-_]?path[-_]?gate)\.json|\.approval[-_]?bot[-_]?(?:token|key)\b|(?:egress[-_]?vendor|config[-_]?overrid|bash[-_]?sandbox[-_]?write|bash[-_]?sandbox[-_]?h|email[-_]?standing|seeme[-_]?internal|\.approval[-_]?bot|agent[-_]?send|tool[-_]?path[-_]?g)[\w.-]*[*?[]/i

// v1.50.0 merge (card 502aae6b): upstream reads `git grep` as a plain read (EGRESSFP1106 (c)). The fork's gate denied a
// `git grep ... <protected file>` (git is no reader here), and the merge rule is 0 deny->allow against the fork: so it
// stays DENIED until the owner decides. Flip to true to take upstream's narrow reading (gitGrepReadOnly stays exported).
const GIT_GREP_IS_READ = false

// One rule for every protected store object: a segment that mentions it may only be a plain
// READ, and no output redirect in it may point at it (or at a target built at runtime).
// `mentions(text)` says whether a text names the protected object.
// `rgConfigNamed`: the WHOLE command names RIPGREP_CONFIG_PATH (an export or an assignment in another segment
// reaches rg too, Dani 71589), so rg is no read anywhere in it.
// `shadowed` (card ff8723f2 A1, upstream GATESHADOW1130/1210): the WHOLE command can make a reader name run something
// else (readerShadowed), so a segment that mentions the object is no read, whatever its first word.
function readOnlyMentionAllowed(seg, mentions, rgConfigNamed = false, shadowed = false) {
  const s = String(seg ?? '').trim()
  if (!mentions(s)) return true
  if (shadowed) return false
  const words = s.split(/\s+/)
  let i = 0
  while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i])) i++ // leading VAR=x
  const cmd = (words[i] ?? '').replace(/^.*\//, '')
  // `git grep` reads too (EGRESSFP1106 (c)), in the narrow form gitGrepReadOnly accepts; a leading VAR=x in front of
  // git (GIT_PAGER, GIT_CONFIG_PARAMETERS, ...) can make it run a program, so then it is not a read.
  const gitRead = GIT_GREP_IS_READ && cmd === 'git' && i === 0 && gitGrepReadOnly(words.slice(i + 1))
  if (!ALLOWLIST_READERS.has(cmd) && !gitRead) return false
  // rg runs a program with --pre (EGRESSFP1106, Samu 71567), and a RIPGREP_CONFIG_PATH prefix can bring --pre in from
  // a file: then it is not a read.
  if (cmd === 'rg' && (rgConfigNamed || !rgReadOnly(words.slice(i + 1), i > 0))) return false
  // A command substitution inside the read runs a command of its own: each piece after a `$(` or a backtick (to its
  // `)`, the naive segments may have cut it) is measured with this same rule (Dani 57649: `echo $(cp /tmp/a
  // <allowlist>)` passed as a read).
  if (/\$\(|`/.test(s)) {
    for (const piece of s.split(/\$\(|`/).slice(1)) {
      const inner = piece.split(')')[0].replace(/^["'\s]+|["'\s]+$/g, '')
      if (inner && !readOnlyMentionAllowed(inner, mentions, rgConfigNamed, shadowed)) return false
    }
  }
  for (const m of s.matchAll(OUTPUT_REDIRECT_RX)) {
    const target = m[1]
    if (/^&?\d+$/.test(target) || target === '/dev/null') continue // 2>&1, >/dev/null
    if (mentions(target) || /[$`]/.test(target)) return false
  }
  return true
}

export function protectedStoreBashSegmentAllowed(seg, ctx) {
  return readOnlyMentionAllowed(seg, (text) => PROTECTED_MENTION_RX.test(text), ctx?.rgConfigNamed, ctx?.shadowed === true)
}

// HMACINBOUND1125 (Dani, #3117 review 1; ported from upstream v1.54.0, card 31fbe508 FIX-B): the key the server signs
// agent_messages rows with is a SECRET, not a setting. A sub-agent that reads it can sign a row in the owner's voice,
// so a Bash segment that names it is denied even as a plain read (the #2876 secret-store pattern). The native Read tool
// is stopped by the settings deny (SUBAGENT_INBOUND_SIG_KEY_DENY in agent-scaffold.ts); a write by any agent by
// db-write-gate's protected paths.
//
// #3117 review (Samu): read on the segment as written AND with its shell quoting removed (quotes and backslashes split
// a name without changing what the shell opens: `.inbound''-sig-key`, `.inbound"-sig"-key`, `.inbound\-sig-key`), and
// every glob word is matched against the file's name as the shell or find would (`store/.inb*key`, `-name '.inbound*'`).
// A variable set to a literal earlier in the same command is substituted first (definiteAssignments).
// THE LIMIT: a text brake, not an OS boundary. A name built at run time in a way the gate cannot resolve (a variable
// from another command or the environment, a command substitution), a string built inside an interpreter, or a reader
// that is never told the name (`grep -r . store/`, `xargs`) passes. The same class: a read of the whole store directory
// without the name carries the key too (`cp -r store/ x`, `grep -ra . store/`, `zip -r x store/`; `tar` is denied, but by
// db-write-gate, not by this rule). inbound-sig.test.ts lists them as documented passes. The key is a file of the same
// OS user, as src/inbound-sig.ts says.
//
// SIGNKEYGATE1223 (v1.58.0, DENY-ONLY on top of the reading above): the words the shell makes are read too (operators, brace
// lists, substitutions; shellMadeText), the text inside a `${x:-...}` as a part of its word (parameterTextNamesKey), and a
// glob without a leading dot counts when the command names a setting that lets one match a dotfile (globsMatchDots). A
// setting switched on in the user's shell rc is not visible here. NOT taken over: upstream's exceptions for harmless words
// (GATEHMACFP1223: a find -path pattern elsewhere, a lone `.*` in a grep or sed pattern), which would open a deny.
const INBOUND_SIG_KEY_NAME = '.inbound-sig-key'
const INBOUND_SIG_KEY_MENTION_RX = /\.inbound[-_]?sig[-_]?key\b|\.inbound[-_]?sig[\w.-]*[*?[]/i

/** A shell glob (one path component) as an anchored regex: `*`, `?` and `[...]` classes, case-insensitive. */
function globComponentRegex(glob) {
  let rx = ''
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]
    if (c === '*') rx += '.*'
    else if (c === '?') rx += '.'
    else if (c === '[') {
      const end = glob.indexOf(']', i + 2)
      if (end < 0) { rx += '\\['; continue }
      const body = glob.slice(i + 1, end).replace(/^!/, '^').replace(/\\/g, '\\\\')
      rx += `[${body}]`
      i = end
    } else rx += c.replace(/[.+^${}()|\\]/g, '\\$&')
  }
  try { return new RegExp(`^${rx}$`, 'i') } catch { return null }
}

const bareWord = (w) => w.replace(/\$(?=['"])|["'\\]/g, '')
const QUOTED_RX = /\\[\s\S]|'[^']*'|"(?:\\[\s\S]|[^"\\])*"/g

const OPERATORS_RX = /[<>&|;]+|[()]/y
/** A `.*` at the end or the start of a text pattern (`'(.*?)x'`, `'sub(".*"; "")'`), not one under a store folder. */
const PATTERN_END_RX = /(?<!(?:^|\/)store\/)\.\*\??\/*["']?$/
const PATTERN_START_RX = /^["']?\.\*/
/** What a word that names a path from the root can start with. */
const ROOT_PATH_START_RX = /^[\/"'\\{]/

/** The text with its words set apart the way the shell makes them: the checks below cut at blanks only, the shell at its
 *  operators too (`(cat .inb*)`, `<.inb*`, `.inb*>x`), and it writes a brace list out (`store/{.inb*,x}`). What stands in
 *  `$(...)`, `<(...)` or backquotes, quoted or not, goes behind the word it is a part of, and `$_` holds its place there.
 *  A quoted string may be the script of another shell (`bash -c '...'`): if it has an operator or a brace list, its words as
 *  a script (`script`) follow behind a `;`; there a `.*` at an operator is taken for a text pattern. null: a quote does not close,
 *  or too many substitutions do not. */
function shellMadeText(text, script = false, depth = 0) {
  if (depth > 20) return null
  const out = []
  const scripts = []
  let word = ''
  let behind = []
  let unclosed = 0
  const end = () => {
    if (word) out.push(...writtenOut(word))
    out.push(...behind)
    word = ''
    behind = []
  }
  // a substitution that opens at k: its text goes behind the word; the index of its end, -1 when it does not close, null
  // when its text cannot be read (then nor can the whole: trying the ones inside it again would double per level)
  const taken = (k) => {
    const from = k + (text[k] === '`' ? 1 : 2)
    const e = text[k] === '`' ? text.indexOf('`', from) : substEnd(text, from)
    if (e < 0) return -1
    // the closing backquote of a cut pair pairs with the next one (`` `cd store; pwd`/.x* `true` ``): the rest of a word too
    const rest = text[k] === '`' && ROOT_PATH_START_RX.test(text[from]) ? '$_' : ''
    const inner = shellMadeText(rest + text.slice(from, e), script, depth + 1)
    if (inner === null) return null
    behind.push('(', inner, ')')
    return e
  }
  const quoted = (body) => {
    word += body.replace(/[{},]/g, (c) => QUOTED_BRACE[c])
    if (!/[*?[]/.test(body) || !/[<>&|;(){`]/.test(body)) return
    const inner = shellMadeText(body.slice(1, -1).replace(/\\([\\"`$])/g, body[0] === '"' ? '$1' : '$&'), true, depth + 1)
    if (inner !== null) scripts.push(';', inner)
  }
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '\\') { quoted(text.slice(i, ++i + 1)); continue }
    if (c === "'") {
      const e = text.indexOf("'", i + 1)
      if (e < 0) return null
      quoted(text.slice(i, e + 1))
      i = e
      continue
    }
    if (c === '"') {
      let body = c
      for (i++; i < text.length && text[i] !== '"'; i++) {
        const e = text[i] === '`' || text.startsWith('$(', i) ? taken(i) : 0
        if (e === null || e < 0) return null
        if (e) { body += '$_'; i = e } else body += text[i] === '\\' ? text.slice(i, ++i + 1) : text[i]
      }
      if (i >= text.length) return null
      quoted(`${body}"`)
      continue
    }
    if (c === '`' || (/^[$<>]\(/.test(text.slice(i, i + 2)) && !(script && PATTERN_START_RX.test(text.slice(i + 2, i + 5))))) {
      const e = taken(i)
      word += '$_'
      // each unclosed one costs a walk to the end of the text: past a handful the text is read without its words
      if (e === null || (e < 0 && ++unclosed > 20)) return null
      // the split cut inside it (`x=$(find . | wc -l)`): what follows is its text
      if (e < 0) { end(); out.push('(') }
      // or it is the closing one of a cut pair (`` `cd store; pwd`/.x* ``): what follows belongs to its word
      if (e < 0 && c === '`' && ROOT_PATH_START_RX.test(text[i + 1] ?? '')) word = '$_'
      i = e < 0 ? i + (c === '`' ? 0 : 1) : e
      continue
    }
    if (/\s/.test(c)) { end(); continue }
    OPERATORS_RX.lastIndex = i
    const op = OPERATORS_RX.exec(text)?.[0]
    if (!op) { word += c; continue }
    i += op.length - 1
    if (script && (PATTERN_END_RX.test(word) || PATTERN_START_RX.test(text.slice(i + 1, i + 4)))) { word += op; continue }
    end()
    out.push(op)
    // the split cut inside `$(cd store; pwd)/.x*`: what stands against the `)` is the rest of a word, no path of its own
    if (op === ')' && ROOT_PATH_START_RX.test(text[i + 1] ?? '')) word = '$_'
  }
  end()
  return [...out, ...scripts].join(' ')
}

const QUOTED_BRACE = { '{': '\ue000', '}': '\ue001', ',': '\ue002' }

/** The words a brace list makes of this one, when a glob may be in it; more than the cap: as if one were `.*`. */
function writtenOut(word) {
  const all = /[*?[$]/.test(word) && word.includes('{') ? expandBraces(word, BRACE_EXPANSION_CAP) ?? [word, '.*'] : [word]
  return all.map((w) => w.replace(/[\ue000-\ue002]/g, (c) => '{},'[c.charCodeAt(0) - 0xe000]))
}

/** shellMadeText for a text whose quotes are not certain (a piece the naive split cut inside a quote): every quote is dropped.
 *  The words as they stand stay in front: an operator inside a bracket glob (`.[!<]*`) cuts no word. */
const looselyMadeText = (text) => bareWord(text) + ' ' + bareWord(text).replace(/(?<!(?<!store\/)\.\*\??\/*)[<>&|;()`]+(?!\.\*)/g, ' $& ').split(/\s+/).flatMap(writtenOut).join(' ')

// SIGNKEYGATE1223: the text a `${name...}` carries in the command itself, which the shell may put in its place: after
// `:-`, `:=`, `:+` (and without the colon), and as the replacement of `/pattern/text`; zsh's flags and nested names too.
const PARAMETER_TEXT_RX = /(?:\([^)\s]{0,64}\))?[!#~=^+]*?(?:\w+|\$\{[^{}]{0,200}\}|\$\([^()]{0,200}\)|[@*#?$!-])?(?:\[[^\]]{0,64}\])?(::=|:?[-=+]|(?::(?:g?s)?)?\/)/y
const PARAMETER_REF_RX = /\$(?:[A-Za-z_]\w*|[\d@*#?$!-])/y
const GLOB_CLASS_RX = /\[[!^]?\]?(?:\[:\w{1,9}:\]|[^\]\s{}$]){0,64}\]/y
const FIND_NAME_OPTION_RX = /^-(?:i?name|i?path|i?wholename)$/
const NAME_WALK_DEPTH = 100

/** Can a word of this text (quotes removed) be the key's name through the text inside a `${...}`? Each such expansion is read
 *  as that text, and as nothing where it may be empty, next to whatever stands beside it: `store/.i${x:-nb}*`,
 *  `.in${x:+q}b*`. The walk keeps the set of positions in the name the word may have reached (`at`, one bit each), so many
 *  expansions in one word cost no more than a few. `dots`: a glob matches a leading dot. A word with no such expansion is
 *  not judged here. */
function parameterTextNamesKey(text, dots) {
  const name = INBOUND_SIG_KEY_NAME
  let at = 1
  let found = false
  let inText = false // inside the text of an expansion
  let seen = false // such a text is a part of this path component
  let free = dots
  let word = ''
  let open = 0
  let inClass = false // in a `[...]` that a `${...}` cuts: it stands for any one letter
  const step = (fits, from = 0) => {
    let next = 0
    for (let p = from; p < name.length; p++) if ((at >> p) & 1 && fits(name[p])) next |= 2 << p
    at = next
  }
  const star = () => {
    let p = free ? 0 : 1
    while (p <= name.length && !((at >> p) & 1)) p++
    at = p > name.length ? 0 : (2 << name.length) - (1 << p)
  }
  const endWord = () => {
    if (seen && at >> name.length) found = true
    at = 1
    seen = inText
  }
  const expansion = (t, i, depth) => {
    const before = at
    const outer = inText
    PARAMETER_TEXT_RX.lastIndex = i
    const m = PARAMETER_TEXT_RX.exec(t)
    if (!m) {
      // a value the command does not spell (`${x}`, `${x%.*}`) is part of no name here
      const end = walk(t, i, '}', depth)
      at = 0
      return end + 1
    }
    const replaces = m[1].endsWith('/')
    at = replaces ? 0 : before
    inText = seen = true
    let end = walk(t, i + m[0].length, replaces ? '}/' : '}', depth)
    while (t[end] === '/') {
      at = before | 1
      end = walk(t, end + 1, '}/', depth)
    }
    if (!/^::?=|^:-/.test(m[1])) at |= before // those two put their text wherever the value is empty
    inText = outer
    return end + 1
  }
  const list = (t, i, closers, depth) => {
    const before = at
    let all = 0
    do {
      at = before
      i = walk(t, i + 1, `,}${closers}`, depth)
      all |= at
    } while (t[i] === ',')
    at = all
    return t[i] === '}' ? i + 1 : i
  }
  function walk(t, i, closers, depth) {
    if (depth > NAME_WALK_DEPTH) { found = true; return t.length }
    while (i < t.length && !found && !closers.includes(t[i])) {
      const c = t[i]
      PARAMETER_REF_RX.lastIndex = GLOB_CLASS_RX.lastIndex = i
      let m
      if (t.startsWith('${', i)) { word += c; i = expansion(t, i + 2, depth + 1); continue }
      if ((m = PARAMETER_REF_RX.exec(t))) { at = 0; word += c; i += m[0].length; continue }
      if (c === '{' && depth < NAME_WALK_DEPTH / 2 && /\S/.test(t[i + 1] ?? '')) { i = list(t, i, closers, depth + 1); continue }
      if (/[\s;|&<>()`]/.test(c)) {
        endWord()
        inClass = false
        if (word || /\S/.test(c)) free = dots || (/\s/.test(c) && FIND_NAME_OPTION_RX.test(word))
        word = ''
      } else if (c === '/') { at = 1; seen = inText; inClass = false }
      else if (inClass) inClass = c !== ']'
      else if (c === '=') at = 1
      else if (c === '{') open++
      // one that closes no `{ ...}` is left over from a `${...}` that was cut, or whose end was read too early
      else if (c === '}') open > 0 ? open-- : (seen = true)
      else if (c === '*') star()
      else if (c === '?') step(() => true, free ? 0 : 1)
      else if (c === '[' && (m = GLOB_CLASS_RX.exec(t))) {
        const rx = m[0].includes('[:') ? null : globComponentRegex(m[0])
        step((n) => !rx || rx.test(n), free ? 0 : 1)
        i += m[0].length - 1
      } else if (c === '[' && /\S/.test(t[i + 1] ?? '')) { step(() => true, free ? 0 : 1); inClass = true }
      else step((n) => n === c.toLowerCase())
      word += /\s/.test(c) ? '' : c
      i++
    }
    return i
  }
  walk(text, 0, '', 0)
  endWord()
  return found
}

// The settings that let a shell glob match a leading dot, read the way the shells read their names (case, `_`, `-` and quotes
// ignored): bash's dotglob and GLOBIGNORE, zsh's GLOB_DOTS (also `-4`, and a `(D)` behind a glob), ksh's FIGNORE.
const DOT_GLOB_OPTION_RX = /dotglob|globdots|globignore|fignore/i
const ZSH_DOT_FLAG_RX = /\b(?:zsh|set|setopt)\s(?:[^;|&\n]{0,200}\s)?-[A-Za-z0-9]{0,20}4/
// A `(...)` behind a glob, up to its first blank or parenthesis; with a `|` in it, it is a pattern (`'*(MODEL|DATE)'`).
const ZSH_QUALIFIER_RX = /(?:[*?\]}][^\s;|&<>()]{0,200}|\))\((?:#q)?([^\s()|]{0,200})(?!\|)[\s()]/g
// D is a flag of its own there, behind other flags or behind the `:text:` of one
const ZSH_DOT_QUALIFIER_RX = /^[-\/F.@=p*%rwxAIERWXstfSedlUGugamcLMTNnYOo\d^,+[\]]*D|:.*D/
const globsMatchDots = (command) => DOT_GLOB_OPTION_RX.test(command.replace(/[-_'"\\]/g, ''))
  || ZSH_DOT_FLAG_RX.test(command) || [...command.matchAll(ZSH_QUALIFIER_RX)].some((m) => ZSH_DOT_QUALIFIER_RX.test(m[1]))

/** `fragment`: the segment may start inside a quote. `dots`: globsMatchDots of the command. `_ownText` and `_part` keep
 *  upstream's call shape: they only feed the exceptions that are not taken over. */
export function inboundSigKeyBashSegmentAllowed(seg, definite, _ownText = false, _part = false, fragment = false, dots = false) {
  return inboundSigKeyWrittenAllowed(seg, definite) && inboundSigKeyMadeAllowed(seg, definite, fragment, dots)
}

/** The key's name through the words the shell makes of the segment (upstream's reading, v1.58.0). */
function inboundSigKeyMadeAllowed(seg, definite, fragment, dots) {
  const written = String(seg ?? '')
  // every check below needs a glob character or an expansion
  if (!/[*?[$`]/.test(written)) return true
  if (/[{}]/.test(bareWord(substituteDefinite(written, definite)))) {
    // a quoted brace closes no `${`: read once as such, and once with every quote dropped (the script of another shell)
    const quotedBraces = written.replace(QUOTED_RX, (q) => (q.includes('${') ? q : q.replace(/[{},]/g, '\ue000')))
    if ([written, quotedBraces].some((t) => parameterTextNamesKey(bareWord(substituteDefinite(t, definite)), dots))) return false
  }
  const made = fragment ? null : shellMadeText(written)
  const words = bareWord(substituteDefinite(made ?? looselyMadeText(written), definite)).split(/\s+/).filter(Boolean)
  return keyNameGlobsAllowed(words, INBOUND_SIG_KEY_NAME, dots) && inboundSigFileOptGlobsAllowed(words)
}

/** Our reading of the segment as it is written. */
function inboundSigKeyWrittenAllowed(seg, definite) {
  // A variable the same command set to a literal earlier (`F=.inbound-sig; cat store/$F-key`) is read as its value,
  // the definiteAssignments the other protected-file checks use (Dani, #3117 delta).
  const raw = substituteDefinite(String(seg ?? ''), definite)
  const unquoted = raw.replace(/\$(?=['"])|["'\\]/g, '')
  if (INBOUND_SIG_KEY_MENTION_RX.test(raw) || INBOUND_SIG_KEY_MENTION_RX.test(unquoted)) return false
  const braced = braceReadings(raw, unquoted)
  if (!braced || braced.flat().some((w) => INBOUND_SIG_KEY_MENTION_RX.test(w))) return false
  return [unquoted.split(/\s+/), shellCutWords(raw, unquoted), braceFragments(unquoted), ...braced].every((words) =>
    keyNameGlobsAllowed(words, INBOUND_SIG_KEY_NAME) && inboundSigFileOptGlobsAllowed(words))
}

// Card 41938397: the name rules also read the words the SHELL cuts at an unquoted `< > ( ) | ; &` (`cat x/.tvmi-r*>out`,
// `(npx tsx scripts/tvmi*)`), next to the whitespace cut, which stays: deny-only. Quoted metachars do not cut (a
// `grep -E 'x(.*)y'` keeps its word); unresolvable quoting cuts at every metachar (fail closed, as globRefs does).
function shellCutWords(raw, unquoted) {
  const qw = quotedWords(raw.replace(/\$(?=['"])/g, '')) // `$'..'`/`$".."` lose the `$` as in `unquoted` (BE C6: x/$'.tv'mi-r*>o)
  return qw ? qw.map((w) => w.map((x) => x.c).join('')) : unquoted.split(/[\s<>()|;&]+/)
}

// Card 2f7a4237: more readings, the words after the shell's BRACE expansion (`x/{<name glob>,y}`, and a name only braces
// spell). Deny-only: the two readings above stay as they are. `live`: the words with a quoted or escaped brace or comma
// blanked, so it cannot break the real group (`{\},<glob>}`); `cut` and `ws`: quoted braces expanded too (`sh -c '...'`,
// and rg expands the braces of a -g value itself), except in a quoted word with blanks that is no option value (`ws` has
// its pieces). A substitution inside a group may hold blanks (`{$(echo a),<glob>}`), so the text is also read with each
// one blanked. `pairs`: every expansion after its original previous word, so each one is seen as the value of `-g` / `-name`.
// Past the cap: null (deny) when the shell itself would expand that many words; for quoted text (compact JSON, inline code)
// the word stays unexpanded: THE LIMIT, the same class as a name built inside an interpreter.
function braceExpansions(word) {
  // a `{` that never closes is no group (blanked here, so the expander does not rescan it each time); no name holds a
  // digit, so a number range counts as one digit (`f{1..5000}` is no overflow)
  const open = [], cs = [...word]
  cs.forEach((c, i) => { if (c === '{') open.push(i); else if (c === '}') open.pop() })
  for (const i of open) cs[i] = '('
  const w = cs.join('').replace(/\{(-?\w+\.\.-?\w+)\.\.-?\d+\}/g, '{$1}').replace(/\{-?\d+\.\.-?\d+\}/g, '0')
  return w.includes('{') ? expandBraces(w, BRACE_EXPANSION_CAP)?.reverse() ?? null : [w] // the shell's order (`rg {-g,X}`)
}
/** Review round 2: expansion imitates the shell and always misses a rarer form (`{$((1 + 2)),<glob>}`, an escaped brace in
 *  `sh -c` text). So in a text with a brace every piece between braces, commas and metachars is a word too, deny-only.
 *  A bare `.*` piece is left out: it names no file, and it is everyday regex text. */
function braceFragments(unquoted) {
  return unquoted.includes('{') ? unquoted.split(/[\s{},;|&<>()`]+/).filter((w) => !/(?:^|\/)\.[*?]+\/*$/.test(w)) : []
}
/** The expanded readings, each a word list; null = the shell would expand past the cap. */
function braceReadings(raw, unquoted) {
  if (!unquoted.includes('{')) return []
  const pairs = [], out = [pairs]
  const expand = (words) => out.push(words.flatMap((w, i) => {
    if (!w.includes('{')) return [w]
    const alts = (braceExpansions(w) ?? [w]).filter(Boolean) // the shell drops an empty expansion (`rg {-g,} X`)
    if (i > 0) for (const a of alts) pairs.push(words[i - 1], a)
    return alts
  }))
  expand(unquoted.split(/\s+/))
  let blanked = raw
  for (let prev = ''; prev !== blanked;) { prev = blanked; blanked = blanked.replace(/\$\([^()]*\)|`[^`]*`|\$\{[^{}]*\}/g, '_') }
  for (const text of new Set([raw, blanked])) {
    const qw = quotedWords(text.replace(/\$(?=['"])/g, ''))
    const cut = shellCutWords(text, text.replace(/\$(?=['"])|["'\\]/g, ''))
    const live = qw?.map((w) => w.map((x) => (x.q && /[{},]/.test(x.c) ? '_' : x.c)).join('')) ?? cut
    if (live.some((w) => !braceExpansions(w))) return null
    const isValue = (i) => (inboundSigFileOpt(cut[i]) ?? inboundSigFileOpt(cut[i - 1] ?? '')) !== undefined
    expand(live)
    expand(cut.map((w, i) => (qw && /\s/.test(w) && !isValue(i) ? live[i] : w)))
  }
  return out
}

function keyNameGlobsAllowed(words, name, dots = false) {
  for (let i = 0; i < words.length; i++) {
    const w = words[i]
    if (!/[*?[]/.test(w)) continue
    const last = w.replace(/\/+$/, '').split('/').pop() ?? ''
    // A shell glob reaches a dotfile only when its last component starts with a dot or a setting says so (`dots`);
    // find's -name / -iname / -path match the leading dot with any pattern.
    const afterFindName = /^-(?:i?name|i?path|i?wholename)$/.test(words[i - 1] ?? '')
    if (!afterFindName && !dots && !last.startsWith('.')) continue
    const rx = globComponentRegex(last)
    if (rx && rx.test(name)) return false
  }
  return true
}

// Card 06497daa 2a N2 (ours): the tvmi receipt key (src/web/tvmi-candidate/receipt-key.ts), the inbound key's deny class.
// The name is built from pieces so this source does not name it. Besides the name (quoting removed, globs matched as
// above) the home key DIRECTORY is denied: `<x>/Library/<Application Support>/<Marveen>` as three consecutive path
// components, each a literal or a glob (no window, no length cap). An absolute `/Library/...` (the system mxd-run
// sockets live there) is not the home dir and passes. THE LIMIT is the inbound rule's: a name built at run time
// (`cd ~/Library/Application\ Support && ls Marveen`, a variable from the environment, `$(...)`) passes.
const TVMI_RECEIPT_KEY_NAME = ['.tvmi', 'receipt', 'key'].join('-')
// 2b: the high-water record (`.tvmi` + `-high` + `water`, dot-anchored) and its owner script, only as `...reconcile.ts`
// (the `tvmi-highwater*.test.ts` names stay nameable); a glob that reaches the script: tvmiReconcileGlob below.
const TVMI_HIGHWATER_NAME = ['.tvmi', 'highwater'].join('-')
const TVMI_RECEIPT_KEY_MENTION_RX = /\.tvmi[-_]?receipt[-_]?key\b|\.tvmi[-_]?receipt[\w.-]*[*?[]|\.tvmi[-_]?high[-_]?water|tvmi[-_]?highwater[-_]?reconcile\.ts\b/i
// 2b review E1: a glob that can expand to the owner script runs it (`scripts/tvmi*`, `tvmi-h*` in scripts/): its last
// component matches the script name and its directory matches `scripts` (no dir or an unresolvable `..`: only with a literal tvmi, so
// `*.ts` stays allowed; a cwd-relative bare glob is the documented limit). Test-dir globs stay allowed.
const TVMI_RECONCILE_SCRIPT = ['tvmi', 'highwater', 'reconcile.ts'].join('-')
function tvmiReconcileGlob(w) {
  if (!/[*?[]/.test(w)) return false
  const parts = w.replace(/\/+$/, '').split('/'), last = parts.pop() ?? ''
  // `..` drops the component before it, as the 2a dir rule does (`scripts/hooks/../x`); only an unresolvable leading `..` stays.
  const dir = parts.reduce((a, c) => (!c || c === '.' ? a : c === '..' && a.length && a[a.length - 1] !== '..' ? (a.pop(), a) : (a.push(c), a)), []).pop()
  return !!globComponentRegex(last)?.test(TVMI_RECONCILE_SCRIPT) && ((dir === undefined || dir === '..') ? /tvmi/i.test(last) : !!globComponentRegex(dir)?.test('scripts'))
}
export function tvmiReceiptKeyBashSegmentAllowed(seg, definite) {
  const raw = substituteDefinite(String(seg ?? ''), definite)
  const unquoted = raw.replace(/\$(?=['"])|["'\\]/g, '')
  if (TVMI_RECEIPT_KEY_MENTION_RX.test(raw) || TVMI_RECEIPT_KEY_MENTION_RX.test(unquoted)) return false
  const cut = shellCutWords(raw, unquoted), braced = braceReadings(raw, unquoted)
  if (!braced || braced.flat().some((w) => TVMI_RECEIPT_KEY_MENTION_RX.test(w))) return false
  const pieces = braceFragments(unquoted)
  if (!keyNameGlobsAllowed(pieces, TVMI_RECEIPT_KEY_NAME) || !keyNameGlobsAllowed(pieces, TVMI_HIGHWATER_NAME)) return false
  for (const words of [unquoted.split(/\s+/), cut, ...braced]) {
    if (!keyNameGlobsAllowed(words, TVMI_RECEIPT_KEY_NAME) || !inboundSigFileOptGlobsAllowed(words, TVMI_RECEIPT_KEY_NAME)) return false
    if (!keyNameGlobsAllowed(words, TVMI_HIGHWATER_NAME) || !inboundSigFileOptGlobsAllowed(words, TVMI_HIGHWATER_NAME) || words.some(tvmiReconcileGlob)) return false
  }
  const g = (glob, name) => globComponentRegex(glob.trim())?.test(name) ?? false
  const alts = (s, n) => s.split(/[{},]/).some((a) => g(a, n))
  const hit = (p) => p.some((c, i) => i + 2 < p.length && !(i > 0 && /(^|\s)$/.test(p[i - 1])) && alts(c.split(/\s+/).pop(), 'Library') &&
    alts(p[i + 1], 'Application Support') && alts(p[i + 2].split(/\s+/)[0], 'Marveen'))
  // the dir rule on both readings too (card 41938397): `cat<Library/...`, `.../Marveen>out`
  return [unquoted, cut.join(' '), ...braced.map((words) => words.join(' '))].every((u) => {
    const p = u.split(/\/+/).filter((c) => c !== '.')
    return !hit(p) && !hit(p.reduce((a, c) => (c === '..' && a.length ? (a.pop(), a) : (a.push(c), a)), []))
  })
}

// Card 31fbe508 GO8 (ours, DENY-ONLY on top of the upstream reading above; Gyuri A, tg 9358): a grep/rg file-pattern
// option's value (-g X, -gX, -uug X, --glob/--iglob/--include/--exclude[-dir]/--include-dir[=]X, an abbreviation too) is
// a pattern the program expands, the leading dot included, so it is matched like find -name: `rg -g'.inb*'` and
// `grep -r --include='*sig-key'` are denied (the upstream reading lets them pass). It never allows what upstream denies.
const INBOUND_SIG_FILE_OPTS = ['glob', 'iglob', 'include', 'exclude', 'exclude-dir', 'include-dir']
/** A grep/rg file-pattern option: null = its value is the next word, a string = attached (`-gX`, `--include=X`). */
function inboundSigFileOpt(w) {
  const l = /^--([A-Za-z-]{2,})(?:=(.*))?$/.exec(w)
  if (/^-[A-Za-z]*g$/.test(w)) return null
  return /^-g(.+)$/.exec(w)?.[1] ?? (l && INBOUND_SIG_FILE_OPTS.some((n) => n.startsWith(l[1])) ? l[2] ?? null : undefined)
}
function inboundSigFileOptGlobsAllowed(words, name = INBOUND_SIG_KEY_NAME) {
  for (let i = 0; i < words.length; i++) {
    const fo = inboundSigFileOpt(words[i])
    const val = fo === null ? words[i + 1] : fo
    if (val === undefined || !/[*?[]/.test(val)) continue
    const rx = globComponentRegex(val.replace(/\/+$/, '').split('/').pop() ?? '')
    if (rx && rx.test(name)) return false
  }
  return true
}

// EGRESSFP1106 (c): `git grep` only reads, except where git runs a program of its choosing:
//   - -O / --open-files-in-pager[=<pager>] opens the matches in a pager it RUNS (also inside a short-option
//     cluster, -nO..., and as an abbreviation, --open..., which git's option parser accepts);
//   - -c <name>=<value> / --config-env set any config (core.pager, alias.*, ...) for this run;
//   - -p / --paginate and any other global option this list does not know: refused, not interpreted.
// The accepted global options are -C <dir>, --no-pager, -P, --no-optional-locks, --git-dir=, --work-tree=.
// `words` are the words after `git`, split on whitespace like readOnlyMentionAllowed's (a quoted pattern may span
// several words: they are read as more arguments, so a stray -O spelling in a pattern refuses, never admits).
export function gitGrepReadOnly(words) {
  let k = 0
  for (; k < words.length; k++) {
    const w = words[k]
    if (w === '-C') { k++; continue }
    if (w === '--no-pager' || w === '-P' || w === '--no-optional-locks') continue
    if (/^--(?:git-dir|work-tree)=/.test(w)) continue
    break // anything else ends the accepted global options, and only `grep` may stand here (so -c, -p: refused)
  }
  if (words[k] !== 'grep') return false
  for (const w of words.slice(k + 1)) {
    if (/^-[^-]/.test(w) && w.includes('O')) return false
    const long = w.startsWith('--') ? w.slice(2).split('=')[0] : null
    if (long !== null && /^o/.test(long) && 'open-files-in-pager'.startsWith(long)) return false
    // --textconv runs the textconv program the config names, with the file as its argument (Dani 71554, git 2.50.1).
    // Its abbreviations count from --textc (--text alone is -a, a read).
    if (long !== null && long.length >= 5 && /^textc/.test(long) && 'textconv'.startsWith(long)) return false
  }
  return true
}

// rg is a reader, except --pre <program> / --pre=<program> (rg runs it on every file), and any environment prefix
// (RIPGREP_CONFIG_PATH names a config file that may hold --pre). --pre-glob only narrows --pre; --pretty is a read.
const RG_CONFIG_ENV_RX = /RIPGREP_CONFIG_PATH/
// a bare HOME word: not $HOME / ${HOME} (a read), not part of a longer name (HOMEBREW_X, MY_HOME)
const HOME_TOUCH_RX = /(?<![$\w{])HOME(?!\w)/
export function rgReadOnly(words, envPrefix = false) {
  if (envPrefix) return false
  return !words.some((w) => w === '--pre' || w.startsWith('--pre='))
}

// EGRESSFP1106 (a): the segments the protected-store and allowlist rules judge. A separator inside a quoted string
// is no separator: `grep -n "a\|b" f` is one grep, but the naive split made `b" f` a command of its own, which is no
// reader, so a plain grep from the project root was denied. The cut is made on maskInertLiterals' mask (same
// length as the joined source) and every segment keeps its ORIGINAL text, so a quoted name is still read as a
// mention. Fail-closed to the naive split, which only ever cuts MORE:
//   - unresolved quoting (an unterminated quote, a "$(...)" or backtick in double quotes) -> naive;
//   - any heredoc -> naive: a heredoc body is one masked region, and `bash <<EOF` with an `echo` first and a
//     `cp ... <allowlist>` on the next body line would otherwise read as one echo.
export function protectedSegments(command) {
  return protectedSplit(command).segs
}

// protectedSegments plus what the definite-assignment rule needs: the separator after each segment ('' after the
// last) and the mask. `quoteAware` false = the naive fallback, where no separator is known.
function protectedSplit(command) {
  const src = joinShellLines(String(command ?? '')) // the shell's own join (the one shared lexer model), as the mask reads it
  const heredocs = []
  const masked = maskInertLiterals(src, heredocs)
  if (masked == null || masked.length !== src.length || heredocs.length) {
    // The naive split also cuts inside a quote or a heredoc body. A piece that STARTS there is a fragment of another
    // command, never a command of its own, so it is no read: `echo "$(date)"; python3 -c "<newline>cat =
    // open('<allowlist>','w')"` must not read as `cat`. The strict mask decides; the lenient one only when the command
    // has no `#` and no `<<`, because it misreads a comment or a heredoc inside "$(...)". No usable mask: no piece
    // after the first is known to start outside a quote, so every one of them is a fragment.
    const mask = masked?.length === src.length ? masked : /#|<</.test(src) ? null : maskInertLiterals(src, [], true)
    const fragments = []
    let start = 0
    let redirect = false
    for (const m of [...src.matchAll(/&&|\|\||[;&|]|\r?\n/g), { index: src.length, 0: '' }]) {
      const k = start + /^\s*/.exec(src.slice(start, m.index))[0].length
      fragments.push(redirect || (mask?.length === src.length ? k < m.index && mask[k] === ' ' : fragments.length > 0))
      // the `&` or `|` of `>&`, `<&`, `>|`, `&>` is a redirection, not a separator: the next piece is its operand
      redirect = /^[&|]$/.test(m[0]) && (/[<>]/.test(src[m.index - 1] ?? '') || (m[0] === '&' && src[m.index + 1] === '>'))
      start = m.index + m[0].length
    }
    return { segs: splitSegments(command), seps: null, masked: null, quoteAware: false, fragments }
  }
  const segs = []
  const seps = []
  let start = 0
  for (const m of masked.matchAll(SEGMENT_SEP_RX)) {
    segs.push(src.slice(start, m.index).trim())
    seps.push(m[0] === '\n' ? ';' : m[0])
    start = m.index + m[0].length
  }
  segs.push(src.slice(start).trim())
  seps.push('')
  return { segs, seps, masked, quoteAware: true }
}

// EGRESSFP1106 (b): a variable that is DEFINITELY a literal when a segment runs is read only as that literal there,
// not also as "any text". Without this, `L=/abs/dir; ... cd <root> && docker run -v $L/out:/out ...` read `$L/out`
// as `*/out`, and from the project root `*` can be local-hooks. Rule (Samu 71460), all of it, else the unresolved
// reading STAYS:
//   - the command has no subshell, group, substitution or compound command: no unquoted ( ) { } or backtick (a
//     `${NAME}` is fine), and no segment starts with if/then/elif/else/fi/for/while/until/do/done/case/esac/
//     select/function/coproc;
//   - no segment can set a variable another way: source, `.`, eval, read, mapfile, readarray, getopts, unset,
//     export, local, declare, typeset, readonly, let, `printf -v`;
//   - the name is assigned exactly ONCE in the whole command (NAME= or NAME+=, quoted text excluded), in a segment
//     that is only literal NAME=value words, and the use comes after it;
//   - the name is not one the shell itself sets or rewrites (SHELL_MANAGED_NAMES, any BASH*/ZSH*: Dani 71554);
//   - every separator from that assignment to the use is && or ; (or a newline);
//   - from the last ; before the assignment up to it there is no || (`a || F=x && use $F` can run use without F);
//   - the separator right before the assignment is not a pipe or & (that would run it in a subshell).
// Returns, per segment, a Map name -> literal value.
const COMPOUND_WORDS = new Set(['if', 'then', 'elif', 'else', 'fi', 'for', 'while', 'until', 'do', 'done', 'case', 'esac', 'select', 'function', 'coproc', '{', '}', '(', ')', '((', '[[' ])
// Names the SHELL itself sets or rewrites: an assignment to one is no definite literal. `PWD=/tmp/q; cd .; cp -R x/.
// $PWD` copies into the real cwd (cd resets PWD; measured in bash and zsh, Dani 71554), `cd /` resets OLDPWD, and $_,
// RANDOM, SECONDS, LINENO ... change on their own. zsh's lower-case twins (dirstack, cdpath, ...) are listed too; any
// BASH* / ZSH* name is excluded by prefix.
const SHELL_MANAGED_NAMES = new Set(['PWD', 'OLDPWD', 'DIRSTACK', 'dirstack', 'CDPATH', 'cdpath', 'IFS', 'RANDOM', 'SRANDOM',
  'SECONDS', 'LINENO', 'EPOCHSECONDS', 'EPOCHREALTIME', 'HISTCMD', 'PPID', 'UID', 'EUID', 'GROUPS', 'SHLVL', 'OPTIND', 'OPTARG',
  'REPLY', 'PIPESTATUS', 'pipestatus', 'FUNCNAME', 'COLUMNS', 'LINES', 'HOME', 'PATH', 'path', 'argv', 'status', 'psvar',
  'TMOUT', 'HOSTNAME', 'MACHTYPE', 'OSTYPE', 'HOSTTYPE', 'COPROC', 'MAPFILE', '_'])
const VAR_SETTERS = new Set(['source', '.', 'eval', 'read', 'mapfile', 'readarray', 'getopts', 'unset', 'export', 'local', 'declare', 'typeset', 'readonly', 'let'])
export function definiteAssignments(split) {
  const none = split.segs.map(() => new Map())
  if (!split.quoteAware) return none
  const shape = split.masked.replace(/\$\{[A-Za-z_]\w*\}/g, '')
  if (/[(){}`]/.test(shape)) return none
  const firstWords = split.segs.map((s) => {
    const w = s.split(/\s+/)
    let i = 0
    while (i < w.length && /^[A-Za-z_]\w*\+?=/.test(w[i])) i++
    return { cmd: w[i] ?? '', rest: w.slice(i + 1) }
  })
  for (const { cmd, rest } of firstWords) {
    if (COMPOUND_WORDS.has(cmd) || VAR_SETTERS.has(cmd)) return none
    if (cmd === 'printf' && rest.includes('-v')) return none
  }
  // assignments of each name anywhere in the unquoted text
  const counts = new Map()
  for (const m of split.masked.matchAll(/(?:^|[\s;&|])([A-Za-z_]\w*)\+?=/g)) counts.set(m[1], (counts.get(m[1]) ?? 0) + 1)
  // literal-only assignment segments
  const defs = [] // { at, name, value }
  split.segs.forEach((s, at) => {
    const words = shellWords(s)
    if (!words || !words.length) return
    const pairs = []
    for (const w of words) {
      const m = ASSIGN_RX.exec(w.value)
      if (!m || w.dollar) return
      const v = w.value.slice(m[0].length)
      if (/[$`\u0000]/.test(v)) return
      pairs.push([m[1], v])
    }
    for (const [name, value] of pairs) if (counts.get(name) === 1 && !SHELL_MANAGED_NAMES.has(name) && !/^(?:BASH|ZSH)_?/.test(name)) defs.push({ at, name, value })
  })
  const out = split.segs.map(() => new Map())
  for (const d of defs) {
    const before = d.at > 0 ? split.seps[d.at - 1] : ';'
    if (!['&&', ';'].includes(before)) continue
    // no || from the last ; before the assignment
    let k = d.at - 1
    let orBefore = false
    while (k >= 0 && split.seps[k] !== ';') { if (split.seps[k] === '||') orBefore = true; k-- }
    if (orBefore) continue
    // A CONDITIONAL assignment (an && before it in its own ;-list: `false && F=x`) resolves only inside that && chain.
    // Past a ; the use runs whether or not the assignment did, with F empty: `false && F=x; cp a ${F}local-hooks/b`
    // writes into the protected dir (Samu 71530). An unconditional one (first in its list) holds for the rest.
    const conditional = before === '&&'
    for (let u = d.at + 1; u < split.segs.length; u++) {
      if (!['&&', ';'].includes(split.seps[u - 1])) break
      if (conditional && split.seps[u - 1] === ';') break
      out[u].set(d.name, d.value)
    }
  }
  return out
}

function substituteDefinite(text, definite) {
  if (!definite?.size) return text
  return text.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)(?!\w)/g, (m, a, b) => definite.has(a ?? b) ? definite.get(a ?? b) : m)
}

// v1.54.0 merge (card 31fbe508, U3): the three names upstream's db-write-gate imports from this gate and ours did not
// export: protectedSplit, substituteDefiniteCommand, shellScriptWord. Copied from upstream v1.54.0 with only the
// helpers they need. Our own protectedSplit / definiteAssignments / SHELL_MANAGED_NAMES keep their code (the fork gate
// is unchanged); where the name was ours, upstream's copy has a ...Up name, and the export alias below gives
// protectedSplit its upstream spelling for the importer.
// SHELL_NAME_RX: shellScriptWord's shell-name test (ours had no such name).
const SHELL_NAME_RX = /^(?:(?:ba|z|da|k)?sh|ash)$/

// protectedSegments plus what the definite-assignment rule needs: the separator after each segment ('' after the
// last) and the mask. `quoteAware` false = the naive fallback, where no separator is known.
function protectedSplitUp(command) {
  const src = joinShellLines(String(command ?? '')) // our shared continuation collapse (Brainy 16000)
  const heredocs = []
  const masked = maskInertLiterals(src, heredocs)
  if (masked == null || masked.length !== src.length || heredocs.length) {
    // The naive split also cuts inside a quote or a heredoc body. A piece that STARTS there is a fragment of another
    // command, never a command of its own, so it is no read: `echo "$(date)"; python3 -c "<newline>cat =
    // open('<allowlist>','w')"` must not read as `cat`. The strict mask decides; the lenient one only when the command
    // has no `#` and no `<<`, because it misreads a comment or a heredoc inside "$(...)". No usable mask: no piece
    // after the first is known to start outside a quote, so every one of them is a fragment.
    const mask = masked?.length === src.length ? masked : /#|<</.test(src) ? null : maskInertLiterals(src, [], true)
    const fragments = []
    let start = 0
    let redirect = false
    for (const m of [...src.matchAll(/&&|\|\||[;&|]|\r?\n/g), { index: src.length, 0: '' }]) {
      const k = start + /^\s*/.exec(src.slice(start, m.index))[0].length
      fragments.push(redirect || (mask?.length === src.length ? k < m.index && mask[k] === ' ' : fragments.length > 0))
      // the `&` or `|` of `>&`, `<&`, `>|`, `&>` is a redirection, not a separator: the next piece is its operand
      redirect = /^[&|]$/.test(m[0]) && (/[<>]/.test(src[m.index - 1] ?? '') || (m[0] === '&' && src[m.index + 1] === '>'))
      start = m.index + m[0].length
    }
    return { segs: splitSegments(command), seps: null, masked: null, quoteAware: false, fragments }
  }
  const segs = []
  const seps = []
  let start = 0
  for (const m of masked.matchAll(SEGMENT_SEP_RX)) {
    segs.push(src.slice(start, m.index).trim())
    seps.push(m[0] === '\n' ? ';' : m[0])
    start = m.index + m[0].length
  }
  segs.push(src.slice(start).trim())
  seps.push('')
  return { segs, seps, masked, quoteAware: true }
}

//
// The list is NOT grown name by name: every name either shell treats as special stays unresolved. Some zsh special
// parameters accept an assignment, keep running and hold ANOTHER value (KEYBOARD_HACK keeps one character, HISTCHARS /
// histchars three, USERNAME its old value), so the gate would read `$NAME<install>` as a place the shell never writes to.
// zsh: the special parameters of zsh 5.9 (115 names), generated with
//   for k in ${(ko)parameters}; do if [[ ${parameters[$k]} == *special* ]]; then print -r -- $k; fi; done
// zsh lists LANG, TERM, TERMINFO, TERMINFO_DIRS and the LC_* names only when the variable is set, so the list is
// generated with all of them set; the LC_* names are excluded by prefix below, the other four are listed here
// (upstream 47c26b8b, SPGZSHSPECIALS1203; card ff8723f2 A1: LANG, TERMINFO and TERMINFO_DIRS added).
// A test compares this list with the running zsh's own list (skipped where there is no zsh), so a newer zsh that adds
// a special parameter turns it red on a machine that has one.
export const ZSH_SPECIAL_NAMES = Object.freeze([
  '!', '#', '$', '*', '-', '0', '?', '@', 'ARGC', 'CDPATH', 'COLUMNS', 'EGID', 'EUID', 'FIGNORE', 'FPATH', 'FUNCNEST', 'GID',
  'HISTCHARS', 'HISTCMD', 'HISTSIZE', 'HOME', 'IFS', 'KEYBOARD_HACK', 'LANG', 'LINENO', 'LINES', 'MAILPATH', 'MANPATH', 'MODULE_PATH',
  'NULLCMD', 'OPTARG', 'OPTIND', 'PATH', 'PPID', 'PROMPT', 'PROMPT2', 'PROMPT3', 'PROMPT4', 'PS1', 'PS2', 'PS3', 'PS4',
  'PSVAR', 'RANDOM', 'READNULLCMD', 'SAVEHIST', 'SECONDS', 'SHLVL', 'SPROMPT', 'TERM', 'TERMINFO', 'TERMINFO_DIRS', 'TRY_BLOCK_ERROR',
  'TRY_BLOCK_INTERRUPT', 'TTYIDLE', 'UID', 'USERNAME', 'WATCH', 'WORDCHARS', 'ZSH_EVAL_CONTEXT', 'ZSH_SUBSHELL', '_',
  'aliases', 'argv', 'builtins', 'cdpath', 'commands', 'dirstack', 'dis_aliases', 'dis_builtins', 'dis_functions',
  'dis_functions_source', 'dis_galiases', 'dis_patchars', 'dis_reswords', 'dis_saliases', 'fignore', 'fpath', 'funcfiletrace',
  'funcsourcetrace', 'funcstack', 'functions', 'functions_source', 'functrace', 'galiases', 'histchars', 'history',
  'historywords', 'jobdirs', 'jobstates', 'jobtexts', 'keymaps', 'mailpath', 'manpath', 'module_path', 'modules', 'nameddirs',
  'options', 'parameters', 'patchars', 'path', 'pipestatus', 'prompt', 'psvar', 'reswords', 'saliases', 'status', 'termcap',
  'terminfo', 'userdirs', 'usergroups', 'watch', 'widgets', 'zsh_eval_context', 'zsh_scheduled_events',
])
// bash: the variables the shell sets, rewrites or reads for its own behaviour (the "Shell Variables" chapter of the bash
// manual). BASH* / COMP_* / READLINE_* / LC_* names are excluded by prefix below.
export const BASH_SPECIAL_NAMES = Object.freeze([
  'CDPATH', 'CHILD_MAX', 'COLUMNS', 'COMPREPLY', 'COPROC', 'DIRSTACK', 'EMACS', 'ENV', 'EPOCHREALTIME', 'EPOCHSECONDS', 'EUID',
  'EXECIGNORE', 'FCEDIT', 'FIGNORE', 'FUNCNAME', 'FUNCNEST', 'GLOBIGNORE', 'GLOBSORT', 'GROUPS', 'HISTCMD', 'HISTCONTROL',
  'HISTFILE', 'HISTFILESIZE', 'HISTIGNORE', 'HISTSIZE', 'HISTTIMEFORMAT', 'HOME', 'HOSTFILE', 'HOSTNAME', 'HOSTTYPE', 'IFS',
  'IGNOREEOF', 'INPUTRC', 'INSIDE_EMACS', 'LANG', 'LINENO', 'LINES', 'MACHTYPE', 'MAIL', 'MAILCHECK', 'MAILPATH', 'MAPFILE',
  'OLDPWD', 'OPTARG', 'OPTERR', 'OPTIND', 'OSTYPE', 'PATH', 'PIPESTATUS', 'POSIXLY_CORRECT', 'PPID', 'PROMPT_COMMAND',
  'PROMPT_DIRTRIM', 'PS0', 'PS1', 'PS2', 'PS3', 'PS4', 'PWD', 'RANDOM', 'REPLY', 'SECONDS', 'SHELL', 'SHELLOPTS', 'SHLVL',
  'SRANDOM', 'TERM', 'TIMEFORMAT', 'TMOUT', 'TMPDIR', 'UID', '_', 'auto_resume', 'histchars',
])
const SHELL_MANAGED_NAMES_UP = new Set([...ZSH_SPECIAL_NAMES, ...BASH_SPECIAL_NAMES, 'PWD', 'OLDPWD', 'DIRSTACK', 'dirstack', 'CDPATH',
  'cdpath', 'IFS', 'RANDOM', 'SRANDOM', 'SECONDS', 'LINENO', 'EPOCHSECONDS', 'EPOCHREALTIME', 'HISTCMD', 'PPID', 'UID', 'EUID',
  'GROUPS', 'SHLVL', 'OPTIND', 'OPTARG', 'REPLY', 'PIPESTATUS', 'pipestatus', 'FUNCNAME', 'COLUMNS', 'LINES', 'HOME', 'PATH', 'path',
  'argv', 'status', 'psvar', 'TMOUT', 'HOSTNAME', 'MACHTYPE', 'OSTYPE', 'HOSTTYPE', 'COPROC', 'MAPFILE', '_'])
const SHELL_MANAGED_PREFIX_RX = /^(?:BASH|ZSH|COMP_|READLINE_|LC_)/

function definiteAssignmentsUp(split) {
  const none = split.segs.map(() => new Map())
  if (!split.quoteAware) return none
  const shape = split.masked.replace(/\$\{[A-Za-z_]\w*\}/g, '')
  if (/[(){}`]/.test(shape)) return none
  const firstWords = split.segs.map((s) => {
    const w = s.split(/\s+/)
    let i = 0
    while (i < w.length && /^[A-Za-z_]\w*\+?=/.test(w[i])) i++
    return { cmd: w[i] ?? '', rest: w.slice(i + 1) }
  })
  for (const { cmd, rest } of firstWords) {
    if (COMPOUND_WORDS.has(cmd) || VAR_SETTERS.has(cmd)) return none
    if (cmd === 'printf' && rest.includes('-v')) return none
  }
  // assignments of each name anywhere in the unquoted text
  const counts = new Map()
  for (const m of split.masked.matchAll(/(?:^|[\s;&|])([A-Za-z_]\w*)\+?=/g)) counts.set(m[1], (counts.get(m[1]) ?? 0) + 1)
  // literal-only assignment segments
  const defs = [] // { at, name, value }
  split.segs.forEach((s, at) => {
    const words = shellWords(s)
    if (!words || !words.length) return
    const pairs = []
    for (const w of words) {
      const m = ASSIGN_RX.exec(w.value)
      if (!m || w.dollar) return
      const v = w.value.slice(m[0].length)
      if (/[$`\u0000]/.test(v)) return
      pairs.push([m[1], v])
    }
    for (const [name, value] of pairs) if (counts.get(name) === 1 && !SHELL_MANAGED_NAMES_UP.has(name) && !SHELL_MANAGED_PREFIX_RX.test(name)) defs.push({ at, name, value })
  })
  const out = split.segs.map(() => new Map())
  for (const d of defs) {
    const before = d.at > 0 ? split.seps[d.at - 1] : ';'
    if (!['&&', ';'].includes(before)) continue
    // no || from the last ; before the assignment
    let k = d.at - 1
    let orBefore = false
    while (k >= 0 && split.seps[k] !== ';') { if (split.seps[k] === '||') orBefore = true; k-- }
    if (orBefore) continue
    // A CONDITIONAL assignment (an && before it in its own ;-list: `false && F=x`) resolves only inside that && chain.
    // Past a ; the use runs whether or not the assignment did, with F empty: `false && F=x; cp a ${F}local-hooks/b`
    // writes into the protected dir (Samu 71530). An unconditional one (first in its list) holds for the rest.
    const conditional = before === '&&'
    for (let u = d.at + 1; u < split.segs.length; u++) {
      if (!['&&', ';'].includes(split.seps[u - 1])) break
      if (conditional && split.seps[u - 1] === ';') break
      out[u].set(d.name, d.value)
    }
  }
  return out
}

// VARDEFDB1121: the command with every DEFINITE literal variable use (definiteAssignmentsUp) put in as its
// value, for a gate that does not follow variables itself (db-write-gate: `W=/abs/wt; git -C $W ...`, `S=/abs; cd $S/x`).
// Only a LIVE use is replaced (not one in single quotes or $'...'; a double-quoted one is live), only `$NAME` /
// `${NAME}` (no `${NAME:-x}`), not one followed by `[` or `:` (zsh subscript / modifier: `$W[1]`, `$W:h`), and only an
// ABSOLUTE value of plain path characters (`/...`: a relative one goes through CDPATH in a cd): no space, quote, glob,
// `$`, backslash or `~`, so the value reads the same quoted or not; and nothing at all when the command names IFS.
// Everything else keeps its unresolved reading. Unchanged when the quoting cannot be followed or nothing is definite.
const DEFINITE_SAFE_VALUE_RX = /^\/[A-Za-z0-9_./@%+=,-]*$/
// VARDEFDB1121: definiteAssignmentsUp proves a name is ASSIGNED once, not that nothing
// else SETS it. A setter can hide behind a precommand word (`builtin read W`, `\builtin source f`, `time source f`, zsh
// `repeat 1 source f`), run code later (`trap 'W=...' ERR`) or name the variable without `NAME=` (`W[0]=x`, `printf
// -vW`, `print -v W`, `set -A W`, `builtin unset W`). Two fail-closed rules, the self-pace decision itself unchanged:
//   (A) no replacement at all when a segment's first word (quotes and backslashes dropped) is a precommand or
//       indirect-execution word below, a VAR_SETTERS word, or not a plain command name (`$B`, `>out`, `2>x`);
//   (B) a name is not replaced when it occurs anywhere else than its one `NAME=` assignment and its `$NAME` /
//       `${NAME}` uses: quoted, as an argument, subscripted, `+=`, in a `${NAME<op>...}` expansion, or glued to an
//       option (`-vW`).
const INDIRECT_FIRST_WORDS = new Set(['builtin', 'command', 'exec', 'noglob', 'nocorrect', '-', 'repeat', 'time', '!',
  'trap', 'alias', 'enable', 'autoload', 'fc', 'emulate', 'zmodload'])
const PLAIN_COMMAND_RX = /^(?:[A-Za-z0-9_./][A-Za-z0-9_./:+@%,-]*|\[)$/
// a redirection in front of the command word (after the NAME=value prefix words): `2>/dev/null x`, `</tmp/p read W`
// (every prefix word ends in \s+, so a run of `a=a=a=...` has ONE way to split: no backtracking blowup)
const LEADING_REDIRECT_RX = /^\s*(?:[A-Za-z_]\w*\+?=(?:'[^']*'|"[^"]*"|\\.|[^\s'"\\])*\s+)*\d*[<>]/
function firstWordBlocks(seg) {
  if (LEADING_REDIRECT_RX.test(String(seg))) return true // the quote-aware reader drops redirections: keep this reading
  // the quote-aware reader, not a split on blanks: `X='a b' source f` is ONE prefix word, then `source`
  const w = shellWords(seg)
  if (w === null) return true // the quoting cannot be followed: fail closed
  let i = 0
  while (i < w.length && /^[A-Za-z_]\w*\+?=/.test(w[i].value)) i++
  if (i >= w.length) return false
  const bare = w[i].value
  if (bare === '') return true
  return INDIRECT_FIRST_WORDS.has(bare) || VAR_SETTERS.has(bare) || !PLAIN_COMMAND_RX.test(bare)
}
// VARDEFDB1121: a NAME can be BUILT from pieces the raw-text rule (B) cannot see:
// `W''T`, `"W"T`, `W\T`, `${n}T`, `$a$b`. So no name is replaced in a command where an identifier character or an
// expansion touches another identifier character or expansion ACROSS a quoting boundary inside one word. A clean word
// (`$W`, `"$W"`, `${W}/x`, `--format='%H'`, `NAME='a b'`) has no such joint; fail-closed otherwise (no replacement).
function hasGluedPieces(src) {
  const ID = /[A-Za-z0-9_]/
  let lastId = false
  let lastPiece = -1
  let piece = 0
  let q = null
  const emit = (isId) => {
    if (isId && lastId && lastPiece !== piece) return true
    lastId = isId
    lastPiece = piece
    return false
  }
  for (let i = 0; i < src.length; i++) {
    const c = src[i]
    if (q === "'") {
      if (c === "'") { q = null; piece++; continue }
      if (emit(ID.test(c))) return true
      continue
    }
    if (c === '\\') {
      piece++
      const n = src[i + 1] ?? ''
      i++
      const bad = emit(ID.test(n) || n === '$')
      piece++
      if (bad) return true
      continue
    }
    if (c === '"') { q = q === '"' ? null : '"'; piece++; continue }
    if (c === "'" && q === null) { q = "'"; piece++; continue }
    if (c === '$') {
      let j = i + 1
      if (src[j] === '{') { const e = src.indexOf('}', j); j = e < 0 ? src.length : e + 1 } else if (ID.test(src[j] ?? '')) { while (j < src.length && ID.test(src[j])) j++ } else j = Math.min(j + 1, src.length)
      piece++
      const bad = emit(true)
      piece++
      i = j - 1
      if (bad) return true
      continue
    }
    if (q === null && /[\s;&|<>()]/.test(c)) { lastId = false; continue }
    if (emit(ID.test(c))) return true
  }
  return false
}
function nameSetIndirectly(src, name) {
  let assigns = 0
  for (const m of src.matchAll(new RegExp(`(?<![A-Za-z0-9_])(-[A-Za-z]*)?${name}(?![A-Za-z0-9_])`, 'g'))) {
    if (m[1]) return true // glued to an option: -vW
    const before = src.slice(0, m.index)
    // a use is exactly `$NAME` or `${NAME}`; any other `${NAME<op>` (zsh `${W::=x}`, `${W:=x}`) may assign
    if (before.endsWith('${')) { if (src[m.index + name.length] === '}') continue; return true }
    if (before.endsWith('$')) continue // a use
    if (src[m.index + name.length] === '=' && /(?:^|[\s;&|])$/.test(before)) { assigns++; continue }
    return true
  }
  return assigns !== 1
}
export function substituteDefiniteCommand(command) {
  const src = joinShellLines(String(command ?? '')) // our shared continuation collapse (Brainy 16000)
  // a command that names IFS may split the value: no replacement at all
  if (/(?<![\w$])IFS(?!\w)/.test(src)) return String(command ?? '')
  // a line continuation joins names (`"$W\<newline>X"` is $WX) and $'...' has its own escapes (`$'\'$W'`): no
  // replacement in such a command at all
  if (/\\\r?\n/.test(String(command ?? '')) || src.includes("$'")) return String(command ?? '')
  const split = protectedSplitUp(src)
  if (!split.quoteAware) return String(command ?? '')
  if (split.segs.some(firstWordBlocks)) return String(command ?? '') // rule (A)
  if (hasGluedPieces(src)) return String(command ?? '') // a name built from pieces, class level
  const definite = definiteAssignmentsUp(split).map((m) => new Map([...m].filter(([n]) => !nameSetIndirectly(src, n))))
  if (!definite.some((m) => m.size)) return String(command ?? '')
  // The replacement is only for the SIMPLE form, by an ALLOWLIST (a blocklist of glob characters misses zsh
  // extendedglob `W#T`, `^X`). Outside quotes only these characters may occur: [A-Za-z0-9_./@%+=,:-], blanks (space,
  // tab, newline), the separators ; & |, a standalone `[` `[[` `]` `]]` word (a test), and a `$` that is a plain
  // `$NAME` / `${NAME}` use of a name replaced here. Inside double quotes only that `$` use is allowed, and no
  // backtick. No redirection `<` `>`: zsh runs an assignment that has only redirections as a prefix of NULLCMD, so in
  // `W=/x &>/dev/null </dev/null; git -C "$W"` W is unset there. Anything else (`#`, `^`, `~`, `!`, `?`, `*`, a
  // backslash, `(`, `$n:u`, `$(..)`, `${W:-x}`, `$1`, another name's use) could build or set the target name, which
  // the text rules cannot see: no replacement at all, the denying behaviour of the unpatched gate.
  const replaced = new Set(definite.flatMap((m) => [...m].filter(([, v]) => DEFINITE_SAFE_VALUE_RX.test(v)).map(([n]) => n)))
  if (!replaced.size) return String(command ?? '')
  const UNCHANGED = String(command ?? '')
  for (let i = 0, q = null; i < src.length; i++) {
    const c = src[i]
    if (q === "'") { if (c === "'") q = null; continue }
    if (c === '"') { q = q === '"' ? null : '"'; continue }
    if (c === "'" && q === null) { q = "'"; continue }
    if (c === '$') {
      const u = /^\$\{([A-Za-z_]\w*)\}|^\$([A-Za-z_]\w*)(?![\w[:])/.exec(src.slice(i))
      if (!u || !replaced.has(u[1] ?? u[2])) return UNCHANGED
      i += u[0].length - 1
      continue
    }
    if (q === '"') {
      if (c === '`') return UNCHANGED
      if (c === '\\') i++ // an escaped character inside double quotes cannot start a name or an expansion of its own here
      continue
    }
    if (/[A-Za-z0-9_./@%+=,: \t\n;&|-]/.test(c)) continue
    if (c === '[' || c === ']') {
      const w = /^(?:\[\[?|\]\]?)(?=[ \t\n;&|]|$)/.exec(src.slice(i))
      if (w && /(?:^|[ \t\n;&|])$/.test(src.slice(0, i))) { i += w[0].length - 1; continue }
    }
    return UNCHANGED
  }
  const bounds = []
  let start = 0
  for (const m of split.masked.matchAll(SEGMENT_SEP_RX)) { bounds.push([start, m.index]); start = m.index + m[0].length }
  bounds.push([start, src.length])
  if (bounds.length !== definite.length) return String(command ?? '')
  let out = ''
  let at = 0
  bounds.forEach(([a, b], k) => {
    const defs = definite[k]
    if (!defs.size) return
    // the quoting is followed here: a single-quoted (or $'...') `$W` is text, a double-quoted one expands
    let q = null
    for (let i = a; i < b; i++) {
      const c = src[i]
      if (q === "'") { if (c === "'") q = null; continue }
      if (c === '\\') { i++; continue }
      if (c === '"') { q = q === '"' ? null : '"'; continue }
      if (c === "'" && q === null) { q = "'"; continue }
      if (c !== '$') continue
      const m = /^\$\{([A-Za-z_]\w*)\}|^\$([A-Za-z_]\w*)(?![\w[:])/.exec(src.slice(i, b))
      if (!m) continue
      const v = defs.get(m[1] ?? m[2])
      if (v == null || !DEFINITE_SAFE_VALUE_RX.test(v)) continue
      out += src.slice(at, i) + v
      at = i + m[0].length
      i = at - 1
    }
  })
  return at === 0 ? String(command ?? '') : out + src.slice(at)
}

/** GATEPATHNORM1118 F5: the script word of a shell run, given the words after the program: options start with - or +,
 *  an option cluster ending in o or O (-o, +o, -eo, -O, +O) takes the next word as its argument, -- ends the options.
 *  null for another program, or when no script word is left (the shell reads stdin, or -c gives the code). */
export function shellScriptWord(name, args) {
  if (!SHELL_NAME_RX.test(name)) return null
  for (let i = 0; i < args.length; i++) {
    const v = args[i]
    if (v === '--') return args[i + 1] ?? null
    if (v === '-' || !/^[-+]/.test(v)) return v === '-' ? null : v
    if (/^[-+][A-Za-z]*c[A-Za-z]*$/.test(v)) return null
    if (/^[-+][A-Za-z]*[oO]$/.test(v)) i++
    // F6: bash's long options that take the next word (--rcfile RC, --init-file RC); --name=value holds its own
    else if (v === '--rcfile' || v === '--init-file') i++
  }
  return null
}

export { protectedSplitUp as protectedSplit }

// GLOBS OVER THE PROTECTED FILES (card bba8ca34 R1, finding B3). The mention rule above only sees a
// glob that STARTS on the name (store/seeme-internal*). The shell expands `store/seeme-in*`,
// `store/see?e-internal-numbers.json`, `store/{seeme-in,x}*` or `store/*` onto the file all the same,
// and the name is not spelled, so the command passed. Rule: in a segment that is not a plain read
// (the same reader list as above), a glob word under a store/ directory that COULD match a protected
// name is a deny. A reader passes, except for an output redirect onto such a glob. The check is
// one-sided on purpose: it over-matches (case-insensitive, dot files included even though a plain
// `*` skips them, because `shopt -s dotglob` is one command away) rather than miss.
// Not seen, as for the other store rules: a directory held in a variable (`$S/seeme-in*`), a
// glob built at runtime.
// Known residual (Brainy, card bba8ca34, no further review round): B5 -- a directory part that is not
// spelled (/abs/marveen/*/name, `cd -P store`, `cd st*`, zsh `(a|b)` alternation); P1 -- directory-level
// writes that never name a file (`find store -exec cp ...`, `cp -R x/. store/`). The executor-level fix
// is card 84dc9c44 (Bash sandbox for every sub-agent), not this text check.
const GLOB_CHAR_RX = /[*?[{]/

// One glob (no braces) as an anchored, case-insensitive regex; `*` and `?` never cross a `/`.
function globToRegex(glob) {
  let re = ''
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]
    if (c === '\\' && i + 1 < glob.length) { re += glob[++i].replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&'); continue }
    if (c === '*') { re += '[^/]*'; continue }
    if (c === '?') { re += '[^/]'; continue }
    if (c === '[') {
      let j = i + 1
      if (glob[j] === '!' || glob[j] === '^') j++
      if (glob[j] === ']') j++
      while (j < glob.length && glob[j] !== ']') j++
      if (j < glob.length) {
        let body = glob.slice(i + 1, j)
        let neg = ''
        if (body[0] === '!' || body[0] === '^') { neg = '^'; body = body.slice(1) }
        re += `[${neg}${body.replace(/\\/g, '\\\\').replace(/\[/g, '\\[').replace(/\]/g, '\\]')}]`
        i = j
        continue
      }
    }
    re += c.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')
  }
  return new RegExp(`^${re}$`, 'i')
}

// Could this name pattern (a glob word's last component) match one of the protected files?
function globCouldMatchProtected(pattern) {
  try {
    const rx = globToRegex(pattern)
    return [...PROTECTED_STORE_FILES].some((f) => rx.test(f))
  } catch {
    return true // a glob we cannot read: doubt denies
  }
}

// Does this directory component name the store (`store`, or a glob that could expand to it)?
function dirCouldBeStore(dir) {
  if (!GLOB_CHAR_RX.test(dir)) return dir.toLowerCase() === 'store'
  if (!/[a-z]/i.test(dir.replace(/\[[^\]]*\]/g, ''))) return false // `*`, `?`, `*/*`: names nothing, so not "the store"
  try { return globToRegex(dir).test('store') } catch { return true }
}

// Does one word (already stripped of quotes and variables) put a glob onto a protected name?
function globWordReachesProtected(word, bare) {
  if (!GLOB_CHAR_RX.test(word)) return false
  const alts = expandBraces(word, BRACE_EXPANSION_CAP) // the shell's own brace expansion, defined below; null = too many, deny
  if (alts === null) return true
  for (const alt of alts) {
    const parts = alt.split('/').filter((p) => p !== '' && p !== '.')
    if (!parts.length || alt.endsWith('/')) continue
    const last = parts[parts.length - 1]
    const dir = parts.length > 1 ? parts[parts.length - 2] : null
    if (dir === null ? !bare : !dirCouldBeStore(dir)) continue
    if (globCouldMatchProtected(last)) return true
  }
  return false
}

// `opts.cdStore`: the command did `cd .../store` somewhere, so a bare glob is a glob in the store.
export function protectedStoreGlobSegmentAllowed(seg, opts = {}) {
  let s = String(seg ?? '').trim()
  if (!GLOB_CHAR_RX.test(s)) return true
  // `sh -c 'script'` (also behind a wrapper such as run-sandboxed.sh): the script is judged on its own
  // segments, like a top-level command, and the wrapper words on their own. Only when the quote-aware
  // parser reads the segment; otherwise the whole text is judged below.
  const parsedAll = (opts.depth ?? 0) < 3 ? shellWords(s) : null
  const k = parsedAll ? parsedAll.findIndex((w, j) => j > 0 && /^-[a-zA-Z]*c$/.test(w.value) && /^(?:ba|z|da)?sh$/.test(parsedAll[j - 1].value.replace(/^.*\//, ''))) : -1
  if (k !== -1 && parsedAll[k + 1] && !parsedAll[k + 1].dollar) {
    const script = parsedAll[k + 1].value
    let inner = null
    try { inner = shellSegments(script, {}) } catch { /* judged as one text below */ }
    if (inner) {
      const innerOpts = { cdStore: Boolean(opts.cdStore) || commandEntersStore(script), depth: (opts.depth ?? 0) + 1 }
      if (!inner.every((g) => protectedStoreGlobSegmentAllowed(g.text, innerOpts))) return false
      s = parsedAll.filter((_, j) => j !== k + 1).map((w) => w.value).join(' ')
      if (!GLOB_CHAR_RX.test(s)) return true
    }
  }
  const words = s.split(/\s+/)
  let i = 0
  while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i])) i++ // leading VAR=x
  const cmd = (words[i] ?? '').replace(/^.*\//, '')
  // quotes and escapes go the way the shell removes them; `$VAR` / `${VAR}` stand for some path part
  const clean = s
    .replace(/["']/g, '')
    .replace(/\\(?=[^*?[\]{}\\])/g, '')
    .replace(/\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*/g, 'VAR')
  const bare = Boolean(opts.cdStore)
  // a plain read: the reader list above, or a command the quote-aware parser proves read-only
  // (du, find without -delete/-exec, print-only sed ...)
  const parsed = shellWords(s)
  if (ALLOWLIST_READERS.has(cmd) || (parsed && isReadOnlyFsCommand(parsed, commandName(parsed)))) {
    // a read passes; its output redirect may not land on a protected glob
    for (const m of clean.matchAll(OUTPUT_REDIRECT_RX)) {
      if (globWordReachesProtected(m[1], bare)) return false
    }
    return true
  }
  for (const w of clean.match(/[^\s;&|<>()=`$:]+/g) ?? []) {
    if (globWordReachesProtected(w, bare)) return false
  }
  return true
}

// Did the command change into a store directory (`cd store`, `cd ../store`, `cd ~/marveen/store`)?
const CD_STORE_RX = /(?:^|[\s;&|(])(?:cd|pushd)\s+["']?(?:[^\s;&|"']*\/)?store\/*["']?(?=\s|[;&|)]|$)/m
export function commandEntersStore(command) {
  return CD_STORE_RX.test(String(command ?? ''))
}

// Does a native file-tool call target one of the protected store files? By name anywhere
// (fail-closed, as for the allowlist), or by real path, so a symlink under another name does
// not walk past it. `storeDir` is this install's store; tests pass a tmp one.
export function fileToolTargetsProtectedStoreFile(toolInput, storeDir = DEFAULT_STORE_DIR, cwd = process.cwd()) {
  const raw = String(toolInput?.file_path ?? toolInput?.notebook_path ?? '')
  if (!raw) return false
  if (PROTECTED_STORE_FILES.has(basename(raw).toLowerCase()) || AGENT_VENDOR_HOSTS_RX.test(basename(raw))) return true
  const real = realOrSelf(resolve(cwd, expandHome(raw)))
  // AGENTEGRESS1111: a renamed symlink must not bypass the per-agent list protection.
  if (dirname(real) === realOrSelf(storeDir) && AGENT_VENDOR_HOSTS_RX.test(basename(real))) return true
  return [...PROTECTED_STORE_FILES].some((f) => real === realOrSelf(join(storeDir, f)))
}

// The protected names a glob, brace or unresolved word is matched against.
const PROTECTED_GLOB_TARGETS = ['egress-allowlist.json', 'egress-allowlist.history', 'extra-hooks.json', 'local-hooks']
const PROTECTED_FILE_SUFFIX_RX = /\.(?:json|history)$/i
// An expansion this check does not resolve: it stands for any text (`*`).
const UNRESOLVED_EXPANSION_RX = /\$\{[^}]*\}|\$\([^()]*\)|`[^`]*`|\$[A-Za-z_]\w*|\$[0-9@*#?$!-]/g
const UNRESOLVED = '\u0003'
const MAX_ASSIGNMENT_VARIANTS = 8

// The context of one Bash command for protectedMention: the variables it assigns a
// literal to (NAME -> every literal value it gets), the real project root and store dir
// (from the allowlist path, so tests can pass a temp root), and the working directory
// the hook reports (payload cwd), which literal cd segments then move.
export function protectedContext(segs, allowlistPath = DEFAULT_ALLOWLIST_PATH, cwd = null) {
  const assigns = new Map()
  for (const seg of segs) {
    const words = shellWords(seg)
    if (!words || !words.length) continue
    const rest = DECLARE_WORDS.has(words[0].value) ? words.slice(1).filter((w) => !/^-\w+$/.test(w.value)) : words
    for (const w of rest) {
      const m = ASSIGN_RX.exec(w.value)
      if (!m) break // only the leading NAME=value words of a segment assign
      const v = w.value.slice(m[0].length)
      if (w.dollar || /[$`\u0000]/.test(v)) continue // not a literal: stays an unresolved expansion
      const list = assigns.get(m[1]) ?? []
      if (!list.includes(v)) list.push(v)
      assigns.set(m[1], list)
    }
  }
  const store = dirname(allowlistPath)
  // root/store are compared as pathKey()s (real, on-disk case, every nameForms() form):
  // see realDeep and sameKey.
  const start = cwd ? resolve(String(cwd)) : null
  return { assigns, root: pathKey(resolve(store, '..')), store: pathKey(store), cwd: start, cwds: [start] }
}

// The working directory after one segment: a literal `cd DIR` / `pushd DIR` moves it,
// any other cd (no argument is $HOME, `cd -`, an expansion) makes it unknown.
export function cwdAfterSegment(seg, ctx) {
  if (!ctx) return
  const words = shellWords(String(seg ?? '').trim())
  if (!words || !words.length) return
  const name = words[0].value
  if (name !== 'cd' && name !== 'pushd' && name !== 'popd') return
  const arg = words.slice(1).find((w) => !/^-[LPe@]+$/.test(w.value))
  // WRITEGATERELPATH1115: a bare `cd`, and `cd` or `pushd` to `~`, `$HOME` or `${HOME}`, go to the home, unless the command
  // gives HOME a value of its own (then the home is not known here). A bare `pushd` swaps the stack: unknown, below.
  const homeArg = !!arg && (arg.value === '~' || /^\$(?:HOME|\{HOME\})$/.test(arg.value))
  if ((name === 'cd' && !arg) || ((name === 'cd' || name === 'pushd') && homeArg)) {
    ctx.cwd = ctx.homeTouched ? null : homedir()
    return
  }
  // a substitution the parser replaced with its NUL-fenced marker (run-time output) is no known directory either
  if (name === 'popd' || !arg || arg.dollar || /[$`*?[\u0000]/.test(arg.value) || arg.value === '-') { ctx.cwd = null; return }
  // a ~ under a HOME the command set itself is not the real home (EGRESSHOME1106); ~+ / ~- / ~N are the cwd, the
  // previous cwd and the dir stack (Dani 71720), never the home: unknown here
  if ((ctx.homeTouched && arg.value.startsWith('~')) || DIR_TILDE_WORD_RX.test(arg.value)) { ctx.cwd = null; return }
  const target = expandHome(arg.value)
  ctx.cwd = target.startsWith('/') ? resolve(target) : (ctx.cwd ? resolve(ctx.cwd, target) : null)
}

// ~+, ~-, ~N, ~+N, ~-N at a word start, followed by / or the word's end (bash and zsh tilde expansion, Dani 71720)
const DIR_TILDE_RX = /(^|[\s=:'"])~(?:[+-]?\d+|[+-])(?=\/|$|[\s;&|'"])/g
const DIR_TILDE_WORD_RX = /^~(?:[+-]?\d+|[+-])(?:\/|$)/

function substituteAssignments(text, assigns) {
  const used = [...(assigns?.keys() ?? [])].filter((n) => new RegExp(`\\$\\{?${n}(?!\\w)`).test(text))
  if (!used.length) return [text]
  const most = Math.min(MAX_ASSIGNMENT_VARIANTS, Math.max(...used.map((n) => assigns.get(n).length)))
  // the text as written stays in: a name that is ALSO assigned a non-literal keeps its
  // unresolved reading (`*`)
  const out = [text]
  for (let k = 0; k < most; k++) {
    out.push(text.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, (m, a, b) => {
      const list = assigns.get(a ?? b)
      return list ? list[Math.min(k, list.length - 1)] : m
    }))
  }
  return out
}

// Does this text spell a protected name? See "WHAT MENTIONS MEANS" above.
export function protectedMention(text, ctx) {
  // $'...' and $"..." are quotes too; $HOME is the one variable the hook can resolve -- unless the command gives HOME
  // a value of its own (EGRESSHOME1106, Dani 71590): then $HOME, ${HOME} and a leading ~ stay unresolved (any text),
  // since `HOME=.; cp -R x/. $HOME` (or `~`) writes into the cwd, not the real home.
  // A word-start ~+ (= $PWD), ~- (= $OLDPWD), ~N / ~+N / ~-N (the dir stack) is always unresolved: it is the cwd or a
  // directory the gate does not track, so `cp -R x/. ~+` from the root writes into the root (Dani 71720).
  const unquoted = String(text ?? '').replace(/\$(?=['"])/g, '').replace(DIR_TILDE_RX, '$1$PWD')
  const raw = ctx?.homeTouched
    ? unquoted.replace(/(^|[\s=:'"])~(?=\/|$|[\s;&|'"])/g, '$1$HOME')
    : unquoted.replace(/\$\{HOME\}|\$HOME(?!\w)/g, homedir())
  // a variable that is definitely a literal here (definiteAssignments, EGRESSFP1106 (b)) has no unresolved reading
  const src = substituteDefinite(raw, ctx?.definite)
  for (const t of substituteAssignments(src, ctx?.assigns)) {
    if (scheduleSurfaceVariants(t).some(mentionsProtectedName)) return true
    // implicit or `+` concatenation glued, every other quote kept as a word break:
    // ['root', 'local-hoo' 'ks'] -> root , local-hooks (scheduleSurfaceVariants'
    // joined form also glues across the comma, and loses the boundary before the name)
    const glued = decodeEscapes(t).replace(/(['"`])\s*(?:\+\s*)?(['"`])/g, '').replace(/[\\'"`]/g, ' ')
    if (mentionsProtectedName(glued)) return true
    if (protectedPatternWord(t, ctx)) return true
  }
  return false
}

// Programs that create files under a DIRECTORY argument with names of their own (the
// source's name, an archive's or a patch's content). Pointed at the project root or the
// store dir itself, the name they create is not in the command, so the command is read
// as a mention.
const DIR_WRITERS = new Set(['cp', 'mv', 'ln', 'install', 'rsync', 'tar', 'bsdtar', 'gtar', 'unzip', 'cpio', 'patch', 'ditto', '7z', '7za',
  'jar', 'pax', 'ar', 'xar', 'unar']) // DBGATEEXTRACT1209 (card ff8723f2 A2b, upstream 52707779)

// A curl header argument, `-H "Name: value"`, is a header, never a path, so what its
// value expands to cannot name a protected file. The fleet's documented dashboard call,
// `-H "Authorization: Bearer $(cat store/.dashboard-token)"`, was denied from the project
// root: the substitution stood for any text, and there `*` could be local-hooks. The
// argument POSITION decides, not the file's content (reading the content at gate time
// races a command that rewrites the file before its own substitution runs, review on
// #2495). Only a double-quoted value that opens with a fixed header name, and whose
// expansions are plain variables or a `$(cat PATH)` / `$(< PATH)` read: a substitution
// that runs anything else keeps the whole argument unresolved.
const CURL_HEADER_ARG_RX = /(^|\s)(?:-H|--header)(?:\s+|=)"[A-Za-z][\w-]*:(?:[^"`$\\]|\$\(\s*(?:cat\s+|<\s*)[\w./@+-]+\s*\)|\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*)*"(?=\s|$)/g
function inertCurlHeaders(src) {
  const first = src.trim().split(/\s+/).find((w) => !/^[A-Za-z_]\w*=/.test(w)) ?? ''
  return first.replace(/^.*\//, '') === 'curl' ? src.replace(CURL_HEADER_ARG_RX, '$1-H HEADER') : src
}

// A glob, brace or unresolved word that can expand onto a protected name.
function protectedPatternWord(text, ctx) {
  const src = inertCurlHeaders(joinShellLines(String(text)).replace(/\$\{IFS\}|\$IFS\b/g, ''))
  // An unresolved expansion is read as any text. One that STARTS a word may be an
  // absolute path, so that word has no known parent directory.
  const words = src.replace(UNRESOLVED_EXPANSION_RX, UNRESOLVED).replace(/[\\'"]/g, '').split(/[\s;&|<>()]+/).filter(Boolean)
  const cwdReal = ctx?.cwd ? pathKey(ctx.cwd) : null
  const cwdProtected = !!cwdReal && (sameKey(cwdReal, ctx.root) || sameKey(cwdReal, ctx.store))
  const cmd = (words.find((w) => !/^[A-Za-z_]\w*=/.test(w)) ?? '').replace(/^.*\//, '')
  if (ctx && DIR_WRITERS.has(cmd)) {
    for (const w of words) {
      const v = w.replace(/^--?[\w-]+=/, '').replace(/^-[A-Za-z](?=[/~.])/, '')
      if (!v || v.startsWith('-') || v.includes(UNRESOLVED) || /[*?[{]/.test(v)) continue
      // card ff8723f2 D1 (review B5): `~<own name>/` is the home dir as `~/` is
      const abs = v.startsWith('/') || isHomeWord(v) ? expandHome(v === '~' ? '~/' : v) : (ctx.cwd ? join(ctx.cwd, v) : null)
      if (!abs) continue
      const real = pathKey(resolve(abs))
      if (sameKey(real, ctx.root) || sameKey(real, ctx.store)) return true
    }
  }
  for (const raw of words) {
    // A word that STARTS with an unresolved expansion may be absolute: no known parent,
    // unless the cwd itself is the root or the store dir (then a relative reading counts).
    const unknownStart = raw.startsWith(UNRESOLVED) && !cwdProtected
    const word = raw.replaceAll(UNRESOLVED, '*')
    if (!/[*?[{]/.test(word)) continue
    const exps = /[{}]/.test(word) ? expandBraces(word, BRACE_EXPANSION_CAP) : [word]
    if (!exps) return true // too many expansions to prove harmless: fail closed
    for (const e of exps) {
      if (mentionsProtectedName(` ${e}`)) return true
      if (!/[*?[]/.test(e)) continue
      const home = isHomeWord(e) // card ff8723f2 D1 (review B5): `~<own name>/` too
      const abs = unknownStart ? null
        : e.startsWith('/') || home ? expandHome(home && e === '~' ? '~/' : e) : (ctx?.cwd ? join(ctx.cwd, e) : null)
      for (const segs of (abs ? aliasReadings(abs) : [e]).map(normalizePathSegments)) for (let i = 0; i < segs.length; i++) {
        if (!/[*?[]/.test(segs[i])) continue
        const above = segs.slice(0, i)
        const parent = abs && i > 0 && !above.some((x) => /[*?[]/.test(x)) ? pathKey(above.join('/') || '/') : null
        // every form of the pattern: the raw one keeps its bracket ranges as written
        for (const seg of nameForms(segs[i])) {
          const literal = seg.replace(/\[[^\]]*\]|[*?]/g, '')
          for (const target of PROTECTED_GLOB_TARGETS) {
            if (!globMatchesName(seg, target)) continue
            const isFile = PROTECTED_FILE_SUFFIX_RX.test(target)
            if (parent && ctx && sameKey(parent, isFile ? ctx.store : ctx.root)) return true
            const stem = (isFile ? literal.replace(PROTECTED_FILE_SUFFIX_RX, '') : literal).replace(/^[.]+|[.]+$/g, '')
            if (stem.length >= 3) return true
          }
        }
      }
    }
  }
  return false
}

// The own user's name, for the `~<name>` tilde prefix. null when the passwd entry cannot be read: then no `~<name>` word
// reads as home (the reading before card ff8723f2).
function ownUserName() {
  try { return userInfo().username || null } catch { return null }
}
// Card ff8723f2 (P1): a word that starts with `~<own user name>` (exactly, then `/` or the end) is the home dir, as the
// shell reads it: `~gyorgydecsi/.claude/.credentials.json`. Additive: another name, or a `~` that is not at the word
// start, stays as it was, so no reading that denied before can stop denying.
export function isHomeWord(w) {
  if (typeof w !== 'string' || !w.startsWith('~')) return false
  if (w === '~' || w.startsWith('~/')) return true
  const own = ownUserName()
  return own !== null && (w === `~${own}` || w.startsWith(`~${own}/`))
}
export function expandHome(p) {
  if (p.startsWith('~/')) return join(homedir(), p.slice(2))
  const own = ownUserName()
  if (own !== null && p.startsWith(`~${own}/`)) return join(homedir(), p.slice(own.length + 2))
  if (own !== null && p === `~${own}`) return homedir()
  return p
}
// The plain JS real path, or the path itself when it does not resolve. Kept for
// fileToolTargetsProtectedStoreFile (c556a35a); the allowlist and extra-hooks checks
// use pathKey below.
function realOrSelf(p) {
  const q = aliasFree(p)
  try { return aliasFree(realpathSync(q)) } catch { return q }
}

// MACALIAS1225 (card 6a315ce5): macOS reaches every file under a second name that realpath(3) does NOT fold back
// (measured on 26.x): /System/Volumes/Data/<path> (the firmlinks) and /.nofollow/<path> come back as written,
// /.resolve/<n>/<path> fails with EINVAL. aliasFree(p) is the ordinary spelling of such a path; the prefixes are dropped
// in a loop, since they combine (/.nofollow/System/Volumes/Data/...). A `..` after the data volume climbs to /System, not
// to /: such a path is left to realpath, whose answer is read again (throughAliases). Purely lexical and on every platform: a Linux path
// never starts so. /.vol/<dev>/<ino> names a file by NUMBER: it cannot be turned into a name here, so it throws, which
// every gate answers with a deny.
const ALIAS_ROOT_RX = /^\/+(?:\.\/+)*(?:\.nofollow|\.resolve\/+\d+|system\/+volumes\/+data(?!.*\/\.\.(?:\/|$)))(?=\/|$)/is
const VOL_ROOT_RX = /^\/+(?:\.\/+)*\.vol(?=\/|$)/i
function dropAliasRoots(p) {
  let s = String(p)
  for (let m; (m = ALIAS_ROOT_RX.exec(s)); ) s = s.slice(m[0].length) || '/'
  return s
}
// Does the word name a file by number? No throw, for a word the shell has still to expand (a variable, a glob).
export function namedByNumber(word) {
  return VOL_ROOT_RX.test(dropAliasRoots(word))
}
export function aliasFree(p) {
  const s = dropAliasRoots(p)
  if (VOL_ROOT_RX.test(s) && /\d/.test(s)) {
    throw new Error('a /.vol/<dev>/<ino> path names a file by number, the gate cannot tell which one: write the ordinary path (MACALIAS1225)')
  }
  return s
}
// The readings of an absolute word with a glob in it: as written, then one per second name of the root its leading
// segments can match (/.nofollow, /.resolve/<n>, /System/Volumes/Data, /Volumes/<startup volume>), each without that
// prefix. Read at the WORD, after its variables, cwd and braces (card 33166b60, C1), and walked as the kernel walks it:
// a `..` takes back what stands before it, also after a prefix was dropped (`/Volumes/Mac*/../Users` is /Users).
// The shell does match a glob against the hidden /.nofollow (C2, measured: `echo /.no*/Users` prints /.nofollow/Users).
const MAX_ALIAS_READINGS = 64
export function aliasReadings(word) {
  if (!word.startsWith('/')) return [word]
  const is = (seg, name) => seg === name || (/[*?[]/.test(seg) && globMatchesName(seg, name))
  const isRoot = (r) => {
    const [x, y, z] = r.map((v) => v.toLowerCase())
    if (r.length === 1) return is(x, '.nofollow')
    if (r.length === 2) return (x === '.resolve' && /^\d+$/.test(y)) || (is(x, 'volumes') && rootVolumes().some((n) => is(y, n)))
    return r.length === 3 && is(x, 'system') && is(y, 'volumes') && is(z, 'data')
  }
  const reads = [[]]
  for (const seg of word.split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') { for (const r of reads) r.pop(); continue }
    let root = false
    for (const r of reads) {
      r.push(seg)
      if (r.length <= 3 && isRoot(r)) root = true
    }
    if (!root) continue
    if (reads.length >= MAX_ALIAS_READINGS) throw new Error('too many second names of / in one path: write the ordinary path (MACALIAS1225)')
    reads.push([])
  }
  // the first one is the word itself, normalized: it says something new only when a `..` climbs above /
  return [...new Set([word, ...reads.slice(/(?:^|\/)\.\.(?:\/|$)/.test(word) ? 0 : 1).map((r) => '/' + r.join('/'))])]
}
// The startup volume is also a symlink to / under /Volumes ("Macintosh HD"). A literal spelling resolves with realpath,
// but a glob (/Volumes/Mac*/...), a brace or an escaped space keeps the whole word from being resolved. So a command that
// names it is judged a second time with the prefix dropped, and a deny of either reading is a deny.
// Only the LINKS in /Volumes are read, never what stands behind an entry: a hung network mount must not hold every Bash
// call (card 33166b60, C3).
export function rootVolumeNamesIn(dir, fs = { readdirSync, readlinkSync }) {
  const names = new Set(['macintosh hd'])
  try {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!e.isSymbolicLink()) continue
      try { if (fs.readlinkSync(join(dir, e.name)) === '/') names.add(e.name.toLowerCase()) } catch { /* gone meanwhile */ }
    }
  } catch { /* no such directory: the default name only */ }
  return [...names]
}
let rootVolumeNames = null
const rootVolumes = () => (rootVolumeNames ??= rootVolumeNamesIn('/Volumes'))
const SEG = String.raw`(?:\\[^\n]|"[^"/\n]*"|'[^'/\n]*'|[^/\s;|&<>"'\\()])+`
export function rootVolumeReading(text) {
  const s = String(text ?? '')
  if (!/\/[^/]*[v*?[{\\"']/i.test(s)) return s
  const names = rootVolumes()
  const literal = names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') // a space inside the quotes of the whole word
  const rx = new RegExp(`(?<![^\\s;|&<>"'=(,:\`{])/+(${SEG})/+(${literal}|${SEG})(/?)`, 'gi')
  const plain = (w) => w.replace(/\\([\s\S])/g, '$1').replace(/["']/g, '').toLowerCase()
  const matches = (w, want) => (expandBraces(plain(w), 64) ?? [plain(w)]).some((e) => want.some((n) => e === n || (/[*?[]/.test(e) && globMatchesName(e, n))))
  return s.replace(rx, (all, a, b) => (matches(a, ['volumes']) && matches(b, names) ? '/' : all))
}
// Both readings of a Bash command, the written one first.
export function bothReadings(toolName, toolInput, judge) {
  const first = judge(toolInput)
  if (first.deny || toolName !== 'Bash' || typeof toolInput?.command !== 'string') return first
  const command = rootVolumeReading(toolInput.command)
  return command === toolInput.command ? first : judge({ ...toolInput, command })
}
// One real-path walk behind the aliases: the word may start with one, and so may what a symlink on the way leads to.
function throughAliases(p, walk) {
  let cur = aliasFree(p)
  for (let i = 0; i < 4; i++) {
    const real = walk(cur)
    const free = aliasFree(real)
    if (free === real) return real
    cur = free
  }
  return cur
}

// The real path of `p` even when it does not exist yet (a Write creates it): the deepest
// EXISTING ancestor resolved with realpathSync.native, the rest appended as given. The
// native call returns the on-disk case, so on a case-insensitive volume (macOS APFS
// default) LOCAL-HOOKS/a.py comes back as local-hooks/a.py; the JS realpathSync keeps the
// case it was given, and a missing file has no real path at all (review #2001). A
// dangling symlink is followed to where a write through it would land.
function realDeep(p) {
  return activeMemo ? realDeepMemo(p, activeMemo) : throughAliases(p, realWalk)
}
function realWalk(p) {
  const tail = []
  let cur = p
  for (let hops = 0; ; ) {
    try {
      const real = realpathSync.native(cur)
      return tail.length ? join(real, ...tail.reverse()) : real
    } catch {
      try {
        if (hops < 40 && lstatSync(cur).isSymbolicLink()) {
          hops++
          cur = resolve(dirname(cur), readlinkSync(cur))
          continue
        }
      } catch { /* missing: walk up */ }
      const up = dirname(cur)
      if (up === cur) return p
      tail.push(basename(cur))
      cur = up
    }
  }
}
// The per-call path memo (cards c76a84ce, 7a5f3ca7). realDeep probes realpath + lstat once per level of a missing tail,
// and the gates call it once per word x cwd. On macOS a missing name under /home goes to the automounter (~7-10 ms per
// probe, ENOENT included), so a text with a few dozen /home paths ran past the decision deadline and was denied.
// realDeepMemo(p, memo) returns EXACTLY what realDeep(p) does (it mirrors it step by step) and only skips probes whose
// answer is already known in this call:
//   - realpath successes and final results are cached per exact path string;
//   - a path whose realpath AND lstat both threw is "missing". Soundness: lstat(A) failing means A, or a component
//     above it, does not resolve, and ENOENT / ENOTDIR / EACCES / ELOOP / ENAMETOOLONG then hold for every path
//     below A as well, so realDeep would walk up through each of them without finding anything (it only follows a
//     symlink found by lstat). The same exact path is skipped on any spelling; paths below a missing ancestor only
//     when the path is normalized (cur === resolve(cur)), because `/a/missing/../b` is lexically below
//     /a/missing and is not missing, and never under a macOS magic root (/.vol/<dev>/<ino>, /.resolve/<n>/...), where
//     /.vol/<dev> does not resolve and the names below it do (measured, card 7a5f3ca7). The walk, its hop counter and its tail are unchanged, only the syscalls are
//     skipped, so the hop cap and `return p` at the root behave as in realDeep.
export const __probeStats = { realpath: 0, lstat: 0, readlink: 0 } // tests only: syscalls issued by realDeepMemo
export function __resetProbeStats() { __probeStats.realpath = 0; __probeStats.lstat = 0; __probeStats.readlink = 0 }

export function newPathMemo() {
  return { real: new Map(), missing: new Set(), deep: new Map() }
}

function knownMissing(cur, memo) {
  if (memo.missing.has(cur)) return true
  if (!memo.missing.size || cur !== resolve(cur) || cur.startsWith('/.')) return false
  for (let d = dirname(cur); ; ) {
    if (memo.missing.has(d)) return true
    const up = dirname(d)
    if (up === d) return false
    d = up
  }
}

export function realDeepMemo(p, memo) {
  return throughAliases(p, (q) => realWalkMemo(q, memo))
}
function realWalkMemo(p, memo) {
  const done = memo.deep.get(p)
  if (done !== undefined) return done
  const tail = []
  let cur = p
  for (let hops = 0; ; ) {
    if (!knownMissing(cur, memo)) {
      let real = memo.real.get(cur)
      if (real === undefined) {
        try {
          __probeStats.realpath++
          real = realpathSync.native(cur)
          memo.real.set(cur, real)
        } catch { /* not resolvable: look at the link itself */ }
      }
      if (real !== undefined) {
        const out = tail.length ? join(real, ...tail.reverse()) : real
        memo.deep.set(p, out)
        return out
      }
      let st = null
      if (hops < 40) {
        try {
          __probeStats.lstat++
          st = lstatSync(cur)
        } catch { memo.missing.add(cur) }
      }
      if (st && st.isSymbolicLink()) {
        hops++
        try {
          __probeStats.readlink++
          cur = resolve(dirname(cur), readlinkSync(cur))
          continue
        } catch { /* walk up */ }
      }
    }
    const up = dirname(cur)
    if (up === cur) { memo.deep.set(p, p); return p }
    tail.push(basename(cur))
    cur = up
  }
}
// One decision, one memo: every realDeep inside fn() (synchronous) shares it, and it is dropped at the end, so a tree
// that changes between calls is never read stale. A nested call keeps the outer memo.
let activeMemo = null
export function withPathMemo(fn) {
  const outer = activeMemo
  activeMemo ??= newPathMemo()
  try { return fn() } finally { activeMemo = outer }
}
// The key every protected-path comparison uses, in the file-tool AND the Bash branch:
// the nameForms() of the real path. Two keys are the same path if any form matches its
// counterpart (sameKey); a path is under a directory the same way (underKey).
export function pathKey(p) {
  return nameForms(realDeep(p))
}
export function sameKey(a, b) {
  return a.some((f, i) => f === b[i])
}
export function underKey(a, dir) {
  return a.some((f, i) => f === dir[i] || f.startsWith(dir[i] + '/'))
}

// Does a native file-tool call target the allowlist, store/extra-hooks.json or a script
// under local-hooks/? `allowlistPath` is the real file this install's egress-gate reads;
// tests pass a tmp one. EVERY comparison here reads every nameForms() form: the filesystem may
// be case-insensitive (review #2001), and on a case-sensitive one the extra denial is a
// look-alike name a sub-agent has no business writing either.
export function fileToolTargetsAllowlist(toolInput, allowlistPath = DEFAULT_ALLOWLIST_PATH, cwd = process.cwd()) {
  const raw = String(toolInput?.file_path ?? toolInput?.notebook_path ?? '')
  if (!raw) return false
  const forms = nameForms(raw)
  if (forms.some((f) => PROTECTED_BASENAMES.has(basename(f)))) return true
  if (forms.some((f) => /(^|\/)local-hooks(\/|$)/i.test(f))) return true
  const real = pathKey(resolve(cwd, expandHome(raw)))
  if (real.some((f) => PROTECTED_BASENAMES.has(basename(f)))) return true
  if (underKey(real, pathKey(join(dirname(allowlistPath), '..', 'local-hooks')))) return true
  return sameKey(real, pathKey(allowlistPath))
}

// GATEBSNEWLINE1212: a backslash-newline read the way the shell reads it (measured in bash 3.2, zsh 5.9, sh): JOINED
// (both characters removed) outside quotes, between double quotes, in `$(...)`, a backtick and `${...}`, and in the
// body of a heredoc whose delimiter is unquoted; KEPT between single quotes, in `$'...'`, in a quoted-delimiter heredoc
// body and in a comment (a comment ends at the newline; the next line is a new command). Two backslashes + newline are
// an escaped backslash and a real newline; a backslash + CR + LF is no continuation either (it escapes the CR). A `#`
// that a join puts inside a word is no comment. A heredoc opens only where the shell opens one: not inside $((...)),
// ((...)) or ${...}; its delimiter is the whole word, quoted if any part of it is quoted or backslashed (Dani 42445).
// A `(` group nests, so its `)` does not close an enclosing `$(` (Samu 42427). Returns null when the quoting does not
// resolve (an open quote or heredoc at the end): the caller then reads it both ways (joinOrSpace, and the gates'
// blind-join reading), and a deny from either reading denies.
export function joinContinuations(text) {
  const s = String(text ?? '')
  if (!s.includes('\\\n')) return s
  let out = ''
  let i = 0
  const pending = [] // heredocs opened on this line: { delim, quoted, strip }
  const stack = [] // open contexts: '"', '`', '$(', '${', '(' (a group), '((' (arithmetic, also $((...)))
  const top = () => stack[stack.length - 1]
  const wordStart = () => out === '' || /[\s;&|()<>]$/.test(out)
  const lineEnd = () => {
    // the newline itself is copied by the caller; then every pending heredoc body, line by line
    while (pending.length) {
      const h = pending.shift()
      for (;;) {
        if (i >= s.length) return false
        let nl = s.indexOf('\n', i)
        if (nl < 0) nl = s.length
        let line = s.slice(i, nl)
        // an unquoted body joins a continuation before the line is compared with the delimiter
        while (!h.quoted && /(?:^|[^\\])(?:\\\\)*\\$/.test(line) && nl < s.length) {
          line = line.replace(/\\$/, '')
          let nx = s.indexOf('\n', nl + 1)
          if (nx < 0) nx = s.length
          line += s.slice(nl + 1, nx)
          nl = nx
        }
        out += line
        i = nl
        const bare = (h.strip ? line.replace(/^\t+/, '') : line).replace(/\r$/, '')
        if (i < s.length) { out += '\n'; i++ }
        if (bare === h.delim) break
      }
    }
    return true
  }
  while (i < s.length) {
    const c = s[i]
    const ctx = top()
    if (ctx === "'") {
      out += c; i++
      if (c === "'") stack.pop()
      continue
    }
    if (ctx === "$'") {
      if (c === '\\' && i + 1 < s.length) { out += c + s[i + 1]; i += 2; continue }
      out += c; i++
      if (c === "'") stack.pop()
      continue
    }
    if (c === '\\') {
      if (s[i + 1] === '\n') { i += 2; continue }
      out += s.slice(i, i + 2); i += 2
      continue
    }
    if (ctx === '"') {
      if (c === '"') { stack.pop(); out += c; i++; continue }
      if (c === '`') { stack.push('`'); out += c; i++; continue }
      if (s.startsWith('$(', i)) { stack.push('$('); out += '$('; i += 2; continue }
      if (s.startsWith('${', i)) { stack.push('${'); out += '${'; i += 2; continue }
      out += c; i++
      continue
    }
    // unquoted, or inside `...`, $(...), ${...}, a group or arithmetic
    if (c === '`' && ctx === '`') { stack.pop(); out += c; i++; continue }
    if (ctx === '((' && s.startsWith('))', i)) { stack.pop(); out += '))'; i += 2; continue }
    if (c === ')' && (ctx === '$(' || ctx === '(')) { stack.pop(); out += c; i++; continue }
    if (c === '}' && ctx === '${') { stack.pop(); out += c; i++; continue }
    if (c === "'") { stack.push(s[i - 1] === '$' && out.endsWith('$') ? "$'" : "'"); out += c; i++; continue }
    if (c === '"') { stack.push('"'); out += c; i++; continue }
    if (c === '`') { stack.push('`'); out += c; i++; continue }
    if (s.startsWith('$((', i)) { stack.push('(('); out += '$(('; i += 3; continue }
    if (s.startsWith('$(', i)) { stack.push('$('); out += '$('; i += 2; continue }
    if (s.startsWith('${', i)) { stack.push('${'); out += '${'; i += 2; continue }
    if (s.startsWith('((', i) && ctx !== '((' && wordStart()) { stack.push('(('); out += '(('; i += 2; continue }
    if (c === '(') { stack.push('('); out += c; i++; continue }
    const inExpansion = ctx === '${' || ctx === '(('
    if (c === '#' && wordStart() && !inExpansion) {
      let nl = s.indexOf('\n', i)
      if (nl < 0) nl = s.length
      out += s.slice(i, nl); i = nl
      continue
    }
    if (c === '<' && s[i + 1] === '<' && s[i + 2] !== '<' && !inExpansion) {
      const h = heredocWord(s, i)
      if (h) {
        pending.push({ delim: h.delim, quoted: h.quoted, strip: h.strip })
        out += s.slice(i, h.end); i = h.end
        continue
      }
    }
    if (c === '\n') {
      out += c; i++
      if (pending.length && !lineEnd()) return null
      continue
    }
    out += c; i++
  }
  if (stack.length || pending.length) return null
  return out
}

// The heredoc operator at s[i] (`<<` or `<<-`) and its delimiter word as the shell reads it: every quoted and unquoted
// part up to a blank or a metacharacter; the delimiter is the parts' text without the quoting, and it is quoted if any
// part is quoted or backslashed. null when no word follows.
function heredocWord(s, i, end = /[\s;&|()<>]/) {
  let j = i + 2
  const strip = s[j] === '-'
  if (strip) j++
  while (s[j] === ' ' || s[j] === '\t') j++
  let delim = ''
  let quoted = false
  const start = j
  while (j < s.length && !end.test(s[j])) {
    const c = s[j]
    if (c === "'" || c === '"') {
      const e = s.indexOf(c, j + 1)
      if (e < 0) return null
      delim += s.slice(j + 1, e); quoted = true; j = e + 1
      continue
    }
    if (c === '\\') {
      if (j + 1 >= s.length || s[j + 1] === '\n') return null
      delim += s[j + 1]; quoted = true; j += 2
      continue
    }
    delim += c; j++
  }
  return j > start ? { delim, quoted, strip, end: j } : null
}

// The gates' second reading when joinContinuations cannot resolve the quoting, or when its reading still keeps a
// backslash-newline: every backslash-newline joined, blind (Dani, card 42384: an open quote may be closed elsewhere
// by the shell, so both readings count, and either deny denies; Samu 42427: a kept one may be a quote the helper
// tracked differently from the shell, so it gets the second reading too). null when no second reading is needed.
export function blindJoinReading(command) {
  const s = String(command ?? '')
  if (!s.includes('\\\n')) return null
  const joined = joinContinuations(s)
  if (joined != null && !joined.includes('\\\n')) return null
  const data = printedHeredocLength(s)
  const blind = s.slice(0, data) + s.slice(data).replace(/\\\n/g, '')
  return blind === s ? null : blind
}

// The one body the blind join leaves as it is: the command opens with `cat <<'TAG'` alone on its line, so the body is data
// that is only printed and the shell joins nothing in it; joined, a line ending in a backslash swallowed the terminator.
// The length up to and with the terminator line, 0 for any other command (a pipe, a redirect, a substitution around it).
function printedHeredocLength(s) {
  const open = /^cat <<(-?)(['"])([A-Za-z_]\w*)\2\n/.exec(s)
  if (!open) return 0
  for (let at = open[0].length; at < s.length;) {
    const nl = s.indexOf('\n', at)
    const end = nl < 0 ? s.length : nl
    const line = s.slice(at, end)
    if ((open[1] ? line.replace(/^\t+/, '') : line) === open[3]) return Math.min(end + 1, s.length)
    at = end + 1
  }
  return 0
}

// The gates' third reading (Dani, card 42445): a line that holds a word-start `#` and ends in a continuation, read
// with that backslash dropped, so the comment ends at the newline and the next line is a command. Where the helper
// sees a heredoc body or a delimiter the shell does not (`$((1<<2))`, `${x:-<<2}`, `<<'A'B`), it joins such a line,
// and the next line's command is hidden in the comment; the shell runs it. null when no line has that form.
export function commentBreakReading(command) {
  const s = String(command ?? '')
  if (!s.includes('\\\n')) return null
  const lines = s.split('\n')
  let changed = false
  for (let i = 0; i < lines.length - 1; i++) {
    const trail = /\\+$/.exec(lines[i])?.[0].length ?? 0
    if (trail % 2 === 1 && /(?:^|[\s;&|()])#/.test(lines[i])) { lines[i] = lines[i].slice(0, -1); changed = true }
  }
  return changed ? lines.join('\n') : null
}

// The blanks the gates split on (\s) are more than the shell's space, tab and newline. A no-break space, a CR or a form
// feed is a letter to the shell: `x<NBSP># ; rm f` has no comment and `A=1<NBSP>b rm f` runs rm. Read once more with each
// such sign as a letter. null when the command has none.
export function oddBlankReading(command) {
  const s = String(command ?? '')
  const read = s.replace(/[^\S \t\n]/g, '_')
  return read === s ? null : read
}

// bash ends the redirection at `>&-` and `<&-` (close it), so a word glued behind is an argument: `rm >&-f` removes f, while
// the gates read one redirection there. Read once more with the word on its own. null when the command has none.
export function closedFdReading(command) {
  const s = String(command ?? '')
  const read = s.replace(/[<>]&-(?=[^\s;&|<>()])/g, '$& ')
  return read === s ? null : read
}

// bash reads a name in `coproc curl if <url>`, zsh knows no name there and runs curl with the rest as arguments. The gates
// read it as bash does; read once more without the coproc word, as zsh. null when the command has none.
export function coprocReading(command) {
  const s = String(command ?? '')
  const read = s.replace(/(?<![\w./-])coproc(?=[\s\\])/g, '')
  return read === s ? null : read
}

// zsh runs `=(cmd)` where a word starts, a parameter's default included (`${x:-=(cmd)}`), and bash 5.3 runs `${ cmd; }`
// and `${| cmd; }`, while the gates read plain text there. Read once more with the first written `<(cmd)` and the others
// `$( cmd; )`. null when the command has none.
const ZSH_FILE_SUBST = /(?<![^\s;&|()<>'"`])=\(/g
const ZSH_DEFAULT_SUBST = /(\$\{[^{}\s]*[-=+?])=\(/g // read from the `${` on: a lookbehind took 7 s on 90 KB of `a=(`
export function substitutionReading(command) {
  const s = String(command ?? '')
  const out = s.split('')
  const ends = new Map() // where a `${ ` stands -> where its `}` stands, -1 when it has none
  const lastClose = s.lastIndexOf('}')
  for (const { index } of s.matchAll(/\$\{(?=[ \t\n|])/g)) {
    if (index > lastClose) break // none of the rest can end; 15 000 of them took 33 s, a scan to the end each
    if (!ends.has(index)) funsubEnds(s, index, ends)
    const end = ends.get(index)
    if (end === -1) continue
    out[index + 1] = '('
    if (s[index + 2] === '|') out[index + 2] = ' '
    out[end] = ')'
  }
  const read = out.join('')
    .replace(ZSH_FILE_SUBST, (eq, at, all) => (/[<>]/.test(all[at - 1] ?? '') ? ' <(' : '<('))
    .replace(ZSH_DEFAULT_SUBST, '$1<(')
  return read === s ? null : read
}
// Finds the `}` that ends the `${ ` substitution at `at`, and of each one nested in it (one scan for a nest of them):
// the first `}` standing where a reserved word is read that no `{` group or `${x}` inside has taken. Quotes count from
// the substitution on only, so one written in a code string (sh -c '...') is read too.
function funsubEnds(s, at, ends) {
  const frame = (from) => ({ at: from, groups: 0, params: 0, closedAt: -1 }) // closedAt: the last group's `}`
  const open = [frame(at)]
  for (let i = at + 3; i < s.length && open.length; i++) {
    const c = s[i]
    const top = open.at(-1)
    if (c === '\\') i++
    else if (c === "'" || c === '`') { i = s.indexOf(c, i + 1); if (i === -1) break }
    else if (c === '"') { i = dquoteEnd(s, i + 1); if (i === -1) break }
    else if (c === '$' && s[i + 1] === "'") { for (i += 2; i < s.length && s[i] !== "'"; i++) if (s[i] === '\\') i++ }
    else if (c === '#' && /[\s;&|(]/.test(s[i - 1])) { const nl = s.indexOf('\n', i); i = (nl < 0 ? s.length : nl) - 1 }
    else if (c === '$' && s[i + 1] === '{') {
      if (/[ \t\n|]/.test(s[i + 2] ?? '')) { open.push(frame(i)); i += 2 } else { top.params++; i++ }
    } else if (c === '{' && /\s/.test(s[i + 1] ?? '') && commandPosition(s.slice(Math.max(top.at + 3, i - 32), i))) top.groups++
    else if (c === '}') {
      if (top.params) { top.params--; continue }
      let j = i - 1
      while (s[j] === ' ' || s[j] === '\t') j--
      if (j !== top.closedAt && !/[;&\n)]/.test(s[j]) && !/(?:\]\]|(?<![^\s;&])(?:fi|done|esac))$/.test(s.slice(Math.max(0, j - 4), j + 1))) continue
      if (top.groups) { top.groups--; top.closedAt = i } else { ends.set(top.at, i); open.pop() }
    }
  }
  for (const f of open) ends.set(f.at, -1)
}

// Index of the `}` closing an unquoted `${` whose text starts at `from`, or -1: no end, or a `<(`, `>(` or `$'` in it,
// where a `}` may close something else (a `$( )` and a backtick are stepped over). The text as written is judged too, so a form that is
// none loses no denial.
// More than 32 levels are not followed: one scan per `${` without a bound took 16 s on 90 KB of them.
function paramEnd(s, from) {
  let depth = 1
  for (let i = from; i < s.length; i++) {
    const c = s[i]
    if (c === '\\') i++
    else if (c === '`' || s.startsWith('$(', i)) { i = c === '`' ? s.indexOf('`', i + 1) : substEnd(s, i + 2); if (i === -1) return -1 }
    else if (/^[<>]\(|^\$'/.test(s.slice(i, i + 2))) return -1
    else if (c === "'") { i = s.indexOf("'", i + 1); if (i === -1) return -1 }
    else if (c === '"') {
      while (s[++i] !== '"') {
        if (i >= s.length || s[i] === '`' || s.startsWith('$(', i)) return -1
        if (s[i] === '\\') i++
      }
    } else if (s.startsWith('${', i)) { if (++depth > 32) return -1; i++ } else if (c === '}' && --depth === 0) return i
  }
  return -1
}

// c9056ac76: `${x:-;}` is one word, a separator in it ends no command. One more reading with the separators of such a
// word written as letters (same length), next to the text as written: it only adds a denial. null when there is none.
export function paramWordReading(command) {
  const s = String(command ?? '')
  let out = ''
  let last = 0
  for (let i = s.indexOf('${'); i !== -1; i = s.indexOf('${', i + 1)) {
    if (escapedAt(s, i)) continue // `\${` opens nothing, and a run of them cost a scan to the end each
    const close = paramEnd(s, i + 2)
    if (close === -1) continue
    out += s.slice(last, i) + s.slice(i, close + 1).replace(/[;|&<>()\n]/g, '_')
    last = close + 1
    i = close
  }
  const read = out + s.slice(last)
  return read === s ? null : read
}

// Every second reading a gate entry checks next to its own; a deny in any of them denies (GATEBSNEWLINE1212).
export function altReadings(command) {
  return [blindJoinReading(command), commentBreakReading(command), oddBlankReading(command), closedFdReading(command), coprocReading(command), substitutionReading(command), paramWordReading(command), ...heredocReadings(command)].filter((r) => r != null)
}

// GATEPARAMHEREDOC1214: which `<<` opens a heredoc, as bash 3.2 and zsh 5.9 read it. Inside arithmetic, ${...}, an index,
// an array or a pattern group, in a comment, behind a backslash, or in a substitution that closes on the same line it
// opens none, and the lines below it are commands. -> the index lists of the `<` that are text there. A context the
// reader does not know keeps the reading the gates had; joinContinuations keeps its own, looser rule on purpose.
const ARITH_LEAD = /(?:^|[\s;&|()`])(?:if|while|until|elif|for|then|else|do|time|coproc|!|\{)$/
const WORD_EDGE = /[\s;&|()`]/
const WORD_BREAK = /[\s;&|()<>]/
const TAG_END = /[\s;&|()<>`]/ // a backtick closes its substitution
const NO_HEREDOC_IN = new Set(['${', '((', '$[', '[[', '[', '=(', '@(']) // a `<<` directly in one of these opens nothing

// `notes.kept`: the backslashes at the end of a comment. `notes.quoted` and `notes.dollar`: an apostrophe the shells read
// differently, in a `${...}` inside double quotes and behind a `$`. `as` picks the reading of each: quoted 'plain' (zsh: the
// character itself), else it opens a quote; dollar 'ansi' (every one opens $'...'), 'plain' (none, as in
// dash), 'bash5' (never behind `$$`), else as bash 3.2.
function textRedirects(text, notes = {}, as = {}) {
  const s = String(text ?? '')
  const dead = []
  if (!/<(?:\\\n)*</.test(s)) return dead
  const stack = []
  const pending = []
  let refused = false
  const cases = caseTracker(s)
  let i = 0
  let tick = -1 // index just behind an opening backtick: a word starts there
  const wordStart = (k) => k === 0 || k === tick || WORD_BREAK.test(s[k - 1])
  const behind = (k) => s.slice(Math.max(0, k - 256), k)
  // the nearest context that is no plain group: `((1+(2<<E) ))` is still arithmetic, `$(( $( (cat <<E` is a command
  const inHere = () => { for (let k = stack.length - 1; k >= 0; k--) if (stack[k] !== '(') return NO_HEREDOC_IN.has(stack[k]); return false }
  // an apostrophe behind `$`: `\$'` is a plain quote; behind `$$` bash 3.2 reads $'...' inside `${...}` and `$(...)` only
  const ansi = (k) => {
    if (s[k - 1] !== '$') return false
    notes.dollar = true
    if (as.dollar === 'ansi' || as.dollar === 'plain') return as.dollar === 'ansi'
    let d = k
    while (d > 0 && s[d - 1] === '$') d--
    let b = d
    while (b > 0 && s[b - 1] === '\\') b--
    // bash 5 drops the backslash in an array literal inside `$(...)`
    const bare = as.dollar === 'bash5' && stack[stack.length - 1] === '=(' && stack.includes('$(')
    const live = k - d - (bare ? 0 : (d - b) % 2)
    if (live <= 0) return false
    if (live % 2 === 1) return true
    return as.dollar !== 'bash5' && stack.slice(stack.lastIndexOf('`') + 1).some((c) => c === '${' || c === '$(')
  }
  const inQuoted = () => { for (let k = stack.length - 1; k >= 0; k--) if (stack[k] !== '${') return stack[k] === '"'; return false }
  // a heredoc opened inside a substitution ends where the substitution closes on the same line: what follows the line runs
  const closed = () => { for (let k = pending.length - 1; k >= 0; k--) if (pending[k].depth > stack.length) dead.push([pending[k].at, pending[k].at + 1]), pending.splice(k, 1) }
  // name[...]= or +=, the brackets counted (paired once, on first use)
  let pairs = null
  const assigned = (k) => {
    if (!pairs) { pairs = new Map(); const at = []; for (let j = 0; j < s.length; j++) { if (s[j] === '[') at.push(j); else if (s[j] === ']' && at.length) pairs.set(at.pop(), j) } }
    const e = pairs.get(k)
    return e !== undefined && (s[e + 1] === '=' || s.startsWith('+=', e + 1))
  }
  const push = (c, n) => { stack.push(c); i += n }
  while (i < s.length) {
    const c = s[i]
    const ctx = stack[stack.length - 1]
    // the shells look for the closing backtick first, a quote inside does not hide it; `\`` is not one
    if ((ctx === "'" || ctx === "$'") && /[`\\]/.test(c) && stack.includes('`')) {
      if (c === '`') { stack.length = stack.lastIndexOf('`'); closed(); i++; continue }
      if (/[`\\]/.test(s[i + 1] ?? '')) { i += 2; continue }
    }
    if (ctx === "'") { if (c === "'") stack.pop(); i++; continue }
    if (ctx === "$'") { if (c === '\\') { i += 2; continue } if (c === "'") stack.pop(); i++; continue }
    if (c === '\\') {
      // `\<<f`: an escaped `<` and then a redirection: only the escaped one is text
      if (ctx !== '"' && s[i + 1] === '<' && s[i + 2] === '<') dead.push([i + 1])
      i += 2; continue
    }
    if (c === '`') {
      // a backtick closes the innermost open one, whatever is open inside it
      const k = stack.lastIndexOf('`')
      if (k >= 0) { stack.length = k; closed(); i++ } else { push('`', 1); tick = i }
      continue
    }
    // `$$(`, `$${`, `$$[`: the process id and a plain bracket; bash 3.2 opens an expansion there
    if (c === '$' && s[i + 1] === '$' && /[({[]/.test(s[i + 2] ?? '')) { notes.dollar = true; if (as.dollar) { i += 2; continue } }
    if (ctx === '"') {
      if (c === '"') { stack.pop(); i++; continue }
      if (s.startsWith('$((', i)) { push('((', 3); continue }
      if (s.startsWith('$(', i)) { push('$(', 2); continue }
      if (s.startsWith('${', i)) { push('${', 2); continue }
      if (s.startsWith('$[', i)) { push('$[', 2); continue }
      i++; continue
    }
    if (ctx === '((' && s.startsWith('))', i)) { stack.pop(); i += 2; continue }
    if (ctx === '[[' && s.startsWith(']]', i)) { stack.pop(); i += 2; continue }
    if (c === ']' && (ctx === '$[' || ctx === '[')) { stack.pop(); i++; continue }
    if (c === ')' && ctx && ctx !== '${' && ctx !== '((') {
      if (!((ctx === '$(' || ctx === '(') && cases.pattern(stack.length)) && /\($/.test(ctx)) { stack.pop(); if (ctx === '$(') closed() }
      i++; continue
    }
    if (c === ')') { cases.pattern(stack.length); i++; continue }
    if (c === '}' && ctx === '${') { stack.pop(); i++; continue }
    cases.see(i, stack.length)
    if (c === "'" && ctx === '${' && inQuoted()) { notes.quoted = true; if (as.quoted) { i++; continue } }
    if (c === "'") { push(ansi(i) ? "$'" : "'", 1); continue }
    if (c === '"') { push('"', 1); continue }
    if (s.startsWith('$((', i)) { push('((', 3); continue }
    if (s.startsWith('$(', i)) { push('$(', 2); continue }
    if (s.startsWith('${', i)) { push('${', 2); continue }
    if (s.startsWith('$[', i)) { push('$[', 2); continue }
    if (s.startsWith('((', i) && ctx !== '((' && (wordStart(i) || ARITH_LEAD.test(behind(i)))) { push('((', 2); continue }
    if (s.startsWith('[[', i) && wordStart(i) && /\s/.test(s[i + 2] ?? '')) { push('[[', 2); continue }
    if (c === '[') {
      if (NO_HEREDOC_IN.has(ctx) || (ctx === '(' && inHere())) { push('[', 1); continue }
      if (nameBehind(s, i) && assigned(i) && !argument(s, i)) { push('[', 1); continue }
    }
    // bash drops a line with one of these in an array literal and reads on behind it (zsh takes some as a pattern)
    if (ctx === '=(' && (/[;|&]/.test(c) || (/[<>]/.test(c) && s[i + 1] !== '(') || (c === '(' && !/[<>=@?*+!]/.test(s[i - 1])))) refused = true
    if (c === '(') {
      // `<(`, `>(` and zsh's `=(` run a command, as `$(` does; `name=(` is an array, `@(` a pattern group
      const at = s[i - 1] === '=' ? (s[i - 2] === '+' ? i - 2 : i - 1) : -1
      const run = /[<>]/.test(s[i - 1] ?? '') || (at === i - 1 && (at === 0 || WORD_EDGE.test(s[at - 1])))
      push(run ? '$(' : /[@?*+!]/.test(s[i - 1] ?? '') ? '@(' : at >= 0 && nameBehind(s, at) ? '=(' : '(', 1); continue
    }
    if (c === '#' && wordStart(i) && !NO_HEREDOC_IN.has(ctx)) {
      // to the end of the line, or to the backtick that closes this one
      let nl = s.indexOf('\n', i)
      if (nl < 0) nl = s.length
      if (s[nl - 1] === '\\') (notes.kept ??= new Set()).add(nl - 1)
      if (stack.includes('`')) { const t = s.indexOf('`', i); if (t >= 0 && t < nl) nl = t }
      for (let k = s.indexOf('<<', i); k !== -1 && k < nl; k = s.indexOf('<<', k + 2)) dead.push([k, k + 1])
      // bash 3.2 closes a `$(` at a `)` inside its comment; zsh does not: the heredocs opened in it are read as closed too
      const sub = stack.lastIndexOf('$(')
      if (sub >= 0 && s.slice(i, nl).includes(')')) for (let k = pending.length - 1; k >= 0; k--) if (pending[k].depth > sub) dead.push([pending[k].at, pending[k].at + 1]), pending.splice(k, 1)
      i = nl
      continue
    }
    if (s.startsWith('<<<', i) && !NO_HEREDOC_IN.has(ctx)) { i += 3; continue }
    if (s.startsWith('<<', i)) {
      const h = inHere() ? null : heredocWord(s, i, TAG_END)
      if (h) { pending.push({ ...h, at: i, depth: stack.length }); i = h.end } else { dead.push([i, i + 1]); i += 2 }
      continue
    }
    i++
    if (c !== '\n') continue
    if (refused) for (const h of pending.splice(0)) dead.push([h.at, h.at + 1])
    refused = false
    while (pending.length) i = heredocBodyEnd(s, i, pending.shift())
  }
  return dead
}
// a name ends at i and starts a word
function nameBehind(s, i) {
  let k = i
  while (k > 0 && /\w/.test(s[k - 1])) k--
  return k < i && !/\d/.test(s[k]) && (k === 0 || WORD_EDGE.test(s[k - 1]))
}
// the word that ends at i stands behind a plain word on its line: an argument (`declare a[1<<E ]=5` opens a heredoc)
function argument(s, i) {
  let k = i
  while (k > 0 && /\w/.test(s[k - 1])) k--
  let e = k
  while (e > 0 && /[ \t]/.test(s[e - 1])) e--
  let b = e
  while (b > 0 && /[\w./-]/.test(s[b - 1])) b--
  if (e === k || !/[A-Za-z_]/.test(s[b]) || b === e || ARITH_LEAD.test(s.slice(b, e))) return false
  return b === 0 || (/[\s;&|(]/.test(s[b - 1]) && s[b - 2] !== '\\')
}
function heredocBodyEnd(s, i, h) {
  while (i < s.length) {
    let nl = s.indexOf('\n', i)
    if (nl < 0) nl = s.length
    const line = s.slice(i, nl)
    i = nl + 1
    if ((h.strip ? line.replace(/^\t+/, '') : line) === h.delim) break
  }
  return Math.min(i, s.length)
}

// The gates' heredoc reading: those `<` written as `_`, in the command as written and with the backslash-newlines joined
// (the shell joins `<\` newline `<` into one operator): all of them, and all but those that end a comment, where the
// shell joins nothing. [] when every `<<` opens a heredoc.
// Every gate asks it at every depth it reads shell text at; a deny in it denies, the reading as written stays.
export function heredocReadings(command) {
  const s = String(command ?? '')
  const out = new Set()
  const add = (t, dead) => {
    if (!dead.length) return
    const chars = t.split('')
    for (const k of dead.flat()) chars[k] = '_'
    out.add(chars.join(''))
  }
  const read = (t) => {
    const notes = {}
    // every pair of the two choices the text has; one reading may show an apostrophe another one took for quoted text
    const left = [undefined, 'plain'].flatMap((quoted) => [undefined, 'bash5', 'ansi', 'plain'].map((dollar) => ({ quoted, dollar })))
    for (let k; (k = left.findIndex((as) => (!as.quoted || notes.quoted) && (!as.dollar || notes.dollar))) >= 0;) add(t, textRedirects(t, notes, left.splice(k, 1)[0]))
    return notes
  }
  const { kept } = read(s)
  if (s.includes('\\\n')) {
    const joined = new Set([s.replace(/\\\n/g, ''), s.replace(/\\\n/g, (m, at) => (kept?.has(at) ? m : ''))])
    for (const t of joined) read(t)
  }
  return [...out]
}

// Every text the second readings lead to (a reading has second readings of its own), each distinct one once: several
// readings reach one text in every order of them, and a gate that called itself on each reading judged it each time.
// A text comes after its own readings, so the first denial is the same one as that recursion met. The `seen` set lives
// as long as one walk, in which only the text changes: cwd, options and the case readings are the caller's.
export function* everyReading(command, readings = altReadings, seen = new Set()) {
  for (const r of readings(command)) {
    if (seen.has(r)) continue
    seen.add(r)
    yield* everyReading(r, readings, seen)
    yield r
  }
}

// The shell's reading where it resolves, else today's (a space): a gate entry adds the blind-join reading for the
// unresolved case (GATEBSNEWLINE1212).
export function joinOrSpace(text) {
  return joinContinuations(text) ?? String(text ?? '').replace(/\\\r?\n/g, ' ')
}

// Split a compound command into individual simple commands, so a token in one
// segment cannot trip a check anchored in another (e.g. `cat store && cp a b`).
// Line-continuations (backslash-newline) are collapsed FIRST, exactly as the
// shell's lexer does it (joinShellLines: an odd backslash run before LF only, not
// inside '...' or a comment, nothing left in their place), so a single command
// continued across lines stays ONE segment and a `\\<newline>` or a comment ending
// in a backslash does NOT hide the next line; only real separators split.
// (`tmux \<newline>send-keys` joins to `tmux send-keys`; `tmux\<newline>send-keys`
// joins to the single word `tmuxsend-keys`, which is what the shell runs.)
//
// KNOWN LIMITATIONS (accepted, defense-in-depth -- the runtime tool-deny is the
// primary guard, this Bash hook is a second layer; a sub-agent is not adversarial
// to its own gate, it just must not casually self-pace):
//   - Not quote-aware: a separator INSIDE quotes (e.g. a commit message
//     `git commit -m "fix; crontab -r"`) splits and could false-deny. Rare
//     enough (the quoted ; must be immediately followed by a blocked binary at a
//     segment start) that a full shell-tokenizer is not warranted here. The
//     opposite error is covered too (card 0bb35172): a quoted newline or `;`
//     can also cut a dangerous pair in two (`tmux 'a<NL>' send-keys`), so the
//     gate additionally runs maskedSegments, which cuts only where the shell
//     does, on top of this naive list. Still open (accepted, spec Q2): a QUOTED
//     command word followed by a quoted newline (`'tmux' 'a<NL>' send-keys`):
//     the naive pass cuts it in two and the masked pass blanks the quoted word.
//   - A $(...) or backtick substitution that assigns a scheduler result
//     (`X=$(crontab -)`, `X=`crontab -``) is caught by SCHEDULER_RX's boundary
//     anchor, which now includes both `(` and the backtick.
//   - Code piped into a shell (`echo ... | sh`) is not decided.
//   - Code run by another interpreter (`python3 -c`, `node -e`) is not decided.
// The shell's command separators, shared by splitSegments and anchoredSegments.
const SEGMENT_SEPARATOR_SOURCE = '&&|\\|\\||[;&|]|\\r?\\n'

export function splitSegments(command) {
  return joinShellLines(String(command ?? ''))
    .split(new RegExp(SEGMENT_SEPARATOR_SOURCE))
    // trim so a leading-separator segment (" at now") anchors at ^ correctly
    .map((s) => s.trim())
}

// Split like splitSegments, but ONLY on separators the shell would actually
// treat as separators -- never on one that sits inside a quoted string or a
// heredoc body. Returns null when the quoting cannot be resolved with
// confidence, and every caller must then fall back to the naive splitter.
//
// WHY THIS EXISTS (measured 2026-08-05, five denials in one morning -- three
// mine, two taric's): splitSegments is not quote-aware, so PROSE can manufacture
// a command position that never existed. All five denials had the same cause: a
// grep pattern quoted inside an inter-agent message,
//   Minta: stop.sh <bar> launchctl <bar> com.janna.dashboard
// The `<bar>` split it, the middle piece trimmed down to the bare word
// `launchctl`, and SCHEDULER_RX's end-of-segment branch reads a bare `launchctl`
// as a real (interactive) invocation -- correctly, for a real command line.
// Nothing was scheduled; five messages simply never went out. From outside, a
// hard-gate denial is indistinguishable from an agent that stayed silent.
//
// The route decided it: the SAME text passes as `curl -d '<json>'` (the payload
// is blanked by stripDataPayloads) and is denied when sent from a python
// heredoc, which has no -d argument to blank. Choosing how to send a message
// had quietly become a security decision. stripDataPayloads' own comment names
// this false-positive class as its target -- it is implemented for exactly one
// route, so the gap is unfinished work, not an oversight.
//
// SCOPE, and this is the part that matters: the result feeds ONLY the anchored
// scheduler check. The unanchored patterns (tmux+send-keys, nohup+claude,
// claude+/loop) keep scanning naive segments, quoted regions included, because
// they do NOT depend on a command position that prose can fake -- and because
// measurement showed the naive scan is what catches a real
// `subprocess.run(['tmux','send-keys',...])` hidden in a heredoc body. Handing
// them quote-aware segments would have removed the detection of the very
// incident vector this gate was built for, under the banner of a structural fix.
//
// FAIL-CLOSED in three places, because "could not parse" must mean "scan more",
// never "scan less":
//   - unterminated quote or heredoc -> null (caller uses the naive split)
//   - a double-quoted region containing $(...) or a backtick -> null; the shell
//     runs what is inside, so a `;` in there IS a real separator
//   - a heredoc with an UNQUOTED tag whose body contains $(...) or a backtick
//     -> null, same reason (an unquoted tag expands the body)
// NOTE ON THE SHAPE OF THIS FIX. The first attempt made the SEGMENTER
// quote-aware and left the regexes alone. It failed one corpus case:
//   echo 'grep: foo <bar> crontab <bar> bar'
// stayed denied, because SCHEDULER_RX carries its OWN boundary anchor
// (SCHED_BOUNDARY includes the bar), so it re-finds a command position INSIDE a
// segment. Keeping the quoted text in the segment at all was the mistake. The
// `launchctl` cases passed only by luck -- LAUNCHCTL_SUBCOMMAND's lookahead
// happened to reject the following bar. So the primitive is not "split more
// carefully", it is "the inert text must not be there": mask it out, then let
// the existing splitter and regexes run unchanged on what remains.
// `heredocs` (optional): when an array is passed, every heredoc the scan resolved
// is pushed onto it as { opStart, bodyStart, bodyEnd, end, quotedTag, runsBody } in the coordinates
// of the continuation-joined source (which has the same length as the returned
// mask). shellSegments uses it to hand a heredoc body back to the command that
// owns it; the scan itself is unchanged.
// Index of the `)` closing a `$(` whose body starts at `from`, or -1. Quotes
// and nested substitutions inside the body are skipped as bash reads them, so
// `"$(grep -o '"x": "[^"]*"' f)"` closes where bash closes it.
// F21: which `)` inside a substitution ends a case pattern and not the substitution. Read once here for the readers that
// find a substitution's end (self-pace, egress / download-exec, db-write); the mail gate and its python twin carry the
// same rule. A case opens at the word `case` in command position; its head word says how it ends: `in` at an `esac`,
// zsh's `{` at the matching `}`, each in command position.
let caseReading = true
let casePatternRead = false
// Card 2ff2428c BE-7: shellSegments reads a command substitution with a heredoc, a comment or a case in it the v1.58.0
// way. Where the reading before gives another text, this is set, and bothCaseReadings judges that text as well.
let substAsBefore = false
let substReadOtherwise = false
const CASE_WORD_AT = /(?<![^\s;&|()`])(?:case(?=\s)|(?:in|esac|\{|\})(?![^\s;&|()`]))/y
const ESAC_AFTER = /(?:^|[\s;&|()])(?:in|\}|fi|done|esac)\s*$/
// A reader that finds no end with the patterns read looks again without them (read: false): `case x in` was only text.
export function caseTracker(text, read = true) {
  const open = []
  return {
    // a `)` outside quotes: true when it ends a pattern of the case open at this depth
    pattern(depth) {
      while (open.length && open.at(-1).depth > depth) open.pop()
      if (!open.at(-1)?.end || open.at(-1).depth !== depth) return false
      casePatternRead = true
      return true
    },
    // any other character outside quotes
    see(k, depth) {
      if (!read || !caseReading) return
      CASE_WORD_AT.lastIndex = k
      const w = CASE_WORD_AT.exec(text)?.[0]
      if (!w) return
      const top = open.at(-1)?.depth === depth ? open.at(-1) : null
      const before = text.slice(Math.max(0, k - 4096), k)
      if (w === 'case') { if (commandPosition(before)) open.push({ depth, end: null, groups: 0 }) }
      else if (!top) return
      else if (!top.end) { if (w === 'in') top.end = 'esac'; else if (w === '{') top.end = '}' }
      else if (w === 'esac') { if (top.end === w && (commandPosition(before) || ESAC_AFTER.test(before))) open.pop() }
      else if (top.end === '}' && w === '{') { if (commandPosition(before)) top.groups++ }
      else if (top.end === '}' && w === '}' && --top.groups < 0) open.pop()
    },
  }
}
// F21 (Samu 49796): reading a pattern's `)` may only ADD a denial. The text rules above are no full shell parser, so a
// command where one was read is judged a second time with every `)` counted, as before F21, and either denial denies.
// The same holds for a substitution shellSegments reads otherwise than before v1.58.0 (card 2ff2428c BE-7): the command
// is judged once more with the substitutions and the case patterns both as before.
export function bothCaseReadings(judge, denies) {
  if (!caseReading) return judge()
  // a judge may call another one: what the inner one read counts for the outer one too
  const outerCase = casePatternRead
  const outerSubst = substReadOtherwise
  casePatternRead = false
  substReadOtherwise = false
  try {
    const read = judge()
    if (denies(read)) return read
    if (casePatternRead) {
      caseReading = false
      const counted = judge()
      if (denies(counted)) return counted
    }
    if (substReadOtherwise) {
      caseReading = false
      substAsBefore = true
      const before = judge()
      if (denies(before)) return before
    }
    return read
  } finally {
    caseReading = true
    substAsBefore = false
    casePatternRead ||= outerCase
    substReadOtherwise ||= outerSubst
  }
}
function substEnd(src, from) {
  let depth = 1
  const cases = caseTracker(src)
  for (let k = from; k < src.length; k++) {
    const c = src[k]
    if (c === '\\') { k++; continue }
    if (c === "'") { const e = src.indexOf("'", k + 1); if (e === -1) return -1; k = e; continue }
    if (c === '"') { const e = dquoteEnd(src, k + 1); if (e === -1) return -1; k = e; continue }
    if (c === '(') depth++
    else if (c === ')') { if (!cases.pattern(depth) && --depth === 0) return k }
    else cases.see(k, depth)
  }
  return -1
}
// F21: caseBranches over the text and over every $( ) body in it (same length): self-pace reads a substitution's
// commands in place, so a case inside one is read there.
// The word `case` is found by the text before it, and an argument can look the same (`echo 'x' - case x in a | sh`): the
// `|` then is a pipe, not a pattern list. So a text this changed counts as a pattern read, and bothCaseReadings judges
// the command a second time with the text left as it is (card 2ff2428c, BE-1 B1).
function caseBranchesDeep(text) {
  // no such word, nothing to read: a long text of open `$(` took 16 s here (each one is looked up to the end)
  if (!caseReading || !text.includes('case')) return text
  let out = caseBranches(text)
  for (let i = text.indexOf('$('); i !== -1; i = text.indexOf('$(', i + 2)) {
    const e = substEnd(text, i + 2)
    if (e !== -1) out = out.slice(0, i + 2) + caseBranches(out.slice(i + 2, e)) + out.slice(e)
  }
  if (out !== text) casePatternRead = true
  return out
}
// Index of the `"` closing a double-quoted string whose body starts at `from`.
function dquoteEnd(src, from) {
  for (let k = from; k < src.length; k++) {
    const c = src[k]
    if (c === '\\') { k++; continue }
    if (c === '"') return k
    if (c === '$' && src[k + 1] === '(') { const e = substEnd(src, k + 2); if (e === -1) return -1; k = e; continue }
    if (c === '`') { const e = src.indexOf('`', k + 1); if (e === -1) return -1; k = e; continue }
  }
  return -1
}

// HEREDOCTAG1221: the line that ends a heredoc, as the shell reads it (zsh 5.9 and bash 3.2 measured): after << the
// tag alone on its line; after <<- the tag after leading tabs only. A space before it, or a blank after it, does not
// end the body. A looser end let a body continue as live commands a gate read as text. The one rule for every gate
// that imports this file; email-send-gate.mjs and hooks/outgoing-copy-gate.py hold twins of it, bound to this one by
// hooks/heredoc-end-cases.json. A line ends at \n only: the shell reads \r, U+2028 and U+2029 as characters of the
// line, so no `m` flag (in JavaScript it ends a line at those too; Samu 49373).
export function heredocEndRx(tag, tabs) {
  return new RegExp(`(?<![^\\n])${tabs ? '\\t*' : ''}${tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![^\\n])`)
}
// HEREDOCTAG1221 (Samu 49373): the tag is the shell's whole word, which ends only at a blank, a newline or a
// metacharacter. A word that goes on past what a gate reads (a quote, a backslash) is not guessed at.
export const HEREDOC_TAG_CHARS = `[A-Za-z_][^ \\t\\n;&|()<>'\\"\\\\]*`
export const heredocTagEnds = (s, at) => at >= s.length || /[ \t\n;&|()<>]/.test(s[at])
export const HEREDOC_OPEN_AT = new RegExp(`^<<(-?)\\s*(?:'([^']*)'|"([^"]*)"|(${HEREDOC_TAG_CHARS}))`)

// maskInertLiterals reads quotes, comments and heredocs from shellContext (shell-line-join.mjs): the ONE lexer
// model of the gates (card 0bb35172). Nothing here searches for a heredoc opener or a quote with a pattern of its
// own, so an opener inside a comment or a quote opens nothing (finding 3660cf43 B3).
//
// null stays the answer for what the scanner always gave up on: a quote or a heredoc the text never closes, a
// double quote with a substitution (strict mode), an unquoted heredoc body with one (strict mode), and `$$'`.
// Any OTHER unsure reading (`case` inside $( ), a continuation inside backticks, an unclosed backtick) still gets a
// mask, as before: the egress parser calls this on arbitrary text and reads null as "cannot parse" (fail-open for a
// command without curl/wget), so a new null here would be a new hole there.
const MASK_HARD_REASONS = new Set([
  'unterminated single quote',
  "unterminated $'...'",
  'unterminated double quote',
  'unterminated heredoc',
  'unterminated quote in a heredoc delimiter',
])

// Did the lexer leave a quote or a heredoc body open? Read off the structure, not only off `reason`: `reason` keeps
// the FIRST cause, and a soft one (a `case` in $( )) would hide a later hard one. Only called when exact is false.
function hasOpenLiteral(ctx) {
  const { text, cls, quotes, heredocs } = ctx
  const n = text.length
  for (const h of heredocs) if (h.bodyEnd === h.termEnd) return true
  // a "..." the text never closes is not in `quotes`: its characters are DQ-class outside every recorded one
  const covered = new Int32Array(n + 1)
  for (const q of quotes) {
    if (q.kind === 'sq') {
      if (q.end === n && (q.end - q.start < 2 || text[q.end - 1] !== "'")) return true
    } else if (q.kind === 'ansi') {
      if (q.end === n) {
        let k = q.start + 2
        while (k < n && text[k] !== "'") k += text[k] === '\\' ? 2 : 1
        if (k >= n) return true
      }
    } else {
      covered[q.start]++
      covered[q.end]--
    }
  }
  let depth = 0
  for (let k = 0; k < n; k++) {
    depth += covered[k]
    if (depth === 0 && cls[k] === CTX_CLASS.DQ) return true
  }
  return false
}

// true when the character at k is escaped by an odd run of backslashes before it
function escapedAt(text, k) {
  let run = 0
  while (k - run - 1 >= 0 && text[k - run - 1] === '\\') run++
  return run % 2 === 1
}

// options.keepRunBodies (default false, the egress parser relies on it and that path is unchanged): leave the body of
// a heredoc visible unless heredocBodyIsData says its owner provably takes it as data (the same inverted rule the
// heredoc stripper uses; limits: see the comment above heredocBodyIsData). runsBody is true for a visible body.
export function maskInertLiterals(command, heredocs, lenient = false, diagnostic = {}, options = {}) {
  diagnostic.reason = null
  // The shared shell join and context (odd backslash run before LF only, quote/heredoc/comment aware). It is
  // idempotent, so a caller that already joined (shellSegments, quotedWords) gets the same text back and the heredoc
  // coordinates it collects stay valid for that caller.
  const ctx = shellContext(String(command ?? ''))
  const { text, cls, quotes, exact } = ctx

  // Shell-dependent quoting cannot safely preserve literals or heredoc boundaries (a `$$'` in code position).
  for (let k = text.indexOf("$$'"); k !== -1; k = text.indexOf("$$'", k + 1)) {
    if ((cls[k] === CTX_CLASS.CODE || cls[k] === CTX_CLASS.BQ) && !escapedAt(text, k)) {
      diagnostic.reason = 'ambiguous-dollar-quote'
      return null
    }
  }
  if (!exact && (MASK_HARD_REASONS.has(ctx.reason) || hasOpenLiteral(ctx))) return null

  const keepRunBodies = options?.keepRunBodies === true
  const chars = text.split('')
  const blank = (from, to) => {
    for (let k = from; k < to; k++) chars[k] = ' '
  }
  // Inert regions collapse to spaces: the text is gone, and with it every separator inside it -- which is
  // precisely what prose was faking.
  for (const q of quotes) {
    if (q.kind === 'dq' && q.subst && !lenient) return null // may run a command -> not inert
    blank(q.start, q.end)
  }
  for (const h of ctx.heredocs) {
    if (!h.quoted && h.subst && !lenient) return null // unquoted tag expands the body
    const runsBody = keepRunBodies && !heredocBodyIsData(ctx, h)
    if (!runsBody) blank(h.bodyStart, h.bodyEnd)
    if (Array.isArray(heredocs)) {
      heredocs.push({
        opStart: h.opStart,
        bodyStart: h.bodyStart,
        bodyEnd: h.bodyEnd,
        end: text[h.termEnd - 1] === '\n' ? h.termEnd - 1 : h.termEnd, // the terminator line without its LF
        quotedTag: h.quoted,
        runsBody, // true: kept visible (keepRunBodies and the body is not provably data)
      })
    }
  }
  return chars.join('')
}

// The segments the anchored scheduler check scans, on a mask made with keepRunBodies (the `heredocs` array it filled
// says which bodies it left visible). A body that an interpreter executes is code, so every line of it is checked --
// but it is code of ANY language: in python or node `;` `|` `&` are not shell separators (`t = "a | launchctl | b"` is
// a string, and the python heredoc that carries a message must keep passing), so inside such a body ONLY a newline
// cuts. The anchored pattern has its own boundary for a real `echo job | crontab -` on one line.
function anchoredSegments(masked, heredocs) {
  const visible = heredocs.filter((h) => h.runsBody)
  if (!visible.length) return splitSegments(masked)
  const segs = []
  let start = 0
  for (const m of masked.matchAll(new RegExp(SEGMENT_SEPARATOR_SOURCE, 'g'))) {
    const newline = m[0].includes('\n')
    if (!newline && visible.some((h) => m.index >= h.bodyStart && m.index < h.bodyEnd)) continue
    segs.push(masked.slice(start, m.index).trim())
    start = m.index + m[0].length
  }
  segs.push(masked.slice(start).trim())
  return segs
}

// The segments of the text the way the SHELL cuts it, from the same context map: every character of a literal
// (single quote, $'...', double quote, heredoc body) becomes a space -- a quoted newline too -- and a separator
// (; & | or a newline, && and || as one) cuts only where it is CODE, a backtick run or a heredoc line. So a
// separator inside quotes does not split the dangerous pair in two (finding 3660cf43 B4), and the literal text
// is simply not in any segment (a trigger word that only sits in a message does not count).
//
// This pass only ADDS to splitSegments: the gate runs its checks on both lists. The naive list stays because it
// is the one that sees INSIDE a literal (a `subprocess.run(['tmux','send-keys',..])` in a heredoc body, a kanban
// SQL in a heredoc) -- and because it also cuts a quoted newline, which only ever errs towards denying.
export function maskedSegments(command) {
  const { text, cls } = shellContext(String(command ?? ''))
  const { SQ, ANSI, DQ, HEREDOC_Q, HEREDOC_U, CODE, BQ } = CTX_CLASS
  const segs = []
  let cur = ''
  for (let k = 0; k < text.length; k++) {
    const c = text[k]
    const kind = cls[k]
    const cuts = kind === CODE || kind === BQ || kind === HEREDOC_Q || kind === HEREDOC_U
    if (cuts && (c === ';' || c === '&' || c === '|' || c === '\n')) {
      segs.push(cur.trim())
      cur = ''
      if ((c === '&' || c === '|') && text[k + 1] === c && cls[k + 1] === kind) k++
      continue
    }
    if (cuts && c === '\r' && text[k + 1] === '\n') continue
    const literal = kind === SQ || kind === ANSI || kind === DQ || kind === HEREDOC_Q || kind === HEREDOC_U
    cur += literal ? ' ' : c
  }
  segs.push(cur.trim())
  return segs
}

// Blank out curl/HTTP DATA-PAYLOAD arguments before self-pace matching. A -d /
// --data body is data sent over the wire, NEVER a shell invocation, so a trigger
// token that only appears INSIDE the payload must not false-deny. The classic
// false-positive: an /api/messages inter-agent dispatch (a legit peer message in
// a green, operator-authorised review-loop) whose JSON body happens to mention
// "/api/schedules", "tmux send-keys", "scheduled_tasks.json" or "/loop" -- pure
// text, not an invocation. Only PROVABLY-LITERAL payloads are stripped:
// single-quoted '...', ANSI-C $'...', and double-quoted "..." WITHOUT
// $(...)/backtick. A payload that can run a command substitution (double-quoted
// with $(...) / backticks) is left intact so a real command-substitution payload
// is not blanked. Such a payload is then still denied by SCHEDULER_RX, whose
// boundary anchor recognises both `$(` and the backtick as a command boundary,
// so a scheduler binary inside either substitution form is caught. The data FLAG
// itself is kept, so HTTP-write detection (-d /
// --data) is unchanged; the URL and method args live OUTSIDE the payload, so a
// real WRITE to /api/schedules is still denied.
//
// Quote classes match BASH parsing, not C. Inside a plain '...' a backslash is
// LITERAL and the FIRST following ' always closes the string, so the class is
// '[^']*'. A C-style '(?:[^'\\]|\\.)*' would treat \' as an escaped quote and
// scan PAST bash's real closing quote -- e.g. `curl -d 'x\' ; crontab -r` would
// blank the out-of-band `; crontab -r` and let a real self-pace command slip.
// ANSI-C $'...' DOES process \', so that branch keeps the \\. escape form; "..."
// keeps it too (backslash is special inside bash double quotes).
// Human prose in a command-argument position is DATA, not commands. The heredoc
// fix closed one wrapper; this closes the rest of the family: a PR body, a PR
// comment, a release note. The failure mode is identical -- a sentence like
// "runs at the same time" reads as the `at` scheduler at a segment start, and
// the better the prose, the likelier it contains words like at / cron /
// schedule. Same literal-only rule as the other strippers: a double-quoted
// value with $( or ` may substitute, so it is left alone.
const PROSE_FLAGS = String.raw`--body|--message|--notes|--title|--subject|-b|-m|-t`

// The flag-and-quoted-argument strippers below (data payload, commit message, prose) all work on the lexer's
// context map, never on the raw text (card 0bb35172, finding 3660cf43 B3): the flag must sit in CODE position
// (a `-d` / `-m` in a comment, a quote or a heredoc body is not a flag), and the argument must be exactly ONE quote
// token the lexer closed -- so a look-alike `-d '` in a comment can no longer pair with a later real `'` and
// swallow the command lines between them. The flag and the blank after it must be on the same line (a quote that
// starts the NEXT line is a new command word, not this flag's argument). A reading the lexer is not sure of
// (exact=false) strips NOTHING: stripping removes text from the checks, so doubt must leave the text visible.
// Output is the continuation-joined text, which is what the gate hands in anyway.
const flagArgumentRx = (flags) => String.raw`(^|\s)(${flags})([ \t]+|=)`

function stripFlagArguments(ctx, flagSource) {
  const { text, cls, quotes, exact } = ctx
  if (!exact) return text
  const quoteAt = new Map()
  for (const q of quotes) quoteAt.set(q.start, q)
  const rx = new RegExp(flagSource, 'gi')
  let out = ''
  let last = 0
  let m
  while ((m = rx.exec(text))) {
    const flagStart = m.index + m[1].length
    const argStart = m.index + m[0].length
    // Only a CODE-class flag strips. KNOWN LIMIT (0bb35172 ellenor E1, accepted fail-closed): the lexer
    // keeps a backtick run as one BQ span without quote tokens, so a payload flag inside backticks
    // (r=`curl -d '...'`) is not stripped and its payload stays visible (it may over-deny, never under).
    const q = cls[flagStart] === CTX_CLASS.CODE ? quoteAt.get(argStart) : undefined
    // a double-quoted value that substitutes may run a command -> keep it visible
    if (!q || (q.kind === 'dq' && q.subst)) {
      rx.lastIndex = flagStart + 1
      continue
    }
    out += text.slice(last, argStart) + (q.kind === 'dq' ? '""' : "''") // literal payload -> blank the content
    last = q.end
    rx.lastIndex = q.end
  }
  return out + text.slice(last)
}

const PROSE_FLAG_RX = flagArgumentRx(PROSE_FLAGS)
const PROSE_GUARD_RX = /\b(?:gh|git|glab)\b/i

export function stripProseArguments(seg) {
  const src = joinShellLines(String(seg ?? ''))
  // Scoped to the tools these prose flags were written for: gh, git, glab (a PR
  // body, a PR comment, a release note). A short flag means different things to
  // different binaries (`tar -t`, `cut -b`, `sort -t`), so blanking it on an
  // unrelated tool would hide real data from the gate (PR #770 review, Szotasz).
  // Same coarse command-word guard as stripGitCommitMessages just below.
  if (!new RegExp(PROSE_FLAG_RX, 'i').test(src) || !PROSE_GUARD_RX.test(src)) return src
  return stripFlagArguments(shellContext(src), PROSE_FLAG_RX)
}

const DATA_FLAG_RX = flagArgumentRx(String.raw`-d|--data(?:-(?:raw|binary|ascii|urlencode))?`)

export function stripDataPayloads(seg) {
  const src = joinShellLines(String(seg ?? ''))
  if (!new RegExp(DATA_FLAG_RX, 'i').test(src)) return src
  return stripFlagArguments(shellContext(src), DATA_FLAG_RX)
}

// Blank out git commit/tag/stash -m/--message LITERAL text before self-pace
// matching. A commit message is prose, NEVER a shell invocation, so a trigger
// token that only appears INSIDE the message must not false-deny (2026-07-13,
// DrCode: a long `git commit -m "...batch...; at..."` blocked twice, the short
// one passed -- the message text was split as shell segments). Same principle
// and same literal-only quote handling as stripDataPayloads: single-quoted,
// ANSI-C $'...', and double-quoted WITHOUT $(...)/backtick are blanked; a
// double-quoted message that CAN command-substitute (`git commit -m "$(crontab
// -r)"`) is left intact so SCHEDULER_RX still catches the real substitution.
// Scoped to git commit/tag/stash so a `-m` on an unrelated binary is untouched.
// Heredoc bodies are DATA, not commands. A worker writing a real commit message
// through `git commit -F - <<EOF … EOF` had the turn denied because one prose
// line happened to start with "at " -- which SCHEDULER_RX reads as the `at`
// scheduler at a segment start. A heredoc body is data, so blank it before any
// pattern runs. Handles <<- for tab-indented bodies.
//
// EXCEPT when the body can still run something. A QUOTED marker (<<'EOF' or
// <<"EOF") is literal: the shell performs no expansion inside it, so blanking is
// safe. An UNQUOTED marker (<<EOF) is not -- the shell expands $(...) and
// backticks in that body at exec time, so blanking one would hide a live
// command substitution from SCHEDULER_RX and the gate would stop seeing
// something that really runs:
//
//     git commit -m "$(cat <<EOF
//     fix
//     $(at now)
//     EOF
//     )"
//
// This is the same rule the other strippers already apply: stripDataPayloads,
// stripGitCommitMessages and stripProseArguments all leave a double-quoted
// value alone when it contains `$(` or a backtick. An unquoted heredoc is the
// same category; it was simply missing the guard. Reported on PR #770.
// WHEN IS A HEREDOC BODY DATA (card 6f27c86a, the rule is INVERTED). Blanking a body hides it from every check,
// so it is allowed only when the body provably reaches a command that does not run it. The old rule listed the
// interpreters that DO run a body (bash, sh, python, ssh ...) and read only the first word of the segment before the
// `<<`; everything it did not know was "data". That missed `cat <<'EOF' | bash`, `env -i bash <<'EOF'`,
// `bash -c "$(cat <<'EOF' ...)"`, `bash <(cat <<'EOF' ...)` and `for ..; do env -i bash <<'EOF'`. Now the default is
// "visible", and a body is data only when ALL of these hold (heredocBodyIsData, the one place that decides):
//   0. the command defines no function and no alias, and has no `<(`, `>(` or exec redirection at code level
//      anywhere (a redefined `cat`, an output sent to a process or to the shell's own descriptors: nothing about
//      where the text goes can be proved); and the meaning of every command word is FIXED BY THE TEXT (card
//      a6422462, B6; bindsNames). Read on the code-level text of the whole command (codeLevelText: heredoc bodies
//      and comments out, quote characters and backslashes gone, so `e'v'al` is eval), the command has none of:
//      a. a command word that is not literal: one with `$` (a variable, a `$( )`, an ANSI-C `$'..'`), a backtick
//         run or a brace expansion in it, past assignments, keywords, redirections and the precommand words with
//         their options (a `${..}` argument is one argument word; `[` and `[[` are tests);
//      b. a builtin that binds a name, runs a string as code or loads code (NAME_BINDING_WORDS: eval, source, `.`,
//         hash, typeset, read ..., bash 5 and zsh 5), `printf -v` / `print -v`, `set` with a/A/k or allexport
//         (`setopt allexport` too);
//      c. a name the command lookup or the shell's code hooks read (LOOKUP_NAMES): the upper-case PATH, FPATH,
//         BASH_CMDS ... as a whole identifier anywhere, the zsh tables (path, commands, functions, aliases ...) as a
//         bare word or followed by `[`, `=`, `+=` or `:`, and any `${..}` expansion of one of them, quoted or not;
//      d. an assignment to a computed name: an indirect expansion that assigns (bash `${!x:=..}`, zsh `${(P)x::=..}`)
//         or an arithmetic assignment with a `$` in it.
//      Whether a builtin binds a name is a property of bash and zsh, not of the text, so the two lists are closed
//      and pinned by a test: a new member is a decision, and a longer list only blocks more. KNOWN LIMITS (Q4, not
//      in the text): the state before the command (aliases and functions of the shell snapshot, variables an
//      earlier command exported: a plain `X=..` then rewrites the environment), a file that runs later (O14), and
//      a glob in a command word (it reads the file system, the same O14 class);
//   1. the command word that owns the redirect is in the closed DATA_OWNERS list (cat, tee, grep, jq ...; gh and
//      glab only for the API subcommands; curl; no option that names a program or a config file: curl -K/--config,
//      sort --compress-program; option tokens are compared after their quotes and backslashes are removed), after
//      skipping shell keywords (do, then ...) and the pass-through prefixes (sudo, env ...) -- a prefix WITH an
//      option (`env -i`, `sudo -u x`, `nice -n 5`, `timeout 5`, `command -p`) is an unknown owner, and so is a
//      path-qualified word outside the system bin directories. An ASSIGNMENT in front of the command word (`X=1 cat`,
//      `env X=1 cat`, `GIT_EDITOR=x git ..`) makes it an unknown consumer in every role (owner, pipe stage, the
//      command around a `$( )`): the program reads its environment, and what a variable configures is not known
//      here (card a6422462, B6/B7). A pure assignment (`x=$(cat <<'EOF' ..)`) stays data. git is NO data owner
//      (card a6422462, B7): a commit, a tag, a note, a stash, an am or an apply updates a ref or the index, so the
//      repository's hooks (reference-transaction, prepare-commit-msg, post-commit, post-index-change), its filters
//      and its signer run, and no subcommand option turns them off (`--no-verify` skips only pre-commit and
//      commit-msg); only `-c core.hooksPath=..` or a `GIT_CONFIG_*` variable would, and those are a global option
//      and an assignment prefix, which make the owner unknown anyway;
//   2. every code-level `|` stage on the operator line (`cat <<'EOF' | stage`) is a data command too, and so is every
//      `|` stage that follows a closer after the terminator (`{ cat <<'EOF' .. EOF }`, `( .. )`, `done`, `fi`,
//      `esac`, the `)` of a `$( )`): the output of the whole compound goes on to that stage;
//   3. every substitution frame around the heredoc, innermost out, is a `$( )` (ctx.substs, the lexer's own frames:
//      no bracket is counted here) that is either a pure assignment (`x=$(cat <<'EOF' ..)`) or the argument of a
//      data command; a `<( )`, `>( )`, a backtick run or a frame the lexer could not close is never data.
// A script-running interpreter (bash x.sh, python3 x.py, node x.js ...) counts as a data CONSUMER in 2. and 3. only
// (`cat <<'EOF' | bash /abs/agent-msg.sh .. -`, `bash /abs/agent-msg.sh .. "$(cat <<'EOF' ..)"`, the fleet's own
// message idiom), and only with NO assignment prefix (`BASH_ENV=x bash ..`, see 1.) and when its first argument is an
// ABSOLUTE plain path that is not the stdin of the shell itself (/dev/stdin, /dev/fd/N, /proc/*/fd/N, anything
// under /dev or /proc, `..` segments, quotes, `$`): `bash /dev/stdin`, `bash -s`, `bash -c`, `python3 -` run the
// body. As the direct owner (`bash /abs/agent-msg.sh .. - <<'EOF'`) it stays visible.
//
// Still accepted (measured, card 6f27c86a): a body written to a file and run later (`cat <<'EOF' > s.sh && bash
// s.sh`, O14) is not followed -- the file is what runs, and the scheduler surface check still catches the
// /api/schedules form; text that flows through a variable (`x=$(cat <<'EOF' ..)` then `bash -c "$x"`) is data at
// the assignment and is not followed; a script file that itself runs its stdin is trusted (it could be run as
// well from a file Write put there, so the absolute path is no new door); an option spelled through a variable
// (`$K`) is not resolved, a data owner whose first argument starts with `$` is unknown instead. The rule only ever
// ADDS visible text, so it can over-block (a body that mentions a trigger word inside `echo "$(cat <<'EOF' ..)"`,
// F11; any `)`, `}`, `done`, `fi` or `esac` after the terminator that is piped on to a non-data stage, even one
// that closes an unrelated compound; any function, alias, name binding, `<(` or exec redirection in the same
// command; the bare word `path` anywhere at code level) but
// never newly allow. A backtick run keeps its own limit: a heredoc or a quoted payload inside backticks is always
// visible, and the lexer does not tokenise quotes inside a backtick run (0bb35172 E1: `r=`curl -d '..' ..``
// denies where the `$( )` form allows).
const DATA_OWNERS = new Set(['cat', 'tee', 'wc', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'sort', 'uniq', 'tr', 'base64', 'diff', 'cmp', 'shasum', 'sha256sum', 'md5', 'jq', 'gh', 'glab', 'curl'])
// gh / glab talk to the hosting API with these; an alias, an extension or an unknown word runs a program
const FORGE_DATA_SUBCOMMANDS = new Set(['api', 'pr', 'mr', 'issue', 'release', 'repo', 'run', 'workflow', 'gist', 'label', 'search', 'status', 'secret', 'variable', 'ci', 'snippet'])
// long options that name a program to run, per data owner (GNU getopt takes any unique prefix of them)
const PROGRAM_OPTIONS = { sort: ['compress-program'], curl: ['config'] }
const OPTION_SENSITIVE_OWNERS = new Set(['curl', 'sort', 'gh', 'glab'])
// a path-qualified command word is only the data command if it lives in a system bin directory
const DATA_COMMAND_BIN_DIRS = new Set(['/bin', '/usr/bin', '/usr/local/bin', '/opt/homebrew/bin'])
const PASS_THROUGH_PREFIXES = new Set(['sudo', 'env', 'nice', 'time', 'exec', 'command', 'nohup', 'stdbuf'])
const SHELL_KEYWORDS = new Set(['do', 'then', 'else', 'elif', 'if', 'while', 'until', '!', '{', 'time'])
// the interpreters that run a script FILE given as the first argument (ssh is not one of them: `| ssh box` runs stdin)
const SCRIPT_INTERPRETER_RX = /^(?:bash|sh|zsh|dash|ksh|ash|python[0-9.]*|node|nodejs|ruby|perl|php)$/
const SEGMENT_SEPARATOR_RX = /[\n;|&({]/
const NOT_CODE_BLANK_RX = /[\s;|&(){}]/

// The text of [from, to) with the white space and separators of every non-code character (quote, comment, heredoc
// body) turned into `_`, so a quoted `; cat ` or `x cat` cannot pass for a command word.
function codeOnlyText(ctx, from, to) {
  const { text, cls } = ctx
  let out = ''
  for (let k = from; k < to; k++) {
    const code = cls[k] === CTX_CLASS.CODE || cls[k] === CTX_CLASS.BQ
    out += code || !NOT_CODE_BLANK_RX.test(text[k]) ? text[k] : '_'
  }
  return out
}

// Rule 0, fixed name resolution (card a6422462, B6): the two closed lists. A member is a property of bash 5 or zsh 5
// that the text cannot show; a new member is a decision, and the structural test pins the exact membership.
// Frozen arrays (an exported Set stays writable through add even when frozen); the checks use the Sets below.
export const NAME_BINDING_WORDS = Object.freeze([
  'eval', // bash, zsh: runs a string as code (and so any definition in it)
  'source', // bash, zsh: runs a file in this shell (its definitions stay)
  '.', // bash, zsh: the same as source
  'hash', // bash: `hash -p /x cat` binds cat to a path; zsh: writes the commands table
  'enable', // bash: `enable -f lib.so cat` loads a builtin, `-n` turns one off; zsh: turns builtins on
  'builtin', // bash, zsh: reaches a builtin past a function (`builtin eval ..`)
  'zmodload', // zsh: loads a module and its builtins
  'autoload', // zsh, bash 5 loadables: makes a name a function loaded from fpath
  'functions', // zsh: defines and copies functions (`functions -c`), the builtin as well as the table
  'fc', // bash, zsh: runs edited history lines as code
  'trap', // bash, zsh: a string that runs on a signal, on DEBUG, ERR or EXIT
  'disable', // zsh: turns off a builtin, an alias or a function, so the name resolves elsewhere
  'emulate', // zsh: switches the option set (alias and function behaviour), `-c` runs a string
  'read', // bash, zsh: assigns a named variable (`read -A path`, a name from input)
  'mapfile', // bash: assigns a named array, `-C` runs a callback
  'readarray', // bash: the same as mapfile
  'getopts', // bash, zsh: assigns a named variable
  'vared', // zsh: assigns a named variable
  'zparseopts', // zsh: assigns named arrays
  'let', // bash, zsh: arithmetic assignment, the target may be computed
  'declare', // bash: assigns, exports, and binds a nameref (`-n`)
  'typeset', // bash, zsh: the same as declare (zsh `-T` ties a scalar to an array)
  'local', // bash, zsh: the declare family inside a function
  'export', // bash, zsh: assigns and puts the name into the environment of every later command
  'readonly', // bash, zsh: the declare family
])
export const LOOKUP_NAMES = Object.freeze([
  'PATH', // bash, zsh: the command search path
  'FPATH', // zsh, bash 5 loadables: the function search path for autoload
  'BASH_CMDS', // bash: the hash table of the command lookup, writable
  'BASH_ALIASES', // bash: the alias table, writable
  'BASH_ENV', // bash: a file every non-interactive bash child runs first
  'ENV', // sh, bash --posix, zsh in sh emulation: the same for an interactive shell
  'PS4', // bash, zsh: expanded (and its $( ) run) before every traced command
  'PROMPT_COMMAND', // bash: code that runs before a prompt
  'path', // zsh: the array tied to PATH
  'fpath', // zsh: the array tied to FPATH
  'commands', // zsh: the command hash table, writable
  'functions', // zsh: the function table, writable
  'aliases', // zsh: the alias table, writable
  'galiases', // zsh: the global alias table
  'saliases', // zsh: the suffix alias table
  'builtins', // zsh: the builtin table (read only, but listed with the others)
  'reswords', // zsh: the reserved word table
  'dis_aliases', // zsh: the disabled-entry twins of the tables above
  'dis_galiases',
  'dis_saliases',
  'dis_functions',
  'dis_builtins',
  'dis_reswords',
])
const BINDING_WORD_SET = new Set(NAME_BINDING_WORDS)
const LOOKUP_LOWER_SET = new Set(LOOKUP_NAMES.filter((n) => /^[a-z]/.test(n)))
// an upper-case lookup name as a whole identifier, anywhere (`PATH=..`, `$PATH`, `BASH_CMDS[cat]=..`)
const LOOKUP_UPPER_RX = new RegExp(String.raw`(?<![A-Za-z0-9_])(?:${LOOKUP_NAMES.filter((n) => /^[A-Z]/.test(n)).join('|')})(?![A-Za-z0-9_])`)
// a `${..}` expansion of any lookup name, with zsh flags or modifiers in front (`${commands[cat]::=x}`, `${=path}`)
const LOOKUP_EXPANSION_RX = new RegExp(String.raw`\$\{(?:\([^)]*\))?[#=~^+!]*(?:${LOOKUP_NAMES.join('|')})(?![A-Za-z0-9_])`)
// the precommand words that are skipped on the way to the command word, with their own `-` options
const NAME_SCAN_PREFIXES = new Set([...PASS_THROUGH_PREFIXES, 'noglob', 'nocorrect', '-', 'coproc'])

// The code-level text of the whole command (card a6422462), read once per reading: the heredoc bodies with their
// terminator lines and the comments are blanked (a newline stays a newline), the quote characters and backslashes
// are gone (a code-level backslash-newline joins, an escaped character is a letter), so a quoted or escaped word
// reads as the word the shell hands over (`al'i'as` is alias, `e\val` is eval, `$'\x65'` is `$x65`, still a `$`
// word). Two spellings: words, where a blank or a separator inside a quote (or escaped) is `_`, so a quoted
// `; eval` is no command position; literal, where they stay, so a quoted `"${commands[cat]::=x}"` keeps its braces.
const CODE_LEVEL_TEXT = new WeakMap()
function codeLevelText(ctx) {
  let read = CODE_LEVEL_TEXT.get(ctx)
  if (read !== undefined) return read
  const { text, cls, heredocs } = ctx
  const out = new Uint8Array(text.length)
  for (const h of heredocs) out.fill(1, h.bodyStart, Math.max(h.bodyStart, h.termEnd))
  let words = ''
  let literal = ''
  for (let k = 0; k < text.length; k++) {
    const c = text[k]
    const kind = cls[k]
    if (out[k] || kind === CTX_CLASS.COMMENT || kind === CTX_CLASS.HEREDOC_Q || kind === CTX_CLASS.HEREDOC_U) {
      words += c === '\n' ? '\n' : ' '
      literal += c === '\n' ? '\n' : ' '
      continue
    }
    const code = kind === CTX_CLASS.CODE || kind === CTX_CLASS.BQ
    if (c === '\\' && code && k + 1 < text.length) {
      const next = text[++k]
      if (next === '\n' || next === '\\' || next === "'" || next === '"') continue
      words += NOT_CODE_BLANK_RX.test(next) ? '_' : next
      literal += next
      continue
    }
    if (c === '\\' || c === "'" || c === '"') continue
    words += code || !NOT_CODE_BLANK_RX.test(c) ? c : '_'
    literal += c
  }
  read = { words, literal }
  CODE_LEVEL_TEXT.set(ctx, read)
  return read
}

// The command segment that ends at `pos`: back to the last code-level separator, but never into an earlier heredoc
// (its body and terminator are not command text).
function segmentBefore(ctx, pos) {
  const { text, cls, heredocs } = ctx
  let floor = 0
  for (const h of heredocs) if (h.termEnd <= pos && h.termEnd > floor) floor = h.termEnd
  let k = pos
  while (k > floor) {
    const code = cls[k - 1] === CTX_CLASS.CODE || cls[k - 1] === CTX_CLASS.BQ
    if (code && SEGMENT_SEPARATOR_RX.test(text[k - 1])) break
    k--
  }
  return codeOnlyText(ctx, k, pos)
}

// The command of a segment: { word, rest, assigned } past assignments, shell keywords and option-free pass-through
// prefixes, or null when a pass-through prefix carries an option (the owner is then unknown). An empty word with
// assigned > 0 is a pure assignment.
function commandOfSegment(segment) {
  const tokens = segment.trim().split(/\s+/).filter(Boolean)
  let i = 0
  let assigned = 0
  while (i < tokens.length) {
    const t = tokens[i]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { i++; assigned++; continue }
    if (SHELL_KEYWORDS.has(t)) { i++; continue } // `do cat <<EOF`
    if (PASS_THROUGH_PREFIXES.has(t)) {
      if ((tokens[i + 1] ?? '').startsWith('-')) return null
      i++
      continue
    }
    break
  }
  if (i >= tokens.length) return { word: '', rest: [], assigned }
  return { word: wordCommandName(tokens[i]), rest: tokens.slice(i + 1), assigned }
}

// `/usr/bin/cat` is cat; `./cat` or `/tmp/x/cat` is some program that merely carries the name (a name no list has).
function wordCommandName(token) {
  const at = token.lastIndexOf('/')
  if (at === -1) return token
  return DATA_COMMAND_BIN_DIRS.has(token.slice(0, at)) ? token.slice(at + 1) : `?${token}`
}

// A script path that is plainly a file: absolute, not an option, no quote or expansion, no `..`, and not stdin in
// any spelling.
function isPlainScriptFile(path) {
  if (path === undefined || !path.startsWith('/') || !/^[\w.\/+@%-]+$/.test(path)) return false
  const parts = path.split('/').filter(Boolean)
  if (parts.some((p) => p === '.' || p === '..')) return false
  return !(path.startsWith('/') && (parts[0] === 'dev' || parts[0] === 'proc'))
}

// Does this command take the heredoc text as DATA? role: 'owner' (the command the redirect belongs to), 'pipe' (a
// stage after a `|` on the operator line) or 'subst' (the command around a `$( )`).
function consumesAsData(command, role) {
  if (!command) return false
  const { word, rest, assigned } = command
  if (word === '') return role === 'subst' && assigned > 0 // x=$(cat <<EOF ..) stores the text; a bare $(..) runs it
  // an assignment prefix configures the program (BASH_ENV=.., GIT_EDITOR=.., LESSOPEN=..): unknown, in every role
  if (assigned > 0) return false
  // an interpreter consumes a body as data only as `bash /abs/script ..`
  if (role !== 'owner' && SCRIPT_INTERPRETER_RX.test(word)) return isPlainScriptFile(rest[0])
  if (!DATA_OWNERS.has(word)) return false
  if (rest.some((t) => /[<>]\(/.test(t))) return false // a process substitution can hand the text to a command
  const opts = optionWords(rest)
  if (opts === null) return false
  // an option spelled through a variable (`$K`) or a first argument that is one cannot be read: unknown
  if (OPTION_SENSITIVE_OWNERS.has(word) && rest.some((t) => t.startsWith('$'))) return false
  if (opts.some((t) => namesProgramOption(word, t))) return false
  if (word === 'gh' || word === 'glab') return FORGE_DATA_SUBCOMMANDS.has(opts.find((t) => !t.startsWith('-')))
  if (word === 'curl') return !opts.some((t) => /^-[A-Za-z]*K/.test(t))
  return true
}

// The tokens of a command as the shell hands them over: quotes and backslashes are gone (`'-K'`, `"--config"`,
// `-"K"` and `--conf\ig` are the options they spell). null for ANSI-C quoting with an escape (`$'\x2dK'`), which
// can spell any option.
function optionWords(tokens) {
  const out = []
  for (const t of tokens) {
    if (/\$['"]/.test(t) && t.includes('\\')) return null
    out.push(t.replace(/\$(?=['"])/g, '').replace(/[\\'"]/g, ''))
  }
  return out
}

// Does this (unquoted) token spell a long option of PROGRAM_OPTIONS for the owner, as the full name or any prefix
// of it that getopt would still take?
function namesProgramOption(owner, token) {
  if (!token.startsWith('--')) return false
  const name = token.slice(2).split('=')[0]
  return name.length >= 2 && (PROGRAM_OPTIONS[owner] ?? []).some((long) => long.startsWith(name))
}

const isCodeAt = (cls, k) => cls[k] === CTX_CLASS.CODE || cls[k] === CTX_CLASS.BQ

// Facts about the whole command that make every heredoc body unprovable, computed once per reading: an output that
// is sent to a process (`<(`, `>(`) or to the shell's own descriptors (`exec >f`, `exec 3>&1`), and a function or
// an alias definition (a redefined `cat` is any command; a function body is not followed to its callers).
const WHOLE_COMMAND_BLOCKS = new WeakMap()
function wholeCommandBlocksData(ctx) {
  let blocked = WHOLE_COMMAND_BLOCKS.get(ctx)
  if (blocked === undefined) {
    blocked = redirectsOutputElsewhere(ctx) || definesFunctionOrAlias(ctx) || bindsNames(ctx) || !positiveGrammarHolds(ctx)
    WHOLE_COMMAND_BLOCKS.set(ctx, blocked)
  }
  return blocked
}

function redirectsOutputElsewhere(ctx) {
  const { text, cls, substs } = ctx
  if (substs.some((s) => s.kind === 'proc-in' || s.kind === 'proc-out')) return true
  for (const m of text.matchAll(/[<>]\(|(?<![\w$-])exec\s*(?:\d+|\{[A-Za-z_]\w*\})?[<>&]/g)) if (isCodeAt(cls, m.index)) return true
  return false
}

function definesFunctionOrAlias(ctx) {
  const { text, cls } = ctx
  for (const m of text.matchAll(/(?<![$<>])\(\s*\)|(?<![\w$.-])function\s/g)) if (isCodeAt(cls, m.index)) return true
  // alias is a builtin and stays the alias command through quotes (`al'i'as cat=bash`): read the code-level text
  // (no quote and backslash characters, no heredoc bodies, no comments), the same text bindsNames reads
  return /(?<![\w$.-])alias\s[^;&|\n]*?[\w.+-]+=/.test(codeLevelText(ctx).words)
}

// Rule 0 a-d (card a6422462, B6): true when the meaning of some command word is not fixed by the text, so no body
// of the command can be proved to be data. Only ever blocks: a false here changes nothing.
function bindsNames(ctx) {
  const { words, literal } = codeLevelText(ctx)
  // c. the lookup names: upper case anywhere, the zsh tables as a bare word or before `[`, `=`, `+=`, `:`, and any
  //    `${..}` of one of them, also inside double quotes (the literal spelling keeps the braces there)
  if (LOOKUP_UPPER_RX.test(words) || LOOKUP_EXPANSION_RX.test(literal)) return true
  for (const token of words.split(/[\s;|&(){}`]/)) {
    const m = /^([a-z_]+)(?:$|\[|\+?=|:)/.exec(token)
    if (m && LOOKUP_LOWER_SET.has(m[1])) return true
  }
  // d. an assignment to a computed name: an indirect expansion that assigns, an arithmetic assignment through `$`
  if (/\$\{(?:!|\([^)]*P)[^}]*=/.test(literal)) return true
  if (/\(\([^)]*\$[^)]*=|\$\[[^\]]*\$[^\]]*=/.test(literal)) return true
  // a. and b. at every command position. A `${..}` is one argument word (collapsed innermost first, a bounded number
  // of rounds: what is left only splits into more positions, which blocks more); a `{` that opens no group is a
  // brace expansion and makes its word non-literal; a backtick run marks the word in front of it as `$`; every
  // redirection operator is one `>` token that takes its target with it.
  let scan = words
  for (let round = 0; round < 8 && scan.includes('${'); round++) scan = scan.replace(/\$\{[^{}]*\}/g, '$V')
  scan = scan
    .replace(/(?<!\$)\{(?![\s}])/g, '$')
    .replace(/`/g, () => '$`') // a function: in a replacement string `$` + backtick means "the text before"
    .replace(/>\|/g, '>')
    // a dup/move/close redirection (`>&-`, `2>&-`, `>&2`, `0<&3-`) is ONE operator: the fd or dash is its target, so
    // the word right after it is NOT consumed (card 8f2b9470 B1). Collapse it to a target-less `>&` token first, so the
    // general operator rule below does not eat the following command word.
    .replace(/\d*[<>]&[0-9]*-?/g, ' >& ')
    .replace(/[<>]+-?/g, ' > ')
  for (const segment of scan.split(/[\n;|&(){}`]/)) {
    const tokens = segment.split(/\s+/).filter(Boolean)
    let i = 0
    while (i < tokens.length) {
      const t = tokens[i]
      // the precommand words first: `time` is a keyword too, and `time -p eval ..` must skip its option
      if (NAME_SCAN_PREFIXES.has(t)) {
        i++
        while (i < tokens.length && tokens[i].startsWith('-') && tokens[i] !== '-') i++
        continue
      }
      if (/^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=/.test(t) || SHELL_KEYWORDS.has(t)) { i++; continue }
      if (t === '>&') { i++; continue } // a dup/move/close redirection: its fd/dash target is part of the operator (B1)
      if (t === '>') { i += 2; continue } // a redirection and its target
      if (/^\d+$/.test(t) && tokens[i + 1] === '>') { i++; continue } // the descriptor of `2>f`
      if (t === 'repeat') { i += 2; continue } // zsh: repeat N command
      if (t === '[' || t === '[[') { // a test; in zsh a command may follow its closer (`if [[ .. ]] cmd`)
        const close = tokens.indexOf(t === '[' ? ']' : ']]', i + 1)
        i = close === -1 ? tokens.length : close + 1
        continue
      }
      break
    }
    if (i >= tokens.length) continue
    const word = tokens[i]
    const args = tokens.slice(i + 1)
    if (/[$`]/.test(word)) return true // a. not literal
    if (BINDING_WORD_SET.has(word)) return true // b.
    if ((word === 'printf' || word === 'print') && args.some((x) => /^-[A-Za-z]*v/.test(x))) return true
    if ((word === 'set' || word === 'setopt' || word === 'unsetopt') && args.some((x) => (word === 'set' && /^[-+][A-Za-z]*[aAk]/.test(x)) || /allexport|keyword/i.test(x.replace(/_/g, '')))) return true
  }
  return false
}

// THE POSITIVE GRAMMAR (card 8f2b9470, findings B1 and B2 of a6422462). bindsNames above (rule 0) is a deny-list: it
// blocks the name-binding words it knows. B1 (a `>&-`/`2>&-` dup/close redirection read as `>` + a following command
// word) and B2 (zsh parameter/glob flags, bash ${x@P}, bash 5.3 ${ cmd;} / ${| cmd;}, the zsh module builtins that
// write a named parameter: strftime -s, zstat -A, zformat, zstyle, sysread ...) showed the deny-list can always be
// out-grown. So on TOP of it a POSITIVE grammar: a heredoc body is data only when the WHOLE command (every line, every
// $( ), backtick, group, subshell, loop, if, case) is provably one whose every word and expansion cannot change the
// current shell's name resolution or state and never runs or assigns through an expansion. Anything the grammar does
// not recognise is NOT data (fail-visible). The grammar ONLY adds a block (ANDed into wholeCommandBlocksData, Q1);
// DENY->ALLOW over the fleet corpus is 0 by construction. The two lists are a property of bash 5 / zsh 5 that the text
// cannot show, so they are closed, exported and pinned by a structural test; a new member is a decision, a longer list
// only blocks more. Q4 (review round 1 closed its loose ends): a program written into a PATH directory earlier in the
// same command is refused for the measured user-writable PATH dirs, and for ANY write whose target is not a plain
// literal path; a heredoc written into a file on a line that also runs an interpreter, a wrapper or a path-literal
// program is not data (O14, same line). KNOWN LIMITS (documented, not closed here): a file an interpreter runs in a
// LATER command, the state before the command (aliases, functions, already-exported variables), and a write done by
// the code of an interpreter's own inline string (python3 -c, node -e; only `bash -c` strings are read).
//
// The command word list: every member is, in bash 5 and zsh 5, either an external program or a builtin that does not
// bind a name, run a string as code or write a named parameter (P2 options aside). NOT on it: the name-binding words,
// the zsh module builtins (stat is one: the zsh/stat module binds -A; /usr/bin/stat passes as a path word), and the
// self-pace surfaces (tmux, launchctl: their body must stay visible). Brainy 7123 approved the list and the control
// builtins.
export const DATA_COMMAND_WORDS = Object.freeze([
  'cat', 'tee', 'wc', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'sort', 'uniq', 'tr', 'base64', 'diff', 'cmp', 'shasum', 'sha256sum', 'md5', 'jq', 'gh', 'glab', 'curl',
  'cd', 'echo', 'printf', 'pwd', 'test', '[', '[[', 'break', 'umask', 'sleep', 'set', 'mkdir', 'cp', 'mv', 'rm', 'ln', 'ls', 'date', 'chmod', 'cut', 'sed', 'awk', 'find', 'xargs', 'seq', 'pgrep', 'pkill', 'tar', 'rsync',
  'plutil', 'pdftotext', 'pdfinfo', 'pdftoppm', 'tesseract', 'xxd', 'id', 'which', 'gog', 'git', 'bash', 'sh', 'zsh', 'python3', 'node', 'npx', 'uv', 'perl', 'sandbox-exec', 'env', 'time', 'memory_pressure', 'security', 'fdesetup',
  'true', 'false', ':', 'exit', 'return', 'continue', // control builtins: a script that ends in `exit 0` after a heredoc keeps its data status
])
const DATA_COMMAND_SET = new Set(DATA_COMMAND_WORDS)
const VERSIONED_PYTHON_RX = /^python[0-9.]*$/ // the python3.13 family (python3 itself is a member of the list)

// SPECIAL_PARAMS: an assignment target must be an ORDINARY name (Q5) -- a variable name is the user's choice and cannot
// be a positive list, so this is the one deny-list left: the bash "Shell Variables", the zsh "Parameters Set/Used By
// The Shell", the zsh/parameter tables, and the zsh code-hook arrays. Assigning one of these changes command lookup,
// prompt/trace expansion or a code hook, so a body behind such a command is not provably data.
export const SPECIAL_PARAMS = Object.freeze(new Set([
  'BASH', 'BASHOPTS', 'BASHPID', 'BASH_ALIASES', 'BASH_ARGC', 'BASH_ARGV', 'BASH_ARGV0', 'BASH_CMDS', 'BASH_COMMAND', 'BASH_COMPAT', 'BASH_ENV', 'BASH_EXECUTION_STRING',
  'BASH_LINENO', 'BASH_LOADABLES_PATH', 'BASH_REMATCH', 'BASH_SOURCE', 'BASH_SUBSHELL', 'BASH_VERSINFO', 'BASH_VERSION', 'BASH_XTRACEFD', 'CDPATH', 'CHILD_MAX', 'COLUMNS',
  'COMP_CWORD', 'COMP_KEY', 'COMP_LINE', 'COMP_POINT', 'COMP_TYPE', 'COMP_WORDBREAKS', 'COMP_WORDS', 'COMPREPLY', 'COPROC', 'DIRSTACK', 'EMACS', 'ENV', 'EPOCHREALTIME',
  'EPOCHSECONDS', 'EUID', 'EXECIGNORE', 'FCEDIT', 'FIGNORE', 'FUNCNAME', 'FUNCNEST', 'GLOBIGNORE', 'GROUPS', 'HISTCMD', 'HISTCONTROL', 'HISTFILE', 'HISTFILESIZE', 'HISTIGNORE',
  'HISTSIZE', 'HISTTIMEFORMAT', 'HOME', 'HOSTFILE', 'HOSTNAME', 'HOSTTYPE', 'IFS', 'IGNOREEOF', 'INPUTRC', 'INSIDE_EMACS', 'LANG', 'LC_ALL', 'LC_COLLATE', 'LC_CTYPE',
  'LC_MESSAGES', 'LC_NUMERIC', 'LC_TIME', 'LINENO', 'LINES', 'MACHTYPE', 'MAIL', 'MAILCHECK', 'MAILPATH', 'MAPFILE', 'OLDPWD', 'OPTARG', 'OPTERR', 'OPTIND', 'OSTYPE', 'PATH',
  'PIPESTATUS', 'POSIXLY_CORRECT', 'PPID', 'PROMPT_COMMAND', 'PROMPT_DIRTRIM', 'PS0', 'PS1', 'PS2', 'PS3', 'PS4', 'PWD', 'RANDOM', 'READLINE_ARGUMENT', 'READLINE_LINE',
  'READLINE_MARK', 'READLINE_POINT', 'REPLY', 'SECONDS', 'SHELL', 'SHELLOPTS', 'SHLVL', 'SRANDOM', 'TIMEFORMAT', 'TMOUT', 'UID',
  'ARGC', 'argv', 'cdpath', 'COLORTERM', 'CORRECT_IGNORE', 'CORRECT_IGNORE_FILE', 'EGID', 'ERRNO', 'fignore', 'fpath', 'FPATH', 'funcfiletrace', 'funcsourcetrace', 'funcstack',
  'functrace', 'GID', 'HISTCHARS', 'HISTORY_IGNORE', 'KEYBOARD_HACK', 'KEYTIMEOUT', 'LISTMAX', 'LOGCHECK', 'manpath', 'MANPATH', 'match', 'MATCH', 'MBEGIN', 'mbegin', 'MEND',
  'mend', 'module_path', 'MODULE_PATH', 'NULLCMD', 'path', 'pipestatus', 'POSTEDIT', 'prompt', 'PROMPT', 'PROMPT2', 'PROMPT3', 'PROMPT4', 'PSVAR', 'psvar', 'READNULLCMD',
  'reply', 'REPORTTIME', 'RPROMPT', 'RPS1', 'RPROMPT2', 'RPS2', 'SAVEHIST', 'signals', 'SPROMPT', 'STTY', 'TERM', 'TERMINFO', 'TERMINFO_DIRS', 'TIMEFMT', 'TMPPREFIX',
  'TRY_BLOCK_ERROR', 'TRY_BLOCK_INTERRUPT', 'TTY', 'TTYIDLE', 'USERNAME', 'VENDOR', 'WATCH', 'WATCHFMT', 'WORDCHARS', 'ZBEEP', 'ZDOTDIR', 'ZLE_LINE_ABORTED', 'ZLE_REMOVE_SUFFIX_CHARS',
  'ZLE_SPACE_SUFFIX_CHARS', 'ZLE_STATE', 'ZSH_ARGZERO', 'ZSH_EVAL_CONTEXT', 'ZSH_EXECUTION_STRING', 'ZSH_NAME', 'ZSH_PATCHLEVEL', 'ZSH_SCRIPT', 'ZSH_SUBSHELL', 'ZSH_VERSION',
  'ZSH_DEBUG_CMD',
  'aliases', 'builtins', 'commands', 'dirstack', 'dis_aliases', 'dis_builtins', 'dis_functions', 'dis_galiases', 'dis_patchars', 'dis_reswords', 'dis_saliases', 'functions',
  'galiases', 'history', 'historywords', 'jobdirs', 'jobstates', 'jobtexts', 'modules', 'nameddirs', 'options', 'parameters', 'patchars', 'reswords', 'saliases', 'userdirs',
  'usergroups', 'zle_highlight', 'DIRSTACKSIZE',
  // zsh hook arrays: assigning one installs a code hook that runs on cd / before a prompt / before a command / on exit
  'chpwd_functions', 'precmd_functions', 'preexec_functions', 'periodic_functions', 'zshexit_functions',
]))

const PG_PRE = new Set(['env', 'time', 'xargs']) // listed precommands: the next word is a command word too
const PG_CONT_KW = new Set(['if', 'then', 'else', 'elif', 'while', 'until', 'do', '!', '{'])
const PG_TERMINATORS = new Set(['fi', 'done', '}'])
const PG_INTERPRETERS = /^(?:bash|sh|zsh|dash|ksh|python[0-9.]*|node|perl|ruby|php|uv|npx)$/
const PG_ARITH_OPS = new Set(['-eq', '-ne', '-lt', '-le', '-gt', '-ge'])
const PG_SET_OPTS = new Set(['pipefail', 'errexit', 'nounset', 'xtrace'])
// the user-writable PATH directories measured on this install's session PATH (n0-measure section 2): a word pointing
// into one lets a later command word resolve to a file written here in the same command (Q4, O14 class)
const PG_PATHDIR_RX = /(?:\/opt\/homebrew\/(?:opt\/[^/\s]+\/)?s?bin|\/usr\/local\/s?bin|(?:~|\$HOME|\$\{HOME\}|\/Users\/[^/\s]+)\/(?:\.local\/bin|\.bun\/bin|\.cargo\/bin|\.npm-global\/bin|bin))(?![A-Za-z0-9_.-])/i

// Review round 1 (card 8f2b9470, G2): the PATH-directory rule above compares word TEXT, so a write whose target the text
// does not spell (`/opt/home*/bin/cat`, `~/.local/b?n/cat`, `bin/cat` after a `cd /opt/homebrew`, `"$D/cat"`) slipped
// through. A command that WRITES (these programs, and every output redirection) must name a PLAIN LITERAL target: a
// literal absolute path, a literal `~/` or `$HOME/` path, or a relative one when no `cd` is on the line. Anything else
// might resolve into a PATH directory, so the body is not data (fail-visible). Source arguments are not targets.
const PG_WRITERS = new Set(['cp', 'mv', 'ln', 'rsync', 'tee', 'tar']) // the listed programs whose arguments name a file they write
const PG_WRITE_OPS = new Set(['>', '>>', '>|', '&>', '&>>', '<>', '>&'])
const PG_SHELL_RX = /^(?:bash|sh|zsh|dash|ksh)$/
const PG_HOME_PREFIX_RX = /^\$(?:\{HOME\}|HOME)\//
// text is one target as the shell hands it over; cdSeen: a `cd` is on the line, so a relative path has no fixed anchor
function pgTargetTextOk(text, cdSeen) {
  if (text === '' || text.startsWith('=') || /[*?[\]{}$`]/.test(text)) return false // zsh =cmd, a glob, a brace, an expansion
  if (text.startsWith('~') && !text.startsWith('~/')) return false // ~user, ~+, ~-
  const absolute = text.startsWith('/') || text.startsWith('~/')
  const parts = (absolute ? text : text.replace(/^\.\//, '')).split('/')
  // no `..` or `.` segment and no empty one in the middle (`/opt//homebrew/./bin` is /opt/homebrew/bin to the file system)
  if (parts.some((p, i) => p === '..' || p === '.' || (p === '' && i > 0 && i < parts.length - 1))) return false
  return absolute ? true : !cdSeen
}
const PG_LEADING_VAR_RX = /^\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))(.*)$/s
// assigns: name -> [{ plain, value }], every assignment of the command (a pure `NAME=value`, a prefix one, a `for NAME`)
function pgTargetOk(x, cdSeen, assigns) {
  if (x.ansi) return false
  // $HOME is a special parameter the grammar cannot assign (P3), so $HOME/.. reads as ~/..
  if (x.exp.length === 1 && x.exp[0] === 'name' && !x.glob && !x.brace && PG_HOME_PREFIX_RX.test(x.text)) return pgTargetTextOk(`~/${x.text.replace(PG_HOME_PREFIX_RX, '')}`, cdSeen)
  // a variable that THIS command assigns, every time to a plain literal: the target reads as that value plus the rest
  if (x.exp.length === 1 && x.exp[0] === 'name' && !x.glob && !x.brace) {
    const m = PG_LEADING_VAR_RX.exec(x.text)
    const values = m && assigns.get(m[1] ?? m[2])
    if (!values || values.some((v) => !v.plain)) return false
    return values.every((v) => { const t = v.value + m[3]; return pgTargetTextOk(t, cdSeen) && !PG_PATHDIR_RX.test(t) })
  }
  return x.lit && pgTargetTextOk(x.text, cdSeen)
}
// the write targets of one writer command: its last argument (the destination) and a -t / --target-directory value
// for cp, mv, ln, rsync; every file argument for tee and tar (-C, -f ...)
function pgWriterTargets(name, args) {
  const files = args.filter((a) => !a.text.startsWith('-') || a.text === '-')
  if (name === 'tee' || name === 'tar') return files
  const out = files.slice(-1)
  for (let j = 0; j < args.length; j++) {
    const a = args[j]
    if ((a.text === '-t' || a.text === '--target-directory') && args[j + 1]) out.push(args[j + 1])
    else if (a.text.startsWith('--target-directory=')) out.push({ ...a, text: a.text.slice(19) })
    else if (/^-[A-Za-z]*t.+/.test(a.text)) out.push({ ...a, text: a.text.replace(/^-[A-Za-z]*t/, '') })
  }
  return out
}
// `bash -c '<code>'`: the code string is not parsed by the grammar, so its writers and redirections are read here with
// the same rule (token level, bounded; a computed or relative target is refused)
function pgInlineShellOk(code) {
  const cd = /(?:^|[\s;&|({])cd(?:\s|$)/.test(code)
  for (const seg of code.split(/[;|\n(){}]+/)) { // not `&`: `2>&1` and `&>f` are redirections, `&&` and a lone `&` end the writer's arguments below
    const tokens = seg.trim().split(/\s+/).filter(Boolean).map((t) => t.replace(/^['"]|['"]$/g, ''))
    for (let j = 0; j < tokens.length; j++) {
      const t = tokens[j]
      const redir = /^\d*(?:>>|>\||&>>|&>|>&|>)(.*)$/.exec(t)
      if (redir) {
        const target = redir[1] || tokens[j + 1] || ''
        if (/^&?\d+-?$|^-$/.test(target)) continue // fd duplication or close
        if (!pgTargetTextOk(target.replace(/^['"]|['"]$/g, ''), cd)) return false
        continue
      }
      if (!PG_WRITERS.has(t)) continue
      const rest = []
      for (let k = j + 1; k < tokens.length && !/^\d*[<>]|^&+$/.test(tokens[k]); k++) if (!tokens[k].startsWith('-')) rest.push(tokens[k])
      for (const target of t === 'tee' || t === 'tar' ? rest : rest.slice(-1)) if (!pgTargetTextOk(target, cd)) return false
    }
  }
  return true
}
const PG_INLINE_C_RX = /^-[A-Za-z]*c[A-Za-z]*$/
// G3: the command may be a program that runs a file written earlier on the line (`sh /tmp/f`, `python3 f.py`, `/tmp/f`)
function pgRunsFile(c) {
  if (!c) return false
  if (PG_INTERPRETERS.test(c.name) || c.name === 'sandbox-exec') return true
  if (c.name === 'find' && c.args.some((a) => /^-(?:exec|ok)/.test(a.text))) return true
  return c.path.includes('/') && !DATA_COMMAND_BIN_DIRS.has(c.path.slice(0, c.path.lastIndexOf('/')))
}
const PG_NAME_RX = /^[A-Za-z_][A-Za-z0-9_]*$/
const PG_ASSIGN_RX = /^([A-Za-z_][A-Za-z0-9_]*)\+?=/
const PG_INDEX_ASSIGN_RX = /^[A-Za-z_][A-Za-z0-9_]*\[[^\]]*\]\+?=/
const PG_ARITH_BODY_RX = /^[0-9\s+\-*/%()<>=!&|]*$/

function pgArithOk(body) {
  return PG_ARITH_BODY_RX.test(body) && !/=/.test(body.replace(/==|!=|<=|>=/g, ''))
}
// text[start] is the first `(` of `((`; returns the index after the closing `))`, or -1
function pgArithClose(text, start) {
  let open = 0
  for (let j = start; j < text.length; j++) {
    const c = text[j]
    if (c === '(') open++
    else if (c === ')') { open--; if (open === 0) return text[j - 1] === ')' && j - 1 > start + 1 ? j + 1 : -1 }
  }
  return -1
}
// P5: the positive braced-expansion shapes; anything else (a zsh flag/modifier, a bash @transform, a funsub/valsub, a
// := / = assignment, a computed index or offset) is forbidden
const PG_CLOSED_FORMS = [
  [/^\$\{=?[A-Za-z_]\w*\}/, 'name'],
  [/^\$\{#[A-Za-z_]\w*\}/, 'length'],
  [/^\$\{\d+\}/, 'digits'],
  [/^\$\{#?[A-Za-z_]\w*\[(?:@|\*|\d+)\]\}/, 'array'],
  [/^\$\{[A-Za-z_]\w*:\d+(?::\d+)?\}/, 'substring'],
]
const PG_OPEN_FORM = /^\$\{=?[A-Za-z_]\w*(:-|:\+|-|\+|##|#|%%|%|\/\/|\/)/

// P5 on the ONE code-level text (.literal, so a ${(e)x} inside "..." is seen too): every ${...} is a closed positive
// shape and every $((..)) / $[..] is a purely numeric arithmetic. Everything else makes the body visible.
function bracedExpansionsHold(literal) {
  for (let k = literal.indexOf('$'); k !== -1; k = literal.indexOf('$', k + 1)) {
    const c1 = literal[k + 1]
    if (c1 === '[') return false // $[ .. ]: old arithmetic (evaluates a name)
    if (c1 === '{') {
      const rest = literal.slice(k, k + 300)
      if (PG_CLOSED_FORMS.some(([rx]) => rx.test(rest)) || PG_OPEN_FORM.test(rest)) continue
      return false
    }
    if (c1 === '(' && literal[k + 2] === '(') {
      const end = pgArithClose(literal, k + 1)
      if (end === -1 || !pgArithOk(literal.slice(k + 3, end - 2))) return false
      k = end - 1
    }
  }
  return true
}

class PgFail { constructor(rule) { this.rule = rule } }
const pgFail = (rule) => { throw new PgFail(rule) }
const pgNewState = () => ({ words: [], redirs: [], expectTarget: false, pendingOp: null, test: false, afterGroup: false })

const POSITIVE_GRAMMAR = new WeakMap()
// true when the WHOLE command fits the closed positive grammar (P0-P7). Reads the one code-level text: .literal for the
// P5 braced-expansion rule, and a frame walker over the lexer context for P0/P1/P2/P3/P4, arithmetic and glob. Only ever
// a stricter answer for wholeCommandBlocksData (ANDed, Q1). Cached per reading.
function positiveGrammarHolds(ctx) {
  let ok = POSITIVE_GRAMMAR.get(ctx)
  if (ok !== undefined) return ok
  const { literal } = codeLevelText(ctx)
  ok = bracedExpansionsHold(literal) && pgGrammarWalk(ctx)
  POSITIVE_GRAMMAR.set(ctx, ok)
  return ok
}

// P0/P1/P2/P3/P4 + arithmetic + glob over the lexer context (shellContext frames: no bracket counting of its own, no
// heredoc re-detection). Returns boolean; a recognised failure answers false, an unexpected error rethrows.
function pgGrammarWalk(ctx) {
  try { pgWalk(ctx); return true } catch (e) { if (e instanceof PgFail) return false; throw e }
}

function pgWalk(ctx) {
  const { text, cls, heredocs, substs, quotes, exact } = ctx
  if (!exact) pgFail('P0-inexact')
  const n = text.length
  const skip = new Uint8Array(n)
  for (const h of heredocs) skip.fill(1, h.bodyStart, Math.max(h.bodyStart, h.termEnd))
  const hdAt = new Map(heredocs.map((h) => [h.opStart, h]))
  const delim = new Uint8Array(n)
  const ansiAt = new Set()
  for (const q of quotes) {
    if (q.kind === 'sq') { delim[q.start] = 1; delim[q.end - 1] = 1 }
    else if (q.kind === 'ansi') { delim[q.start] = 1; delim[q.start + 1] = 1; delim[q.end - 1] = 1; ansiAt.add(q.start) }
    else { delim[q.start] = 1; if (text[q.start] === '$') delim[q.start + 1] = 1; delim[q.end - 1] = 1 }
  }
  const bqStart = new Set(), bqEnd = new Set()
  for (const s of substs) if (s.kind === 'bq' && s.end !== -1) { bqStart.add(s.start); bqEnd.add(s.end - 1) }
  if (substs.some((s) => s.kind === 'bq' && s.end === -1)) pgFail('P0-bq-open')

  let st = pgNewState()
  const stack = []
  let w = null
  let cs = { nest: 0, pat: false }
  const cmdSet = new Set()
  const allStates = []
  const assigns = new Map() // every assignment of the command, for the G2 variable targets

  const inBrace = () => stack.length > 0 && stack[stack.length - 1].kind === 'brace'
  const startWord = () => { if (!w) w = { text: '', kinds: '', exp: [], ansi: false, glob: false, brace: false }; return w }
  const addChar = (ch, kind) => {
    startWord(); w.text += ch; w.kinds += kind
    if (kind === 'u' && !inBrace()) { if (ch === '*' || ch === '?' || ch === '[') w.glob = true; else if (ch === '{') w.brace = true }
  }
  const finalize = (x) => {
    x.bare = !/[^u]/.test(x.kinds) && x.exp.length === 0 && !x.ansi
    if (x.bare && (x.text === '[' || x.text === '[[' || x.text === ']' || x.text === ']]')) x.glob = false
    x.lit = !x.glob && !x.brace && !x.ansi && x.exp.length === 0
    return x
  }
  const commandIndex = (words) => {
    let i = 0
    for (;;) {
      while (i < words.length && words[i].bare && PG_ASSIGN_RX.test(words[i].text)) i++
      if (i < words.length && words[i].bare && PG_CONT_KW.has(words[i].text)) { i++; continue }
      return i
    }
  }
  const pushWord = (x) => {
    if (st.expectTarget) { st.redirs.push({ op: st.pendingOp, target: x }); st.expectTarget = false; return }
    st.words.push(x)
    if (!st.test && x.bare && x.text === '[[' && commandIndex(st.words) === st.words.length - 1) st.test = true
    else if (st.test && x.bare && x.text === ']]') st.test = false
    const L = st.words.length
    if (!cs.pat && L >= 3 && x.bare && x.text === 'in') {
      const c = st.words[L - 3]
      if (c.bare && c.text === 'case' && commandIndex(st.words.slice(0, L - 3)) === L - 3) { st.words.length = 0; cs.nest++; cs.pat = true }
    }
  }
  const endWord = () => {
    if (!w) return
    const x = finalize(w); w = null
    if (cs.pat) { if (x.bare && x.text === 'esac') { cs.pat = false; cs.nest-- } return }
    pushWord(x)
  }
  const sep = (nlOrSemi) => { endWord(); if (st.test && nlOrSemi) pgFail('P0-test-unclosed'); finishCommand(st); st = pgNewState() }
  const checkAssign = (x) => {
    if (PG_INDEX_ASSIGN_RX.test(x.text)) pgFail('P3-index')
    const m = PG_ASSIGN_RX.exec(x.text)
    if (SPECIAL_PARAMS.has(m[1])) pgFail('P3-special')
  }
  // a shell-variable assignment of the command (not an `env NAME=v` child environment): plain when its value is a literal
  const recordAssign = (x) => {
    const m = PG_ASSIGN_RX.exec(x.text)
    assigns.set(m[1], [...(assigns.get(m[1]) ?? []), { plain: x.lit && !m[0].endsWith('+='), value: x.text.slice(m[0].length) }])
  }
  const p2 = (t, args) => {
    if (t === 'printf') { if (args.some((a) => /^-[A-Za-z]*v/.test(a.text))) pgFail('P2-printf-v') }
    else if (t === 'set') {
      for (let j = 0; j < args.length; j++) {
        const s = args[j].text
        if (s === '--') break
        if (/^[-+][eux]*o$/.test(s)) { if (!PG_SET_OPTS.has(args[j + 1]?.text)) pgFail('P2-set'); j++; continue }
        if (/^[-+][eux]+$/.test(s)) continue
        if (/^[-+]/.test(s)) pgFail('P2-set')
        break
      }
    } else if (t === '[' || t === 'test' || t === '[[') {
      const num = (x) => !!x && ((x.lit && /^\d+$/.test(x.text)) || x.text === '$?' || x.text === '$#')
      for (let j = 0; j < args.length; j++) {
        const a = args[j].text
        if (a === '-v' && args[j].bare) pgFail('P2-test-v')
        if (PG_ARITH_OPS.has(a) && args[j].bare && !(num(args[j - 1]) && num(args[j + 1]))) pgFail('P2-test-arith')
      }
    }
  }
  const checkCommand = (ws, i, st0) => {
    const cw = ws[i]
    if (cw.arith) return
    if (!cw.lit || cw.ansi) pgFail('P1-nonliteral')
    const t = cw.text
    if (t.startsWith('=') || t.startsWith('-')) pgFail('P1-dash')
    cmdSet.add(cw)
    // the effective command of the state (behind env / time / xargs), read after the walk by the G2 / G3 rules
    const record = (name) => { st0.cmd = { name, path: t, args: ws.slice(i + 1), xargs: st0.xargs === true } }
    if (t.includes('/')) { record(t.slice(t.lastIndexOf('/') + 1)); return } // Q2: a path-qualified literal word is an external program, not a builtin or a function
    if (!DATA_COMMAND_SET.has(t) && !VERSIONED_PYTHON_RX.test(t)) pgFail('P1-unlisted')
    if (PG_PRE.has(t)) {
      if (t === 'xargs') st0.xargs = true
      let j = i + 1
      while (j < ws.length) {
        const x = ws[j]
        if (t === 'env' && PG_ASSIGN_RX.test(x.text)) { checkAssign(x); cmdSet.add(x); j++; continue } // env NAME=val child env
        if (x.text.startsWith('-') && x.text.length > 1) { j++; continue }
        break
      }
      if (j < ws.length) checkCommand(ws, j, st0)
      return
    }
    record(t)
    p2(t, ws.slice(i + 1))
  }

  function finishCommand(s) {
    if (s.words.length === 0 && s.redirs.length === 0) return
    if (s.expectTarget) pgFail('P4-no-target')
    allStates.push(s)
    const ws = s.words
    let i = 0
    for (;;) {
      while (i < ws.length && ws[i].bare && PG_ASSIGN_RX.test(ws[i].text)) { checkAssign(ws[i]); recordAssign(ws[i]); cmdSet.add(ws[i]); i++ }
      if (i < ws.length && !ws[i].bare && PG_ASSIGN_RX.test(ws[i].text) && /^u+$/.test(ws[i].kinds.slice(0, PG_ASSIGN_RX.exec(ws[i].text)[0].length))) { checkAssign(ws[i]); recordAssign(ws[i]); cmdSet.add(ws[i]); i++; continue }
      if (i < ws.length && ws[i].bare && PG_CONT_KW.has(ws[i].text)) { cmdSet.add(ws[i]); i++; continue }
      break
    }
    if (i >= ws.length) return
    const cw = ws[i]
    if (cw.bare && PG_TERMINATORS.has(cw.text) && i === ws.length - 1) { cmdSet.add(cw); return }
    if (cw.bare && cw.text === 'esac' && i === ws.length - 1 && cs.nest > 0) { cmdSet.add(cw); cs.nest--; return }
    if (cw.bare && cw.text === 'for') {
      cmdSet.add(cw)
      const nm = ws[i + 1]
      if (!nm || !nm.bare || !PG_NAME_RX.test(nm.text) || SPECIAL_PARAMS.has(nm.text)) pgFail('P3-for')
      cmdSet.add(nm)
      assigns.set(nm.text, [...(assigns.get(nm.text) ?? []), { plain: false, value: '' }]) // the loop variable takes whatever the word list expands to
      if (ws[i + 2]) { if (!(ws[i + 2].bare && ws[i + 2].text === 'in')) pgFail('P3-for'); cmdSet.add(ws[i + 2]) }
      return
    }
    checkCommand(ws, i, s)
  }

  const dollar = (k) => {
    const c1 = text[k + 1]
    const rest = text.slice(k, k + 300)
    if (c1 === '(') {
      if (text[k + 2] === '(') {
        const end = pgArithClose(text, k + 1)
        if (end === -1 || !pgArithOk(text.slice(k + 3, end - 2))) pgFail('P5-arith')
        startWord(); w.text += text.slice(k, end); w.kinds += 'u'.repeat(end - k); w.exp.push('arith'); return end
      }
      startWord(); w.text += '$('; w.kinds += 'uu'; w.exp.push('cmdsubst')
      stack.push({ kind: 'cmd', st, w, cs }); st = pgNewState(); w = null; cs = { nest: 0, pat: false }
      return k + 2
    }
    if (c1 === '{') {
      for (const [rx, label] of PG_CLOSED_FORMS) {
        const m = rx.exec(rest)
        if (m) { startWord(); w.text += m[0]; w.kinds += 'u'.repeat(m[0].length); w.exp.push(label); return k + m[0].length }
      }
      // any other ${...}: consumed opaquely to its closing brace (bracedExpansionsHold judged the shape on .literal)
      startWord(); w.text += '${'; w.kinds += 'uu'; w.exp.push('brace')
      stack.push({ kind: 'brace', st, w: null })
      return k + 2
    }
    if (c1 !== undefined && /[A-Za-z_]/.test(c1)) {
      const m = /^\$[A-Za-z_]\w*/.exec(rest); startWord(); w.text += m[0]; w.kinds += 'u'.repeat(m[0].length); w.exp.push('name'); return k + m[0].length
    }
    if (c1 !== undefined && /[0-9]/.test(c1)) { startWord(); w.text += '$' + c1; w.kinds += 'uu'; w.exp.push('digit'); return k + 2 }
    if (c1 !== undefined && /[?$#@*!-]/.test(c1)) { startWord(); w.text += '$' + c1; w.kinds += 'uu'; w.exp.push('special'); return k + 2 }
    if (c1 === '[') pgFail('P5-dollar-bracket')
    addChar('$', 'q')
    return k + 1
  }

  const endWordForOp = () => {
    if (!w) return
    if (w.kinds && !/[^u]/.test(w.kinds) && /^\d+$/.test(w.text) && w.exp.length === 0) { w = null; return }
    if (!/[^u]/.test(w.kinds) && /^\{[A-Za-z_]\w*\}$/.test(w.text)) pgFail('P4-fdvar') // {name}>f assigns the fd var
    endWord()
  }

  for (let k = 0; k < n;) {
    if (skip[k]) { k++; continue }
    const kindCls = cls[k]
    const ch = text[k]
    if (kindCls === CTX_CLASS.COMMENT || kindCls === CTX_CLASS.HEREDOC_Q || kindCls === CTX_CLASS.HEREDOC_U) { k++; continue }
    if (hdAt.has(k) && kindCls === CTX_CLASS.CODE) {
      const h = hdAt.get(k); endWordForOp(); st.redirs.push({ op: 'heredoc', h, target: null }); st.hasHeredoc = true; k = h.tagEnd; continue
    }
    if (kindCls === CTX_CLASS.SQ || kindCls === CTX_CLASS.ANSI) {
      if (kindCls === CTX_CLASS.ANSI && ansiAt.has(k)) { startWord(); w.ansi = true }
      if (delim[k]) { startWord(); k++; continue }
      addChar(ch, 'q'); k++; continue
    }
    if (kindCls === CTX_CLASS.DQ) {
      if (delim[k]) { startWord(); k++; continue }
      if (ch === '}' && inBrace()) { stack.pop(); k++; continue }
      if (ch === '\\' && /[$`"\\]/.test(text[k + 1] ?? '')) { addChar(text[k + 1], 'q'); k += 2; continue }
      if (ch === '$') { k = dollar(k); continue }
      addChar(ch, 'd'); k++; continue
    }
    if (kindCls === CTX_CLASS.BQ) {
      if (bqStart.has(k)) { stack.push({ kind: 'bq', st, w, cs }); st = pgNewState(); w = null; cs = { nest: 0, pat: false }; k++; continue }
      if (bqEnd.has(k)) {
        const top = stack.pop(); if (!top || top.kind !== 'bq') pgFail('P0-bq')
        endWord(); finishCommand(st); if (cs.nest > 0) pgFail('P0-case-unclosed')
        st = top.st; w = top.w; cs = top.cs
        startWord(); w.text += '`'; w.kinds += 'u'; w.exp.push('backtick'); k++; continue
      }
      if (ch === "'" || ch === '"' || ch === '\\') pgFail('P0-bq-quote')
    }
    if (ch === '\\') { const nx = text[k + 1]; if (nx === undefined) { k++; continue } addChar(nx, 'q'); k += 2; continue }
    if (ch === '$') { k = dollar(k); continue }
    if (ch === ' ' || ch === '\t') { if (inBrace()) { addChar(ch, 'u'); k++; continue } endWord(); k++; continue }
    if (inBrace()) { if (ch === '}') { stack.pop(); k++; continue } addChar(ch, 'u'); k++; continue }
    if (ch === '\n') { if (cs.pat) { endWord(); k++; continue } sep(true); k++; continue }
    if (ch === ';') {
      if (text[k + 1] === ';' || text[k + 1] === '&') { endWord(); if (cs.nest === 0 || cs.pat) pgFail('P0-case'); sep(true); cs.pat = true; k += text.startsWith(';;&', k) ? 3 : 2; continue }
      endWord(); if (cs.pat) pgFail('P0-case'); sep(true); k++; continue
    }
    if (ch === '&') {
      if (text[k + 1] === '>') { endWordForOp(); const op = text.startsWith('&>>', k) ? '&>>' : '&>'; st.expectTarget = true; st.pendingOp = op; k += op.length; continue }
      if (st.test) { addChar(ch, 'u'); k++; continue }
      sep(false); k += text[k + 1] === '&' ? 2 : 1; continue
    }
    if (ch === '|') {
      if (cs.pat) { endWord(); k++; continue }
      if (st.test) { addChar(ch, 'u'); k++; continue }
      sep(false); k += text[k + 1] === '|' || text[k + 1] === '&' ? 2 : 1; continue
    }
    if (ch === '<' || ch === '>') {
      if (text[k + 1] === '(') pgFail('P4-procsubst')
      if (st.test) { endWord(); addChar(ch, 'u'); endWord(); k++; continue }
      endWordForOp()
      let op
      if (text.startsWith('<<<', k)) op = '<<<'
      else if (text.startsWith('<<', k)) pgFail('P4-heredoc-unknown')
      else if (text.startsWith('>>', k)) op = '>>'
      else if (text.startsWith('>|', k)) op = '>|'
      else if (text.startsWith('<>', k)) op = '<>'
      else if (text.startsWith('>&', k)) op = '>&'
      else if (text.startsWith('<&', k)) op = '<&'
      else op = ch
      k += op.length
      if (op === '>&' || op === '<&') { const m = /^(?:\d+-?|-)/.exec(text.slice(k, k + 12)); if (m) { k += m[0].length; continue } } // B1: the fd/dash is the target
      st.expectTarget = true; st.pendingOp = op; continue
    }
    if (ch === '(') {
      if (cs.pat) { if (w) pgFail('P5-paren'); k++; continue } // the optional `(` before a case pattern
      if (st.test) { if (w) pgFail('P5-paren'); addChar(ch, 'u'); endWord(); k++; continue }
      if (!w && !st.expectTarget && commandIndex(st.words) === st.words.length && !st.redirs.length) {
        if (text[k + 1] === '(') {
          const end = pgArithClose(text, k)
          if (end === -1 || !pgArithOk(text.slice(k + 2, end - 2))) pgFail('P5-arith')
          st.words.push(finalize({ text: '((arith))', kinds: 'u', exp: [], ansi: false, glob: false, brace: false, arith: true })); k = end; continue
        }
        stack.push({ kind: 'sub', st, w: null, cs }); st = pgNewState(); cs = { nest: 0, pat: false }; k++; continue
      }
      pgFail('P5-paren')
    }
    if (ch === ')') {
      if (cs.pat) { endWord(); cs.pat = false; k++; continue }
      if (st.test) { endWord(); addChar(ch, 'u'); endWord(); k++; continue }
      const top = stack[stack.length - 1]
      if (!top || (top.kind !== 'cmd' && top.kind !== 'sub')) pgFail('P0-paren')
      stack.pop(); endWord(); finishCommand(st); if (cs.nest > 0) pgFail('P0-case-unclosed')
      st = top.st; w = top.w; cs = top.cs
      if (top.kind === 'sub') st.afterGroup = true
      k++; continue
    }
    addChar(ch, 'u'); k++
  }
  if (stack.length) pgFail('P0-unclosed')
  endWord(); if (st.test) pgFail('P0-test-unclosed'); finishCommand(st)
  if (cs.nest > 0 || cs.pat) pgFail('P0-case-unclosed')

  // unquoted heredoc bodies expand: only the closed simple forms (codeLevelText blanks these bodies, so they are read
  // here on the raw body, not on .literal)
  for (const h of heredocs) {
    if (h.quoted) continue
    if (h.subst) pgFail('P5-uheredoc-subst')
    const body = text.slice(h.bodyStart, h.bodyEnd)
    for (let j = body.indexOf('$'); j !== -1; j = body.indexOf('$', j + 1)) {
      let bs = 0
      while (j - bs - 1 >= 0 && body[j - bs - 1] === '\\') bs++
      if (bs % 2 === 1) continue
      const r = body.slice(j, j + 300)
      if (/^\$(?:[A-Za-z_]\w*|\d|[?$#@*!-])/.test(r)) continue
      if (PG_CLOSED_FORMS.some(([rx]) => rx.test(r))) continue
      if (/^\$(?:[^A-Za-z_({0-9?$#@*!\-'"\[=~^+])/.test(r) || r === '$') continue
      pgFail('P5-uheredoc')
    }
  }

  // Q4: a word (not a command word) that points into a user-writable PATH directory makes a later command findable
  for (const s of allStates) {
    for (const x of s.words) if (!cmdSet.has(x) && PG_PATHDIR_RX.test(x.text)) pgFail('Q4-pathdir')
    for (const r of s.redirs) if (r.target && PG_PATHDIR_RX.test(r.target.text)) pgFail('Q4-pathdir')
    for (const x of s.words) if (cmdSet.has(x) && PG_ASSIGN_RX.test(x.text) && PG_PATHDIR_RX.test(x.text)) pgFail('Q4-pathdir')
  }

  // Review round 1, G2: every write on the line names a plain literal target (see PG_WRITERS). A `cd` anywhere on the
  // line anchors no relative path (it may point into a PATH directory), whatever its position.
  const cdSeen = allStates.some((s) => s.cmd?.name === 'cd')
  for (const s of allStates) {
    for (const r of s.redirs) if (r.target && PG_WRITE_OPS.has(r.op) && !pgTargetOk(r.target, cdSeen, assigns)) pgFail('Q4-redirect-target')
    const c = s.cmd
    if (!c) continue
    if (PG_WRITERS.has(c.name)) {
      if (c.xargs) pgFail('Q4-xargs-writer') // the targets come from stdin
      if (pgWriterTargets(c.name, c.args).some((x) => !pgTargetOk(x, cdSeen, assigns))) pgFail('Q4-writer-target')
    } else if (PG_SHELL_RX.test(c.name)) {
      const at = c.args.findIndex((a) => a.bare && PG_INLINE_C_RX.test(a.text))
      if (at !== -1 && c.args[at + 1] && !pgInlineShellOk(c.args[at + 1].text)) pgFail('Q4-inline-shell')
    }
  }

  // Review round 1, G3 (pre-existing): a heredoc written into a file (a redirection other than /dev, or a tee) on a line
  // that also runs an interpreter, a path-literal program or a wrapper may hand the body to that program. The sources
  // of a `. file` / `source file` are not on the list, so P1 already refuses those.
  const fileWrite = (r) => r.target && PG_WRITE_OPS.has(r.op) && !r.target.text.startsWith('/dev/')
  const heredocFile = allStates.some((s) => s.hasHeredoc && s.redirs.some(fileWrite)) ||
    allStates.some((s) => s.cmd?.name === 'tee' && s.cmd.args.some((a) => !a.text.startsWith('-')))
  if (heredocFile && allStates.some((s) => pgRunsFile(s.cmd))) pgFail('Q4-written-then-run')
}

const PIPE_SCAN_LIMIT = 1500

// The stages that follow `from` on its logical line: a code-level `|` opens one (behind a trailing `|` it may open on
// the next line), and `;`, `&&`, `||`, a background `&`, the end of the line or an outer closer end the scan. True
// when every stage is a data consumer.
function pipeStagesAreData(ctx, from) {
  const { text, cls } = ctx
  let k = from
  while (k < text.length) {
    if (k - from > PIPE_SCAN_LIMIT) return false // a line this long behind a closer is not read: unknown
    const c = text[k]
    if (!isCodeAt(cls, k) || c === ' ' || c === '\t') { k++; continue }
    if (c === '\n' || c === ';' || c === ')' || c === '}') return true
    if (c === '&') {
      if (text[k + 1] !== '&' && (text[k - 1] === '>' || text[k - 1] === '<' || text[k + 1] === '>')) { k++; continue } // 2>&1, &>
      return true
    }
    if (c !== '|') { k++; continue }
    if (text[k + 1] === '|') return true
    let s = k + (text[k + 1] === '&' ? 2 : 1)
    while (s < text.length && isCodeAt(cls, s) && /\s/.test(text[s])) s++
    let e = s
    while (e < text.length && e - from <= PIPE_SCAN_LIMIT && !(isCodeAt(cls, e) && /[;&|\n)}]/.test(text[e]))) e++
    if (e - from > PIPE_SCAN_LIMIT) return false
    if (!consumesAsData(commandOfSegment(codeOnlyText(ctx, s, e)), 'pipe')) return false
    k = e
  }
  return true
}

const CLOSER_RX = /[)}]|(?<![\w$.\/-])(?:done|fi|esac)(?![\w.\/-])/g
const LAST_NON_DATA_CLOSER = new WeakMap()

// The heredoc may sit inside a group, a subshell, a loop, an if/case or a `$( )` that closes AFTER its terminator,
// and the compound's whole output goes on into a pipe behind the closer (`{ cat <<'EOF' .. } | bash`). The lexer has
// no frames for those, so every code-level closer of the command is looked at once (cached per reading): if a pipe
// follows it, each stage must be a data consumer. The heredoc is data only if no such closer that fails comes
// after its terminator. (A closer of an unrelated compound is looked at too: that only over-blocks.)
function compoundOutputIsData(ctx, from) {
  let last = LAST_NON_DATA_CLOSER.get(ctx)
  if (last === undefined) {
    last = -1
    const { text, cls } = ctx
    CLOSER_RX.lastIndex = 0
    let m
    while ((m = CLOSER_RX.exec(text)) !== null) {
      if (isCodeAt(cls, m.index) && !pipeStagesAreData(ctx, m.index + m[0].length)) last = m.index
    }
    LAST_NON_DATA_CLOSER.set(ctx, last)
  }
  return last < from
}

// ctx is a shellContext result, h one of its heredocs. False is the default: every unknown owner, wrapper option,
// pipe stage, process substitution, backtick and unclosed frame answers false (see the rule above).
export function heredocBodyIsData(ctx, h) {
  const { text, cls, substs } = ctx
  if (cls[h.opStart] === CTX_CLASS.BQ) return false
  // 0. the whole command: no function or alias, no output sent to a process or the shell's descriptors
  if (wholeCommandBlocksData(ctx)) return false
  // 1. the owner of the redirect
  if (!consumesAsData(commandOfSegment(segmentBefore(ctx, h.opStart)), 'owner')) return false
  // 2. where the owner's output goes: the operator line, from the end of the delimiter to the first body line
  for (const m of text.slice(h.tagEnd, h.bodyStart).matchAll(/[<>]\(|\|+/g)) {
    const at = h.tagEnd + m.index
    if (cls[at] !== CTX_CLASS.CODE) continue
    if (/^[<>]/.test(m[0])) return false // a process substitution on the operator line
    if (m[0] !== '|') continue // `||`: the next command, not a pipe
    let from = at + 1
    if (text[from] === '&') from++ // `|&`
    let to = from
    while (to < h.bodyStart && !(cls[to] === CTX_CLASS.CODE && /[;&|\n)]/.test(text[to]))) to++
    if (!consumesAsData(commandOfSegment(codeOnlyText(ctx, from, to)), 'pipe')) return false
  }
  // 2b. where the output of a compound that closes after the terminator goes: `{ .. } | stage`, `done | stage`, ...
  if (!compoundOutputIsData(ctx, h.termEnd)) return false
  // 3. the substitution frames around the heredoc, innermost out. start is the first character of the opener, end
  //    the index after the closer, -1 for a frame that is not known to be closed.
  for (let i = substs.length - 1; i >= 0; i--) {
    const s = substs[i]
    if (s.start >= h.opStart) continue
    if (s.end !== -1 && s.end <= h.opStart) continue // closed before the heredoc: not around it
    if (s.end === -1 || s.kind !== 'cmd') return false
    if (!consumesAsData(commandOfSegment(segmentBefore(ctx, s.start)), 'subst')) return false
  }
  return true
}

// Only the heredocs the lexer OPENED are stripped (shellContext): an opener inside a comment, a quote or a
// here-string opens nothing, so the lines after it are never taken for a body (finding 3660cf43 B3). The rest of
// the operator line (`cat <<'EOF' > f; <command>`) is code and stays; only the body lines between the operator
// line and the terminator go. A heredoc the text never terminates keeps its body visible, and so does every
// heredoc of a reading the lexer is not sure of (exact=false): stripping removes text from the checks.
export function stripHeredocBodies(command) {
  const ctx = shellContext(String(command ?? ''))
  const { text, heredocs, exact } = ctx
  if (!exact || !heredocs.length) return text
  let out = ''
  let last = 0
  for (const h of heredocs) {
    if (h.bodyEnd === h.termEnd) continue // unterminated
    // an unquoted tag expands the body: a $( ) or a backtick there still runs
    if (!h.quoted && h.subst) continue
    // A quoted body the shell will not expand is still executed unless its owner provably takes it as data.
    if (!heredocBodyIsData(ctx, h)) continue
    out += text.slice(last, h.bodyStart)
    last = h.bodyEnd
  }
  return out + text.slice(last)
}

// The fleet messaging helpers, invoked by ABSOLUTE path as `bash <abs>/agent-msg.sh` or `.../agent-msg-close.sh`: their
// stdin (a heredoc on `- `) is the message CONTENT, not a file write. When the whole command fits the grammar (nothing
// binds a name, defines a function, redirects elsewhere or runs the body), the body is a message payload that often
// quotes the gate's own deny text -- so the protected-store-NAME and egress-allowlist-NAME rules must not fire on it
// (card 8f2b9470, Brainy 7120/7136). This blanks ONLY those bodies and ONLY for the name checks; the self-pace,
// schedule and scheduler checks still see the full command, so F9 (a tmux/at reference in such a body) stays DENY.
// Review round 1 (G1): the owner is EXACTLY the approved invocation, nothing looser: the command word is the bare word
// `bash` (no env / command / time prefix, no sh or zsh, no path-qualified bash, no option, no assignment), and the first
// argument is one of the two scripts of THIS install (the root the gate derives for itself), byte for byte.
function fleetMessageScripts() {
  return [join(PROJECT_ROOT, 'scripts', 'agent-msg.sh'), join(PROJECT_ROOT, 'scripts', 'agent-msg-close.sh')]
}
// Review round 2 (B3): the strip holds only for a LONE helper call -- the whole command is one simple command, `bash`, the
// helper path and plain-word arguments, then the one heredoc, and nothing else: no `;` `&&` `||` `|` `&` or newline-separated
// command before or after it (a helper overwritten or replaced on the same line would otherwise run with a blanked body),
// no subshell, assignment prefix, redirection or text after the terminator. The arguments are words of [A-Za-z0-9_.:/@%+=,-]
// only (the fleet's shapes: `a b -`, `1234 done --result-file -`); a quote, a `$`, a backtick or an operator fails closed.
const LONE_HELPER_CALL_RX = /^[ \t]*bash(?:[ \t]+[A-Za-z0-9_.:/@%+=,-]+)+[ \t]*$/
function ownsFleetMessage(ctx, h) {
  const { text, heredocs } = ctx
  if (heredocs.length !== 1) return false
  if (!h.quoted && h.subst) return false // an unquoted tag with a substitution runs the body
  if (text.slice(h.tagEnd, h.bodyStart).trim() !== '' || text.slice(h.termEnd).trim() !== '') return false // the operator line and the tail are empty
  const pre = text.slice(0, h.opStart)
  if (!LONE_HELPER_CALL_RX.test(pre)) return false
  const tokens = pre.trim().split(/[ \t]+/)
  if (tokens[0] !== 'bash' || !fleetMessageScripts().includes(tokens[1] ?? '')) return false
  return tokens.slice(2).includes('-') // `bash <root>/scripts/agent-msg.sh <from> <to> -`
}

export function stripFleetMessageBodies(command, { quotedOnly = false } = {}) {
  const ctx = shellContext(String(command ?? ''))
  const { text, heredocs, exact } = ctx
  if (!exact || !heredocs.length) return text
  if (wholeCommandBlocksData(ctx)) return text // only when the whole command is grammar-clean (an eval/function/write elsewhere keeps the body visible)
  let out = ''
  let last = 0
  for (const h of heredocs) {
    if (h.bodyEnd === h.termEnd) continue // unterminated
    if (quotedOnly && !h.quoted) continue // an unquoted tag: the shell expands the body, so it is code
    if (!ownsFleetMessage(ctx, h)) continue
    out += text.slice(last, h.bodyStart)
    last = h.bodyEnd
  }
  return out + text.slice(last)
}

const COMMIT_FLAG_RX = flagArgumentRx(String.raw`-m|--message`)
const COMMIT_GUARD_RX = /\bgit\b[\s\S]*\b(commit|tag|stash)\b/i

export function stripGitCommitMessages(command) {
  const src = joinShellLines(String(command ?? ''))
  // the flag probe first: it is linear, the guard is not (a `git` followed by a long text scans to its end)
  if (!new RegExp(COMMIT_FLAG_RX, 'i').test(src) || !COMMIT_GUARD_RX.test(src)) return src
  return stripFlagArguments(shellContext(src), COMMIT_FLAG_RX)
}

// Normalise two shell-level obfuscations that bash resolves at EXEC time, so an
// invocation whose SHAPE is a real self-pace cannot dodge the slash-command match
// with quoting the shell undoes anyway. Measured end-to-end through the gate hook
// (upstream review, 2026-07-27): `claude \/loop` and `claude$IFS/loop` BOTH run
// `claude /loop` in bash but slipped the `(?:^|[\s'"])\/loop` match -- the char
// before `/loop` was `\` and `S` (end of `$IFS`), neither in the [\s'"] class.
// The fix is NOT to widen that class (that would let more prose through); it is to
// resolve what the shell resolves before matching: `$IFS`/`${IFS}` word-splits to
// a space, and a backslash escape `\X` collapses to `X`. Side effect: also closes
// `claude /lo\op`. Applied ONLY to the self-pace bash patterns below; the
// scheduler/store/API checks keep the raw segment (upstream measured them clean,
// and this PR is scoped to these two loop regressions). This cannot introduce a
// false positive: collapsing escapes / dropping `$IFS` never synthesises the
// literal `tmux`+send-keys, `nohup`+claude, or `claude`+`/loop` tokens out of
// prose -- it only removes an evasion.
export function normalizeShellEvasion(seg) {
  return String(seg ?? '')
    .replace(/\$\{IFS\}|\$IFS\b/g, ' ') // $IFS / ${IFS} -> the space it expands to
    .replace(/\\(.)/g, '$1') // \X -> X (bash unescape of a backslash-escaped char)
}

// ---------------------------------------------------------------------------
// Dashboard schedule surface: the /api/schedules API and the on-disk store it
// writes (~/.claude/scheduled-tasks/).
//
// Measured on a live install: a sub-agent created four schedules with a python
// urllib POST, four times HTTP 200. The per-segment check below this block only
// knew the CURL spelling of a write (-X POST / -d / --data), so every other
// HTTP client -- python urllib/requests, node fetch, wget --post-data, httpie,
// nc -- was a write the gate could not see. Adding those spellings one by one
// is a losing blacklist (miss one client and it is a hole), so this block
// inverts the question:
//
//   1. Does the command REFERENCE the schedule surface at all, in any spelling?
//      (path /api/schedules through any host/port, the scheduled-tasks
//      directory, the schedule-registry-cli tool by name, or an SQL write on
//      a scheduled_task* table; the database file has its own narrower rule,
//      see DASHBOARD_DB_REF_RX; also after the shell's own quote and backslash removal, after
//      \xHH / \uHHHH / octal / %HH decoding, after string concatenation glued to
//      a slash, after brace expansion, and through any glob or bracket segment
//      that could expand onto the store or the route -- see globRefs.)
//   2. If it does, the command is judged by FLAT, fail-closed invariants -- no
//      shell-state modelling (an earlier cwd/shadow-tracking draft had bypasses:
//      cd -/OLDPWD/failed-cd, a function shadowing an allowed name):
//      - ANY cd/pushd/popd whose argument references the store denies the whole
//        command (a sub-agent has no reason to enter the store);
//      - ANY function/alias/shadow definition (name(), function, alias, enable,
//        builtin, command, exec) denies;
//      - a variable that carries a reference may not reach a program's
//        environment (export, declare -x, set -a), and the builtins that
//        assign a variable without a NAME=value word (printf -v, read,
//        mapfile, a nameref) deny;
//      - a command is trusted (below) only by a bare name or an exact system
//        binary path, so `/tmp/cat` and `./curl` do not pass.
//      Then every segment that carries the reference must be one of a few forms
//      that are PROVABLY unable to write it:
//        a. a plain curl GET: `curl -q [-s -S -f -L -i -k -v ...] [-H v] [-m n]
//           URL` -- -q FIRST (no curlrc), no -w/-X/-d/--data*/--json/-F/-T/-K/
//           -o/-D/--url, exactly one URL, a literal http(s):// scheme, no
//           unquoted $ expansion (word splitting can inject -X POST), and
//           header values that cannot carry a line break (curl sends one
//           verbatim, so a smuggled second request could ride along). The one
//           file-content a header may carry is the fleet token file, injected as
//           a NUL nonce that shell source cannot express -- a literal
//           `${DASHBOARD_TOKEN}` (or any surviving $) in a header denies;
//        b. a read-only file command (ls, cat, grep, head, tail, wc, stat, ...;
//           find without -exec/-delete/-fprint) whose output, if piped, only
//           reaches plain text filters -- `cat <<EOF | python3` stays denied;
//        c. a carrier whose reference sits ONLY in literal message data: a curl
//           -d/--data value (or a quoted heredoc fed to --data-binary @-), a git
//           commit/tag/stash -m message (or -F - heredoc), a gh/glab prose
//           argument (--body/--title/--notes/... or a --body-file - heredoc,
//           any subcommand but `api`: the same scope stripProseArguments
//           blanks), the content argument of scripts/agent-msg.sh. The value
//           is identified by PARSING the command's own option grammar, not by
//           a regex over the text, so `curl -H -d 'http://.../api/schedules'`
//           (where the "payload" is the URL) is not mistaken for data.
//      Anything else -- any interpreter, any other client, a redirect, cp/mv/
//      tee, an unknown curl option, quoting that cannot be resolved -- is
//      denied. A segment that does NOT reference the surface is judged exactly
//      as it would be on its own, so a pipe consumer like `| python3 -c ...`
//      after a plain curl GET stays allowed.
//
// What this does NOT close, stated so nobody mistakes it for more:
//   - a script FILE the agent wrote in an EARLIER call (the Write tool, or a
//     Bash call that never mentions the surface) and then runs -- allowed on
//     purpose, since the Write tool can write any file. In the SAME command a
//     heredoc that carries a reference may not be redirected to a file
//     (`cat <<'EOF' > /tmp/x.py ... EOF; python3 /tmp/x.py` is denied);
//   - a list of store paths written to a file in one segment and consumed in
//     another (`ls -d <store>/*/SKILL.md > /tmp/l; while read f; do echo x >>
//     "$f"; done < /tmp/l`): the write segment's path comes from `read`, not
//     from the command text;
//   - a reference assembled at run time (chr(), base64, `$(echo sch)edules`, a
//     variable split across segments, a symlink to the store), or a URL/config
//     taken from the environment;
//   - a curlrc: ~/.curlrc can turn ANY curl, even one with no reference, into a
//     write; only form (a) is protected, by requiring -q;
//   - a cd into the store whose effect PERSISTS to a LATER Bash call, IF Claude
//     Code keeps the cwd across calls (unverified): a per-command gate cannot
//     see the earlier cd. Rule 1 still denies that cd in the command where it
//     appears.
// None of these are provable from a single command's text. They belong to the
// server side (a per-agent dashboard token the schedule routes can refuse) and
// the runner side (a registry the runner checks before it fires a task), both
// separate changes. The gate stays what its header says: a hard stop for the
// casual self-pace, not a sandbox.
// ---------------------------------------------------------------------------

// The route, as the dashboard router resolves it. Up to three intermediate path
// segments are tolerated because the router's URL parser resolves dot segments
// (`/api/./schedules`, `/api/x/../schedules`) onto the same route; a lookalike
// that is not a real route is denied as well, which costs nothing.
// Intermediate segments are NON-empty ({1,64}): with {0,64} a run of slashes
// could be split between the \/+ groups in O(n^4) ways, and a hook that times
// out is a hook that did not block.
const SCHEDULE_API_REF_RX = /api\/+(?:[^\s/]{1,64}\/+){0,3}schedules/i
// The store the schedule runner reads. Matched by NAME, not by the
// ~/.claude/ prefix, on purpose: the same directory is reachable through
// links (the isolated config dirs .claude-config / .channels-config link
// their scheduled-tasks entry to ~/.claude/scheduled-tasks), and the repo's
// scheduled-tasks/ and seed-scheduled-tasks/ are copied INTO it by the dashboard
// start and update.sh. The lookahead keeps files that merely share the prefix
// (scheduled-tasks-io.ts, docs/scheduled-tasks.md) out of it.
const SCHEDULE_DIR_REF_RX = /scheduled-tasks(?![\w-]|\.\w)/i
const SCHEDULE_DIR_NAME = 'scheduled-tasks'
// Directories the store is reachable under (the home config dir and the two
// symlinked config dirs, see SCHEDULE_DIR_REF_RX).
const STORE_PARENTS = ['.claude', '.claude-config', '.channels-config']
// Names a glob or bracket segment is checked against: if it can expand to one
// of them, it is read as that name.
// The registry operator tool (and the module behind it), matched by NAME in
// any path, extension and runner form: it opens the database directly, so a
// task registered through it never passes the dashboard's routes. Only its
// read-only subcommands are accepted (isRegistryCliRead). The lookahead keeps
// test files that share the prefix (schedule-registry-shell-paths.test.ts)
// out of it. The tool may not exist on a given install; the rule does not
// depend on it.
const SCHEDULE_CLI_REF_RX = /schedule-registry(?:-cli)?(?:\.[cm]?[jt]s)?(?![\w.-])/i
const SCHEDULE_CLI_NAMES = ['schedule-registry-cli.js', 'schedule-registry-cli.ts', 'schedule-registry.js', 'schedule-registry.ts']
// An SQL write on a schedule table (scheduled_tasks, scheduled_task_registry,
// ...), whatever program runs it: the sqlite3 CLI, python, node, a heredoc.
const SCHEDULE_SQL_WRITE_RX = /\b(?:insert(?:\s+or\s+\w+)?\s+into|replace\s+into|delete\s+from|update(?:\s+or\s+\w+)?|drop\s+(?:table|trigger|view)(?:\s+if\s+exists)?|alter\s+table|create\s+(?:temp\w*\s+)?(?:table|view)(?:\s+if\s+not\s+exists)?)\s+(?:\w+\.)?scheduled_task|\bcreate\s+(?:temp\w*\s+)?trigger\b[\s\S]{0,300}?\bon\s+(?:\w+\.)?scheduled_task/i
// The dashboard's SECURITY tables (APPROVALDBGATE1030): approvals and their
// audit trail, the login sessions and users, the device keys, the SSH vault.
// Used by scripts/hooks/db-write-gate.mjs through scheduleSurfaceDeny's
// `surface: 'security'` mode, for every agent including the main one.
// approval_slack_posts (APPROVALSLACK1030 (2)): the posted Slack request the server checks the owner's reaction
// against; an agent that could write it could point a request at a message it controls.
// support_consents and support_password_state (SUPPORTKULCS1109, D5): the owner's consent to support access, with
// how and why it ended, and the support password bucket. An agent that could write them could forge or erase the
// trail of an enabling, or lift the lock that stands in front of enabling.
// v1.54.0 merge (card 31fbe508, U3): the union of ours (approval_generic_buttons) and upstream's additions
// (approval_teams_cards, approval_gromzo_posts, agent_create_specs, colleague_sessions, approver_scopes,
// custom_commands, inbound_sig_log).
// owner_merge_events (card 4e0013c8): the audit trail of the owner's prod-merge button; an agent that could write it
// could forge or erase the record of a merge decision.
// v1.56.0 merge (card ff8723f2 A1): upstream's later additions. approval_telegram_posts and approval_telegram_state
// (3eb52c5a): the posts of the separate Telegram approval bot and its poll state, the clicks are checked against them;
// schedule_change_specs (3ef2bcba, SCHEDPROPOSAL1126): the stored spec of a proposed scheduled-task change (preCheck
// included) the owner approves; voice_action_specs (0b7b33d1, VOICEACTION1204): the text the owner approves word for word.
// v1.58.0 (card 2ff2428c): setting_change_specs, skill_approve_specs and drive_folder_allow_specs are what the owner
// approves in Gromzo and the server writes; vault_web_logins (WEBLOGINTABLE1227) has the server as its only writer.
export const SECURITY_TABLES = ['approvals', 'approval_events', 'approval_slack_posts', 'approval_teams_cards', 'approval_gromzo_posts', 'approval_telegram_posts', 'approval_telegram_state', 'approval_generic_buttons', 'approval_server_filed', 'agent_create_specs', 'schedule_change_specs', 'voice_action_specs', 'setting_change_specs', 'skill_approve_specs', 'drive_folder_allow_specs', 'auth_sessions', 'colleague_sessions', 'dashboard_users', 'device_keys', 'vault_ssh_keys', 'support_consents', 'support_password_state', 'approver_scopes', 'custom_commands', 'inbound_sig_log', 'owner_merge_events', 'vault_web_logins']
// An SQL write on one of them. The table name is read wherever the statement
// names its target: after a schema prefix (`main.approvals`, an ATTACHed
// `x.approvals`), in [brackets], with SQL comments or line breaks between the
// words (`UPDATE/**/approvals`), inside a CTE (`WITH .. UPDATE approvals`), as
// the target of an UPSERT, and in a trigger's body or ON clause (a trigger on
// another table that writes this one, or a trigger on this one). Quoted names
// ("approvals", `approvals`) are matched on the unquoted variant.
const SQL_GAP = String.raw`(?:\s|/\*(?:[^*]|\*(?!/))*\*/|--[^\n]*\n)`
// A schema-table name (sqlite_master and its aliases), also the target of a
// write: with PRAGMA writable_schema a statement can rename a security table
// in the schema, write it under the new name and rename it back, never spelling
// it (Dani 56276, measured on a throwaway database). So writable_schema in any
// form and any write on a schema table are denied as well.
export const SCHEMA_TABLES = ['sqlite_master', 'sqlite_schema', 'sqlite_temp_master', 'sqlite_temp_schema']
// One identifier form (card ff5c4e91, B11): every way SQLite reads a name. Quoted with "..." ('' style doubling: `""`),
// backticks (doubled), '...' (doubled) or [...] (ends at the first `]`); or a bare run. The bare run is every character
// that is not blank, `.`, `;`, `,`, a parenthesis, a quote or a bracket (so `$` and non-ASCII letters belong to it),
// and also not `/` or `-`: those start an SQL comment, which SQL_GAP reads around the dot, and keeping them out of the
// run keeps the match linear (a `/*` or `--` inside the run would be retried at every length). The quoted forms are
// written unrolled (`"[^"]*(?:""[^"]*)*"`), so a failed match backtracks over one run, not one step per character.
const SQL_BT = '`'
const SQL_QUOTED_NAME = String.raw`(?:"[^"]*(?:""[^"]*)*"|${SQL_BT}[^${SQL_BT}]*(?:${SQL_BT}${SQL_BT}[^${SQL_BT}]*)*${SQL_BT}|'[^']*(?:''[^']*)*'|\[[^\]]*\])`
const SQL_BARE_NAME = String.raw`[^\s.;,()"'${SQL_BT}\[\]/-]+`
const SQL_SCHEMA_NAME = `(?:${SQL_QUOTED_NAME}|${SQL_BARE_NAME})`
// The table name itself: bare (then not followed by a word character: `approvalsx`, `approvals_archive` are other
// tables), or quoted in one of the four forms (the closing quote ends it).
const sqlTableName = (names) => {
  const alt = names.join('|')
  return String.raw`(?:(?:${alt})(?![\w$])|"(?:${alt})"|'(?:${alt})'|${SQL_BT}(?:${alt})${SQL_BT}|\[(?:${alt})\])`
}
const sqlIdent = (names) => String.raw`(?:${SQL_SCHEMA_NAME}${SQL_GAP}*\.${SQL_GAP}*)?${sqlTableName(names)}`
const SQL_IDENT = sqlIdent([...SECURITY_TABLES, ...SCHEMA_TABLES])
const SQL_WRITE_HEADS = [
  String.raw`insert(?:${SQL_GAP}+or${SQL_GAP}+\w+)?${SQL_GAP}+into`,
  String.raw`replace${SQL_GAP}+into`,
  String.raw`delete${SQL_GAP}+from`,
  String.raw`update(?:${SQL_GAP}+or${SQL_GAP}+\w+)?`,
  String.raw`drop${SQL_GAP}+(?:table|trigger|view|index)(?:${SQL_GAP}+if${SQL_GAP}+exists)?`,
  String.raw`alter${SQL_GAP}+table`,
  String.raw`create${SQL_GAP}+(?:temp\w*${SQL_GAP}+)?(?:table|view)(?:${SQL_GAP}+if${SQL_GAP}+not${SQL_GAP}+exists)?`,
]
// The statement-head and PRAGMA part. The trigger / index ON clause is NOT in this regex any more: a fixed window
// between `create trigger` and `ON <table>` was a padding bypass (400 blanks or a comment), and an unbounded lazy scan
// inside the regex is quadratic. securitySqlWrite() adds it in code; use that, not this regex alone.
// Between a keyword and the name: blanks / comments, or nothing at all when the name starts with a quote or a bracket
// (SQLite tokenizes `update"approvals"` and `delete from[t]` as two tokens; card ff5c4e91, BE B2).
const SQL_KW_TO_NAME = String.raw`(?:${SQL_GAP}+|(?=["'\x60\[]))`
export const SECURITY_SQL_WRITE_RX = new RegExp(
  String.raw`\b(?:${SQL_WRITE_HEADS.join('|')})${SQL_KW_TO_NAME}${SQL_IDENT}` +
  String.raw`|\bpragma${SQL_KW_TO_NAME}(?:${SQL_SCHEMA_NAME}${SQL_GAP}*\.${SQL_GAP}*)?(?:writable_schema\b|"writable_schema"|'writable_schema'|${SQL_BT}writable_schema${SQL_BT}|\[writable_schema\])`,
  'i',
)
const SQL_TRIGGER_HEAD_RX = new RegExp(String.raw`\bcreate${SQL_GAP}+(?:(?:temp\w*|unique)${SQL_GAP}+)?(?:trigger|index)\b`, 'i')
const SQL_TRIGGER_ON_RX = new RegExp(String.raw`\bon${SQL_KW_TO_NAME}${SQL_IDENT}`, 'i')
// Is there an SQL write on a security / schema table in this text? The statement heads and the PRAGMA through the
// regex; a trigger or index ON one of the tables in code: find the FIRST `create [temp|unique] trigger|index`, then
// look for `ON <table>` anywhere after it, once (a trigger or index on a security table, however long the text between
// the head and the ON is; the first head is enough, because the search runs to the end of the text).
export function securitySqlWrite(text) {
  const s = String(text)
  if (SECURITY_SQL_WRITE_RX.test(s)) return true
  const head = SQL_TRIGGER_HEAD_RX.exec(s)
  if (!head) return false
  return SQL_TRIGGER_ON_RX.test(s.slice(head.index + head[0].length))
}

// CHANINBOUNDFORGE1125 (default-deny since card f652e1b0, B6/B7): agent_messages is not written by direct SQL, with one
// narrow exception. The message router frames a row as the owner speaking (channel-inbound) or as a system directive by
// its from_agent column ALONE (message-router.ts classifyAgentMessage; the directive check reads the row's from_agent),
// and it honours stop_authorized / urgent / priority / affects_current_work as stored. /api/messages refuses those
// senders and those flags to the shared token; a direct SQL write skipped all of that. Agents send through
// /api/messages and close through agent-msg-close.sh (HTTP), so they need no SQL INSERT at all. Three review rounds each
// found a bypass where the text gate read a PREFIX of what the shell or python finally hands to SQLite (shell word join
// `sqlite3 db "UPDATE .. 'done'",from_agent="'system'"`, python adjacent-literal concatenation across a newline or a
// paren). A blocklist over a text model does not converge, so the rule is a whole-shape allowlist:
//   - INSERT / REPLACE INTO agent_messages (any form, in the decoded text or in any surface variant): denied.
//   - UPDATE agent_messages: allowed only when EVERY update lies inside the content of one ALLOWED SHAPE, and the content
//     passes the statement rules. The shapes (matched on the decoded text):
//       A. `sqlite3 [-opt..] <db> "<content>"` as a command of its own, nothing after the closing quote but blanks, one
//          redirect (`2>/dev/null`) and the end of the command;
//       B. `sqlite3 [-opt..] <db> <<'TAG'` (quoted heredoc: no expansion), content = the body up to the line TAG;
//       C. python `.execute("<content>")` / `.execute("<content>", <one tuple or list of literals>)`, a plain `"` literal
//          with no prefix letter, nothing glued on after it (also for .executemany).
//     Everything else (echo/printf/cat piped into sqlite3, bash -c, eval, node prepare(), f-strings, unquoted heredoc,
//     python single-quoted SQL) is denied: ours stricter than upstream (upstream still allows an own INSERT).
//   - statement rules: every statement is `UPDATE [OR x] [schema.]agent_messages SET col=value[, ..] [WHERE ..]` with only
//     status / result / delivered_at on the left (once each) and only a plain literal, NULL, an integer, a parameter or
//     CURRENT_TIMESTAMP / unixepoch() / datetime('now') on the right; no comment, no odd identifier, no alias, no FROM.
//     The WHERE may be any readable condition: it cannot change what is written.
//   - DELETE FROM agent_messages stays open (no sender can be forged by it); a read stays open.
//   - no DROP / ALTER / CREATE TABLE|VIEW, no trigger or index on it, no trigger that writes it.
// THE LIMIT, as for the security tables: a text-based brake, not an OS boundary; a program that builds the statement
// at run time passes. The real lock is a server-side mark on the row (HMACINBOUND1125, decided separately).
// Reserved senders: the message layer's reserved ids (sanitize.ts MESSAGE_LAYER_RESERVED_AGENT_IDS), the voice
// channel's default id and the one this install's .env names (VOICE_CHANNEL_ID). A NEW owner-voice sender (the
// planned companion id, FIGURAKULCS1125) is reserved there too, and agent-messages-forge.test.ts fails until it
// is listed here as well. (The list no longer gates a row write; it stays the conformance export.)
// Ours adds 'desktop-companion' (COMPANION_SENDER_ID, src/web/sanitize.ts): every message-layer reserved id is reserved here.
// v1.56.0 merge (card ff8723f2 A1): and the Gromzo bridge's in-process sender ids 'gromzo-owner' and 'gromzo'
// (GROMZO_OWNER_SENDER_ID, GROMZO_SENDER_ID in src/web/sanitize.ts; upstream 8107be3f listed them here). Only the
// two names are taken from that commit: its relay-mode exception is not part of this merge.
// v1.58.0 (card 2ff2428c): the Telegram Codex bridge ids and the owner-alert relay ids (NOTIFYGROMZOFOLLOW1218).
export const AGENT_MESSAGES_RESERVED_SENDERS = ['system', 'heartbeat', 'telegram-coordinator', 'channel-coordinator', 'hanna', 'desktop-companion', 'gromzo-owner', 'gromzo', 'telegram-codex', 'telegram-codex-owner', 'owner-alert', 'notify-script']
// The table name as SQLite reads it: bare, or [x] / "x" / 'x' / `x` quoted, optionally behind a schema (`main.`, `"main".`, `temp.`).
const amQuoted = (n) => String.raw`(?:\[${n}\]|"${n}"|'${n}'|\x60${n}\x60)`
const AM_IDENT = String.raw`(?:(?:${amQuoted('\\w+')}|\w+)${SQL_GAP}*\.${SQL_GAP}*)?(?:${amQuoted('agent_messages')}|agent_messages(?![\w$]))`
// B9 (card f652e1b0): between a keyword and the table SQLite needs no gap when the name opens with a quote or bracket
// (`UPDATE[agent_messages]`, `INSERT INTO"agent_messages"`): measured, sqlite3 runs both.
const AM_KW_GAP = String.raw`(?:${SQL_GAP}+|(?=[\["'\x60]))`
const AM_ROW_WRITE_RX = new RegExp(
  String.raw`\b(?:insert(?:${SQL_GAP}+or${SQL_GAP}+\w+)?${SQL_GAP}+into|replace${SQL_GAP}+into|update(?:${SQL_GAP}+or${SQL_GAP}+\w+)?)${AM_KW_GAP}${AM_IDENT}`,
  'gi',
)
const AM_SCHEMA_WRITE_RX = new RegExp(
  String.raw`\b(?:drop${SQL_GAP}+(?:table|view)(?:${SQL_GAP}+if${SQL_GAP}+exists)?|alter${SQL_GAP}+table|create${SQL_GAP}+(?:temp\w*${SQL_GAP}+)?(?:table|view)(?:${SQL_GAP}+if${SQL_GAP}+not${SQL_GAP}+exists)?)${AM_KW_GAP}${AM_IDENT}` +
  String.raw`|\bcreate${SQL_GAP}+(?:(?:temp\w*|unique)${SQL_GAP}+)?(?:trigger|index)\b[\s\S]{0,300}?\bon${AM_KW_GAP}${AM_IDENT}` +
  String.raw`|\bcreate${SQL_GAP}+(?:temp\w*${SQL_GAP}+)?trigger\b[\s\S]*?\b(?:insert|replace|update)\b[\s\S]{0,60}?${AM_IDENT}`,
  'i',
)

/** Split on top-level commas (outside quotes and parentheses); null when the quotes or parentheses do not balance. */
function splitTopLevel(s) {
  const out = []
  let depth = 0
  let inLit = false
  let last = 0
  for (let j = 0; j < s.length; j++) {
    const c = s[j]
    if (inLit) {
      if (c === "'") { if (s[j + 1] === "'") { j++; continue } inLit = false }
      continue
    }
    if (c === "'") inLit = true
    else if (c === '(') depth++
    else if (c === ')') { if (--depth < 0) return null }
    else if (c === ',' && depth === 0) { out.push(s.slice(last, j)); last = j + 1 }
  }
  if (inLit || depth !== 0) return null
  out.push(s.slice(last))
  return out
}

/** Split SQL on `;` outside single-quoted literals; null when a literal is not closed. */
function splitSqlStatements(s) {
  const out = []
  let inLit = false
  let last = 0
  for (let j = 0; j < s.length; j++) {
    const c = s[j]
    if (inLit) {
      if (c === "'") { if (s[j + 1] === "'") { j++; continue } inLit = false }
      continue
    }
    if (c === "'") inLit = true
    else if (c === ';') { out.push(s.slice(last, j)); last = j + 1 }
  }
  if (inLit) return null
  out.push(s.slice(last))
  return out
}

const sqlColumnName = (c) => c.trim().replace(/^["`[]|["`\]]$/g, '').toLowerCase()

/**
 * True when an agent_messages statement is not safely readable by the literal-only model the parser below shares:
 * an SQL comment (`/*`, `--`) outside a single-quoted literal (the gate would read a different statement than SQLite
 * runs: a commented-out column), a double-quoted identifier (its content may hold a quote or a semicolon that shifts
 * literal counting), or a `[..]` / backtick identifier that is not a plain word. Deny, never parse around.
 * B1 (card f652e1b0): any non-ASCII character or control character (other than \t \n \r) outside a literal. JS `\s`
 * matches U+00A0 / U+2003 / U+FEFF, so the rules below would split there, while SQLite reads such a character as part
 * of an identifier: `SET result=:a<U+00A0>where , from_agent='system' WHERE id=1` is one WHERE to the gate, a sender
 * write to SQLite.
 */
function agentMessagesStatementUnreadable(stmt) {
  let inLit = false
  for (let j = 0; j < stmt.length; j++) {
    const c = stmt[j]
    if (inLit) {
      if (c === "'") { if (stmt[j + 1] === "'") { j++; continue } inLit = false }
      continue
    }
    if (c === "'") inLit = true
    else if (c > '\x7e' || (c < ' ' && c !== '\t' && c !== '\n' && c !== '\r')) return true
    // B8: SQLite reads a parameter with a paren suffix (`:a(..)`, `@a(..)`, `$a(..)`, `#a(..)`) up to the closing paren
    // as ONE token, so a quote inside it opens no literal there; the tracker here would open one. Unreadable.
    // B10: no lookahead window, the whole name run is read (a 220-char name passed a 199-char window)
    else if (/[:@$#]/.test(c) && /^[\w$:]*\(/.test(stmt.slice(j + 1))) return true
    else if (c === '"') return true
    else if ((c === '/' && stmt[j + 1] === '*') || (c === '-' && stmt[j + 1] === '-')) return true
    else if (c === '[' || c === '`') {
      const close = stmt.indexOf(c === '[' ? ']' : '`', j + 1)
      if (close < 0 || !/^\w*$/.test(stmt.slice(j + 1, close))) return true
      j = close
    }
  }
  return false
}

// The only columns a direct SQL update may write: the queue bookkeeping the skills do. Never a sender, content, target or flag.
const AM_SET_COLUMNS = new Set(['status', 'result', 'delivered_at'])
// An assigned value is exactly one of these (anchored whole): a plain literal ('' escape), NULL, an integer, a bound
// parameter, or one of three clock readings. No `||`, no subquery, no other function.
const AM_VALUE_RXS = [
  /^'(?:[^']|'')*'$/,
  /^null$/i,
  /^-?\d+$/,
  /^\?$/,
  /^[:@]\w+$/,
  /^current_timestamp$/i,
  /^unixepoch\(\s*\)$/i,
  /^datetime\(\s*'now'\s*\)$/i,
]

/** One statement: a plain `UPDATE agent_messages SET <status|result|delivered_at> = <plain value>[, ..] [WHERE ..]`. */
function agentMessagesUpdateStatementOk(stmt) {
  if (agentMessagesStatementUnreadable(stmt)) return false
  const head = new RegExp(String.raw`^update(?:\s+or\s+\w+)?\s+${AM_IDENT}\s+set\s+`, 'i').exec(stmt) // no alias, no INDEXED BY
  if (!head) return false
  const body = stmt.slice(head[0].length)
  // the first top-level WHERE (outside literals) ends the SET list; without one the whole tail is the SET list
  let whereAt = -1
  let inLit = false
  for (let j = 0; j < body.length; j++) {
    const c = body[j]
    if (inLit) { if (c === "'") { if (body[j + 1] === "'") { j++; continue } inLit = false } continue }
    if (c === "'") { inLit = true; continue }
    if (/\s/.test(c) && /^\swhere(?![\w$])/i.test(body.slice(j, j + 8))) { whereAt = j; break }
  }
  const setPart = whereAt < 0 ? body : body.slice(0, whereAt)
  const assigns = splitTopLevel(setPart) // a row value `(a,b)=`, UPDATE .. FROM and any odd tail fail the shape below
  if (!assigns) return false
  const seen = new Set()
  for (const a of assigns) {
    const m = /^\s*(\[\w+\]|`\w+`|\w+)\s*=\s*([\s\S]*?)\s*$/.exec(a)
    if (!m) return false
    const col = sqlColumnName(m[1])
    if (!AM_SET_COLUMNS.has(col) || seen.has(col)) return false
    seen.add(col)
    if (!AM_VALUE_RXS.some((rx) => rx.test(m[2]))) return false
  }
  return assigns.length > 0
}

/** The content of an allowed shape: at least one statement, and every non-blank statement a plain agent_messages UPDATE. */
function agentMessagesContentOk(content) {
  const stmts = splitSqlStatements(content)
  if (!stmts) return false
  let n = 0
  for (const s of stmts) {
    if (agentMessagesStatementUnreadable(s)) return false // B1: before trim(), which strips U+00A0 / U+FEFF at the edges
    const t = s.trim()
    if (!t) continue
    if (!agentMessagesUpdateStatementOk(t)) return false
    n++
  }
  return n > 0
}

// A shell word with no quote, expansion, redirect or separator in it (a database path, a redirect target).
const AM_PLAIN_WORD = String.raw`[^\s'"$\x60;&|<>()\\]+`
// `sqlite3 [-option ..] <db word> ` as a command of its own: start of text, a newline, `;` `&&` `||` `|` or `(` before it
// (so not after `-c '`, `echo`, `eval`; `$(` is a real run and fine), then option words, then ONE plain db word.
const AM_SQLITE_HEAD = String.raw`(?:^|[\n;&|(])[ \t]*sqlite3(?:[ \t]+-[A-Za-z][\w-]*)*[ \t]+(?!-)${AM_PLAIN_WORD}[ \t]+`
// Shape A: ONE double-quoted word with no shell expansion in it, then at most one redirect, then the end of the command.
const AM_SHAPE_A_RX = new RegExp(
  AM_SQLITE_HEAD + String.raw`"([^"\\$\x60]*)"(?:[ \t]*[0-9]?>{1,2}[ \t]*${AM_PLAIN_WORD})?[ \t]*(?=$|[\n;&|)])`,
  'gd',
)
// Shape B, the head: a QUOTED heredoc tag (<<'TAG', <<"TAG", <<\TAG): the body is not expanded. An unquoted <<TAG expands.
const AM_SHAPE_B_RX = new RegExp(AM_SQLITE_HEAD.replace(/\[ \\t\]\+$/, '') + String.raw`[ \t]+<<[ \t]*(?:'(\w+)'|"(\w+)"|\\(\w+))[ \t]*\n`, 'gd')
// Shape C, the head: python .execute( / .executemany( then a plain `"` literal (no prefix letter, not a triple quote).
const AM_SHAPE_C_RX = /\.execute(?:many)?\([ \t]*"([^"\\{}%$`\n\r]*)"/gd
const AM_PY_ATOM_RX = /(?:'[^'\\\n]*'|"[^"\\\n]*"|-?\d+(?:\.\d+)?|[A-Za-z_]\w*)/y

const amSkipWs = (s, i) => { while (i < s.length && /\s/.test(s[i])) i++; return i }
const amSkipBlanks = (s, i) => { while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++; return i }

/** One python tuple / list of literals and names (one nested level, e.g. executemany rows); the index after it, or -1. */
function amParseSeq(s, i, depth) {
  const close = s[i] === '(' ? ')' : s[i] === '[' ? ']' : null
  if (!close) return -1
  i = amSkipWs(s, i + 1)
  for (;;) {
    if (s[i] === close) return i + 1
    let j
    if (s[i] === '(' || s[i] === '[') j = depth >= 1 ? -1 : amParseSeq(s, i, depth + 1)
    else { AM_PY_ATOM_RX.lastIndex = i; const m = AM_PY_ATOM_RX.exec(s); j = m ? i + m[0].length : -1 }
    if (j < 0) return -1
    i = amSkipWs(s, j)
    if (s[i] === ',') { i = amSkipWs(s, i + 1); continue }
    if (s[i] === close) return i + 1
    return -1 // two atoms with no comma (adjacent literals), or anything else
  }
}

/** After the closing quote of shape C: blanks and `)`, or `,` blanks ONE tuple/list blanks `)`. Nothing is glued on. */
function amPythonTailOk(s, i) {
  i = amSkipBlanks(s, i)
  if (s[i] === ')') return true
  if (s[i] !== ',') return false
  const e = amParseSeq(s, amSkipBlanks(s, i + 1), 0)
  return e >= 0 && s[amSkipBlanks(s, e)] === ')'
}

/** The [from, to) ranges of the decoded text that are the content of an allowed shape whose statements pass the rules. */
function agentMessagesAllowedSpans(d) {
  const spans = []
  const add = (from, to, content) => { if (agentMessagesContentOk(content)) spans.push([from, to]) }
  for (const m of d.matchAll(AM_SHAPE_A_RX)) add(m.indices[1][0], m.indices[1][1], m[1])
  for (const m of d.matchAll(AM_SHAPE_B_RX)) {
    const tag = m[1] ?? m[2] ?? m[3]
    const start = m.index + m[0].length
    // N2: another `<<` on the tag's line (an earlier heredoc, a here-string): bash feeds the bodies in order, so the
    // lines after this one need not be this command's input. No span (fail closed).
    const marker = m.index + m[0].lastIndexOf('<<')
    if (d.slice(d.lastIndexOf('\n', marker - 1) + 1, marker).includes('<<')) continue
    let end = d.length // no terminating line: bash reads the body to the end of its input (the hook also judges a
    // segment whose heredoc body is held without its delimiter line)
    for (let pos = start; pos <= d.length;) {
      const nl = d.indexOf('\n', pos)
      if (d.slice(pos, nl < 0 ? d.length : nl) === tag) { end = pos; break }
      if (nl < 0) break
      pos = nl + 1
    }
    add(start, end, d.slice(start, end))
  }
  for (const m of d.matchAll(AM_SHAPE_C_RX)) {
    if (amPythonTailOk(d, m.index + m[0].length)) add(m.indices[1][0], m.indices[1][1], m[1])
  }
  return spans
}

/**
 * CHANINBOUNDFORGE1125: is this text a direct SQL write of agent_messages outside the one allowed shape? Read on the
 * escape-decoded text WITH its quotes (the SQL literals are the evidence); anything the gate cannot place in an allowed
 * shape is a write (fail closed).
 */
export function agentMessagesForgeWrite(text, opts = {}) {
  const joined = joinShellLines(String(text ?? '')) // our shared continuation collapse (Brainy 16000)
  const decoded = decodeEscapes(decodeEscapes(joined))
  // cheap pre-test, so the hook pays nothing for the many texts that never name the table: the decoded text, the
  // same with shell quoting removed (a name split by quotes, "agent_""messages", closes up there) and every surface
  // variant (a name split by a backslash-newline in a quoted heredoc, or by literal concatenation, shows only there).
  // The caller already holds the variants (opts.variants); computed here only when absent.
  const closed = decoded.replace(/\$\{IFS\}|\$IFS\b/g, '').replace(/[\\'"`]/g, '')
  const vs = opts.variants ?? scheduleSurfaceVariants(text)
  if (!/agent_messages/i.test(decoded) && !/agent_messages/i.test(closed) && !vs.some((v) => /agent_messages/i.test(v))) return false
  for (const v of [decoded, ...vs]) if (AM_SCHEMA_WRITE_RX.test(v)) return true
  // an INSERT / REPLACE is never allowed, in the decoded text or in any spelling of it
  for (const v of [decoded, ...vs]) {
    for (const m of v.matchAll(AM_ROW_WRITE_RX)) if (!/^update/i.test(m[0])) return true
  }
  // every UPDATE must sit inside the content of one allowed shape
  const updates = [...decoded.matchAll(AM_ROW_WRITE_RX)]
  // N1: the spans and the statement rules read the decoded text, but %27, \x27, \047 or ' stay literal for the
  // shell and python, so a decoded quote can close a value the real input never closes. An UPDATE in a text the
  // decoding changed is unreadable (fail closed).
  if (updates.length && decoded !== joined) return true
  if (updates.length) {
    const spans = agentMessagesAllowedSpans(decoded)
    for (const m of updates) {
      if (!spans.some(([from, to]) => m.index >= from && m.index + m[0].length <= to)) return true
    }
  }
  // a write the decoded text hides (quotes or escapes split the keywords) but an unquoted variant shows: unreadable
  const shown = (s) => (s.match(AM_ROW_WRITE_RX) ?? []).length
  const seen = shown(decoded)
  return vs.some((v) => shown(v) > seen)
}

// The dashboard database file (and its WAL/SHM/journal). Reads by any program
// stay allowed (a worker reads the board with sqlite3 SELECT); a FILE-level
// write -- a redirect onto it, cp/mv/tee/dd/rm/ln/... naming it, or a sqlite3
// dot-command that replaces or runs files -- is denied (dbSegmentWrites).
const DASHBOARD_DB_REF_RX = /claudeclaw\.db(?:-wal|-shm|-journal)?(?![\w.-])/i
const GLOB_TARGETS = [SCHEDULE_DIR_NAME, 'schedules', 'api', ...STORE_PARENTS, ...SCHEDULE_CLI_NAMES, 'claudeclaw.db']
const FILE_GLOB_TARGETS = new Set([...SCHEDULE_CLI_NAMES, 'claudeclaw.db'])
// Brace expansion is enumerated up to this many words; beyond it, a word that
// could still spell a reference is treated as one (fail closed).
const BRACE_EXPANSION_CAP = 1024

function codePoint(n) {
  try { return String.fromCodePoint(n) } catch { return '' }
}

// Escapes that a shell (printf/echo -e/$'...') or the interpreter the command
// runs (python, node, perl) resolves before the text becomes a URL or a path.
function decodeEscapes(s) {
  return s
    .replace(/\\x([0-9a-f]{2})/gi, (_, h) => codePoint(parseInt(h, 16)))
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (_, h) => codePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-f]{4})/gi, (_, h) => codePoint(parseInt(h, 16)))
    .replace(/\\([0-7]{3})/g, (_, o) => codePoint(parseInt(o, 8)))
    .replace(/%([0-9a-f]{2})/gi, (_, h) => codePoint(parseInt(h, 16)))
}

// Spellings of the same text that the matchers run against. Each one can only
// ADD matches (it removes or decodes characters), so it can never let a
// reference through that the raw text would have caught.
//
// The first four are the canonical reading (joinShellLines: what the shell sees
// after line continuation). When the old naive join -- EVERY backslash + newline
// dropped, in any context -- reads differently, its four spellings are appended as
// extra variants: they can only add a denial (a word cut by `\\<newline>` that the
// shell does not join), never remove one. Index [1] stays the canonical unquoted
// spelling for the callers that take it.
export function scheduleSurfaceVariants(text) {
  const raw = String(text ?? '')
  const canonical = joinShellLines(raw)
  // deliberately NOT a replace(): the structural test keeps the gates free of private joins
  const naive = raw.split(/\\\r?\n/).join('')
  return naive === canonical ? surfaceSpellings(canonical) : [...surfaceSpellings(canonical), ...surfaceSpellings(naive)]
}

function surfaceSpellings(joined) {
  const decoded = decodeEscapes(decodeEscapes(joined)) // twice: %5cx73 -> \x73 -> s
  // quotes, backslashes and $IFS are shell syntax: gone before the program runs
  const unquoted = decoded.replace(/\$\{IFS\}|\$IFS\b/g, '').replace(/[\\'"`]/g, '')
  // string concatenation in any language ('/api/' + 'schedules', "/api/"."x",
  // implicit "a" "b", ','.join): separators glued to a slash disappear...
  // (the lookbehind starts a match only at the beginning of a separator run, so
  // a long run with no slash is scanned once, not once per character)
  const glued = unquoted.replace(/(?<![\s+,.])[\s+,.]*\/[\s+,.]*/g, '/')
  // ...and a literal split mid-word ('sch' + 'edules', "sch"."edules") closes up
  const joinedLiterals = decoded.replace(/(['"`])\s*(?:[+.,]\s*)?(['"`])/g, '')
    .replace(/\$\{IFS\}|\$IFS\b/g, '').replace(/[\\'"`]/g, '')
  return [joined, unquoted, glued, joinedLiterals]
}

export function globMatchesName(glob, name) {
  let rx = ''
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]
    if (c === '*') rx += '.*'
    else if (c === '?') rx += '.'
    else if (c === '[') {
      const j = glob.indexOf(']', i + 1)
      if (j === -1) { rx += '\\['; continue }
      rx += '[' + glob.slice(i + 1, j).replace(/^!/, '^').replace(/\\/g, '\\\\') + ']'
      i = j
    } else rx += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  }
  try { return new RegExp(`^${rx}$`, 'i').test(name) } catch { return true } // unreadable glob: fail closed
}

// Bash brace expansion of one word: `api/sch{e,}dules` -> [api/schedules,
// api/schdules]; `{a..c}` sequences too. Returns null past `cap` words. `${`
// is a parameter expansion, not a brace group, and is left alone.
function findBraceGroup(w) {
  for (let i = 0; i < w.length; i++) {
    if (w[i] !== '{' || w[i - 1] === '$') continue
    let depth = 0
    let last = i + 1
    const parts = []
    for (let j = i; j < w.length; j++) {
      if (w[j] === '{') depth++
      else if (w[j] === ',' && depth === 1) { parts.push(w.slice(last, j)); last = j + 1 }
      else if (w[j] === '}' && --depth === 0) {
        parts.push(w.slice(last, j))
        if (parts.length > 1) return { start: i, end: j, alts: parts }
        const seq = /^(-?\d+|[a-zA-Z])\.\.(-?\d+|[a-zA-Z])$/.exec(parts[0])
        if (!seq) break
        const num = /^-?\d+$/.test(seq[1]) && /^-?\d+$/.test(seq[2])
        const [a, b] = num ? [Number(seq[1]), Number(seq[2])] : [seq[1].charCodeAt(0), seq[2].charCodeAt(0)]
        if (!num && /^-?\d+$/.test(seq[1]) !== /^-?\d+$/.test(seq[2])) break
        if (Math.abs(b - a) > BRACE_EXPANSION_CAP) return { start: i, end: j, alts: null }
        const alts = []
        for (let k = a; a <= b ? k <= b : k >= b; k += a <= b ? 1 : -1) alts.push(num ? String(k) : String.fromCharCode(k))
        return { start: i, end: j, alts }
      }
    }
  }
  return null
}
export function expandBraces(word, cap) {
  const out = []
  const todo = [word]
  while (todo.length) {
    const w = todo.pop()
    const g = findBraceGroup(w)
    if (!g) { out.push(w); continue }
    if (!g.alts) return null
    for (const alt of g.alts) todo.push(w.slice(0, g.start) + alt + w.slice(g.end + 1))
    if (todo.length + out.length > cap) return null
  }
  return out
}

// Is `needle` a subsequence of `hay`? Every brace expansion of a word is a
// subsequence of that word with `{`, `}` and `,` removed, so a word that fails
// this for every target cannot expand to a reference -- no enumeration needed.
function isSubsequence(needle, hay) {
  let i = 0
  for (let j = 0; j < hay.length && i < needle.length; j++) if (hay[j] === needle[i]) i++
  return i === needle.length
}

// Shell words of `text` with a per-character quoted flag: [[{ c, q }]]. Heredoc
// bodies are dropped (they are data for the program that reads them, never
// expanded as words). A command substitution inside double quotes, $(...) or
// `...`, is a fresh unquoted context in bash, so its text is scanned again as
// words of its own. Returns null when the quoting cannot be resolved.
export function quotedWords(text, depth = 0) {
  if (depth > 8) return null
  const src = joinShellLines(String(text ?? ''))
  const heredocs = []
  if (maskInertLiterals(src, heredocs, true) == null) return null
  let s = src
  for (const h of heredocs) s = s.slice(0, h.bodyStart) + ' '.repeat(h.end - h.bodyStart) + s.slice(h.end)
  const words = []
  let cur = []
  const flush = () => { if (cur.length) words.push(cur); cur = [] }
  const inner = (from, close) => (close === '`' ? s.indexOf('`', from) : substEnd(s, from))
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (c === "'") {
      const e = s.indexOf("'", i + 1)
      if (e === -1) return null
      for (const ch of s.slice(i + 1, e)) cur.push({ c: ch, q: true })
      i = e; continue
    }
    if (c === '"') {
      let j = i + 1
      for (; j < s.length && s[j] !== '"'; j++) {
        if (s[j] === '\\' && j + 1 < s.length) { j++; cur.push({ c: s[j], q: true }); continue }
        const sub = s[j] === '`' ? '`' : (s[j] === '$' && s[j + 1] === '(' ? ')' : '')
        if (sub) {
          const from = j + (sub === '`' ? 1 : 2)
          const e = inner(from, sub)
          if (e === -1) return null
          const nested = quotedWords(s.slice(from, e), depth + 1)
          if (nested == null) return null
          words.push(...nested)
          cur.push({ c: '\u0002', q: true }) // the substituted output: unknown, literal
          j = e; continue
        }
        cur.push({ c: s[j], q: true })
      }
      if (j >= s.length) return null
      i = j; continue
    }
    if (c === '\\' && i + 1 < s.length) { cur.push({ c: s[i + 1], q: true }); i++; continue }
    if (/\s/.test(c) || ';&|<>()`'.includes(c)) { flush(); continue }
    cur.push({ c, q: false })
  }
  flush()
  return words
}

// Words the shell (brace expansion, pathname globbing) or curl (URL globbing:
// {a,b} and [a-z], even inside quotes) turns into OTHER words. Each is expanded
// and every glob or bracket segment is read as the target name it can match, so
// `api/sch{e,}dules`, `api/sch[e]dules`, `~/.c*/sch*`, `.channels-config/sched*`
// and `cd sched*` all count. Only UNQUOTED metacharacters count -- bash expands
// nothing inside quotes, and a python regex like '[a-z]*' is not a path --
// except in a URL word, where curl globs quoted text too. A pure `*` segment
// only counts under a store parent (`~/.claude/*`, or after a cd into one:
// opts.parentCtx), otherwise every `ls src/*` would. A bracket segment counts
// on ANY match: rare in paths, and it fails closed.
const NEUTRAL = '\u0002' // stands in for a quoted metacharacter: literal, matches no target
function globRefs(text, opts) {
  const out = { api: false, dir: false, cli: false, db: false }
  const words = quotedWords(text)
  const list = words
    ? words.map((w) => {
      // a real URL (scheme://host...): curl globs {a,b} and [x-y] in it even
      // when quoted. A grep pattern like 'https\?://[^ ]*' is not one.
      const url = /^[a-z][a-z0-9+.-]*:\/\/[a-z0-9.\-[\]:$]+(?:\/|$)/i.test(w.map((x) => x.c).join(''))
      return w.map((x) => (x.q && '*?[]{},'.includes(x.c) && !(url && '[]{},'.includes(x.c)) ? NEUTRAL : x.c)).join('')
    })
    : scheduleSurfaceVariants(text)[1].split(/[\s;&|<>()]+/) // unresolvable quoting: read every metachar (fail closed)
  for (const raw of list) {
    const word = raw.replace(/[\\'"`]/g, '')
    if (!/[*?[\]{}]/.test(word)) continue
    const flat = word.replace(/[{},]/g, '').toLowerCase()
    // a glob character can stand for any letters, so then always enumerate
    const mayBrace = /[*?[]/.test(word) || ['schedules', 'scheduled-tasks', 'schedule-registry', 'claudeclaw.db'].some((t) => isSubsequence(t, flat))
    const exps = /[{}]/.test(word) ? (mayBrace ? expandBraces(word, BRACE_EXPANSION_CAP) : [word.replace(/[{}]/g, '')]) : [word]
    if (!exps) return { api: true, dir: true, cli: true, db: true } // too many expansions to prove harmless
    for (const e of exps) {
      if (SCHEDULE_API_REF_RX.test(e)) out.api = true
      if (SCHEDULE_DIR_REF_RX.test(e)) out.dir = true
      const segs = normalizePathSegments(e)
      const mapped = segs.map((seg, i) => {
        if (!/[*?[]/.test(seg)) return seg
        const bracket = /\[[^\]]*\]/.test(seg)
        const literal = seg.replace(/\[[^\]]*\]|[*?]/g, '').length
        // the parent segment must name a store parent with some literal text
        // (`.claude`, `.c*`): a bare `*/*` is not evidence of anything
        const prev = segs[i - 1] ?? ''
        const parent = i > 0
          ? prev.replace(/\[[^\]]*\]|[*?]/g, '').length >= 2 && STORE_PARENTS.some((p) => globMatchesName(prev, p))
          : !!opts?.parentCtx
        // a file name target needs literal text beyond its extension: `*.ts`
        // or `*.db` alone is every such file, not evidence of this one
        const stem = seg.replace(/\.[cm]?[jt]s$|\.db$/i, '').replace(/\[[^\]]*\]|[*?]/g, '').length
        for (const name of GLOB_TARGETS) {
          if (!globMatchesName(seg, name)) continue
          if (FILE_GLOB_TARGETS.has(name) && !bracket && stem < 3) continue
          if (bracket || literal >= 3 || (name === SCHEDULE_DIR_NAME && parent)) return name
        }
        return seg
      }).join('/')
      if (SCHEDULE_API_REF_RX.test(mapped)) out.api = true
      if (SCHEDULE_DIR_REF_RX.test(mapped)) out.dir = true
      if (SCHEDULE_CLI_REF_RX.test(e) || SCHEDULE_CLI_REF_RX.test(mapped)) out.cli = true
      if (DASHBOARD_DB_REF_RX.test(e) || DASHBOARD_DB_REF_RX.test(mapped)) out.db = true
    }
  }
  return out
}

// Lexical path normalisation before a word is read segment by segment: `//`
// and `/./` collapse and `x/..` resolves, exactly as the kernel would walk
// them, so `~/.claude//sc*` and `~/.claude/./sc*` still show `.claude` as the
// parent of `sc*`. (A `..` after a symlink can differ from the lexical result;
// that is inside the stated symlink limit.)
export function normalizePathSegments(word) {
  const out = []
  for (const seg of String(word).split('/')) {
    if (seg === '.' || (seg === '' && out.length)) continue
    if (seg === '..' && out.length && out[out.length - 1] !== '..' && out[out.length - 1] !== '') { out.pop(); continue }
    out.push(seg)
  }
  // MACALIAS1225: an absolute path without the prefix that is only a second name of the root
  for (; out[0] === '' && out.length > 1; ) {
    const [a, b, c] = out.slice(1, 4).map((x) => x.toLowerCase())
    const n = a === '.nofollow' ? 1 : a === '.resolve' && /^\d+$/.test(b ?? '') ? 2 : a === 'system' && b === 'volumes' && c === 'data' ? 3
      : a === 'volumes' && b !== undefined && rootVolumes().includes(b) ? 2 : 0
    if (!n) break
    out.splice(1, n)
  }
  return out
}

// Does this text reference the schedule surface? { api, dir, cli, sql, db }
// (route, store, registry tool, schedule-table SQL write, database file).
// opts.parentCtx: the command cd's into a store parent, so a bare glob word
// (`s*`) may be resolved relative to it.
export function scheduleSurfaceRefs(text, opts) {
  const vs = scheduleSurfaceVariants(text)
  // The security surface (db-write-gate): an SQL write on a security table is
  // the strong reference, the database file keeps its own narrower rule; the
  // schedule route, store and registry tool are not this mode's business.
  if (opts?.surface === 'security') {
    return {
      api: false,
      dir: false,
      cli: false,
      sql: vs.some((v) => securitySqlWrite(v)) || agentMessagesForgeWrite(text, { ...opts, variants: vs }),
      db: vs.some((v) => DASHBOARD_DB_REF_RX.test(v)) || globRefs(text, opts).db,
    }
  }
  const r = {
    api: vs.some((v) => SCHEDULE_API_REF_RX.test(v)),
    dir: vs.some((v) => SCHEDULE_DIR_REF_RX.test(v)),
    cli: vs.some((v) => SCHEDULE_CLI_REF_RX.test(v)),
    sql: vs.some((v) => SCHEDULE_SQL_WRITE_RX.test(v)),
    db: vs.some((v) => DASHBOARD_DB_REF_RX.test(v)),
  }
  if (!r.api || !r.dir || !r.cli || !r.db) {
    const g = globRefs(text, opts)
    r.api ||= g.api
    r.dir ||= g.dir
    r.cli ||= g.cli
    r.db ||= g.db
  }
  return r
}
// Everything except the database file, which has its own, narrower rule.
const strongRef = (r) => r.api || r.dir || r.cli || r.sql

// Does the command cd/pushd into a store PARENT (~/.claude, a config dir)?
// Then a relative glob anywhere in it may land on the store.
function cdsIntoStoreParent(command) {
  const unquoted = scheduleSurfaceVariants(command)[1]
  for (const m of unquoted.matchAll(/(?:^|[\s;&|(])(?:cd|pushd)\s+(\S+)/g)) {
    const last = normalizePathSegments(m[1]).filter(Boolean).pop() ?? ''
    if (STORE_PARENTS.some((p) => globMatchesName(last, p))) return true
  }
  return false
}

// `"$(cat <<'EOF' ... EOF)"` -- the canonical multi-line commit message -- is a
// LITERAL string: a quoted tag expands nothing and cat prints the body verbatim.
// Rewrite it to the single-quoted literal it evaluates to, so the parser below
// can see it as a plain word. If the body contains a line equal to the tag, the
// shell would have ended the heredoc THERE and run the rest; that case is left
// untouched, and maskInertLiterals then fails closed on it.
// HEREDOCTAG1221: the closing line is taken as the shell takes it (heredocEndRx): a close with a space, or with tabs
// after a plain <<, is no close, and such a command is left untouched too.
const LITERAL_HEREDOC_SUBST_RX = /"\$\(\s*cat\s+<<(-?)\s*(['"])([A-Za-z_]\w*)\2[ \t]*\n([\s\S]*?)\n([ \t]*\3[ \t]*)\n\s*\)"/g
function resolveLiteralHeredocSubst(cmd) {
  return cmd.replace(LITERAL_HEREDOC_SUBST_RX, (full, dash, _q, tag, body, close) => {
    const end = heredocEndRx(tag, dash === '-')
    if (!end.test(close) || end.test(body)) return full
    return `'${body.replace(/'/g, '')}'`
  })
}
// The reading before v1.58.0, kept as it was (card 2ff2428c BE-7): a body line that only looks like the close leaves the
// command untouched, so the quoting stays unresolved and the gate denies.
const LITERAL_HEREDOC_SUBST_BEFORE_RX = /"\$\(\s*cat\s+<<-?\s*(['"])([A-Za-z_]\w*)\1[ \t]*\r?\n([\s\S]*?)\r?\n[ \t]*\2[ \t]*\r?\n\s*\)"/g
function resolveLiteralHeredocSubstBefore(cmd) {
  return cmd.replace(LITERAL_HEREDOC_SUBST_BEFORE_RX, (full, _q, tag, body) => {
    if (new RegExp(`^[ \\t]*${tag}[ \\t]*$`, 'm').test(body)) return full
    return `'${body.replace(/'/g, '')}'`
  })
}

// `$(cat PATH)` / `$(< PATH)` only reads a file -- the dashboard token header
// `-H "Authorization: Bearer $(cat store/.dashboard-token)"` is the fleet's own
// documented form. It becomes a marker: harmless inside double quotes, and
// rejected unquoted by the word parser (an unquoted substitution word-splits,
// so `curl -H $(cat args) URL` could smuggle -X POST in). Only when the path
// itself does not reference the surface. The TOKEN path gets a distinct marker
// because its file content is the ONLY thing form (a) accepts inside a header
// (isPlainCurlGet). That marker MUST NOT be expressible in shell source: an
// earlier draft used the literal `${DASHBOARD_TOKEN}`, which an agent can
// itself write as a real expansion -- `DASHBOARD_TOKEN=$'...\r\n...'; curl -H
// "X: ${DASHBOARD_TOKEN}"` -- reopening CR/LF smuggling. So it is a per-run
// nonce fenced by NUL, which cannot occur in a shell command's argv.
const CAT_SUBST_RX = /\$\(\s*(?:cat\s+|<\s*)((?:[\w./~@+-]|\$\w+|\$\{\w+\})+)\s*\)/g
const TOKEN_NONCE = `\u0000SPTOK${randomBytes(9).toString('hex')}\u0000`
const NONCONTENT_MARKER = '\u0000SPVAL\u0000' // any other $(...) whose output is opaque
const PROJECT_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
// The token files a header may read, as LITERAL absolute paths (the form the
// scaffold writes into every sub-agent's CLAUDE.md: tokenPath is
// join(PROJECT_ROOT, 'store', '.dashboard-token')):
//   - <root>/store/.dashboard-token, the shared dashboard token;
//   - <root>/agents/<self>/.dashboard-token, a per-agent token file, for the
//     calling agent only (opts.selfAgent, see selfAgentFromProjectDir). On an
//     install without per-agent tokens that file does not exist, so it is
//     refused by the content check below.
// No relative path (a sub-agent runs in agents/<name>/ and could create its
// own store/.dashboard-token there), no ~ or $HOME (an expansion the command
// can redefine). And the file's CONTENT must look like a token, read when the
// gate decides: a token file with a CR/LF in it would put a second, pipelined
// request (a POST) inside the "GET". Missing or unreadable = refused.
const TOKEN_CONTENT_RX = /^[A-Za-z0-9._~+/=-]+\n?$/
export function tokenFileContentOk(path) {
  try { return TOKEN_CONTENT_RX.test(readFileSync(path, 'utf-8')) } catch { return false }
}
export function acceptedTokenFile(path, opts = {}) {
  const root = opts.projectRoot ?? PROJECT_ROOT
  const allowed = [join(root, 'store', '.dashboard-token')]
  if (opts.selfAgent && /^[A-Za-z0-9_-]+$/.test(opts.selfAgent)) allowed.push(join(root, 'agents', opts.selfAgent, '.dashboard-token'))
  return allowed.includes(path) && tokenFileContentOk(path)
}
// The calling agent: the hook's CLAUDE_PROJECT_DIR (the directory the agent's
// session was launched in, set by Claude Code for every hook process; a Bash
// `cd` does not change it) when it is exactly <root>/agents/<name>. Anything
// else -- unset, the repo root, a deeper or outside path -- is no agent, so
// only the shared token file is accepted.
export function selfAgentFromProjectDir(dir, root = PROJECT_ROOT) {
  if (!dir) return undefined
  const rel = relative(join(root, 'agents'), resolve(String(dir)))
  if (!rel || rel.startsWith('..') || rel.includes(sep) || !/^[A-Za-z0-9_-]+$/.test(rel)) return undefined
  return rel
}
function resolveCatSubst(cmd, opts) {
  return cmd.replace(CAT_SUBST_RX, (full, path) => {
    if (strongRef(scheduleSurfaceRefs(path, opts)) || opts?.keepSubst?.(path)) return full
    return acceptedTokenFile(path, opts) ? TOKEN_NONCE : NONCONTENT_MARKER
  })
}

// Any other flat `$(CMD)` -- no quotes, no nesting, no expansion inside, and no
// reference in CMD -- becomes NONCONTENT_MARKER (NUL-fenced, see above). CMD
// itself would be allowed on its own (it references nothing), and its OUTPUT is
// run-time data, which this gate cannot see in any spelling. Without this, one
// `"$(date -Iseconds)"` anywhere in a command made the whole quoting
// unresolvable and denied an unrelated read of the store (replay of real
// sub-agent tool calls). readWord treats an unquoted marker as an expansion (unknown word
// count), and headerValueIsInert rejects it in a header, so the curl checks
// still refuse it there and as a URL's start. There is no "inside the store"
// case to guard any more: a cd/pushd/popd into the store denies the whole
// command (scheduleSurfaceDeny, rule 1).
const FLAT_SUBST_RX = /\$\(([^()'"`$\\]*)\)/g
function resolveFlatSubst(cmd, opts, before = false) {
  return cmd.replace(FLAT_SUBST_RX, (full, inner) => {
    // opts.keepSubst: a caller's own reference (db-write-gate: a protected install
    // path) keeps the substitution as written, so the word stays unparsable there
    // the first `)` ends the substitution only when it is no part of a comment, a heredoc body or a case pattern in it
    const unsure = !before && /(?:^|[\s;&|<>])#|<<|(?:^|[\s;&|])case\s/.test(inner)
    return unsure || strongRef(scheduleSurfaceRefs(inner, opts)) || opts?.keepSubst?.(inner) ? full : NONCONTENT_MARKER
  })
}

// The command with its opaque substitutions read as values, and whether the reading before v1.58.0 gave another text.
function resolveSubsts(joined, opts) {
  const now = resolveFlatSubst(resolveCatSubst(resolveLiteralHeredocSubst(joined), opts), opts)
  if (!joined.includes('$(')) return now
  const before = resolveFlatSubst(resolveCatSubst(resolveLiteralHeredocSubstBefore(joined), opts), opts, true)
  if (before !== now) substReadOtherwise = true
  return substAsBefore ? before : now
}

// Split a command into the segments the SHELL would see: separators inside
// quotes or heredoc bodies do not split (maskInertLiterals decides that), and
// a heredoc body is handed back to the segment whose `<<` owns it. Returns null
// when the quoting cannot be resolved -- the caller then denies.
// A `|` right after a `>` is the `>|` (noclobber-override) redirection, not a pipe (ENVRELAXGATE1104, measured: the
// db-write-gate read `echo x >| <protected>` as `echo x >` piped into running the protected path, and let it through).
// F20/F21: read here once for every gate that segments a command (self-pace, download-exec). GROUP_BAR is
// download-exec's mark for a `|` inside a zsh word group (markGroupBars); caseBranches reads it as a bar.
export const GROUP_BAR = '\uE000'
const RESERVED_BEFORE_CMD = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', 'time', 'coproc', 'nocorrect',
  'noglob', '!', '{', 'exec', 'builtin', 'command', '-', 'always'])
export function commandPosition(before) {
  const tail = /[ \t]*$/.exec(before)[0]
  const rest = before.slice(0, before.length - tail.length)
  if (!rest.length || /(?:[;&|({!\n)]|\]\])$/.test(rest)) return true
  if (/(?:^|[\s;&|(!{])(?:for|foreach|select)[ \t]+[A-Za-z_]\w*$/.test(rest)) return true
  const tok = /\S+$/.exec(rest)[0]
  return RESERVED_BEFORE_CMD.has(tok) || /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/.test(tok)
}
// F20 (Samu 49394 point 3): a case branch's command list runs, but the segmenter left it inside the segment that starts
// with `case` (`case a in a) sh F;; esac`, a structural word), or after a `;;` behind a pattern word (`cat) sh F`), so
// no command of a branch was judged. Here each pattern list (`a)`, `(a)`, `b|a)`, `(b | a)`) becomes blanks and its
// closing `)` a `;` (same length, so the offsets hold): the branch's command starts a segment of its own. Read for
// `case WORD in` and zsh's `case WORD {`, the case in command position; a branch list ends at `;;`, `;&`, `;|` or
// `;;&`; a case inside a branch or a subshell is read the same way (its own `;;` stay its own). A pattern is words
// joined by `|`; anything else there (two words, `;`, `&`, `<`, `>`, a line end, a missing `)`) ends the reading of
// that case and leaves the rest as it was (the reading before F20, never weaker); the end word (`esac`, `}`) is such
// a place too.
const WORD_STOP = new Set([' ', '\t', '\n', ';', '&', '|', '<', '>', '(', ')'])
// Under bothCaseReadings a text this changes counts as a pattern read, and the second reading leaves it as written: so
// for every gate that calls this, not only through caseBranchesDeep (card 2ff2428c: the download gate calls it itself).
export function caseBranches(text, skip = []) {
  if (!caseReading || !text.includes('case')) return text
  const out = blankCasePatterns(text, skip)
  if (out !== text) casePatternRead = true
  return out
}
function blankCasePatterns(text, skip) {
  const n = text.length
  const out = text.split('')
  const bodyEnd = (i) => { for (const [a, z] of skip) if (i >= a && i < z) return z; return i }
  const blanks = (i, nl) => { while (i < n && (text[i] === ' ' || text[i] === '\t' || (nl && text[i] === '\n'))) i++; return i }
  // the end of the shell word at i (quotes, escapes, a group inside the word); i when there is none
  const wordEnd = (i) => {
    let j = i; let depth = 0
    while (j < n) {
      const c = text[j]
      if (c === '\\') { j += 2; continue }
      if (c === "'") { const e = text.indexOf("'", j + 1); if (e === -1) return n; j = e + 1; continue }
      if (c === '"') { let e = j + 1; while (e < n && text[e] !== '"') e += text[e] === '\\' ? 2 : 1; j = e + 1; continue }
      if (depth) { if (c === '(') depth++; else if (c === ')') depth--; j++; continue }
      if (c === '(' && j > i) { depth = 1; j++; continue }
      if (WORD_STOP.has(c)) break
      j++
    }
    return Math.min(j, n)
  }
  const wordAt = (i) => text.slice(i, wordEnd(i))
  // list mode from i: -> { i, term } at a branch end (`;;` and the like) when inCase, else { i } at the text end
  const list = (i, inCase) => {
    while (i < n) {
      const b = bodyEnd(i)
      if (b !== i) { i = b; continue }
      const c = text[i]
      if (c === '\\') { i += 2; continue }
      if (c === '#' && (i === 0 || /[\s;&|()]/.test(text[i - 1]))) { const e = text.indexOf('\n', i); i = e === -1 ? n : e; continue }
      if (c === ';' && inCase) {
        const t = /^;(?:;&|;|&|\|)/.exec(text.slice(i, i + 3))
        if (t) return { i: i + t[0].length, term: true }
      }
      if (WORD_STOP.has(c)) { i++; continue }
      const e = wordEnd(i)
      const w = text.slice(i, e)
      // only `case` is looked at, so commandPosition (which reads the text before) runs rarely
      // (at most 4096 characters of it, as caseTracker: 20 000 `case` words took 10 s with all of it)
      if (w === 'case' && commandPosition(text.slice(Math.max(0, i - 4096), i))) { i = caseAt(e); continue }
      i = e > i ? e : i + 1
    }
    return { i: n }
  }
  // after the word `case` (ending at i): the head, then each pattern list and its branch; -> where reading goes on
  const caseAt = (i) => {
    let k = blanks(i, false)
    const subject = wordEnd(k)
    if (subject === k) return i
    k = blanks(subject, true)
    const head = wordAt(k)
    if (head !== 'in' && head !== '{') return i
    k += head.length
    for (;;) {
      k = blanks(k, true)
      while (text[k] === '#') { const e = text.indexOf('\n', k); k = blanks(e === -1 ? n : e, true) }
      if (k >= n) return n
      const start = k
      if (text[k] === '(') k++
      let close = -1
      for (;;) {
        k = blanks(k, false)
        const e = wordEnd(k)
        if (e === k) return start
        k = blanks(e, false)
        if (text[k] === '|' || text[k] === GROUP_BAR) { k++; continue }
        if (text[k] === ')') close = k
        break
      }
      if (close === -1) return start
      for (let j = start; j < close; j++) out[j] = ' '
      out[close] = ';'
      const r = list(close + 1, true)
      if (!r.term) return r.i
      k = r.i
    }
  }
  list(0, null)
  return out.join('')
}
const SEGMENT_SEP_RX = /\|\||&&|\|&|;;|[;\n]|(?<!>)\||(?<![<>])&(?!>)/g
export const heredocExpands = (op) => !/^<<-?[ \t]*[^\s;|&<>()]*['"\\]/.test(op)
export function shellSegments(command, opts) {
  // Join first: the substitution resolvers below must see the text the shell sees. The result is the
  // coordinate system of `heredocs`, `masked` and the segment slices (maskInertLiterals joins again, a no-op).
  const src = resolveSubsts(joinShellLines(String(command ?? '')), opts)
  const heredocs = []
  // GATECOMMENTQUOTE1104 (upstream): a quote character in a comment must not pair with one on a later line. The shared
  // lexer (shellContext, card 0bb35172) already reads a comment as a comment, so the mask is right without upstream's
  // hand-lexer. Upstream also blanked each comment out of its segment's words (a `comments` out-parameter of its
  // maskInertLiterals); this gate keeps the comment text in the segment (as before the merge): that reading can only
  // deny more, and the 4th parameter of maskInertLiterals stays the fork's `diagnostic`.
  const masked = maskInertLiterals(src, heredocs)
  if (masked == null || masked.length !== src.length) return null
  let plain = src
  const ranges = []
  let start = 0
  // F21: a case pattern's `)` ends a segment, so the branch's command is read as a command (`case a in a) crontab`)
  const cased = caseBranchesDeep(masked)
  // ... and a `|` that joins its patterns (`a.*|b.*)`) is no pipe: blanked in the segment's words as well
  if (cased !== masked) {
    const p = plain.split('')
    for (let i = 0; i < p.length; i++) if (masked[i] === '|' && cased[i] === ' ') p[i] = ' '
    plain = p.join('')
  }
  for (const m of cased.matchAll(SEGMENT_SEP_RX)) {
    ranges.push({ start, end: m.index, sep: m[0] })
    start = m.index + m[0].length
  }
  ranges.push({ start, end: src.length, sep: '' })
  const segs = []
  for (const r of ranges) {
    // a range that lies inside a heredoc body/terminator belongs to its owner
    if (heredocs.some((h) => r.start >= h.bodyStart && r.end <= h.end)) continue
    const own = plain.slice(r.start, r.end)
    // an empty range (`a |<newline>b`) is skipped WITHOUT touching the previous
    // separator: the pipe before it still connects to the next real command
    if (!own.trim()) continue
    const bodies = heredocs
      .filter((h) => h.opStart >= r.start && h.opStart < r.end)
      .map((h) => src.slice(h.bodyStart, h.bodyEnd))
    // is each body's delimiter unquoted? Then the shell drops a backslash before \ $ ` and a newline in that body
    const expands = heredocs.filter((h) => h.opStart >= r.start && h.opStart < r.end).map((h) => heredocExpands(src.slice(h.opStart, h.bodyStart)))
    segs.push({ own: own.trim(), bodies, expands, text: [own.trim(), ...bodies].join('\n'), sep: r.sep })
  }
  return segs
}

// Plain-word parser for one segment. Returns [{ value, dollar, star, ansi }] or
// null when the segment is not a plain word list: a command or process
// substitution, grouping, brace expansion, a here-string. Redirections are
// parsed, not rejected: an output target lands on `words.redirects` (the caller
// decides whether it may be written), an fd dup (2>&1) and an input redirect
// are dropped.
// the quoted spans are matched first, so that an operator inside one stays (`watch "sh <<< 'cp a b'"` is one whole word)
const HEREDOC_OP_RX = /'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|<<-?\s*(?:'[^']*'|"[^"]*"|[A-Za-z_]\w*)/g
const REDIRECT_OP_RX = /^(?:\d|&)?(?:>>|>\||>|<(?![<(]))/

function readWord(s, i) {
  let value = ''
  let dollar = false // an UNQUOTED expansion: word splitting can turn it into several words
  let star = false // an unquoted * or [ glob
  let ansi = false // a $'...' part: its \r \n escapes become real control characters
  let dqDollar = false // a `$` inside "...": expanded at run time, but no word splitting (dollar stays false)
  // DBGATEEXPR1212 (Dani 42399): where a quote or a backslash starts or a "..." ends, a `$NAME` before it ends there
  const ends = []
  while (i < s.length && !/\s/.test(s[i])) {
    const c = s[i]
    if (c === "'" || c === '"' || c === '\\' || (c === '$' && s[i + 1] === "'")) ends.push(value.length)
    if (c === "'") {
      const e = s.indexOf("'", i + 1)
      if (e === -1) return null
      value += s.slice(i + 1, e); i = e + 1; continue
    }
    if (s.startsWith("$$'", i)) return null
    if (c === '$' && s[i + 1] === "'") {
      let j = i + 2
      while (j < s.length && s[j] !== "'") j += s[j] === '\\' ? 2 : 1
      if (j >= s.length) return null
      value += s.slice(i + 2, j); ansi = true; i = j + 1; continue
    }
    if (c === '"') {
      let j = i + 1
      while (j < s.length && s[j] !== '"') {
        if (s[j] === '`' || (s[j] === '$' && s[j + 1] === '(')) return null
        // inside "..." bash drops the backslash only before $ ` " \ and newline
        if (s[j] === '\\' && j + 1 < s.length) {
          value += '$`"\\\n'.includes(s[j + 1]) ? s[j + 1] : s.slice(j, j + 2)
          j += 2; continue
        }
        if (s[j] === '$' || s[j] === '\u0000') dqDollar = true // a $ or a NUL substitution marker ("$(cat f)")
        value += s[j]; j++
      }
      if (j >= s.length) return null
      ends.push(value.length)
      i = j + 1; continue
    }
    if (c === '\\') {
      if (i + 1 >= s.length) return null
      value += s[i + 1]; i += 2; continue
    }
    if (c === '$' && s[i + 1] === '{') { // ${NAME...}: an expansion, unless it nests a command
      const e = s.indexOf('}', i + 2)
      if (e === -1 || /[`{]|\$\(/.test(s.slice(i + 2, e))) return null
      value += s.slice(i, e + 1); dollar = true; i = e + 1; continue
    }
    if ('`(){}<>;&|'.includes(c)) return null
    if (c === '$' || c === '\u0000') dollar = true // $ or a NUL substitution marker
    if (c === '*' || c === '[') star = true
    value += c; i++
  }
  // ...so the joined value braces it where the next text would read as more of the name (`"$S/$X"name` -> `$S/${X}name`)
  for (const b of [...new Set(ends)].sort((x, y) => y - x)) {
    const m = /\w/.test(value[b] ?? '') ? /\$([A-Za-z_]\w*)$/.exec(value.slice(0, b)) : null
    if (m) value = value.slice(0, m.index) + '${' + m[1] + '}' + value.slice(b)
  }
  return { word: { value, dollar, star, ansi, dqDollar }, i }
}

export function shellWords(text) {
  const s = String(text).replace(HEREDOC_OP_RX, (m) => (m[0] === '<' ? ' ' : m))
  const words = []
  words.redirects = []
  let i = 0
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++
    if (i >= s.length) break
    const op = REDIRECT_OP_RX.exec(s.slice(i))
    if (op) {
      i += op[0].length
      if (s[i] === '&' && /\d/.test(s[i + 1] ?? '')) { i += 2; continue } // 2>&1: fd dup, no file
      while (i < s.length && /\s/.test(s[i])) i++
      const t = readWord(s, i)
      if (!t || !t.word.value) return null
      if (op[0].includes('>')) words.redirects.push(t.word) // output: a file gets written
      i = t.i
      continue
    }
    const r = readWord(s, i)
    if (!r) return null
    words.push(r.word)
    i = r.i
  }
  return words
}

// System directories a tool's real binary lives in. A command word is trusted
// (forms a/b/c) only as a BARE name (`curl`) or as an EXACT absolute path in one
// of these (`/usr/bin/curl`). `./curl`, `/tmp/cat`, `$X/curl`, a relative path:
// not trusted -> commandName returns '' -> neither form matches -> deny.
const SYSTEM_BIN_DIRS = ['/usr/bin/', '/bin/', '/usr/local/bin/', '/usr/sbin/', '/sbin/', '/opt/homebrew/bin/']
// The GNU tools Homebrew installs beside the system's own, under a g (`grm`, `gsed`): the ones that write, under their plain name.
const GNU_NAMES = new Set(['chmod', 'chown', 'cp', 'dd', 'find', 'install', 'ln', 'mv', 'patch', 'rm', 'rmdir', 'sed', 'shred',
  'sort', 'tar', 'tee', 'touch', 'truncate', 'uniq', 'unlink'])
const plainName = (name) => (name.startsWith('g') && GNU_NAMES.has(name.slice(1)) ? name.slice(1) : name)
export function commandName(words) {
  const w = words[0]
  if (!w || w.dollar || w.value.includes('$')) return ''
  const v = w.value
  if (!v.includes('/')) return plainName(v) // bare name
  const base = v.slice(v.lastIndexOf('/') + 1)
  return SYSTEM_BIN_DIRS.some((d) => v === d + base) ? plainName(base) : ''
}

// curl's option grammar, as far as this gate needs it. An option not listed
// here makes parseCurl return null: unknown means not provable.
const CURL_NOARG = new Set([
  '-s', '--silent', '-S', '--show-error', '-f', '--fail', '--fail-with-body', '-L', '--location',
  '-i', '--include', '-I', '--head', '-k', '--insecure', '-v', '--verbose', '-g', '--globoff',
  '-G', '--get', '--compressed', '--no-progress-meter', '-N', '--no-buffer', '-4', '-6',
])
const CURL_SHORT_NOARG = 'sSfLiIkvgGN46'
const CURL_ARG_OPTS = new Map([
  ['-H', 'header'], ['--header', 'header'],
  // 'safe' = checked against the installed curl 8.5.0 man page (2026-09-28):
  // no file written, no config read, no change to the request. -w/--write-out
  // is NOT safe: its %output{file} / %output{>>file} (curl >= 8.3.0) writes a
  // file of the caller's choosing.
  ['-m', 'safe'], ['--max-time', 'safe'], ['--connect-timeout', 'safe'],
  ['-w', 'file'], ['--write-out', 'file'],
  ['-A', 'header'], ['--user-agent', 'header'], ['-e', 'header'], ['--referer', 'header'],
  ['--retry', 'safe'], ['--retry-delay', 'safe'], ['--retry-max-time', 'safe'],
  ['-X', 'method'], ['--request', 'method'],
  ['-d', 'data'], ['--data', 'data'], ['--data-raw', 'data'], ['--data-binary', 'data'],
  ['--data-ascii', 'data'], ['--data-urlencode', 'data'], ['--json', 'data'],
  ['-F', 'body'], ['--form', 'body'], ['-T', 'body'], ['--upload-file', 'body'],
  ['-K', 'config'], ['--config', 'config'],
  ['-o', 'file'], ['--output', 'file'], ['-D', 'file'], ['--dump-header', 'file'], ['-c', 'file'], ['--cookie-jar', 'file'],
  ['-u', 'auth'], ['--user', 'auth'], ['-b', 'auth'], ['--cookie', 'auth'],
  ['--url', 'url'],
  ['-x', 'route'], ['--proxy', 'route'], ['--resolve', 'route'], ['--connect-to', 'route'], ['--unix-socket', 'route'],
])

function parseCurl(words) {
  const out = { urls: [], kinds: new Set(), dataIdx: new Set(), stdinData: false, sent: [], noCurlrc: false }
  const record = (kind, idx, value) => {
    out.kinds.add(kind)
    if (kind === 'header') out.sent.push({ value, ansi: words[idx].ansi })
    if (kind === 'data') {
      out.dataIdx.add(idx)
      if (value === '@-') out.stdinData = true
    }
    if (kind === 'url') out.urls.push(words[idx])
  }
  for (let i = 1; i < words.length; i++) {
    const w = words[i]
    const v = w.value
    if (w.dollar) return null // unquoted expansion: its word count is unknown
    // -q / --disable skips the curlrc, but ONLY as the very first argument
    if (i === 1 && (v === '-q' || v === '--disable')) { out.noCurlrc = true; continue }
    if (v === '--') return null
    if (v.startsWith('--')) {
      const eq = v.indexOf('=')
      const name = eq >= 0 ? v.slice(0, eq) : v
      if (eq < 0 && CURL_NOARG.has(name)) continue
      const kind = CURL_ARG_OPTS.get(name)
      if (!kind) return null
      if (eq >= 0) { record(kind, i, v.slice(eq + 1)); continue }
      if (i + 1 >= words.length) return null
      i++; record(kind, i, words[i].value); continue
    }
    if (v.startsWith('-') && v.length > 1) {
      if (v.includes('$')) return null
      for (let j = 1; j < v.length; j++) {
        if (CURL_SHORT_NOARG.includes(v[j])) continue
        const kind = CURL_ARG_OPTS.get('-' + v[j])
        if (!kind) return null
        const rest = v.slice(j + 1)
        if (rest) record(kind, i, rest)
        else { if (i + 1 >= words.length) return null; i++; record(kind, i, words[i].value) }
        break
      }
      continue
    }
    out.urls.push(w)
  }
  return out
}

// Form (a): a plain curl GET. The scheme must be literal: a URL that STARTS with
// an expansion (`"$D/api/schedules"`) can carry gopher:// or dict://, which let
// curl write raw bytes -- a POST -- to the port.
//
// Header values (-H, -A, -e) must not be able to carry a line break. Measured
// 2026-09-28 against a raw socket: curl 8.5.0 sends `-H $'X: a\r\n\r\nPOST
// /api/schedules HTTP/1.1...'` VERBATIM, i.e. a second, pipelined POST rides
// inside the "GET". (A CR/LF in the URL is refused by curl itself, exit 3,
// measured the same way.) So a header value may contain no control character,
// no $'...' part, and no expansion other than the dashboard token file; and
// not the `@file` form, which reads header lines from a file this gate cannot
// see. (Residual, not closed: the token FILE's own content is trusted.) The
// token nonce (the resolved `$(cat store/.dashboard-token)`) is stripped FIRST;
// then any control char -- a NUL from a non-token substitution, or a real
// CR/LF -- and any surviving `$` (a literal `${DASHBOARD_TOKEN}` the agent
// wrote, or any other expansion) make the value non-inert.
function headerValueIsInert(h) {
  if (h.ansi || h.value.startsWith('@')) return false
  const stripped = h.value.split(TOKEN_NONCE).join('')
  if (/[\x00-\x1f\x7f]/.test(stripped)) return false
  return !stripped.includes('$')
}
//
// curl reads ~/.curlrc (or $CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc) before
// its command line, and a curlrc can say `request = POST` / `data = ...` /
// `output = ...`. Form (a) therefore requires -q as the FIRST argument (the
// only position where curl honours it) instead of guessing at run time whether
// a curlrc exists: that guess could not see one written earlier in the same
// command. The scheme must be a literal http(s)://: without one, curl guesses
// the protocol from the host name (ftp., dict., ...).
function isPlainCurlGet(words) {
  const p = parseCurl(words)
  if (!p || !p.noCurlrc) return false
  for (const k of p.kinds) if (k !== 'header' && k !== 'safe') return false
  if (!p.sent.every(headerValueIsInert)) return false
  if (p.urls.length !== 1) return false
  const u = p.urls[0]
  if (u.star) return false
  return /^https?:\/\//i.test(u.value)
}

// Form (b): commands that can neither write a file (other than through a
// redirect, which the caller checks) nor open a socket, and -- for their output
// -- the only consumers allowed on a pipe. No tee, awk, xargs, tree (-o), file
// (-C); sed and sort only in a shape whose options cannot write or exec.
const READ_ONLY_FS = new Set([
  'ls', 'cat', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'wc', 'stat', 'du', 'readlink', 'realpath',
  'basename', 'dirname', 'test', '[', 'diff', 'cmp', 'md5sum', 'sha1sum', 'sha256sum', 'find', 'echo', 'printf',
  'date', 'pwd', 'true', 'false', 'sed', 'sort', 'cut', 'tr', 'nl', 'uniq', 'column',
])
const TEXT_FILTERS = new Set(['grep', 'egrep', 'fgrep', 'head', 'tail', 'wc', 'cut', 'tr', 'nl', 'cat', 'uniq', 'column', 'sort', 'sed'])
const FIND_ACTION_RX = /^-(?:exec|execdir|ok|okdir|delete|fprint|fprint0|fprintf|fls)$/
// sed: only -n/-E/-r and print/delete scripts -- a line range (`1,60p`, `$d`), a /regex/ address (`/^X=/p`), or a
// substitution printing its result (`s/^WEB_PORT=//p`, the seed skills' port read, ENVRELAXGATE1104) with only the
// g/p/I/i/number flags -- no `w file`, no `e command`, no second command, no -i.
const SED_ADDR = String.raw`(?:\d+|\$|/(?:[^/\\\n]|\\.)*/)`
const SED_PART = String.raw`(?:[^/\\\n]|\\.)*`
const SED_SCRIPT_RX = new RegExp(String.raw`^(?:(?:${SED_ADDR}(?:,${SED_ADDR})?)?(?:[pd]|s/${SED_PART}/${SED_PART}/[gpIi0-9]*);?)+$`)
function sedIsPrintOnly(words) {
  let script = 0
  for (const w of words.slice(1)) {
    if (/^-[nEr]+$/.test(w.value) || w.value === '--quiet') continue
    if (w.value.startsWith('-')) return false
    if (!script++) { if (!SED_SCRIPT_RX.test(w.value)) return false }
  }
  return script > 0
}
// sort: -o writes a file, --compress-program runs one
function sortIsReadOnly(words) {
  return words.slice(1).every((w) => !w.value.startsWith('-') || /^-[bdfghinMRrsuVz]+$/.test(w.value) || /^-[kt]/.test(w.value))
}

export function isReadOnlyFsCommand(words, name) {
  if (!READ_ONLY_FS.has(name)) return false
  // uniq's SECOND operand is an output file; a lone `-` is an operand (stdin), and so is every word behind `--`
  if (name === 'uniq') {
    const ended = words.findIndex((w) => w.value === '--')
    return words.slice(1).filter((w, i) => !/^-./.test(w.value) || (ended > 0 && i >= ended)).length <= 1
  }
  if (name === 'find') return !words.some((w) => w.dollar || w.star || FIND_ACTION_RX.test(w.value))
  if (name === 'rg') return !words.some((w) => w.value.startsWith('--pre'))
  if (name === 'sed') return sedIsPrintOnly(words)
  if (name === 'sort') return sortIsReadOnly(words)
  return true
}

const AGENT_MSG_RX = /(?:^|\/)scripts\/agent-msg\.sh$/
const KANBAN_TOOL_RX = /(?:^|\/)scripts\/kartya-es-ertesites\.py$/
function isPipeSink(words, name) {
  if (TEXT_FILTERS.has(name)) return isReadOnlyFsCommand(words, name)
  // the inter-agent helper: its stdin becomes message content, nothing else
  const script = (name === 'bash' || name === 'sh') ? words[1] : words[0]
  return !!script && AGENT_MSG_RX.test(script.value) && words.every((w) => !w.dollar)
}

// Does a later segment of the same command run or feed a file segment [k] wrote? Then the file is a script, whatever
// wrote it: an interpreter, sqlite3 or a shell given it (as an argument or on stdin), `source` / `.`, chmod, the file as
// the command word, or a reader of it piped into one of them. A file only sent on (curl -d @file, the kanban tool's
// --comment-file) is not run. [targets]: the written words as the command spells them. A run in a LATER Bash call is the
// stated limit, as for a file written with the Write tool.
// An interpreter runs the file when it is its script (the first word that is not an option), its stdin, or named in
// its -c/-e code; a script that only takes the file as data (the kanban tool's --comment-file) does not.
const FILE_INTERPRETERS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'node', 'nodejs', 'deno', 'bun', 'ruby',
  'perl', 'php', 'osascript', 'tsx'])
// The rest run or hand on whatever file they name.
const FILE_RUNNERS = new Set(['sqlite3', 'sqlite', 'source', '.', 'chmod', 'env', 'xargs', 'exec', 'eval', 'npx'])
const isInterpreter = (name) => FILE_INTERPRETERS.has(name) || /^python[0-9.]*$/.test(name)
const isFileRunner = (name) => FILE_RUNNERS.has(name) || isInterpreter(name)
const escapeRx = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
export function laterRuns(segs, k, targets) {
  if (!targets.length) return false
  for (let j = k + 1; j < segs.length; j++) {
    const s = segs[j]
    if (!targets.some((t) => [s.own, ...s.bodies].join('\n').includes(t))) continue
    const words = shellWords(s.own)
    if (!words || !words.length) return true
    const first = words[0].value
    if (targets.includes(first)) return true
    const name = commandName(words) || first.slice(first.lastIndexOf('/') + 1)
    if (isInterpreter(name)) {
      const stdin = targets.some((t) => new RegExp(`(?:^|[^<])<\\s*['"]?${escapeRx(t)}`).test(s.own))
      const code = words.some((w, i) => /^-[A-Za-z]*[ceE]$/.test(w.value) && targets.some((t) => (words[i + 1]?.value ?? '').includes(t)))
      const script = words.slice(1).find((w) => !w.value.startsWith('-'))
      if (stdin || code || (script && targets.includes(script.value))) return true
      continue
    }
    if (FILE_RUNNERS.has(name)) return true
    if ((s.sep === '|' || s.sep === '|&') && segs[j + 1]) {
      const nw = shellWords(segs[j + 1].own)
      if (!nw || isFileRunner(commandName(nw))) return true
    }
  }
  return false
}

function pipesOnlyIntoSinks(segs, k, redirectsOk) {
  for (let j = k; j < segs.length - 1 && (segs[j].sep === '|' || segs[j].sep === '|&'); j++) {
    const next = segs[j + 1]
    const words = shellWords(next.own)
    if (!words || !isPipeSink(words, commandName(words)) || next.bodies.length || !redirectsOk(words)) return false
  }
  return true
}

// gh/glab prose flags (the set stripProseArguments blanks), and the flags that
// read the same prose from a file (`-` = stdin, i.e. a heredoc on the segment).
const GH_PROSE_FLAGS = new Set(['--body', '--message', '--notes', '--title', '--subject', '-b', '-m', '-t'])
const GH_PROSE_FILE_FLAGS = new Set(['--body-file', '--notes-file', '-F'])

// Form (c): the segment's text with its LITERAL message data removed. The data
// words are found by the carrier's own grammar; anything not recognised keeps
// the full text, so the reference stays and the segment is denied.
export function dataResidue(seg, words, name, opts) {
  const keep = (drop) => words.filter((_, i) => !drop.has(i)).map((w) => w.value).join(' ')
  // The kanban write tool (security surface only): its --title is card text, and
  // the tool writes kanban_cards / kanban_comments, never a security table. Run
  // as `python3 <path>/scripts/kartya-es-ertesites.py ...`, no interpreter option
  // before the script, no expansion in any word.
  if (opts?.surface === 'security' && /^python[0-9.]*$/.test(name) && KANBAN_TOOL_RX.test(words[1]?.value ?? '')
    && !words.some((w) => w.dollar)) {
    const drop = new Set()
    for (let j = 2; j < words.length; j++) {
      const v = words[j].value
      if (v === '--title') { drop.add(j + 1); j++; continue }
      if (v.startsWith('--title=')) drop.add(j)
    }
    return [keep(drop), ...seg.bodies].join('\n')
  }
  if (name === 'curl') {
    const p = parseCurl(words)
    if (!p || p.kinds.has('config')) return seg.text
    return [keep(p.dataIdx), ...(p.stdinData ? [] : seg.bodies)].join('\n')
  }
  if (name === 'git') {
    let i = 1
    while (i < words.length && words[i].value.startsWith('-')) {
      if (['-C', '-c', '--git-dir', '--work-tree', '--namespace'].includes(words[i].value)) i++
      i++
    }
    if (!['commit', 'tag', 'stash'].includes(words[i]?.value)) return seg.text
    const drop = new Set()
    let stdinMsg = false
    for (let j = i + 1; j < words.length; j++) {
      const v = words[j].value
      if (v === '--message' || /^-[a-zA-Z]*m$/.test(v)) { drop.add(j + 1); j++; continue }
      if (/^-m./.test(v) || v.startsWith('--message=')) { drop.add(j); continue }
      if ((v === '-F' || v === '--file') && words[j + 1]?.value === '-') { stdinMsg = true; j++; continue }
      if (v === '-F-' || v === '--file=-') stdinMsg = true
    }
    return [keep(drop), ...(stdinMsg ? [] : seg.bodies)].join('\n')
  }
  if (name === 'gh' || name === 'glab') {
    // `gh api` sends a request of the caller's choosing: never message data
    if (words.slice(1).some((w) => w.value === 'api')) return seg.text
    const drop = new Set()
    let stdinMsg = false
    for (let j = 1; j < words.length; j++) {
      const v = words[j].value
      const eq = v.indexOf('=')
      const flag = v.startsWith('--') && eq > 0 ? v.slice(0, eq) : v
      if (GH_PROSE_FLAGS.has(flag)) {
        if (flag !== v) drop.add(j) // --body=TEXT
        else { drop.add(j + 1); j++ }
        continue
      }
      if (GH_PROSE_FILE_FLAGS.has(flag)) {
        const val = flag !== v ? v.slice(eq + 1) : words[j + 1]?.value
        if (val === '-') stdinMsg = true
        if (flag === v) j++
      }
    }
    return [keep(drop), ...(stdinMsg ? [] : seg.bodies)].join('\n')
  }
  const helperAt = (name === 'bash' || name === 'sh') ? 1 : 0
  if (words[helperAt] && AGENT_MSG_RX.test(words[helperAt].value) && !words.some((w) => w.dollar)) {
    // <from> <to> <content | -> ; stdin content comes from a heredoc or a pipe
    const contentIdx = helperAt + 3
    const drop = new Set([contentIdx])
    const stdinMsg = words[contentIdx]?.value === '-'
    return [keep(drop), ...(stdinMsg ? [] : seg.bodies)].join('\n')
  }
  return seg.text
}

// The registry tool's read-only use: `node|tsx <path>/schedule-registry-cli.(js|ts)
// status|verify ...` or `npx [--no-install|-y] tsx <path> status|verify ...`.
// No runner option before the script (`node --import X`, `-e`), no expansion
// in any word. register / unregister / no subcommand / anything else: denied.
const SCHEDULE_CLI_SCRIPT_RX = /(?:^|\/)schedule-registry-cli\.(?:[cm]?js|[cm]?ts)$/
const SCHEDULE_CLI_READ_SUBCOMMANDS = new Set(['status', 'verify'])
function isRegistryCliRead(words, name) {
  let i = 1
  if (name === 'npx') {
    while (['--no-install', '--yes', '-y'].includes(words[i]?.value)) i++
    if (words[i]?.value !== 'tsx') return false
    i++
  } else if (name !== 'node' && name !== 'tsx') return false
  const script = words[i]
  if (!script || script.dollar || script.star || !SCHEDULE_CLI_SCRIPT_RX.test(script.value)) return false
  if (!SCHEDULE_CLI_READ_SUBCOMMANDS.has(words[i + 1]?.value)) return false
  return words.every((w) => !w.dollar && !w.star)
}
// A developer sub-agent may stage, diff or log the tool's SOURCE: git index and
// history commands that never execute it, without -c (an alias or a pager is a
// command) and without an external diff driver.
const GIT_SOURCE_SUBCOMMANDS = new Set(['add', 'diff', 'log', 'show', 'status', 'blame', 'ls-files', 'grep', 'restore'])
function isGitSourceCommand(words, name) {
  if (name !== 'git') return false
  if (words.some((w) => w.dollar || /^(?:-c|--exec-path(?:=.*)?|--ext-diff|--textconv|-p|--paginate)$/.test(w.value))) return false
  return GIT_SOURCE_SUBCOMMANDS.has(words[1]?.value)
}

// The database file: a FILE-level write. Reads by any program pass; an SQL
// write on a schedule table is caught separately (SCHEDULE_SQL_WRITE_RX), and
// an SQL write through a script file is a stated limit.
// DBGATEEXTRACT1209 (card ff8723f2 A2b, upstream 52707779): ditto copies like cp; jar, pax, ar, xar and unar extract a
// named member like tar and unzip
const DB_FILE_WRITERS = new Set(['cp', 'mv', 'tee', 'dd', 'rm', 'ln', 'truncate', 'install', 'rsync', 'shred', 'unlink', 'touch', 'scp', 'tar', 'unzip', 'patch',
  'ditto', 'jar', 'pax', 'ar', 'xar', 'unar'])
const SQLITE_FILE_DOT_RX = /(?:^|[\s'"])\.(?:read|restore|import|load|shell|system|clone|backup|save)\b|(?:^|\s)-init\b/
// DLGATEHOLES1223: the option that names the file a reader writes, by program. A short one may follow flags without a value
// and carry its file attached; sort, base64 and wget also take a shortened long one, git and curl do not (all but wget measured).
const DB_OUTPUT_OPTS = {
  git: /^(?:--output(?:=|$)|-o)/, // -o is git archive's
  'git reader': /^--output(?:=|$)/, // grep and ls-files: their -o names no file
  base64: /^(?:-[dDh]*o|--o(?:u(?:t(?:p(?:ut?)?)?)?)?(?:=|$))/,
  sort: /^(?:-[bcCdfghimMnrRsuVz]*o|--o(?:u(?:t(?:p(?:ut?)?)?)?)?(?:=|$))/,
  curl: /^(?:-[#0-9BGIJLNORSafgijklnpqsv]*[oDc]|--(?:output|dump-header|cookie-jar|trace|trace-ascii|stderr|etag-save|libcurl|hsts|alt-svc)$)/,
  wget: /^(?:-[cdEFHKLNmnpqrSvx]*[Ooa]|--(?:output-[df]|app|save-c|rejected-l)[a-z-]*(?:=|$))/,
}
// curl -O, and a wget without -O, name the file after the last part of the URL
const CURL_REMOTE_NAME_RX = /^(?:-[#0-9BGIJLNRSafgijklnpqsv]*O|--remote-name(?:-all)?$)/
const WGET_DOCUMENT_RX = /^(?:-[cdEFHKLNmnpqrSvx]*O|--output-d)/
function outputsToDb(words, name, isDb) {
  const vals = words.slice(1).map((w) => w.value)
  // uniq [option ...] [input [output]]
  const ended = vals.indexOf('--')
  if (name === 'uniq') return isDb(vals.filter((v, i) => (ended >= 0 && i > ended) || !/^-./.test(v) && !/^(?:-[A-Za-z]*[fsw]|--(?:s|ch)[a-z-]*)$/.test(vals[i - 1] ?? ''))[1] ?? '')
  if (name === 'curl' ? vals.some((v) => CURL_REMOTE_NAME_RX.test(v)) : name === 'wget' && !vals.some((v) => WGET_DOCUMENT_RX.test(v))) {
    if (vals.some((v) => /^[^-\s]\S*$/.test(v) && isDb(v.replace(/[?#].*$/, '').split('/').pop()))) return true
  }
  // the subcommand is the first word after git's own options; one that is not spelled out may be archive
  let sub = 0
  while (vals[sub]?.startsWith('-')) sub += /^(?:-[Cc]|--(?:git-dir|work-tree|namespace|config-env|attr-source|shallow-file))$/.test(vals[sub]) ? 2 : 1
  const key = name === 'git' && ['grep', 'ls-files'].includes(vals[sub]) ? 'git reader' : name
  const rx = Object.hasOwn(DB_OUTPUT_OPTS, key) ? DB_OUTPUT_OPTS[key] : null
  return !!rx && vals.some((v, i) => {
    const m = rx.exec(v)
    return !!m && isDb(v.slice(m[0].length) || (vals[i + 1] ?? ''))
  })
}
// find deletes what it finds, and these name a file it writes
const FIND_OUT_RX = /^-f(?:print[0f]?|ls)$/
function dbSegmentWrites(words, name, text, isDb) {
  if (DB_FILE_WRITERS.has(name)) return true
  if ((name === 'find' || name === 'gfind') && words.some((w, i) => w.value === '-delete' || (FIND_OUT_RX.test(w.value) && isDb(words[i + 1]?.value ?? '')))) return true
  if (outputsToDb(words, name, isDb)) return true
  if (name === 'sed' && words.some((w) => /^-[a-zA-Z]*i/.test(w.value) || w.value.startsWith('--in-place'))) return true
  if ((name === 'perl' || name === 'ruby') && words.some((w) => /^-[a-zA-Z]*i/.test(w.value))) return true
  if (/^sqlite3?$/.test(name) && SQLITE_FILE_DOT_RX.test(text)) return true
  return name === '' // an untrusted command path (./x, $X/x) naming the database
}

// Shell grammar around a command that this check steps over: a loop/branch
// keyword in front of it, or a keyword standing alone.
const CONTROL_PREFIX_RX = /^(?:(?:do|then|else|elif|if|while|until|!|\{)\s+)+/
const CONTROL_ALONE_RX = /^(?:done|fi|esac|\}|else|then|do)$/
const ASSIGN_RX = /^([A-Za-z_]\w*)=/
const DECLARE_WORDS = new Set(['export', 'local', 'declare', 'readonly', 'typeset'])

// The names an assignment-only segment (`D=~/.claude/scheduled-tasks/x`,
// `export U=...`) assigns, or null when the segment does anything else.
function assignedNames(words) {
  const rest = DECLARE_WORDS.has(words[0]?.value) ? words.slice(1).filter((w) => !/^-\w+$/.test(w.value)) : words
  if (!rest.length || !rest.every((w) => ASSIGN_RX.test(w.value))) return null
  return rest.map((w) => ASSIGN_RX.exec(w.value)[1])
}

// The names a command gives a value beside what it does: `printf -v n ...`, and `${n:=...}` in any of its words, with
// zsh's flags too (DLGATEHOLES1223). null: a name the shell computes. All of it is read in a lookahead, so that one
// expansion never hides the next. The body of a quoted heredoc is text the shell expands nothing in.
const SET_IN_EXPANSION_RX = /\$\{(?=(!|\([^]{0,80}?\))?[=~^#+]*([A-Za-z_]\w*)(?:\[[^]{0,80}?\])?:{0,2}=)/g
// flags or an index that go on past what is read there: a name nobody read, so a computed one
const LONG_EXPANSION_RX = /\$\{(?:\([^)]{81}|(?:\([^)]{0,80}\))?[=~^#+]*[A-Za-z_]\w*\[[^\]]{81})/
const NAME_WORD_RX = /^([A-Za-z_]\w*)(?:\[|$)/
// The names the shell fills by itself: read and mapfile with no name given, an option's value, a pattern's match
const FILLED_BY = new Map([['read', ['REPLY', 'reply']], ['mapfile', ['MAPFILE']], ['readarray', ['MAPFILE']], ['getopts', ['OPTARG']],
  ['=~', ['BASH_REMATCH', 'MATCH', 'match']]])
export function namesSetInPassing(words, own, bodies = []) {
  const text = /<<(?:-|(?!-))\s*[^\s'"\\<]/.test(own) ? [own, ...bodies].join('\n') : own
  const set = [...text.matchAll(SET_IN_EXPANSION_RX)]
  if (LONG_EXPANSION_RX.test(text) || set.some((m) => /^!|P/.test(m[1] ?? ''))) return null
  const names = [...set.map((m) => m[2]), ...words.flatMap((w) => FILLED_BY.get(w.value) ?? [])]
  const isOption = (w) => !!w && (w.value.startsWith('-v') || w.dollar || w.dqDollar)
  let k = words.findIndex((w, i) => isOption(w) && /(?:^|\/)printf$/.test(words[i - 1]?.value ?? ''))
  while (k !== -1 && isOption(words[k])) { // the option may stand more than once: every name counts
    if (words[k].dollar) return null // it may be the option and the name too
    const option = words[k].value.startsWith('-v') // else a word in double quotes: the option or a format
    const glued = option && words[k].value !== '-v'
    const to = NAME_WORD_RX.exec(glued ? words[k].value.slice(2) : words[k + 1]?.value ?? '')
    if (to) names.push(to[1])
    else if (option) return null
    k += to && !glued ? 2 : 1
  }
  return names
}
// The names a `read` or `mapfile` at the end of a pipe fills, when a stage before it prints a path that `refs` finds in its
// text. A stage that passes its lines on (`sort`, `head`) is looked past, and one that closes a group or a loop stands for
// every command before it. In a fed loop (`| while read n`) only the stage just before it counts: the loop has a rule of
// its own (loopActsOnRead).
const PRINTS_WORDS_RX = /^(?:echo|printf|print)$/
const PRINTS_PATHS_RX = /^g?(?:ls|find|realpath|readlink|dirname)$/
const PASSES_LINES_RX = /^g?(?:cat|head|tail|sort|uniq|tee|grep|sed|tr)$/
export function namesReadFromPipe(segs, k, words, refs) {
  const isPipe = (j) => /^\|&?$/.test(segs[j]?.sep ?? '')
  const at = words.findIndex((w) => /^(?:read|mapfile|readarray)$/.test(w.value))
  if (at === -1 || !isPipe(k - 1)) return []
  const nameOf = (j) => {
    const opened = segs[j].own.replace(/^[({\s]+/, '')
    let own = opened.slice((CONTROL_PREFIX_RX.exec(opened)?.[0] ?? '').length)
    let before = shellWords(own)
    // The `)` of a group is taken off only while the text cannot be read with it: a quoted one is the command's own word.
    while (!before && own.trimEnd().endsWith(')')) {
      own = own.trimEnd().slice(0, -1)
      before = shellWords(own)
    }
    return before?.length ? commandName(before) : ''
  }
  const inLoop = /^\s*(?:while|until)\s/.test(segs[k].own)
  const prints = (j) => (PRINTS_WORDS_RX.test(nameOf(j)) || (!inLoop && PRINTS_PATHS_RX.test(nameOf(j)))) && refs(segs[j].own)
  let found = false
  for (let j = k - 1; j >= 0 && !found; j--) {
    if (!inLoop && /^(?:\}|done|fi|esac)(?!\w)|\)\s*$/.test(segs[j].own)) found = segs.slice(0, j + 1).some((_, i) => prints(i))
    else found = prints(j)
    if (inLoop || !PASSES_LINES_RX.test(nameOf(j)) || !isPipe(j - 1)) break
  }
  if (!found) return []
  // `read -an`: the array's name may stand in the option's own word
  return [...FILLED_BY.get(words[at].value), ...words.slice(at + 1).flatMap((w) => (NAME_WORD_RX.exec(w.value) ?? /^-[Eers]*a([A-Za-z_]\w*)$/.exec(w.value))?.[1] ?? [])]
}
// `$n`, `${n`, and zsh's flags before the name: `$~n`, `$=n`, `$^n`, `${~n}`, `${(e)n}`
export const usesName = (names, text) => [...names].some((n) => new RegExp(`\\$(?:\\{(?:\\([^()]*\\))?)?[~=^]*${n}(?!\\w)`).test(text))
// The text with the first opening that sets each name taken off: a name still used in it is used beside the expansion that
// sets it, and a second one that would set it gives the value the first one left
export const withoutNameSets = (text) => {
  const seen = new Set()
  return text.replace(SET_IN_EXPANSION_RX, (open, _flags, name) => (seen.has(name) ? open : (seen.add(name), '')))
}

// Words that name/shadow a command: a definition (`function`), a builtin that
// runs or redefines one (`alias`, `enable`, `builtin`, `command`, `exec`). When
// the command touches the surface, ANY of these in command position denies --
// they exist to make an allowed name (`ls`, `curl`) do something else.
const SHADOW_WORDS = new Set(['alias', 'enable', 'builtin', 'command', 'exec', 'function'])
// A function definition in command position: `name()` / `name ()` / `function name`.
const FUNCTION_DEF_RX = /^(?:function\s+[\w-]+|[\w-]+\s*\(\s*\))/

// The same invariants, applied to the WHOLE command with quoted text and
// heredoc bodies blanked, at every command position -- after `(`, `{`, `;`,
// `&`, `|`, a backtick or a newline, past `!`/keywords/env assignments -- so a
// definition opening a subshell or group (`(ls(){ cp ...; }; ls <store>)`) is
// seen too. A `name()` anywhere in unquoted shell text is a definition (or a
// syntax error), so that one needs no position at all.
const CMD_POS = String.raw`(?:^|[;&|(){}\n\x60])\s*(?:(?:!|do|then|else|elif|if|while|until|time)\s+|[A-Za-z_]\w*=\S*\s+)*(?:\S*/)?`
const ANY_FUNCTION_DEF_RX = /[\w.:-]+\s*\(\s*\)/
const SHADOW_ANYWHERE_RX = new RegExp(`${CMD_POS}(?:alias|enable|builtin|command|exec|function)(?=\\s|$)`)
// Builtins that assign a variable the taint tracking cannot see (their NAME is
// not a `NAME=value` word): printf -v, read, mapfile/readarray, getopts, and a
// nameref (declare/local/typeset -n). Once the command references the surface,
// any of them denies -- flat, instead of modelling each one's assignment.
const VAR_WRITER_RX = new RegExp(`${CMD_POS}(?:printf\\s+(?:-[^\\s]*\\s+)*-v\\b|read\\b|mapfile\\b|readarray\\b|getopts\\b|(?:declare|local|typeset)\\s+(?:-\\w+\\s+)*-\\w*n)`)
function wholeCommandShadows(command) {
  const masked = maskInertLiterals(joinShellLines(String(command ?? '')), [], true)
  if (masked == null) return true // unresolvable: fail closed
  return ANY_FUNCTION_DEF_RX.test(masked) || SHADOW_ANYWHERE_RX.test(masked) || VAR_WRITER_RX.test(masked)
}

// The definition/shadow half of wholeCommandShadows, without the variable writers.
function wholeCommandDefines(command) {
  const masked = maskInertLiterals(joinShellLines(String(command ?? '')), [], true)
  return masked == null || ANY_FUNCTION_DEF_RX.test(masked) || SHADOW_ANYWHERE_RX.test(masked)
}

// Card ff8723f2 A1 (upstream 0d59caf7 GATESHADOW1130, 7d95025b GATESHADOW1210): whether the command can make a reader
// name (`cat`, `grep`) run something else, so that a segment which names a protected file is no plain READ. A function
// definition, or one of these words in command position: alias / enable / function (shadow it), builtin / command (run
// one of those), eval / source / . / trap (run text the gate cannot see: `eval 'ali''as cat=cp'`, a DEBUG trap), hash
// (the command hash table maps a name to another binary), the zsh precommand and indirect words (noglob, nocorrect,
// repeat, autoload, fc, emulate, zmodload), case (the name is a pattern, and the words after its `)` run: `case x in x |
// cat )cp ...`), `mapfile -C` / `readarray -C` (the callback runs a command) and a brace word in command position
// (`{alias,} cat=cp`). The word is matched with quotes and backslashes removed, because bash unquotes a command name
// (`\alias cat=cp` and `'alias' cat=cp` run alias).
// shortcut: quoted prose with a separator before the word (`grep "x; alias" <file>`) denies too; also denied, by design:
// a compound read that runs one of the words first (`source .venv/bin/activate && cat <file>`); split the command.
// A `.` counts only with a path-like operand (`$`, `~`, `/`, `./`, `../`, `--`, or a plain name with a `.` or `/` in it),
// so a jq filter's `select(. == "x")` is no command. Known gap: `. name` with neither a `.` nor a `/` is not seen.
// Its own command-position prefix, NOT the shared CMD_POS: `time -p` / `time --` and zsh's `-` precommand keep the
// position here (GATESHADOW1210), while the other rules built on CMD_POS keep their reading.
const CMD_POS_SHADOW = String.raw`(?:^|[;&|(){}\n\x60])\s*(?:(?:!|-|do|then|else|elif|if|while|until|time(?:\s+-{1,2}\w*)*)\s+|[A-Za-z_]\w*=\S*\s+)*(?:\S*/)?`
const READER_SHADOW_RX = new RegExp(`${CMD_POS_SHADOW}(?:alias|enable|function|builtin|command|eval|source|trap|hash|noglob|nocorrect|repeat|autoload|fc|emulate|zmodload|\\.(?=\\s+(?:--|[$~]|\\.{0,2}/[\\w.-]|[\\w-]+[./]))|case|(?:mapfile|readarray)(?=\\s(?:[^;&|\\n]*\\s)?-\\w*C)|\\S*\\{[^\\s{}]*,[^\\s{}]*\\}\\S*)(?=\\s|$)`)
// A PATH write (`PATH=/x:$PATH cat`, `export PATH=...`, `PATH+=`, zsh `path[1]=`) makes a reader name find another
// binary. `$PATH`, `export PATH` without a value and `MANPATH=` are no write.
const PATH_WRITE_RX = /(?:^|[\s;&|(){}`])(?:PATH|path)(?:\+?=|\[)/
function readerShadowed(command) {
  const src = joinShellLines(String(command ?? ''))
  const bare = src.replace(/\$(?=['"])|["'\\]/g, '')
  // unresolved quoting: look for a definition in the whole unquoted text (over-matches) instead of denying every read
  const masked = maskInertLiterals(src, [], true) ?? bare
  // a quoted or braced expansion glued to the next word (`"$X"alias`, `${X}alias`) may be empty, so the word is the one
  // after it: read the expansion as a separator, as `bare` (quotes removed) would join it into one word
  const spliced = src.replace(/"\$(?:\{[^}]*\}|\w+)"|\$\{[^}]*\}/g, ';').replace(/\$(?=['"])|["'\\]/g, '')
  return ANY_FUNCTION_DEF_RX.test(masked) || PATH_WRITE_RX.test(masked) || READER_SHADOW_RX.test(bare) || READER_SHADOW_RX.test(spliced)
}

// Builtins that put a shell variable into the ENVIRONMENT of later commands:
// export, declare/typeset/local -x, and set -a / set -o allexport. A program
// reads its environment without spelling `$NAME` on the command line
// (`os.environ['U']`, `process.env.U`), so the taint tracking below cannot see
// that use. Once a variable carries a reference, any of these denies (flat).
const ENV_EXPORT_RX = new RegExp(`${CMD_POS}(?:export(?=\\s|$)|(?:declare|local|typeset)\\s+(?:-\\w+\\s+)*-\\w*x|set\\s+(?:-\\w*a|-o\\s+allexport))`)
function wholeCommandExports(command) {
  const masked = maskInertLiterals(joinShellLines(String(command ?? '')), [], true)
  return masked == null || ENV_EXPORT_RX.test(masked)
}

// The decision for one Bash command. true = deny.
//
// Once the command references the API or the store surface (raw or decoded),
// the check is FLAT and fail-closed -- it does NOT model shell state:
//   1. ANY cd/pushd/popd whose argument references the store denies the whole
//      command. A sub-agent has no reason to enter the schedule store, and this
//      removes the working-directory state machine (and its cd -/OLDPWD/failed-cd
//      bypasses) entirely. (A cd whose effect PERSISTS to a LATER Bash call, if
//      Claude Code keeps the cwd across calls, is outside a per-command gate;
//      rule 1 still denies the cd itself when it appears.)
//   2. ANY function/alias/shadow definition anywhere denies -- it can make an
//      allowed name write.
//   3. Forms (a)/(b)/(c) trust a command only by a bare name or an exact system
//      binary path (commandName), so `/tmp/cat` and `./curl` do not pass.
// The only cross-segment state left is a tainted VARIABLE (`F=<store path>;
// cat >> $F`): a value carrying a reference taints its name, and a later use of
// it counts as a reference. That only ADDS denials.
export function scheduleSurfaceDeny(command, gateOpts = {}) {
  const opts = { parentCtx: cdsIntoStoreParent(command), projectRoot: gateOpts.projectRoot, selfAgent: gateOpts.selfAgent, surface: gateOpts.surface }
  const whole = scheduleSurfaceRefs(command, opts)
  const wholeStrong = strongRef(whole)
  if (!wholeStrong && !whole.db) return false
  const segs = shellSegments(command, opts)
  if (!segs) return true // unresolvable quoting around a reference: fail closed

  const tainted = new Set()
  const dbTainted = new Set()
  // Once a schedule reference is present, a token-file mention other than an
  // accepted `$(cat <token file>)` (already replaced by the nonce) is one too:
  // `echo ... > <root>/store/.dashboard-token; curl -q ... $(cat <it>)` would
  // otherwise rewrite the file between the gate's content check and curl.
  const tokenMention = (text) => wholeStrong && scheduleSurfaceVariants(text).some((v) => /dashboard[-_.]?token/i.test(v))
  const refsIn = (text) => strongRef(scheduleSurfaceRefs(text, opts)) || usesName(tainted, text) || tokenMention(text)
  const dbRefsIn = (text) => scheduleSurfaceRefs(text, opts).db || usesName(dbTainted, text)
  // A redirect target may not reference the store or the database (a tainted
  // var or the path).
  const redirectsOk = (words) => words.redirects.every((t) => t.value === '/dev/null' || (!refsIn(t.value) && !dbRefsIn(t.value)))

  // Flat invariant 2 (and the variable writers), over the whole command at every
  // command position -- a subshell/group opener is not a segment start. A
  // command that names only the database file gets the definition/shadow part:
  // a reader that pipes into `while read` must keep working.
  if (wholeStrong ? wholeCommandShadows(command) : wholeCommandDefines(command)) return true

  // Flat invariants 1 & 2, scanned across EVERY segment (a shadow/def or a cd
  // segment need carry no reference of its own).
  for (const seg of segs) {
    const own = seg.own.slice((CONTROL_PREFIX_RX.exec(seg.own)?.[0] ?? '').length).trimStart()
    if (FUNCTION_DEF_RX.test(own)) return true // rule 2: `name() {`
    const first = /^([\w./-]+)/.exec(own)?.[1] ?? ''
    const base = first.slice(first.lastIndexOf('/') + 1)
    if (SHADOW_WORDS.has(base)) return true // rule 2: alias/enable/builtin/command/exec/function
    if ((base === 'cd' || base === 'pushd' || base === 'popd') && refsIn(seg.text)) return true // rule 1
  }

  let carried = false
  for (let k = 0; k < segs.length; k++) {
    const seg = segs[k]
    const own = seg.own.slice((CONTROL_PREFIX_RX.exec(seg.own)?.[0] ?? '').length)
    if (CONTROL_ALONE_RX.test(own.trim()) && !seg.bodies.length) continue
    const view = { ...seg, own, text: [own, ...seg.bodies].join('\n') }
    const strong = refsIn(view.text)
    const db = !strong && dbRefsIn(view.text)
    const words = shellWords(own)
    if (words) for (const [set, refs] of [[tainted, refsIn], [dbTainted, dbRefsIn]]) namesReadFromPipe(segs, k, words, refs).forEach((n) => set.add(n))
    if (!strong && !db) continue // no reference in this segment -> not this segment's problem
    carried = true
    if (!words) return true
    // Only redirections / a bare heredoc, no command word: not a known form, and
    // a bare `> file` truncates. (Guards words[0] too: a throw here exits 1,
    // which PreToolUse does not block.)
    if (!words.length) return true
    // before the redirects are judged: the shell expands every word, and may assign, before it opens the file they name
    const set = namesSetInPassing(words, own, seg.bodies)
    if (!set) return true
    const names = assignedNames(words)
    for (const n of [...set, ...(names ?? [])]) (strong ? tainted : dbTainted).add(n)
    if (!redirectsOk(words)) return true
    if (names) continue // an assignment writes nothing
    if (words[0].value === 'for' && /^[A-Za-z_]\w*$/.test(words[1]?.value ?? '')) { (strong ? tainted : dbTainted).add(words[1].value); continue }
    if (refsIn(words.at(-1).value) || dbRefsIn(words.at(-1).value)) (strong ? tainted : dbTainted).add('_') // `$_`: the last word of the command before
    const name = commandName(words) // '' for an untrusted path -> matches no form -> deny
    if (db) {
      // `read n`, `mapfile n`, `set -A n`, `typeset n[1]=...`: any bare word may be a name that gets the path. One the
      // shell computes cannot be followed.
      for (const w of words) { const n = /^([A-Za-z_]\w*)(?:\[|\+?=|$)/.exec(w.value)?.[1]; if (n) dbTainted.add(n) }
      if (DECLARE_WORDS.has(name) && words.some((w) => /^[^=]*[$`][^=]*=/.test(w.value))) return true
      if (words.some((w) => /^(?:read|mapfile|readarray)$/.test(w.value)) && words.some((w) => /^[$`]/.test(w.value) && !dbRefsIn(w.value))) return true
      // behindWrapper: the words of the command a wrapper or an assignment stands before (`timeout 5 cp ...`), or null, and
      // the files the wrapper itself writes (`time -o`), once per way to read the wrapper's options; texts: what it may hand
      // to a shell (`watch 'ls; cp a b'`), judged as a command of its own
      if (dbSegmentWrites(words, name, view.text, dbRefsIn)) return true
      const lead = seg.own.slice(0, seg.own.length - own.length) // cut off above; a `!` in it changes how `time` is read
      for (const { command: behind, outs, texts } of gateOpts.behindWrapper?.(lead.includes('!') ? [{ value: '!' }, ...words] : words) ?? []) {
        if (outs.some(dbRefsIn) || texts.some((t) => scheduleSurfaceDeny(t, gateOpts))) return true
        if (behind && dbSegmentWrites(behind, commandName(behind), view.text, dbRefsIn)) return true
      }
      continue
    }
    // A reference that sits in a heredoc body, with the command's output going
    // to a file: `cat <<'X' > /tmp/s.sh ... X; bash /tmp/s.sh`. The file is a
    // script the next segment can run, so no redirect but /dev/null is
    // accepted there -- whatever the consumer (message carriers included).
    // The security surface (db-write-gate) asks the narrower question, for the main agent writes its message and
    // comment files this way: the file is a script only when the same command then runs or feeds it (laterRuns).
    const fileTargets = words.redirects.map((t) => t.value).filter((v) => v !== '/dev/null')
    const scriptFile = opts.surface !== 'security' || laterRuns(segs, k, fileTargets)
    if (seg.bodies.length && refsIn(seg.bodies.join('\n')) && fileTargets.length && scriptFile) return true
    const residue = dataResidue(view, words, name, opts)
    // The security surface reads the same of any output: SQL text written to a
    // file (`printf 'UPDATE approvals ..' > s.sql; sqlite3 db < s.sql`) is a
    // statement file the next segment runs, whichever command wrote it.
    if (opts.surface === 'security' && fileTargets.length && scriptFile && refsIn(residue)) return true
    if (!refsIn(residue)) continue // (c) only message data mentions it
    if (name === 'curl' && isPlainCurlGet(words)) continue // (a)
    if (isReadOnlyFsCommand(words, name) && pipesOnlyIntoSinks(segs, k, redirectsOk)) continue // (b)
    // the registry tool's read-only subcommands, and git on its source
    const r = scheduleSurfaceRefs(view.text, opts)
    const cliOnly = r.cli && !r.api && !r.dir && !r.sql && !usesName(tainted, view.text) && !tokenMention(view.text)
    if (cliOnly && (isRegistryCliRead(words, name) || isGitSourceCommand(words, name)) && pipesOnlyIntoSinks(segs, k, redirectsOk)) continue
    return true
  }
  // A variable that carries a reference must not reach a program's environment (`_` never does: it is the program's own path there).
  if ([...tainted].some((n) => n !== '_') && wholeCommandExports(command)) return true
  // The whole command references the surface but no single segment does: the
  // reference only exists across a boundary this parser drew. Fail closed.
  return !carried
}

// Native file tools: a path through a *scheduled-tasks directory (same scope
// as SCHEDULE_DIR_REF_RX, see there).
const SCHEDULE_DIR_PATH_RX = /scheduled-tasks([/\\]|$)/i

// The base denies every path through a task dir. The one exception is a REPO COPY (isRepoCopyPath below):
// a task dir of the STORE is the store. The runner's store and the linked config
// dirs sit below a store parent (~/.claude, ~/.claude-config, <agent>/.claude-config,
// ~/.channels-config); this install's own scheduled-tasks/ and seed-scheduled-tasks/ are
// copied into the store at start. A fleet's config repo keeps a DIFFERENT copy of task
// prompts (<repo>/common/scheduled-tasks/...), edited in a git worktree and deployed only
// through review: a native Edit/Write of such a copy is not a self-schedule. The path is
// judged in its canonical form: `..` resolved and the deepest existing ancestor resolved
// through symlinks (realDeep, a dangling link is followed), so a copy-looking path that
// links onto the store is the store. Three spellings are judged and any one denies: the kernel's
// view, the same after the lexical `..` folding, and the lexical spelling itself (a store behind a
// symlinked ~/.claude is still named .claude). The decision is made when the hook runs: a symlink
// swapped in later is not seen. The Bash branch is unchanged (git can run a pager or a helper).
const STORE_PARENT_SEGMENTS = new Set(['.claude', '.claude-config', '.channels-config'])
function isStoreTaskPath(canonical, root = PROJECT_ROOT) {
  const segs = canonical.split(/[\\/]+/).map((s) => s.toLowerCase())
  // a store parent segment followed by a task dir segment, wherever the pair sits in the path
  const firstParent = segs.findIndex((s) => STORE_PARENT_SEGMENTS.has(s))
  const lastTaskDir = segs.map((s) => s.endsWith('scheduled-tasks')).lastIndexOf(true)
  if (firstParent >= 0 && lastTaskDir > firstParent) return true
  // the store parents of this home, resolved when the hook runs: a task dir under the TARGET of a symlinked
  // ~/.claude (dotfiles/cc/<task dir>) is the store although no segment of that path says so
  const lower = canonical.toLowerCase()
  for (const name of STORE_PARENT_SEGMENTS) {
    const real = realDeep(join(homedir(), name)).toLowerCase()
    if (lower.startsWith(real + sep) && SCHEDULE_DIR_PATH_RX.test(lower.slice(real.length))) return true
  }
  // ...and the same for the store parents of every agent of this install (<install>/agents/<name>/.claude-config
  // linked to a target of another name): the target path is the store as well. An agents/ dir that cannot be
  // listed for any reason but "missing" denies, like the HOME loop never lets a task dir under a store pass.
  let agentNames
  try { agentNames = readdirSync(join(root, 'agents')) } catch (e) {
    if (!e || e.code !== 'ENOENT') return true
    agentNames = []
  }
  for (const agent of agentNames) {
    for (const name of STORE_PARENT_SEGMENTS) {
      const real = realDeep(join(root, 'agents', agent, name)).toLowerCase()
      if (lower.startsWith(real + sep) && SCHEDULE_DIR_PATH_RX.test(lower.slice(real.length))) return true
    }
  }
  // the install root's own task dirs, without regard to letter case (the name rule above is case-insensitive)
  for (const d of ['scheduled-tasks', 'seed-scheduled-tasks']) {
    const dir = realDeep(join(root, d)).toLowerCase()
    if (lower === dir || lower.startsWith(dir + sep)) return true
  }
  return false
}
// The ONLY allowing branch (the base denied EVERY task dir path, so a path
// the store rules do not name must not pass by default): a repo copy. R is the nearest ancestor of the
// canonical path that holds a `.git` (a directory, or a FILE for a git worktree; the file system is
// looked at, no git process runs in a hook), and the path below R is exactly common/scheduled-tasks/...
// (letter case ignored) with no store parent segment (.claude, .claude-config, .channels-config) in it.
// HOME itself may be R. Anything else denies.
function isRepoCopyPath(canonical) {
  let cur = canonical
  for (;;) {
    const up = dirname(cur)
    if (up === cur) return false
    cur = up
    try { lstatSync(join(cur, '.git')); break } catch { /* no .git here: walk up */ }
  }
  const segs = relative(cur, canonical).split(/[\\/]+/).map((x) => x.toLowerCase())
  if (segs.length < 3 || segs[0] !== 'common' || segs[1] !== 'scheduled-tasks') return false
  return !segs.some((x) => STORE_PARENT_SEGMENTS.has(x))
}
function scheduleDirPathDenied(fp, cwd, root = PROJECT_ROOT) {
  if (!SCHEDULE_DIR_PATH_RX.test(fp)) return false
  // an absolute spelling that keeps every `..` as written (a symlink before a `..` is followed by the kernel,
  // not folded away), a leading ~/ expanded and a relative path taken from the hook's cwd
  // card ff8723f2 D1 (review B5): `~<own name>/` is the home dir as `~/` is
  // (expandHome would fold the `..`, so the home part is spliced by hand)
  const abs = isHomeWord(fp) && fp.includes('/') ? homedir() + sep + fp.slice(fp.indexOf('/') + 1) : isAbsolute(fp) ? fp : (cwd || process.cwd()) + sep + fp
  // three spellings, any one denies: the kernel's view (symlinks followed), the same after the lexical
  // `..` folding, and the lexical spelling itself (the store behind a symlinked ~/.claude is still named .claude)
  const forms = [realDeep(abs), realDeep(resolve(abs)), resolve(abs)]
  if (forms.some((c) => isStoreTaskPath(c, root))) return true
  // not the store: a task dir path still denies unless it is a repo copy in EVERY spelling (the store rules above
  // deny on any one, so the one allowing branch must hold on all of them: a `..` that folds onto an unnamed
  // store is no copy even when the kernel's view is one)
  return !forms.every((c) => isRepoCopyPath(c))
}

// A scheduler command word the shell builds from quotes or a backslash ('crontab' -r, cr''ontab, c\rontab)
// reads as the same command, but the OS-scheduler rule matches the MASKED text (quoted = data) and a
// quoted or escaped name passed. The command word of each code segment is judged in its dequoted form
// too; a plain $VAR / "$VAR" / ${VAR} command word is resolved when the SAME command assigned it a
// literal in an earlier assignment-only segment (X=crontab; $X -r). Arguments, quoted messages and
// heredoc bodies are not command words and stay data. PARTIAL by design: a name glued from several
// variables or copied through another variable is not resolved (accepted limit).
// Only a name that matches BECAUSE of the dequoting or the resolution is judged here: when the plain spelling
// of the segment already matches the rule, the rule above decided it (its read-listing exemption included).
// So a dequoted name has no read exemption: crontab -l written as cr""ontab -l is denied as well.
// A resolved name is carried into the shell code a segment hands to another shell (eval, sh -c, $(...)),
// through opts.vars: every literal value this command ever gave a name (an assignment behind && / || / if may or may
// not have run, so each literal stays a candidate), plus the NAME=literal prefixes a child inherits.
const LITERAL_VALUE = '[^$`(){}<>;&|*[\\\\\\s]*'
const LITERAL_ASSIGNMENT_RX = new RegExp(`^([A-Za-z_][A-Za-z0-9_]*)=(${LITERAL_VALUE})$`)
const ANSI_ASSIGNMENT_RX = /^([A-Za-z_][A-Za-z0-9_]*)=\$'([A-Za-z0-9_./-]*)'$/
const ANY_ASSIGNMENT_RX = /^([A-Za-z_][A-Za-z0-9_]*)\+?=/
const VARIABLE_WORD_RX = /^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})$/
const DEFAULT_WORD_RX = new RegExp(`^\\$\\{([A-Za-z_][A-Za-z0-9_]*)(:?)[-=](${LITERAL_VALUE})\\}$`)
const MAX_WORD_COMBINATIONS = 256
const DECLARATION_BUILTINS = new Set(['export', 'declare', 'readonly', 'local', 'typeset'])
const literalAssignment = (w) => {
  const m = w.ansi ? ANSI_ASSIGNMENT_RX.exec(w.value) : LITERAL_ASSIGNMENT_RX.exec(w.value)
  return m ? [m[1], m[2]] : null
}
// `text` with the code of every backtick or $( ) substitution blanked: that code is decided on its own (the bodies
// of the caller), so a scheduler name inside it must not stand for the command word of the segment.
function blankSubstitutions(text) {
  let out = ''
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\\') { out += text.slice(i, i + 2); i++; continue }
    if (text[i] === '`') {
      const e = text.indexOf('`', i + 1)
      const end = e === -1 ? text.length - 1 : e
      out += ' '.repeat(end - i + 1)
      i = end
      continue
    }
    if (text[i] === '$' && text[i + 1] === '(') {
      let depth = 0
      let j = i + 1
      for (; j < text.length; j++) {
        if (text[j] === '(') depth++
        else if (text[j] === ')' && --depth === 0) break
      }
      const end = j >= text.length ? text.length - 1 : j
      out += ' '.repeat(end - i + 1)
      i = end
      continue
    }
    out += text[i]
  }
  return out
}
// The command without its heredocs: each operator (with the file descriptor in front of it, 0<<EOF) and each body with
// its terminator are cut out, using the ranges the mask resolved. The mask copies the rest of an operator line as
// written, so a `;` inside a quoted redirect target (`cmd <<EOF 2>"a;b"`) cut the segment into two halves that do not
// parse, and the dequoted check skipped both; without the operator the quoting is plain again and the segment splits
// the way the shell reads it. Quoting the mask cannot resolve (null) leaves the command as it is. The mask resolves
// one heredoc per line, so the cut repeats until nothing is left to cut (a second operator on the same line).
function withoutHeredocs(command) {
  let cur = String(command ?? '')
  for (let round = 0; round < 4; round++) {
    const next = cutHeredocsOnce(cur)
    if (next === cur) break
    cur = next
  }
  return cur
}
function cutHeredocsOnce(command) {
  const src = joinShellLines(String(command ?? '')) // the shared join: the mask below reads this very text
  const heredocs = []
  if (maskInertLiterals(src, heredocs) == null || heredocs.length === 0) return command
  const cuts = []
  for (const h of heredocs) {
    const op = /^<<-?\s*(?:'[^']*'|"[^"]*"|[A-Za-z_]\w*)/.exec(src.slice(h.opStart))
    if (!op) return command
    const fd = /(?:^|[\s;&|(])(\d+|\{[A-Za-z_]\w*\})$/.exec(src.slice(0, h.opStart))
    cuts.push([fd ? h.opStart - fd[1].length : h.opStart, h.opStart + op[0].length, ' '])
    cuts.push([h.bodyStart, h.end, ''])
  }
  cuts.sort((x, y) => x[0] - y[0])
  let out = ''
  let at = 0
  for (const [from, to, fill] of cuts) {
    if (from < at) return command // overlapping ranges: not understood
    out += src.slice(at, from) + fill
    at = to
  }
  return out + src.slice(at)
}
// One code segment the way the OS-scheduler rule reads it: a heredoc operator dropped (the segment of the command as
// written still carries it, without its body), quoted = data and substitution code blanked (that code is decided on
// its own). A segment that reaches this point parsed into plain words, so its quoting resolves; if it does not
// anyway, '' gives no exemption and the dequoted word is judged.
function schedulerRuleView(own) {
  const masked = maskInertLiterals(own.replace(/<<-?\s*(?:'[^']*'|"[^"]*"|[A-Za-z_]\w*)/g, ' '))
  return masked == null ? '' : blankSubstitutions(masked)
}
// Both readings of the command are judged, the text as written and the text without its heredocs, and either one
// denies: the cut only ever ADDS what the first reading could not parse. The mask can read a `<<` that is no
// operator (in a comment, in $((1<<2)), in a here-string) as one, so the cut may also remove real code; the first
// reading still sees that code.
function dequotedSchedulerDeny(command, inherited) {
  const plainView = scanDequoted(command, inherited)
  const cut = withoutHeredocs(command)
  if (cut === command) return plainView
  const cutView = scanDequoted(cut, inherited)
  const vars = new Map()
  for (const [name, set] of [...plainView.vars, ...cutView.vars]) {
    if (!vars.has(name)) vars.set(name, new Set())
    for (const value of set) vars.get(name).add(value)
  }
  return { deny: plainView.deny || cutView.deny, vars }
}
function scanDequoted(command, inherited) {
  const addTo = (map, name, value) => {
    if (!map.has(name)) map.set(name, new Set())
    map.get(name).add(value)
  }
  const vars = new Map() // name -> the set of literal values it was ever given
  for (const [name, v] of inherited ?? []) for (const value of typeof v === 'string' ? [v] : v) addTo(vars, name, value)
  const childEnv = new Map() // NAME=literal prefixes of a command: its child shell inherits them
  let deny = false
  for (const seg of codeSegments(command)) {
    const words = splitCodeWords(seg.own)
    if (words == null) continue
    let args = argWords(words)
    // for NAME in literal
    if (args.length === 4 && args[0].value === 'for' && args[2].value === 'in' && !args[3].ansi && new RegExp(`^${LITERAL_VALUE}$`).test(args[3].value)) {
      addTo(vars, args[1].value, args[3].value)
      continue
    }
    // export / declare / readonly / local / typeset [-options] NAME=literal: assignments that outlive the segment
    const declaration = args.length > 0 && DECLARATION_BUILTINS.has(args[0].value)
    if (declaration) {
      let k = 1
      while (args[k] && /^[-+]/.test(args[k].value)) k++
      args = args.slice(k)
    }
    if ((declaration || args.length > 0) && args.every((w) => ANY_ASSIGNMENT_RX.test(w.value))) {
      // an assignment-only segment: the shell keeps these values for the later segments
      for (const w of args) {
        const lit = literalAssignment(w)
        if (lit) addTo(vars, lit[0], lit[1])
      }
      continue
    }
    // every value a word can take: a name holds each literal it was ever given
    // null = an empty expansion: the shell drops it, the next word moves up
    const noEmpty = (v) => (v === '' ? null : v)
    const candidates = args.map((w) => {
      if (w.ansi) return [w.value]
      const ref = VARIABLE_WORD_RX.exec(w.value)
      const name = ref ? ref[1] ?? ref[2] : null
      if (name != null && vars.has(name)) return [...vars.get(name)].map(noEmpty)
      const dflt = DEFAULT_WORD_RX.exec(w.value) // ${NAME:-literal}, ${NAME-literal}, ${NAME:=literal}, ${NAME=literal}
      if (dflt) {
        const [, dname, colon, lit] = dflt
        if (!vars.has(dname)) return [noEmpty(lit)]
        // the :- and := forms also take the literal when the name is set but EMPTY; - and = only when it is unset
        return [...new Set([...vars.get(dname)].map((v) => (v === '' ? noEmpty(colon ? lit : '') : v)))]
      }
      return [w.value]
    })
    // only the words the scheduler rule reads (wrapper and assignment prefixes, the command word and what follows it)
    // are listed in every reading; a later argument keeps its first reading, so a long argument list of
    // many-valued names is not read as a scheduler. A word that can BE a prefix in some reading (empty, a wrapper,
    // an assignment) is not the command word.
    const prefixLike = (v) => v == null || CMD_WRAPPERS.has(v) || RESERVED_LEAD.has(v) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(v)
    const cmdAt = candidates.findIndex((options) => !options.some(prefixLike))
    if (cmdAt >= 0) for (let k = cmdAt + 6; k < candidates.length; k++) candidates[k] = [candidates[k][0]]
    // NAME=literal prefixes in front of the command word reach the child shell's environment
    for (let k = 0; k < args.length && ANY_ASSIGNMENT_RX.test(args[k].value); k++) {
      const lit = literalAssignment(args[k])
      if (lit) addTo(childEnv, lit[0], lit[1])
    }
    let combinations = [[]]
    for (const options of candidates) {
      combinations = combinations.flatMap((prefix) => options.map((v) => [...prefix, v]))
      // too many readings to list: read as a scheduler (fail-closed)
      if (combinations.length > MAX_WORD_COMBINATIONS) {
        deny = true
        combinations = []
        break
      }
    }
    // the plain-spelling test sees the text the way the rule above does (quoted = data), not the raw segment:
    // a quoted decoy such as 2>"/tmp/a;crontab" must not switch the dequoted check off
    const plain = schedulerRuleView(seg.own.trim())
    for (const reading of combinations) {
      const values = reading.filter((v) => v != null)
      // a reserved word in front of the command (then, do, {, !) is not the command word
      let lead = 0
      while (values.length - lead > 1 && RESERVED_LEAD.has(values[lead])) lead++
      // one flat word per argument: a separator or a space INSIDE a quoted argument cannot start a new command
      const joined = values.slice(lead).map((v) => v.replace(/[\s;&|(`]/g, '_')).join(' ')
      if (SCHEDULER_RX.test(joined) && !SCHEDULER_RX.test(plain)) deny = true
    }
  }
  const out = new Map()
  for (const [name, set] of [...vars, ...childEnv]) for (const value of set) addTo(out, name, value)
  return { deny, vars: out }
}

// Pure decision: does this tool call set up self-pace / self-injection?
// Any exception inside the decision is a DENY: a gate that throws must never
// be read as "nothing to block" (see also the hook entry below).
export function gateDecision(toolName, toolInput, opts = {}) {
  try {
    // The command as written first, then every second reading of it (GATEBSNEWLINE1212, altReadings), each with both case
    // readings (F21): a deny in any of them denies.
    return withPathMemo(() => bothReadings(toolName, toolInput, (input) => {
      const judge = (i) => bothCaseReadings(() => decide(toolName, i, opts), (r) => r.deny)
      const first = judge(input)
      if (first.deny || toolName !== 'Bash') return first
      for (const r of everyReading(input?.command)) {
        const alt = judge({ ...input, command: r })
        if (alt.deny) return alt
      }
      return first
    }))
  } catch (err) {
    return { deny: true, error: String(err?.stack ?? err) }
  }
}

// Small word splitter for the shell-code and tmux checks (shellWords/readWord
// stay as they are, other checks depend on them). Returns [{ value, ansi }] or
// null on an unterminated quote. $(...), backticks and ${...} stay plain text in
// the word: they are tracked only so a space inside one does not split the word.
// Unquoted ( and ) end a word and are dropped. Unquoted < and > end a word and
// start a redirection operator, emitted as its own word with redirect: true; the
// word after it is its target (target: true). A word with an unquoted bash brace
// expansion (`{a,b}`, `{1..3}`) gets brace: true.
function splitCodeWords(text) {
  const words = []
  let cur = null
  let i = 0
  let expectTarget = false
  let braceOpen = false
  let braceSep = false
  const add = (s, ansi) => {
    if (cur == null) {
      cur = { value: '', ansi: false }
      braceOpen = false
      braceSep = false
      if (expectTarget) {
        cur.target = true
        expectTarget = false
      }
    }
    cur.value += s
    if (ansi) cur.ansi = true
  }
  let depth = 0
  let tick = false
  while (i < text.length) {
    const c = text[i]
    if (depth === 0 && !tick && (c === ' ' || c === '\t')) {
      if (cur) words.push(cur)
      cur = null
      i++
    } else if (c === '#' && cur == null && depth === 0 && !tick) {
      // an unquoted # at a word start comments out the rest of the line, so an
      // apostrophe there (`# don't`) is not an unterminated quote
      const nl = text.indexOf('\n', i)
      i = nl < 0 ? text.length : nl
    } else if (c === "'") {
      const end = text.indexOf("'", i + 1)
      if (end < 0) return null
      add(text.slice(i + 1, end))
      i = end + 1
    } else if (c === '"') {
      let j = i + 1
      let s = ''
      for (;;) {
        if (j >= text.length) return null
        if (text[j] === '"') break
        if (text[j] === '\\' && '"\\$`'.includes(text[j + 1] ?? '')) j++
        s += text[j]
        j++
      }
      add(s)
      i = j + 1
    } else if (c === '$' && text[i + 1] === "'") {
      let j = i + 2
      for (;;) {
        if (j >= text.length) return null
        if (text[j] === '\\') j++
        else if (text[j] === "'") break
        j++
      }
      add(text.slice(i, j + 1), true)
      i = j + 1
    } else if (c === '\\') {
      if (i + 1 < text.length) add(text[i + 1])
      i += 2
    } else if (depth === 0 && !tick && (c === '(' || c === ')')) {
      if (cur) words.push(cur)
      cur = null
      i++
    } else if (depth === 0 && !tick && (c === '<' || c === '>')) {
      let prefix = ''
      if (cur && (cur.value === '' || /^\d+$/.test(cur.value) || cur.value === '&')) {
        prefix = cur.value
        cur = null
      } else if (cur) {
        words.push(cur)
        cur = null
      }
      let j = i
      while (j < text.length && '<>&|-'.includes(text[j])) j++
      words.push({ value: prefix + text.slice(i, j), ansi: false, redirect: true })
      expectTarget = !/[<>]&-$/.test(text.slice(i, j)) // `>&-` closes the descriptor: the next word is no target
      i = j
    } else {
      if (c === '`') tick = !tick
      else if (c === '$' && (text[i + 1] === '(' || text[i + 1] === '{')) {
        depth++
        add(c + text[i + 1])
        i += 2
        continue
      } else if (depth > 0 && (c === ')' || c === '}')) depth--
      add(c)
      if (depth === 0 && !tick) {
        if (c === '{') {
          braceOpen = true
          braceSep = false
        } else if (braceOpen && (c === ',' || (c === '.' && text[i + 1] === '.'))) braceSep = true
        else if (c === '}' && braceOpen && braceSep) cur.brace = true
      }
      i++
    }
  }
  if (cur) words.push(cur)
  return words
}

const SHELL_NAMES = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'fish', 'csh', 'tcsh', 'mksh', 'rbash', 'yash', 'posh'])
const baseName = (v) => v.slice(v.lastIndexOf('/') + 1)

// The words without redirection operators and their targets: the command's
// own arguments.
const argWords = (words) => words.filter((w) => !w.redirect && !w.target)

// tmux global options: flags (combinable) and options taking a value (attached
// or as the next word). Returns { next, codes } where next is the index of the
// tmux command word and codes the words given to -c.
function tmuxGlobalOptions(words, from) {
  const codes = []
  let i = from
  while (i < words.length) {
    const v = words[i].value
    if (!/^-[2CDlNuvVcfLST]/.test(v)) break
    let consumedNext = false
    for (let j = 1; j < v.length; j++) {
      if ('2CDlNuvV'.includes(v[j])) continue
      if (!'cfLST'.includes(v[j])) break
      const attached = v.slice(j + 1)
      let val = null
      if (attached) val = { value: attached, ansi: words[i].ansi }
      else if (words[i + 1]) {
        val = words[i + 1]
        consumedNext = true
      }
      if (v[j] === 'c' && val) codes.push(val)
      break
    }
    i += consumedNext ? 2 : 1
  }
  return { next: i, codes }
}

// How many following words a shell option word takes as its values: one per o/O letter in a
// short-option bundle (bash -oc pipefail 'code'), one for --rcfile/--init-file, else none.
function optionValueCount(v) {
  if (/^[-+][A-Za-z]+$/.test(v)) return (v.match(/[oO]/g) ?? []).length
  if (v === '--rcfile' || v === '--init-file') return 1
  return 0
}

// What one shell word in `words` (at index i) runs: { codes } the words given
// as code strings (-c; for fish also -C, --command, --init-command), and
// { stdin } when no code string is given, so the word may read its code from
// stdin (whatever its operand is).
function shellWordRuns(words, i) {
  const fish = baseName(words[i].value) === 'fish'
  const codes = []
  let cGiven = false
  let mainGiven = false
  let operand = false
  for (let j = i + 1; j < words.length; j++) {
    const v = words[j].value
    if (!/^[-+]/.test(v) || v === '--') {
      // fish: a -c/-C/--command/--init-command anywhere still runs code
      if (!fish) break
      operand = true
      continue
    }
    if (fish && /^-[^-]/.test(v) && /[cC]/.test(v.slice(1))) {
      const k = v.slice(1).search(/[cC]/) + 1
      const rest = v.slice(k + 1)
      if (v[k] === 'c' && !operand) mainGiven = true
      if (rest === '') {
        if (words[j + 1]) codes.push(words[j + 1])
        j++
      } else {
        codes.push({ value: rest, ansi: words[j].ansi })
      }
      continue
    }
    if (fish && (v === '--command' || v === '--init-command')) {
      if (v === '--command' && !operand) mainGiven = true
      if (words[j + 1]) codes.push(words[j + 1])
      j++
      continue
    }
    if (fish && (v.startsWith('--command=') || v.startsWith('--init-command='))) {
      if (v.startsWith('--command=') && !operand) mainGiven = true
      codes.push({ value: v.slice(v.indexOf('=') + 1), ansi: words[j].ansi })
      continue
    }
    if (/^-[A-Za-z]+$/.test(v) && v.includes('c')) cGiven = true
    j += optionValueCount(v)
  }
  if (!fish && cGiven) {
    // the code string is the first non-option word after the options
    let j = i + 1
    for (; j < words.length; j++) {
      const v = words[j].value
      if (!/^[-+]/.test(v)) break
      if (v === '--') { j++; break }
      j += optionValueCount(v)
    }
    if (words[j]) codes.push(words[j])
  }
  return { codes, stdin: fish ? !mainGiven : !cGiven }
}

// SELFPACEQUOTE1127 (card ff8723f2 A2b, upstream 52707779 + its base): the command line ssh runs on the remote host (and
// `ssh localhost` is this host): the words after the host, joined by spaces, as the remote shell gets them. Option
// letters from OpenSSH ssh(1); a letter in SSH_VALUE_OPTS takes a value, attached or as the next word. false: an option
// this parser does not know, so the host position is not certain (the caller fails closed).
const SSH_FLAG_OPTS = '46AaCfGgKkMNnqsTtVvXxYy'
const SSH_VALUE_OPTS = 'BbcDEeFIiJLlmOoPpQRSWw'
// The -o options whose value is a command line: ProxyCommand, LocalCommand and KnownHostsCommand run on THIS host,
// RemoteCommand on the remote one, and a Match exec runs its command here too. `Key=value` and `Key value`, any
// case. A config file (-F) is not read: its content is not in the command.
const SSH_OPTION_COMMAND_RX = /^\s*(?:proxycommand|localcommand|remotecommand|knownhostscommand)\s*(?:=\s*|\s+)([\s\S]*)$/i
const SSH_MATCH_EXEC_RX = /^\s*match\b[\s\S]*?\bexec\s*(?:=\s*|\s+)([\s\S]*)$/i
function sshOptionCommand(value, ansi) {
  const m = SSH_OPTION_COMMAND_RX.exec(value) ?? SSH_MATCH_EXEC_RX.exec(value)
  if (!m) return null
  const code = m[1].trim().replace(/^(["'])([\s\S]*)\1$/, '$2')
  return code ? { value: code, ansi } : null
}
// What ssh runs: { codes } the remote command (the words after the host, joined by spaces, as the remote shell gets
// them) and the command-valued -o options. Options may also stand after the host, before the command (OpenSSH
// parses them there too). false: an option this parser does not know, so the host position is not certain.
function sshRemoteCommand(words, i) {
  const codes = []
  let host = -1
  let j = i + 1
  for (; j < words.length; j++) {
    const v = words[j].value
    if (v === '--') {
      if (host >= 0) { j++; break }
      continue
    }
    if (!/^-./.test(v)) {
      if (host >= 0) break
      host = j
      continue
    }
    for (let k = 1; k < v.length; k++) {
      if (SSH_FLAG_OPTS.includes(v[k])) continue
      if (!SSH_VALUE_OPTS.includes(v[k])) return false
      const attached = k < v.length - 1
      const val = attached ? { value: v.slice(k + 1), ansi: words[j].ansi } : words[j + 1]
      if (!attached) j++ // the value is the next word
      if (v[k] === 'o' && val) {
        const c = sshOptionCommand(val.value, val.ansi)
        if (c) codes.push(c)
      }
      break
    }
  }
  const rest = host >= 0 ? words.slice(j) : []
  if (rest.length) codes.push({ value: rest.map((w) => w.value).join(' '), ansi: rest.some((w) => w.ansi) })
  return { codes }
}

// shellSegments cuts at an escaped `\;` (tmux's own command separator); glue
// such pieces back together so `tmux a \; send-keys` stays one segment.
function codeSegments(command) {
  const segs = shellSegments(command)
  if (segs == null) {
    const whole = String(command ?? '')
    const out = [{ own: whole, bodies: [] }]
    for (const piece of splitSegments(whole)) {
      const own = piece.trim()
      if (own) out.push({ own, bodies: [], naive: true })
    }
    return out
  }
  const out = []
  for (const seg of segs) {
    const prev = out[out.length - 1]
    if (prev && prev.sep === ';' && /(?:^|[^\\])(?:\\\\)*\\$/.test(prev.own)) {
      out[out.length - 1] = { ...seg, own: prev.own + '; ' + seg.own, bodies: [...prev.bodies, ...seg.bodies] }
    } else out.push(seg)
  }
  return out
}

// Every piece of shell code the command hands to another shell as
// { value, ansi }, plus `bad` when a segment holding a shell word, eval or tmux
// could not be split (unterminated quote) or hides such a word behind $'..' or a
// brace expansion.
const HIDDEN_NAMES = new Set([...SHELL_NAMES, 'eval', 'trap', 'tmux', 'systemctl'])
const CMD_WRAPPERS = new Set(['env', 'sudo', 'command', 'builtin', 'exec', 'nohup', 'nice', 'time', 'stdbuf', 'setsid', 'xargs'])
const RESERVED_LEAD = new Set(['!', '{', 'if', 'then', 'elif', 'else', 'do', 'while', 'until'])
// Index of the command word in a segment: the first word that is not a VAR=val
// assignment, a wrapper or a reserved leading word; -1 if there is none.
function commandWordIndex(args) {
  return args.findIndex((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w.value) && !CMD_WRAPPERS.has(w.value) && !RESERVED_LEAD.has(w.value))
}
const EVAL_QUOTING_COMMANDS = new Set(['echo', 'printf', 'grep', 'egrep', 'fgrep', 'rg', 'sed', 'awk', 'cat', 'jq', 'test', '[', 'man', 'which', 'type'])

// A command NAME that comes out of a substitution is invisible to this gate. The shell runs
// the OUTPUT of `$(echo crontab -r)` as the command, while the text only shows `echo`; a flat $(...)
// is even turned into an opaque marker before the segments are parsed, and the marker in command
// position denied nothing. Fail-closed: a word in COMMAND POSITION (the command itself, or what a
// wrapper such as env, exec, timeout, nice or xargs runs) that contains a substitution -- $(...),
// backticks or <(...), bare or inside "..." -- denies. So does a <(...) that `source`, `.` or a
// shell reads as code, without modelling the shell's own option grammar. An assignment (also an
// array literal), an argument, a quoted argument, data and a plain $VAR command word stay allowed
// ($VAR as a command name is common in real commands and was never resolved here).
// The scan is its own on purpose: shellSegments also cuts inside "...$(a | b)...", so its pieces
// look like commands (measured on real commands: 108 of 123 false denials).
// A heredoc body is data unless its TAG is unquoted: then it expands like "...", and the
// substitutions in it are scanned as such. eval, `sh -c` and a heredoc a shell reads are decided
// again by decide() as code of their own (scanShellCode); a resolved substitution reaches that
// recursion as a NUL marker, which counts as a substitution here.
const DYN_WRAPPERS = new Set([...CMD_WRAPPERS, 'timeout', 'gtimeout'])
const DYN_RESERVED = new Set([...RESERVED_LEAD, 'coproc'])
const DYN_CODE_READERS = new Set(['source', '.', ...SHELL_NAMES])
// shells whose option grammar the scanner models (the bash one); any other shell has options of its own, with values
const DYN_MODELLED_SHELLS = new Set(['bash', 'rbash', 'sh', 'dash'])
const DYN_ASSIGNMENT_RX = /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/
const DYN_ARRAY_OPEN_RX = /^[A-Za-z_][A-Za-z0-9_]*\+?=$/
const ANSI_C_ESCAPES = { a: '\x07', b: '\b', e: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }
// wrapper options whose NEXT word is their value (an attached value, -uroot or --user=root, takes none)
const DYN_WRAPPER_VALUE_OPTS = {
  sudo: ['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-T', '-U', '--user', '--group', '--host', '--prompt', '--close-from', '--chdir', '--role', '--type', '--command-timeout', '--other-user'],
  env: ['-u', '-C', '-S', '--unset', '--chdir', '--split-string'],
  nice: ['-n', '--adjustment'],
  timeout: ['-s', '-k', '--signal', '--kill-after'],
  gtimeout: ['-s', '-k', '--signal', '--kill-after'],
  stdbuf: ['-i', '-o', '-e', '--input', '--output', '--error'],
  xargs: ['-I', '-n', '-P', '-L', '-s', '-d', '-E', '-a', '--max-args', '--max-procs', '--max-lines', '--max-chars', '--delimiter', '--eof', '--arg-file', '--replace'],
  time: ['-f', '-o', '--format', '--output'],
}
// env's short options in one word (-iS, -vu, -C/tmp): split = the bundle holds an S, whose rest of the word (or, when it ends the
// bundle, the next word) env runs as a command line; attached = a value follows the letter inside the word. null: no S / u / C.
function envBundle(plain) {
  if (!/^-[^-]/.test(plain)) return null
  for (let k = 1; k < plain.length; k++) {
    const ch = plain[k]
    if (ch === 'S' || ch === 'u' || ch === 'C') return { split: ch === 'S', attached: k < plain.length - 1 }
  }
  return null
}
// opts.heredoc: the text is an UNQUOTED heredoc body: it expands like "...", except that a " is an ordinary
// character there and a backslash escapes only $ ` \ and a newline. opts.any: (heredoc only) the body is the
// script of a shell, so ANY substitution in it denies. opts.bodies: the CALLER's list; the code of each
// outermost $(...), `...`, <(...) and >(...) is pushed to it, for decide() to decide again as a command of its own.
export function substitutionInCommandPosition(command, { heredoc: asHeredocBody = false, any = false, bodies = null } = {}) {
  const s = String(command ?? '')
  let found = false
  let nest = 0 // code frames of a substitution we are inside of
  let closed = false // set by scanCode: did the frame end on its closer
  const newWord = () => ({ raw: '', plain: '', subst: false, bare: false, proc: false })

  // $((, $(, ${ or a backtick at i: scan the whole construct, return the index after it (-1: none).
  // keepRaw: the opener is also recorded in the raw spelling of the word (code context only).
  function expansionAt(i, w, keepRaw, bare = keepRaw) {
    const c = s[i]
    const n = s[i + 1]
    if (c === '$' && n === '(' && s[i + 2] === '(') {
      if (keepRaw) w.raw += '$(('
      return scanBalanced(i + 3, w, 'arith')
    }
    if (c === '$' && n === '(') {
      if (keepRaw) w.raw += '$('
      w.subst = true
      if (bare) w.bare = true // unquoted: the output is split into words
      return enterCode(i + 2, ')')
    }
    if (c === '$' && n === '{') {
      if (keepRaw) w.raw += '${'
      return scanBalanced(i + 2, w, 'param', bare)
    }
    if (c === '$' && n === '[') {
      if (keepRaw) w.raw += '$['
      return scanBalanced(i + 2, w, 'bracket')
    }
    if (c === '`') {
      if (keepRaw) w.raw += c
      w.subst = true
      if (bare) w.bare = true
      return scanBacktick(i + 1)
    }
    return -1
  }

  // the code frame of a substitution ($(...), <(...), >(...)); the outermost ones hand their text to the caller
  function enterCode(from, close) {
    const outermost = nest === 0
    nest++
    const end = scanCode(from, close)
    nest--
    if (outermost && bodies) bodies.push(s.slice(from, closed ? end - 1 : end))
    return end
  }

  // `...`: the shell finds the closing backtick first (a comment ends there, too), then undoes \$ \` \\ in the
  // text and runs THAT as code; so the inside is cut out, unescaped and scanned as a command line of its own
  function scanBacktick(i) {
    let e = i
    while (e < s.length && s[e] !== '`') e += s[e] === '\\' ? 2 : 1
    e = Math.min(e, s.length)
    const text = s.slice(i, e).replace(/\\([$`\\])/g, '$1')
    if (nest === 0 && bodies) bodies.push(text)
    if (substitutionInCommandPosition(text)) found = true
    return Math.min(e + 1, s.length)
  }

  // $'...': ANSI-C quoting, a \' inside does not end it
  function ansiCEnd(i) {
    while (i < s.length && s[i] !== "'") i += s[i] === '\\' ? 2 : 1
    return Math.min(i + 1, s.length)
  }

  // the inside of "...", from after the opening quote; returns the index after the closing one
  function scanDq(i, w, heredoc = false, anySubst = false) {
    while (i < s.length && !found) {
      const c = s[i]
      if (c === '\0') { w.subst = true; i++; continue }
      if (c === '"' && !heredoc) return i + 1
      if (c === '\\' && heredoc) {
        const n = s[i + 1]
        // the heredoc unescapes \$ and \` : a shell that reads the body as its script then gets a live $( or `
        if (anySubst && (n === '`' || (n === '$' && s[i + 2] === '('))) { found = true; return i }
        if (n === '\n') i += 2
        else if (n !== undefined && '$`\\'.includes(n)) { w.plain += n; i += 2 }
        else { w.plain += c; i++ }
        continue
      }
      if (c === '\\') { if (s[i + 1] !== '\n') w.plain += s[i + 1] ?? ''; i += 2; continue }
      const j = expansionAt(i, w, false)
      if (j >= 0) { i = j; continue }
      w.plain += c
      i++
    }
    return i
  }

  // ${...}, $((...)) and an array literal x=(...): no command position of their own, but a
  // substitution inside opens one. Returns the index after the closer.
  function scanBalanced(i, w, kind, bare = false) {
    const square = kind === 'bracket' || kind === 'subscript'
    const open = kind === 'param' ? '{' : square ? '[' : '('
    const close = kind === 'param' ? '}' : square ? ']' : ')'
    const quotes = kind !== 'arith' && kind !== 'bracket'
    let depth = 0
    while (i < s.length && !found) {
      const c = s[i]
      if (c === '\0') { w.subst = true; if (bare) w.bare = true; i++; continue } // a resolved $(...): unquoted, it splits
      if (quotes && c === '$' && s[i + 1] === "'") { i = ansiCEnd(i + 2); continue }
      if (quotes && c === "'") {
        const e = s.indexOf("'", i + 1)
        if (e < 0) return s.length
        i = e + 1
        continue
      }
      if (quotes && c === '"') { i = scanDq(i + 1, w); continue }
      if (c === '\\') { i += 2; continue }
      const j = expansionAt(i, w, false, bare)
      if (j >= 0) { i = j; continue }
      if (kind === 'array' && (c === '<' || c === '>') && s[i + 1] === '(') {
        w.subst = true
        i = enterCode(i + 2, ')')
        continue
      }
      if (c === open) { depth++; i++; continue }
      if (c !== close) { i++; continue }
      if (depth > 0) { depth--; i++; continue }
      return i + (kind === 'arith' && s[i + 1] === ')' ? 2 : 1)
    }
    return i
  }

  // The delimiter word of a heredoc, from after the `<<`: the whole shell word with its quoting removed;
  // any quoting (a part of it is enough: <<E"O"F, <<\\EOF) makes the body data. null: no word follows.
  function heredocTag(i) {
    const dash = s[i] === '-'
    if (dash) i++
    while (s[i] === ' ' || s[i] === '\t') i++
    let tag = ''
    let quoted = false
    let any = false
    while (i < s.length && !/[\s;&|()<>]/.test(s[i])) {
      any = true
      const c = s[i]
      if (c === '$' && s[i + 1] === "'") {
        // $'...' ANSI-C quoting: the escapes are decoded (a \' does not end it)
        let j = i + 2
        while (j < s.length && s[j] !== "'") {
          const m = s[j] === '\\' ? /^\\(?:([abefnrtv\\'"?])|x([0-9A-Fa-f]{1,2})|([0-7]{1,3}))/.exec(s.slice(j, j + 5)) : null
          if (m) {
            tag += m[1] ? (ANSI_C_ESCAPES[m[1]] ?? m[1]) : String.fromCharCode(parseInt(m[2] ?? m[3], m[2] ? 16 : 8))
            j += m[0].length
          } else {
            tag += s[j++]
          }
        }
        i = Math.min(j + 1, s.length)
        quoted = true
      } else if (c === '$' && s[i + 1] === '"') {
        // $"..." locale quoting: the $ is dropped with the quotes
        quoted = true
        i++
      } else if (c === "'") {
        const e = s.indexOf("'", i + 1)
        tag += s.slice(i + 1, e < 0 ? s.length : e)
        i = e < 0 ? s.length : e + 1
        quoted = true
      } else if (c === '"') {
        // inside "...": a backslash before $ ` " \ or a newline is removed (a newline with it), any other stays
        let e = i + 1
        while (e < s.length && s[e] !== '"') {
          if (s[e] === '\\' && s[e + 1] !== undefined && '$`"\\\n'.includes(s[e + 1])) {
            if (s[e + 1] !== '\n') tag += s[e + 1]
            e += 2
          } else {
            tag += s[e++]
          }
        }
        i = Math.min(e + 1, s.length)
        quoted = true
      } else if (c === '\\') {
        tag += s[i + 1] ?? ''
        i += 2
        quoted = true
      } else {
        tag += c
        i++
      }
    }
    return any ? { dash, tag, quoted, end: i } : null
  }

  // Shell code: the top level, $(...), `...` and <(...). From i, until its closer (or the end).
  function scanCode(i, close) {
    const f = { atCmd: true, wrapped: null, wraps: 0, assigned: false, redirected: false, timeKw: false, valueNext: false, operandNext: false, afterFunction: false, dbl: false, afterFor: false, eval: false, shell: null, hereString: false, hereSubst: false, cmdHeredocs: [], target: false, paren: 0, word: null, reader: false, heredocs: [] }
    let ended = false
    const word = () => (f.word ??= newWord())

    // a word is complete: decide what it was
    const finish = () => {
      const w = f.word
      f.word = null
      if (!w) return
      if (f.dbl && w.plain === ']]') f.dbl = false
      // source / . / a shell may read ANY <(...) of its command as code (operand, stdin, an option value
      // the shell's own option grammar decides): fail-closed, without modelling that grammar
      if (f.reader && w.proc) { found = true; return }
      if (f.target) {
        f.target = false
        // the target of a here-string: if the command turns out to be a shell without -c, it is the script
        if (f.hereString && w.subst) f.hereSubst = true
        f.hereString = false
        return
      }
      if (!f.atCmd) { argumentWord(w); return }
      if (f.timeKw && w.raw !== '[[') f.timeKw = w.raw === '-p' && f.timeKw === true ? 'p' : false // the keyword time takes ONE -p; any other word, a second -p too, makes it a command
      if (f.valueNext) {
        // the value of a wrapper option (also one spelled NAME=value: exec -a A=B, xargs -I A=B): unquoted, it is split
        // into words; env -S / --split-string runs it as a command line
        f.valueNext = false
        if (w.bare || (w.subst && f.wrapped === 'env')) found = true
        return
      }
      if (DYN_ASSIGNMENT_RX.test(w.raw)) {
        // env / sudo take NAME=value for the child's environment: an unquoted substitution there is split into words
        if (f.wrapped && w.bare) found = true
        if (!f.wrapped) f.assigned = true // a NAME=value before it: a following [[ is no keyword any more
        return
      }
      // the duration of timeout / gtimeout is an operand, whatever it is spelled as; unquoted, it is split into words
      if (f.operandNext && !w.plain.startsWith('-')) { f.operandNext = false; if (w.bare) found = true; return }
      if (w.subst) {
        // an option of a wrapper with the value glued on (xargs -P$(nproc), env -C"$(pwd)"): quoted, it runs nothing;
        // unquoted, it is split into words; env -S / --split-string runs its value as a command line
        if (f.wrapped && w.plain.startsWith('-') && !(f.wrapped === 'env' && (/^--split-string/.test(w.plain) || envBundle(w.plain)?.split))) {
          if (w.bare) found = true
          return
        }
        found = true
        return
      }
      if (f.afterFunction) { f.afterFunction = false; return } // the NAME of function NAME { ...; }
      if (w.plain === 'function') { f.afterFunction = true; return }
      if (DYN_RESERVED.has(w.plain)) return
      const base = baseName(w.plain)
      if (DYN_WRAPPERS.has(base)) { f.wrapped = base; f.wraps++; f.timeKw = f.wraps === 1 && w.raw === 'time'; f.operandNext = base === 'timeout' || base === 'gtimeout'; return }
      // `command -v` / `-V` only looks the name up, nothing runs
      if (f.wrapped === 'command' && /^-[a-zA-Z]*[vV]/.test(w.plain)) { f.atCmd = false; f.wrapped = null; return }
      if (f.wrapped && (DYN_WRAPPER_VALUE_OPTS[f.wrapped] ?? []).includes(w.plain)) { f.valueNext = true; return }
      if (f.wrapped === 'env' && envBundle(w.plain)?.attached === false) { f.valueNext = true; return } // env -iS CMDLINE, -vu NAME
      if (f.wrapped === 'exec' && /^-[cl]*a$/.test(w.plain)) { f.valueNext = true; return } // exec -la NAME
      if (f.wrapped && (w.plain.startsWith('-') || /^\d+(?:\.\d+)?[smhd]?$/.test(w.plain))) return
      const wraps = f.wraps
      f.atCmd = false
      f.wrapped = null
      f.reader = DYN_CODE_READERS.has(base)
      // inside [[ ... ]] the && || ( ) join operands, they start no command. [[ is a keyword only as the bare first word
      // of a command: quoted ("[[", \[[), behind a NAME=value, a redirection or a wrapper (env, command, timeout ...;
      // only the bare keyword time, with -p at most, keeps it a keyword) it is an ordinary command name, and a following
      // || or && ends it
      f.dbl = base === '[[' && w.raw === '[[' && !f.assigned && !f.redirected && (wraps === 0 || (wraps === 1 && f.timeKw))
      f.afterFor = base === 'for' // `for ((` opens an arithmetic loop head
      f.eval = base === 'eval' || base === 'trap' // eval parses ALL its words again; so does the action word of trap, when the signal fires
      f.shell = SHELL_NAMES.has(base) ? { c: false, opts: true, optValue: 0, code: false, skip: 0, modelled: DYN_MODELLED_SHELLS.has(base) } : null
    }
    // a word after the command word. eval parses its words again after the outer shell expanded them, so a
    // substitution anywhere in them is code. A shell's -c code string is parsed again, too: a substitution in the
    // words from the -c bundle up to and including the code word (the first one that is no option) denies; the
    // positional arguments after it are not parsed again.
    const argumentWord = (w) => {
      if (f.eval && w.subst) found = true
      const sh = f.shell
      if (!sh) return
      const t = w.plain
      // the option range of a shell (its options, their values, the -c bundle word, the first operand) holds a word that
      // can bring the -c and the code itself (`bash "$(cat f)" 'x'` with f = -c), quoted or not; a shell whose options
      // the scanner does not model has no range end: any of its words denies
      if (w.subst && (!sh.modelled || sh.opts)) found = true
      if (sh.optValue > 0) { sh.optValue--; return }
      if (sh.opts) {
        if (!/^[-+]/.test(t) || t === '--') { sh.opts = false; return } // the script operand, or the end of the options
        if (/^-[A-Za-z]*c[A-Za-z]*$/.test(t)) { sh.c = true; sh.opts = false; sh.code = true; sh.skip = (t.match(/[oO]/g) ?? []).length; return } // each o / O in the bundle takes the next word
        // each o / O of an option bundle (-xo pipefail, -oo a b) takes the next word as its value, and so does --rcfile / --init-file
        sh.optValue = /^[-+][A-Za-z]+$/.test(t) ? (t.match(/[oO]/g) ?? []).length : /^--(?:rcfile|init-file)$/.test(t) ? 1 : 0
        return
      }
      if (sh.code) {
        if (sh.skip > 0) { sh.skip--; if (w.subst) found = true; return } // the value of an o / O of the -c bundle, not the code word: unquoted, its output can shift the code word
        if (w.subst) found = true
        if (!/^[-+]/.test(t)) sh.code = false
      }
    }
    // the end of a simple command: a shell without -c reads its stdin as the script, so a substitution in a
    // here-string or in an unquoted heredoc handed to it is code (the redirection may come before the command word)
    const settle = () => {
      if (!f.shell || f.shell.c) return
      if (f.hereSubst) found = true
      for (const h of f.cmdHeredocs) h.shellScript = true
    }
    // a separator starts a new simple command
    const separate = () => {
      finish()
      settle()
      f.atCmd = true
      f.wrapped = null
      f.wraps = 0
      f.assigned = false
      f.redirected = false
      f.timeKw = false
      f.valueNext = false
      f.operandNext = false
      f.afterFunction = false
      f.dbl = false
      f.afterFor = false
      f.eval = false
      f.shell = null
      f.hereString = false
      f.hereSubst = false
      f.cmdHeredocs = []
      f.target = false
      f.reader = false
    }
    const bodyRunsSubst = (body, h) => substitutionInCommandPosition(body, { heredoc: true, any: h.shellScript, bodies })
    // the heredoc bodies announced on the line that just ended: skip each, from `at` to its TAG line
    // (or to the end when there is none); an unquoted one is scanned as "..." (it expands)
    const skipBodies = (at) => {
      let p = at
      for (const h of f.heredocs) {
        let body = ''
        for (;;) {
          if (p >= s.length) {
            if (!h.quoted && bodyRunsSubst(body, h)) found = true
            return s.length
          }
          // an unquoted body joins a \ + newline BEFORE the TAG line is matched (bash reads it so)
          let line = ''
          for (;;) {
            const e = s.indexOf('\n', p)
            const part = s.slice(p, e < 0 ? s.length : e)
            p = e < 0 ? s.length : e + 1
            const joins = !h.quoted && e >= 0 && /(?:^|[^\\])(?:\\\\)*\\$/.test(part)
            line += joins ? part.slice(0, -1) : part
            if (!joins) break
          }
          if ((h.dash ? line.replace(/^\t+/, '') : line) === h.tag) break
          body += line + '\n'
        }
        if (!h.quoted && bodyRunsSubst(body, h)) { found = true; return s.length }
      }
      f.heredocs = []
      return p
    }

    while (i < s.length && !found) {
      const c = s[i]
      const n = s[i + 1]
      if (c === '\0') { const w = word(); w.subst = true; w.bare = true; i++; continue } // a resolved $(...) outside quotes: it splits
      if (close === ')' && c === ')' && f.paren === 0) { i++; ended = true; break }
      if (c === '\\' && n === '\n') { i += 2; continue } // a line continuation joins, it is no character
      if (c === ' ' || c === '\t') { finish(); i++; continue }
      if (c === '\n') { separate(); i = f.heredocs.length ? skipBodies(i + 1) : i + 1; continue }
      if (c === '#' && !f.word) { const e = s.indexOf('\n', i); i = e < 0 ? s.length : e; continue }
      if (c === "'") {
        const e = s.indexOf("'", i + 1)
        if (e < 0) { i = s.length; continue }
        const w = word()
        w.raw += s.slice(i, e + 1)
        w.plain += s.slice(i + 1, e)
        i = e + 1
        continue
      }
      if (c === '"') { const w = word(); w.raw += c; i = scanDq(i + 1, w); continue }
      if (c === '\\') { const w = word(); w.raw += c + (n ?? ''); w.plain += n ?? ''; i += 2; continue }
      if (c === '$' && n === "'") {
        const e = ansiCEnd(i + 2)
        const w = word()
        w.raw += s.slice(i, e)
        w.plain += s.slice(i, e)
        i = e
        continue
      }
      if (c === '$' || c === '`') {
        const j = expansionAt(i, word(), true)
        if (j >= 0) { i = j; continue }
      }
      if ((c === '<' || c === '>') && n === '(') {
        // a process substitution; one that opens a word is what source / . / a shell would read
        const w = word()
        if (!w.raw) w.proc = true
        w.raw += c + '('
        w.subst = true
        w.bare = true
        i = enterCode(i + 2, ')')
        continue
      }
      if (c === '(' && f.word && DYN_ARRAY_OPEN_RX.test(f.word.raw)) {
        f.word.raw += c
        i = scanBalanced(i + 1, f.word, 'array')
        continue
      }
      if (c === '<' && n === '<' && s[i + 2] !== '<') {
        // a heredoc: remember its TAG, its body starts on the next line
        const h = heredocTag(i + 2)
        if (h) {
          if (f.atCmd) f.redirected = true
          if (f.word && /^\d+$/.test(f.word.raw)) f.word = null
          else finish()
          f.heredocs.push(h)
          f.cmdHeredocs.push(h)
          i = h.end
          continue
        }
      }
      if (c === '<' || c === '>' || (c === '&' && n === '>')) {
        // a redirection: an fd number before it is part of the operator, the next word is its target
        if (f.atCmd) f.redirected = true
        if (f.word && /^\d+$/.test(f.word.raw)) f.word = null
        else finish()
        const opStart = i
        while (i < s.length && '<>&|'.includes(s[i])) i++
        f.hereString = s.slice(opStart, i) === '<<<'
        // 2>&1, <&0, >&-: an fd dup or close names no file, so the next word is not a target
        const dup = s[i - 1] === '&' && /[\d-]/.test(s[i] ?? '')
        while (dup && i < s.length && /[\d-]/.test(s[i])) i++
        f.target = !dup
        continue
      }
      if (f.dbl && (c === '&' || c === '|')) {
        finish() // a glued `]]&&` ends the conditional here: then it is a separator, handled below
        if (f.dbl) {
          while (i < s.length && '&|'.includes(s[i])) i++
          continue
        }
      }
      if (c === ';' || c === '&' || c === '|') {
        separate()
        while (i < s.length && ';&|'.includes(s[i])) i++
        continue
      }
      if (f.dbl && c === '(') { finish(); f.paren++; i++; continue }
      if (f.dbl && c === ')' && f.paren > 0) { finish(); f.paren--; i++; continue }
      if (c === '(' && n === '(' && f.atCmd && f.word && /^(?:for|while|until|if|elif)$/.test(f.word.plain)) finish()
      if (c === '(' && n === '(' && (f.atCmd || f.afterFor) && !f.word) {
        // (( ... )) is an arithmetic command (also the head of `for ((`), not two subshells: no command
        // position of its own, and a << inside is a shift, no heredoc
        const loopHead = f.afterFor
        separate()
        i = scanBalanced(i + 2, newWord(), 'arith')
        f.atCmd = loopHead
        continue
      }
      if (c === '[' && f.atCmd && !f.wrapped && !f.target && f.word && /^[A-Za-z_][A-Za-z0-9_]*$/.test(f.word.raw)) {
        // name[index]=value at the start of a command: the index is arithmetic, a << in it is a shift
        f.word.raw += '[]'
        i = scanBalanced(i + 1, f.word, 'subscript')
        continue
      }
      if (c === '(') { separate(); f.paren++; i++; continue }
      if (c === ')') { separate(); if (f.paren > 0) f.paren--; i++; continue }
      const w = word()
      w.raw += c
      w.plain += c
      i++
    }
    finish()
    settle()
    closed = ended
    return i
  }

  if (asHeredocBody) {
    const w = newWord()
    scanDq(0, w, true, any)
    if (any && w.subst) found = true
  } else scanCode(0, null)
  return found
}

// SELFPACE502 (card 502aae6b, Brainy 11989): v1.50.0 reads a heredoc piped into a shell that runs no -c string
// (`cat <<'EOF' | bash x.sh -`) as code on that shell's stdin. For the fleet message helper that over-blocks the
// fleet's daily idiom whenever the message text names a trigger word (a pane-inject verb, a protected store file),
// which db495a22 allows. The exception is a FIXED list, not "any script file": a script may eval its stdin or hand it
// to a shell. scripts/agent-msg.sh reads it only as the message content (`[ "$C" = "-" ] && C="$(cat)"`). The segment
// must be exactly the lone call: the bare word `bash`, the helper of THIS install byte for byte, plain-word arguments
// (LONE_HELPER_CALL_RX), and `-` among them. Every other `| bash <script>` keeps the stricter v1.50.0 reading.
const STDIN_DATA_HELPERS = () => [join(PROJECT_ROOT, 'scripts', 'agent-msg.sh')]
function pipedIntoMessageHelper(own) {
  const text = String(own ?? '')
  if (!LONE_HELPER_CALL_RX.test(text)) return false
  const tokens = text.trim().split(/[ \t]+/)
  return tokens[0] === 'bash' && STDIN_DATA_HELPERS().includes(tokens[1] ?? '') && tokens.slice(2).includes('-')
}

// DLGATEHOLES1223: a shell text with the words it is given put where it names them by position (`sh -c 'rm "$1"' _ f` runs
// `rm f`), so the write gate reads the command that runs. words[0] is $0; [any]: a number may stand for any of the words, as
// it may behind a `shift`. Quotes around the whole word go too, unless the value holds a blank: it was a pattern where it was
// given. A character that could end a word or a quote becomes `_`, and so does the `$` of a further position: a value names
// something here, it adds no code.
const plainValue = (v) => v.replace(/[^\w@%+=:,.\/~*?[\]{}$ -]|\$(?=\{?(?:[\d@*!]|argv\b))/g, '_')
const POSITION = String.raw`\$(?:\{(\d+|[@*])(?:[^\w{}](?:[^{}]|\{[^{}]*\})*)?\}|(\d|[@*])|\{![^{}]*\}|\{?argv\b(?:\[[^\]]*\])?\}?)`
// a redirect or an option before the word takes one value, so it is repeated for each
const VALUE_LEAD = String.raw`(\d*>[>|]?\s*|(?<=\s)-[\w-]+(?:=|\s+))?`
const POSITION_RX = new RegExp(`${VALUE_LEAD}(?:(")${POSITION}"|${POSITION})`, 'g')
const fillIn = (lead, vals) => vals.map((v) => (lead ?? '') + v).join(' ')
function withPositionals(text, words, any = /\bshift\b/.test(text)) {
  const vals = words.map((w) => plainValue(w.value))
  const all = vals.slice(1)
  return text
    .replace(/\bfor\s+([A-Za-z_]\w*)\s*;?\s*do\b/g, (_, name) => `for ${name} in ${all.join(' ')}; do`)
    .replace(POSITION_RX, (_, lead, quote, ...groups) => {
      const n = groups.slice(0, 4).find((g) => g !== undefined) ?? '@'
      const given = /\d/.test(n) && !(any && n !== '0') ? [vals[Number(n)] ?? ''] : all
      return fillIn(lead, quote ? given.map((v) => (v.includes(' ') ? `"${v}"` : v)) : given)
    })
}
// ... and the same for the words `set` hands to the commands after it. More than one `set`: any of their words may stand anywhere.
function withSetWords(command, segs) {
  const sets = segs.map((seg) => argWords(splitCodeWords(seg.own) ?? [])).flatMap((args) => {
    let i = commandWordIndex(args)
    if (i < 0 || args[i].value !== 'set') return []
    for (i++; /^[-+]./.test(args[i]?.value ?? ''); i++) {
      if (args[i].value === '--') { i++; break }
      i += optionValueCount(args[i].value)
    }
    return i < args.length ? [args.slice(i)] : []
  })
  return sets.length ? withPositionals(command, [{ value: '' }, ...sets.flat()], sets.length > 1 || undefined) : command
}
// ... and the words of GNU parallel behind `:::`, in the places its command names (`{}`, `{1}`, `{.}`, the -I token) or after it
const PARALLEL_PLACE_RX = new RegExp(String.raw`${VALUE_LEAD}\{[\d.\/#%]*\}`, 'g')
function withParallelWords(args, i) {
  const at = args.findIndex((w, n) => n > i && /^:::\+?$/.test(w.value))
  const run = argumentRunnerCommand(args, i)
  if (at < 0 || !run.words.length) return null
  const vals = args.slice(at + 1).map((w) => plainValue(w.value))
  const text = run.words.join(' ')
  const places = run.replace ? text.replaceAll(run.replace, () => '{}') : text
  return places.search(PARALLEL_PLACE_RX) < 0 ? `${text} ${vals.join(' ')}` : places.replace(PARALLEL_PLACE_RX, (_, lead) => fillIn(lead, vals))
}

// ssh (SELFPACEQUOTE1127, card ff8723f2 A2b): also return what ssh runs (its remote command and command-valued -o
// options). The db-write-gate asks for it; the self-pace decision keeps its earlier reading (ssh false).
// strictStdin (the db-write-gate's reading) only ADDS codes here: the shell texts with the words they take by position put in.
// Its upstream narrowing of what a shell reads from stdin is not taken over (see shellCodeStrings).
function scanShellCode(command, ssh = false, strictStdin = false) {
  const segs = codeSegments(command)
  const codes = []
  const seen = new Set()
  const push = (c) => {
    const key = `${c.ansi ? 1 : 0}:${c.value}`
    if (seen.has(key)) return
    seen.add(key)
    codes.push(c)
  }
  let bad = false
  for (const [k, seg] of segs.entries()) {
    const words = splitCodeWords(seg.own)
    const names = /\b(?:sh|bash|dash|zsh|ksh|ash|fish|csh|tcsh|mksh|rbash|yash|eval|trap|tmux|systemctl)\b/
    if (words == null) {
      // a naive piece can cut a quoted string in two; the whole command is scanned too
      if (!seg.naive && names.test(seg.own)) bad = true
      continue
    }
    const args = argWords(words)
    const cmdIndex = commandWordIndex(args)
    const cmdWord = cmdIndex >= 0 ? args[cmdIndex] : undefined
    if (cmdWord && (cmdWord.ansi || cmdWord.brace)) bad = true
    if (args.some((w) => HIDDEN_NAMES.has(baseName(w.value))) && words.some((w) => w.ansi || w.brace)) bad = true
    let stdinBodies = null
    const stdinCodes = () => {
      if (stdinBodies == null) {
        // a heredoc of the command piped into this one reaches its stdin too (`cat <<'EOF' | bash`)
        // SELFPACE502 (card 502aae6b, Brainy 11989): a heredoc piped into the fleet message helper is message data,
        // as on db495a22 (`cat <<'EOF' | bash <root>/scripts/agent-msg.sh <from> <to> -`); see pipedIntoMessageHelper.
        // Card ff8723f2 A1 (upstream 7d03a5e2): every heredoc UPSTREAM in the pipeline counts, also through a stage that
        // passes it on (`cat <<'EOF' | tee /dev/null | bash`), and so do a here-string upstream (`cat <<<'crontab -r' |
        // bash`) and the words of an echo or printf upstream (`echo 'crontab -r' | bash`). The message-helper exception
        // above holds for ALL of these sources: the helper reads its stdin as message text.
        const helper = pipedIntoMessageHelper(seg.own)
        const piped = helper ? [] : pipelineUpstream(segs, k).flatMap((j) => segs[j].bodies ?? [])
        stdinBodies = [...(seg.bodies ?? []), ...piped].map((b) => ({ value: b, ansi: false }))
        if (!helper) {
          for (const j of pipelineUpstream(segs, k)) stdinBodies.push(...hereStringTargets(segs[j]))
          for (const d of pipedEchoData(segs, k)) stdinBodies.push({ value: d, ansi: false })
        }
        for (let j = 0; j < words.length; j++) {
          if (words[j].redirect && /^\d*<<<$/.test(words[j].value) && words[j + 1]?.target) stdinBodies.push(words[j + 1])
        }
      }
      return stdinBodies
    }
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value
      if (v === 'eval' && !(cmdWord && EVAL_QUOTING_COMMANDS.has(cmdWord.value))) {
        const rest = args.slice(i + 1)
        if (rest[0]?.value === '--') rest.shift() // eval skips one leading `--`, the code starts after it
        if (rest.length) push({ value: rest.map((w) => w.value).join(' '), ansi: rest.some((w) => w.ansi) })
      }
      if (v === 'trap') {
        let t = i + 1
        // option words end at `--`; a lone `-` is the action word
        while (t < args.length && args[t].value.length > 1 && args[t].value.startsWith('-')) {
          if (args[t++].value === '--') break
        }
        if (args[t]) push(args[t])
      }
      if (i === cmdIndex && (v === '.' || v === 'source') && args[i + 1]) {
        for (const c of stdinCodes()) push(c)
        if (STDIN_PATHS.has(args[i + 1].value) && transformsUpstream(segs, k)) bad = true
      }
      const base = baseName(v)
      // An argument-runner (card ff8723f2 A1, upstream 7d03a5e2): xargs hands its stdin to the command it names. When
      // that command is a shell (`xargs -I{} sh -c {}`, `xargs -0 bash -c`, through env/sudo/timeout too), the lines it
      // reads are shell code, exactly as for `cat <<'EOF' | bash`. Any shell word after xargs counts (the strict
      // direction: `xargs echo sh` is read as code too). xargs is a CMD_WRAPPER, so it stands BEFORE the command index (or
      // is the command when nothing follows it); an xargs after the command word is an argument (`grep xargs f`).
      // GNU parallel hands its input lines to the shell even without a shell word (`parallel {}`): its stdin is code.
      if ((base === 'xargs' && (cmdIndex < 0 || i <= cmdIndex) && args.slice(i + 1).some((w) => SHELL_NAMES.has(baseName(w.value))))
        || (base === 'parallel' && i <= cmdIndex)) {
        for (const c of stdinCodes()) push(c)
      }
      // An argument-runner hands its input lines to its command as ARGUMENTS too (`cat <<'EOF' | xargs tmux`, `echo -r |
      // xargs crontab`): the command it will run, with the lines put in (or into the -I token), is decided as code of its
      // own, so the rules read the binary and its arguments together.
      if ((base === 'xargs' || base === 'parallel') && (cmdIndex < 0 || i <= cmdIndex)) {
        const run = argumentRunnerCommand(args, i)
        // `xargs echo` / `xargs printf` only print the lines: no code of their own. (The fork's heredoc owner rule keeps
        // such a body visible anyway, so this stays at least as strict as upstream.)
        if (run.words.length && !['echo', 'printf'].includes(baseName(run.words[0]))) {
          for (const data of [...stdinCodes().map((c) => c.value), ...pipedEchoData(segs, k)]) {
            const lines = data.split('\n').map((l) => l.trim()).filter(Boolean)
            if (!lines.length) continue
            if (run.replace) for (const line of lines) push({ value: run.words.map((w) => w.split(run.replace).join(line)).join(' '), ansi: false })
            else push({ value: [...run.words, ...lines].join(' '), ansi: false })
          }
        }
      }
      if (strictStdin && base === 'parallel' && i <= cmdIndex) {
        const filled = withParallelWords(args, i)
        if (filled) push({ value: filled, ansi: false })
      }
      if (strictStdin && (base === 'su' || base === 'runuser') && i === cmdIndex) {
        const at = args.findIndex((w, n) => n > i && /^(?:-[A-Za-z]*?c|--c[a-z]*(?:=|$))/.test(w.value))
        if (at > 0) {
          const joined = args[at].value.replace(/^(?:-[A-Za-z]*?c|--c[a-z]*=?)/, '')
          const rest = args.slice(joined ? at : at + 1)
          if (rest.length) push({ value: withPositionals(joined || rest[0].value, rest.slice(1)), ansi: rest[0].ansi })
        }
      }
      if (base === 'tmux') for (const c of tmuxGlobalOptions(args, i + 1).codes) push(c)
      // SELFPACEQUOTE1127: ssh hands the words after the host to the remote shell, which parses them again
      if (ssh && base === 'ssh' && !(cmdWord && EVAL_QUOTING_COMMANDS.has(cmdWord.value))) {
        const remote = sshRemoteCommand(args, i)
        // an unknown option fails closed where ssh is the command; elsewhere `ssh` may be an argument (journalctl -u ssh)
        if (remote === false) { if (i === cmdIndex) bad = true }
        else for (const c of remote.codes) push(c)
      }
      if (!SHELL_NAMES.has(base)) continue
      const runs = shellWordRuns(args, i)
      for (const c of runs.codes) {
        push(c)
        if (strictStdin) push({ value: withPositionals(c.value, args.slice(args.indexOf(c, i) + 1)), ansi: c.ansi })
      }
      if (!runs.stdin) continue
      for (const c of stdinCodes()) push(c)
      if (strictStdin) {
        // `bash -s f`: the operands are the positions of the text on stdin
        const given = args.slice(i + 1).filter((w, n, l) => !/^[-+]/.test(w.value) && !(n && optionValueCount(l[n - 1].value)))
        for (const c of stdinCodes()) push({ value: withPositionals(c.value, [{ value: '' }, ...given]), ansi: c.ansi })
      }
      if (inCommandPosition(args, i) && programFromStdin(args, i) && transformsUpstream(segs, k)) bad = true
    }
  }
  if (strictStdin) {
    const filled = withSetWords(command, segs)
    if (filled !== command) push({ value: filled, ansi: false })
  }
  // A loop that reads lines and runs them (`while read l; do eval "$l"; done <<'EOF'`, `sh -c "$l"`, `$l` as the
  // command): when the command both reads and runs an expansion, every body it reads is code (the heredocs, the
  // here-strings, an echo or printf piped into the read).
  const parsed = segs.map((s) => { const w = splitCodeWords(s.own); return w == null ? null : argWords(w) })
  const readAt = parsed.map((a) => { if (!a) return false; const ci = commandWordIndex(a); return ci >= 0 && READ_COMMANDS.has(a[ci].value) })
  // A segment runs a read line when it evals or -c's it, runs it as the command word, pipes or here-strings it into a
  // shell's stdin (`echo "$l" | sh`, `bash <<<"$l"`), or hands it to an argument-runner (`xargs tmux <<<"$l"`).
  const runnerAt = parsed.map((a, k) => {
    if (!a) return -1
    const ci = commandWordIndex(a)
    const at = a.findIndex((w, n) => (ci < 0 || n <= ci) && ['xargs', 'parallel'].includes(baseName(w.value)))
    return at >= 0 && stdinHoldsExpansion(segs, k, splitCodeWords(segs[k].own) ?? []) ? at : -1
  })
  const shellFedAt = parsed.map((a, k) => {
    if (!a) return false
    const ci = commandWordIndex(a)
    if (ci < 0 || !SHELL_NAMES.has(baseName(a[ci].value))) return false
    if (a.some((w, n) => n > ci && /^-[A-Za-z]*c[A-Za-z]*$/.test(w.value))) return false
    return stdinHoldsExpansion(segs, k, splitCodeWords(segs[k].own) ?? [])
  })
  const runsLine = parsed.some((a, k) => a !== null && (runsExpansion(a) || shellFedAt[k] || runnerAt[k] >= 0))
  if (readAt.some(Boolean) && runsLine) {
    const lines = []
    for (const [k, seg] of segs.entries()) {
      for (const b of seg.bodies ?? []) { push({ value: b, ansi: false }); lines.push(b) }
      const words = splitCodeWords(seg.own) ?? []
      for (let j = 0; j < words.length; j++) {
        if (words[j].redirect && /^\d*<<<$/.test(words[j].value) && words[j + 1]?.target) {
          push(words[j + 1])
          if (!words[j + 1].value.includes('$')) lines.push(words[j + 1].value)
        }
      }
      if (readAt[k]) for (const d of pipedEchoData(segs, k)) { push({ value: d, ansi: false }); lines.push(d) }
    }
    const each = lines.flatMap((d) => d.split('\n').map((l) => l.trim()).filter(Boolean))
    // the line handed to an argument-runner becomes its command's arguments, as for `cat <<'EOF' | xargs tmux`
    for (const [k, at] of runnerAt.entries()) {
      if (at < 0 || !parsed[k]) continue
      const run = argumentRunnerCommand(parsed[k], at)
      if (!run.words.length || ['echo', 'printf'].includes(baseName(run.words[0]))) continue
      for (const line of each) {
        push({ value: run.replace ? run.words.map((w) => w.split(run.replace).join(line)).join(' ') : [...run.words, line].join(' '), ansi: false })
      }
    }
    // mapfile / readarray read the lines into ONE array: an expansion of it as the command word runs the lines as
    // the words of one command (`"${A[@]}"`, `${A[0]} send-keys ...`)
    if (parsed.some((a, k) => a && readAt[k] && a[commandWordIndex(a)].value !== 'read') && each.length) {
      for (const a of parsed) {
        if (!a) continue
        const ci = commandWordIndex(a)
        if (ci < 0 || !a[ci].value.startsWith('$')) continue
        push({ value: [each.join(' '), ...a.slice(ci + 1).map((w) => w.value)].join(' '), ansi: false })
      }
    }
  }
  return { codes, bad }
}

// opts.ssh: also the code ssh runs (card ff8723f2 A2b). opts.strictStdin adds the texts with their positional words filled in;
// upstream's other half of it (a shell with a script operand reads a heredoc as data) is NOT taken over: it is the more
// lenient reading, which stays closed here (card ff8723f2).
export function shellCodeStrings(command, opts = {}) {
  return scanShellCode(command, opts.ssh === true, opts.strictStdin === true).codes.map((c) => c.value)
}

// ---- Argument-runners, shell stdin and read loops (card ff8723f2 A1, ported from upstream 7d03a5e2) ----

// The command an argument-runner (xargs, GNU parallel) runs: its words after the runner's own options, and the token
// its input lines replace (-I R, -iR, --replace[=R]; parallel's `{}`), or null when the lines are appended. Inline
// arguments of parallel (`::: a b`) end the command. A value option's value is skipped; an attached one (`-L1`, `-n9`)
// is one word. Unknown options are read as flags: in doubt the words are kept, which errs toward reading more as code.
const XARGS_VALUE_OPTS = new Set(['-I', '-L', '-n', '-P', '-s', '-E', '-d', '-a', '--max-args', '--max-lines', '--max-procs',
  '--max-chars', '--eof', '--delimiter', '--arg-file', '--process-slot-var'])
const PARALLEL_VALUE_OPTS = new Set(['-I', '-j', '-n', '-N', '-L', '-l', '-P', '-S', '-E', '-d', '-a', '-C', '--jobs', '--max-args',
  '--max-replace-args', '--max-lines', '--sshlogin', '--arg-file', '--delimiter', '--eof', '--joblog', '--results',
  '--tag-string', '--timeout', '--retries', '--colsep', '--tmpdir', '--workdir', '--wd'])
function argumentRunnerCommand(args, at) {
  const parallel = baseName(args[at].value) === 'parallel'
  const valueOpts = parallel ? PARALLEL_VALUE_OPTS : XARGS_VALUE_OPTS
  let replace = null
  let j = at + 1
  for (; j < args.length; j++) {
    const v = args[j].value
    if (v === '--') { j++; break }
    if (!v.startsWith('-') || v === '-') break
    if (v === '-I') { replace = args[j + 1]?.value ?? null; j++; continue }
    if (/^-I./.test(v)) { replace = v.slice(2); continue }
    if (v === '--replace' || v === '-i') { replace = '{}'; continue }
    if (v.startsWith('--replace=')) { replace = v.slice('--replace='.length); continue }
    if (/^-i./.test(v)) { replace = v.slice(2); continue }
    if (valueOpts.has(v)) j++
  }
  const words = []
  for (; j < args.length; j++) {
    if (parallel && /^:::+$/.test(args[j].value)) break
    words.push(args[j].value)
  }
  if (parallel && replace === null && words.some((w) => w.includes('{}'))) replace = '{}'
  return { words, replace }
}

// What an argument-runner reads besides a heredoc or here-string: the words of an echo or printf piped into it
// (`echo send-keys ... | xargs tmux`). printf's format is kept too: its text is output as well.
// Any echo or printf upstream in the pipeline counts, also through a stage that passes the data on
// (`echo ... | tee /dev/null | xargs tmux`): the strict direction, a transforming stage is not modelled.
function pipedEchoData(segs, k) {
  const out = []
  for (const j of pipelineUpstream(segs, k)) {
    const a = echoArgs(segs[j])
    if (a) out.push(a.map((w) => w.value).join(' ').replace(/\\n/g, '\n'))
  }
  return out
}

// The here-string words of a segment (`<<<'text'`), as { value, ... } words.
function hereStringTargets(seg) {
  const words = splitCodeWords(seg.own) ?? []
  const out = []
  for (let j = 0; j < words.length; j++) {
    if (words[j].redirect && /^\d*<<<$/.test(words[j].value) && words[j + 1]?.target) out.push(words[j + 1])
  }
  return out
}

// The stages that pass text on unchanged or as a subset of its lines (and the echo/printf/cat that start a pipeline).
// Any other stage in front of a shell that reads its program from stdin may rewrite it (a harmless `xmux` turned into
// `tmux` by sed, base64 decoded, a python or node filter): what the shell would run cannot be read here, so it denies.
// An allowlist, so an unknown tool fails closed.
const PASS_THROUGH_STAGES = new Set(['cat', 'tee', 'pv', 'buffer', 'grep', 'egrep', 'fgrep', 'head', 'tail', 'sort', 'uniq',
  'echo', 'printf'])
const STDIN_PATHS = new Set(['/dev/stdin', '/dev/fd/0', '/proc/self/fd/0'])
const DECODED_ESCAPE = /\\(?:[0-7]|x[0-9A-Fa-f]|u[0-9A-Fa-f]|U[0-9A-Fa-f]|c|e|E)/
// Is args[i] the command the segment runs: only assignments, wrappers (env, sudo, timeout 5, nice -n 5, ...), their
// options and their values stand before it. A shell name as an argument (`grep -v zsh`) is not.
const PREFIX_RUNNERS = new Set(['timeout', 'ionice', 'chrt', 'taskset', 'flock', 'caffeinate'])
function inCommandPosition(args, i) {
  for (let j = 0; j < i; j++) {
    const v = args[j].value
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(v) || CMD_WRAPPERS.has(baseName(v)) || PREFIX_RUNNERS.has(baseName(v))) continue
    if (/^[-+]/.test(v) || /^\d+(?:\.\d+)?[smhd]?$/.test(v)) continue
    return false
  }
  return true
}

// Does the shell at args[i] read its PROGRAM from stdin: no -c, and either -s or no script operand (`bash`, `sh -s x`,
// not `bash script.sh`, whose stdin is only data for the script). An option that takes the next word as its value
// (`-o pipefail`, `+O extglob`, `--rcfile f`, also last in a cluster as `-eo pipefail`): that word is no script operand.
const SHELL_VALUE_LONG = new Set(['--rcfile', '--init-file'])
function programFromStdin(args, i) {
  for (let j = i + 1; j < args.length; j++) {
    const v = args[j].value
    if (v === '--') return j + 1 >= args.length || STDIN_PATHS.has(args[j + 1].value) || args[j + 1].value === '-'
    // `bash /dev/stdin`, `sh /dev/fd/0`: the script operand IS stdin
    if (STDIN_PATHS.has(v)) return true
    if (!/^[-+]/.test(v)) return false
    if (/^-[A-Za-z]*c/.test(v)) return false
    if (/^-[A-Za-z]*s/.test(v)) return true
    if (SHELL_VALUE_LONG.has(v) || /^[-+][A-Za-z]*[oO]$/.test(v)) j++
  }
  return true
}
function transformsUpstream(segs, k) {
  return pipelineUpstream(segs, k).some((j) => {
    const words = splitCodeWords(segs[j].own)
    if (words == null) return true
    const a = argWords(words)
    const ci = commandWordIndex(a)
    if (ci < 0 || !PASS_THROUGH_STAGES.has(baseName(a[ci].value))) return true
    // three of them cut inside a line with a flag, and can assemble a token no input line holds: grep -o /
    // --only-matching (also in a cluster, -oE), head and tail -c / --bytes (also -c+3, -qc)
    const name = baseName(a[ci].value)
    const flags = a.slice(ci + 1).map((w) => w.value)
    // a long option is taken by any prefix too (GNU getopt: `--only`, `--byte`, `--by=3`); from 3 characters on it counts
    const longPrefix = (v, full) => { const p = v.split('=')[0]; return p.length >= 3 && p.startsWith('--') && full.startsWith(p) }
    if (['grep', 'egrep', 'fgrep'].includes(name) && flags.some((v) => longPrefix(v, '--only-matching') || /^-[A-Za-z]*o/.test(v))) return true
    if (['head', 'tail'].includes(name) && flags.some((v) => longPrefix(v, '--bytes') || /^-[A-Za-z]*c/.test(v))) return true
    // an echo or printf that decodes an escape (`printf '\143rontab'`, `echo -e '\x63...'`, an argument of printf's %b)
    // prints other text than it shows; \n, \t and \\ stay readable. echo counts even without -e: dash and zsh decode
    // by default.
    if (['echo', 'printf'].includes(name)) return a.slice(ci + 1).some((w) => DECODED_ESCAPE.test(w.value))
    return false
  })
}

// The indexes of the segments piped, directly or through other stages, into segment k (nearest first).
function pipelineUpstream(segs, k) {
  const out = []
  for (let j = k - 1; j >= 0 && /^\|&?$/.test(segs[j].sep ?? ''); j--) out.push(j)
  return out
}

// The printed words of a segment that is an echo or printf (its -n/-e/-E flag word left out), or null.
function echoArgs(seg) {
  const words = splitCodeWords(seg.own)
  if (words == null) return null
  const a = argWords(words)
  const ci = commandWordIndex(a)
  if (ci < 0 || !['echo', 'printf'].includes(baseName(a[ci].value))) return null
  const rest = a.slice(ci + 1).filter((w, n) => !(n === 0 && /^-[neE]+$/.test(w.value)))
  return rest.length ? rest : null
}

// Does segment k get an expansion on its stdin: a here-string of an expansion (`<<<"$l"`), or an echo/printf of an
// expansion piped in (`echo "$l" | ...`)?
function stdinHoldsExpansion(segs, k, words) {
  for (let j = 0; j < words.length; j++) {
    if (words[j].redirect && /^\d*<<<$/.test(words[j].value) && (words[j + 1]?.value ?? '').includes('$')) return true
  }
  return pipelineUpstream(segs, k).some((j) => (echoArgs(segs[j]) ?? []).some((w) => w.value.includes('$')))
}

// A word that runs a read line as code: eval with an expansion, a shell's -c with an expansion, or an expansion as the
// command word itself (`$l`).
const READ_COMMANDS = new Set(['read', 'mapfile', 'readarray'])
function runsExpansion(args) {
  const ci = commandWordIndex(args)
  if (ci < 0) return false
  const cmd = args[ci].value
  if (cmd.startsWith('$')) return true
  if (cmd === 'eval') return args.slice(ci + 1).some((w) => w.value.includes('$'))
  if (SHELL_NAMES.has(baseName(cmd))) {
    const c = args.findIndex((w, n) => n > ci && /^-[A-Za-z]*c[A-Za-z]*$/.test(w.value))
    return c >= 0 && (args[c + 1]?.value ?? '').includes('$')
  }
  return false
}

// tmux takes an exact command name or alias first, otherwise a prefix that only
// one command name starts with. Measured with tmux 3.6 `list-commands`, the
// words that reach a pane-injecting command are:
//   send-keys:    send send-k send-ke send-key send-keys
//   run-shell:    ru run run- run-s run-sh run-she run-shel run-shell
//   paste-buffer: pa pas past paste paste- pasteb paste-b paste-bu paste-buf paste-buff paste-buffe paste-buffer
//   set-buffer:   setb set-b set-bu set-buf set-buff set-buffe set-buffer
const TMUX_PANE_INJECT_WORDS = new Set([
  'send', 'send-k', 'send-ke', 'send-key', 'send-keys',
  'ru', 'run', 'run-', 'run-s', 'run-sh', 'run-she', 'run-shel', 'run-shell',
  'pa', 'pas', 'past', 'paste', 'paste-', 'pasteb', 'paste-b', 'paste-bu', 'paste-buf', 'paste-buff', 'paste-buffe', 'paste-buffer',
  'setb', 'set-b', 'set-bu', 'set-buf', 'set-buff', 'set-buffe', 'set-buffer',
])

// A .timer or .path unit runs its service later or on a file change, so
// starting, enabling or linking one is a self-timed future run, the same thing
// SCHEDULER_RX denies for systemd-run.
const SYSTEMCTL_ARM_VERBS = new Set([
  'start', 'restart', 'try-restart', 'reload-or-restart', 'try-reload-or-restart',
  'condrestart', 'force-reload', 'enable', 'reenable', 'preset', 'link', 'edit',
  'add-wants', 'add-requires', 'isolate',
])

const SYSTEMCTL_VERBS = new Set([
  'start', 'stop', 'reload', 'restart', 'try-restart', 'reload-or-restart', 'try-reload-or-restart',
  'condrestart', 'condreload', 'condstop', 'force-reload', 'isolate', 'kill', 'clean', 'freeze', 'thaw',
  'set-property', 'bind', 'mount-image', 'service-log-level', 'service-log-target', 'reset-failed', 'whoami',
  'list-units', 'list-automounts', 'list-paths', 'list-sockets', 'list-timers', 'is-active', 'is-failed',
  'status', 'show', 'cat', 'help', 'list-dependencies', 'enable', 'disable', 'reenable', 'preset',
  'preset-all', 'is-enabled', 'mask', 'unmask', 'link', 'revert', 'add-wants', 'add-requires', 'edit',
  'get-default', 'set-default', 'list-unit-files', 'list-machines', 'list-jobs', 'cancel',
  'show-environment', 'set-environment', 'unset-environment', 'import-environment', 'daemon-reload',
  'daemon-reexec', 'log-level', 'log-target', 'service-watchdogs', 'default', 'rescue', 'emergency',
  'halt', 'poweroff', 'reboot', 'kexec', 'soft-reboot', 'exit', 'switch-root', 'suspend', 'hibernate',
  'hybrid-sleep', 'suspend-then-hibernate', 'sleep',
])

// words: output of splitCodeWords. The verb of `systemctl` is the first later
// word that is a systemctl verb (what precedes it is options and their
// values). True when that verb is an arm verb and a later word is a .timer or
// .path unit, or a glob or brace (* ? [ {) that may expand to one: bash
// expands `x.{timer,service}` and systemctl matches `x.*` against loaded
// units. A non-arm verb arms nothing, even if `start x.timer` follows it as
// unit names.
const SYSTEMCTL_VALUE_OPTIONS = new Set([
  '-o', '--output', '-t', '--type', '-p', '--property', '-P', '-M', '--machine', '-H', '--host', '-s', '--signal',
  '-n', '--lines', '--root', '--image', '--image-policy', '--state', '--what', '--job-mode', '--kill-whom',
  '--kill-value', '--timestamp', '--message', '--drop-in', '--when', '--boot-loader-entry', '--boot-loader-menu',
  '--reboot-argument', '--check-inhibitors', '--preset-mode',
])

export function systemctlArmsTimer(words) {
  words = argWords(words)
  for (let i = 0; i < words.length; i++) {
    if (baseName(words[i].value) !== 'systemctl') continue
    let v = -1
    for (let k = i + 1; k < words.length; k++) {
      if (SYSTEMCTL_VERBS.has(words[k].value)) { v = k; break }
      if (SYSTEMCTL_VALUE_OPTIONS.has(words[k].value)) k++
    }
    if (v < 0 || !SYSTEMCTL_ARM_VERBS.has(words[v].value)) continue
    if (words.slice(v + 1).some((w) => w.value.endsWith('.timer') || w.value.endsWith('.path') || w.value.endsWith('.target') || w.brace || /[*?[]/.test(w.value))) return true
  }
  return false
}

// words: output of splitCodeWords. Follows `tmux [global options] cmd ... \; cmd`.
export function tmuxInjectsPane(words) {
  words = argWords(words)
  for (let i = 0; i < words.length; i++) {
    if (baseName(words[i].value) !== 'tmux') continue
    let k = tmuxGlobalOptions(words, i + 1).next
    if (words[k] && TMUX_PANE_INJECT_WORDS.has(words[k].value)) return true
    for (; k < words.length; k++) {
      const v = words[k].value
      if ((v === ';' || v.endsWith(';')) && words[k + 1] && TMUX_PANE_INJECT_WORDS.has(words[k + 1].value)) return true
    }
  }
  return false
}

// --- MCP tools (MCPWRITEGATE1104) -------------------------------------------------------------------------------
// An MCP tool reaches local paths through its own arguments (hooks/mcp-file-targets.mjs names them, by the TOOL's
// name, never the server's). Each path is judged by this gate's own native Write branch, so a protected name added
// there is covered here without a second list. A mover's path, and a directory a file lands in under a name the call
// does not fix, is also denied when it IS, or is above, a directory this gate guards: the store, local-hooks/, a
// scheduled-tasks directory, a Claude config directory (where the self-schedule store lives). A relative path is
// measured against the payload cwd AND the project dir (an MCP server resolves it against its own start cwd).
// This gate runs for sub-agents only; the 'other' class (read, send) is judged as a file (D1, Samu 68033).
function mcpDirDeny(raw, base, opts) {
  const w = String(raw)
  const abs = resolve(base, isHomeWord(w) ? expandHome(w === '~' ? '~/' : w) : w) // card ff8723f2 D1 (review B5): `~<own name>/` too
  const key = pathKey(abs)
  const allowlistPath = opts.allowlistPath ?? DEFAULT_ALLOWLIST_PATH
  const localHooks = join(dirname(allowlistPath), '..', 'local-hooks')
  const guarded = [opts.storeDir ?? DEFAULT_STORE_DIR, dirname(allowlistPath), localHooks, join(homedir(), '.claude')]
  for (const g of guarded) {
    const gk = pathKey(g)
    if (sameKey(key, gk) || underKey(gk, key)) return true
  }
  if (underKey(key, pathKey(localHooks))) return true
  return nameForms(abs).some((f) => SCHEDULE_DIR_PATH_RX.test(f) || STORE_PARENTS.includes(basename(f)))
}

function mcpDecide(name, toolInput, opts) {
  const m = mcpFileTargets(name, toolInput)
  if (!m) return { deny: false }
  if (m.cls !== 'other' && (m.missingPath || m.truncated)) return { deny: true, reason: 'mcp-path' }
  const cwd = opts.cwd ? resolve(String(opts.cwd)) : process.cwd()
  const bases = [...new Set([cwd, opts.projectDir ? resolve(String(opts.projectDir)) : null].filter(Boolean))]
  for (const t of m.targets) {
    for (const base of bases) {
      const v = decide('Write', { file_path: t.path }, { ...opts, cwd: base })
      if (v.deny) return { deny: true, reason: v.reason ? `mcp-${v.reason}` : 'mcp-schedule' }
      // a mover's paths come marked dir (mcp-file-targets.mjs)
      if (m.cls !== 'other' && t.dir && mcpDirDeny(t.path, base, opts)) return { deny: true, reason: 'mcp-dir' }
    }
  }
  // A base INSIDE a directory this gate guards (Dani 68255): there every bare name is a path into it, so the bare
  // leaves the classifier left out go through the native Write branch too. Outside one this costs nothing.
  if (m.bare?.length) {
    for (const base of bases) {
      if (!mcpBaseInsideGuarded(base, opts)) continue
      for (const b of m.bare) {
        const v = decide('Write', { file_path: b }, { ...opts, cwd: base })
        if (v.deny) return { deny: true, reason: v.reason ? `mcp-${v.reason}` : 'mcp-schedule' }
      }
    }
  }
  return { deny: false }
}

function mcpBaseInsideGuarded(base, opts) {
  const key = pathKey(base)
  const allowlistPath = opts.allowlistPath ?? DEFAULT_ALLOWLIST_PATH
  const guarded = [opts.storeDir ?? DEFAULT_STORE_DIR, dirname(allowlistPath), join(dirname(allowlistPath), '..', 'local-hooks')]
  if (guarded.some((g) => underKey(key, pathKey(g)))) return true
  return nameForms(base).some((f) => SCHEDULE_DIR_PATH_RX.test(f) || f.split('/').some((s) => STORE_PARENTS.includes(s)))
}

// Shell code inside a command, with its heredoc readings.
function decideCode(code, opts) {
  for (const r of heredocReadings(code)) {
    const alt = decide('Bash', { command: r }, opts)
    if (alt.deny) return alt
  }
  return decide('Bash', { command: code }, opts)
}
function decide(toolName, toolInput, opts = {}) {
  const name = String(toolName ?? '')
  if (SELF_PACE_TOOLS.has(name)) return { deny: true }
  if (/^mcp__/i.test(name)) return mcpDecide(name, toolInput, opts)
  // Native file tools writing the self-schedule store would bypass any Bash regex.
  if (name === 'Write' || name === 'Edit' || name === 'MultiEdit' || name === 'NotebookEdit') {
    const fp = String(toolInput?.file_path ?? toolInput?.notebook_path ?? '')
    if (SCHEDULE_STORE_RX.test(fp)) return { deny: true }
    if (fileToolTargetsAllowlist(toolInput, opts.allowlistPath, opts.cwd)) return { deny: true, reason: 'egress-allowlist' }
    if (fileToolTargetsProtectedStoreFile(toolInput, opts.storeDir, opts.cwd)) return { deny: true, reason: 'protected-store-file' }
    // ...and the dashboard's schedule store, which the runner turns into turns
    if (scheduleDirPathDenied(fp, opts.cwd, opts.projectRoot ?? PROJECT_ROOT)) return { deny: true }
  }
  if (name === 'Bash') {
    // Line continuations are resolved ONCE here, the way the shell lexer does it (joinShellLines, the one
    // shared join); every helper below joins again on its own entrance, which is a no-op on this text.
    // A reading the joiner is not sure of (unterminated quote or heredoc, a continuation inside backticks
    // or arithmetic) must not let anything through: with a backslash-newline in the command, DENY.
    const joinInfo = {}
    const command = joinShellLines(String(toolInput?.command ?? ''), joinInfo)
    if (!joinInfo.exact && /\\\n/.test(String(toolInput?.command ?? ''))) return { deny: true, reason: 'ambiguous-continuation' }
    // The schedule surface is judged on the command BEFORE the payload and
    // commit-message blanking below: that blanking is regex-based and trusts a
    // `-d` wherever it appears (`python3 -c CODE -d URL` would blank the URL),
    // so this check does its own grammar-aware data removal instead.
    if (scheduleSurfaceDeny(command, opts)) return { deny: true }
    // Strip -d/--data payloads on the WHOLE command BEFORE splitting. A payload is
    // data, not an invocation; and since splitSegments is NOT quote-aware, a shell
    // separator (; && | &) INSIDE a dispatch body would otherwise orphan a fragment
    // that false-matches. Stripping first blanks the body (incl. any separators in
    // it), so the URL/method args still match but the body text never does. A
    // separator OUTSIDE the payload still splits, so `curl -d '' x ; crontab -r`
    // is still caught.
    const safeCommand = stripProseArguments(stripDataPayloads(stripGitCommitMessages(stripHeredocBodies(command))))
    // Per-segment so an unrelated token elsewhere in a compound command cannot
    // turn a legit read (store inspection, schedule-API GET) into a false deny.
    const naiveSegs = splitSegments(safeCommand)
    const cdStore = commandEntersStore(safeCommand)
    // Every check below runs on the naive segments AND on maskedSegments (card 0bb35172, finding 3660cf43 B4): the
    // masked pass is cut where the SHELL cuts (never inside a quote) and has the literal text blanked, so a quoted
    // newline or `;` can no longer split the dangerous pair in two. It only ADDS segments: nothing below `continue`s
    // or allows because of it, and it is not skipped when the lexer is unsure of its reading.
    for (const seg of [...naiveSegs, ...maskedSegments(safeCommand)]) {
      // Match the self-pace bash patterns against the shell-normalised segment so a
      // `\/loop` / `$IFS/loop` evasion (which bash resolves to `/loop` at exec) is
      // still caught; the scheduler/store/API checks below use the RAW seg (scoped).
      //
      // These stay on the NAIVE segments ON PURPOSE. They are unanchored, so a
      // quoted region is not a hiding place for them -- and the naive scan is
      // what catches a real `subprocess.run(['tmux','send-keys',...])` inside a
      // heredoc body (measured 2026-08-05). Quote-aware segments here would have
      // dropped the detection of this gate's own founding incident vector.
      if (SELF_PACE_BASH_PATTERNS.some((re) => re.test(normalizeShellEvasion(seg)))) return { deny: true }
      // self-schedule store: block WRITE only (a read/grep is legit diagnostics)
      if (SCHEDULE_STORE_RX.test(seg) && WRITE_INTENT_RX.test(seg)) return { deny: true }
      // dashboard schedule API: block WRITE methods only (GET list/pending is legit)
      if (SCHEDULE_API_RX.test(seg) && HTTP_WRITE_RX.test(seg)) return { deny: true }
    }
    // The egress-allowlist and protected-store NAME rules read a text where the body of a fleet messaging helper
    // (bash <abs>/agent-msg.sh|agent-msg-close.sh - <<'MSG'), in an otherwise grammar-clean command, is blanked: that
    // body is the message payload, often a quote of the gate's own deny text, not a file write (card 8f2b9470). Every
    // check above still ran on the full command, so a tmux/at reference or a protected write OUTSIDE such a body is
    // unaffected (F9 stays DENY).
    const nameSafeCommand = stripFleetMessageBodies(safeCommand)
    const nameReadings = [splitSegments(nameSafeCommand), maskedSegments(nameSafeCommand)]
    // EGRESSFP1106 (a) (upstream): the segments the shell runs, a `|` or `;` inside a quoted pattern is no separator.
    // It is a THIRD reading next to the two above, never instead of them: the naive cut only ever cuts more, so
    // anything it denies stays denied. Only this reading carries the definite assignments (EGRESSFP1106 (b)): a
    // variable the command provably sets to a literal is read as that literal in it, and only in it.
    const protSplit = protectedSplit(nameSafeCommand)
    const definite = protSplit.quoteAware ? definiteAssignments(protSplit) : null
    if (protSplit.quoteAware) nameReadings.push(protSplit.segs)
    const protectedCtx = protectedContext([...naiveSegs, ...protSplit.segs], opts.allowlistPath, opts.cwd)
    // the name spelled anywhere, also split by quotes or a backslash (RIPGREP_CONFIG_PAT""H= is the same variable)
    protectedCtx.rgConfigNamed = RG_CONFIG_ENV_RX.test(safeCommand.replace(/\$(?=['"])|["'\\]/g, ''))
    // HOME as a bare word anywhere (HOME=, export/unset/read HOME, for HOME in ...), also split by quotes: the command
    // may change it, so neither $HOME nor ~ is the real home in it (EGRESSHOME1106)
    protectedCtx.homeTouched = HOME_TOUCH_RX.test(safeCommand.replace(/\$(?=['"])|["'\\]/g, ''))
    // the command can make a reader name run another command: no segment of it is a plain read (GATESHADOW1130/1210)
    protectedCtx.shadowed = readerShadowed(safeCommand)
    // ORDER OF THE THREE STORE CHECKS (card bb81ffdf, v1.46.1 merge). Each one denies on its own, so the order
    // changes only WHICH reason a denied command gets, never whether it is denied. The protected-store checks
    // run first, over every segment of both readings, then the egress-allowlist check: since v1.46.1 the
    // allowlist check also reads globs and unresolved words (protectedMention), so run first it took over
    // the reason of a plain protected-store write (`rm store/*`, `: ${x:=v}` before a write) and told the
    // agent about the allowlist instead of the file it named.
    // 1. The other store files that gate the sub-agent (c556a35a): matched by name only.
    for (const segs of nameReadings) {
      for (const seg of segs) {
        if (!protectedStoreBashSegmentAllowed(seg, protectedCtx)) return { deny: true, reason: 'protected-store-file' }
      }
    }
    // 2. ...including a glob that reaches one without spelling it (card bba8ca34 R1, B3). Judged on the
    // segments the SHELL sees (a `|` inside a quoted regex does not split), not on the naive cut: a
    // `grep -E "a|b" store/*.json` must stay a read. When the quoting cannot be resolved the naive cut
    // is used instead (doubt scans more).
    let globSegs = null
    try { globSegs = shellSegments(safeCommand, opts) } catch { /* unresolvable: the naive cut below */ }
    for (const seg of (globSegs ? globSegs.map((g) => g.text) : naiveSegs)) {
      if (!protectedStoreGlobSegmentAllowed(seg, { cdStore })) return { deny: true, reason: 'protected-store-file' }
    }
    // 2b. The inbound signature key (HMACINBOUND1125): a secret, so not even a read. After 1-2 (card 31fbe508
    // GO6 N3): a protected-store write that also globs onto the key keeps its own reason; deny either way. Upstream reads it on the
    // quote-aware segments only; we also read the masked one, and the naive cut too when the quote-aware reading is
    // missing (card 31fbe508 GO6 N3: the naive cut splits inside quotes, so its quoted regexes looked like globs).
    // The definite assignments belong to the quote-aware one (the third) only. The made words (SIGNKEYGATE1223) are read
    // where upstream reads the key: on the quote-aware segments, or on the naive cut when there are none.
    const dots = globsMatchDots(safeCommand)
    for (const [r, segs] of nameReadings.entries()) {
      if (r === 0 && protSplit.quoteAware) continue
      const upstreamReading = r === (protSplit.quoteAware ? 2 : 0)
      const byIdx = definite !== null && r === 2 ? definite : null
      for (const [idx, seg] of segs.entries()) {
        const value = byIdx ? byIdx[idx] : undefined
        const keyAllowed = upstreamReading
          ? inboundSigKeyBashSegmentAllowed(seg, value, false, false, protSplit.fragments?.[idx] ?? false, dots)
          : inboundSigKeyWrittenAllowed(seg, value)
        if (!keyAllowed) return { deny: true, reason: 'inbound-sig-key' }
        if (!tvmiReceiptKeyBashSegmentAllowed(seg, byIdx ? byIdx[idx] : undefined)) return { deny: true, reason: 'tvmi-receipt-key' }
      }
    }
    // 3. The egress allowlist and the extra hooks: a plain read only (EGRESSSELFEDIT824).
    for (const [r, segs] of nameReadings.entries()) {
      // each reading follows the cds on its own, from the caller's cwd (protectedCtx.cwds keeps every cwd passed)
      protectedCtx.cwd = protectedCtx.cwds[0]
      // the definite assignments belong to the quote-aware reading (the third) only; the others read a variable as any text
      const byIdx = definite !== null && r === 2 ? definite : null
      for (const [idx, seg] of segs.entries()) {
        protectedCtx.definite = byIdx ? byIdx[idx] : undefined
        if (!allowlistBashSegmentAllowed(seg, protectedCtx)) return { deny: true, reason: 'egress-allowlist' }
        cwdAfterSegment(seg, protectedCtx)
        if (!protectedCtx.cwds.includes(protectedCtx.cwd)) protectedCtx.cwds.push(protectedCtx.cwd)
      }
    }
    protectedCtx.definite = undefined
    // The scheduler check is the ANCHORED one -- it fires on what sits at a
    // segment START -- so it is the one a fake segment boundary can mislead, and
    // the only one that gets quote-aware segments. Preserve the legacy null fallback,
    // except for shell-dependent dollar quoting, which cannot use read exemptions.
    // The mask leaves the body of a heredoc visible when its owner EXECUTES it (bash <<'EOF', python3 - <<'PY',
    // ssh box <<'EOF'): that body is code, and the anchored check must see it. A reading the lexer is not sure of
    // (joinInfo.exact false) falls back to the naive segments, like an unresolvable mask: doubt scans more.
    const diagnostic = {}
    const heredocBodies = []
    const masked = maskInertLiterals(safeCommand, heredocBodies, false, diagnostic, { keepRunBodies: true })
    if (diagnostic.reason === 'ambiguous-dollar-quote') return { deny: true, reason: diagnostic.reason }
    // The transient-unit exemption lifts ONLY the scheduler-binary deny, and only for a
    // command that is one single transient-unit invocation; every check above still ran.
    const transientUnitOk = transientUserUnitAllowed(String(toolInput?.command ?? ''))
    // F21: a case pattern's `)` is a segment boundary here too (`case a in a) crontab -r;; esac`). An added list only.
    const plainText = masked == null || !joinInfo.exact
    const scanned = plainText ? safeCommand : masked
    const cased = caseBranchesDeep(scanned)
    const caseSegs = cased === scanned ? [] : plainText ? splitSegments(cased) : anchoredSegments(cased, heredocBodies)
    for (const seg of [...(plainText ? naiveSegs : anchoredSegments(masked, heredocBodies)), ...caseSegs]) {
      // scheduler binaries: deny the exec/submit forms, allow pure read-listing
      if (SCHEDULER_RX.test(seg) && !SCHEDULER_READ_RX.test(seg) && !transientUnitOk) return { deny: true }
    }
    // ...and the same rule on the dequoted command word of each code segment
    const dequoted = dequotedSchedulerDeny(String(toolInput?.command ?? ''), opts.vars)
    if (!transientUnitOk && dequoted.deny) return { deny: true }
    // Shell code handed to another shell (sh -c, eval, here-strings, heredocs,
    // tmux -c) is decided recursively; quoted, it was blanked above. The RAW
    // command is used: safeCommand blanks heredoc bodies and data payloads.
    const rawCommand = String(toolInput?.command ?? '')
    const depth = opts.depth ?? 0
    const bodies = []
    if (substitutionInCommandPosition(rawCommand, { bodies })) return { deny: true, reason: 'dynamic-command' }
    // the code of each outermost substitution is a command of its own (scanShellCode does not look inside one)
    for (const body of bodies) {
      if (depth >= 4) return { deny: true, reason: 'shell-code-depth' }
      const inner = decideCode(body, { ...opts, depth: depth + 1, vars: dequoted.vars })
      if (inner.deny) return { deny: true, reason: inner.reason ?? 'shell-code' }
    }
    // A fleet messaging helper's body is message data, not code (card 8f2b9470), so the recursive scan does not
    // decide it again -- but only with a QUOTED tag (no $( ) or backtick expansion in the body) and only for the
    // lone `bash <root>/scripts/agent-msg.sh|agent-msg-close.sh ... -` call (ownsFleetMessage: nothing before it,
    // nothing after the terminator). An unquoted tag keeps the body in the scan (card bb81ffdf, BE-19, Brainy 8342).
    const scan = scanShellCode(stripFleetMessageBodies(rawCommand, { quotedOnly: true }))
    for (const code of scan.codes) {
      if (code.ansi) return { deny: true, reason: 'shell-code' }
      if (depth >= 4) return { deny: true, reason: 'shell-code-depth' }
      const inner = decideCode(code.value, { ...opts, depth: depth + 1, vars: dequoted.vars })
      if (inner.deny) return { deny: true, reason: inner.reason ?? 'shell-code' }
    }
    if (scan.bad) return { deny: true, reason: 'shell-code' }
    // tmux command shortcuts and `tmux a \; send-keys` chains
    for (const seg of codeSegments(rawCommand)) {
      const words = splitCodeWords(seg.own)
      if (words != null && (tmuxInjectsPane(words) || systemctlArmsTimer(words))) return { deny: true }
    }
  }
  return { deny: false }
}

const GATE_MSG =
  'Self-pace TILTOTT (governance hard-gate). Sub-agentkent NEM utemezhetsz sajat ' +
  'jovobeli turn-t: se ScheduleWakeup/Cron*/RemoteTrigger, se tmux send-keys, se ' +
  'scheduled_tasks.json iras, se /api/schedules iras (semmilyen klienssel: curl, python, node, ' +
  'wget, httpie...; olvasasra csak a `curl -q -s -H "Authorization: Bearer $(cat <TOKEN>)" ' +
  'http://...` GET megy at: -q ELSO argumentumkent, <TOKEN> pedig SZO SZERINT a repo-gyoker abszolut ' +
  '<repo>/store/.dashboard-token, vagy a sajat <repo>/agents/<nev>/.dashboard-token utja -- relativ ut, ~ vagy ' +
  '$HOME nem), se ~/.claude/scheduled-tasks/ iras (olvasni ls/cat/grep/sed -n lehet, ' +
  'de NE cd-vel a store-ba -- abszolut uttal hivatkozz ra), se schedule-registry-cli register/unregister ' +
  '(csak status es verify), se utemezes-tabla SQL-iras vagy a claudeclaw.db fajl felulirasa, ' +
  'se /loop self-pace. ' +
  'Kivetel: hosszu tesztfutashoz EGYETLEN azonnali, idozito nelkuli `systemd-run --user --collect -p RuntimeMaxSec=<1..7200> [--unit=NEV] <parancs>` megengedett, onallo parancskent (--on-*/--timer-property, -E/--setenv/Environment=, claude, utemezo, tmux, sleep es /api/ nelkul). ' +
  'Ha csak egy dokumentumot irsz, ami az utemezo API-t vagy a store-t emliti ' +
  '(jegyzet, review-tervezet): a nativ Write tool-lal ird, a store-on kivuli utra -- az atmegy; ' +
  'egy fajlba iranyitott heredoc (cat <<EOF > fajl) nem. Utemezest a fo agenstol kerj inter-agent uzenetben. ' +
  'Input-vezerelt ' +
  'vagy: csak az operator (channel) vagy egy peer (inter-agent) uzenete inditson. Ha varakozol, ' +
  'maradj idle a prompt-on -- a beerkezo uzenet majd ujrainditja a turn-t. SOHA ne valaszolj ' +
  'magadnak es SOHA ne dontsd el az operator helyett egy hozza intezett kerdest.'

const DYNAMIC_COMMAND_GATE_MSG =
  'Self-pace kapu: a parancs NEVE helyettesitesbol jon ($(...), backtick vagy <(...)), igy a kapu nem latja, ' +
  'mi fut: a $(echo X) az X-et futtatja. Fail-closed: TILTVA. Ird ki a parancsot szo szerint; a ' +
  'helyettesites argumentumkent vagy idezve tovabbra is szabad.'

const ALLOWLIST_GATE_MSG =
  'Egress-engedelylista TILTOTT (governance hard-gate). Sub-agentkent NEM irhatod a ' +
  'store/egress-allowlist.json-t: ez a kapu RAD vonatkozik. Ha egy domain kell, kerd a fo ' +
  'agenst (inter-agent uzenet: domain + miert); o a gazda jovahagyasaval veszi fel. ' +
  'Ugyanigy NEM irhatod a store/extra-hooks.json-t es a local-hooks/ alatti szkripteket (minden ' +
  'sub-agens hookjai): ha kell egy, kerd a fo agenst. ' +
  'Olvasni szabad: cat / grep / jq a fajlra (ertelmezo -- python, node -- nem).'

const MCP_GATE_MSG =
  'MCP-eszkoz ut-argumentuma TILTOTT (MCPWRITEGATE1104, sub-agensre): a hivas egy utja az utemezo store-t, a ' +
  'scheduled-tasks/ vagy egy Claude config-konyvtarat, az egress-allowlistet, a local-hooks/-t vagy egy vedett store-fajlt ' +
  'eri el (irva, mozgatva, vagy ismeretlen nevu fajlt teve bele), vagy egy ismert fajl-iro MCP-eszkoz ut nelkul a szerver ' +
  'alapertelmezett helyere irna. Adj meg kifejezett, a munkakonyvtaradon beluli celutat es egyszeru fajlnevet; ha vedett ' +
  'fajl kell, kerd a fo agenst.'

const INBOUND_SIG_KEY_GATE_MSG =
  'Titok TILTOTT (governance hard-gate, HMACINBOUND1125). A store/.inbound-sig-key a dashboard kulcsa, amellyel az ' +
  'uzenetsor sorait alairja: aki ismeri, a gazda hangjan tud uzenetet alairni. Sub-agentkent se olvasni, se irni, se ' +
  'masolni nem szabad, egyetlen paranccsal sem. Csak a dashboard-szerver es a csatorna-koordinator olvassa. Ha az ' +
  'alairassal gond van (sig_ok false, untrusted gazda-sor), szolj a fo agensnek (inter-agent uzenet), ne a fajlt nezd meg.'

// Card 2f7a4237: the brace readings only deny, so an agent stopped by mistake is told how to go on.
const BRACE_NAME_HINT =
  ' A megallitas oka: a parancs kapcsos zarojeles reszebol egy vedett fajl neve is kijohet. Ha nem azt celzod, a zarojel es ' +
  'a csillag helyett ird ki beture a teljes utat (literalis ut, fajlonkent kulon), es futtasd ujra.'

const PROTECTED_STORE_GATE_MSG =
  'Vedett store-fajl TILTOTT (governance hard-gate). Sub-agentkent NEM irhatod a ' +
  'store/egress-vendor-hosts.json, store/egress-vendor-hosts-<agent>.json, store/config-overrides.json, store/bash-sandbox-write-paths.json, store/bash-sandbox-hosts.json, ' +
  'store/email-standing-recipients.json, store/email-standing-templates.json, store/seeme-internal-numbers.json, store/agent-send-exceptions.json, store/tool-path-gate.json, store/.approval-bot-token es store/.approval-bot-key ' +
  'fajlt: mindegyik RAD vonatkozo kapu beallitasa. ' +
  'Ha valtoztatas kell, kerd a fo agenst (inter-agent uzenet: mit es miert); o a gazda ' +
  'jovahagyasaval irja. Olvasni szabad: cat / grep / jq a fajlra (ertelmezo -- python, node -- nem).'

function allow() { process.exit(0) }

function deny(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  }))
  process.exit(0)
}

function isInvokedDirectly() {
  try {
    const self = realpathSync(fileURLToPath(import.meta.url))
    const entry = process.argv[1] ? realpathSync(process.argv[1]) : ''
    return self === entry
  } catch {
    return false
  }
}

// The hook entry. PreToolUse reads exit 2 as "block", exit 0 as "allow" (unless
// a deny is printed) -- and exit 1, or a hook killed by the harness timeout, as
// a NON-blocking error: the tool call runs as if the gate had not been there.
// So nothing on this path may end in a crash or a hang:
//   - the decision runs in a worker thread with a deadline; a decision that
//     throws, never answers, or outlives the deadline (a pathological regex
//     backtrack blocks a thread, it cannot be interrupted from inside) is a
//     DENY, printed by the main thread, which stays responsive;
//   - uncaughtException / unhandledRejection on the main thread deny as well.
// Measured cost of the worker: about +100 ms per call (whole hook process,
// median of 20 runs: 200 ms vs 100 ms without it, node 22, Linux).
//
// Stated exception: stdin that is not JSON still ALLOWS (unchanged). It comes
// from the harness, not from the agent, and a gate that blocks every tool on a
// harness glitch takes the whole fleet down (hook-exit-code-invariant pins it).
const DECISION_DEADLINE_MS = Math.min(5000, Math.max(100, Number(process.env.SELF_PACE_GATE_DEADLINE_MS) || 5000))

const FAIL_CLOSED_MSG = (why) => 'Self-pace kapu: belso hiba vagy idotullepes a vizsgalat kozben ' +
  `(${String(why).slice(0, 200)}). Fail-closed: a hivas nem vizsgalhato, ezert TILTVA. ` + GATE_MSG

function decideInWorker(toolName, toolInput, opts = {}) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL(import.meta.url), {
      workerData: { selfPaceGateWorker: true, toolName, toolInput, opts },
    })
    const timer = setTimeout(() => {
      w.terminate()
      reject(new Error(`decision exceeded ${DECISION_DEADLINE_MS} ms`))
    }, DECISION_DEADLINE_MS)
    w.once('message', (m) => {
      clearTimeout(timer)
      w.terminate()
      if (m?.ok === true && typeof m.deny === 'boolean') resolve(m)
      else reject(new Error(m?.error ?? 'malformed verdict from the decision worker'))
    })
    w.once('error', (e) => { clearTimeout(timer); reject(e) })
    w.once('exit', (code) => { clearTimeout(timer); reject(new Error(`decision worker exited ${code} without a verdict`)) })
  })
}

if (!isMainThread && workerData?.selfPaceGateWorker) {
  try {
    const verdict = gateDecision(workerData.toolName, workerData.toolInput, workerData.opts ?? {})
    parentPort.postMessage({ ok: true, deny: verdict.deny === true, reason: verdict.reason, error: verdict.error })
  } catch (err) {
    parentPort.postMessage({ ok: false, error: String(err?.stack ?? err) })
  }
} else if (isMainThread && isInvokedDirectly()) {
  // HOOKVERDICT1202: the main branch ran. The launcher lets an exit 0 through only with this mark. Loaded here, not
  // statically: a missing helper leaves no mark (the launcher then denies), it never breaks the gate itself.
  try { (await import('./hooks/gate-verdict.mjs')).markGateEntered() } catch { /* no helper, no mark */ }
  process.on('uncaughtException', (err) => deny(FAIL_CLOSED_MSG(err?.message ?? err)))
  process.on('unhandledRejection', (err) => deny(FAIL_CLOSED_MSG(err?.message ?? err)))
  let payload
  try {
    payload = JSON.parse(readFileSync(0, 'utf-8'))
  } catch {
    allow() // malformed/empty input must never break the agent's tool calls
  }
  try {
    const selfAgent = selfAgentFromProjectDir(process.env.CLAUDE_PROJECT_DIR)
    // MCP fast path: a call that names no local path (and is not a known writer missing one) needs no worker
    const mcp = mcpFileTargets(payload?.tool_name, payload?.tool_input)
    if (mcp && mcp.targets.length === 0 && !mcp.missingPath && !mcp.truncated && !mcp.bare.length) allow()
    const verdict = await decideInWorker(payload?.tool_name, payload?.tool_input, { cwd: payload?.cwd, selfAgent, projectDir: process.env.CLAUDE_PROJECT_DIR || null })
    if (verdict.error) deny(FAIL_CLOSED_MSG(verdict.error.split('\n')[0]))
    if (verdict.deny) {
      const hint = /^(?:inbound-sig|tvmi-receipt)-key$/.test(verdict.reason) && String(payload?.tool_input?.command ?? '').includes('{') ? BRACE_NAME_HINT : ''
      deny((verdict.reason === 'egress-allowlist' ? ALLOWLIST_GATE_MSG
        : verdict.reason === 'dynamic-command' ? DYNAMIC_COMMAND_GATE_MSG
        : verdict.reason === 'protected-store-file' ? PROTECTED_STORE_GATE_MSG
        : verdict.reason === 'inbound-sig-key' ? INBOUND_SIG_KEY_GATE_MSG
        : String(verdict.reason ?? '').startsWith('mcp-') ? MCP_GATE_MSG : GATE_MSG) + hint)
    }
    allow()
  } catch (err) {
    deny(FAIL_CLOSED_MSG(err?.message ?? err))
  }
}
