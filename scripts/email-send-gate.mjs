#!/usr/bin/env node
// PreToolUse hard-gate: blocks outbound email-send for sub-agents.
//
// Governance control (Szabi 2026-06-25, after the Boni incident: a sub-agent
// autonomously emailed a fabricated address asking for money in Szabi's name).
// Sub-agents may NOT send outbound email; any email must be routed through the
// main agent (Marveen) for approval -- only Marveen retains email-send.
//
// STATED LIMIT (msg 14298): this gate catches the ACCIDENTAL send, not a
// determined evader. Static analysis of arbitrary interpreter code is
// undecidable, so a sub-agent CAN send through interpreter code the patterns
// do not model -- the premise "a sub-agent cannot send outbound" does NOT
// hold against intent, only against accident. The exec-heuristic below covers
// the naive shapes (process-spawn plus a known mailer name in one code
// string) and claims no more. Our sub-agents are not adversaries; if that
// assumption ever changes, this gate is the wrong tool.
//
// Why a hook and not a permissions deny-list: the hook is version- and
// mode-independent, and it can analyze command CONTENT (the Bash send-shape
// heuristics below), which a name/prefix deny rule cannot express.
// CORRECTION (SKIPDENY910, measured 2026-09-10): this comment used to claim
// that --dangerously-skip-permissions BYPASSES the settings.json deny list.
// That is false on every CLI version we measured (2.1.63, 2.1.110, 2.1.267;
// marker-file ground truth, deny arm vs no-deny control, -p AND interactive
// TUI): the deny list IS enforced under the flag, and a tool-name deny is
// enforced by removing the tool from the session entirely. The hook remains
// the primary gate anyway -- future CLI behavior is not a contract, and the
// deny list stays a second, independent layer, not the load-bearing one.
//
// This file is wired into every sub-agent's .claude/settings.json by
// writeAgentSettingsFromProfile() (agent-scaffold.ts), guarded by
// name !== MAIN_AGENT_ID, and re-applied on every spawn (respawn-safe).

import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, isAbsolute, join, normalize, posix, resolve } from 'node:path'
import { homedir, userInfo } from 'node:os'
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads'

// HOOKDEPLOAD1008: the ledger module is a DYNAMIC import. As a static import, a
// broken recipient-ledger.mjs (a syntax error, a conflicted merge, a missing
// export) failed the module link before any line of this file ran: node exited
// 1, which PreToolUse treats as NON-blocking, so EVERY call went through
// unchecked -- the send_email deny included, which never needs the ledger.
// Now the failure is kept, only a decision that needs the ledger hits it, and
// that one fails closed at the entrypoint (exit 2, the reason on stderr).
let loadLedger, isVerifiedIn, splitAddresses, parseAddresses, SOURCE_HELP
let LEDGER_LOAD_ERROR = null
try {
  ({ loadLedger, isVerifiedIn, splitAddresses, parseAddresses, SOURCE_HELP } = await import('./recipient-ledger.mjs'))
  const missing = Object.entries({ loadLedger, isVerifiedIn, splitAddresses, parseAddresses })
    .filter(([, fn]) => typeof fn !== 'function').map(([name]) => name)
  if (missing.length) throw new Error(`missing export: ${missing.join(', ')}`)
} catch (err) {
  LEDGER_LOAD_ERROR = err
  const unavailable = () => { throw new Error(`recipient-ledger.mjs did not load: ${err?.message ?? err}`) }
  loadLedger = isVerifiedIn = splitAddresses = parseAddresses = unavailable
  SOURCE_HELP = '(a ledger modul nem toltheto be)'
}

// Bash command patterns that send mail. SUBGATEPOZ822 (2026-08-22): these are
// no longer the primary trigger -- they matched CONTENT anywhere in the
// command string, and the header's old premise ("a sub-agent has no
// legitimate need to invoke these") broke measurably: the developer of the
// mail tooling IS a sub-agent, and the gate blocked the delivery of the
// mail-gate fix three times in one afternoon (commit message, PR body,
// card-comment sqlite write), plus five more content hits across the fleet
// the same day. The primary trigger is now isSendInvocation() below
// (command-position analysis); this list remains ONLY as the conservative
// fallback when a command cannot be tokenized (unbalanced quote) -- on
// unparseable input the gate behaves exactly as before, never weaker.
const SEND_PATTERNS = [
  /support-mail\/send\.py/i,
  /\bsend\.py\b/i,
  /api\.resend\.com/i,
  /\bresend\b[^\n]*\b(email|send|message)\b/i,
  /\bsendmail\b/i,
  /\bmsmtp\b/i,
  /\bswaks\b/i,
  /\bsmtplib\b|SMTP\s*\(/i,
  /\bmail\.send\b|\bsendEmail\b/i,
  // graph-mail.ts (PR #668, M365/Exchange Online client-credentials mailbox):
  // its CLI is `tsx scripts/graph-mail.ts send ...`, which none of the above
  // patterns catch (no "sendmail"/"mail.send" substring). Also gate any direct
  // call to the exported sendMail() (e.g. a one-off `node -e`/`tsx -e` that
  // imports the module without going through the CLI).
  // graph-forward (Brainy 2958): the CLI gained `forward`, and on an unparseable
  // command the subcommand cannot be located, so ANY mention of graph-mail counts
  // (it used to need the word `send` after it). Same literal as the python twin's
  // _FALLBACK_LITERALS, which had no graph-mail at all (T3).
  /\bgraph-mail\b/i,
  /\bsendMail\s*\(/i,
  /\bforwardMail\s*\(/i,
]

// --- command-position analysis (SUBGATEPOZ822) ------------------------------
// Ported from scripts/hooks/outgoing-copy-gate.py (KAPUHATOKOR822, PR #1042,
// two adversarial rounds): quote-aware tokenization, then the INVOKED program
// of each pipeline/sequence segment decides. A quoted token keeps its
// POSITION, so a quoted provider URL in curl argument position still fires
// (the normal way curl is written), while the same domain inside a quoted -d
// payload stays content (the target pattern is anchored to the token start).
// Wrapper-shell -c strings recurse; interpreter code-string arguments
// (python -c / node -e) are scanned for code-level send calls -- code handed
// to an interpreter IS operation, not content.
// Order-independent heredoc stripping (round 3, msg 14286): the rest of
// the intro line (e.g. a redirect after the marker) is command text and
// is KEPT -- only the body is cut. Without this, marker-first spellings
// leaked the body into command position (FP), and dropping the intro
// would have lost a heredoc-fed real sender (FN).
// CCDA9C57: the marker may be quoted -- WORD, 'WORD', "WORD" or \WORD (quoted = no expansion in the
// body) -- and the quote pair must match: `<<"EOF'` and `<<'EOF` are not markers. The quote is
// checked by lookahead and left to the rest of the opening line, so group 1 (the opening line)
// and group 2 (the bare WORD, the closing line) keep their numbers for every user of the match
// (the body is cut at m.index + m[1].length + 1 .. m.index + m[0].length - m[2].length). Mirrors
// _HEREDOC in hooks/outgoing-copy-gate.py.
const HEREDOC_RE = /(<<-?\s*(?:'(?=\w+')|"(?=\w+")|\\|(?!['"\\]))(\w+)[^\n]*)\n(?:[\s\S]*?\n)??\2(?=\s|$)/g
// CCDA9C57-R1 (A1): with `<<-` the shell strips LEADING TABS from the closing line, so a TAB-indented marker
// closes the heredoc (and may be the very first body line). Same groups as HEREDOC_RE; heredocAt picks it.
// Mirrors _HEREDOC_DASH / _heredoc_at in hooks/outgoing-copy-gate.py.
const HEREDOC_DASH_RE = /(<<-\s*(?:'(?=\w+')|"(?=\w+")|\\|(?!['"\\]))(\w+)[^\n]*)\n(?:[\s\S]*?\n)??\t*\2(?=\s|$)/y
// CCDA9C57: a quoted marker (a quote or a backslash right after `<<` / `<<-`) means the shell
// expands nothing in the body.
const HEREDOC_QUOTED = /^<<-?\s*['"\\]/
const ENV_ASSIGN = /^[A-Za-z_][A-Za-z_0-9]*=/
// KWSPLIT924: shell reserved words that put the NEXT word in command position.
// Stripped only at the head of a segment, never used as separators -- see the
// full rationale at _CMD_POSITION_KEYWORDS in outgoing-copy-gate.py (the python
// twin); the shared send-invocation-cases.json binds the two copies.
const CMD_POSITION_KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '{', '}', '!', 'always'])
const SENDER_PROG = /^(sendmail|msmtp|swaks)$/i
// MAILGATEAPIB1027: mail / mailx / s-nail send when given an address, a subject, a cc/bcc/from/attach option or
// any operand (a recipient); with none of these (`mail`, `mail -f mbox`, `mail -u user`) they read mail.
// Mirrors _MAIL_PROG / _mail_prog_sends in hooks/outgoing-copy-gate.py.
const MAIL_PROG = /^(mail|mailx|s-nail)$/i
const MAIL_SEND_OPT = /^-[A-Za-z]*[sbcrtaAq]/
const CURL_SMTP = /^(?:smtps?:\/\/|--mail-(?:rcpt|from)(?:=|$))/i
function mailProgSends(rest) {
  let skip = false
  for (const t of rest) {
    if (skip) { skip = false; continue }
    if (t.includes('@')) return true
    if (t === '-f' || t === '-u') { skip = true; continue }
    if (t.startsWith('-')) {
      if (MAIL_SEND_OPT.test(t)) return true
      continue
    }
    return true
  }
  return false
}

// KNOWNLIMITS1127 (card 31fbe508, U1b): mail clients outside mail / mailx. mutt / neomutt send unless the WHOLE line is
// exactly `mutt -f <literal mailbox>` as a command's first word (nothing that could feed or wrap it); himalaya,
// gws and osascript (Mail + send) read the words. The line's texts (this one and every outer one of a nested string)
// are in muaCtx; each entry caches its two verdicts, so a line costs one linear scan however many heads it has.
const MUA_PROG = /^(mutt|neomutt)$/i
const MUA_PLAIN = /^[^\s$`(){}[\]*?;&|<>\\'"]+$/
const MUA_INPUT = /[|<(){}'"`#]|\b(?:xargs|exec|env|command)\b/i // a quote too: the words come dequoted
const MUA_WORD = /(?:neo)?mutt/gi
const MUA_FIRST_TAIL = /mutt[ \t]+-f[ \t]+(?!-)[^\s$`(){}[\]*?;&|<>\\'"#]+[ \t]*(?:$|;|\n|&&|\|\|)/y
const OSA_MAIL = /\bMail\b/i
const OSA_SEND = /\bsend\b/i
let muaCtx = null // { texts: [{ t, input, first }] }
function muaFirstWordOk(s) {
  MUA_WORD.lastIndex = 0
  for (const m of s.matchAll(MUA_WORD)) {
    let k = m.index
    while (k > 0 && (s[k - 1] === ' ' || s[k - 1] === '\t')) k--
    const c = k > 0 ? s[k - 1] : '\n'
    if (!(c === '\n' || c === ';' || (k > 1 && ((c === '&' && s[k - 2] === '&') || (c === '|' && s[k - 2] === '|'))))) return false
    MUA_FIRST_TAIL.lastIndex = m.index
    if (!MUA_FIRST_TAIL.test(s)) return false
  }
  return true
}
function muaHeadSends(prog, rest) {
  const p = prog.toLowerCase()
  const entries = muaCtx ? muaCtx.texts : []
  if (MUA_PROG.test(p)) {
    if (rest.length !== 2 || rest[0] !== '-f' || !MUA_PLAIN.test(rest[1]) || rest[1].startsWith('-')) return true
    for (const e of entries) {
      if (e.first === undefined) e.first = muaFirstWordOk(e.t)
      if (!e.first) return true
      if (e.input === undefined) e.input = MUA_INPUT.test(e.t)
      if (e.input) return true
    }
    return false
  }
  if (p === 'himalaya') return rest.includes('send')
  if (p === 'gws') return rest.some((w) => w === 'send' || w === '+send')
  if (p === 'osascript') {
    const texts = [rest.join(' '), ...entries.map((e) => e.t)]
    return texts.some((s) => OSA_MAIL.test(s)) && texts.some((s) => OSA_SEND.test(s))
  }
  return false
}

// card f2d5627b (N1): the `gog` Gmail CLI sends mail from the command line (`gog gmail send`, the top-level alias
// `gog send`, `gog gmail drafts send|post <id>`) and also reads calendars, Drive and mail, so the verdict reads
// the command path. Mirrors _GOG_PROG / _gog_sends in hooks/outgoing-copy-gate.py (the python twin, which holds
// the full rationale); the shared send-invocation-cases.json binds the two (`gog:` cases).
const GOG_PROG = /^gog$/i
const GOG_VALUE_OPTS = new Set(['-a', '--account', '--client', '--color', '--enable-commands', '--select'])
const GOG_PLAIN_OPTS = new Set([
  '-h', '--help', '-j', '--json', '-p', '--plain', '--results-only', '-n', '--dry-run',
  '-y', '--force', '--no-input', '-v', '--verbose', '--version',
])
const GOG_HELP_OPTS = new Set(['-h', '--help'])
const GOG_HIDDEN_PATH_WORD = /[$`?*[{]/
function gogLaterSendWord(rest, i) {
  for (let k = i; k < rest.length; k++) {
    const lw = rest[k].toLowerCase()
    if (lw === 'send' || lw === 'post') return true
  }
  return false
}
// card 1f664dd1 (M7, BE b344b936): the gog path reading as ONE backward table over the word list. W[i*3+k] answers
// "the words from i on, with k path words already read (0..2), read as a send?", T[j*2+h] answers the tail after the
// verb (h: a help flag already seen). Every entry looks only at entries to its right, so one right-to-left pass fills
// both: linear, no recursion, no memo. A value option takes its value BOTH ways, a union (fail-closed): the next word
// (the redirection itself, which zsh `12>x` and bash 3.2 `{fd}>x` pass as an argument) OR the next word that is no
// redirection (what the shell gives gog for `-a 2>/dev/null me`). The rest is the grammar of the old walk, unchanged.
// card 1f664dd1 (M7b): an fd prefix that a shell may pass as a word (zsh: a multi-digit fd, `12> /dev/null`; bash 3.2:
// `{fd}> /dev/null`): the value of a value option can be that prefix, the operator and its target being the redirection
// card ead3e80b (M10): gog v0.11.0 also takes hidden alias flags (measured by the BE with strings and `gog <flag> --version`).
// Known in the STRICT reading only, where an unknown option is no send; the normal reading keeps its fail-closed
// "unknown option, then a later send word" rule, so adding them cannot turn a DENY into an ALLOW.
const GOG_STRICT_PLAIN_OPTS = new Set(['--yes', '--assume-yes', '--dryrun', '--noop', '--preview', '--non-interactive', '--noninteractive', '--machine'])
const GOG_STRICT_VALUE_OPTS = new Set(['--acct'])
// BE e16a28d2: more aliases whose arity is not measured: read both as a value option and as a plain one (a union)
const GOG_STRICT_EITHER_OPTS = new Set(['--tsv', '--pick', '--project'])
// BE e16a28d2: the `--flag=value` form of a value-less flag (`--yes=true`), strict reading only
const GOG_STRICT_BOOL_EQ = new Set([...[...GOG_PLAIN_OPTS].filter((o) => o.startsWith('--')), ...GOG_STRICT_PLAIN_OPTS, ...GOG_STRICT_EITHER_OPTS])
// card c811d144 (M11b, BE-289406b0 B1): any case, like GOG_REC_FLAG, or `--Reply-All --to x` takes `--to` as its value
const GOG_REPLY_ALL = /^--reply-all(?:=|$)/i
// card c811d144 (M11): the recipient flags of the any-position recipient branch, any case
const GOG_REC_FLAG = /^--(?:to|t|cc|bcc|to[-_][a-z0-9_-]+|recipients?|reply-all)(?:=|$)/i // card c811d144 M11b: --to_addr, --recipient
// card 554c99d6 (M12): `>&` / `<&` (fd prefix allowed) with a SPACED target (`>& /dev/null`, `<& 0`) is one
// redirection of two words to the shell; REDIR_HEAD reads it as `>` glued to the target `&` (one word), so the target
// was taken as a path word. Read both ways in the gog table (a union).
const GOG_BARE_DUP = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?[<>]&$/
const GOG_FD_PREFIX = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})[<>]/
function gogPathTable(toks) {
  // card a1b53633 (M8): a third index, st, the STRICT reading after a hidden start word: there a hidden path word or an
  // unknown option is no send, and the bare `send` alias needs one more non-plain word (`echo $X send`, `cp *.txt send`,
  // `ls HANDOFF*.md store/HANDOFF*` stay reads); `gmail send` and the drafts verbs keep the normal tail.
  // card c811d144: a documented limit (Brainy 13525): `arch $G send` with no argument stays no send, nothing to send.
  const n = toks.length
  const later = new Array(n + 2).fill(false)
  for (let k = n - 1; k >= 0; k--) {
    const lw = toks[k].toLowerCase()
    later[k] = later[k + 1] || lw === 'send' || lw === 'post'
  }
  const AR = new Array(n + 2)
  AR[n] = n
  AR[n + 1] = n + 1
  const RW = new Array(n)
  for (let i = n - 1; i >= 0; i--) {
    RW[i] = redirWidth(toks, i)
    AR[i] = RW[i] ? AR[i + RW[i]] : i
  }
  // M12: DUP[i] a bare `>&` / `<&` with a target word after it (two words to the shell); FDT[i] the index after the
  // inner redirection when the target of a bare operator is itself an fd-prefixed operator (`> 12> x`: zsh and bash
  // take `12` / `{fd}` as the target), else 0. AR2 is AR with every DUP read as two words.
  // card 554c99d6 (M12b, BE-cafbbfb8): FDTB[i] the index after an inner bare dup that is the target of a bare operator
  // (`> 12>& x`: the target is `12`, then `>& x` is two words), else 0; AR3 is the zsh walk over redirections, every
  // dup two words and every fd-prefixed operator target stepped over (FDTB, else FDT): `-a > 12> x me`,
  // `-a >& x > 12> y me`, `--pick >& x me` take `me` as the value.
  const DUP = new Array(n + 2).fill(false)
  const FDT = new Array(n + 2).fill(0)
  const FDTB = new Array(n + 2).fill(0)
  const AR2 = new Array(n + 2)
  AR2[n] = n
  AR2[n + 1] = n + 1
  const AR3 = new Array(n + 2)
  AR3[n] = n
  AR3[n + 1] = n + 1
  for (let i = n - 1; i >= 0; i--) {
    DUP[i] = RW[i] === 1 && i + 1 < n && GOG_BARE_DUP.test(toks[i]) && !(toks.q && toks.q[i])
    if (RW[i] === 2 && RW[i + 1] && GOG_FD_PREFIX.test(toks[i + 1])) {
      FDT[i] = i + 1 + RW[i + 1]
      if (DUP[i + 1]) FDTB[i] = i + 3
    }
    AR2[i] = RW[i] ? AR2[i + (DUP[i] ? 2 : RW[i])] : i
    AR3[i] = RW[i] ? AR3[FDTB[i] || FDT[i] || i + (DUP[i] ? 2 : RW[i])] : i
  }
  const ti = (j, h, st) => (j * 2 + h) * 2 + st
  const wi = (i, k, st) => (i * 3 + k) * 2 + st
  const T = new Array((n + 2) * 4)
  for (const j of [n, n + 1]) for (let h = 0; h < 2; h++) { T[ti(j, h, 0)] = !h; T[ti(j, h, 1)] = false }
  const Wt = new Array((n + 2) * 6).fill(false)
  for (let i = n - 1; i >= 0; i--) {
    const rw = RW[i]
    const w = toks[i]
    for (let st = 0; st < 2; st++) {
      for (let h = 0; h < 2; h++) {
        let r
        if (rw) r = T[ti(i + rw, h, st)] || (DUP[i] && T[ti(i + 2, h, st)]) || (FDT[i] > 0 && T[ti(FDT[i], h, st)]) || (FDTB[i] > 0 && T[ti(FDTB[i], h, st)])
        else if (GOG_HELP_OPTS.has(w)) r = T[ti(i + 1, 1, st)]
        else if (GOG_PLAIN_OPTS.has(w)) r = T[ti(i + 1, h, st)]
        else r = true
        T[ti(i, h, st)] = r
      }
    }
    const lw = w.toLowerCase()
    for (let st = 0; st < 2; st++) {
      for (let k = 0; k < 3; k++) {
        let r
        if (rw) r = Wt[wi(i + rw, k, st)] || (DUP[i] && Wt[wi(i + 2, k, st)]) || (FDT[i] > 0 && Wt[wi(FDT[i], k, st)]) || (FDTB[i] > 0 && Wt[wi(FDTB[i], k, st)])
        else if (w.startsWith('-')) {
          if (st && GOG_STRICT_EITHER_OPTS.has(w)) r = Wt[wi(i + 1, k, st)] || Wt[wi(i + 2, k, st)] || Wt[wi(AR[i + 1] + 1, k, st)] || Wt[wi(AR2[i + 1] + 1, k, st)] || Wt[wi(AR3[i + 1] + 1, k, st)] // M12b: AR2, AR3
          else if (st && w.startsWith('--') && w.includes('=') && GOG_STRICT_BOOL_EQ.has(w.split('=', 1)[0])) r = Wt[wi(i + 1, k, st)]
          else if (GOG_VALUE_OPTS.has(w) || (st && GOG_STRICT_VALUE_OPTS.has(w))) {
            r = Wt[wi(i + 2, k, st)] || Wt[wi(AR[i + 1] + 1, k, st)] || Wt[wi(AR2[i + 1] + 1, k, st)] || Wt[wi(AR3[i + 1] + 1, k, st)] // M12: AR2, M12b: AR3
            // M7b: the third reading -- the value is the fd prefix of the operator at i+1, the redirection ends after its target
            if (!r && i + 1 < n && RW[i + 1] && GOG_FD_PREFIX.test(toks[i + 1])) r = Wt[wi(i + 1 + RW[i + 1], k, st)]
          }
          else if (GOG_PLAIN_OPTS.has(w) || (st && GOG_STRICT_PLAIN_OPTS.has(w))) r = Wt[wi(i + 1, k, st)]
          else if (w.startsWith('--') && w.includes('=') && (GOG_VALUE_OPTS.has(w.split('=', 1)[0]) || (st && GOG_STRICT_VALUE_OPTS.has(w.split('=', 1)[0])))) r = Wt[wi(i + 1, k, st)]
          else if (w.startsWith('-a') && !w.startsWith('--') && w.length > 2) r = Wt[wi(i + 1, k, st)]
          else r = st ? false : later[i]
        } else if (GOG_HIDDEN_PATH_WORD.test(w)) r = !st || k >= 1 // card a0ce5102 (R2a); strict: no send, except after a literal path word (card 71750834: `$G gmail $V`)
        else if (k === 0) r = lw === 'send' ? T[ti(i + 1, 0, st)] : (lw === 'gmail' || lw === 'mail' || lw === 'email') ? Wt[wi(i + 1, 1, st)] : false
        else if (k === 1) r = lw === 'send' ? T[ti(i + 1, 0, 0)] : (lw === 'drafts' || lw === 'draft') ? Wt[wi(i + 1, 2, st)] : false
        else r = lw === 'send' || lw === 'post' ? T[ti(i + 1, 0, 0)] : false
        Wt[wi(i, k, st)] = r
      }
    }
  }
  return Wt
}
function gogSends(rest) {
  return rest.length > 0 && gogPathTable(rest)[0]
}
// card daaae666 (M5): a gog send behind a program the head walk does not know as a wrapper (`arch -arm64`,
// `taskset 1`, `sandbox-exec -n x`, `strace -f`, `op run --`, `at now <<<` ...) was no send: the head was the
// unknown program, and gogSends only reads the words after a gog in PROGRAM position. Fail-closed, additive: a
// `gog` word at ANY later position of a head (a redirection target too) whose following words gogSends reads as a
// send is a send. The WRAPPERS table stays as it is; it only decides where the head starts, this rule does not
// depend on it. One word, `echo gog gmail send ...`, is over-blocked on purpose; a quoted string (one word) is not
// read here. Linear: the walk of gogSends is run on the whole list with indices, every (index, path length) state
// and every tail start is decided once (memo), and the "send/post later" test is one suffix array. Mirrors
// _gog_any_position_sends in hooks/outgoing-copy-gate.py.
function gogAnyPositionSends(toks) {
  // card a1b53633 (M8): a HIDDEN program word behind an unknown wrapper (`arch -arm64 $(which gog) gmail send`, `$G`,
  // `g?g`, `{gog,x}`) is judged like the hidden head in program position: the gog path after it is read (the strict
  // reading, st = 1, of the same table), and a --to / --t whose value is an address or hidden, after it, is a send unless
  // the fleet-agent exception holds. Not on a gog head (its own grammar reads its arguments: `gog calendar events $C
  // --from D --to D` is a read). The exception only gets stricter on a longer list, so it is decided once: linear.
  const n = toks.length
  let table = null
  let rec = null
  let recDone = GOG_PROG.test(basename(toks[0] ?? ''))
  // card c811d144 (M11): the recipient flags after a hidden word are the wide set (any case, --cc / --bcc / --to-<x>,
  // --reply-all). A flag counts when its value -- read both ways, the next word or the next word that is no redirection
  // (M10) -- is an address (also `%40`) or hidden, or EMPTY, or when the line is not clean for the fleet exception
  // (lineExemptOk: an address, a `~` word or --cc / --bcc anywhere on the line). A plain value on a clean line stays a
  // non-recipient: `poetry run python report.py "$OUT" --to 2026-10-20` (a pinned MAILGATEUV1020 control) and
  // `gog calendar ... --to <date>` are reads.
  const addrish = (v) => v.includes('@') || /%40/i.test(v) || GOG_HIDDEN_PATH_WORD.test(v)
  let NR = null
  const nrAt = (j) => {
    if (NR === null) {
      NR = new Array(n + 2)
      NR[n] = n
      NR[n + 1] = n + 1
      for (let x = n - 1; x >= 0; x--) { const w = redirWidth(toks, x); NR[x] = w ? NR[x + w] : x }
    }
    return NR[j]
  }
  const recVal = (k) => {
    const t = tok(toks[k])
    if (GOG_REPLY_ALL.test(t) || !lineExemptOk) return true
    if (t.includes('=')) { const v = t.slice(t.indexOf('=') + 1); return v === '' || addrish(v) }
    const j = nrAt(k + 1)
    if (j >= n) return true // an empty value: the flag is the last word
    return (k + 1 < n && addrish(tok(toks[k + 1]))) || addrish(tok(toks[j]))
  }
  // M10: from position 0 for a hidden head too (`$G gmail send --reply-all ...`, `nice $G ...`): the strict reading and
  // the recipient branch; a literal gog head is judged by headIsSend's own gogSends
  for (let g = 0; g < n; g++) {
    const hid = GOG_HIDDEN_PATH_WORD.test(toks[g])
    const named = g > 0 && GOG_PROG.test(basename(toks[g]))
    if (!hid && !named) continue
    if (table === null) table = gogPathTable(toks)
    // BE 72f599a5: a word that is gog by name AND hidden (`$HOME/bin/gog`, `/opt/*/bin/gog`) keeps the normal reading;
    // the strict one is added for the hidden word (a union), never put in its place
    if ((named && table[((g + 1) * 3) * 2]) || (hid && table[((g + 1) * 3) * 2 + 1])) return true
    if (hid && !recDone) {
      if (rec === null) {
        // [narrow, wide] suffix arrays: position 0 keeps the program-position flag set (a pinned FLEETTOFLAG1025
        // control: `$X --cc a@x --body B` is no send), a later hidden word gets the wide one
        const nw = new Array(n + 1).fill(false)
        const wd = new Array(n + 1).fill(false)
        for (let k = n - 1; k >= 0; k--) {
          const t = tok(toks[k])
          nw[k] = nw[k + 1] || ((recipientFlag(toks[k]) || GOG_REPLY_ALL.test(t)) && recVal(k))
          // card c811d144 (M6b): a short -t / glued -tV with a literal address value is a wide recipient flag too
          wd[k] = wd[k + 1] || (GOG_REC_FLAG.test(t) && recVal(k)) || shortTAddr(toks, k, nrAt)
        }
        rec = [nw, wd]
      }
      if (rec[g === 0 ? 0 : 1][g + 1]) {
        if (g > 0) recDone = true
        if (!fleetToExempt(sliceTok(toks, g + 1))) return true
      }
    }
  }
  return false
}
const SENDPY = /^send\.py$/i
// SUBAGENTMAILGATE1016: a version-suffixed interpreter (python3.12, python3.13, and
// the free-threaded python3.13t) is the same python; the old /^python3?$/ let it
// through as "not an interpreter".
// 9593e4c5 (T6): python2 and pypy run the same programs. PYTHON3_NAME stays where a match means "no send": the wider
// name there would turn today's deny (`python2 $SENDER $ARGS`) into an allow.
const PYTHON = /^(?:python(?:2(?:\.\d+)?|3(?:\.\d+t?)?)?|pypy(?:2|3)?(?:\.\d+)?)$/i
const PYTHON3_NAME = /^python(3(\.\d+t?)?)?$/i
const NODEISH = /^(node|nodejs|tsx|ts-node|deno|bun|npx|zx)$/i // card c811d144 (M7a): nodejs is node
const GRAPHMAIL = /^graph-mail(\.ts|\.js)?$/i
// graph-forward (Brainy 2958): the CLI dispatches on the one word after its file
// name; verify/list/show are the reads, every other word (forward, send, FORWARD,
// `--`, a flag, a $VAR, nothing) is a send. Applies where the CLI RUNS: the file in
// program position, or behind a node-like or package runner. See _GRAPHMAIL_READS
// in hooks/outgoing-copy-gate.py (the python twin) for the full rationale.
// dmarc-sweep (card 8ae9de1f) is the fourth read word: it moves report mails into a folder, sends nothing.
const GRAPHMAIL_READS = new Set(['verify', 'list', 'show', 'dmarc-sweep'])
// REPOMAILSEND930: an install's own mail script (a name with mail/smtp in it) is a sender when its FIRST positional
// argument is `send`; `search`, `read`, a draft subcommand pass. Twin: _REPO_MAILPY in hooks/outgoing-copy-gate.py.
const REPO_MAILPY = /^[a-z0-9_-]*(mail|smtp)[a-z0-9_-]*\.(py|mjs|js|ts)$/i
const GRAPHMAIL_RUNNER = /^(node|nodejs|tsx|ts-node|deno|bun|bunx|npx|pnpx|npm|pnpm|yarn)$/i
// Shared by the `-c` rule, the heredoc-to-shell rules and the pipe rule (card 11f53410: ksh, mksh,
// csh, tcsh and fish were not shells to the gate). Mirrors _WRAPPER_SHELL in outgoing-copy-gate.py.
const WRAPPER_SHELL = /^(sh|bash|zsh|dash|ksh|mksh|csh|tcsh|fish)$/i
const CURLISH = /^(curl|wget|https?|xhs?)$/i // `https` is httpie's alias too (card bea25259 HT); xh / xhs take the same shape (CURLMAILAPI1118)
const RESEND_TARGET = /^(https?:\/\/)?([^/@\s]*\.)?api\.resend\.com(\/|$)/i
// RESENDGETTWIN1010: port of the python twin's method verdict (RESENDGATE826,
// outgoing-copy-gate.py :: _curl_resend_verdict). Until now this copy was
// method-blind and denied a read-only GET /domains the python copy passed.
// Strict direction kept: the method must be RECOGNIZED (explicit -X/--request/
// --method, or an implicit POST from a body flag); an undecidable method
// (variable, truncated flag, config file) stays a send. httpie (`http`) takes
// its method positionally and its body as `key=value` items, none of which this
// flag scan reads, so it is undecidable too and stays a send in both twins.
const HTTPIE = /^(?:https?|xhs?)$/i
const CURL_BODY_OPTS = new Set([
  '-d', '--data', '--data-raw', '--data-binary', '--data-urlencode',
  '--data-ascii', '-F', '--form', '--form-string', '--json',
  '-T', '--upload-file',
  // wget body flags
  '--post-data', '--post-file', '--body-data', '--body-file',
])
const SAFE_METHODS = new Set(['GET', 'HEAD'])
const ALPHA = /^\p{L}+$/u // python str.isalpha()

// MAILAPICURL-EV B2 (card bea25259): curl's `--expand-X` option reads like `--X` (prefix case-insensitive).
const curlUnexpand = (t) => (t.slice(0, 9).toLowerCase() === '--expand-' ? '--' + t.slice(9) : t)

// 'read' | 'send' | 'unknown' -- the caller treats unknown as a send.
function curlResendVerdict(prog, rest) {
  if (HTTPIE.test(prog)) return 'unknown'
  let method = null
  let hasBody = false
  let getForced = false
  const n = rest.length
  for (let i = 0; i < n; i++) {
    const raw = rest[i]
    const t = curlUnexpand(raw)
    if (t === '-X' || t === '--request' || t === '--method') {
      if (i + 1 >= n || !ALPHA.test(rest[i + 1])) return 'unknown'
      method = rest[i + 1].toUpperCase()
      i++
      continue
    }
    if (t.startsWith('--request=') || t.startsWith('--method=')) {
      const m = t.split('=').slice(1).join('=')
      if (!ALPHA.test(m)) return 'unknown'
      method = m.toUpperCase()
      continue
    }
    if (raw === '-G' || raw === '--get') { getForced = true; continue } // the raw token: `--expand-get` never forces a GET
    if (t === '-K' || t === '--config') return 'unknown' // a config file can carry a hidden method or body
    if (CURL_BODY_OPTS.has(t) ||
        [...CURL_BODY_OPTS].some((o) => o.startsWith('--') && t.startsWith(o + '='))) {
      hasBody = true
      continue
    }
    if (t.startsWith('-') && !t.startsWith('--') && t.length > 1) {
      // single-dash cluster (-sS, -sX POST, -sd '{}'): the letters are bundled
      const letters = t.slice(1)
      if (letters.includes('X')) {
        const after = letters.slice(letters.indexOf('X') + 1)
        if (after) {
          if (!ALPHA.test(after)) return 'unknown'
          method = after.toUpperCase()
        } else {
          if (i + 1 >= n || !ALPHA.test(rest[i + 1])) return 'unknown'
          method = rest[i + 1].toUpperCase()
          i++
        }
      } else if (letters.includes('d') || letters.includes('F') || letters.includes('T')) {
        hasBody = true
      } else if (letters.includes('G')) {
        getForced = true
      } else if (letters.includes('K')) {
        return 'unknown'
      }
    }
  }
  if (method !== null && !SAFE_METHODS.has(method)) return 'send'
  // implicit POST (the default of curl -d/-F/--json/-T), or a suspicious
  // "GET with a body" -- both are treated as a send
  if (hasBody && !getForced) return 'send'
  return 'read'
}
// forwardMail: the Graph sender's second outbound export (graph-forward, Brainy 2958).
const CODE_SEND = /\bsmtplib\b|SMTP\s*\(|\bsendMail\s*\(|\bforwardMail\s*\(|\bsendEmail\b|\bmail\.send\b/i
// Naive-shape exec heuristic (msg 14298): process-spawn AND a known mailer
// name together in one interpreter code string. Covers the accidental shapes;
// see the STATED LIMIT in the header for what it deliberately does not claim.
// card 95f8cf68 (M2): also asyncio create_subprocess_* and loop.subprocess_*, os.posix_spawn(p), Deno.Command /
// Deno.run and Bun.$ (also ?. and [".."], destructured from Deno / Bun), and a bun import
// (twin of _CODE_EXECISH in hooks/outgoing-copy-gate.py).
// card 6a527354 (M4 N1): Deno / Bun also reached by `?.[`, a template-literal key (Deno[`Command`]), globalThis / self /
// window (`globalThis["Deno"]`), `Bun["spawn"]` / `Bun?.["spawnSync"]`, a plain alias (`= Bun;`), Reflect.get(Deno ...),
// and the zx / execa / bun packages by from / require / import("..."); pexpect's runners.
const CODE_EXECISH = /\bsubprocess\b|os\.system|\bpopen\b|child_process|\bexec[A-Za-z]*\s*\(|\bspawn[A-Za-z]*\s*\(|\beval\s*\(|\bcompile\s*\(|\bFunction\s*\(|subprocess_(?:shell|exec)\b|\bposix_spawnp?\b|\}\s*=\s*(?:Deno|Bun)\b|\b(?:globalThis|self|window)\s*(?:\?\.\s*(?:\[\s*['"\x60]\s*)?|\.\s*|\[\s*['"\x60]\s*)(?:Deno|Bun)\b|\bDeno\s*(?:\?\.\s*(?:\[\s*['"\x60]\s*)?|\.\s*|\[\s*['"\x60]\s*)(?:Command|run)\b|\bBun\s*(?:\?\.\s*(?:\[\s*['"\x60]\s*)?|\.\s*|\[\s*['"\x60]\s*)(?:\$|spawn(?:Sync)?\b)|=\s*(?:Deno|Bun)\s*(?:[;,)\n]|$)|\bReflect\s*\.\s*get\s*\(\s*(?:Deno|Bun)\b|from\s*['"](?:bun|zx|execa)['"]|\b(?:require|import)\s*\(\s*['"\x60](?:bun|zx|execa)['"\x60]\s*\)|\bpexpect\s*\.\s*(?:run|spawn|popen_spawn)\b|\bsystem\s*\(|\bfork_exec\b|\bfrom\s+(?:os|posix|subprocess|pty|_posixsubprocess)\s+import\b|(?<![\w$.])\$\x60/i
// card bb81ffdf (BE2-B1): code that runs a STRING as code (twin of _CODE_RUNS_STRING in outgoing-copy-gate.py).
// The prose masker blanks string literals with whitespace, so exec("import smtplib\n...") would hide the send
// from the masked scan; when such a runner is in the code, the send markers are also read on the raw text.
const CODE_RUNS_STRING = /\bexec\s*\(|\beval\s*\(|\bcompile\s*\(|\bFunction\s*\(|\brunpy\b/i
const CODE_SENDER_LIT = /sendmail|msmtp|swaks|send\.py/i
// card f2d5627b (N1): the gog CLI as a QUOTED argv item (bare or by path) AND a quoted `send` / `post` item in the
// same code, behind an exec-capable call. Mirrors _code_gog_sends in hooks/outgoing-copy-gate.py. Card a0ce5102 (R2b):
// a shell-string gog send (`os.system("gog gmail send ...")`, an exec string) counts too, read like the python
// twin's _gog_word_then_send: quotes and backslashes removed, a gog word (bare or by path) and a later send/post word.
const CODE_GOG_ARGV = /['"](?:[^'"\s]*\/)?gog['"]/i
const CODE_GOG_VERB = /['"](?:send|post)['"]/i
const GOG_WORD = /(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9_.~-]*\/)*gog(?![A-Za-z0-9_.-])/gi
const GOG_SEND_WORD = /(?<![A-Za-z0-9_.-])(?:send|post)(?![A-Za-z0-9_.-])/i
function gogWordThenSend(code) {
  const flat = code.replace(/['"\\]/g, '')
  // The first gog word has the smallest end: one scan, not one per gog word (card fa01a108: 14 s on 100 KB).
  const m = flat.match(new RegExp(GOG_WORD.source, 'i'))
  return !!m && GOG_SEND_WORD.test(flat.slice(m.index + m[0].length))
}
// card fa01a108 (N1): a gog send whose program word or verb is hidden by shell expansion inside exec-capable code.
// Twin of _code_hidden_gog in hooks/outgoing-copy-gate.py (read its comment block: H1 hidden head, H2 hidden verb,
// H3 argv list, and the named RESIDUAL with its two gaps: M1, open, card 86bd9a81: a hidden head after a prefix word
// such as exec / env / command / nohup / then / { / A=1 / </dev/null, a quoted head, a quoted subcommand or an `=`
// flag before the verb is no send; and string assembly such as "g"+"og", \x67, chr() or a head built in a variable
// is not read; naive forms only). Card 6a527354 (M4 N1) closed M1 with tier 2 (codeHidAny): a hidden head behind ANY
// prefix word or option, a quoted head or subcommand, an `=` flag with a quoted value, `${IFS}` / `$IFS` as blanks, a
// backslash-newline deleted, and an empty quote pair inside a word, when the text then reads `gmail` ... `send`.
// STILL a stated limit: a head with no `gmail` word before the send (`${X:-gog} send`) is read only at a command
// position (tier 1); a rest word with `{`, `(`, `;`, `&`, `|` or a backtick ends the walk (the hidden word on the way
// is its own start). Open, card 6d637454 (review round 1, base the same): an at / batch / su here-doc runner after a
// reserved word or a quoted env value with a blank; one word `${X:-gog} [a[a[a...` quadratic in the glob test (see the twin).
// Card 6d637454 N1 closed: a node / bun template-literal sender and the tmux exec paths run-shell / respawn-pane /
// respawn-window / if-shell / pipe-pane / display-popup (and `tmux -c STR`). STILL RESIDUAL (reasons in the twin): tmux
// send-keys; a second tmux command after `\;`; a tmux command nested more than one level; detach-client -E, bind-key / set-hook / confirm-before /
// command-prompt / display-menu commands and #() formats; tmux commands read from stdin (`tmux -C` fed by a heredoc or a pipe,
// `source-file -`): the text of the commands is not on the command line (card 6d637454 B4, base the same).
// Linear, as the twin: a word is found once (non-overlapping), tested with bounded checks, and the rest is walked word
// by word from the word's end with the answer kept per position (a shape-inside-a-word regex backtracks cubically on a
// run of backticks or `$(`; card 86bd9a81 F1: matching the rest from every start was quadratic).
// The {a,b} part takes no comma before its first comma: one way to split, no backtracking on "({,,,," (fa01a108 L2).
const HID_SHAPE = /\$[A-Za-z_{(]|\x60|%[sr(]|\{[A-Za-z0-9_]*\}|\{[^\s'"{},]*,[^\s'"{}]*\}/
const HID_CP = '\x60;&|('
const HID_GLOB_FULL = /^[A-Za-z0-9_.~/\[\]?*-]+$/
const HID_GLOB_HAS = /[?*]|\[[A-Za-z0-9]+\]/
const HID_GLOB_CLASS = /\[[A-Za-z0-9]+\]/g
const HID_ALNUM = /[A-Za-z0-9]/
// A word: a whole $(...) or `...` span, else a run up to a blank or quote; the rest takes plain words only (no
// backtick), as the twin (fa01a108 L2).
const CODE_HID_START = /(?:^|['"\x60;&|(\n])[ \t]*(\$\([^()'"\n]*\)[^\s'"]*|\x60[^\x60'"\n]*\x60[^\s'"]*|[^\s'"]+)/g
// card 86bd9a81 (M1), as the twin: an opening closing-quote, quoted words, `=` in a flag word; a superset of the old
// rest with one reading per string.
// card 86bd9a81 (F1), as the twin: the rest is OPEN? STEP* END, read in pieces and memoised per position.
const CODE_HID_REST_OPEN = /\\?["']/y
// card 6a527354 (M4 N1), as the twin: a flag may carry an `=`-quoted value (`--account='me'`), one optional quoted run
// without blanks after the quote-free flag class, so the flag still has one reading.
const CODE_HID_REST_STEP = new RegExp(
  String.raw`[ \t]+(?:-[^\s'"\x60;&|({},]*(?:\\?["'][^\s'"\x60;&|({},\\]*\\?["'])?` +
    String.raw`|(?:\\?["'])?[^\s'"\x60;&|({},=-][^\s'"\x60;&|({},=]*["']?)`,
  'y',
)
const CODE_HID_REST_END = /[ \t]+(?:\\?["'])?(?:send|post|gmail)(?![A-Za-z0-9_.-])/iy
// Whether OPEN? STEP* END matches `code` at p (the old one-regex rest). Iterative; every position on the walked chain
// gets the chain's answer.
function codeHidRest(code, p, memo) {
  const walk = (q) => {
    const path = []
    let res
    for (;;) {
      if (memo.has(q)) {
        res = memo.get(q)
        break
      }
      path.push(q)
      CODE_HID_REST_END.lastIndex = q
      if (CODE_HID_REST_END.test(code)) {
        res = true
        break
      }
      CODE_HID_REST_STEP.lastIndex = q
      if (!CODE_HID_REST_STEP.test(code)) {
        res = false
        break
      }
      q = CODE_HID_REST_STEP.lastIndex
    }
    for (const x of path) memo.set(x, res)
    return res
  }
  if (walk(p)) return true
  CODE_HID_REST_OPEN.lastIndex = p
  return CODE_HID_REST_OPEN.test(code) && walk(CODE_HID_REST_OPEN.lastIndex)
}
// card 86bd9a81 (M1): words that may stand before the command word, and one step of the walk over them (as the twin).
const HID_PREFIX = new RegExp(
  String.raw`^(?:exec|env|command|nohup|then|do|else|time|nice|sudo|builtin|xargs|\{|!` +
    String.raw`|[A-Za-z_][A-Za-z0-9_]*=[^\s'"\x60;&|()]*|[0-9]*[<>][<>&]?[^\s'"\x60;&|()]*|-[^\s'"\x60;&|()]*)$`,
)
const HID_WALK = /[ \t]+(?:\\?["'])?([^\s'"]+)/y
const GOG_HID_VERB = /(?:[ \t]+(?:(?:-a|--account|--client)[ \t]+\S+|-\S*|gmail))*[ \t]+([^\s'"]+)/iy
const hidGlob = (w) => HID_GLOB_FULL.test(w) && HID_GLOB_HAS.test(w) && HID_ALNUM.test(w.replace(HID_GLOB_CLASS, ''))
function hidWord(w) {
  if (HID_SHAPE.test(w)) return true
  const cut = Math.max(...[...HID_CP].map((c) => w.lastIndexOf(c)))
  return hidGlob(w) || (cut >= 0 && hidGlob(w.slice(cut + 1)))
}
function codeHidHead(code) {
  // As the twin: the next search starts at the word's last command-position character, so a swallowed ";" or "&&"
  // still anchors the following word (fa01a108 L1). A leading newline stands in for the string start, so every match
  // consumes a prefix character and the start strictly increases (a code opening with "(" looped, fa01a108 L3).
  // card 86bd9a81 (M1), as the twin: a walk over prefix words reads the next word as the head; each walk position is
  // visited once (seen), so overlapping starts do not re-walk. card 86bd9a81 (F1): the rest test shares one memo per
  // call (codeHidRest), so a start that reaches a walked position costs O(1) there.
  code = '\n' + code
  const seen = new Set()
  const memo = new Map()
  CODE_HID_START.lastIndex = 0
  for (let m; (m = CODE_HID_START.exec(code)); ) {
    const w = m[1]
    const end = m.index + m[0].length
    if (hidWord(w) && codeHidRest(code, end, memo)) return true
    let cur = w
    let p = end
    while (HID_PREFIX.test(cur) && !seen.has(p)) {
      seen.add(p)
      HID_WALK.lastIndex = p
      const n = HID_WALK.exec(code)
      if (!n) break
      cur = n[1]
      p = n.index + n[0].length
      if (hidWord(cur) && codeHidRest(code, p, memo)) return true
    }
    const cut = Math.max(...[...HID_CP].map((c) => w.lastIndexOf(c)))
    CODE_HID_START.lastIndex = cut >= 0 ? end - w.length + cut : end
  }
  return false
}
const CODE_ID = String.raw`[A-Za-z_][A-Za-z0-9_.\[\]]*`
const CODE_HID_ARGV = new RegExp(
  String.raw`\[\s*${CODE_ID}\s*,\s*['"](?:gmail|send|post)['"]` +
    String.raw`|\[\s*['"](?:[^'"\s]*/)?gog['"]\s*,\s*(?:['"](?:gmail|-[^'"]*)['"]\s*,\s*)*${CODE_ID}\s*[,\]]`,
  'i',
)
// card 6a527354 (M4 N1), tier 2 (twin of _code_hid_any in hooks/outgoing-copy-gate.py, read its comment block): a hidden
// word at ANY word position, followed by plain words to a `gmail` word and, further on, a `send` word. Linear: each word
// is found once, and the walk's answer is kept per (position, state before / after the gmail word). The normalised copy
// makes `${IFS}` / `$IFS` and a backslash-newline a blank and drops an empty quote pair inside a word; it is judged in
// addition to the raw text, never instead of it.
const HID_NORM = /\$\{IFS\}|\$IFS(?![A-Za-z0-9_])|\\\r?\n|(?<=[^\s'"])(?:""|'')+/g
// A plain blank / quote delimited run, not a whole $(...) or `...` span (see the twin).
const HID2_WORD = /[^\s'"]+/g
const HID2_GMAIL = /[ \t]+(?:\\?["'])?gmail(?![A-Za-z0-9_.-])(?:\\?["'])?/iy
const HID2_SEND = /[ \t]+(?:\\?["'])?send(?![A-Za-z0-9_.-])/iy
// card 6a527354 (M4 R3): a backslash-newline is a line continuation, deleted (see the twin).
const codeHidNorm = (code) => code.replace(HID_NORM, (m) => (m[0] === '$' ? ' ' : ''))
// From p: plain words to a gmail word, then plain words to a send word. Iterative; every (position, state) on the walked
// chain gets the chain's answer (key = position * 2 + state).
function codeHidWalk2(code, p, memo) {
  let q = p
  let s = 0
  const path = []
  let res
  for (;;) {
    const k = q * 2 + s
    if (memo.has(k)) {
      res = memo.get(k)
      break
    }
    path.push(k)
    if (s) {
      HID2_SEND.lastIndex = q
      if (HID2_SEND.test(code)) {
        res = true
        break
      }
    } else {
      HID2_GMAIL.lastIndex = q
      if (HID2_GMAIL.test(code)) {
        q = HID2_GMAIL.lastIndex
        s = 1
        continue
      }
    }
    CODE_HID_REST_STEP.lastIndex = q
    if (!CODE_HID_REST_STEP.test(code)) {
      res = false
      break
    }
    q = CODE_HID_REST_STEP.lastIndex
  }
  for (const k of path) memo.set(k, res)
  return res
}
function codeHidAny(code) {
  const memo = new Map()
  for (const m of code.matchAll(HID2_WORD)) {
    if (!hidWord(m[0])) continue
    const p = m.index + m[0].length
    if (codeHidWalk2(code, p, memo)) return true
    CODE_HID_REST_OPEN.lastIndex = p
    if (CODE_HID_REST_OPEN.test(code) && codeHidWalk2(code, CODE_HID_REST_OPEN.lastIndex, memo)) return true
  }
  return false
}
function codeHiddenGog(code) {
  if (codeHidHead(code) || CODE_HID_ARGV.test(code)) return true
  const norm = codeHidNorm(code)
  if ((norm !== code && codeHidHead(norm)) || codeHidAny(norm)) return true
  const flat = code.replace(/['"\\]/g, '')
  for (const m of flat.matchAll(GOG_WORD)) {
    GOG_HID_VERB.lastIndex = m.index + m[0].length
    const v = GOG_HID_VERB.exec(flat)
    if (v && hidWord(v[1])) return true
  }
  return false
}
const codeGogSends = (code) =>
  (CODE_GOG_ARGV.test(code) && CODE_GOG_VERB.test(code)) || gogWordThenSend(code) || codeHiddenGog(code)
// Issue #1853 (stylnet): the support-mail sender LOADED AS A MODULE (`import send`,
// `from send import main`, runpy, __import__/import_module, a spec built from send.py).
// Case-sensitive on purpose; `send` must be the whole module name. Mirrors
// _CODE_SEND_MODULE in hooks/outgoing-copy-gate.py; send-invocation-cases.json binds them.
const CODE_SEND_MODULE = new RegExp(
  String.raw`\bimport\s+(?:[\w.]+\s*,\s*)*send\b(?![\w.])` +
  String.raw`|\bfrom\s+send\s+import\b` +
  String.raw`|\brunpy\b[^\n]*\bsend\b` +
  String.raw`|\b(?:__import__|import_module)\s*\(\s*['"]send['"]` +
  String.raw`|\bspec_from_file_location\b[^\n]*\bsend\.py\b` +
  // The same class on the Graph sender (export sendMail): renamed on import, or a string key.
  String.raw`|\bsendMail\s+as\b|\[\s*['"]sendMail['"]\s*\]` +
  // ... and on its forward export (graph-forward, Brainy 2958).
  String.raw`|\bforwardMail\s+as\b|\[\s*['"]forwardMail['"]\s*\]`,
)
// MAILGATESCRIPT1027: a Microsoft Graph send endpoint (sendMail, or send/reply/replyAll/forward of a message)
// MAILGATESCRIPT1027 R1: a send needs the endpoint shape AND Graph evidence in the same text (an application
// route of the same shape is no send); `\/` is normalised to `/` first (JSON-escaped URLs).
const GRAPH_SEND = /\/(?:me|users\/[^\n]{1,120}?)\/(?:sendMail(?![A-Za-z0-9_-]|[^\x00-\x7f])|messages\/[^\n]{1,160}?\/(?:send|reply|replyAll|forward)(?![A-Za-z0-9_-]|[^\x00-\x7f]))/i
// The national clouds count too (the US DoD host contains the US one).
const GRAPH_EVIDENCE = /graph\.microsoft\.(?:com|us|de)|microsoftgraph\.chinacloudapi\.cn|microsoft-graph-client|msgraph|\.api\s*\(/i
const graphSends = (text) => {
  const t = text.replaceAll('\\/', '/')
  return GRAPH_SEND.test(t) && GRAPH_EVIDENCE.test(t)
}
// MAILGATEHTTPAPI1027: an HTTP mail API reached from a script (a Gmail REST send from urllib went past
// the main agent's approval gate). Each provider needs its own evidence AND a send shape in the same
// text, so a Gmail read or a text that only names the provider is no send. The evidence is a literal API
// host or a client call or package name, never the bare provider word: after the `\/` normalisation a
// gate's own regex source carries the shapes, and a gate file must not count as a sender. Mirrors
// _MAIL_API_RULES in hooks/outgoing-copy-gate.py; hooks/mail-api-send-cases.json binds the two twins.
const ACTION_END = String.raw`(?![A-Za-z0-9_-]|[^\x00-\x7f])`
const MAIL_API_RULES = [
  // Gmail: the REST host (also an assembled URL) or the client; the messages or drafts send call.
  [/gmail\.googleapis\.com|[/]gmail[/]v1[/]|\bbuild\s*\(\s*['"]gmail['"]|\bgoogle\.gmail\s*\(|['"]@googleapis\/gmail['"]/i,
    new RegExp(String.raw`\/(?:messages|drafts)\/send` + ACTION_END + String.raw`|\.(?:messages|drafts)\s*(?:\(\s*\))?\s*\.send\s*\(`, 'i')],
  // Resend: the emails endpoint on the API host (and its batch), or the SDK's emails.send( on a client
  // of any name (Samu 50950 A1: `const client = new Resend(k)`), the package being the evidence.
  [/api\.resend\.com|['"]resend['"]|\bimport\s+resend\b/i,
    new RegExp(String.raw`api\.resend\.com\/emails(?:\/batch)?` + ACTION_END + String.raw`|\.emails\.send\s*\(`, 'i')],
  // SendGrid: v3 mail send on the API host, or the mail client.
  [/api\.sendgrid\.com|['"]@sendgrid\/mail['"]|\bSendGridAPIClient\s*\(/i,
    new RegExp(String.raw`api\.sendgrid\.com\/v3\/mail\/send` + ACTION_END + String.raw`|['"]@sendgrid\/mail['"]|\bSendGridAPIClient\s*\(`, 'i')],
  // Mailgun: the API host with a v3 domain messages path (an assembled URL too), or the client's
  // messages.create( next to the package name. A bare "/messages" is no evidence: the dashboard's own
  // /api/messages is one.
  [/mailgun\.net|['"]mailgun(?:\.js)?['"]/i,
    new RegExp(String.raw`\/v3\/[^\n]{1,200}?\/messages(?:\.mime)?` + ACTION_END + String.raw`|\.messages\.create\s*\(`, 'i')],
  // Postmark: the email endpoints on the API host (single, batch, with a template), or the SDKs (MAILGATEAPIB1027):
  // the node client's sendEmail family, python postmarker's emails.send family.
  [/api\.postmarkapp\.com|['"]postmark['"]|\bpostmarker\b/i,
    new RegExp(String.raw`api\.postmarkapp\.com\/email(?:\/batch|\/withTemplate)?` + ACTION_END +
      String.raw`|\.sendEmail(?:Batch|WithTemplate|BatchWithTemplates)?\s*\(|\.emails\.send(?:_batch|_with_template)?\s*\(`, 'i')],
  // Amazon SES: the REST host (FIPS too), a boto3 SES client, the node packages or the old SDK's SES class; the
  // outbound paths, boto3's send calls, or the node send commands and method family.
  [/email(?:-fips)?\.[a-z0-9-]{1,40}\.amazonaws\.com|(?:\b|_)client\s*\(\s*['"]ses(?:v2)?['"]|\bservice_name\s*=\s*['"]ses(?:v2)?['"]|['"]@aws-sdk\/client-ses(?:v2)?['"]|\bAWS\.SES(?:V2)?\b|['"]aws-sdk\/clients\/ses(?:v2)?['"]/i,
    new RegExp(String.raw`\/v2\/email\/outbound-(?:bulk-)?emails` + ACTION_END +
      String.raw`|\.send_(?:(?:raw|templated|bulk|bulk_templated|custom_verification)_)?email\s*\(|\bSend[A-Za-z]{0,30}Email[A-Za-z]{0,10}Command\b|\.send(?:Raw|Templated|Bulk|BulkTemplated|CustomVerification)?Email\s*\(`, 'i')],
  // Mailjet: the send paths on the API host, or the node and python clients' send call.
  [/api\.(?:us\.)?mailjet\.com|['"]node-mailjet['"]|\bmailjet_rest\b/i,
    new RegExp(String.raw`api\.(?:us\.)?mailjet\.com\/v3(?:\.1)?\/send` + ACTION_END + String.raw`|\.send\.create\s*\(|\.post\s*\(\s*['"]send['"]`, 'i')],
  // Brevo (formerly Sendinblue): the transactional path on either API host, or the clients' send call.
  [/api\.(?:brevo|sendinblue)\.com|['"]@getbrevo\/brevo['"]|['"]sib-api-v3-sdk['"]|\bsib_api_v3_sdk\b|\.send_?transac_?email\b/i,
    new RegExp(String.raw`api\.(?:brevo|sendinblue)\.com\/v3\/smtp\/email` + ACTION_END + String.raw`|\.sendTransacEmail\s*\(|\.send_transac_email\s*\(`, 'i')],
]
const mailApiSends = (text) => {
  const t = text.replaceAll('\\/', '/')
  return MAIL_API_RULES.some(([evidence, send]) => evidence.test(t) && send.test(t))
}
// A Microsoft Graph send or an HTTP mail API send in a code string or a script file.
const webMailSends = (text) => graphSends(text) || mailApiSends(text)
// MAILAPICURL1116 (card 6618665d): a curl/wget/httpie call aimed at a real mail-API send endpoint (Microsoft Graph and its
// national clouds, Gmail, SendGrid, Mailgun, Postmark) is a send like RESEND_TARGET, and the same method verdict decides
// (curlResendVerdict: a read passes, a send or an undecidable method is denied). The host and the send shape must sit in
// the SAME url token, the host anchored at its start (userinfo, port and a trailing dot are allowed; `<host>.evil.invalid`
// is not the host). The path is read raw AND once percent-decoded, byte-wise (the python twin does the same). Drafts
// (POST /me/messages, createReply, PATCH) are no send. On a host-proven token an undecidable path counts as a hit (dot
// segments, `//`, curl glob chars, Graph $batch, Gmail /batch/, --request-target); --expand-url with a `{{` value counts
// on any token (the host comes from a variable). STATED LIMITS, no code: Outlook REST (outlook.office.com/api), Graph
// calendar forwards, SendGrid singlesend schedule, a url built from a variable, an IP literal, a proxy,
// X-HTTP-Method-Override, --dns-servers / --doh-url, /etc/hosts, an IP-literal url without a rerouting flag.
// MAILAPICURL-EV C (card bea25259): --connect-to / --resolve / a Host: header (a REROUTE sign) is closed, fail-closed: a token
// holding a mail-API host, or any token whose path has a send shape, is a hit (curlRerouteTarget); the verdict decides.
// Mirrored in hooks/outgoing-copy-gate.py (_CURL_MAIL_HOSTS); hooks/curlrc-default-cases.json binds the twins.
const CURL_MAIL_SPEC = [
  [String.raw`graph\.microsoft\.(?:com|us)|dod-graph\.microsoft\.us|microsoftgraph\.chinacloudapi\.cn`,
    String.raw`\/(?:microsoft\.graph\.)?sendMail` + ACTION_END
    + String.raw`|\/messages(?:\/[^\n]{1,200}?|\('[^'\n]{1,200}?'\))\/(?:microsoft\.graph\.)?(?:send|reply|replyAll|forward)` + ACTION_END
    + String.raw`|\/\$batch` + ACTION_END],
  [String.raw`(?:gmail|www)\.googleapis\.com`, String.raw`\/gmail\/v1(?:\/[^\n]{0,200}?)?\/(?:messages|drafts)\/send` + ACTION_END + String.raw`|\/batch\/`],
  [String.raw`sendgrid\.com`, String.raw`\/v3\/mail\/send` + ACTION_END],
  [String.raw`mailgun\.net`, String.raw`\/v3\/[^\n]{1,200}?\/messages(?:\.mime)?` + ACTION_END],
  [String.raw`api\.postmarkapp\.com`, String.raw`^\/email` + ACTION_END],
]
const CURL_MAIL_HOSTS = CURL_MAIL_SPEC.map(([h, s]) => [
  new RegExp(String.raw`^(?:https?:\/\/)?(?:[^/@?# \t\r\n\f\v]*@)?(?:[^/@?#: \t\r\n\f\v]*\.)?(?:${h})\.?(?::[0-9]*)?(?![^/?#])`, 'i'),
  new RegExp(s, 'i'),
])
const CURL_MAIL_ODD = /\/\.{1,2}(?![^/])|\/\/|[{}[\]]/
// MAILAPICURL-EV B1 (card bea25259): a curl URL glob in the AUTHORITY part (`https://{G,x}/..`, `gr[a-a]ph..`) cannot be
// decided statically, so such a token is a hit and the method verdict decides. The head is the scheme + authority (or the
// front of a `{https://G/..,x}` token); a candidate holds `://`, or a `.` and none of space, quote, `=` (a body that
// parses as JSON is no URL). IPv6 literals, `\{` / `\[` escapes and `${..}` are no glob; the last -g / --globoff /
// --no-globoff decides (a cluster such as -sg is not recognised: fail-closed). Twin: _curl_glob_undecidable.
const CURL_GLOB_HEAD = /^(?:[^/]*:\/{1,3})?[^/?#]*/
const CURL_GLOB_NOT_URL = /[ \t\r\n\f\v"'=]/
const CURL_GLOB_SKIP = /\\[\s\S]|\$\{[^{}]*\}|\[(?=[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]+(?:%25[^\]]+)?\]/g
function isJsonData(t) {
  try { return typeof JSON.parse(t) === 'object' } catch { return false }
}
// BE2-B1: curl flags that take no value; a -g token right after any other option may be that option's value, so it does not count.
const CURL_NOVALUE_FLAGS = new Set(
  ('-s -S -k -L -v -i -f -g -I -G -# -0 -1 -2 -3 -4 -6 -N -q -n -j -l -R -Z ' +
    '--silent --show-error --insecure --location --verbose --include --fail --globoff --no-globoff ' +
    '--head --get --no-buffer --compressed').split(' '),
)
function curlGlobSwitchCounts(crest, i) {
  // A switch token counts only when the token before it cannot be an option that takes it as its VALUE.
  if (i === 0) return true
  const prev = crest[i - 1]
  if (!prev.startsWith('-') || CURL_NOVALUE_FLAGS.has(prev) || (prev.startsWith('--') && prev.includes('='))) return true
  return /^-[A-Za-z0-9#]+$/.test(prev) && [...prev.slice(1)].every((c) => CURL_NOVALUE_FLAGS.has('-' + c))
}
function curlGlobUndecidable(crest) {
  // --no-globoff always counts (f51604b4 F1): dropping it would let an earlier -g win, a loosening, not fail closed.
  const flags = crest.filter((t, i) => t === '--no-globoff' || ((t === '-g' || t === '--globoff') && curlGlobSwitchCounts(crest, i)))
  if (flags.length && flags[flags.length - 1] !== '--no-globoff') return false
  for (const t of crest) {
    const head = CURL_GLOB_HEAD.exec(t)[0]
    if (!head.includes('{') && !head.includes('[')) continue
    if (!head.includes('://') && (!head.includes('.') || CURL_GLOB_NOT_URL.test(head))) continue
    if ((t[0] === '{' || t[0] === '[') && isJsonData(t)) continue
    if (/[{[]/.test(head.replace(CURL_GLOB_SKIP, ''))) return true
  }
  return false
}
function curlMailApiTarget(crest) {
  let hit = false
  for (let i = 0; i < crest.length; i++) {
    let t = crest[i]
    if (t.slice(0, 10).toLowerCase() === '--expand-u' && crest.slice(i, i + 2).join('').includes('{{')) return true
    t = curlUnexpand(t) // B2: `--expand-url=..` and `--expand-request-target` read like the unprefixed option
    const u = t.slice(0, 6).toLowerCase() === '--url=' ? t.slice(6) : t
    for (const [anchor, shape] of CURL_MAIL_HOSTS) {
      const m = anchor.exec(u)
      if (!m) continue
      hit = true
      const path = u.slice(m[0].length).split(/[?#]/, 1)[0]
      const dec = path.replace(/%([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16)))
      if ([path, dec].some((p) => shape.test(p) || CURL_MAIL_ODD.test(p))) return true
    }
  }
  return hit && crest.some((t) => curlUnexpand(t).slice(0, 11).toLowerCase() === '--request-t')
}
const CURL_ANY_HOST = new RegExp(String.raw`(?<![A-Za-z0-9-])(?:${CURL_MAIL_SPEC.map(([h]) => h).join('|')}|api\.resend\.com)\.?(?![A-Za-z0-9-])`, 'i')
const CURL_SEND_PATH = new RegExp(CURL_MAIL_SPEC.map(([, s]) => s).join('|') + String.raw`|^\/emails(?:\/batch)?` + ACTION_END, 'i')
const CURL_REROUTE = /^(?:--(?:connect-to|resolve)(?:=|$)|(?:-H|--header=)?\s*host\s*:)/i
function curlRerouteTarget(crest) {
  const toks = crest.map((t) => curlUnexpand(t))
  if (!toks.some((t) => CURL_REROUTE.test(t))) return false
  return toks.some((t) => { // C-a: a token holds a mail-API host; C-b: any token's path (raw or once decoded) has a send shape
    const path = t.slice(CURL_GLOB_HEAD.exec(t)[0].length).split(/[?#]/, 1)[0]
    const dec = path.replace(/%([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16)))
    return CURL_ANY_HOST.test(t) || [path, dec].some((p) => CURL_SEND_PATH.test(p))
  })
}
// CURLMAILAPI1118 (card 31fbe508, U1b): the URL operands of an HTTP client (curl, wget, httpie, xh), read as the client
// reads them: option values skipped, the scheme with one to many slashes or backslashes, the authority normalised (percent
// escapes, ideographic dots, soft hyphen, NFKC, userinfo, port, blanks). On a mail-only API host (MAIL_API_HOSTS) a
// non-read call is a send whatever the path, a read only when the path is a plain read path with no glob or variable; a
// variable URL on a line that names a mail host (lineHasMailHost) cannot be told and counts as a send unless the call is a
// plain read. Twin: _inline_mail_api_sends in hooks/outgoing-copy-gate.py. Every pattern below is anchored or class-bounded.
const SEG = String.raw`(?:\/[^/]+)`
const GMAIL_READ = new RegExp(String.raw`^\/gmail\/v1\/users\/[^/]+` + SEG + '*$')
const MAIL_API_HOSTS = [
  [/^gmail\.googleapis\.com$/, null, GMAIL_READ, /\/users\/[^/]+\/(?:messages|drafts)\/send$|\/batch\/gmail(?:\/v1)?$/],
  [/^(?:www\.)?googleapis\.com$/, /^\/(?:upload\/|batch\/)?gmail(?:\/|$)/, GMAIL_READ, /\/users\/[^/]+\/(?:messages|drafts)\/send$|\/batch\/gmail(?:\/v1)?$/],
  [/^api\.resend\.com$/, null, new RegExp('^' + SEG + '+$'), /\/emails(?:\/batch)?$/],
  [/^api(?:\.[a-z0-9-]+)?\.sendgrid\.com$/, null, new RegExp(String.raw`^\/v3` + SEG + '*$'), /\/v3\/mail\/send$/],
  [/^(?:[a-z0-9-]+\.)*mailgun\.net$/, null, new RegExp(String.raw`^\/v[345]` + SEG + '*$'), /\/v3\/[^/]+\/messages(?:\.mime)?$/],
  [/^api\.postmarkapp\.com$/, null, new RegExp('^' + SEG + '+$'), /\/email(?:\/batch|\/withTemplate|\/batchWithTemplates)?$/],
  [/^email(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$/, null, new RegExp(String.raw`^\/v2\/email` + SEG + '*$'), /\/v2\/email\/outbound-(?:bulk-)?emails$/],
  [/^api\.mailjet\.com$/, null, new RegExp(String.raw`^\/v3(?:\.1)?` + SEG + '*$'), /\/v3(?:\.1)?\/send$/],
  [/^api\.(?:brevo|sendinblue)\.com$/, null, new RegExp(String.raw`^\/v3` + SEG + '*$'), /\/v3\/smtp\/email$/],
]
// the line names a mail-only API host (a variable URL on it can be that host)
const MAIL_API_HOST = /gmail\.googleapis\.com|googleapis\.com(?::[0-9]+)?\/(?:upload\/|batch\/)?gmail(?:\/|\b)|api\.resend\.com|api\.(?:[a-z0-9-]+\.)?sendgrid\.com|mailgun\.net|api\.postmarkapp\.com|email(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com|api\.mailjet\.com|api\.(?:brevo|sendinblue)\.com/i
const URL_SCHEME = /^(?:[Hh][Tt][Tt][Pp][Ss]?(?=:[/\\])|[A-Za-z][A-Za-z0-9+.-]*(?=:\/\/)):[/\\]+/
const URL_START = /^(?:[Hh][Tt][Tt][Pp][Ss]?:[/\\]|[A-Za-z][A-Za-z0-9+.-]*:\/\/|[$`])/
const URL_VALUE_SHORT = 'AbcCdDeEFHKmoQrTuUwxXYyz' // curl: -O and -a take no value
const URL_VALUE_LONG = new Set([
  '--header', '--data', '--data-raw', '--data-binary', '--data-urlencode', '--data-ascii', '--json', '--form',
  '--form-string', '--upload-file', '--user', '--output', '--output-document', '--user-agent', '--referer',
  '--cookie', '--cookie-jar', '--config', '--write-out', '--max-time', '--connect-timeout', '--request',
  '--method', '--oauth2-bearer', '--proxy', '--cacert', '--cert', '--key', '--post-data', '--post-file',
  '--body-data', '--body-file', '--auth', '--password', '--http-user', '--http-password'])
const WGET_VALUE_SHORT = 'oaeiBtOTwQPUlARDIXn'
const WGET_VALUE_LONG = new Set([
  '--output-document', '--output-file', '--append-output', '--post-data', '--post-file', '--body-data', '--body-file',
  '--input-file', '--directory-prefix', '--tries', '--timeout', '--wait', '--execute', '--base', '--header',
  '--user-agent', '--method', '--referer', '--user', '--password', '--http-user', '--http-password', '--load-cookies',
  '--save-cookies', '--ca-certificate', '--certificate', '--private-key'])
const HTTPIE_VALUE_SHORT = 'aAops'
const HTTPIE_VALUE_LONG = new Set([
  '--auth', '--auth-type', '--output', '--print', '--pretty', '--style', '--session', '--session-read-only',
  '--timeout', '--max-redirects', '--cert', '--cert-key', '--verify', '--proxy', '--format-options',
  '--response-charset', '--response-mime', '--boundary', '--ssl', '--ciphers', '--default-scheme'])
const nonliteralValue = (val) => val.includes('$') || val.includes('`')
function valueWordIn(prev, longs, shorts) {
  if (prev.startsWith('--')) return longs.has(prev)
  if (prev.length < 2 || !prev.startsWith('-')) return false
  // a short cluster: the first letter that takes a value takes the rest of the word (-XPOST) or, last, the next word
  let k = -1
  for (let j = 1; j < prev.length; j++) if (shorts.includes(prev[j])) { k = j; break }
  return k === prev.length - 1
}
// the word after `prev` is that option's value (a header, a body, a user, an output file), not a URL; wget, httpie and xh
// take a value only when BOTH the curl list and their own list say so
function optionValueWord(prev, prog) {
  const p = prog.toLowerCase()
  const shared = valueWordIn(prev, URL_VALUE_LONG, URL_VALUE_SHORT)
  if (p === 'wget') return shared && valueWordIn(prev, WGET_VALUE_LONG, WGET_VALUE_SHORT)
  if (HTTPIE.test(p)) return shared && valueWordIn(prev, HTTPIE_VALUE_LONG, HTTPIE_VALUE_SHORT)
  return shared
}
// the host as the client resolves it: blanks trimmed (EVALXARGSMAIL1126, M3)
const normHost = (auth) => auth.replace(/%([0-9A-Fa-f]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
  .replace(/[。．｡]/g, '.').replace(/­/g, '').normalize('NFKC')
  .split('@').pop().trim().replace(/:[0-9]*$/, '').toLowerCase().replace(/\.+$/, '')
// %-escapes decoded once, empty and `.` segments dropped, `..` resolved
function normPath(path) {
  const decoded = path.replace(/%([0-9A-Fa-f]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
  const segs = []
  for (const s of decoded.split('/')) {
    if (s === '..') segs.pop()
    else if (s !== '' && s !== '.') segs.push(s)
  }
  return '/' + segs.join('/')
}
function mailApiProvider(host, path) {
  for (const row of MAIL_API_HOSTS) if (row[0].test(host) && (row[1] === null || row[1].test(path))) return row
  return null
}
function wordsMailHost(cmd) {
  try { return segmentsTokens(cmd).some((seg) => seg.some((w) => MAIL_API_HOST.test(w))) } catch { return false }
}
// a mail-only API host in any text of the line (the raw text, or a word once the quotes are resolved)
function lineHasMailHost() {
  if (!muaCtx) return false
  for (const e of muaCtx.texts) {
    if (e.mailHost === undefined) e.mailHost = MAIL_API_HOST.test(e.t) || wordsMailHost(e.t)
    if (e.mailHost) return true
  }
  return false
}
function mailApiUrlSends(prog, rest) {
  let plainRead = null // the method verdict, asked once and only when a URL operand needs it
  const isRead = () => (plainRead ??= curlResendVerdict(prog, rest) === 'read')
  let cannotTell = false
  for (let i = 0; i < rest.length; i++) {
    if (i && optionValueWord(rest[i - 1], prog)) continue
    const t = String(rest[i])
    const u = t.startsWith('--url=') ? t.slice(6) : t
    if (/\s/.test(u) && !URL_START.test(u)) continue // a header or a sentence; a URL or a variable word may hold a blank
    const sm = URL_SCHEME.exec(u)
    const body = sm ? u.slice(sm[0].length) : u
    let a = 0
    while (a < body.length && body[a] !== '/' && body[a] !== '?' && body[a] !== '#') a++
    let b = a
    while (b < body.length && body[b] !== '?' && body[b] !== '#') b++
    const auth = body.slice(0, a)
    const path = body.slice(a, b)
    const query = body.slice(b)
    const npath = normPath(path)
    if (nonliteralValue(auth)) {
      if ((sm || u.startsWith('$') || u.startsWith('`')) && (lineHasMailHost() || MAIL_API_HOSTS.some((row) => row[3].test(npath)))) cannotTell = true
      continue
    }
    const row = mailApiProvider(normHost(auth), npath)
    if (row === null) continue
    if (!isRead() || nonliteralValue(path) || /[{[]/.test(path + query) || !row[2].test(npath)) return true
  }
  return cannotTell && !isRead()
}
// MAILGATEHEREDOCFP1027: a send marker that only sits in DATA is no send. The interpreter's code is read with its
// prose blanked: a string literal whose text holds whitespace and every comment become spaces (length and line
// breaks kept); a literal without whitespace (a URL, a package name, a 'sendmail' argv item) stays, and so do the
// interpolations of a template literal or an f-string. An unterminated literal is left raw to the end of where the
// scan stopped. Mirrors _mask_prose_literals in hooks/outgoing-copy-gate.py (see the rationale there);
// hooks/prose-literal-cases.json binds the two.
const PY_STR_PREFIX = /^(?:rb|br|fr|rf|r|b|u|f)$/i
const isAlpha = (ch) => /^\p{L}$/u.test(ch)
const isWordish = (ch) => /^[\p{L}\p{N}_]$/u.test(ch)
const blankText = (s) => Array.from(s, (ch) => (ch === '\n' ? '\n' : ' ')).join('')
export function maskProseLiterals(text, lang, commentsOnly = false) {
  if (lang !== 'py' && lang !== 'js') return text
  const chars = Array.from(text)
  const n = chars.length
  const at = (k, s) => { for (let q = 0; q < s.length; q++) if (chars[k + q] !== s[q]) return false; return true }
  const slice = (a, b) => chars.slice(a, b).join('')
  // ASCII whitespace only, the same set in both twins (str.isspace and \s differ outside ASCII).
  const isSpace = (ch) => ' \t\n\r\f\v'.includes(ch)
  const out = []
  let i = 0
  while (i < n) {
    const c = chars[i]
    if ((lang === 'py' && c === '#') || (lang === 'js' && at(i, '//'))) {
      let j = chars.indexOf('\n', i)
      if (j === -1) j = n
      out.push(blankText(slice(i, j)))
      i = j
      continue
    }
    if (lang === 'js' && at(i, '/*')) {
      let j = -1
      for (let k = i + 2; k < n - 1; k++) if (chars[k] === '*' && chars[k + 1] === '/') { j = k; break }
      if (j === -1) { out.push(slice(i, n)); break }
      out.push(blankText(slice(i, j + 2)))
      i = j + 2
      continue
    }
    if (c === "'" || c === '"' || (lang === 'js' && c === '`')) {
      let prefix = ''
      if (lang === 'py') {
        let k = i
        while (k > 0 && isAlpha(chars[k - 1]) && i - k < 2) k--
        if (k < i && PY_STR_PREFIX.test(slice(k, i)) && (k === 0 || !isWordish(chars[k - 1]))) prefix = slice(k, i).toLowerCase()
      }
      const triple = lang === 'py' && at(i, c + c + c)
      const quote = triple ? c + c + c : c
      const interp = (lang === 'js' && c === '`') || prefix.includes('f')
      const multiline = triple || (lang === 'js' && c === '`')
      let j = i + quote.length
      const parts = []
      let buf = ''
      let closed = false
      while (j < n) {
        const ch = chars[j]
        if (ch === '\\' && j + 1 < n) { buf += ch + chars[j + 1]; j += 2; continue }
        if (at(j, quote)) { closed = true; break }
        if (ch === '\n' && !multiline) break
        if (interp && ((lang === 'js' && at(j, '${')) || (lang === 'py' && ch === '{' && !at(j, '{{')))) {
          const start = j + (lang === 'js' ? 2 : 1)
          let depth = 1
          let k = start
          while (k < n && depth) {
            if (chars[k] === '{') depth++
            else if (chars[k] === '}') depth--
            k++
          }
          if (depth) break
          parts.push([false, buf])
          buf = ''
          parts.push([true, slice(j, k)])
          j = k
          continue
        }
        if (interp && lang === 'py' && at(j, '{{')) { buf += '{{'; j += 2; continue }
        buf += ch
        j++
      }
      if (!closed) {
        // Raw up to where the scan stopped: its text is not read again as code (a `//` in it is no comment).
        out.push(slice(i, j))
        i = j
        continue
      }
      if (commentsOnly) { out.push(slice(i, j + quote.length)); i = j + quote.length; continue } // FIX1: comments blanked, every literal kept raw
      parts.push([false, buf])
      const prose = parts.some(([code, s]) => !code && Array.from(s).some(isSpace))
      out.push(quote)
      for (const [code, s] of parts) out.push(code || !prose ? s : blankText(s))
      out.push(quote)
      i = j + quote.length
      continue
    }
    out.push(c)
    i++
  }
  return out.join('')
}
// The masking language of an interpreter: python, a JS runtime, else none.
const langOf = (prog) => (PYTHON.test(basename(prog)) ? 'py' : NODEISH.test(basename(prog)) ? 'js' : null)
const stringCodeSends = (masked, raw) => CODE_RUNS_STRING.test(masked) && (CODE_SEND.test(raw) || CODE_SEND_MODULE.test(raw))
// NFKCPYIDENT1116 (card 9b8e0141): python NFKC-normalizes identifiers, so `import <math-bold smtplib>` imports smtplib.
// Python code text is scanned raw AND NFKC-normalized (only when NFKC changes it); either hit is a send. Never applied
// to the shell command text (fullwidth punctuation must not become syntax).
const nfkcVariant = (text, lang) => {
  if (lang !== 'py') return null
  const n = text.normalize('NFKC')
  return n !== text ? n : null
}
// card 6a527354 (M4 N1), twin of _uescape_variant: JS reads `Bun.$` / `Deno.Command` as the plain identifier. Only
// the identifier characters (ASCII letters, digits, `_`, `$`) are decoded, so a quote or a backslash never changes how
// the text is masked; the body is judged once more with them decoded.
const U_ESC = /\\u(?:([0-9A-Fa-f]{4})|\{([0-9A-Fa-f]{1,8})\})/g
const uescapeVariant = (text) => {
  if (!text.includes('\\u')) return null
  const n = text.replace(U_ESC, (m, a, b) => {
    const cp = parseInt(a || b, 16)
    const c = cp < 128 ? String.fromCharCode(cp) : ''
    return c && /[A-Za-z0-9_$]/.test(c) ? c : m
  })
  return n !== text ? n : null
}
const codeStringSends = (code, lang = null) => {
  if (codeStringSendsRaw(code, lang)) return true
  const u = uescapeVariant(code)
  if (u !== null && codeStringSendsRaw(u, lang)) return true
  const n = nfkcVariant(code, lang)
  return n !== null && codeStringSendsRaw(n, lang)
}
const codeStringSendsRaw = (code, lang = null) => {
  const masked = maskProseLiterals(code, lang)
  return CODE_SEND.test(masked) || CODE_SEND_MODULE.test(masked) || webMailSends(masked) ||
    stringCodeSends(masked, code) || (CODE_EXECISH.test(masked) && (CODE_SENDER_LIT.test(code) || codeGogSends(code)))
}

// Index of the quote that closes the ANSI-C string opened by `$'` at i, or -1.
function ansiCEnd(cmd, i) {
  for (let j = i + 2; j < cmd.length; j++) {
    if (cmd[j] === '\\' && j + 1 < cmd.length) { j++; continue }
    if (cmd[j] === "'") return j
  }
  return -1
}

// NF-1 (card c1585240): the text of a `$'...'` literal with its standard escapes decoded, as the shell reads it
// (\n \t \r \\ \' \" \xHH \NNN \uHHHH \UHHHHHHHH); any other escape stays as written. An octal escape is one byte
// (\563 is `s`, \400 is NUL). A NUL (any spelling; \c@, \c<space> and \c<backtick> too, bash's control-character
// rule) ends the value: the text after it is gone, ONE NUL stays at the end as a marker (nulSegments drops it for an
// exec'd command, keeps it for eval / source, a send there). A value the text cannot carry (our own
// marker characters \x01-\x06, a lone byte >= 0x80, a surrogate, a code point past U+10FFFF) stays as written.
// Mirrored in hooks/outgoing-copy-gate.py (_ansi_c_decode).
const ANSI_C_SIMPLE = { n: '\n', t: '\t', r: '\r', '\\': '\\', "'": "'", '"': '"',
  a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v' } // MEDIUM-3: \v \f split GNU `env -S`
function ansiCDecode(body) {
  const out = body.replace(/\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(c[@ `])|([\s\S]))/g, (m, x, u, U, o, nul, c) => {
    if (nul !== undefined) return '\0'
    if (c !== undefined) return Object.hasOwn(ANSI_C_SIMPLE, c) ? ANSI_C_SIMPLE[c] : m
    let v = parseInt(x ?? u ?? U ?? o, o !== undefined ? 8 : 16)
    if (o !== undefined) v &= 0xFF // MEDIUM-1: bash and zsh keep one byte of an octal escape (measured: \563 is `s`, \400 is NUL)
    if (v === 0) return '\0'
    return v >= 7 && v <= 0x10FFFF && !(v >= 0xD800 && v <= 0xDFFF) && (u !== undefined || U !== undefined || v < 0x80) ? String.fromCodePoint(v) : m
  })
  const z = out.indexOf('\0')
  return z < 0 ? out : out.slice(0, z + 1)
}

// A word starts after one of these (or at the start): where `#` opens a comment.
const WORD_BREAK = ' \t\n;&|()<>`'

// Unquoted newline / backtick / `$(` become segment separators; quoted text is
// untouched (it is content). Tracks quote state by hand -- no shell involved.
// QUOTEPARITY1018 (graph-forward, Brainy 2958): `$'...'` (ANSI-C, where `\'` is an
// escaped quote, not the end) is rewritten into a plain single-quoted string with
// the shell's boundaries (`$$` consumed first), the `$` of `$"..."` is dropped, an
// unquoted backslash-newline (line continuation) is removed, and with comments=true
// a `#` at the start of a word skips to the end of its line, raw, as the shell
// does; comments=false reads every word. The same fixes, with the measured cases,
// as _mask_subshell_markers in hooks/outgoing-copy-gate.py (the python twin).
// CCDA9C57 (N4b): two readings of a nested construct the lexer used to get wrong.
// (N) Quotes nested in a double-quoted `$( )` / backtick: the shell parses the inner text afresh, the
//     tokenizer ended the outer quote at the first inner `"` and cut garbage words. The inner text of
//     such a substitution is rewritten with its `\` and `"` escaped, so it comes back as ONE word
//     holding the original inner text. Only a span that holds an unescaped inner `"` is rewritten.
// (S) The word after the closing `)` of an unquoted `$( )`, `<( )`, `>( )`, a backtick pair or an
//     arithmetic `$(( ))` / `(( ))` is an ARGUMENT of the same command, but the `;` the mask writes for
//     the opener makes it a segment of its own. The mask marks the segment that starts right there with
//     a one-character word (CONT) that segmentsTokens turns into `.cont` on the segment: the word rules
//     R1/R2 (not the older rules) skip it -- the flat reading (flattenSubstitutions) holds the same
//     words in their right place. The marker is OURS: the same character in the input is replaced.
// Mirrors _dq_subst_span / _arith_close / _mask_subshell_markers / _segments_tokens in
// hooks/outgoing-copy-gate.py.
const CONT = '\x01'
// GLUEDREDIR1108: a one-character word the mask writes in front of the `&` of `&>` and the `|` of `>|`. Each is a
// separator for a shell that does not know the operator (the old reading, kept) and the middle of a redirection
// for one that does: segmentsTokens also yields the segment that runs on across it. OURS: input is scrubbed.
const AMP = '\x06'
// s5b: a `$` inside single quotes (or an ANSI-C literal) expands nothing. segmentsTokens writes it as this one-character
// marker while it reads the word, restores the `$` and keeps the marked text in toks.r[i], so the parameter-reference scan
// (paramUncertain) can tell it from a live one. OURS: input is scrubbed. Mirrors _INERT in hooks/outgoing-copy-gate.py.
const INERT = '\x05'
const CUT_MARK = '\x0e' // card 9c19cb70 (A4-fix2): the } / ]] cut mark (markCutWords)
// card 9c19cb70 (A4-fix3): the reading mode. true = the A4-fix2 cut reading (markCutWords, \x0e scrub); false = the exact prod
// reading (0215fb67). Every public send detector (isSendInvocation, scriptRunSends) reads a command BOTH ways and reports a
// send if either does (withBothReadings), so this tree can never be less strict than prod. READING is set while a reading runs:
// nested and recursive calls inherit the mode and never start a second pair. Mirrors _READ_CUT / _both_readings in the copy gate.
let READ_CUT = true
let READING = false
// HEREDOCTAG1221 (card 2ff2428c K5): SHELL_HEREDOCS reads heredocs as the shell does (heredocAtShell). It is a further
// pair of readings, run only when the pair above found no send and met a `<<` that the two read differently.
let SHELL_HEREDOCS = false
let heredocsDiffer = false
function withBothReadings(run) {
  if (READING) return run()
  const prevMode = READ_CUT
  const pair = () => {
    heredocCache = { cmd: null, out: null }
    READ_CUT = true
    const r1 = run()
    READ_CUT = false
    const r2 = run()
    return r1 || r2
  }
  READING = true
  try {
    heredocsDiffer = false
    const wide = pair()
    if (wide || !heredocsDiffer) return wide
    SHELL_HEREDOCS = true
    return pair() || wide
  } finally {
    READ_CUT = prevMode
    SHELL_HEREDOCS = false
    heredocCache = { cmd: null, out: null }
    READING = false
  }
}
const CASE_WORD = /\bcase\b/g
// CCDA9C57-R1 (A2): the first unquoted `)` closes a `$(` only when the inner text holds neither the word `case`
// (a pattern `)`) nor a comment (`#` at a word start): then the close is not trusted and the substitution runs
// to the end. Mirrors _SUBST_UNSURE in hooks/outgoing-copy-gate.py.
const SUBST_UNSURE = /\bcase\b|(?:^|[\s;&|()<>`])#/
const NEST_DEPTH = 8

// Card 1af04dde: the index of the `)` that matches the `(` at j, quoted text and escaped characters skipped, else -1
// (unterminated quote or no match). memo (open index -> result) is shared by the calls on ONE cmd string: a scan that
// reaches an unquoted `(` at p goes on exactly as a fresh scan from p would, one level deeper, so it jumps over the
// nested group with the stored result (a -1 there is a -1 for every enclosing scan too). A deep nest then costs one
// pass, not one pass per `((` (50 KB of `(` took 16 s). Iterative: no recursion on a deep nest.
function parenMatch(cmd, j, memo) {
  const hit = memo.get(j)
  if (hit !== undefined) return hit
  const n = cmd.length
  const open = [j]
  const fail = () => { for (const o of open) memo.set(o, -1); return -1 }
  let p = j + 1
  while (p < n) {
    const c = cmd[p]
    if (c === '\\') { p += 2; continue }
    if (c === "'") {
      const k = cmd.indexOf("'", p + 1)
      if (k < 0) return fail()
      p = k + 1
      continue
    }
    if (c === '"') {
      let k = p + 1
      while (k < n && cmd[k] !== '"') k += cmd[k] === '\\' ? 2 : 1
      if (k >= n) return fail()
      p = k + 1
      continue
    }
    if (c === '(') {
      const r = memo.get(p)
      if (r === undefined) { open.push(p); p++; continue }
      if (r === -1) return fail()
      p = r + 1
      continue
    }
    if (c === ')') {
      memo.set(open.pop(), p)
      if (!open.length) return p
    }
    p++
  }
  return fail()
}

// j = index of the second `(` of `((` / `$((`. The index k of the `)` that matches it when the next
// character is `)` too (arithmetic), else -1. Quoted text and escaped characters are skipped.
// memo: see parenMatch; a caller that scans one cmd passes one Map to all its calls.
function arithClose(cmd, j, memo = new Map()) {
  const k = parenMatch(cmd, j, memo)
  return k !== -1 && k + 1 < cmd.length && cmd[k + 1] === ')' ? k : -1
}

// Index past the double quote that closes the double-quoted text starting at j, or null.
function dqEnd(cmd, j, nest) {
  const n = cmd.length
  if (nest > NEST_DEPTH) return null
  while (j < n) {
    const c = cmd[j]
    if (c === '\\') j += 2
    else if (c === '"') return j + 1
    else if (c === '$' && cmd.startsWith('$(', j)) {
      const e = parenEnd(cmd, j + 2, nest + 1)
      if (e === null) return null
      j = e[0]
    } else if (c === '`') {
      let k = j + 1
      while (k < n && cmd[k] !== '`') k += cmd[k] === '\\' ? 2 : 1
      if (k >= n) return null
      j = k + 1
    } else j++
  }
  return null
}

// [index past the `)` that closes the `$(` whose inner text starts at j, sawDq] or null. sawDq: the
// inner text holds an unescaped double quote.
// GATEDEADLINE1222 (card 2ff2428c K5): memo (inner start -> result) is shared by the calls on ONE cmd string, as in
// parenMatch: a scan notes the result of every `(` it passes, so 20 000 unclosed `"$(` cost one pass, not 20 000.
function parenEnd(cmd, j, nest = 0, memo = null) {
  const n = cmd.length
  if (nest > NEST_DEPTH) return null
  const hit = memo?.get(j)
  if (hit !== undefined) return hit
  const starts = [j]
  const saws = [false]
  const fail = () => { if (memo) for (const s of starts) memo.set(s, null); return null }
  while (j < n) {
    const c = cmd[j]
    if (c === '\\') j += 2
    else if (c === "'") {
      const k = cmd.indexOf("'", j + 1)
      if (k < 0) return fail()
      j = k + 1
    } else if (c === '"') {
      saws[saws.length - 1] = true
      const e = dqEnd(cmd, j + 1, nest)
      if (e === null) return fail()
      j = e
    } else if (c === '`') {
      let k = j + 1
      while (k < n && cmd[k] !== '`') k += cmd[k] === '\\' ? 2 : 1
      if (k >= n) return fail()
      j = k + 1
    } else if (c === '(') {
      j++
      const r = memo?.get(j)
      if (r === undefined) { starts.push(j); saws.push(false) } else if (r === null) return fail()
      else { j = r[0]; if (r[1]) saws[saws.length - 1] = true }
    } else if (c === ')') {
      j++
      const s = starts.pop()
      const saw = saws.pop()
      if (memo) memo.set(s, [j, saw])
      if (!starts.length) return [j, saw]
      if (saw) saws[saws.length - 1] = true
    } else j++
  }
  return fail()
}

const escapeInner = (s) => s.split('\\').join('\\\\').split('"').join('\\"')

// [end, text] for the dollar-paren or backtick substitution at i INSIDE double quotes when its inner
// text holds an unescaped double quote: text is the substitution with the inner backslashes and
// double quotes escaped (see (N) above); else null.
function dqSubstSpan(cmd, i, memo = null) {
  const n = cmd.length
  if (cmd[i] === '`') {
    let k = i + 1
    let saw = false
    while (k < n && cmd[k] !== '`') {
      if (cmd[k] === '"') saw = true
      k += cmd[k] === '\\' ? 2 : 1
    }
    if (k >= n || !saw) return null
    return [k + 1, '`' + escapeInner(cmd.slice(i + 1, k)) + '`']
  }
  const e = parenEnd(cmd, i + 2, 0, memo)
  if (e === null || !e[1]) return null
  return [e[0], '$(' + escapeInner(cmd.slice(i + 2, e[0] - 1)) + ')']
}

// True when the word `case` sits in cmd[a:b] (a case pattern's `)` is no substitution closer). cases
// is filled once per call; one binary search per closer keeps a deep nest linear.
function caseBetween(cases, cmd, a, b) {
  if (!cases.length) {
    cases.push(-1)
    for (const m of cmd.matchAll(CASE_WORD)) cases.push(m.index)
  }
  let lo = 0
  let hi = cases.length
  while (lo < hi) { const mid = (lo + hi) >> 1; if (cases[mid] < a) lo = mid + 1; else hi = mid }
  return lo < cases.length && cases[lo] < b
}

const FD_PREFIX = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})$/
// ZSHCLOBBER1116 (card 36478d30): zsh `>!` / `>>!` (also `&>!`, `N>!`) is the noclobber override, the same role as `>|` / `>>|`: the `!`
// belongs to the operator, so a spaced target (`>! /tmp/o sendmail`) is a target and the word after it is the head word again.
// A lone `!` (history / negation) is no operator. Mirrors _REDIR_HEAD.
const REDIR_HEAD = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<|<>|>>!?|>!?|<)([\s\S]*)$/

// GLUEDREDIR1108: how many words the redirection at toks[i] takes: 1 with its target glued on (`>/dev/null`, `2>x`),
// 2 for a bare operator (`>`, then the target word), 0 when toks[i] is no redirection. The head-word finder steps
// over these in front of a command and after a wrapper. Mirrors _redir_width in hooks/outgoing-copy-gate.py.
// toks.q[i] is true for a word that reads like a redirection but whose `<` / `>` was quoted or escaped
// (`flock '>x' sendmail`): an ordinary argument, so 0. segmentsTokens sets q; a plain array has none.
// sliceTok: toks[a:b] behind `head` (default none), q carried along (hand a fresh array to code that rebuilds toks).
function sliceTok(toks, a, b, head = []) {
  const r = [...head, ...toks.slice(a, b)]
  if (toks.q) r.q = Array(head.length).concat(toks.q.slice(a, b))
  if (toks.r) r.r = Array(head.length).concat(toks.r.slice(a, b)) // s5b: the single-quoted-`$` text of the words
  if (toks.e) r.e = Array(head.length).concat(toks.e.slice(a, b)) // 9593e4c5 (T3): the empty here-string marks
  return r
}

function redirWidth(toks, i) {
  if (toks.q && toks.q[i]) return 0
  const m = REDIR_HEAD.exec(toks[i])
  if (!m) return 0
  return m[1] ? 1 : Math.min(2, toks.length - i)
}

// GLUEDREDIR1108: j moved past the redirections that stand at j. An option's value is the next word that is no
// redirection: `sudo --user>x root` / `bash -c>x 'STR'` take `root` / 'STR', not `>x`. Mirrors _after_redirs.
function afterRedirs(toks, j) {
  while (j < toks.length && redirWidth(toks, j)) j += redirWidth(toks, j)
  return j
}

// The index after the value of the option at toks[i]. A redirection in the value slot is read both ways: stepped
// over (the shell does), the value being the word behind it, and as the value itself; the command start of the
// second reading goes to starts, so either one being a send counts. Mirrors _value_end.
function valueEnd(toks, i, starts) {
  if (redirWidth(toks, i + 1)) starts.push(i + 2)
  return afterRedirs(toks, i + 1) + 1
}

// The indices of the words of toks that are no redirection. Mirrors _word_index.
function wordIndex(toks) {
  const out = []
  for (let i = 0; i < toks.length;) {
    const rw = redirWidth(toks, i)
    if (rw) i += rw
    else out.push(i++)
  }
  return out
}

// `sh -c STR` as a head of its own: STR is one word whatever it starts with (the q flag keeps it from reading as a redirection).
function shHead(str) {
  const h = ['sh', '-c', str]
  h.q = [false, false, true]
  return h
}

// GLUEDREDIR1108: true when the word being built in out is not empty and is not the fd prefix of the redirection
// that follows (`2` in `2>f`, `{fd}` in `{fd}>f`). An unquoted `<` / `>` then ends that word, as if a space stood
// there: `sendmail>/dev/null` is `sendmail` + `>/dev/null`. Mirrors _glued_before_redir in hooks/outgoing-copy-gate.py.
function gluedBeforeRedir(out) {
  let w = ''
  for (let p = out.length - 1; p >= 0; p--) {
    const piece = out[p]
    for (let k = piece.length - 1; k >= 0; k--) {
      if (WORD_BREAK.includes(piece[k])) return w !== '' && !FD_PREFIX.test(w)
      w = piece[k] + w
      if (w.length > 64) return true
    }
  }
  return w !== '' && !FD_PREFIX.test(w)
}

export function maskSubshellMarkers(cmd, comments = true) {
  cmd = cmd.split(CONT).join('\x02').split('\x03').join('\x02').split(AMP).join('\x02').split(INERT).join('\x02') // the markers are ours alone
  if (READ_CUT) cmd = cmd.split(CUT_MARK).join('\x02') // card 9c19cb70 (A4-fix2); the prod reading (A4-fix3) has no such mark
  const out = [] // the pieces built so far (a string grown by += is flattened by every backward look in gluedBeforeRedir)
  let q = null
  const stack = [] // open parentheses outside quotes: [kind, index], kind 'P' group or 'S' substitution
  const arith = new Map() // index of an arithmetic closing `)` -> true when it is the last one
  let bt = false // inside an unquoted backtick pair
  let arTo = -1 // index of the last `)` of the arithmetic text being read: a `<` / `>` up to there is no redirection
  const cases = []
  const am = new Map() // card 1af04dde: arithClose memo for this cmd
  const pm = new Map() // parenEnd memo for this cmd
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (q) {
      if (ch === '\\' && q === '"' && i + 1 < cmd.length) { out.push(cmd[i] + cmd[i + 1]); i++; continue }
      if (q === '"' && (ch === '`' || (ch === '$' && cmd.startsWith('$(', i)))) {
        const span = dqSubstSpan(cmd, i, pm)
        if (span !== null) { out.push(span[1]); i = span[0] - 1; continue }
      }
      if (ch === q) q = null
      out.push(ch)
      continue
    }
    if (comments && ch === '#' && (i === 0 || WORD_BREAK.includes(cmd[i - 1]))) {
      const j = cmd.indexOf('\n', i)
      if (j === -1) break
      i = j - 1 // the newline itself stays: it ends the command
      continue
    }
    if (ch === "'" || ch === '"') { q = ch; out.push(ch); continue }
    if (ch === '\\' && cmd[i + 1] === '\n') { i++; continue }
    if (ch === '\\' && i + 1 < cmd.length) { out.push(cmd[i] + cmd[i + 1]); i++; continue }
    if (ch === '\n') { out.push(';'); continue }
    if (ch === '`') { out.push(bt ? '; ' + CONT + ' ' : ';'); bt = !bt; continue }
    if (ch === '$' && cmd[i + 1] === '(') {
      if (cmd.startsWith('$((', i)) {
        const k = arithClose(cmd, i + 2, am)
        if (k !== -1) { out.push(';( ' + CONT + ' '); arith.set(k, false); arith.set(k + 1, true); arTo = Math.max(arTo, k + 1); i += 2; continue }
      }
      stack.push(['S', i]); out.push(';'); i++; continue
    }
    if (ch === '$' && cmd[i + 1] === '$') { out.push('$$'); i++; continue }
    if (ch === '$' && cmd[i + 1] === '"') continue
    if (ch === '$' && cmd[i + 1] === "'") {
      const j = ansiCEnd(cmd, i)
      if (j !== -1) {
        out.push("'" + ansiCDecode(cmd.slice(i + 2, j)).split("'").join(`'"'"'`) + "'")
        i = j
        continue
      }
    }
    if (ch === '(') {
      if (cmd.startsWith('((', i)) {
        const k = arithClose(cmd, i + 1, am)
        if (k !== -1) { out.push('(( ' + CONT + ' '); arith.set(k, false); arith.set(k + 1, true); arTo = Math.max(arTo, k + 1); i++; continue }
      }
      stack.push([i > 0 && (cmd[i - 1] === '<' || cmd[i - 1] === '>') ? 'S' : 'P', i]); out.push('('); continue
    }
    if (ch === ')') {
      if (arith.has(i)) { out.push(arith.get(i) ? ') ' + CONT + ' ' : ')'); continue }
      if (stack.length) {
        const [kind, at] = stack.pop()
        if (kind === 'S' && !caseBetween(cases, cmd, at, i)) { out.push('; ' + CONT + ' '); continue }
      }
    }
    // GLUEDREDIR1108: `&>` is a separator (as before) AND a redirection: segmentsTokens reads both
    if (ch === '&' && i > arTo && cmd[i + 1] === '>' && cmd[i - 1] !== '&') { out.push(' ' + AMP + ' & '); continue }
    // GLUEDREDIR1108: an unquoted redirection operator ends the word before it (`<(` / `>(` stays as it was)
    if ((ch === '<' || ch === '>') && i > arTo && cmd[i + 1] !== '(' && gluedBeforeRedir(out)) out.push(' ')
    out.push(ch)
    // the `&` of `>&` / `<&` is part of the operator, not a background `&`
    if ((ch === '<' || ch === '>') && i > arTo && cmd[i + 1] === '&' && cmd[i + 2] !== '&') { out.push('\x03'); i++ }
    // the clobber `>|` is a pipe (as before) AND a redirection (`<>|` is a pipe only)
    else if (ch === '>' && i > arTo && cmd[i + 1] === '|' && cmd[i - 1] !== '<') { out.push(' ' + AMP + ' | '); i++ }
  }
  return out.join('')
}

// Card 1af04dde: the closing lines of cmd, built once per scan: word -> the sorted line starts whose line is that word
// followed by a whitespace character or the end (`dash`: after the leading tabs), with the index just past the word.
// A closing marker `\2(?=\s|$)` is a run of word characters, so it can only be the WHOLE word run at a line start.
const WORD_CH = /\w/
const SPACE_CH = /\s/
function closingLines(cmd) {
  const plain = new Map()
  const dash = new Map()
  const n = cmd.length
  const add = (map, w, at, end) => { const l = map.get(w); if (l) l.push([at, end]); else map.set(w, [[at, end]]) }
  for (let p = cmd.indexOf('\n') + 1; p > 0; p = cmd.indexOf('\n', p) + 1) {
    let t = p
    while (t < n && cmd[t] === '\t') t++
    for (const [map, a] of t === p ? [[plain, p], [dash, p]] : [[dash, t]]) {
      let e = a
      while (e < n && WORD_CH.test(cmd[e])) e++
      if (e > a && (e === n || SPACE_CH.test(cmd[e]))) add(map, cmd.slice(a, e), p, e)
    }
  }
  // R1-E1: the distinct word lengths, longest first, so heredocAt tries only lengths that can close (their sum is at most
  // the length of cmd, so there are at most about sqrt(2n) of them); trying every prefix of a 200 KB word was quadratic
  const lengths = (map) => [...new Set([...map.keys()].map((w) => w.length))].sort((a, b) => b - a)
  return { plain, dash, plainLengths: lengths(plain), dashLengths: lengths(dash) }
}

// The heredoc match whose `<<` is at index i (the `<<-` form closes at a tab-indented marker line): the same result,
// groups and index as HEREDOC_RE / HEREDOC_DASH_RE run sticky at i (the grammar this follows), or null. Card 1af04dde:
// the regex rescanned the rest of cmd for every unterminated opener (200 KB of `<<EOF` lines took 10.5 s); this reads
// the opener, then looks the marker up in closingLines. The regex order is kept: the longest marker first (the word
// may give back characters, `<<EOFX` closes at `EOF` when no `EOFX` line follows), and for one marker the first line
// start after the opener's newline. ctx: {} shared by the calls on ONE cmd string (holds the closing-line index).
function heredocAt(cmd, i, ctx = {}, plainClose = false) {
  if (SHELL_HEREDOCS) return heredocAtShell(cmd, i, ctx, { stop: !plainClose })
  const m = heredocAtWide(cmd, i, ctx, plainClose)
  if (READING && !heredocsDiffer) {
    const s = heredocAtShell(cmd, i, ctx, { stop: !plainClose })
    if ((s ? s[0] : null) !== (m ? m[0] : null) || (s && s[2] !== m[2])) heredocsDiffer = true
  }
  return m
}

function heredocAtWide(cmd, i, ctx, plainClose) {
  const n = cmd.length
  const opensDash = cmd.startsWith('<<-', i)
  const dashed = opensDash && !plainClose // plainClose: HEREDOC_RE's own reading (a `<<-` opener closes only at a column-0 marker)
  const skip = opensDash ? 3 : 2
  let j = i + skip
  while (j < n && SPACE_CH.test(cmd[j])) j++
  const qc = cmd[j]
  if (qc === "'" || qc === '"') {
    let e = j + 1
    while (e < n && WORD_CH.test(cmd[e])) e++
    if (e === j + 1 || cmd[e] !== qc) return null
    j++
  } else if (qc === '\\') j++
  let we = j
  while (we < n && WORD_CH.test(cmd[we])) we++
  if (we === j) return null
  const nl = cmd.indexOf('\n', we)
  if (nl === -1) return null
  if (!ctx.lines) ctx.lines = closingLines(cmd)
  const map = dashed ? ctx.lines.dash : ctx.lines.plain
  for (const len of dashed ? ctx.lines.dashLengths : ctx.lines.plainLengths) {
    if (len > we - j) continue
    const w = j + len
    const list = map.get(cmd.slice(j, w))
    if (!list) continue
    let lo = 0
    let hi = list.length
    while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid][0] <= nl) lo = mid + 1; else hi = mid }
    if (lo === list.length) continue
    const m = [cmd.slice(i, list[lo][1]), cmd.slice(i, nl), cmd.slice(j, w)]
    m.index = i
    m.input = cmd
    return m
  }
  return null
}

// HEREDOCTAG1221 (card 2ff2428c K5): the SHELL reading of a heredoc, a further reading next to the one above and never
// in its place (withBothReadings): the delimiter is the shell's whole word, the body ends at the line that is exactly it
// (after <<- leading tabs only), and after a `<<` whose word cannot be told (`$`, a backtick, an open quote) no further
// heredoc is taken out. A send in either reading is a send, so this one only adds denials.
const SHELL_META = /[ \t\n;&|()<>]/
const SHELL_PLAIN_TAG = /^\w[^ \t\n;&|()<>'"\\]*$/
const SHELL_DELIM_LIMIT = 256

// The delimiter word that starts at j, quotes removed: [word, index after it], or null when it cannot be told.
function heredocDelimiter(cmd, j) {
  let word = ''
  let k = j
  while (k < cmd.length && !SHELL_META.test(cmd[k])) {
    if (k - j > SHELL_DELIM_LIMIT) return null
    const c = cmd[k]
    if (c === "'" || c === '"') {
      const e = cmd.indexOf(c, k + 1)
      if (e === -1 || e - j > SHELL_DELIM_LIMIT) return null
      const part = cmd.slice(k + 1, e)
      if (part.includes('\n') || (c === '"' && /[\\$`]/.test(part))) return null
      word += part
      k = e + 1
    } else if (c === '\\') {
      if (k + 1 >= cmd.length || cmd[k + 1] === '\n') return null
      word += cmd[k + 1]
      k += 2
    } else if (c === '$' || c === '`') return null
    else { word += c; k++ }
  }
  return k === j ? null : [word, k]
}

// line text -> [[line start, text start]] for every line after the first (`tabs`: keyed without the leading tabs).
function shellLineIndex(cmd) {
  const exact = new Map()
  const tabs = new Map()
  const add = (map, key, p, t) => { const l = map.get(key); if (l) l.push([p, t]); else map.set(key, [[p, t]]) }
  for (let p = cmd.indexOf('\n') + 1; p > 0; p = cmd.indexOf('\n', p) + 1) {
    const e = cmd.indexOf('\n', p)
    const line = cmd.slice(p, e === -1 ? cmd.length : e)
    let t = 0
    while (line[t] === '\t') t++
    add(exact, line, p, p)
    add(tabs, line.slice(t), p, p + t)
  }
  return { exact, tabs }
}

// The shape of heredocAt's result, read as the shell reads it. stop: an untellable `<<` ends the search for this cmd
// (ctx.stopAt). plain: only WORD, 'WORD' and "WORD" are read, every other spelling is untellable (the shared rule of
// heredoc-end-cases.json).
function heredocAtShell(cmd, i, ctx, { stop = true, plain = false } = {}) {
  if (i >= ctx.stopAt) return null
  const unsure = () => { if (stop) ctx.stopAt = i; return null }
  const dash = cmd[i + 2] === '-'
  let j = i + (dash ? 3 : 2)
  while (cmd[j] === ' ' || cmd[j] === '\t') j++
  const d = heredocDelimiter(cmd, j)
  if (!d) return unsure()
  const [word, we] = d
  if (plain) {
    const raw = cmd.slice(j, we)
    if (!SHELL_PLAIN_TAG.test(word) || (raw !== word && raw !== `'${word}'` && raw !== `"${word}"`)) return unsure()
  }
  // the next newline is remembered: one indexOf per opener on a long line was quadratic
  if (!(we >= ctx.nlFrom && (ctx.nl === -1 || ctx.nl >= we))) { ctx.nlFrom = we; ctx.nl = cmd.indexOf('\n', we) }
  const nl = ctx.nl
  if (nl === -1) return null
  if (!ctx.shellLines) ctx.shellLines = shellLineIndex(cmd)
  const list = (dash ? ctx.shellLines.tabs : ctx.shellLines.exact).get(word)
  if (!list) return null
  let lo = 0
  let hi = list.length
  while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid][0] <= nl) lo = mid + 1; else hi = mid }
  if (lo === list.length) return null
  const m = [cmd.slice(i, list[lo][1] + word.length), cmd.slice(i, nl), word]
  m.index = i
  m.input = cmd
  return m
}

// The twins of self-pace-gate.mjs and hooks/outgoing-copy-gate.py, bound by hooks/heredoc-end-cases.json: the closing
// line as a pattern, and the heredocs of a command (every `<<`, quoted ones included) under the shared rule.
export function heredocEndRx(tag, tabs) {
  return new RegExp(`(?<![^\\n])${tabs ? '\\t*' : ''}${tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![^\\n])`)
}
function heredocShellMatches(cmd) {
  const out = []
  const ctx = {}
  for (let at = cmd.indexOf('<<'); at !== -1; at = cmd.indexOf('<<', at)) {
    if (cmd.startsWith('<<<', at)) { at += 3; continue }
    const m = heredocAtShell(cmd, at, ctx, { plain: true })
    if (m) { out.push(m); at += m[0].length } else if (ctx.stopAt !== undefined) return out
    else at += 2
  }
  return out
}
export { heredocShellMatches as heredocMatches }

// PERFMEMO502: the matches of cmd.matchAll(HEREDOC_RE), quoted `<<` included, in order, with the same groups and index,
// found linearly (heredocAt with HEREDOC_RE's plain close at every `<<`, resuming after a match as matchAll does). The
// v1.50.0 writtenScripts / heredocBodySpans ran the regex itself: a 50 KB heredoc word took 0.95 s, 200 KB past 20 s.
function heredocRawMatches(cmd) {
  const out = []
  const ctx = {}
  for (let i = cmd.indexOf('<<'); i !== -1;) {
    const m = heredocAt(cmd, i, ctx, true)
    if (m) { out.push(m); i = cmd.indexOf('<<', i + Math.max(1, m[0].length)) } else i = cmd.indexOf('<<', i + 1)
  }
  return out
}

// cmd.replace(HEREDOC_RE, '$1'), linearly: the same matches (heredocRawMatches), each cut to its opening line. The regex
// itself took 11 s on 200 KB of `<<EOF` lines (card ff8723f2: COPYSUBST1116 came from upstream with the regex in it).
export function cutRawHeredocBodies(cmd) {
  let out = ''
  let at = 0
  for (const m of heredocRawMatches(cmd)) {
    out += cmd.slice(at, m.index) + m[1]
    at = m.index + m[0].length
  }
  return out + cmd.slice(at)
}

// CCDA9C57-R1 (replay): [end, inner] when the `$((` at i is an arithmetic expansion without a double quote inside,
// else null. Its text is no command: only a substitution NESTED in it runs. Mirrors _arith_expansion.
function arithExpansion(cmd, i) {
  const k = arithClose(cmd, i + 2)
  if (k === -1 || cmd.slice(i + 3, k).includes('"')) return null
  return [k + 2, cmd.slice(i + 3, k)]
}

// CCDA9C57-R1 (B3): j = index just after the `[` of a legacy arithmetic `$[`. The index of the `]` that closes
// it (nested brackets counted, a backslash escapes), else -1. Mirrors _bracket_close.
// Card 1af04dde: memo (the index before a scan start -> result) is shared by the calls on ONE cmd string, as in
// parenMatch: a scan that reaches a `[` at p goes on as the scan from p + 1 would, one level deeper, so it jumps over
// the nested part with the stored result (a -1 there is a -1 for the enclosing scan too). 200 KB of `$[(` took 18 s.
function bracketClose(cmd, j, memo = new Map()) {
  const hit = memo.get(j - 1)
  if (hit !== undefined) return hit
  const n = cmd.length
  const open = [j - 1]
  const fail = () => { for (const o of open) memo.set(o, -1); return -1 }
  while (j < n) {
    const c = cmd[j]
    if (c === '\\') { j += 2; continue }
    if (c === '[') {
      const r = memo.get(j)
      if (r === undefined) { open.push(j); j++; continue }
      if (r === -1) return fail()
      j = r + 1
      continue
    }
    if (c === ']') {
      memo.set(open.pop(), j)
      if (!open.length) return j
    }
    j++
  }
  return fail()
}

// The heredocs of cmd, in order: HEREDOC_RE matches whose `<<` is NOT inside quotes. A quoted
// `<<` (`echo "<<EOF"`) is text, and taking it for a heredoc dropped the commands after it as
// a body (H1, card 11f53410). The quote scan skips each heredoc BODY it finds, so an
// apostrophe in prose does not flip the state for the next one. Read with and without shell
// comments like the classifier itself and the matches of both readings are united: a `<<`
// counts as text only when BOTH readings see it quoted. Mirrors _heredoc_matches in
// hooks/outgoing-copy-gate.py.
let heredocCache = { cmd: null, out: null } // one scan per command string, not one per caller
function heredocMatches(cmd) {
  if (heredocCache.cmd === cmd) return heredocCache.out
  const found = new Map()
  const n = cmd.length
  const am = new Map() // card 1af04dde: arithClose memo for this cmd (both readings)
  const hctx = {} // card 1af04dde: heredocAt index for this cmd
  const bm = new Map() // card 1af04dde: bracketClose memo for this cmd
  for (const comments of [true, false]) {
    let i = 0
    let q = null
    while (i < n) {
      const ch = cmd[i]
      if (q) {
        if (ch === '\\' && q === '"') { i += 2; continue }
        if (ch === q) q = null
        i++
        continue
      }
      if (ch === '\\') { i += 2; continue }
      if (ch === '$' && cmd[i + 1] === "'") {
        const j = ansiCEnd(cmd, i)
        if (j !== -1) { i = j + 1; continue }
      }
      if (ch === "'" || ch === '"') { q = ch; i++; continue }
      if (comments && ch === '#' && (i === 0 || WORD_BREAK.includes(cmd[i - 1]))) {
        const j = cmd.indexOf('\n', i)
        i = j === -1 ? n : j
        continue
      }
      // CCDA9C57-R1 (B3): `<<` inside an arithmetic expression is a shift, not a heredoc opener
      if (ch === '$' && cmd.startsWith('$((', i)) {
        const k = arithClose(cmd, i + 2, am)
        if (k !== -1) { i = k + 2; continue }
      }
      if (ch === '$' && cmd.startsWith('$[', i)) {
        const k = bracketClose(cmd, i + 2, bm)
        if (k !== -1) { i = k + 1; continue }
      }
      if (ch === '(' && cmd.startsWith('((', i)) {
        const k = arithClose(cmd, i + 1, am)
        if (k !== -1) { i = k + 2; continue }
      }
      if (ch === '<' && cmd.startsWith('<<<', i)) {
        // CCDA9C57: `<<<` is a here-string, never a heredoc opener: step over the whole run, or its
        // 2nd and 3rd `<` would open `<<EOF` / `<<"EOF"` and swallow the next lines as a body.
        // Mirrors _heredoc_matches in hooks/outgoing-copy-gate.py.
        while (i < n && cmd[i] === '<') i++
        continue
      }
      if (ch === '<' && cmd.startsWith('<<', i)) {
        const m = heredocAt(cmd, i, hctx)
        if (m) {
          if (!found.has(m.index)) found.set(m.index, m)
          i = m.index + m[0].length
          continue
        }
      }
      i++
    }
  }
  const out = []
  let lastEnd = 0
  for (const start of [...found.keys()].sort((a, b) => a - b)) {
    if (start >= lastEnd) { const m = found.get(start); out.push(m); lastEnd = start + m[0].length }
  }
  heredocCache = { cmd, out }
  return out
}

// cmd with every heredoc body cut and its opening line kept (was cmd.replace(HEREDOC_RE, '$1')).
function stripHeredocBodies(cmd) {
  let out = ''
  let last = 0
  for (const m of heredocMatches(cmd)) {
    out += cmd.slice(last, m.index) + m[1]
    last = m.index + m[0].length
  }
  return out + cmd.slice(last)
}

// Quote-aware tokenizer -> [[token, ...], ...] per segment. Throws on an
// unbalanced quote (the caller falls back to the legacy content patterns).
// Card 1af04dde: FD_PREFIX as a state machine, one character at a time, so segmentsTokens never runs the regex on a long
// growing word (200 KB of `<<<` took 6.9 s: every test flattened the word). 0 empty, FD_DIGITS `[0-9]+`, 2 `{`,
// 3 `{name`, FD_BRACED `{name}`, 5 no prefix (final). tok is an fd prefix exactly when the state is FD_DIGITS or FD_BRACED.
const FD_DIGITS = 1
const FD_BRACED = 4
const FD_NAME_HEAD = /[A-Za-z_]/
const FD_NAME_CH = /[A-Za-z0-9_]/
const FD_DIGIT = /[0-9]/
function fdStep(st, c) {
  if (st === 0) return FD_DIGIT.test(c) ? FD_DIGITS : c === '{' ? 2 : 5
  if (st === FD_DIGITS) return FD_DIGIT.test(c) ? FD_DIGITS : 5
  if (st === 2) return FD_NAME_HEAD.test(c) ? 3 : 5
  if (st === 3) return FD_NAME_CH.test(c) ? 3 : c === '}' ? FD_BRACED : 5
  return 5
}

// card 9c19cb70 (A4-fix, A4-fix2): a \x0e (its own character; \x05 is INERT) in front of each unquoted, unescaped, standalone `}` / `]]` word that closes an open
// `{` / `[[` word, so only such a word cuts a command (a quoted or escaped option value never does). Mirrors _mark_cut_words.
function markCutWords(s) {
  const out = []
  let q = '', i = 0, brace = 0, dbr = 0, start = true
  const n = s.length
  while (i < n) {
    const c = s[i]
    if (q === "'") { out.push(c); if (c === "'") q = ''; i++; start = false; continue }
    if (c === '\\') { out.push(s.slice(i, i + 2)); i += 2; start = false; continue }
    if (q === '"') { out.push(c); if (c === '"') q = ''; i++; start = false; continue }
    if (c === "'" || c === '"') { q = c; out.push(c); i++; start = false; continue }
    if (start) {
      let hit = null
      for (const w of ['[[', ']]', '{', '}']) {
        const e = i + w.length
        if (s.startsWith(w, i) && (e === n || ' \t\n;&|)'.includes(s[e]))) { hit = w; break }
      }
      if (hit) {
        if (hit === '{') brace++
        else if (hit === '[[') dbr++
        else if (hit === '}' && brace > 0) { brace--; out.push(CUT_MARK) }
        else if (hit === ']]' && dbr > 0) { dbr--; out.push(CUT_MARK) }
        out.push(hit); i += hit.length; start = false; continue
      }
    }
    out.push(c)
    start = ' \t\n;&|('.includes(c)
    i++
  }
  return out.join('')
}

export function segmentsTokens(cmd, comments = true) {
  const masked = maskSubshellMarkers(stripHeredocBodies(cmd), comments)
  const s = READ_CUT ? markCutWords(masked) : masked // A4-fix3: the prod reading (READ_CUT false) cuts nothing here
  let afterDbr = false // card 9c19cb70 (A4-fix): the previous word was a marked ]]
  const segments = []
  let cur = []
  let tok = ''
  let fd = 0 // card 1af04dde: where tok stands in FD_PREFIX, kept per character (see fdStep): no regex on the growing word
  const put = (c) => { tok += c; fd = fdStep(fd, c) }
  let hasTok = false
  let q = null
  let cont = false
  let piped = false // the segment being read is the right side of a pipe (MEDIUM-1)
  let grpPipe = false // HIGH-2: that pipe's left side was a closed group `( ... )`
  let lastClose = false // the previous word was a `)`
  let chain = null // GLUEDREDIR1108: the words before a separator that is also half a redirection (AMP)
  let amp = false
  let opened = false // the word being read began with an unquoted, unescaped `<` / `>` (after an optional fd prefix)
  let ehs = false // 9593e4c5 (T3): a quote opened right after `<<<`; an operand that stays empty marks the word (cur.e)
  const markE = (t) => { if (ehs && opened && t.endsWith('<<<') && HERESTR_OP.test(t)) (cur.e || (cur.e = []))[cur.length] = true }
  const pushTok = () => {
    if (hasTok) {
      lastClose = false
      if (tok === CONT) { if (!cur.length) cont = true } // CCDA9C57 (N4b, S): the segment that starts here continues a command
      else if (tok === AMP) amp = true // GLUEDREDIR1108: the separator that follows is also half a redirection
      else {
        const raw = tok.includes(INERT) ? tok.split('\x03').join('&') : null
        let t = raw === null ? tok.split('\x03').join('&') : raw.split(INERT).join('$')
        if (!READ_CUT) {
          // card 9c19cb70 (A4-fix3): the prod reading (0215fb67), verbatim: the q/r marks first, then the A3 cut
          if (!opened && REDIR_HEAD.test(t)) { if (!cur.q) cur.q = []; cur.q[cur.length] = true } // quoted operator: see redirWidth
          else if (raw !== null) { if (!cur.r) cur.r = []; cur.r[cur.length] = raw } // s5b: the word has a single-quoted `$`
          if (t === '{' && cur.length && cur[cur.length - 1] === ']]' && !amp) {
            // card 9c19cb70 (A3): zsh `if [[ c ]] { cmd }`: the `{` after `]]` starts a new command
            if (cont) cur.cont = true; else if (piped) { cur.piped = true; cur.grp = grpPipe }
            segments.push(cur); piped = false; cur = []; cont = false
          }
          markE(t)
          cur.push(t)
          tok = ''
          fd = 0
          hasTok = false
          opened = ehs = false
          return
        }
        const cutw = t[0] === CUT_MARK
        if (cutw) t = t.slice(1)
        if (cur.length && !amp && ((cutw && t === '}') || afterDbr)) {
          // card 9c19cb70 (A3, A4): zsh `if [[ c ]] cmd` / `{ cmd }`: any word after `]]` starts a new command
          // (elsewhere `[[ ]] word` is a parse error), and a lone `}` is a reserved word anywhere
          // (`{ true } always { cmd }`, `} else {`): it ends the command before it. Cut before the q/r marks.
          if (cont) cur.cont = true; else if (piped) { cur.piped = true; cur.grp = grpPipe }
          segments.push(cur); piped = false; cur = []; cont = false
        }
        if (!opened && REDIR_HEAD.test(t)) { if (!cur.q) cur.q = []; cur.q[cur.length] = true } // quoted operator: see redirWidth
        else if (raw !== null) { if (!cur.r) cur.r = []; cur.r[cur.length] = raw } // s5b: the word has a single-quoted `$`
        markE(t)
        cur.push(t)
        afterDbr = cutw && t === ']]'
      }
      tok = ''
      fd = 0
      hasTok = false
    }
    opened = ehs = false
  }
  const extendTok = (a, b) => { // a += b, the quoted-operator flags (q) carried along
    for (let k = 0; k < b.length; k++) {
      a.push(b[k])
      if (b.q && b.q[k]) { if (!a.q) a.q = []; a.q[a.length - 1] = true }
      if (b.r && b.r[k] !== undefined) { if (!a.r) a.r = []; a.r[a.length - 1] = b.r[k] }
      if (b.e && b.e[k]) { if (!a.e) a.e = []; a.e[a.length - 1] = true }
    }
    return a
  }
  const pushSeg = (lone = false) => {
    pushTok()
    // M-1 (a): the newline (or comment) after the `{` that follows a pipe is whitespace: the group's first command reads
    // the pipe, so the lone `{` is no segment and the pipe stays pending (lone: the operator run is `;` characters only)
    // s5b: so is (read without comments) a comment line. A line that is only `\r` is NOT: bash reads `\r` as a command word
    // that takes the pipe (s5b review, measured in a real shell), so the shell on the next line reads its own stdin
    if (cur.length && lone && piped && !cont && ((cur.length === 1 && cur[0] === '{') || cur[0].startsWith('#'))) { /* dropped, piped stays */ }
    else if (cur.length) { if (cont) cur.cont = true; else if (piped) { cur.piped = true; cur.grp = grpPipe } segments.push(cur); piped = false }
    if (amp) extendTok(chain || (chain = []), cur)
    else {
      if (chain && chain.length) segments.push(extendTok(extendTok([], chain), cur)) // the reading in which `&>` / `>|` is a redirection: the command runs on
      chain = null
    }
    cur = []
    cont = false
    amp = false
  }
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (q) {
      // inside double quotes bash drops a backslash only before $ ` " \ and a newline; before anything else it stays (`\>` is a backslash and `>`)
      if (ch === '\\' && q === '"' && i + 1 < s.length) { if ('$`"\\\n'.includes(s[i + 1])) put(s[++i]); else put(ch); continue }
      if (ch === q) { q = null; continue }
      put(q === "'" && ch === '$' ? INERT : ch)
      continue
    }
    if (ch === "'" || ch === '"') { if (s.slice(i - 3, i) === '<<<') ehs = true; q = ch; hasTok = true; continue }
    if (ch === '\\' && i + 1 < s.length) { put(s[++i]); hasTok = true; continue }
    if (ch === ' ' || ch === '\t') { pushTok(); continue }
    if (ch === '\\') throw new Error('no escaped character') // L-1: a trailing backslash is unparseable, as shlex says (the caller falls back)
    if ('|&;()'.includes(ch)) {
      let lone = false
      if (ch === ';' && piped) pushTok() // the word before the run is complete (pushSeg would do it next)
      if (ch === ';' && piped && !cont && cur.length > 0 && (cur[0] === '{' || cur[0].startsWith('#'))) { // only here the run is measured (a `;;;…` run stays linear)
        let j = i
        while (s[j] === ';') j++
        lone = !(j < s.length && '|&()'.includes(s[j]))
      }
      const afterClose = lastClose && !hasTok // HIGH-2: `)` then the pipe, nothing between
      pushSeg(lone)
      if (ch === '|' && s[i - 1] !== '|' && s[i + 1] !== '|') { piped = true; grpPipe = afterClose }
      lastClose = ch === ')'
      continue }
    if ((ch === '<' || ch === '>') && (tok === '' || fd === FD_DIGITS || fd === FD_BRACED)) opened = true
    put(ch)
    hasTok = true
  }
  if (q) throw new Error('unbalanced quote')
  pushSeg()
  const all = bangReadings(segments)
  return s.includes('\0') ? nulSegments(all) : all
}

// ZSHCLOBBER1116 r2 (BE-B1): bare >! read both ways (zsh 2 words, bash 1 word)
// zsh reads `>! word` as one clobber redirection (target `word`); bash reads `>` with the target `!`, so the next word is the
// command. The segments keep the zsh reading; a segment with such a word also gets the bash reading, as its own segment.
const BARE_CLOBBER = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?>>?!$/
function bangReadings(segments) {
  const extra = []
  for (const seg of segments) {
    const bare = (t, k) => BARE_CLOBBER.test(t) && !(seg.q && seg.q[k])
    if (!seg.some(bare)) continue
    const alt = []
    seg.forEach((t, k) => {
      const n = alt.length
      if (bare(t, k)) { alt.push(t.slice(0, -1), '!'); return }
      alt.push(t)
      if (seg.q && seg.q[k]) { if (!alt.q) alt.q = []; alt.q[n] = true }
      if (seg.r && seg.r[k] !== undefined) { if (!alt.r) alt.r = []; alt.r[n] = seg.r[k] }
      if (seg.e && seg.e[k]) { if (!alt.e) alt.e = []; alt.e[n] = true }
    })
    if (seg.cont) alt.cont = true
    if (seg.piped) { alt.piped = true; alt.grp = seg.grp }
    extra.push(alt)
  }
  return segments.concat(extra)
}

const NUL_TEXT_CMDS = new Set(['eval', 'source', '.', 'builtin', 'trap', 'emulate'])

// MEDIUM-2: true when the command word of the segment is not a literal (`$e`, `"$E"`, `${E:-x}`, a backtick) or the
// head walk gave up: the shell decides what runs, and zsh's `e=eval; $e STR` evaluates STR like a literal eval does.
// The NUL marker stays then, like it does for a literal eval. Mirrors _nul_head_unresolved.
function nulHeadUnresolved(seg) {
  return commandHeads(seg).some((h) => h === null || (h.length > 0 && (h[0].includes('$') || h[0].includes('`'))))
}

// A NUL marker (see ansiCDecode) is dropped from an exec'd command's words: execve cuts the C string there, so the
// part the decoder dropped is gone too. A segment with eval / source / `.` / builtin / trap / emulate (zsh's
// `emulate SHELL -c STR` is an eval), or whose command word is not a literal (MEDIUM-2: `$e STR`), interprets the
// text itself and may keep the NUL (zsh: not measured): the marker stays and segmentIsSend reads it as a send
// (fail-closed). Mirrors _nul_segments.
function nulSegments(segments) {
  for (const seg of segments) {
    if (seg.some((t) => t.includes('\0')) && !seg.some((t) => NUL_TEXT_CMDS.has(t)) && !nulHeadUnresolved(seg)) {
      for (let k = 0; k < seg.length; k++) seg[k] = seg[k].replaceAll('\0', '')
    }
  }
  return segments
}

const basename = (t) => t.split('/').pop()

// The segments of the comment reading AND the no-comment reading together
// (QUOTEPARITY1018); a reading that does not parse contributes nothing.
function bothReadings(cmd) {
  const segs = []
  for (const comments of [true, false]) {
    try { segs.push(...segmentsTokens(cmd, comments)) } catch { /* unparseable reading */ }
  }
  return segs
}

// card 354b8fc7 (S1, B8): the ONE table of the sudo / doas options (man sudo), read by the shell head (sudoShellHead) and by the
// consumer walk (consumerWalk) through sudoShortCluster / sudoLongResolve, so the two walks cannot disagree on where a value or
// a cluster ends. shortVal: short options with a value (separate or attached); shortHost: `h` in a cluster is help ONLY as its
// last char, any chars after it are the host value (`-hHOST`, `-shHOST`) and the cluster ends there; flags: the rest (any other
// char is ignored); help: the chars that print and exit, for the shell head; listForms: the same for the consumer walk (`-K` is
// no stop there, as before); longVal: long options that take a value (`--opt v` or `--opt=v`); longFlags: long flags;
// longEqVal: a value only in the `=` form (`--preserve-env=list`). doas has no help forms and no long options.
const SUDO_OPT_TABLE = {
  sudo: {
    shortVal: 'CDgpRrTtUu',
    shortHost: 'h',
    flags: 'ABbEeHiKklNnPSsVv',
    help: 'hVlvK',
    listForms: 'hVlv',
    longVal: ['auth-type', 'chdir', 'chroot', 'close-from', 'command-timeout', 'group', 'host', 'other-user', 'prompt', 'role',
      'type', 'user'],
    longFlags: ['askpass', 'background', 'bell', 'edit', 'help', 'list', 'login', 'no-update', 'non-interactive',
      'preserve-groups', 'remove-timestamp', 'reset-timestamp', 'set-home', 'shell', 'stdin', 'validate', 'version'],
    longEqVal: ['preserve-env'],
  },
  doas: { shortVal: 'uC', shortHost: '', flags: 'Lns', help: '', listForms: '', longVal: [], longFlags: [], longEqVal: [] },
}
const SUDO_SHORT_VALUED = SUDO_OPT_TABLE.sudo.shortVal + SUDO_OPT_TABLE.sudo.shortHost // S2/S3 (S1-R1): the short sudo options that take a value, host `h` included; WRAPPERS and CHDIR_SPECS read it

// SENDWRAP924: a wrapper in front of the sender is stepped over WITH its own
// flags -- see the full rationale at _WRAPPERS in outgoing-copy-gate.py (the
// python twin). An unknown long flag without `=` is read both ways, so it errs
// toward auditing. send-invocation-cases.json binds the two copies.
const WRAPPERS = new Map([
  ['time', ['fo', ['format', 'output'], 0]],
  ['sudo', [SUDO_SHORT_VALUED, ['user', 'group', 'host', 'prompt', 'close-from', 'other-user',
    'role', 'type', 'chdir', 'chroot', 'command-timeout'], 0]],
  // ENVOPTHEAD1104: env is read by envHeads (a structural parser); the entry keeps env a wrapper for the depth bound
  ['env', ['uCSPaLU', ['unset', 'chdir', 'split-string', 'argv0'], 0]],
  ['nohup', ['', [], 0]],
  ['nice', ['n', ['adjustment'], 0]],
  ['exec', ['a', [], 0]],
  ['command', ['', [], 0]],
  // CCDA9C57: builtin runs the next word as a shell builtin (`builtin eval STR` is `eval STR`);
  // noglob and nocorrect are zsh precommand modifiers. Stepped over like `command`. Mirrors
  // _WRAPPERS in outgoing-copy-gate.py.
  ['builtin', ['', [], 0]],
  ['noglob', ['', [], 0]],
  ['nocorrect', ['', [], 0]],
  // card 9c19cb70 (A2): zsh's `-` modifier runs the next word with a dash-prefixed argv[0], like exec -l
  ['-', ['', [], 0]],
  // card 9c19cb70 (A3): zsh's `repeat N cmd` runs cmd N times
  ['repeat', ['', [], 1]],
  // EVALXARGSMAIL1126: -J is BSD's replace string (a value, like -I); GNU's --replace takes only an attached value
  // (`--replace=R`), so the word after it is the command
  ['xargs', ['ILnPsdEaJ', ['arg-file', 'delimiter', 'eof', 'max-lines', 'max-args',
    'max-procs', 'max-chars', 'process-slot-var'], 0]],
  ['timeout', ['sk', ['signal', 'kill-after'], 1]],
  ['setsid', ['', [], 0]],
  // Card 11f53410: more programs that run their trailing words -- see _WRAPPERS in
  // outgoing-copy-gate.py (the python twin) for the value flags and the positionals.
  ['caffeinate', ['wt', [], 0]],
  ['stdbuf', ['ioe', ['input', 'output', 'error'], 0]],
  ['unbuffer', ['', [], 0]],
  ['doas', ['uC', [], 0]],
  ['busybox', ['', [], 0]],
  ['flock', ['wE', ['timeout', 'wait', 'conflict-exit-code'], 1]],
  ['script', ['FtcEIOBTmo', ['command', 'log-in', 'log-out', 'log-io', 'log-timing',
    'logging-format', 'timing', 'output-limit', 'echo'], 1]],
  // watch hands its words, joined by spaces, to `sh -c`: the joined rest is judged as a string.
  ['watch', ['nq', ['interval', 'equexit'], 0]],
  // ENVOPTHEAD1104 (Bence 69481): launchers whose value options were read as the program (see the python twin)
  // (stdbuf and caffeinate are already above; the fork's caffeinate flag set 'wt' is the same set as upstream's 'tw')
  ['ionice', ['cnpPu', ['class', 'classdata', 'pid', 'pgid', 'uid'], 0]],
  ['chrt', ['TPD', ['sched-runtime', 'sched-period', 'sched-deadline'], 1]],
])
// JSCDSEND1104 (Bence 69588, Samu 69591): the homebrew g-prefixed GNU launchers read as their pair (see the python twin)
const G_PREFIXED = ['env', 'timeout', 'nohup', 'nice', 'stdbuf']
for (const n of G_PREFIXED) WRAPPERS.set('g' + n, WRAPPERS.get(n))
const JOIN_WRAPPERS = new Set(['watch'])
const COMMAND_STRING_WRAPPERS = new Set(['flock', 'script'])
const FIND_EXEC = new Set(['-exec', '-execdir', '-ok', '-okdir'])
const HEAD_DEPTH = 8
const ALT_STARTS_MAX = 3

// The command of every -exec / -execdir / -ok / -okdir of a find line: the words up to the `;`
// (a `\;` is a `;` token once dequoted) or `+`, or to the end. Scanning resumes AFTER the
// terminator, so a head that itself holds a find is that head's business (no blow-up).
function findExecHeads(toks) {
  const heads = []
  let i = 0
  while (i < toks.length) {
    if (FIND_EXEC.has(toks[i])) {
      let j = i + 1
      while (j < toks.length && toks[j] !== ';' && toks[j] !== '+') j++
      heads.push(sliceTok(toks, i + 1, j))
      i = j + 1
    } else i++
  }
  return heads
}

// The words `env -S` makes of its string (shell quoting rules, no operators); an unbalanced
// quote falls back to blank splitting. The macOS env splits on space and tab ONLY, so a CR / LF stays
// inside its word (card c1585240, review HIGH-1); GNU env (gnu = true) also splits on \n \v \f \r
// (MEDIUM-3: the fleet may run on Linux, so commandHeads judges both readings). Mirrors _split_words.
const GNU_ENV_BLANKS = '\n\v\f\r'
function splitWords(value, gnu = false) {
  const isBlank = (ch) => ch === ' ' || ch === '\t' || (gnu && GNU_ENV_BLANKS.includes(ch))
  const words = []
  let tok = ''
  let has = false
  let q = null
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]
    if (q) {
      if (ch === '\\' && q === '"' && i + 1 < value.length && '"\\'.includes(value[i + 1])) { tok += value[++i]; continue }
      if (ch === q) { q = null; continue }
      tok += ch
      continue
    }
    if (ch === "'" || ch === '"') { q = ch; has = true; continue }
    if (ch === '\\' && i + 1 < value.length) { tok += value[++i]; has = true; continue }
    if (isBlank(ch)) { if (has) { words.push(tok); tok = ''; has = false } continue }
    tok += ch
    has = true
  }
  if (q) return value.split(gnu ? /[ \t\n\v\f\r]+/ : /[ \t]+/).filter(Boolean)
  if (has) words.push(tok)
  return words
}

// [value, next index] when toks[i] is env's -S / -SSTR / --split-string[=STR] (any unambiguous
// prefix of the long name), else null. Mirrors _env_split_string.
function envSplitString(toks, i) {
  const t = toks[i]
  if (t.startsWith('--')) {
    const eq = t.indexOf('=')
    const name = eq < 0 ? t.slice(2) : t.slice(2, eq)
    if (name && 'split-string'.startsWith(name)) {
      if (eq >= 0) return [t.slice(eq + 1), i + 1]
      const j = afterRedirs(toks, i + 1)
      return [j < toks.length ? toks[j] : '', j + 1]
    }
    return null
  }
  if (t.startsWith('-') && t.length > 1) {
    let k = -1
    for (let x = 1; x < t.length; x++) if ('uCS'.includes(t[x])) { k = x; break }
    if (k !== -1 && t[k] === 'S') {
      if (k < t.length - 1) return [t.slice(k + 1), i + 1]
      const j = afterRedirs(toks, i + 1)
      return [j < toks.length ? toks[j] : '', j + 1]
    }
  }
  return null
}

// GNU parallel runs its command template through a shell; the template is every word up to the
// first `:::` / `::::`. Each word of the option run that could be the template is judged (an
// unknown option errs toward auditing); more than six candidates is an unreadable option run:
// audit (null). Mirrors _parallel_heads.
function parallelHeads(toks) {
  const starts = []
  let x = 1
  let prevDash = false
  while (x < toks.length) {
    const t = toks[x]
    if (t === '--') { starts.push(x + 1); break }
    if (redirWidth(toks, x)) { x += redirWidth(toks, x); continue } // GLUEDREDIR1108: a redirection is no option, no value and no template word
    if (t.startsWith('-') && t.length > 1) { prevDash = true; x++; continue }
    starts.push(x)
    if (!prevDash) break
    prevDash = false
    x++
  }
  const heads = []
  for (const s of starts.slice(0, 6)) {
    const words = []
    for (const t of toks.slice(s)) {
      if (t.startsWith(':::')) break
      words.push(t)
    }
    if (words.length) heads.push(shHead(words.join(' ')))
  }
  if (starts.length > 6) heads.push(null)
  return heads
}

// MAILGATEUV1020: a project launcher's `run` subcommand in front of the sender --
// see the full rationale at _LAUNCHERS in outgoing-copy-gate.py (the python twin).
// name -> [subcommand, short flags taking a value, long flags taking a value,
// module flags, flag lists measured as complete].
const UV_RUN_LONG_VAL = ['extra', 'no-extra', 'group', 'no-group', 'only-group', 'env-file', 'with',
  'with-editable', 'with-requirements', 'package', 'python-platform', 'index', 'default-index',
  'index-url', 'extra-index-url', 'find-links', 'index-strategy', 'keyring-provider',
  'upgrade-package', 'resolution', 'prerelease', 'fork-strategy', 'exclude-newer',
  'exclude-newer-package', 'no-sources-package', 'reinstall-package', 'link-mode',
  'config-setting', 'config-settings-package', 'no-build-isolation-package', 'no-build-package',
  'no-binary-package', 'cache-dir', 'refresh-package', 'python', 'color', 'allow-insecure-host',
  'directory', 'project', 'config-file']
const LAUNCHERS = new Map([
  ['uv', ['run', 'wifPCp', UV_RUN_LONG_VAL, ['-m', '--module'], true]],
  ['pipx', ['run', '', ['index-url', 'pip-args', 'python', 'spec', 'with'], [], true]],
  ...['poetry', 'pdm', 'hatch', 'pipenv', 'rye', 'conda', 'mamba', 'micromamba']
    .map((n) => [n, ['run', '', [], [], false]]),
])

function launcherHeads(toksIn, spec, d) {
  const [sub, shortVal, longVal, moduleFlags, complete] = spec
  // GLUEDREDIR1108: the option run is read without its redirections (`uv --directory>x d run`); a head is cut
  // from the full list (tail, with sliceTok: the quoted-operator flag stays), so are the words after it.
  const keep = wordIndex(toksIn)
  const toks = keep.map((k) => toksIn[k])
  const tail = (x, head) => sliceTok(toksIn, x < keep.length ? keep[x] : toksIn.length, undefined, head)
  // The subcommand may follow the launcher's global options (`uv --directory d run`):
  // every word before it is an option or the value right after one.
  let j = -1
  for (let x = 1; x < toks.length; x++) {
    if (toks[x] === sub) { j = x; break }
    if (!toks[x].startsWith('-') && !(x > 1 && toks[x - 1].startsWith('-'))) break
  }
  if (j < 0) return [toksIn]
  const heads = []
  if (!complete) {
    // An unmeasured launcher's options are unknown, so every word in its option
    // run that could be the program is judged as the program: the word after an
    // option may be that option's value, or the command (Dani's #2086 review:
    // `conda run --no-capture-output -n base python send.py` mixes a flag and a
    // value option, which no single reading of all options fits).
    for (let x = j + 1; x < toks.length; x++) {
      if (toks[x] === '--') { heads.push(tail(x + 1)); break }
      if (toks[x].startsWith('-') && toks[x].length > 1) continue
      heads.push(tail(x))
      if (!(x > j + 1 && toks[x - 1].startsWith('-') && toks[x - 1].length > 1)) break
    }
    if (!heads.length) heads.push([])
    return heads.flatMap((h) => commandHeads(h, d + 1))
  }
  let i = j + 1
  let head = null
  while (i < toks.length) {
    const t = toks[i]
    if (t === '--') { i++; break }
    if (moduleFlags.includes(t)) { head = tail(i + 1, ['python3', '-m']); break }
    if (t.startsWith('--')) {
      const eq = t.indexOf('=')
      if (eq > 0 && moduleFlags.includes(t.slice(0, eq))) { head = tail(i + 1, ['python3', '-m', t.slice(eq + 1)]); break }
      i += eq < 0 && longVal.includes(t.slice(2)) ? 2 : 1
      continue
    }
    if (t.startsWith('-') && t.length > 1) {
      let k = -1
      for (let x = 1; x < t.length; x++) if (shortVal.includes(t[x])) { k = x; break }
      i += k === t.length - 1 ? 2 : 1
      continue
    }
    break
  }
  heads.push(head ?? tail(i))
  return heads.flatMap((h) => commandHeads(h, d + 1))
}

// commandHeadsWalk under a call budget (see _command_heads in outgoing-copy-gate.py): past it every further call
// answers [null], which counts as a send.
const HEADS_BUDGET = 128
let headsNest = 0
let headsCalls = 0

// joinTok: a then b as one word list, the q / r flags of both carried along (see sliceTok).
function joinTok(a, b) {
  const r = [...a, ...b]
  if (a.q || b.q) {
    r.q = Array(a.length).fill(false)
    for (let k = 0; k < a.length; k++) if (a.q && a.q[k]) r.q[k] = true
    for (let k = 0; k < b.length; k++) r.q[a.length + k] = !!(b.q && b.q[k])
  }
  if (a.r || b.r) {
    r.r = []
    for (let k = 0; k < a.length; k++) r.r[k] = a.r ? a.r[k] : undefined
    for (let k = 0; k < b.length; k++) r.r[a.length + k] = b.r ? b.r[k] : undefined
  }
  return r
}

// ENVOPTHEAD1104: `env -S STRING` splits STRING into words and runs them (the words after it appended), so the
// real command is inside the value; see the python twin. A value that does not split counts as a send (null).
// The commandHeads walk below ALSO reads every env line through the fork's own wrapper loop (macOS and GNU blank
// readings of the -S value, redirections between the words, quoted-operator flags): the heads of both readings count.
function envSplitHeads(value, rest, d) {
  let segs
  try { segs = segmentsTokens(value) } catch { return [null] }
  if (!segs || !segs.length) segs = [[]]
  segs[segs.length - 1] = joinTok(segs[segs.length - 1], rest)
  // Bence 69552: GNU env parses the options at the START of the split words too; the first segment goes back
  // through env's own option parser (see the python twin)
  return segs.flatMap((s, k) => commandHeads(k === 0 ? joinTok(['env'], s) : s, d + 1))
}

// Samu 69521: env's options read STRUCTURALLY (see the python twin): the known no-value ones are stepped over, a
// known value option takes its value (exact or a unique long prefix), anything else is undecidable (null: a send).
const ENV_SHORT_NOVALUE = 'i0v'
const ENV_LONG_NOVALUE = ['ignore-environment', 'null', 'debug', 'list-signal-handling', 'help', 'version', 'block-signal',
  'default-signal', 'ignore-signal']
const ENV_SHORT_VALUE = 'uCSPaLU'
const ENV_LONG_VALUE = ['unset', 'chdir', 'split-string', 'argv0']
function envHeads(toks, d) {
  let i = 1
  while (i < toks.length) {
    const t = toks[i]
    const rw = redirWidth(toks, i)
    if (rw) { i += rw; continue } // GLUEDREDIR1108: a redirection between env's own words is no option and no program
    if (ENV_ASSIGN.test(t)) { while (i < toks.length && ENV_ASSIGN.test(toks[i])) i++; break } // NAME=VALUE ends the options
    if (t === '--') { i++; break }
    if (t === '-') { i++; continue } // the old spelling of -i
    if (t.startsWith('--')) {
      const name = envLongName(t)
      if (name === 'split-string') {
        const eq = t.indexOf('=')
        return eq >= 0 ? envSplitHeads(t.slice(eq + 1), sliceTok(toks, i + 1), d) : envSplitHeads(toks[i + 1] ?? '', sliceTok(toks, i + 2), d)
      }
      if (ENV_LONG_VALUE.includes(name)) { i += t.includes('=') ? 1 : 2; continue }
      if (ENV_LONG_NOVALUE.includes(name)) { i++; continue }
      return [null]
    }
    if (t.startsWith('-')) {
      let step = 1
      for (let x = 1; x < t.length; x++) {
        const ch = t[x]
        if (ENV_SHORT_NOVALUE.includes(ch)) continue
        if (ENV_SHORT_VALUE.includes(ch)) {
          const joined = x < t.length - 1
          if (ch === 'S') return joined ? envSplitHeads(t.slice(x + 1), sliceTok(toks, i + 1), d) : envSplitHeads(toks[i + 1] ?? '', sliceTok(toks, i + 2), d)
          step = joined ? 1 : 2
          break
        }
        return [null]
      }
      i += step
      continue
    }
    break
  }
  return commandHeads(sliceTok(toks, i), d + 1)
}

// card 1db8bc72 (M3), as the twin (_deno_eval_head): `deno eval [options] CODE` is also read as `deno -e CODE`. The
// answer is a list of readings: the head itself and the code reading (every word after eval is code, `--` dropped);
// several option values may stand before eval (M3 BE F1-F4). 2ad06215 BE, as the twin: no text-shaped "already read"
// guard (BE 2); a $-word in the subcommand slot is read as eval too (BE 4); the code reading carries the quote flags
// (.q) and the single-quoted-$ texts (.r) of its words, so a quoted `1>0;...` is not stepped over as a redirection
// (BE 1: the plain array lost them, and the JS twin let a working send through).
function denoEvalHead(h) {
  if (!h || basename(String(h[0])).toLowerCase() !== 'deno') return [h]
  let k = null
  for (let i = 1; i < h.length; i++) {
    const w = String(h[i])
    if (w === 'eval' || (!w.startsWith('-') && w.includes('$'))) { // 32c01e2d BE 2: a word that only CONTAINS a $ (`e$X`) too
      k = i
      break
    }
    if (w.startsWith('-')) continue
    const prev = String(h[i - 1])
    if (i > 1 && prev.startsWith('-') && !prev.includes('=')) continue
    break
  }
  if (k === null) return [h]
  const out = [h[0]]
  if (h.q) out.q = [h.q[0]]
  if (h.r) out.r = [h.r[0]]
  for (let i = k + 1; i < h.length; i++) {
    if (String(h[i]) === '--') continue
    out.push('-e', h[i])
    if (h.q) out.q.push(false, h.q[i])
    if (h.r) out.r.push(undefined, h.r[i])
  }
  return [h, out]
}
function commandHeads(toksIn, d = 0) {
  if (!headsNest) headsCalls = 0
  headsNest++
  headsCalls++
  try {
    if (headsCalls > HEADS_BUDGET) return [null]
    const heads = commandHeadsWalk(toksIn, d)
    // card 1db8bc72 (M3 BE F2), as the twin: the deno eval reading runs once, in the outermost call
    return headsNest === 1 ? heads.flatMap(denoEvalHead) : heads
  } finally {
    headsNest--
  }
}

// card 687fe463 (U1): `sudo -s` / `sudo -i` / `doas -s` (also --shell / --login, grouped `-Es`, `-iu user`) with NO command word
// start the user's shell, which reads the segment's stdin as its program, like `su` (userRunnerHead): one more head, `sh` + the
// segment's redirections. Print / validate forms (-h, -l, -v, -K, -V and their long names) stay as they were. An unknown long
// option without `=` may or may not take a value: both readings are tried (fail-closed). Mirrors _sudo_shell_head in the python twin.
const SUDO_HELP_LONG = ['help', 'version', 'list', 'validate', 'remove-timestamp'] // BE B3: -k (--reset-timestamp) is no help form: `sudo -k -s` still starts a shell
// one short-option word (`-sEhHOST`): the flag chars in order, up to the first value option or the host `h`; valueNext = the
// value is the next word
function sudoShortCluster(t, isSudo) {
  const o = isSudo ? SUDO_OPT_TABLE.sudo : SUDO_OPT_TABLE.doas
  const flags = []
  let valueNext = false
  for (let k = 1; k < t.length; k++) {
    const ch = t[k]
    if (o.shortHost && ch === o.shortHost) {
      if (k === t.length - 1) flags.push(ch) // `-h` at the end of the cluster is the help form
      break // else the rest is the host
    }
    if (o.shortVal.includes(ch)) {
      valueNext = k === t.length - 1
      break
    }
    flags.push(ch)
  }
  return { flags, valueNext }
}
// BE B2: a long sudo option as sudo reads it, an unambiguous prefix included (`--sh` = --shell, `--logi` = --login); null when
// the name is unknown or ambiguous (and always for doas)
function sudoLongResolve(name, isSudo) {
  if (!isSudo) return null
  if (SUDO_LONG_OPTIONS.includes(name)) return name
  const cands = SUDO_LONG_OPTIONS.filter((o) => o.startsWith(name))
  return cands.length === 1 ? cands[0] : null
}
function sudoShellHead(toks, lead) {
  const wi = wordIndex(toks)
  const wset = new Set(wi)
  const words = []
  for (let n = 1; n < wi.length; n++) words.push(toks[wi[n]])
  const isSudo = basename(toks[0]) === 'sudo'
  const opt = isSudo ? SUDO_OPT_TABLE.sudo : SUDO_OPT_TABLE.doas
  let shellReading = false
  for (const unknownTakesValue of [false, true]) {
    let shell = false
    let help = false // BE B3: decided in the option walk, so an option VALUE (`sudo -p -V -s`) is no help word
    let i = 0
    while (i < words.length) {
      const w = words[i]
      if (w === '--') { i++; break }
      if (w.startsWith('--')) {
        const nm = sudoLongResolve(w.slice(2).split('=')[0], isSudo)
        if (nm === 'shell' || nm === 'login') shell = true
        if (nm !== null && SUDO_HELP_LONG.includes(nm)) help = true
        if (w.includes('=')) i += 1
        else if (nm !== null) i += SUDO_OPT_TABLE.sudo.longVal.includes(nm) ? 2 : 1
        else i += unknownTakesValue ? 2 : 1
        continue
      }
      if (w.startsWith('-') && w.length > 1) {
        const c = sudoShortCluster(w, isSudo)
        for (const ch of c.flags) {
          if (ch === 's' || ch === 'i') shell = true
          else if (opt.help.includes(ch)) help = true
        }
        if (c.valueNext) i++ // the value is the next word
        i++
        continue
      }
      break
    }
    if (shell && !help && i >= words.length) { shellReading = true; break }
  }
  if (!shellReading) return null
  const idx = []
  for (let j = 0; j < lead.length;) { // the redirections in front of the command word (`< "$F" sudo -s`)
    if (ENV_ASSIGN.test(lead[j]) || CMD_POSITION_KEYWORDS.has(lead[j])) j++
    else {
      const rw = redirWidth(lead, j) || 1
      for (let m = 0; m < rw; m++) idx.push(j + m)
      j += rw
    }
  }
  const head = pickTok(lead, idx, ['sh'])
  const rest = []
  for (let j = 1; j < toks.length; j++) if (!wset.has(j)) rest.push(j)
  const tail = pickTok(toks, rest)
  const out = [...head, ...tail]
  if (toks.q || lead.q) out.q = [...(head.q || Array(head.length).fill(false)), ...(tail.q || Array(tail.length).fill(false))]
  if (toks.r || lead.r) out.r = [...(head.r || Array(head.length).fill(false)), ...(tail.r || Array(tail.length).fill(false))]
  return out
}
function commandHeadsWalk(toksIn, d = 0) {
  let skip = 0 // one slice at the end: a long run of leading redirections must not copy the list per step
  while (skip < toksIn.length) {
    const rw = redirWidth(toksIn, skip)
    if (ENV_ASSIGN.test(toksIn[skip]) || CMD_POSITION_KEYWORDS.has(toksIn[skip])) skip++
    else if (rw) skip += rw // GLUEDREDIR1108: a redirection in front of the command
    else break
  }
  const lead = skip ? sliceTok(toksIn, 0, skip) : toksIn.slice(0, 0)
  const toks = skip ? sliceTok(toksIn, skip) : toksIn
  if (!toks.length) return [toks]
  const w = basename(toks[0])
  // Still a wrapper at the depth bound: counts as a send (null), see the python twin.
  if (d >= HEAD_DEPTH) {
    // find with an -exec is a wrapper too: the command it runs is out of sight here
    const isWrapper = WRAPPERS.has(w) || LAUNCHERS.has(w) || w === 'parallel' || w === 'function' || w === 'coproc' ||
      ((w === 'find' || FIND_EXEC.has(toks[0])) && findExecHeads(toks).length > 0)
    return isWrapper ? [null] : [toks]
  }
  if (w === 'function') return commandHeads(sliceTok(toks, 2), d + 1)
  if (w === 'coproc') return [...commandHeads(sliceTok(toks, 1), d + 1), ...commandHeads(sliceTok(toks, 2), d + 1)]
  // ENVOPTHEAD1104: env is read by upstream's structural option parser AND, below, by the fork's wrapper loop (macOS and
  // GNU readings of the -S value, redirections, quoted-operator flags); the heads of both readings count, so a send
  // either reading finds is a send. The call budget (HEADS_BUDGET) bounds the doubled walk of an env chain.
  const envReading = w === 'env' || w === 'genv' ? envHeads(toks, d) : null
  const launcher = LAUNCHERS.get(w)
  if (launcher) return launcherHeads(toks, launcher, d)
  if (w === 'find' || FIND_EXEC.has(toks[0])) {
    // The find line itself stays a head (graph-mail words in its arguments are judged as before);
    // every -exec / -execdir / -ok / -okdir command is a head of its own. A segment that STARTS
    // with -exec is the tail of a `\;`-split find line (python only; harmless here).
    return [toks, ...findExecHeads(toks).flatMap((h) => commandHeads(h, d + 1))]
  }
  if (w === 'parallel') return [toks, ...parallelHeads(toks)]
  const spec = WRAPPERS.get(w)
  if (!spec) return [toks]
  const [shortVal, longVal, positionals] = spec
  let i = 1
  const starts = []
  const alts = [] // the second readings of redirections in value slots
  let extra = []
  while (i < toks.length) {
    const t = toks[i]
    if (t === '--') { i++; break }
    const rw = redirWidth(toks, i)
    if (rw) { i += rw; continue } // GLUEDREDIR1108: a redirection between the wrapper's own words
    if (w === 'env' || w === 'genv') {
      // env -S STR / -SSTR / --split-string=STR: STR is split into words that run as a command
      // line, in front of the words after it (a command string, card 11f53410).
      const sv = envSplitString(toks, i)
      if (sv) {
        // env makes these words itself, no shell: a `>` / `<` in them is never a redirection
        // MEDIUM-3: macOS (space, tab) and GNU (also LF VT FF CR) split differently: both readings are heads
        const readings = [splitWords(sv[0])]
        if ([...GNU_ENV_BLANKS].some((ch) => sv[0].includes(ch))) readings.push(splitWords(sv[0], true))
        extra = []
        for (const sw of readings) {
          const nt = sliceTok(toks, sv[1], undefined, ['env', ...sw])
          nt.q = nt.q || []
          for (let k = 1; k <= sw.length; k++) nt.q[k] = true
          for (const h of commandHeads(nt, d + 1)) extra.push(h)
        }
        i = toks.length
        break
      }
    }
    if (t.startsWith('--')) {
      if (!t.includes('=') && longVal.includes(t.slice(2))) { i = valueEnd(toks, i, alts); continue }
      if (!t.includes('=')) starts.push(valueEnd(toks, i, alts))
      i++
      continue
    }
    if (t.startsWith('-') && t.length > 1) {
      if (w === 'command' && (t.includes('v') || t.includes('V'))) return []
      let k = -1
      for (let j = 1; j < t.length; j++) if (shortVal.includes(t[j])) { k = j; break }
      i = k === t.length - 1 ? valueEnd(toks, i, alts) : i + 1
      continue
    }
    break
  }
  if (alts.length > ALT_STARTS_MAX) return [null] // an unreadable run of redirections in value slots: audit (fail-closed), as parallelHeads
  const heads = [...extra]
  if (envReading) for (const h of envReading) heads.push(h) // the structural reading of env (above); no spread, see below
  for (const s of [i, ...alts, ...starts]) {
    const rest = sliceTok(toks, s + positionals)
    if (JOIN_WRAPPERS.has(w)) { if (rest.length) heads.push(shHead(rest.join(' '))) }
    else for (const h of commandHeads(rest, d + 1)) heads.push(h) // no spread: a long list overflows the call stack
  }
  if (COMMAND_STRING_WRAPPERS.has(w)) {
    // `flock FILE -c STR` / `script -c STR`: the option's value is a command string
    const seen = new Set()
    for (let k = 1; k < toks.length; k++) {
      const t = toks[k]
      const v = t === '-c' || t === '--command' ? afterRedirs(toks, k + 1) : toks.length
      const cs = v < toks.length ? toks[v]
        : t.startsWith('--command=') ? t.slice(10) : null
      if (cs !== null && !seen.has(cs)) { seen.add(cs); heads.push(shHead(cs)) }
    }
  }
  if (w === 'sudo' || w === 'doas') {
    const sh = sudoShellHead(toks, lead) // card 687fe463 (U1): sudo -s / -i without a command reads the stdin as its program
    if (sh) heads.push(sh)
  }
  return heads
}

// SUBAGENTMAILGATE1016 (measured on the sub-agent gate, 2026-10-16): the
// support-mail sender was recognised only as `python3 <path>/send.py --to ...`,
// that is, with the script as the FIRST argument and the exact `--to` flag. Six
// spellings ran the same sender past this gate: an interpreter option first
// (`python3 -u`, `python3 -X utf8`), a version-suffixed interpreter, a glob or a
// variable as the script path (`s?nd.py`, `$P`), and the program read from
// stdin (`python3 - --to ... < send.py`). argparse also takes `--t` for `--to`.
// The boundary, fail-closed where the command cannot be read statically:
//   - the script operand is found past the interpreter's own options (a
//     separate argument for -X / -W / --check-hash-based-pycs);
//   - a recipient flag is `--to` or any argparse abbreviation of it (`--t`),
//     with or without `=value` (the sender's --to is required, so every
//     delivering call carries one of these);
//   - send.py by basename + a recipient flag: a send (as before, now from any
//     operand position, interpreter spelling and flag spelling);
//   - a script operand that cannot be resolved statically (glob or brace
//     characters, or a `$` expansion) + a recipient flag: a send, because what
//     runs is undecidable here (until MAILGATEVARARGS1020 also "or another `$`
//     token", see below);
//   - a program read from stdin (`-`, or no script operand and a `<` redirect)
//     + a recipient flag: a send (a heredoc-fed program is judged by its body,
//     heredocProgramSends, as before).
// Anything else stays allowed: `python3 -u other.py`, `python3 -c "print(1)"`,
// `for f in *.py; do python3 $f; done`, `python3 x.py --to-date ...`,
// `python3 "$DIR/gen.py" "$OUT"`.
// Mirrors _python_head_sends in hooks/outgoing-copy-gate.py; the shared
// send-invocation-cases.json binds the two.
//
// MAILGATEVARARGS1020 (measured on a production install, 2026-10-19): the
// "or another `$` token" half denied ordinary scripted work. In one day 26
// sub-agent Bash calls, across four agents, were denied as mail sends; none
// of them was one (no recipient flag, no sender, no mail program). Each was a
// script run from a variable path with a variable argument:
// `python3 "$SP/gen.py" "$SP/out.json"`, `python3 "$L" /dev/null "$SP/o.txt"`,
// `python3 $A/check.py $S/x.json && python3 $A/stamp.py --note-file "$A/n.json"`.
// The agents lost turns on rewrites and workarounds. The extra `$` rule also
// guarded nothing the rest of the gate guards: a literal sender path with a
// variable argument (`python3 scripts/support-mail/send.py $ARGS`) has always
// passed, because a recipient flag inside a variable is not visible statically
// on ANY branch. So this branch now asks what the send.py and the stdin
// branches ask: is there a recipient flag. A variable path WITH one
// (`python3 $P --to ...`) is still a send; `python3 $SENDER $ARGS` passes,
// pinned as a documented limit in send-invocation-cases.json.
const RECIPIENT_FLAG = /^--to?(=|$)/
const UNDECIDABLE_PATH = /[*?[{$]/

// FLEETTOFLAG1025 v4 (Merlin 34827; the python twin: _FLEET_EXEMPT_BLOCK / _known_agents / _fleet_to_exempt): no tokenizer reading
// of the recipient value any more. On an UNDECIDABLE program or script the recipient flag is a send, EXCEPT when every --to / --to=
// value is a KNOWN agent name (the install's agents/ directories and its MAIN_AGENT_ID) AND the WHOLE command line has no `@`, no `~`
// word other than a `~/` path and no --cc / --bcc. Every other shape is a send (fail-closed).
const FLEET_EXEMPT_BLOCK = /@|(?:^|[\s='"(])~(?!\/)|--b?cc\b/
const FLEET_TOKEN_BLOCK = /^(?:--(?:cc?|bc{0,2})(?:=|$)|~(?!\/))/ // on the DEQUOTED words: `--c""c`, `--\cc` are `--cc` to the program;
// (v4.1, Merlin 34962) an argparse abbreviation (--c, --b, --bc) is --cc / --bcc to a default-argparse script: a send
const AGENT_NAME = /^[a-z0-9][a-z0-9_-]*$/
let knownAgentsOverride = null // the shared conformance list sets it (send-invocation-cases.json known_agents); null = the install
let lineExemptOk = false // set per top-level isSendInvocation call from the WHOLE command line
export function setKnownAgentsOverride(list) { knownAgentsOverride = list == null ? null : new Set(list) }
const tok = (t) => t.replace(/^\n+|\n+$/g, '')
// KNOWNLIMITS1127 (K03): one brace group of a flag word (`--t{o,}`) expands to the flag too; the pieces around the group
// are class-bounded, so the match is linear
const BRACE_ALT = /^([^{}]*)\{([^{},]*(?:,[^{},]*)*)\}([^{}]*)$/
function braceRecipientFlag(x) {
  const m = BRACE_ALT.exec(x)
  return m !== null && m[2].split(',').some((a) => RECIPIENT_FLAG.test(m[1] + a + m[3]))
}
const recipientFlag = (t) => {
  const x = tok(t)
  return RECIPIENT_FLAG.test(x) || (x.includes('{') && braceRecipientFlag(x))
}
// the agent names of THIS install: <root>/agents/* directories and MAIN_AGENT_ID in <root>/.env (root = one level above this
// file). Any read error = an empty set, i.e. no exception (fail-closed).
function knownAgents() {
  if (knownAgentsOverride !== null) return knownAgentsOverride
  const root = join(dirname(fileURLToPath(import.meta.url)), '..')
  const names = new Set()
  try {
    const d = join(root, 'agents')
    for (const e of readdirSync(d, { withFileTypes: true })) if (e.isDirectory() && AGENT_NAME.test(e.name)) names.add(e.name)
  } catch { /* no agents/ directory: only the main agent can be known */ }
  try {
    const m = readFileSync(join(root, '.env'), 'utf-8').match(/^\s*MAIN_AGENT_ID\s*=\s*['"]?([^'"\s#]+)/m)
    if (m && AGENT_NAME.test(m[1])) names.add(m[1])
  } catch { /* no .env: the main agent is not known (fail-closed) */ }
  return names
}
// FLEETTOFLAG1025 v4 (Codex 0dd77c650df7): no address marker in the line -- neither in the raw text nor in any DEQUOTED word of any
// segment, the substitution-flattened form included. An unparseable line is not clean (fail-closed).
function lineClean(cmd) {
  if (FLEET_EXEMPT_BLOCK.test(cmd)) return false
  let words
  try {
    words = [cmd, flattenSubstitutions(cmd)].flatMap((c) => segmentsTokens(c).flat())
  } catch { return false }
  return !words.some((w) => w.includes('@') || FLEET_TOKEN_BLOCK.test(tok(w)))
}
// true (not a letter) only if the whole line passed the address check and every --to / --t value -- the very next token, or the
// part after `=` -- is a known agent name. A missing or empty value is not a name.
// card c811d144 (M6b): toks[k] is a short `-t` whose value -- the next word, or the next word that is no redirection --
// or a glued `-tV` whose V holds a literal address (`@`, `%40`). Hidden values do not count here (`$SSH -t host`,
// `tmux ... -t $S` stay as they were). Mirrors _short_t_addr.
function shortTAddr(toks, k, nrAt) {
  const t = tok(toks[k])
  const n = toks.length
  let vs
  if (t === '-t') {
    vs = k + 1 < n ? [tok(toks[k + 1])] : []
    const j = nrAt(k + 1)
    if (j < n) vs.push(tok(toks[j]))
  } else if (t.startsWith('-t') && !t.startsWith('--')) {
    vs = [t.slice(2)]
  } else return false
  return vs.some((v) => v.includes('@') || /%40/i.test(v))
}
function fleetToExempt(rest) {
  if (!lineExemptOk) return false
  const vals = []
  for (let i = 0; i < rest.length; i++) {
    const t = tok(rest[i])
    // card c811d144 M11b: the exception reads only the lowercase --to / --t value, so any other recipient-shaped flag
    // (--To, --TO=, --to-addr, --to_addr, --recipient, --Reply-All, --reply-all) leaves the line a send
    if (GOG_REC_FLAG.test(t) && !RECIPIENT_FLAG.test(t)) return false
    if (t.startsWith('-t') && !t.startsWith('--')) { // card c811d144 (M6b): `-t t%40x.hu` beside --to merlin
      const v = t.slice(2) || (i + 1 < rest.length ? tok(rest[i + 1]) : '')
      if (v.includes('@') || /%40/i.test(v)) return false
    }
    if (t === '--to' || t === '--t') vals.push(i + 1 < rest.length ? tok(rest[i + 1]) : '')
    else if (t.startsWith('--to=') || t.startsWith('--t=')) vals.push(t.slice(t.indexOf('=') + 1))
  }
  if (!vals.length) return false
  const known = knownAgents()
  return vals.every((v) => known.has(v))
}
// an undecidable program / script with a recipient flag is a send unless the fleet-agent exception holds
const undecidableRecipientSends = (rest) => rest.some((t) => recipientFlag(t)) && !fleetToExempt(rest)
// EMAILGATEOPT1207: CPython's own command line (`python3 --help`): the letters that take no value, the ones that take
// one (in the same word or the next: -W, -X), and -c / -m, which end the options and may close a cluster (`-Ic CODE`,
// `-um MOD`). Before, a cluster that ended in a value letter (`-uX utf8`, `-uW ignore`) left its value as the script,
// and `-Ic CODE` was not read as code. A letter or long option outside these cannot be read: undecidable (a send).
// -W's category and -X presite name a module python imports at start: they are judged like `-m MOD`.
const PY_NOVALUE_LETTERS = new Set('bBdEhiIOPqRsSuvVx?'.split(''))
const PY_VALUE_LETTERS = new Set(['W', 'X'])
const PY_LONG_NOVALUE = new Set(['--help', '--version', '--help-env', '--help-xoptions', '--help-all'])
const PY_LONG_VALUE = new Set(['--check-hash-based-pycs'])
function pyOptionImports(letter, val) {
  if (letter === 'W') {
    const category = val.split(':')[2] ?? ''
    const dot = category.lastIndexOf('.')
    return dot > 0 ? [category.slice(0, dot)] : []
  }
  const m = /^presite=(.+)$/.exec(val)
  return m ? [m[1]] : []
}
export function pythonArgs(rest) {
  const out = { script: null, stdin: false, stdinRedirect: false, code: null, module: null, imports: [], undecidable: false }
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i]
    if (t.startsWith('<')) { out.stdinRedirect = true; if (t === '<') i++; continue }
    if (/^\d*>/.test(t)) { if (/^\d*>>?$/.test(t)) i++; continue }
    if (t === '--') { out.script = rest[i + 1] ?? null; return out }
    if (t === '-') { out.stdin = true; return out }
    if (t.startsWith('--')) {
      const eq = t.indexOf('=')
      const name = eq > 0 ? t.slice(0, eq) : t
      if (PY_LONG_NOVALUE.has(name) && eq < 0) continue
      if (PY_LONG_VALUE.has(name)) { if (eq < 0) i++; continue }
      out.undecidable = true
      return out
    }
    if (t.startsWith('-') && t.length > 1) {
      for (let x = 1; x < t.length; x++) {
        const ch = t[x]
        if (PY_NOVALUE_LETTERS.has(ch)) continue
        if (ch === 'c' || ch === 'm' || PY_VALUE_LETTERS.has(ch)) {
          let val
          if (x < t.length - 1) val = t.slice(x + 1)
          else { val = rest[i + 1] ?? null; i++ }
          if (ch === 'c') { out.code = val; return out }
          if (ch === 'm') { out.module = val; return out }
          if (val !== null) out.imports.push(...pyOptionImports(ch, val))
          break
        }
        out.undecidable = true
        return out
      }
      continue
    }
    out.script = t
    return out
  }
  return out
}
function pythonScriptOperand(rest) {
  const { script, stdin, stdinRedirect } = pythonArgs(rest)
  return { script, stdin, stdinRedirect }
}
// A command or process substitution as a word of the command (`$(...)`, a
// backtick pair, `<(...)`, `>(...)`), with the substitution replaced by one
// placeholder word that carries a `$`. maskSubshellMarkers splits these into
// their own segments, which is right for judging the INNER command, but it
// leaves the outer one without the word: `python3 $(echo .../send.py) --to x`
// became `python3` and `--to x`. Judged on this form as well, the word is an
// undecidable script path (or interpreter) like a variable. Quoted text is left
// alone: a quoted `"$(...)"` already reaches the tokenizer as a `$` word.
const FLAT_BREAK = ' \t\n\r;&|(){}<>'
export function flattenSubstitutions(cmd) {
  let out = ''
  let last = '' // card 1af04dde: the last character of out, kept by put() (out[out.length - 1] flattened the rope: 200 KB took 1.8 s)
  const put = (s) => { if (s) { out += s; last = s[s.length - 1] } }
  let q = null
  const pm = new Map() // parenEnd memo for this cmd
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (q) {
      if (ch === '\\' && q === '"' && i + 1 < cmd.length) { put(ch + cmd[++i]); continue }
      if (q === '"' && (ch === '`' || (ch === '$' && cmd.startsWith('$(', i)))) {
        const span = dqSubstSpan(cmd, i, pm) // CCDA9C57 (N4b, N): quotes nested in a double-quoted substitution
        if (span !== null) { put(span[1]); i = span[0] - 1; continue }
      }
      if (ch === q) q = null
      put(ch)
      continue
    }
    if (ch === "'" || ch === '"') { q = ch; put(ch); continue }
    if (ch === '\\' && i + 1 < cmd.length) { put(ch + cmd[++i]); continue }
    const opens = (ch === '$' || ch === '<' || ch === '>') && cmd[i + 1] === '('
    if (opens || ch === '`') {
      let depth = 1
      let j = i + (opens ? 2 : 1)
      let iq = null
      for (; j < cmd.length && depth > 0; j++) {
        const c = cmd[j]
        if (iq) { if (c === iq) iq = null; continue }
        if (c === "'" || c === '"') { iq = c; continue }
        if (ch === '`') { if (c === '`') depth = 0; continue }
        if (c === '(') depth++
        else if (c === ')') depth--
      }
      // CCDA9C57 (N4b, root cause F): the placeholder is padded with a space only on a side that already
      // had a word break; glued to a word (`NAME=pre-$(x)`, `a$(x)b`) it stays one word.
      const gluedBefore = last !== '' && !FLAT_BREAK.includes(last)
      const gluedAfter = j < cmd.length && !FLAT_BREAK.includes(cmd[j])
      // CCDA9C57-R1 (A4): the exact lookups `$(which fleet)` / `$(command -v fleet)` (and the backtick forms) get
      // their own placeholder, so the one carve-out of R2 can tell them from any other substituted word
      const inner = cmd.slice(i + (opens ? 2 : 1), j - 1)
      const fleet = ch !== '<' && ch !== '>' && FLEET_LOOKUPS.has(inner) && !gluedBefore && !gluedAfter &&
        cmd[j - 1] === (opens ? ')' : '`')
      put((gluedBefore ? '' : ' ') + (fleet ? SUBST_FLEET : '$__SUBST__') + (gluedAfter ? '' : ' '))
      i = j - 1
      continue
    }
    put(ch)
  }
  return out
}

function pythonHeadSends(rest) {
  const recipient = rest.some((t) => recipientFlag(t))
  const { script, stdin, stdinRedirect } = pythonScriptOperand(rest)
  if (script !== null && SENDPY.test(basename(script))) return recipient
  if (script !== null && UNDECIDABLE_PATH.test(script)) return undecidableRecipientSends(rest) // MAILGATEVARARGS1020, FLEETTOFLAG1025 v4
  if (stdin || (script === null && stdinRedirect)) return recipient
  return false
}

// CCDA9C57 (N3): a program word that is not a plain literal -- `${s}mail`, `$s` after `s=$(...)`,
// `$(echo sendmail)`, `${!s}`. The shell decides what runs, the classifier must not guess wrong in
// the permissive direction. The line gets a NAME ENVIRONMENT (newNames): the literal values of
// every NAME=value of the WHOLE line (order-independent: a loop may run a later assignment first),
// at most 8 per name, and the RUNTIME-VALUED names (the T set): NAME= with an empty or non-literal
// value (substitution, `$`, backtick, glob), NAME+=, NAME[i]=, read / mapfile / readarray / printf -v /
// getopts / for / select / let targets, declare|local|typeset -n, ${NAME:=...}, an assignment made
// inside an `eval` string. A name that is both literal and runtime-valued is runtime-valued.
// The program word of every command head (assignments, keywords, wrappers stepped over) is then judged:
//   R1 every reference is a plain $X / ${X} / ${X:-LIT} / ${X-LIT} with literal X: the word is
//      resolved with every value combination (at most 16, above that it is a send) and each result
//      is judged as the program (word split, wrappers stepped over);
//   R2 (strict, decision D2) a runtime-valued name, a command substitution or backtick, or any other
//      parameter expansion (${!X}, ${X/..}, ${a[0]} ...) in the program word is a SEND, whatever the
//      arguments are -- fail-closed;
//   R3 a name assigned nowhere in the line ($EDITOR, $PY) keeps today's rule (recipient flag only);
//   R4 the nested command strings (sh -c, eval, env -S, watch, heredoc shell bodies, quoted
//      substitutions) inherit a COPY of the name environment of the line around them.
// Mirrors _segment_is_send / _collect_names / _runtime_word_sends in hooks/outgoing-copy-gate.py.
const ASSIGN_PREFIX = new Set(['export', 'declare', 'readonly', 'local', 'typeset'])
const ASSIGN_ANY = /^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=([\s\S]*)$/
const NAME_HEAD = /^[A-Za-z_][A-Za-z0-9_]*/
const NONLITERAL_VALUE = /[*?[{$`]/
const PARAM_ASSIGN = /\$\{([A-Za-z_][A-Za-z0-9_]*):?=/g
const REF_BODY = /^([A-Za-z0-9_]+)(?::?-([^${}`]*))?$/
const REF_NAME = /[A-Za-z0-9_]+/y
const SUBST_WORD = '$__SUBST__'
// CCDA9C57-R1 (A4): see _SUBST_FLEET in hooks/outgoing-copy-gate.py
const FLEET_LOOKUPS = new Set(['which fleet', 'command -v fleet'])
const SUBST_FLEET = '$__SUBST__FLEET'
const FLEET_LOOKUP_WORDS = new Set([SUBST_FLEET, '$(which fleet)', '$(command -v fleet)', '`which fleet`', '`command -v fleet`'])
const IFS_SPLIT = /[ \t\n]+/
const MAX_VALUES = 8
const MAX_COMBINATIONS = 16
const NAME_EVAL_DEPTH = 3
// CCDA9C57-R1 (A3): names that hold a runtime value without a plain assignment (the last argument of the previous
// command, the regex match, the getopts argument), the positional parameters once the line can set them (`set`,
// `shift`, a function), and a marker (not a legal name) for "the line assigns IFS" -- every reference is then
// runtime. Mirrors _ALWAYS_RUNTIME / _POSITIONALS / _POSITIONAL_SET / _IFS_SET.
const ALWAYS_RUNTIME = ['_', 'BASH_REMATCH', 'OPTARG']
const POSITIONALS = [...'123456789@*']
const POSITIONAL_SET = /(?:^|[ \t\n\r\f\v;&|(){}])(?:set|shift|function)(?![A-Za-z0-9_])|\)[ \t\n\r\f\v]*\{/
const IFS_SET = '\u0000IFS'
// card 354b8fc7 (S4/S5, B10): `unset NAME` leaves a marker in the runtime set (a key no shell name can have): a literal the
// line assigned and then unset no longer names a program for the hidden-head reading (varargsHiddenHead). Twin: _UNSET_MARK.
const UNSET_MARK = '\u0000UNSET:'
// A value that is only whitespace (and quote or backslash marks) expands to nothing when unquoted: `G=" "; $G $V` runs $V.
const BLANK_LITERAL = /^[\s"'\\]*$/
// an IFS that is empty or only whitespace (also the `$'\n'` form as the lexer hands it over) splits a literal value
// no further than the default does -- `while IFS= read -r f` is everywhere and must not turn every reference runtime
const IFS_SAFE = /^(?:[ \t\n]|\\[nt])*$/
const NO_LIT = new Map()
const NO_RT = new Set()

// A COPY of the inherited name environment (literal values per name, runtime-valued names): a
// nested string can add to it, never change what the caller sees (K7).
function newNames(inherited = null) {
  const lit = new Map()
  const rt = new Set()
  if (inherited) {
    for (const [k, v] of inherited.lit) lit.set(k, [...v])
    for (const k of inherited.rt) rt.add(k)
  }
  return { lit, rt }
}

// CCDA9C57 (N4b, root cause L): a value is literal when, with the plain references ($X, ${X}, ${X:-LIT},
// ${X-LIT}) cut out, no `$`, backtick, glob or brace is left. The references stay in the stored value
// and are expanded when the name is USED (expandRefs): a reference to a runtime-valued name makes the
// use runtime, a name assigned nowhere keeps its text (R3). Mirrors _value_is_literal / _expand_refs.
function valueIsLiteral(val) {
  if (!NONLITERAL_VALUE.test(val)) return true
  const { refs, status } = wordRefs(val)
  if (status || !refs.length) return false
  let rest = ''
  let last = 0
  for (const r of refs) { rest += val.slice(last, r[0]); last = r[1] }
  rest += val.slice(last)
  return !NONLITERAL_VALUE.test(rest)
}

// { values, resolved } of the plain references in text: every combination, nested values expanded.
// values is null when a reference names a runtime-valued name, loops back to a name being expanded,
// or the combinations pass MAX_COMBINATIONS -- the caller counts that as a send. A name assigned
// nowhere keeps its text (resolved stays false for it) -- except inside a stored value (seen is not
// empty), where it makes the value runtime: `R=$EDITOR; $R x` stays a send as in N3.
function expandRefs(text, names, seen = []) {
  const lit = names ? names.lit : NO_LIT
  const rt = names ? names.rt : NO_RT
  const { refs, status } = wordRefs(text)
  if (status) return { values: null, resolved: false }
  let out = ['']
  let last = 0
  let resolved = false
  for (const [s, e, name, dflt] of refs) {
    if (rt.has(name) || seen.includes(name)) return { values: null, resolved: false }
    let vals = []
    for (const v of lit.get(name) ?? []) {
      const sub = expandRefs(v, names, [...seen, name])
      if (sub.values === null) return { values: null, resolved: false }
      vals = vals.concat(sub.values)
    }
    if (dflt !== null) vals.push(dflt)
    if (vals.length) resolved = true
    else if (seen.length) return { values: null, resolved: false } // a stored value built from a name assigned nowhere: runtime, as in N3
    else vals = [text.slice(s, e)]
    const piece = text.slice(last, s)
    out = out.flatMap((o) => vals.map((v) => o + piece + v))
    if (out.length > MAX_COMBINATIONS) return { values: null, resolved: false }
    last = e
  }
  return { values: out.map((o) => o + text.slice(last)), resolved }
}

// A name whose stored value refers to a runtime-valued name, to itself, or to a name assigned nowhere in
// the line is runtime-valued itself, whole-line like every runtime name (in N3 a `$` in a value made the
// name runtime; only a reference to a LITERAL name of the line is kept literal). Run until nothing
// changes. Mirrors _finalize_names.
function finalizeNames(names) {
  let changed = true
  while (changed) {
    changed = false
    for (const [name, vals] of names.lit) {
      if (names.rt.has(name)) continue
      for (const v of vals) {
        const { refs } = wordRefs(v)
        if (refs.some((r) => names.rt.has(r[2]) || r[2] === name || (!names.lit.has(r[2]) && r[3] === null))) {
          names.rt.add(name)
          changed = true
          break
        }
      }
    }
  }
}

// One NAME=value word into the environment; false when the word is no assignment.
function recordAssign(names, tok, nameref = false) {
  const m = ASSIGN_ANY.exec(tok)
  if (!m) return false
  const name = m[1]
  const idx = m[2]
  const plus = m[3]
  const val = m[4]
  if (name === 'IFS') {
    if (idx || plus || !IFS_SAFE.test(val)) names.rt.add(IFS_SET) // CCDA9C57-R1 (A3): the line sets a field separator that splits a literal value: no reference can be trusted
    else return true // an empty / whitespace IFS: nothing to record (an empty value would make IFS itself runtime)
  }
  if (!(nameref || idx || plus) && (val === '$' + name || val === '${' + name + '}')) return true // NAME=$NAME changes nothing (N4b)
  if (nameref || idx || plus || !val || !valueIsLiteral(val)) names.rt.add(name)
  else if (!names.rt.has(name)) {
    let vals = names.lit.get(name)
    if (!vals) { vals = []; names.lit.set(name, vals) }
    if (!vals.includes(val)) {
      if (vals.length < MAX_VALUES) vals.push(val)
      else names.rt.add(name) // more values than tracked: fail-closed, never drop one
    }
  }
  return true
}

function addRuntime(names, tok) {
  const m = NAME_HEAD.exec(tok)
  if (m) names.rt.add(m[0])
}

// The names a command head makes runtime-valued (or literal, for the declaration builtins).
function namesFromHead(h, names, depth) {
  const w = h[0]
  if (ASSIGN_PREFIX.has(w)) {
    let nameref = false
    for (const t of h.slice(1)) {
      if ((t[0] === '-' || t[0] === '+') && t.length > 1 && !ASSIGN_ANY.test(t)) {
        if (t[0] === '-' && t.slice(1).includes('n')) nameref = true
        continue
      }
      if (!recordAssign(names, t, nameref) && nameref) addRuntime(names, t)
    }
  } else if (w === 'read' || w === 'mapfile' || w === 'readarray') {
    names.rt.add(w === 'read' ? 'REPLY' : 'MAPFILE')
    for (const t of h.slice(1)) {
      if (!t.startsWith('-') && !t.startsWith('<') && !t.startsWith('>')) addRuntime(names, t)
    }
  } else if (w === 'printf' || w === 'print') {
    let k = 1
    while (k < h.length) {
      // card 09e84166: zsh `print -v NAME TEXT` sets NAME like printf -v; its v may stand behind other options (`-r -v`, `-rv`)
      const v = w === 'print' ? /^-[abcDilmnNoOpPrRsSzv]*?v/.exec(h[k]) : /^-v/.exec(h[k])
      if (v && h[k].length > v[0].length) { addRuntime(names, h[k].slice(v[0].length)); k += 1 }
      else if (v && k + 1 < h.length) { addRuntime(names, h[k + 1]); k += 2 }
      else if (w === 'print' && /^-[A-Za-z]+$/.test(h[k])) k += /[CfuxX]$/.test(h[k]) ? 2 : 1
      else break
    }
  } else if (w === 'getopts') {
    if (h.length > 2) addRuntime(names, h[2])
  } else if (w === 'unset') {
    for (const t of h.slice(1)) {
      const m = t.startsWith('-') ? null : NAME_HEAD.exec(t)
      if (m) names.rt.add(UNSET_MARK + m[0])
    }
  } else if (w === 'for' || w === 'select') {
    if (h.length > 1) addRuntime(names, h[1])
  } else if (w === 'let') {
    for (const t of h.slice(1)) {
      const m = ASSIGN_ANY.exec(t)
      if (m) names.rt.add(m[1])
    }
  } else if (w === 'eval' && h.length > 1 && depth < NAME_EVAL_DEPTH) {
    // eval runs in the same shell: what its string assigns is visible to the rest of the line
    const inner = h.slice(1).join(' ')
    for (const comments of [true, false]) {
      try { collectNames(segmentsTokens(inner, comments), names, depth + 1) } catch { /* unparseable reading */ }
    }
  }
}

// The name environment of a whole line, before any segment is judged.
function collectNames(segments, names, depth = 0) {
  for (const toks of segments) {
    let i = 0
    while (i < toks.length && (CMD_POSITION_KEYWORDS.has(toks[i]) || ASSIGN_ANY.test(toks[i]))) {
      if (!CMD_POSITION_KEYWORDS.has(toks[i])) recordAssign(names, toks[i])
      i++
    }
    if (i < toks.length && WRAPPERS.has(basename(toks[i]))) {
      // CCDA9C57-R1 (A3): `env s=sendmail sh -c '$s ...'`: the NAME=value words behind a wrapper reach the
      // program it runs; recorded line-wide (an over-estimate: more values only add sends)
      for (const t of toks.slice(i + 1)) recordAssign(names, t)
    }
    for (const h of commandHeads(toks)) {
      if (h && h.length) namesFromHead(h, names, depth)
    }
  }
}

// flattenSubstitutions writes `NAME=$(...)` as `NAME= $__SUBST__`: the placeholder after an
// empty-valued leading assignment is that assignment's value, not a program word.
function foldSubstValues(toks) {
  const n = toks.length
  let i = 0
  const out = []
  while (i < n) {
    const t = toks[i]
    if (CMD_POSITION_KEYWORDS.has(t)) { out.push(t); i++; continue }
    const m = ASSIGN_ANY.exec(t)
    if (!m) break
    out.push(t)
    i++
    if (m[4] === '' && i < n && (toks[i] === SUBST_WORD || toks[i] === SUBST_FLEET)) i++
  }
  return out.length ? sliceTok(toks, i, undefined, out) : toks
}

// { refs, status } of a program word: refs = [[start, end, name, default|null]] of the plain $X,
// ${X}, ${X:-LIT} and ${X-LIT} references. status 0 = resolvable, 1 = holds a command substitution
// (`$(`, backtick, the flatten placeholder), 2 = holds any other form R2 judges at once (another
// ${...}, a non-ASCII name); 2 wins over 1.
function wordRefs(word) {
  const refs = []
  let status = word.includes('`') ? 1 : 0
  const n = word.length
  let i = 0
  for (;;) {
    i = word.indexOf('$', i)
    if (i < 0 || i + 1 >= n) return { refs, status }
    const c = word[i + 1]
    if (c === '{') {
      const j = word.indexOf('}', i + 2)
      const m = j > 0 ? REF_BODY.exec(word.slice(i + 2, j)) : null
      if (!m) return { refs, status: 2 }
      refs.push([i, j + 1, m[1], m[2] === undefined ? null : m[2]])
      i = j + 1
    } else if (c === '(') {
      status = Math.max(status, 1)
      i += 2
    } else if (/[A-Za-z0-9_]/.test(c)) {
      REF_NAME.lastIndex = i + 1
      const m = REF_NAME.exec(word)
      if (m[0].startsWith('__SUBST__')) status = Math.max(status, 1) // also the glued form `$__SUBST__b` (flattenSubstitutions)
      else refs.push([i, REF_NAME.lastIndex, m[0], null])
      i = REF_NAME.lastIndex
    } else if (c.charCodeAt(0) > 127) {
      return { refs, status: 2 }
    } else if (c === '@' || c === '*') {
      refs.push([i, i + 2, c, null]) // CCDA9C57-R1 (A3): the positionals as a whole are a name (runtime after `set --`)
      i += 2
    } else {
      i += 2 // $$ $? $! $# $- or a bare `$`: a parameter from outside, R3
    }
  }
}

// R1 + R2 on the program word h[0] (see the block above).
function runtimeWordSends(h, depth, names, prev = null, structural = false) {
  const word = h[0]
  if (!word.includes('$') && !word.includes('`')) return false
  const rt = names ? names.rt : NO_RT
  const strict = wordRules // CCDA9C57 (N4b, H2): off for the stdin DATA of a script file -- R1 only, no R2
  const { refs, status } = wordRefs(word)
  if (status === 2 || refs.some((r) => rt.has(r[2])) || (strict && refs.length > 0 && rt.has(IFS_SET))) return strict
  if (status === 1) {
    // the one carve-out of the strict rule: an existing golden row (FLEETTOFLAG1025, `$(which fleet)
    // message post --to <agent>`) keeps the address rule for a SUBSTITUTED program word -- the same
    // exception as for any undecidable program: every --to value a known agent, no `@` on the line.
    // CCDA9C57-R1 (A4): only for the fleet lookup itself (`which fleet` / `command -v fleet`, exactly) and the
    // arguments `message post ...`: any other substituted program (`$(which sendmail) -t --to <agent>` reads
    // its recipients from the message file) is a send
    return strict && !(FLEET_LOOKUP_WORDS.has(word) && h[1] === 'message' && h[2] === 'post' && fleetToExempt(h.slice(1)))
  }
  const { values: words, resolved } = expandRefs(word, names) // CCDA9C57 (N4b): nested values expand too
  if (words === null) return strict
  if (!resolved) return false
  for (const w of words) {
    const toks = sliceTok(h, 1, undefined, w.split(IFS_SPLIT).filter(Boolean))
    for (const h2 of commandHeads(toks, 1)) {
      if (headIsSend(h2, depth, names) || (h2 && h2.length && readsProgramFromStdin(h2) && stdinIsOpaque(h2, prev, structural, names))) return true // s5a-r2: `b=bash; cat f | $b`
    }
  }
  return false
}

// s5a-r2: the program word is a bare `$VAR` / `${VAR}` the line never assigns (`cat f | $SHELL`): what runs is unknown, and it
// gets a stdin that is not a literal -- fail closed. A resolved name is judged by runtimeWordSends. Mirrors _opaque_var_head.
const BARE_VAR_WORD = /^["']?\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})["']?$/
function opaqueVarHead(h, names, prev, structural) {
  const mt = BARE_VAR_WORD.exec(h[0])
  if (!mt) return false
  if (names && names.lit.has(mt[1] || mt[2])) return false
  if (h.slice(1).some((t) => !t.startsWith('-'))) return false // a program with arguments of its own (`$F message post ...`, pinned FLEETTOFLAG1025 rows)
  return prev !== null && (structural || !literalProducer(prev, names))
}

const HERESTR = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?<<<([\s\S]*)$/

// The operand of every `<<<` here-string among the words of rest.
function herestringOperands(rest) {
  const out = []
  rest.forEach((t, i) => {
    const m = rest.q && rest.q[i] ? null : HERESTR.exec(t)
    if (m && (m[1] || i + 1 < rest.length)) out.push(m[1] || rest[i + 1])
  })
  return out
}

// HIGH-2 (card c1585240, slice 4b; Brainy's ruling): a shell (or an interpreter) that READS ITS PROGRAM FROM STDIN, and gets
// a stdin this reader cannot read as a literal, is a send (fail-closed), whatever the producer is. A literal is an
// echo/printf argument, a here-string or a here-doc body (judged by stdinSends and the heredoc scanner). Anything else
// -- a filter or a group or curl on the left of the pipe, a process substitution, `< FILE`, `/dev/stdin` with no literal
// behind it, a nested shell that inherits such a stdin, xargs handing the command string over -- is DENY.
// Mirrors _reads_program_from_stdin, _stdin_is_opaque, _literal_producer, _xargs_command_from_stdin in outgoing-copy-gate.py.
let stdinInherited = false // judging the -c string of a segment that has a stdin: a bare shell inside reads that stdin
const OWN_STDIN_LITERAL = /^(?:0|\{[A-Za-z_][A-Za-z0-9_]*\})?<</ // <<< here-string, << here-doc
const STDIN_FILE_REDIRECT = /^(?:0|\{[A-Za-z_][A-Za-z0-9_]*\})?<(?!<)/ // < FILE, <&N, <>FILE, and the `<` left by `<(...)`
const STDIN_ANY_REDIRECT = /^(?:0|\{[A-Za-z_][A-Za-z0-9_]*\})?</
const plainTok = (toks, i) => !(toks.q && toks.q[i])
const literalStdinIn = (words) => words.some((t, i) => plainTok(words, i) && OWN_STDIN_LITERAL.test(t))
const fileStdinIn = (words) => words.some((t, i) => plainTok(words, i) && STDIN_FILE_REDIRECT.test(t))
// s5a-r2: quotes cut, `/./` and `//` folded, then the path normalised (`/dev/fd/../fd/0`, `/dev/../dev/stdin`). Mirrors _stdin_operand_word.
const stdinOperandWord = (w) => {
  const t = w.replaceAll('/./', '/').replace(/^['"]+|['"]+$/g, '').replace(/\/+/g, '/')
  if (!t.startsWith('/')) return STDIN_OPERAND.test(t)
  let n = posix.normalize(t)
  if (n.length > 1 && n.endsWith('/')) n = n.slice(0, -1)
  return STDIN_OPERAND.test(n)
}

// M7b2: the words of rest without a here-string operator and its operand (`python3 <<< "$P"` names no script: the body is
// its program). `<` stays (`python3 - < file` is pinned). Linear. Twin: _drop_herestrings.
const HERESTR_OP = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?<<<([\s\S]*)$/
function dropHerestrings(rest) {
  const out = []
  for (let i = 0; i < rest.length;) {
    const m = HERESTR_OP.exec(rest[i])
    if (m) { i += m[1] ? 1 : 2; continue }
    out.push(rest[i])
    i += 1
  }
  return out
}

// 9593e4c5 (T2, T3): the words of rest without the unquoted redirections and their operands (as wordIndex reads them); the
// marked empty here-string (`<<<''`) takes one word. q, r, e go along (pickTok). Linear. Twin: _marked_width / _bare_argv.
const markedWidth = (toks, i) => (toks.e && toks.e[i] ? 1 : redirWidth(toks, i))
function bareArgv(rest) {
  const keep = []
  for (let i = 0; i < rest.length;) {
    const w = markedWidth(rest, i)
    if (w) i += w
    else keep.push(i++)
  }
  return pickTok(rest, keep)
}
// the further argv readings of an interpreter: without the here-strings (T1), without any redirection (T2, T3)
function strippedArgvs(rest) {
  const out = rest.some((t, i) => plainTok(rest, i) && HERESTR_OP.test(t)) ? [dropHerestrings([...rest])] : []
  const bare = bareArgv(rest)
  if (bare.length < rest.length) out.push(bare)
  return out
}

// M7b2 (BE-4cce85f5 F1): no script in EITHER reading (the word reading, or argv without the here-string). Twin: _no_script_either.
const noScriptEither = (rest) => pythonScriptOperand(rest).script === null || pythonScriptOperand(dropHerestrings(rest)).script === null

function readsProgramFromStdin(h) {
  if (h[0].startsWith('#')) return false // s5a-r2: a word that starts with `#` at the command position (a shebang line in a here-doc body) is a comment, never a head
  const prog = basename(h[0])
  const rest = sliceTok(h, 1)
  if (WRAPPER_SHELL.test(prog)) {
    const words = wordIndex(rest).map((i) => rest[i])
    const { noStdin, op, hasS } = shellOptsScan(words)
    if (noStdin || shellCommandStrings(rest).length) return false
    if (hasS || op >= words.length) return true // `bash`, `bash -s args`, `bash -eo pipefail`
    return words[op] === '-' || stdinOperandWord(words[op]) // the first operand: a script file, unless `-` or the stdin device
  }
  if (prog === 'source' || prog === '.') {
    const words = wordIndex(rest).map((i) => rest[i])
    // a bare `.` / `source` reads nothing ("filename argument required"); `source <(...)` leaves a `<` token
    if (!words.length) return fileStdinIn(rest)
    return stdinOperandWord(words[0])
  }
  // 9593e4c5 (T1): the word after `<<<` is the here-string's text, no flag (`python3 <<< -c <<< "$P"`): a second reading
  // takes the argv without the here-strings (T2: or without any redirection), and either reading may say "the program
  // comes from stdin"
  if (PYTHON.test(prog)) {
    if (codeStringExecsStdinHead(h)) return true // SENDGATESTDINEXEC1116
    for (const bare of strippedArgvs(rest)) {
      if (bare.some((t) => /^-[cm]/.test(t))) continue
      const b = pythonArgs(bare)
      if (b.code === null && !b.module && pythonScriptOperand(bare).script === null) return true
    }
    if (rest.some((t) => /^-[cm]/.test(t))) return false
    // EMAILGATEOPT1207 (card ff8723f2 A5d): a code string or module named inside an option cluster (`-uc CODE`, `-Ic CODE`,
    // `-um MOD`) is a program operand too; pythonArgs reports no script for it, so without this the old control
    // `cat f.json | python3 -uc 'json.load(sys.stdin)'` (stdin is DATA) read as a stdin program. Twin: _reads_program_from_stdin.
    const pa = pythonArgs(rest)
    if (pa.code !== null || pa.module) return false
    return noScriptEither(rest)
  }
  if (['node', 'nodejs'].includes(prog.toLowerCase())) {
    if (codeStringExecsStdinHead(h)) return true // SENDGATESTDINEXEC1116
    for (const bare of strippedArgvs(rest)) if (!bare.some((t) => ['-e', '--eval', '-p', '--print'].includes(t)) && pythonScriptOperand(bare).script === null) return true
    return !rest.some((t) => ['-e', '--eval', '-p', '--print'].includes(t)) && noScriptEither(rest)
  }
  if (AT_PROG.test(prog)) return atReadsStdin(rest) // card 6a527354 (M4b)
  if (USER_RUNNERS.has(prog)) {
    const ih = userRunnerHead(prog, rest) // card 4637a9ac (M4d N2): su / runuser hand their stdin to the shell they start
    return ih !== null && readsProgramFromStdin(ih)
  }
  return false
}

// SENDGATESTDINEXEC1116 (card 508227e5): `python3 -c 'exec(sys.stdin.read())'` takes its PROGRAM from stdin although it has
// a -c string, so the HIGH-2 rule must judge its stdin (literal -> scanned, opaque -> deny). Reading stdin ALONE stays DATA:
// the fleet's `... | python3 -c 'import json,sys; print(json.load(sys.stdin)["a"])'` must keep passing. Only a code string
// with BOTH a stdin read AND a dynamic-execution primitive counts. Mirrors _reads_program_from_stdin's addition in
// outgoing-copy-gate.py (same two lists).
// Round 2 (B1/B2/N1/N2): stdin is read BY NAME (`from sys import stdin`, `import sys as s`, `__import__("sys").stdin`); bare
// __import__( and getattr( are not exec primitives (json.load(__import__("sys").stdin) stays data); option clusters count.
const PY_STDIN_READ = /\bstdin\b|\binput\s*\(|\braw_input\s*\(|\bopen\s*\(\s*0\b|\/dev\/stdin|\/dev\/fd\/0\b|\bos\s*\.\s*(?:read|fdopen)\s*\(\s*0\b|\bio\s*\.\s*open\s*\(\s*0\b|\bfileinput\b/
const PY_DYN_EXEC = /\bexec\s*\(|\beval\s*\(|\bcompile\s*\(|\brunpy\b|\bimportlib\b|\.\s*(?:system|popen|exec\w*|spawn\w*)\s*\(|\bsubprocess\b|\bpty\b|\bcode\s*\.\s*interact\b|\bInteractiveInterpreter\b|\bInteractiveConsole\b|\b__builtins__\b|\bbuiltins\b/
const JS_STDIN_READ = /process\s*\.\s*stdin\b|readFileSync\s*\(\s*(?:0\b|['"]\/dev\/stdin['"]|process\s*\.\s*stdin\s*\.\s*fd\b)|\/dev\/fd\/0\b/
const JS_DYN_EXEC = /\beval\s*\(|\bnew\s+Function\b|\bFunction\s*\(|\bvm\s*\.|require\s*\(\s*['"](?:node:)?vm['"]|\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bspawn\s*\(|\bexec\s*\(|\bimport\s*\(/
const codeStringExecsStdin = (code, readRe, execRe) => readRe.test(code) && execRe.test(code)
// h is a python / node head whose code string reads stdin AND executes dynamically (the SENDGATESTDINEXEC1116 case)
function codeStringExecsStdinHead(h) {
  const prog = basename(h[0])
  const rest = sliceTok(h, 1)
  if (PYTHON.test(prog)) return interpCodeStrings(rest, false).some((c) => codeStringExecsStdin(c, PY_STDIN_READ, PY_DYN_EXEC))
  if (['node', 'nodejs'].includes(prog.toLowerCase())) return interpCodeStrings(rest, true).some((c) => codeStringExecsStdin(c, JS_STDIN_READ, JS_DYN_EXEC))
  return false
}

// The code strings of an interpreter head, found as isSendInvocation finds them (-c / -e / --eval, the value being the
// word after the redirections that follow), plus python's glued -cCODE and node's -p / --print.
function interpCodeStrings(rest, isNode) {
  const out = []
  const flags = isNode ? ['-e', '--eval', '-p', '--print'] : ['-c']
  const nextWord = (i) => {
    const v = afterRedirs(rest, i + 1)
    if (v < rest.length && rest[v] !== undefined) out.push(String(rest[v]))
  }
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i]
    if (flags.includes(t)) nextWord(i)
    else if (!plainTok(rest, i)) continue
    else if (isNode) {
      if (/^-[pe]{2,}$/.test(t)) nextWord(i) // -pe / -ep: the next word is the code
    } else {
      // a cluster of no-arg flags then `c`: the code is what follows it (empty -> next word); W / X / m take an argument and end the cluster
      const m = /^-([A-Za-z]*?)c([\s\S]*)$/.exec(t)
      if (!m || /[WXm]/.test(m[1])) continue
      if (m[2]) out.push(m[2])
      else nextWord(i)
    }
  }
  return out
}

// s5a-r2: the leading options of a shell (words = its non-redirection words). Returns { noStdin, op (first operand
// index), hasS }. noStdin: `-n` / `-o noexec` reads and runs nothing (the LAST toggle wins: `-n +n` runs, and so do
// `-o noexec +o noexec`, `-xon pipefail +n`), and a `-c` whose string is missing (the `&` reading of `bash -c &>x 'str'`)
// exits with an error. An option cluster with `o` / `O` (`-eo pipefail`, `-On extglob`) takes the next word as its
// argument; `-onoexec` glued carries the `n`. An unknown long option takes an argument (`zsh --emulate sh`: fail closed --
// `sh` is then not read as the script). Only the options before the first operand count. Mirrors _shell_opts_scan.
const SHELL_NOARG_LONG = new Set(['--norc', '--noprofile', '--posix', '--login', '--restricted', '--verbose', '--version', '--help',
  '--noediting', '--debugger', '--dump-strings', '--dump-po-strings', '--pretty-print', '--protected'])
function shellOptsScan(words) {
  let i = 0
  let hasC = false
  let hasS = false
  let noexec = false
  while (i < words.length) {
    const w = words[i]
    if (w === '--') { i++; break }
    if (w === '-') break // the operand `-`: the script is stdin
    if (/^[-+][A-Za-z]+$/.test(w)) {
      const on = w[0] === '-'
      const body = w.slice(1)
      if (body.includes('n')) noexec = on
      if (on) { hasC = hasC || body.includes('c'); hasS = hasS || body.includes('s') }
      if (/[oO]/.test(body)) {
        if (i + 1 < words.length && words[i + 1] === 'noexec' && body.endsWith('o')) noexec = on
        i += 2
      } else i++
      continue
    }
    if (w.startsWith('--')) { i += (w.includes('=') || SHELL_NOARG_LONG.has(w)) ? 1 : 2; continue }
    break
  }
  return { noStdin: noexec || (hasC && i >= words.length), op: i, hasS }
}

// s5b: a parameter reference the line does not assign makes the text at run time -- `bash -c 'echo "$1" | bash' _ ARG`,
// `echo "$X" | bash`. Uncertain: an unquoted or double-quoted `$0`-`$9`, `$@`, `$*`, `${N}`, any `$NAME` / `${NAME...}` not
// assigned a literal earlier on the line (names), `$(...)`, a backtick. Single-quoted text is literal (toks.r marks those `$`).
// Mirrors _param_uncertain; the here-string twin is herestringNonliteral.
const PARAM_REF = /\$(?:\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*)|([0-9@*])|(\())|`/g
const PLAIN_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/
function paramUncertain(text, names, escapes = false) {
  if (!text.includes('$') && !text.includes('`')) return false
  if (escapes) text = text.replace(/\\[\s\S]/g, '') // an unquoted here-doc body: `\$` is a literal dollar
  for (const m of text.matchAll(PARAM_REF)) {
    const name = m[1] !== undefined ? m[1] : m[2]
    if (name !== undefined && PLAIN_NAME.test(name) && names && names.lit.has(name) && !names.rt.has(name)) continue
    return true
  }
  return false
}
const tokParamUncertain = (toks, i, names) => paramUncertain((toks.r && toks.r[i]) || toks[i], names)

function literalProducer(prev, names = null) {
  const heads = commandHeads(prev)
  if (!heads.length || heads.some((x) => x === null)) return false
  const live = heads.filter((x) => x && x.length)
  return live.length > 0 && live.every((x) => producerDecodes(x, names))
}

// One head of a producer, as the stdin reader reads it: echo / printf whose text the reader can decode, or cat / tee
// fed by a here-string or here-doc of its own. An echo with a `\0NNN` octal escape (bash -e, zsh) and a printf whose
// format spells text around its conversions (`printf 'send%sl -t' mai`, `%c`) are an UNCERTAIN literal: not decoded here.
function producerDecodes(x, names = null) {
  const prog = basename(x[0])
  const args = sliceTok(x, 1)
  if ((prog === 'echo' || prog === 'printf') && wordIndex(args).some((i) => tokParamUncertain(args, i, names))) return false // s5b: a parameter the line does not assign is made at run time: no literal
  if (prog === 'echo') return !wordIndex(args).some((i) => /\\0[0-7]/.test(args[i]))
  if (prog === 'printf') {
    const words = wordIndex(args).map((i) => args[i]).filter((a) => !/^(?:-[neE]+|--)$/.test(a))
    if (words.length && words[0].includes('%b') && words.slice(1).some((a) => a.includes('\\'))) return false // s5a-r2: %b decodes \0NNN / \xHH in its argument: uncertain
    return !words.length || words[0].replace(/%[sb]|%%|\\[^\n]|\s/g, '') === '' || !words[0].includes('%')
  }
  return ['cat', 'tee'].includes(prog) && literalStdinIn(args) && !herestringNonliteral(args)
}

// s5a-r2: a here-string whose operand is not a single-quoted (or ANSI-C) literal and holds a `$` or a backtick
// (`bash <<< "$(curl x)"`) is no literal: the text is made at run time. Mirrors _herestring_nonliteral.
function herestringNonliteral(words) {
  for (let i = 0; i < words.length; i++) {
    const m = words.q && words.q[i] ? null : HERESTR.exec(words[i])
    if (m && (m[1] || i + 1 < words.length)) {
      const op = m[1] || words[i + 1]
      if (!op.startsWith("'") && !op.startsWith("$'") && /[$`]/.test(op)) return true
    }
  }
  return false
}

// s5a-r2: a SHELL head (or `source` / `.`) is default-deny: unless its stdin is a decodable literal -- its own
// here-string / here-doc, or the pipe from a literal producer -- it is opaque, whether or not a stdin is visible
// (`{ bash; } < f`, `<f bash`, `exec 0<f; bash`, `cat f | { :; bash; }`). The one exemption: `--version` / `--help` as the
// single argument, no redirect, no pipe (the shell reads nothing). Mirrors _stdin_is_opaque.
function stdinIsOpaque(h, prev, structural, names = null) {
  const rest = sliceTok(h, 1)
  const prog = basename(h[0])
  const shellish = WRAPPER_SHELL.test(prog) || prog === 'source' || prog === '.'
  const runner = USER_RUNNERS.has(prog) && userRunnerHead(prog, rest) !== null // M4d N2: `su x < FILE` is opaque, a bare `su x` is not
  if (herestringNonliteral(rest)) return true
  if (literalStdinIn(rest)) return false // the here-string / here-doc is its stdin: judged as a body
  if (fileStdinIn(rest)) {
    // `bash < FILE`, `bash <(...)`, `bash < <(...)`: content unknown. An interpreter keeps its pinned decision
    // (SUBAGENTMAILGATE1016 controls: `python3 - < scripts/report.py`, `python3 <(echo ...)` stay allowed)
    return shellish || runner || codeStringExecsStdinHead(h) // SENDGATESTDINEXEC1116: `python3 -c 'exec(input())' < FILE`
  }
  if (prev !== null) return structural || !literalProducer(prev, names)
  const words = wordIndex(rest).map((i) => rest[i])
  if (shellish) return structural || stdinInherited || !(words.length === 1 && (words[0] === '--version' || words[0] === '--help'))
  if (structural || stdinInherited) return true // `tee >(python3)`, or an interpreter nested in a segment that has a stdin
  return words.some((w) => stdinOperandWord(w)) // `python3 /dev/stdin`
}

// `xargs sh -c`, `xargs -I{} sh -c {}`, `xargs -I{} env sh -c {}`: the shell's command string is the data xargs reads from
// stdin. s5a-r2: ONE forward pass over the command-word position (env assignments, wrappers and options are stepped over,
// the first other word stops it), so every xargs of a chain is examined once and shellCommandStrings runs at most once per
// real xargs (the old per-token rescan was quadratic). Mirrors _xargs_command_from_stdin.
function xargsCommandFromStdin(toks) {
  const n = toks.length
  const skippable = (x) => ENV_ASSIGN.test(x) || WRAPPERS.has(basename(x)) || x.startsWith('-') || /^[0-9]+$/.test(x)
  const longVal = ['--max-args', '--max-procs', '--max-lines', '--delimiter', '--arg-file', '--eof', '--max-chars']
  let j = 0
  while (j < n) {
    if (basename(toks[j]) !== 'xargs') {
      if (!skippable(toks[j])) return false
      j++
      continue
    }
    let repl = null
    let i = j + 1
    while (i < n) {
      const o = toks[i]
      if (o === '--') { i++; break }
      if (['-I', '-L', '-n', '-P', '-s', '-d', '-E', '-a'].includes(o) && i + 1 < n) { if (o === '-I') repl = toks[i + 1]; i += 2 }
      else if (o.startsWith('-I') && o.length > 2) { repl = o.slice(2); i++ }
      else if (o === '-i' || o === '--replace') { repl = '{}'; i++ }
      else if ((o.startsWith('-i') || o.startsWith('--replace=')) && o.length > 2) { repl = o.startsWith('-i') ? o.slice(2) : o.slice(10); i++ }
      else if (o.startsWith('-') && o.length > 1) i += longVal.includes(o) && i + 1 < n ? 2 : 1
      else break
    }
    while (i < n && basename(toks[i]) !== 'xargs' && skippable(toks[i])) i++ // env / sudo / nice ... between xargs and the shell
    if (i < n && basename(toks[i]) === 'xargs') { j = i; continue } // a chain: the next xargs is examined by the same pass
    const cmd = sliceTok(toks, i)
    if (!cmd.length || !WRAPPER_SHELL.test(basename(cmd[0]))) return false
    const cargs = sliceTok(cmd, 1)
    const strings = shellCommandStrings(cargs)
    if (!strings.length) return cargs.some((x, k) => plainTok(cargs, k) && /^-[a-zA-Z]*c/.test(x)) // the string is missing: xargs appends its input as the string
    // the replacement string anywhere in the -c string or in a positional after it lands in the command string / "$1"
    return repl !== null && cargs.some((x) => x.includes(repl))
  }
  return false
}

// MEDIUM-1 (card c1585240, review): the text a shell or an interpreter gets on stdin from a here-string
// (`bash <<< 'STR'`) or from a pipe (`echo 'STR' | bash`, `cat <<< 'STR' | bash`; prev = the left side) is its
// program, judged like a heredoc body (bodySends / heredocBodySends). A shell with a -c string or an
// interpreter with -c / -e takes its program there. Mirrors _stdin_sends.
function stdinSends(h, prev, depth, names) {
  const prog = basename(h[0])
  const rest = sliceTok(h, 1)
  if (USER_RUNNERS.has(prog)) {
    const ih = userRunnerHead(prog, rest) // card 4637a9ac (M4d N2): the stdin is the program of the shell su / runuser start
    return ih !== null && stdinSends(ih, prev, depth, names)
  }
  let shell = WRAPPER_SHELL.test(prog)
  if ((prog === 'source' || prog === '.') && readsProgramFromStdin(h)) shell = true // HIGH-2: `source /dev/stdin <<< 'STR'` runs STR like a shell reading it
  const at = AT_PROG.test(prog) && atReadsStdin(rest)
  if (at) shell = true // card 6a527354 (M4b): at / batch run their stdin as shell text
  if (shell && shellCommandStrings(rest).length) return false
  if (!shell && !((PYTHON.test(prog) || NODEISH.test(prog)) && !rest.some((t) => t === '-c' || t === '-e' || t === '--eval'))) return false
  let bodies = herestringOperands(rest)
  for (const ph of prev === null ? [] : commandHeads(prev)) {
    if (!ph || !ph.length) continue
    const pr = sliceTok(ph, 1)
    bodies.push(...herestringOperands(pr))
    if (basename(ph[0]) === 'echo' || basename(ph[0]) === 'printf') {
      const args = wordIndex(pr).map((i) => pr[i]).filter((a) => !/^-[neE]+$/.test(a))
      bodies.push(...args, args.join(' '), ...args.map((a) => ansiCDecode(a)))
    }
  }
  bodies = [...new Set(bodies)].filter((b) => b.trim())
  if (!bodies.length) return false
  if (!shell) return bodies.some((b) => heredocBodySends(b, langOf(prog)))
  const data = at ? false : shellRunsScriptFile(wordIndex(rest).map((i) => rest[i]).join(' '))
  return depth >= 3 || bodies.some((b) => bodySends(b, depth, names, data))
}

// headIsSend; a shell's -c string is judged with the segment's stdin handed down (HIGH-2: `bash -c 'bash' <<< x`).
function headIsSendInheriting(h, depth, names, inherit) {
  if (!inherit || !h || !h.length || !(WRAPPER_SHELL.test(basename(h[0])) || basename(h[0]) === 'eval' || C_USER_WRAPPERS.has(basename(h[0])))) return headIsSend(h, depth, names) // M4d N2: `su x -c 'at now' <<< STR` // s5a-r2: eval WORDS runs a nested command too
  const saved = stdinInherited
  stdinInherited = true
  try { return headIsSend(h, depth, names) } finally { stdinInherited = saved }
}

// MAILAPICURL-EV XA (card bea25259): a curl behind `xargs` gets the stdin words appended. A literal stdin (echo / printf /
// here-string) is judged with them appended; an opaque one (`cat f |`, `< f`, `xargs -a f`, none) is a send unless the
// method is a read. Twin: _xargs_curl_sends.
function xargsCurlSends(h, toks, prev, depth, names) {
  const base = toks.map((t, i) => (plainTok(toks, i) ? basename(t) : ''))
  const ix = base.includes('xargs') ? base.indexOf('xargs') : toks.length
  const ic = base.findIndex((b, i) => i > ix && CURLISH.test(b))
  if (ic < 0) return false
  const here = herestringOperands(toks)
  const words = [...here]
  for (const ph of prev === null ? [] : commandHeads(prev)) {
    if (!ph) continue
    const pr = sliceTok(ph, 1)
    words.push(...herestringOperands(pr))
    if (basename(ph[0]) === 'echo' || basename(ph[0]) === 'printf') words.push(...wordIndex(pr).map((i) => pr[i]).filter((a) => !/^-[neE]+$/.test(a)))
  }
  const opaque = (prev !== null && !literalProducer(prev, names)) || here.some((w) => paramUncertain(w, names)) || !words.length
    || toks.slice(ix + 1, ic).some((o) => /^(?:-[^-]*a|--arg-file)/.test(o)) || fileStdinIn(toks)
  if (opaque) return curlResendVerdict(basename(h[0]), sliceTok(h, 1)) !== 'read'
  const hw = sliceTok(h, 0)
  hw.push(...words.join(' ').split(/\s+/).filter(Boolean))
  return headIsSend(hw, depth, names)
}

// card 71750834 (M9, BE-72f599a5 R6): a hidden program and a hidden argument behind an UNKNOWN wrapper (`arch $G $V`,
// `nice $G $V`, `arch $G "${A[@]}"`, `arch $G $@`): the value of the argument may be the whole send path, and the
// program the sender. A segment whose head is NOT a known data program (VARARGS_DATA_PROGS) and not itself a pure
// expansion (a hidden program IN program position is read by the HEAD1 rule below, card 71750834), whose first operand
// after the head's options is a pure expansion, and whose next word (gog plain options stepped over) is one too, is a
// send (fail-closed). The BE measured it on the fleet corpus: 2 of 14 523 ALLOW rows flip. Mirrors
// _varargs_hidden_sends in hooks/outgoing-copy-gate.py.
const VARARGS_PURE = /^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]*\}|\$\([\s\S]*\)|`[\s\S]*`|\$[@*]|\$\{[A-Za-z_]\w*\[[@*]\]\})$/
// card 01ec4eb5 (BE2 #1): a word holding one of these is no hidden glob. Only the bash blanks (space, tab, newline: the
// default IFS) count, not the JS `\s` class: bash does not split on NBSP, VT, FF, U+2028 or U+FEFF, so `a<U+FEFF>*` stays a
// glob. Twin: _GLOB_KILL.
const GLOB_KILL = /[ \t\n$`]/
const VARARGS_DATA_PROGS = new Set('python python3 node deno bun diff comm cmp cp mv rm ln ls cat head tail wc grep egrep rg sed awk sort uniq cut tr echo printf test [ shasum sha256sum md5 stat file du df find xargs tee jq git diff3 patch tar zip unzip pdftotext pdfinfo tesseract ffmpeg ffprobe magick convert sips open curl wget rsync scp ssh mkdir rmdir touch chmod chown realpath readlink basename dirname do then else done for while if bash sh zsh dash ksh until case select elif time [['.split(' '))
function varargsHiddenSends(toks) {
  let k = 0
  while (k < toks.length && ENV_ASSIGN.test(toks[k])) k++
  const n = toks.length - k
  if (n < 3) return false
  const head = toks[k]
  const hb = basename(head)
  if (head.startsWith('#') || head.startsWith('-') || VARARGS_DATA_PROGS.has(hb) || PYTHON3_NAME.test(hb) || NODEISH.test(hb) || VARARGS_PURE.test(head)) return false
  let j = k + 1
  while (j < toks.length && toks[j].startsWith('-') && toks[j].length > 1) j++
  if (j >= toks.length || !(VARARGS_PURE.test(toks[j]) || (/[?*[{]/.test(toks[j]) && !GLOB_KILL.test(toks[j])))) return false // the first: any hidden word (`g?g`), one word
  let q = j + 1
  for (;;) { // gog plain options, and gog value options with their value (`arch $G -a me $V`), stepped over
    if (q < toks.length && GOG_PLAIN_OPTS.has(toks[q])) q++
    else if (q + 1 < toks.length && GOG_VALUE_OPTS.has(toks[q])) q += 2
    else break
  }
  return q < toks.length && VARARGS_PURE.test(toks[q])
}

// card 71750834 (HEAD1): the M9 rule above, applied to every command head and widened (BE-72f599a5 R6). A word list
// (redirections removed) is a send when the hidden program (a pure expansion, or an unknown program followed by one
// operand-position hidden word) is followed, after the gog options, by a hidden argument. Differences from M9: every head
// commandHeads walks is judged, not only the raw segment; every gog option spelling is stepped over (`-ame`,
// `--account=me`, `--acct me`, `--yes`, `--color=never`) but NOT `-c` (a hidden program's -c string stays the
// MAILGATEVARARGS1020 documented limit); `$1` / `${1}` are hidden words, `$((...))` is not; at most one literal operand
// (and its options) is stepped over before the hidden program (`taskset 1 $G $V`); the head itself may be the hidden
// program (`$G $V`, `$@`) unless the line assigns that name a literal (R1 decides it). Fail-closed by decision for every
// `$X $Y` line that sets no literal (`$EDITOR $FILE`). Twin: _varargs_hidden_head.
const VARARGS_PURE_N = /^(?!\$\(\()(?:\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9]|\$\{[^}]*\}|\$\([\s\S]*\)|`[\s\S]*`|\$[@*]|\$\{[A-Za-z_]\w*\[[@*]\]\})$/
const GOG_VALUE_OPTS_ALL = new Set([...GOG_VALUE_OPTS, '--acct'])
const GOG_OPT_WORD = /^(?:--(?:account|client|color|enable-commands|select|acct)=[\s\S]*|-a[\s\S]+|-[hjpnyv]{2,})$/
function varargsHiddenGlob(w) {
  if (['{}', '[[', ']]', '[', ']'].includes(w) || GLOB_KILL.test(w)) return false
  return /[?*[]/.test(w) || /\{[^{}]*(?:,|\.\.)[^{}]*\}/.test(w)
}
// card 354b8fc7 (S4/S5, E2): set when the hidden-head reading denied a glob in program position, so the deny reason can say
// how to name the program instead (the decision for a Bash command resets it before the read).
let hiddenGlobHeadSeen = false
// card a2a73649: set per top-level command: it defines a function or an alias, hashes a name or sets a PATH, so `docker` may be
// another program. The one PATH the read-only psql call hands to `env -i` is not such a PATH.
let dockerMayBeOther = true
const DOCKER_OTHER = /docker['"\\]*\s*\(|\bfunction\s+\S*docker|\balias\b|\bhash\b|\bPATH=|\bPATH\b/
const mayRenameDocker = (cmd) => DOCKER_OTHER.test(cmd.replaceAll(' /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin ', ' '))
// `[[ ... && $name == "text" ]]` on one line: the text is cut at the `&&`, so `$name` looked like a program word. Only the
// operand of these three exact tests is given a plain name, nothing runs in it: == "text" at the end (no $( or backtick in it),
// =~ ^pattern$ (letters, digits, repeats and [classes], so no address and no blank), != *$'\n'* at the end. What stands before
// it in the test holds no quote, `;`, backtick or $(.
// `[[` is a test only where a command starts: at the start of a line that continues no other, or behind `;` `&&` `||` `|` `(` with no
// `\` or `>` before it (`echo [[ x && $S ...` runs $S). A lone `&` or `|` in the test ends the command for a shell without `[[`.
const TEST_OPERAND = /(\[\[ (?<=(?:(?<![^\n])(?<!\\\n)|(?<![\\>])(?:[;(|]|&&))[ \t]*\[\[ )(?:[^\n;&|`'"]|&&){0,400}? && )\$\w+(?= == "(?:[^"`\n$]|\$(?!\())*" \]\]| =~ \^(?:[\w{}+*-]|\[[\w.-]+\])+\$ (?:&&|\]\])| != \*\$'\\n'\* \]\])/gm
// An expansion that is still open before the test (`echo ${x:-;[[ x } && $S ...`, `$(:;[[ x ) && $S ...`) can end inside it, and $S
// then runs. So the test holds no lone { } ( ), and because a repeat like {40} would also end a `${`, no `${` that is not closed
// on the spot (and no `$[`) stands anywhere before it. Raw text, no quote state: a quote in a comment cannot shift the answer.
const OPEN_EXPANSION = /\$(?:\\\n)*(?:\[|\{(?![^\s;{}'"`\\$()]*\}))/
const loneBracket = (test) => /[{}()]/.test(test.replace(/\$\{\w+(?::-)?\}|\{\d+(?:,\d*)?\}/g, ''))
function plainTestOperands(cmd) {
  for (let round = 0; round < 8; round++) { // one operand of a test per round
    const open = cmd.search(OPEN_EXPANSION)
    const next = cmd.replace(TEST_OPERAND, (m, before, at) => (before.includes(']]') || loneBracket(before) || (open >= 0 && open < at) ? m : `${before}operand`))
    if (next === cmd) break
    cmd = next
  }
  return cmd
}
function varargsHiddenHead(toks, names = null) {
  let k = 0
  while (k < toks.length && ENV_ASSIGN.test(toks[k])) k++
  if (toks.length - k < 2) return false
  const head = toks[k]
  const hb = basename(head)
  // card a2a73649: the literal `docker logs` prints a log and starts no program, whatever its operands are. Every other docker
  // subcommand (exec, run, compose ...) keeps the reading below. Intended difference from the python twin, which counts it.
  if (k === 0 && head === 'docker' && toks[1] === 'logs' && !dockerMayBeOther) return false
  if (CMD_POSITION_KEYWORDS.has(head) || ['(', '[[', 'coproc', 'time'].includes(head)) return false
  // card 354b8fc7 (S4/S5, E2): a glob word in program position (`g?g $V`, `./run-*.sh $V`) is a pure head, like `$G`: the
  // shell expands it to a program the line does not name. A `#` or `-` word is no program.
  const globHead = !VARARGS_PURE_N.test(head) && !head.startsWith('#') && !head.startsWith('-') && varargsHiddenGlob(head)
  // the gog option walk from index j, then a hidden word (`$V`)
  const hiddenAfter = (j) => {
    let q = j
    for (;;) {
      if (q < toks.length && GOG_PLAIN_OPTS.has(toks[q])) q++
      else if (q + 1 < toks.length && GOG_VALUE_OPTS_ALL.has(toks[q])) q += 2
      else if (q < toks.length && (GOG_OPT_WORD.test(toks[q]) || GOG_STRICT_PLAIN_OPTS.has(toks[q]))) q++
      else break
    }
    return q < toks.length && VARARGS_PURE_N.test(toks[q])
  }
  if (VARARGS_PURE_N.test(head) || globHead) {
    if (names && names.lit) {
      const mt = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(head)
      // a literal that is blank, or that the line unsets (B10), names no program: it does not resolve the head
      if (mt && names.lit.has(mt[1]) && !names.rt.has(UNSET_MARK + mt[1]) && !names.lit.get(mt[1]).some((v) => BLANK_LITERAL.test(v))) return false
    }
    if (hiddenAfter(k + 1)) {
      if (globHead) hiddenGlobHeadSeen = true
      return true
    }
    // R1-1: a glob head that is no pure hit also takes the wrapper reading below (`./run-*.sh 1 $V $W`)
    if (!globHead) return false
  }
  if (toks.length - k < 3) return false
  if (head.startsWith('#') || head.startsWith('-') || VARARGS_DATA_PROGS.has(hb) || PYTHON3_NAME.test(hb) || NODEISH.test(hb)) return false
  let j = k + 1
  while (j < toks.length && toks[j].startsWith('-') && toks[j].length > 1) j++
  if (j < toks.length && !VARARGS_PURE_N.test(toks[j]) && !/[?*[{$`]/.test(toks[j])) {
    j++ // one literal operand (`taskset 1`, `chroot /srv`, `op run --`, `strace -o log`) and its options
    while (j < toks.length && toks[j].startsWith('-') && toks[j].length > 1) j++
  }
  if (j >= toks.length || !(VARARGS_PURE_N.test(toks[j]) || varargsHiddenGlob(toks[j]))) return false
  const hit = hiddenAfter(j + 1)
  if (hit && globHead) hiddenGlobHeadSeen = true
  return hit
}


// card 1334a061 (M6): a sender behind a program the head walk does not know as a wrapper (`arch -arm64 sendmail x@y`,
// `taskset 1 msmtp x@y`, `strace -f swaks --to x`, `op run -- mail -s s x@y`) was no send, the twin of the gog rule of
// M5: a sendmail / msmtp / swaks word at any later position of a head is a send, and a mail / mailx / s-nail word when
// the words after it read as a send by mailProgSends. Not when the head program is a known data or lookup program
// (VARARGS_DATA_PROGS, the PYTHON / NODEISH patterns, which, man, brew ...): `which sendmail`, `man swaks`, `grep mail`
// stay reads. Linear: the mailProgSends answer for every start is one right-to-left pass.
const SENDER_LOOKUP_PROGS = new Set('which man brew type whereis apropos info tldr port apt apt-get dnf yum pip pip3 npm hash command in eval parallel'.split(' '))

// card 6a527354 (M4b): a -c / --command string behind a program that is not a shell is shell text when the program runs
// it through a shell (`su x -c "..."`, `sg staff -c '...'`, `runuser -l x -c '...'`), and an unknown program's -c string
// is read the same way (fail-closed, like M9). Not for a shell (its own reading), emulate, python / node (their -c is
// code, judged by codeStringSends) and the known data and lookup programs (`git -c k=v`, `grep -c x f`, `wc -c`).
// A -c that takes a number, a file or a pattern there only reads a word that is no send. Mirrors _wrapper_c_strings in
// hooks/outgoing-copy-gate.py. The strings are deduplicated, so a long run of the same -c string is judged once.
const ASCII_LETTERS = /^[A-Za-z]*$/
const C_USER_WRAPPERS = new Set(['su', 'sg', 'runuser', 'ksu'])
// BE-1a9d7c32 nit: more programs whose -c is a count or a process / command-name filter, see _C_DATA_PROGS
const C_DATA_PROGS = new Set('pgrep pkill lsof zgrep zegrep zfgrep ggrep ugrep ack ag'.split(' '))
const AT_STDIN_FILE = /^(?:-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)$/
// BE-1a9d7c32 (linear, no regex backtracking on `-ccc...c1`): the -c reading of one word, see _c_opt
function cOpt(t) {
  if (t.length < 2 || t[0] !== '-' || t[1] === '-') return [false, null]
  const j = t.indexOf('c', 1)
  if (j < 0 || !ASCII_LETTERS.test(t.slice(1, j))) return [false, null]
  return [ASCII_LETTERS.test(t.slice(1)), j + 1 < t.length ? t.slice(j + 1) : null]
}
// --command / --session-command and their unambiguous getopt_long abbreviations, see _long_c_opt
function longCOpt(t) {
  if (!t.startsWith('--') || t.length < 3) return [false, null]
  const e = t.indexOf('=')
  const name = e < 0 ? t.slice(2) : t.slice(2, e)
  if (!name || !('command'.startsWith(name) || (name.length >= 2 && 'session-command'.startsWith(name)))) return [false, null]
  return [true, e < 0 ? null : t.slice(e + 1)]
}
// card 4637a9ac (M4d N2): a user-switching runner (`su x`, `ksu`, `runuser -u x --`) hands its stdin to the shell it starts, so
// `su x <<< 'STR'`, `echo 'STR' | su x`, `echo 'STR' | sudo su` and `runuser -u x -- sh <<< 'STR'` run STR like a shell reading it.
// userRunnerHead returns the head that takes the stdin as its program: a shell for su / ksu / a bare runuser, the program
// after `--` for runuser, each with the redirections of the runner (its here-string / here-doc). null when the runner has a
// -c string (that string is judged with the stdin inherited, headIsSendInheriting: `su x -c 'at now' <<< STR`). sg is left
// out: `sg staff 'cmd'` takes its command as a plain word. Mirrors _user_runner_head.
const USER_RUNNERS = new Set(['su', 'ksu', 'runuser'])
const STDIN_RUNNER = /^(?:at|batch|su|ksu|runuser)$/
const HEREDOC_RUNNER_PREFIX = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'exec', 'command', 'nice', 'setsid', 'stdbuf', 'timeout'])
// card 99a5dd62 (R1): reserved words that open a command; stepped over only at the start of the segment (`{ at now <<EOF`)
const HEREDOC_RUNNER_LEAD = new Set(['{', '!', 'if', 'then', 'elif', 'else', 'do', 'while', 'until'])
function pickTok(toks, idxs, head = []) {
  const r = [...head, ...idxs.map((k) => toks[k])]
  if (toks.q) r.q = Array(head.length).concat(idxs.map((k) => toks.q[k]))
  if (toks.r) r.r = Array(head.length).concat(idxs.map((k) => toks.r[k]))
  if (toks.e) r.e = Array(head.length).concat(idxs.map((k) => toks.e[k]))
  return r
}
function userRunnerHead(prog, rest) {
  if (!USER_RUNNERS.has(prog)) return null
  const wi = wordIndex(rest)
  const wset = new Set(wi)
  let stop = rest.length
  let tail = false
  if (prog === 'runuser') {
    for (const k of wi) {
      if (rest[k] === '--') { stop = k; tail = true; break }
    }
  }
  for (const k of wi) {
    if (k >= stop) break
    const [nxt, glued] = cOpt(rest[k])
    if (nxt || glued || longCOpt(rest[k])[0]) return null
  }
  const redirs = []
  for (let k = 0; k < stop; k++) if (!wset.has(k)) redirs.push(k)
  if (tail && stop + 1 < rest.length && USER_RUNNERS.has(basename(rest[stop + 1]))) {
    // card 6a527354 (M4 R1): a runner nested after `--` is read as one plain shell with every redirection of the chain,
    // in one pass (unwrapping level by level was quadratic). Fail-closed: the stdin is then always shell text. Twin: py.
    const all = []
    for (let k = 0; k < rest.length; k++) if (!wset.has(k)) all.push(k)
    return pickTok(rest, all, ['sh'])
  }
  if (tail && stop + 1 < rest.length) {
    const tl = []
    for (let k = stop + 1; k < rest.length; k++) tl.push(k)
    return pickTok(rest, [...tl, ...redirs])
  }
  return pickTok(rest, redirs, ['sh'])
}
// True when prog (at / batch / su / ksu / runuser, with the words rest) reads shell text from stdin: the body of its here-doc
// is then a shell program. Mirrors _runner_stdin_shell.
function runnerStdinShell(prog, rest) {
  const p = prog.toLowerCase()
  if (AT_PROG.test(p)) return atReadsStdin(rest)
  const ih = userRunnerHead(p, rest)
  return ih !== null && WRAPPER_SHELL.test(basename(ih[0])) && readsProgramFromStdin(ih)
}
// The runner a here-doc opener line starts at COMMAND position, see _heredoc_runner_words. Linear.
function heredocRunnerWords(head) {
  const parts = head.split(/[;&|(]/)
  return runnerFromWords(parts[parts.length - 1].split(/\s+/).filter(Boolean).map((w) => w.replace(/["'\\]/g, '')))
}
// card 99a5dd62 (R3): the words of the last command of a head read escape- and quote-aware: a backslash keeps the next
// character in the word (`A=a\;#x` and `A=a\ x` are one word each), a backslash-newline is dropped, quotes are removed, an
// unquoted `#` at a word start ends the line, an unquoted unescaped `; & | ( NL` starts a new command. Judged IN ADDITION to
// heredocRunnerWords, whose reading stays as it is. Linear. Mirrors _heredoc_runner_words_esc.
function heredocRunnerWordsEsc(head) {
  let words = []
  let w = null
  let q = ''
  for (let i = 0; i < head.length; i++) {
    const c = head[i]
    if (q === "'") { if (c === "'") q = ''; else w += c; continue }
    if (c === '\\') {
      if (head[i + 1] !== '\n') w = (w ?? '') + (head[i + 1] ?? '')
      i++
      continue
    }
    if (q === '"') { if (c === '"') q = ''; else w += c; continue }
    if (c === "'" || c === '"') { q = c; w = w ?? ''; continue }
    if (c === '#' && w === null) break
    if (c === ';' || c === '&' || c === '|' || c === '(' || c === '\n') { words = []; w = null; continue }
    if (c === ' ' || c === '\t') { if (w !== null) words.push(w); w = null; continue }
    w = (w ?? '') + c
  }
  if (w !== null) words.push(w)
  return runnerFromWords(words)
}
// The runner of a command given as words: reserved words at the start, then env assignments, precommand words and options
// (with the value after an option) stepped over. Shared by both runner-word readings.
function runnerFromWords(words) {
  let prevOpt = false
  let lead = true
  for (let k = 0; k < words.length; k++) {
    const w = words[k]
    if (lead && HEREDOC_RUNNER_LEAD.has(w)) continue
    lead = false
    const b = basename(w)
    if (STDIN_RUNNER.test(b)) return [b, words.slice(k + 1)]
    if (w.startsWith('-') && w.length > 1) prevOpt = true
    else if (prevOpt || /^[0-9]+$/.test(w) || ENV_ASSIGN.test(w) || HEREDOC_RUNNER_PREFIX.has(b)) prevOpt = false
    else return null
  }
  return null
}
// card 99a5dd62 (R2): the text after the last OPENING backtick of a head (an odd count of unescaped backticks outside single
// quotes) is a command of its own: `echo `at now <<EOF`. A closing backtick does not cut (`echo `x` at` stays one command).
// null when the count is even. Judged in addition to the head. Linear. Mirrors _open_tick_tail.
function openTickTail(head) {
  let at = -1
  let odd = false
  let q = ''
  for (let i = 0; i < head.length; i++) {
    const c = head[i]
    if (q === "'") { if (c === "'") q = ''; continue }
    if (c === '\\') i++
    else if (c === '"') q = q ? '' : '"'
    else if (c === "'" && !q) q = "'"
    else if (c === '`') { odd = !odd; if (odd) at = i }
  }
  return odd ? head.slice(at + 1) : null
}
// card 99a5dd62 (BE-A 4a): the head with the reserved words that open its last command cut off (`! sudo -s <<EOF`,
// `then doas -s`): one more head, so every head reading (shell, `sudo -s`, interpreter, runner) sees the command itself.
// null when the last segment does not start with one. Mirrors _lead_tail.
const LEAD_WORDS = /^(?:[ \t]*(?:\{|!|if|then|elif|else|do|while|until)(?=[ \t]))+/
function leadTail(head) {
  const cut = Math.max(head.lastIndexOf(';'), head.lastIndexOf('&'), head.lastIndexOf('|'), head.lastIndexOf('('))
  const seg = head.slice(cut + 1)
  const mm = LEAD_WORDS.exec(seg)
  return mm ? seg.slice(mm[0].length) : null
}
// card 83c66886: leadTail with the cut at the last command boundary the escape- and quote-aware reading sees
// (`! A="a;b" sudo -s`: a quoted or escaped `;` is no boundary). Judged in addition to leadTail. Linear. Mirrors _lead_tail_esc.
function leadTailEsc(head) {
  let start = 0
  let q = ''
  for (let i = 0; i < head.length; i++) {
    const c = head[i]
    if (q === "'") { if (c === "'") q = ''; continue }
    if (c === '\\') { i++; continue }
    if (q === '"') { if (c === '"') q = ''; continue }
    if (c === "'" || c === '"') q = c
    else if (c === ';' || c === '&' || c === '|' || c === '(' || c === '\n') start = i + 1
  }
  const seg = head.slice(start)
  const mm = LEAD_WORDS.exec(seg)
  return mm ? seg.slice(mm[0].length) : null
}
// card 99a5dd62 (R3b): the line that starts at `at`, carried over its backslash-newlines (they stay in the text). Linear.
// Mirrors _joined_line.
function joinedLine(cmd, at) {
  let end = cmd.indexOf('\n', at)
  while (end >= 0) {
    let k = end
    while (k > at && cmd[k - 1] === '\\') k--
    if ((end - k) % 2 === 0) break
    end = cmd.indexOf('\n', end + 1)
  }
  return cmd.slice(at, end < 0 ? cmd.length : end)
}
function runnerBodySends(m, body, prog, words, depth, names) {
  if (!runnerStdinShell(prog, words)) return false
  return heredocBodyUnsure(m, body, names) || depth >= 3 || bodySends(body, depth, names, false)
}
// card 4637a9ac (M4d N2): tmux starts the shell command of new-session / new-window / split-window in a shell: the words after
// the options are that command (`tmux new -d 'STR'`), joined by a space; value options are stepped over. Mirrors _tmux_command_strings.
// card 6d637454 (N1, F3b): the table is built from the tmux 3.6a man page (2026-12-06; the older set-window-option /
// show-window-options aliases are not in it). A command word is an exact name, an exact alias, or an UNAMBIGUOUS prefix of a
// name. That tmux accepts such a prefix is NOT verified (the man page does not say it); it is read as a command anyway --
// fail-closed: if tmux refused the short form, nothing would run. Each shell-taking command lists its value options
// (synopsis; new / new-window / split-window keep the older, wider set, read both by getopt and by the old last-letter rule,
// so no earlier deny turns into an allow) and how its
// shell text is read: tail = the words after the options joined by a space, run = tail, or a tmux command with -C,
// if = the first word (not with -F) is the shell text and the 2nd / 3rd are tmux commands. A tmux command inside a tmux
// command (if-shell's branches, run-shell -C) is read ONE level deep; deeper stays RESIDUAL, as do send-keys, detach-client -E,
// bind-key / set-hook / confirm-before / command-prompt / display-menu and #() formats. Mirrors _tmux_command_strings.
const TMUX_NAMES = new Set(('attach-session bind-key break-pane capture-pane choose-buffer choose-client choose-tree clear-history ' +
  'clear-prompt-history clock-mode command-prompt confirm-before copy-mode customize-mode delete-buffer detach-client display-menu ' +
  'display-message display-panes display-popup find-window has-session if-shell join-pane kill-pane kill-server kill-session ' +
  'kill-window last-pane last-window link-window list-buffers list-clients list-commands list-keys list-panes list-sessions ' +
  'list-windows load-buffer lock-client lock-server lock-session move-pane move-window new-session new-window next-layout ' +
  'next-window paste-buffer pipe-pane previous-layout previous-window refresh-client rename-session rename-window resize-pane ' +
  'resize-window respawn-pane respawn-window rotate-window run-shell save-buffer select-layout select-pane select-window ' +
  'send-keys send-prefix server-access set-buffer set-environment set-hook set-option show-buffer ' +
  'show-environment show-hooks show-messages show-options show-prompt-history source-file split-window ' +
  'start-server suspend-client swap-pane swap-window switch-client unbind-key unlink-window wait-for').split(' '))
const TMUX_ALIASES = new Map(('attach=attach-session bind=bind-key breakp=break-pane capturep=capture-pane clearhist=clear-history ' +
  'clearphist=clear-prompt-history confirm=confirm-before deleteb=delete-buffer detach=detach-client display=display-message ' +
  'displayp=display-panes findw=find-window has=has-session if=if-shell joinp=join-pane killp=kill-pane killw=kill-window ' +
  'last=last-window lastp=last-pane linkw=link-window loadb=load-buffer lock=lock-server lockc=lock-client locks=lock-session ' +
  'ls=list-sessions lsb=list-buffers lsc=list-clients lscm=list-commands lsk=list-keys lsp=list-panes lsw=list-windows ' +
  'menu=display-menu movep=move-pane movew=move-window new=new-session neww=new-window next=next-window nextl=next-layout ' +
  'pasteb=paste-buffer pipep=pipe-pane popup=display-popup prev=previous-window prevl=previous-layout refresh=refresh-client ' +
  'rename=rename-session renamew=rename-window resizep=resize-pane resizew=resize-window respawnp=respawn-pane ' +
  'respawnw=respawn-window rotatew=rotate-window run=run-shell saveb=save-buffer selectl=select-layout selectp=select-pane ' +
  'selectw=select-window send=send-keys set=set-option setb=set-buffer setenv=set-environment ' +
  'show=show-options showb=show-buffer showenv=show-environment showmsgs=show-messages showphist=show-prompt-history ' +
  'source=source-file split-pane=split-window splitp=split-window splitw=split-window start=start-server suspendc=suspend-client swapp=swap-pane ' +
  'swapw=swap-window switchc=switch-client unbind=unbind-key unlinkw=unlink-window wait=wait-for').split(' ').map((p) => p.split('=')))
const TMUX_SHELL_CMDS = new Map([
  ['new-session', ['cenFstxylp', 'tail']], ['new-window', ['cenFstxylp', 'tail']], ['split-window', ['cenFstxylp', 'tail']],
  ['respawn-pane', ['cet', 'tail']], ['respawn-window', ['cet', 'tail']], ['run-shell', ['cdt', 'run']],
  ['if-shell', ['t', 'if']], ['pipe-pane', ['t', 'tail']], ['display-popup', ['bcdehsStTwxy', 'tail']],
])
function tmuxResolve(w) {
  if (TMUX_ALIASES.has(w)) return TMUX_ALIASES.get(w)
  if (TMUX_NAMES.has(w)) return w
  if (!/^[a-z][a-z-]*$/.test(w)) return null
  let hit = null
  for (const name of TMUX_NAMES) {
    if (!name.startsWith(w)) continue
    if (hit) return null // ambiguous prefix: tmux refuses it
    hit = name
  }
  return hit
}
// A tmux command string (an if-shell branch, run-shell -C): words as tmux reads them (quotes, backslash), commands split at an
// unquoted `;` or newline; one linear pass, an unclosed quote runs to the end.
function tmuxSplitCommands(s) {
  const cmds = []
  let cur = []
  let w = ''
  let has = false
  let q = ''
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (q) {
      if (c === q) q = ''
      else if (c === '\\' && q === '"' && i + 1 < s.length) w += s[++i]
      else w += c
      continue
    }
    if (c === "'" || c === '"') { q = c; has = true; continue }
    if (c === '\\' && i + 1 < s.length) { w += s[++i]; has = true; continue }
    if (c === ';' || ' \t\n\r\f\v'.includes(c)) {
      if (has) { cur.push(w); w = ''; has = false }
      if ((c === ';' || c === '\n') && cur.length) { cmds.push(cur); cur = [] } // an unquoted newline ends a command like `;` (tmux man page)
      continue
    }
    w += c
    has = true
  }
  if (has) cur.push(w)
  if (cur.length) cmds.push(cur)
  return cmds
}
// The shell texts of ONE tmux command (words[0] is the command word); `nested` = it came out of another tmux command's text.
function tmuxShellOf(words, nested) {
  const spec = TMUX_SHELL_CMDS.get(tmuxResolve(words[0]))
  if (!spec) return []
  const [valueFlags, kind] = spec
  const n = words.length
  let seen = ''
  let i = 1
  while (i < n) {
    const w = words[i]
    if (w === '--') { i++; break }
    if (!(w.startsWith('-') && w.length > 1)) break
    i++
    if (!/^-[A-Za-z]+$/.test(w)) continue
    // getopt: the first value letter takes the rest of the word, or the next word when it ends the word
    for (let k = 1; k < w.length; k++) {
      seen += w[k]
      if (valueFlags.includes(w[k])) { if (k === w.length - 1) i++; break }
    }
  }
  const tail = words.slice(i)
  if (!tail.length) return []
  const nest = (s) => (nested ? [] : tmuxSplitCommands(s).flatMap((c) => tmuxShellOf(c, true)))
  if (kind === 'tail') {
    // the old walk (a cluster takes the next word when its LAST letter is a value option) is read too: a deny of the base stays a deny
    const oldWalk = valueFlags === 'cenFstxylp' // only new / new-window / split-window had the old walk
    let li = oldWalk ? 1 : i
    while (oldWalk && li < n) {
      const w = words[li]
      if (w === '--') { li++; break }
      if (!(w.startsWith('-') && w.length > 1)) break
      li += /^-[A-Za-z]+$/.test(w) && valueFlags.includes(w[w.length - 1]) ? 2 : 1
    }
    return li !== i && li < n ? [tail.join(' '), words.slice(li).join(' ')] : [tail.join(' ')]
  }
  if (kind === 'run') return seen.includes('C') ? nest(tail.join(' ')) : [tail.join(' ')]
  return [...(seen.includes('F') ? [] : [tail[0]]), ...tail.slice(1, 3).flatMap(nest)] // if-shell
}
function tmuxCommandStrings(prog, rest) {
  if (prog !== 'tmux') return []
  const words = wordIndex(rest).map((k) => rest[k])
  const out = []
  let i = 0
  const n = words.length
  let cSeen = false
  while (i < n && words[i].startsWith('-') && words[i].length > 1) {
    if (words[i] === '-c' && i + 1 < n && !cSeen) { // tmux -c STR: the default shell runs STR; the old reading (-c a flag) stays too
      cSeen = true
      out.push(words[i + 1])
      if (!words[i + 1].startsWith('-')) out.push(...tmuxShellOf(words.slice(i + 1), false))
    }
    i += ['-c', '-f', '-L', '-S', '-T'].includes(words[i]) ? 2 : 1
  }
  // a second tmux command after `\;` stays RESIDUAL: the two segmenters cut that word differently (the twin splits the line there)
  if (i < n) out.push(...tmuxShellOf(words.slice(i), false))
  // card 6d637454 (FIX1, B2): the same walk by getopt (2c:CDdf:hlL:NqS:T:uUvV): a grouped flag word (`-vf FILE`, `-2c STR`) takes its value
  // from the rest of the word or the next word; the value of -c is shell text. The old reading above stays (union, nothing turns into an allow).
  let g = 0
  while (g < n && words[g].startsWith('-') && words[g].length > 1) {
    const w = words[g++]
    if (w === '--') break
    for (let k = 1; k < w.length; k++) {
      if (!'cfLST'.includes(w[k])) continue
      let val = null
      if (k < w.length - 1) val = w.slice(k + 1)
      else if (g < n) val = words[g++]
      if (w[k] === 'c' && val !== null) out.push(val)
      break
    }
  }
  if (g !== i && g < n) out.push(...tmuxShellOf(words.slice(g), false))
  return out
}

function wrapperCStrings(prog, rest) {
  if (WRAPPER_SHELL.test(prog) || prog === 'emulate' || VARARGS_DATA_PROGS.has(prog) || SENDER_LOOKUP_PROGS.has(prog) ||
      C_DATA_PROGS.has(prog) || PYTHON3_NAME.test(prog) || NODEISH.test(prog) || /[$`]/.test(prog)) return [] // a hidden program word (`$PY -c "$T"`) stays the MAILGATEVARARGS1020 documented limit: the HEAD1 rule (varargsHiddenHead) reads `$PY $V`, never a -c string
  // BE-1a9d7c32: su / sg / runuser take a user or group name (`su git -c`, `su $USER -c`), no later word stops the walk
  // there; runuser's program only comes after `--`. Mirrors _wrapper_c_strings.
  let userw = C_USER_WRAPPERS.has(prog)
  const out = new Set()
  let ops = 0
  let i = 0
  while (i < rest.length) {
    const t = rest[i]
    const [nxt, glued] = cOpt(t)
    const [lopt, lval] = longCOpt(t)
    if (nxt || glued || (lopt && lval === null)) {
      if (glued) out.add(glued)
      if (nxt || lopt) {
        const v = afterRedirs(rest, i + 1)
        if (v < rest.length && rest[v]) out.add(rest[v])
        i = Math.max(v, i) + 1
        continue
      }
      i++
      continue
    }
    if (lopt) {
      if (lval) out.add(lval)
      i++
      continue
    }
    if (t === '--') { userw = false; i++; continue }
    const rw = redirWidth(rest, i)
    if (rw) { i += rw; continue }
    if (prog === 'sg' && !t.startsWith('-') && ++ops === 2) out.add(t) // BE-1a9d7c32: `sg staff 'cmd'`
    const b = basename(t)
    // a later program word owns the -c after it: an interpreter, a data program or a hidden word
    // (`sandbox-exec -p P $PY -c "$T"`, `arch -arm64 grep -c 'x' f`); a shell's -c is shell text (`runuser -- sh -c`)
    if (!userw && (/[$`]/.test(t) || PYTHON3_NAME.test(b) || NODEISH.test(b) || (VARARGS_DATA_PROGS.has(b) && !WRAPPER_SHELL.test(b)))) break
    i++
  }
  return [...out]
}

// card 6a527354 (M4b): at / batch run the shell text they read on stdin (`at now <<< "..."`), unless -f names a file or
// the form lists, removes or prints jobs (-l, -r, -d, -c) or the version (-V).
const AT_PROG = /^(?:at|batch)$/
function atReadsStdin(rest) {
  // BE-1a9d7c32: only the real words are options (a here-string body `<<< '-d; ...'` is none); -f with the stdin device
  // (`-f /dev/stdin`, `-f -`) still reads stdin. Mirrors _at_reads_stdin.
  const words = wordIndex(rest).map((k) => rest[k])
  for (let i = 0; i < words.length;) {
    const t = words[i]
    if (t.startsWith('-') && !t.startsWith('--') && t.length > 1) {
      const f = t.indexOf('f', 1)
      if (f > 0 && ASCII_LETTERS.test(t.slice(1, f))) {
        const val = f + 1 < t.length ? t.slice(f + 1) : (i + 1 < words.length ? words[i + 1] : '')
        if (!AT_STDIN_FILE.test(val)) return false
        i += f + 1 < t.length ? 1 : 2
        continue
      }
      if (/[lrdcV]/.test(t.slice(1))) return false
    }
    i++
  }
  return true
}
function senderAnyPositionSends(toks, stdin = false) {
  const n = toks.length
  if (n < 2) return false
  const hb = basename(toks[0])
  // card c811d144 (M6b): the exec forms `npm exec [--] <sender>` and `npx [--yes] [--] <sender>` fix where the sender
  // stands (other npm / npx lines stay out: `npm install sendmail --save`); a hidden head (`$W`, `"$W"`, `${WRAP}`) is
  // a wrapper like any other
  // M6c: every later word of npx / npm exec / npm x / bun x is scanned (their value options make one fixed position
  // unsafe: `npx -p x sendmail`, `npm exec --yes sendmail`); the first word after the runner's options is the program
  // position, where a sender is a send by itself, as at position 0
  let start = 1
  let progAt = new Set()
  const hl = hb.toLowerCase()
  const [rstart, rprogs] = runnerProgs(toks)
  if (rstart !== null) {
    // M6c3 (BE-cf1c230e): scan from the earliest possible start; every start adds its program positions
    // M7b1: one pass for all starts, and pnpm's run fallback
    start = rstart
    progAt = rprogs
  } else if (toks[0].startsWith('-') || toks[0].startsWith('#') || /[<>\\\x00-\x1f]/.test(toks[0]) || VARARGS_DATA_PROGS.has(hb) || SENDER_LOOKUP_PROGS.has(hb) ||
      PYTHON3_NAME.test(hb) || NODEISH.test(hb) || senderNoRunLine(toks, hl)) return false
  const skip = senderSkipWords(toks, hl)
  let mp = null
  let scan = null
  for (let g = start; g < n; g++) {
    if (skip.has(g)) continue
    const b = basename(toks[g])
    if (SENDER_PROG.test(b)) {
      if (progAt.has(g)) return true
      // send evidence right after it: an address, an option (-t, --to ...) or a stdin redirection (prose `sendmail kapu` is none)
      const nx = g + 1 < n ? toks[g + 1] : ''
      if (nx.includes('@') || nx.startsWith('-') || /^[0-9]*</.test(nx)) return true
      // M6b: the same read past the redirections (`2>/dev/null t@x`, `>/dev/null -t`), a hidden next word
      // (`$TO`, `"$TO"`), or a stdin redirection anywhere after it (`sendmail gyuri < m.txt`)
      if (scan === null) scan = senderScan(toks, stdin)
      const j = scan[0][g + 1]
      const w = j < n ? toks[j] : ''
      if (w.includes('@') || w.startsWith('-') || GOG_HIDDEN_PATH_WORD.test(w) || scan[1][g + 1]) return true
      continue
    }
    if (!MAIL_PROG.test(b)) continue
    if (mp === null) {
      if (scan === null) scan = senderScan(toks, stdin)
      mp = new Array(n + 2).fill(false)
      for (let i = n - 1; i >= 0; i--) {
        const t = toks[i]
        const w = scan[2][i]
        if (t.includes('@')) mp[i] = true
        else if (w) mp[i] = mp[Math.min(i + w, n)] // M6b: a redirection (and its target) is no word of mail's own
        else if (t === '-f' || t === '-u') mp[i] = mp[Math.min(i + 2, n)]
        else if (t.startsWith('-')) mp[i] = MAIL_SEND_OPT.test(t) || mp[i + 1]
        else if (GOG_HIDDEN_PATH_WORD.test(t)) mp[i] = true // M6b: a hidden recipient (`mail "$TO"`)
        // a plain word is a recipient only with a body on stdin after it (`mail gyuri < b.txt`); prose `mail kapu` has none
        else mp[i] = scan[1][i + 1]
      }
    }
    if (mp[g + 1]) return true
  }
  return false
}

// card c811d144 (M6b): [NR, STDIN] for senderAnyPositionSends, both linear. NR[i] is the first index >= i that is no
// redirection (a bare operator, and a bare `>&`, skips its target); STDIN[i] is true when a real stdin redirection (`<`, `0<`, `<<`,
// `<<<`, `<>`; a digit-prefixed one counts too, as in the next-word test) stands at i or later. Mirrors _sender_scan.
function senderScan(toks, stdin = false) {
  const n = toks.length
  const nr = Array.from({ length: n + 2 }, (_, i) => i)
  const sti = new Array(n + 2).fill(false)
  sti[n] = sti[n + 1] = stdin // M6c: a pipe or an inherited stdin feeds every word (`cat m | arch sendmail gyuri`)
  const rw = new Array(n + 2).fill(0)
  for (let x = n - 1; x >= 0; x--) {
    let w = redirWidth(toks, x)
    if (w === 1 && x + 1 < n && /^[0-9]*[<>]&$/.test(toks[x])) w = 2 // a spaced dup target: `>& log`, `2>& 1` (redirWidth reads `&` as a glued target)
    rw[x] = w
    nr[x] = w ? nr[x + w] : x
    sti[x] = (w > 0 && /^[0-9]*</.test(toks[x])) || sti[Math.min(x + (w || 1), n)]
  }
  return [nr, sti, rw]
}

// card c811d144 (M6c): words that never run the sender word after them. Exact shapes only; any other form keeps the M6b
// reading (fail-closed). rg is no data program here (`rg --pre CMD` runs CMD). Mirrors outgoing-copy-gate.py.
const SENDER_NO_RUN_DATA = new Set('grep egrep fgrep zgrep ggrep cat head tail wc'.split(' ')) // not ugrep: --filter / --pager / --view run a command
const FD_NONLITERAL = /[$`'"\\;()<>&|]/ // BE-1e568e15: a word the shell may turn into fd's `;` ("$S", ${S}, `...`)
const RUNNER_VALUE_OPTS = new Set('-p --package -w --workspace -c --call'.split(' '))
const RUNNER_FLAG_OPTS = new Set('-y --yes --no -q --quiet -s --silent --ws --workspaces --include-workspace-root'.split(' '))
const NPM_VALUE_OPTS = new Set('-w --workspace --prefix --registry --cache --userconfig --globalconfig --loglevel'.split(' '))
const NPM_LOGLEVEL_FLAGS = new Set('-q --quiet -s --silent'.split(' ')) // loglevel shorthands: no Boolean value after them
const RUNNER_NPX_LIKE = new Set(['npx', 'pnpx', 'bunx']) // M7a: pnpx is pnpm dlx, bunx is bun x
const RUNNER_SUBS = new Map([['npm', ['exec', 'x', 'exe']], ['pnpm', ['exec', 'dlx']], ['yarn', ['exec', 'dlx']]]) // M7b1: npm 11 deref: exe is exec's abbreviation
const RUNNER_HEADS = new Set([...RUNNER_NPX_LIKE, ...RUNNER_SUBS.keys(), 'bun'])
const PNPM_RECURSIVE = new Set(['recursive', 'multi', 'm']) // M7b1: pnpm 10.34.9 RECURSIVE_CMDS
const PNPM_VALUE_OPTS = new Set(['--filter']) // M7b1: the one value option the command-word walk trusts ([String])
const PNPM_CMDS = new Set(['add', 'approve-builds', 'audit', 'bin', 'c', 'cache', 'cat-file', 'cat-index', 'ci', 'clean-install', 'completion', 'config', 'create', 'dedupe', 'deploy', 'dislink', 'dlx', 'doctor', 'env', 'exec', 'fetch', 'find-hash', 'get', 'i', 'ic', 'ignored-builds', 'import', 'init', 'install', 'install-clean', 'install-test', 'it', 'la', 'licenses', 'link', 'list', 'll', 'ln', 'ls', 'm', 'multi', 'outdated', 'pack', 'patch', 'patch-commit', 'patch-remove', 'prune', 'publish', 'rb', 'rebuild', 'recursive', 'remove', 'restart', 'rm', 'root', 'run', 'run-script', 'self-update', 'server', 'set', 'setup', 'store', 'un', 'uni', 'uninstall', 'unlink', 'up', 'update', 'upgrade', 'why']) // M7b1: pnpm 10.34.9 commandNames
const SENDER_PLAIN_WRAPPERS = new Set('arch nice nohup time caffeinate'.split(' '))
const SENDER_STATUS_PROGS = new Set(['systemctl', 'journalctl'])
const DOCKER_EXEC_NOVALUE = new Set('-i -t -it -ti -d --interactive --tty --detach --privileged'.split(' '))
const SENDER_PLAIN_WORD = /^[A-Za-z0-9_./-]+$/

// M6c: the indexes a runner's program words may start at, ascending: after `npx`, after `bun x`, and for npm after
// each `exec` / `x` word that may be its subcommand; [] for any other head. M6c3 (BE-cf1c230e): a word right behind
// an unknown npm option may be its value OR the subcommand: both readings count and the walk goes on
// (`npm --scope y -s exec`, `npm --scope x exec`). Linear. Mirrors _runner_exec_starts.
function runnerExecStarts(toks) {
  const hl = basename(toks[0]).toLowerCase()
  if (RUNNER_NPX_LIKE.has(hl)) return [1]
  if (hl === 'bun') return toks.length > 1 && toks[1] === 'x' ? [2] : []
  const subs = RUNNER_SUBS.get(hl)
  if (subs === undefined) return []
  const npm = hl === 'npm'
  const n = toks.length
  const out = []
  let i = 1
  let maybeValue = false
  while (i < n) {
    const t = toks[i]
    if (t.startsWith('-')) {
      if (npm && NPM_VALUE_OPTS.has(t)) { i += 2; maybeValue = false; continue }
      // M6c4 (BE-53d36a7f): nopt reads `--yes true` / `-y false` as a Boolean option with its value
      if (npm && RUNNER_FLAG_OPTS.has(t) && !NPM_LOGLEVEL_FLAGS.has(t) && i + 1 < n && (toks[i + 1] === 'true' || toks[i + 1] === 'false')) { i += 2; maybeValue = false; continue }
      // M7a: pnpm / yarn (`exec`, `dlx`) have option sets of their own (pnpm -w is a flag): any option of theirs may take a value
      maybeValue = (!npm || !RUNNER_FLAG_OPTS.has(t)) && !(t.startsWith('--') && t.includes('='))
      i += 1
      continue
    }
    if (subs.includes(t)) out.push(i + 1)
    // M7b1: `pnpm recursive|multi|m exec`, `yarn workspace W exec`, `yarn workspaces foreach ... exec` (yarn: a tip, not checked
    // against an installed yarn) reach their exec; as a possible option value the word is stepped over too
    if (hl === 'pnpm' && PNPM_RECURSIVE.has(t)) { i += 1; maybeValue = false; continue }
    // BE-e5ac4b2e: `workspace` may itself be an option value (`yarn --cwd workspace exec ...`): the next word is then read as
    // a possible value (W) AND as a possible subcommand, so both readings keep their starts
    if (hl === 'yarn' && t === 'workspace') { i += 1; maybeValue = true; continue }
    if (hl === 'yarn' && t === 'workspaces' && i + 1 < n && toks[i + 1] === 'foreach') { i += 2; maybeValue = false; continue }
    if (!maybeValue) break
    maybeValue = false
    i += 1
  }
  return out
}

// M6c: the program positions of a runner, as a Set: the first word that is no runner option; behind an unknown
// option (it may take a value) the first TWO such words (BE-1e568e15: `npx --prefix /x sendmail gyuri`).
// M7b1: a word right after an option that may take a value may BE that value, so the walk goes on to the next word that
// can be no value (`npx --scope y --tag z sendmail gyuri`). One forward pass over (index, state) for all starts together,
// so many starts stay linear. Mirrors _runner_prog_set.
function runnerProgSet(toks, starts) {
  const n = toks.length
  const npm = basename(toks[0]).toLowerCase() === 'npm'
  const reach = new Uint16Array(n + 1)
  for (const s of starts) if (s <= n) reach[s] |= 1
  const out = new Set()
  for (let i = 0; i < n; i++) {
    const m = reach[i]
    if (!m) continue
    const t = toks[i]
    const w = redirWidth(toks, i)
    for (let st = 0; st < 8; st++) {
      if (!((m >> st) & 1)) continue
      const maybe = st & 1
      const has = st & 2
      const unc = st & 4
      let nx
      let ns
      if (w) { nx = i + w; ns = st }
      else if (npm && RUNNER_FLAG_OPTS.has(t) && !NPM_LOGLEVEL_FLAGS.has(t) && i + 1 < n && (toks[i + 1] === 'true' || toks[i + 1] === 'false')) { nx = i + 2; ns = has | unc } // M7a (BE-db9d98b9): nopt's Boolean value; npm only
      else if (!has && t === '--') { if (i + 1 < n) out.add(i + 1); continue }
      else if (!has && RUNNER_VALUE_OPTS.has(t)) { nx = i + 2; ns = unc }
      else if (t.startsWith('-')) {
        const mb = RUNNER_FLAG_OPTS.has(t) || (t.startsWith('--') && t.includes('=')) || t.startsWith('-c=') ? 0 : 1
        nx = i + 1
        ns = has | unc | mb | (mb && !has ? 4 : 0)
      } else {
        out.add(i)
        if (!(maybe || (unc && !has))) continue
        nx = i + 1
        ns = 2 | unc
      }
      if (nx <= n) reach[nx] |= 1 << ns
    }
  }
  return out
}

// M7b1: pnpm runs an unknown command word through exec (run's fallback, pnpm 10.34.9): its program is the first non-dash
// word after pnpm (the word after a leading `--`). The command word is read as nopt reads it (--filter takes a value, any
// other option is Boolean with an optional literal true / false, `recursive|multi|m` stepped over); when it is no pnpm
// command, it and the first non-dash word are program positions (fail-closed). Linear. Mirrors _pnpm_fallback_progs.
function pnpmFallbackProgs(toks) {
  if (!toks.length || basename(toks[0]).toLowerCase() !== 'pnpm') return new Set()
  const n = toks.length
  let first = null
  for (let i = 1; i < n;) {
    const w = redirWidth(toks, i)
    if (w) { i += w; continue }
    if (toks[i] === '--') { first = i + 1 < n ? i + 1 : null; break }
    if (!toks[i].startsWith('-')) { first = i; break }
    i += 1
  }
  let c = null
  let rec = false
  for (let i = 1; i < n;) {
    const t = toks[i]
    const w = redirWidth(toks, i)
    if (w) i += w
    else if (t === '--') { c = i + 1 < n ? i + 1 : null; break }
    else if (t.startsWith('-') && t.length > 1) i += PNPM_VALUE_OPTS.has(t) || (!t.includes('=') && i + 1 < n && (toks[i + 1] === 'true' || toks[i + 1] === 'false')) ? 2 : 1
    else if (!rec && PNPM_RECURSIVE.has(t)) { rec = true; i += 1 }
    else { c = i; break }
  }
  if (c === null || PNPM_CMDS.has(String(toks[c]))) return new Set()
  return new Set([first, c].filter((k) => k !== null))
}

// M7b1: [scan start, program positions] of a runner head (exec starts and pnpm's run fallback); [null, empty] otherwise.
function runnerProgs(toks) {
  const rxs = runnerExecStarts(toks)
  const fb = pnpmFallbackProgs(toks)
  if (!rxs.length && !fb.size) return [null, new Set()]
  const start = Math.min(rxs.length ? rxs[0] : 1, fb.size ? Math.min(...fb) : toks.length)
  const progs = rxs.length ? runnerProgSet(toks, rxs) : new Set()
  for (const k of fb) progs.add(k)
  return [start, progs]
}

function runnerTailHead(t) {
  const b = basename(t)
  return WRAPPERS.has(b) || LAUNCHERS.has(b) || WRAPPER_SHELL.test(b) || RUNNER_HEADS.has(b.toLowerCase())
}

// M7b1: a wrapper, launcher, shell or runner word at a runner's program position runs the words after it
// (`npx -y nice sendmail gyuri`): that tail is judged as a segment at position 0; the first three such positions and the
// last one, at the depth bound fail-closed. Mirrors _runner_tail_sends.
function runnerTailSends(h, depth, names, prev, structural) {
  const [, progs] = runnerProgs(h)
  const wp = [...progs].sort((a, b) => a - b).filter((q) => q < h.length && runnerTailHead(h[q]))
  for (const q of [...wp.slice(0, 3), ...wp.slice(3).slice(-1)]) {
    if (depth >= 3 || segmentIsSend(sliceTok(h, q), depth + 1, names, prev, structural)) return true
  }
  return false
}

// M7a (BE-db9d98b9): for `docker|podman exec ...`, the sub-heads that start at one of the first three runner words after
// the container position, when that runner form runs a program (`npx`, `npm exec`, `pnpm dlx`). Bounded, so linear.
// Mirrors _container_runner_heads.

// M7b2 (items 8, 9): docker 29.1.5 / compose v5.0.1 help text (podman, podman-compose: a tip, not installed here).
const DK_GLOBAL = [new Set(['--config', '-c', '--context', '-H', '--host', '-l', '--log-level', '--tlscacert', '--tlscert',
  '--tlskey', '--connection', '--url', '--identity']), new Set(['-D', '--debug', '--tls', '--tlsverify', '-v', '--version', '-r', '--remote']), 'cHl', 'Dvr']
const DK_EXEC = [new Set(['--detach-keys', '-e', '--env', '--env-file', '-u', '--user', '-w', '--workdir', '--preserve-fds', '--preserve-fd']),
  new Set(['-d', '--detach', '-i', '--interactive', '--privileged', '-t', '--tty', '-l', '--latest']), 'euw', 'ditl']
const DC_GLOBAL = [new Set(['--ansi', '--env-file', '-f', '--file', '--parallel', '--profile', '--progress', '--project-directory', '-p',
  '--project-name', '-H', '--host', '-c', '--context', '--workdir']), new Set(['--all-resources', '--compatibility', '--dry-run', '--verbose', '--no-ansi',
  '--tls', '--tlsverify', '-D', '--debug']), 'fpHc', 'D']
const DC_EXEC = [new Set(['-e', '--env', '--index', '-u', '--user', '-w', '--workdir']),
  new Set(['-d', '--detach', '--dry-run', '-T', '--no-tty', '--no-TTY', '--privileged', '-i', '--interactive', '-t', '--tty']), 'euw', 'dTit']

// How far an option word moves the walk: [1] no value or attached, [2] a value word follows, [1, 2] unknown. Twin: _opt_steps.
function optSteps(t, [vals, novals, sv, sn]) {
  if (t.startsWith('--')) {
    if (t.includes('=')) return [1]
    return vals.has(t) ? [2] : novals.has(t) ? [1] : [1, 2]
  }
  for (let k = 0; k < t.length - 1; k++) {
    const ch = t[k + 1]
    if (sv.includes(ch)) return k + 2 < t.length ? [1] : [2]
    if (!sn.includes(ch)) return [1, 2]
  }
  return [1]
}

// M7b2 (items 8, 9): where the COMMAND of docker / podman [container] exec, docker compose exec, docker-compose /
// podman-compose exec may start; one forward pass over (index, state), an unknown option keeps both readings. Linear.
// Twin: _container_cmd_starts.
function containerCmdStarts(h) {
  const n = h.length
  if (n < 3) return []
  const b = basename(h[0]).toLowerCase()
  let first
  if (b === 'docker' || b === 'podman') first = 1
  else if (b === 'docker-compose' || b === 'podman-compose') first = 4
  else return []
  const latest = b === 'podman' && h.some((t) => t === '-l' || t === '--latest')
  const specs = { 1: DK_GLOBAL, 4: DC_GLOBAL, 8: DK_EXEC, 16: DC_EXEC }
  const reach = new Uint8Array(n + 2)
  reach[1] = first
  const out = new Set()
  for (let i = 1; i < n; i++) {
    const r = reach[i]
    if (!r) continue
    const t = h[i]
    for (const s of [1, 2, 4, 8, 16]) {
      if (!(r & s)) continue
      if (t.startsWith('-') && t.length > 1 && s !== 2) {
        for (const a of (t !== '--' ? optSteps(t, specs[s]) : [1])) reach[i + a] |= s
      } else if (s === 1) {
        reach[i + 1] |= (b === 'docker' || t !== 'compose') ? ({ exec: 8, container: 2, compose: 4 }[t] ?? 0) : 0
      } else if (s === 2) {
        reach[i + 1] |= t === 'exec' ? 8 : 0
      } else if (s === 4) {
        reach[i + 1] |= t === 'exec' ? 16 : 0
      } else {
        if (i + 1 < n) out.add(i + 1)
        if (latest) out.add(i)
      }
    }
  }
  return [...out].sort((x, y) => x - y)
}

// M7b2: the container COMMAND (first three possible starts and the last) judged as a segment at position 0; a shell or
// interpreter there reads the segment's stdin only when the segment hands it one. Twin: _container_tail_sends.
function containerTailSends(h, toks, depth, names, prev, structural) {
  const cs = containerCmdStarts(h)
  if (!cs.length) return false
  const nostdin = prev === null && !structural && !containerStdinSeen(toks)
  for (const c of [...cs.slice(0, 3), ...cs.slice(3).slice(-1)]) {
    if (depth >= 3 || segmentIsSend(sliceTok(h, c), depth + 1, names, prev, structural, nostdin)) return true
  }
  return false
}

function containerRunnerHeads(h) {
  if (h.length < 4 || !['docker', 'podman'].includes(basename(h[0]).toLowerCase()) || h[1] !== 'exec') return []
  const out = []
  let seen = 0
  for (let k = 3; k < h.length; k++) {
    if (RUNNER_HEADS.has(basename(h[k]).toLowerCase())) {
      seen += 1
      if (runnerExecStarts(h.slice(k)).length) out.push(h.slice(k))
      if (seen === 3) break
    }
  }
  return out
}

// M6c: for `docker|podman exec ...`, the sub-heads that start at one of the first three shell words after the
// container position (an option value may stand before the real one). Bounded, so linear. Mirrors _container_shell_heads.
function containerShellHeads(h) {
  if (h.length < 4 || !['docker', 'podman'].includes(basename(h[0]).toLowerCase()) || h[1] !== 'exec') return []
  const out = []
  let shells = 0
  let interps = 0
  for (let k = 3; k < h.length; k++) {
    const b = basename(h[k])
    // M6c3 (BE-cf1c230e): the interpreters readsProgramFromStdin knows at position 0 too (python3, node)
    // M6c4 (BE-53d36a7f): with their own cap, so `env -u node -u node -u node sh` still reaches the shell
    if (WRAPPER_SHELL.test(b)) {
      if (shells < 3) { out.push(h.slice(k)); shells += 1 }
    } else if (PYTHON.test(b) || ['node', 'nodejs'].includes(b.toLowerCase())) {
      if (interps < 3) { out.push(h.slice(k)); interps += 1 }
    }
    if (shells === 3 && interps === 3) break
  }
  return out
}

const STDIN_DEVICE = /\/dev\/stdin|\/dev\/fd\/[0-9]|\/proc\/(?:self|thread-self|[0-9]+)\/fd\/[0-9]/

// M6c3 (BE-cf1c230e): the segment hands a container shell a stdin that is no plain file, read as position 0 reads it:
// a here-string, a process substitution, a stdin dup (`<&3`, `0<&3`, `<&0`), a stdin device. `< script.sh` and no
// redirection at all stay out. Mirrors _container_stdin_seen.
function containerStdinSeen(toks) {
  const n = toks.length
  for (let i = 0; i < n; i++) {
    const t = toks[i]
    if (t.includes('<(') || t.includes('<<<') || STDIN_DEVICE.test(t) || /^0?<&/.test(t)) return true
    if (/^[0-9]*<$/.test(t) && (i + 1 === n || toks[i + 1] === '<' || toks[i + 1] === '$__SUBST__')) return true
  }
  return false
}

// M6c: `systemctl status sendmail $X`, `docker compose logs -f mail $SVC`, `arch grep mail *.log` run no sender. Mirrors _sender_no_run_line.
function senderNoRunLine(toks, hl) {
  const t1 = toks.length > 1 ? toks[1] : ''
  if (SENDER_STATUS_PROGS.has(hl)) return true
  if ((hl === 'docker' || hl === 'podman') && (t1 === 'logs' || (t1 === 'compose' && toks.length > 2 && toks[2] === 'logs'))) return true
  if (hl === 'docker-compose' && t1 === 'logs') return true
  return SENDER_PLAIN_WRAPPERS.has(hl) && SENDER_PLAIN_WORD.test(t1) && SENDER_NO_RUN_DATA.has(basename(t1))
}

// M6c: the container of `docker|podman exec` behind only no-value flags, and the words of `fd -x grep ...` up to the next `;`. Linear. Mirrors _sender_skip_words.
function senderSkipWords(toks, hl) {
  const n = toks.length
  const out = new Set()
  if ((hl === 'docker' || hl === 'podman') && n > 2 && toks[1] === 'exec') {
    let i = 2
    while (i < n && DOCKER_EXEC_NOVALUE.has(toks[i])) i++
    if (i < n && !toks[i].startsWith('-')) out.add(i)
  } else if (hl === 'fd' || hl === 'fdfind') {
    let i = 1
    while (i < n - 1) {
      if (['-x', '--exec', '-X', '--exec-batch'].includes(toks[i]) && SENDER_PLAIN_WORD.test(toks[i + 1]) && SENDER_NO_RUN_DATA.has(basename(toks[i + 1]))) {
        let j = i + 2
        while (j < n && toks[j] !== ';' && toks[j] !== '\\;' && !FD_NONLITERAL.test(toks[j])) { out.add(j); j++ }
        i = j
      } else i++
    }
  }
  return out
}

// M6c: the `-c STR` / `-cSTR` / `--call STR` / `--call=STR` of npx and of npm exec / x: npm runs STR in sh. Mirrors _runner_call_strings.
function runnerCallStrings(prog, rest) {
  const toks = [prog, ...rest]
  const starts = runnerExecStarts(toks)
  const fb = pnpmFallbackProgs(toks)
  if (!starts.length && !fb.size) return []
  const out = []
  if (basename(prog).toLowerCase() === 'yarn') {
    // M7a: yarn exec runs its command word as shell text (berry's portable shell)
    for (const q of [...runnerProgSet(toks, starts.filter((s) => toks[s - 1] === 'exec'))].sort((a, b) => a - b)) out.push(toks[q])
  }
  if (basename(prog).toLowerCase() === 'pnpm') {
    // M7b1: pnpm's shell mode stands BEFORE exec (`pnpm -c exec '...'`); exec hands the command and its arguments joined by
    // spaces to a shell. First three positions and the last.
    const lim = Math.min(starts.length ? starts[0] : toks.length, fb.size ? Math.min(...fb) : toks.length)
    if (toks.slice(1, lim).some((t) => t === '-c' || t === '--shell-mode' || String(t).startsWith('--shell-mode='))) {
      const ps = [...(starts.length ? runnerProgSet(toks, starts) : new Set()), ...fb]
      const sorted = [...new Set(ps)].sort((a, b) => a - b)
      for (const q of [...sorted.slice(0, 3), ...sorted.slice(3).slice(-1)]) out.push(toks.slice(q).join(' '))
    }
  }
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i]
    if (t === '-c' || t === '--call' || t === '--shell-mode') { // M7a: pnpm exec / dlx --shell-mode runs the command in a shell
      const v = afterRedirs(rest, i + 1)
      if (v < rest.length) out.push(rest[v])
    } else if (t.startsWith('--call=')) out.push(t.slice(7))
    else if (t.startsWith('-c') && t.length > 2 && !t.startsWith('--')) out.push(t[2] === '=' ? t.slice(3) : t.slice(2)) // nopt reads `-c=STR` as -c STR
  }
  return [...new Set(out)]
}

// card 09e84166: a word of nothing but expansions (`$e`, `"${e}"`, `$a$b`, `$(x)`, an empty quoted word) may be no word
// at all, and the shell then runs what stands behind it (`$e curl ...`). Such words at a head are dropped and the rest is one
// more reading: it can only add a deny. A name the line assigns a non-blank literal stays (runtimeWordSends judges it).
// Every `$e nohup $e nohup ...` turn is one call, so past MAX_EMPTY_DROPS turns the segment is a send (fail-closed).
// Mirrors _may_be_no_word in hooks/outgoing-copy-gate.py. One pass, brackets are counted: linear.
const MAX_EMPTY_DROPS = 4 // a turn may be read twice (the redirections-moved reading): 2^4 calls at most
function mayBeNoWord(w) {
  let i = 0
  while (i < w.length) {
    if (w[i] === '`') {
      const end = w.indexOf('`', i + 1)
      if (end < 0) return false
      i = end + 1
      continue
    }
    if (w[i] !== '$') return false
    const c = w[i + 1]
    if (c === '{' || (c === '(' && w[i + 2] !== '(')) { // `$((...))` is a number, never empty
      const close = c === '{' ? '}' : ')'
      let level = 0
      for (i += 1; i < w.length; i++) {
        if (w[i] === c) level++
        else if (w[i] === close && --level === 0) break
      }
      if (level) return false
      i++
    } else if (c !== undefined && /[0-9@*]/.test(c)) i += 2
    else if (c !== undefined && /[A-Za-z_]/.test(c)) for (i += 2; i < w.length && /\w/.test(w[i]); i++);
    else return false
  }
  return true
}

// How many words at the start of the head h may be no word at all.
function emptyRun(h, names) {
  let n = 0
  for (; n < h.length && mayBeNoWord(h[n]); n++) {
    const mt = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(h[n])
    if (mt && names && names.lit && names.lit.has(mt[1]) && !names.rt.has(UNSET_MARK + mt[1]) && !names.lit.get(mt[1]).some((v) => BLANK_LITERAL.test(v))) break
  }
  return n
}

function segmentIsSend(toksIn, depth, names = null, prev = null, structural = false, nostdin = false, drops = 0) {
  const cont = toksIn.cont === true // CCDA9C57 (N4b, S): a continuation is no command start: R1/R2 skip it
  if (toksIn.some((t) => t.includes('\0'))) return true // the NUL marker kept by nulSegments: eval / source / . read the text themselves
  const stdin = prev !== null || toksIn.some((t) => t.includes('<<<')) // a pipe into this segment, or a here-string in it
  const hasStdin = stdin || structural || stdinInherited || toksIn.some((t, i) => plainTok(toksIn, i) && STDIN_ANY_REDIRECT.test(t))
  if (xargsCommandFromStdin(toksIn)) return true // HIGH-2
  if (!cont && varargsHiddenSends(toksIn)) return true // card 71750834 (M9)
  if (!cont && varargsHiddenHead(wordIndex(toksIn).map((i) => toksIn[i]), names)) return true // card 71750834 (HEAD1): the raw segment
  // s5a-r2: a segment whose first word starts with `#` is a comment line (`#!/usr/bin/env bash` in a here-doc body):
  // the env wrapper must not turn its `bash` into a stdin-reading head
  const comment = toksIn.length > 0 && plainTok(toksIn, 0) && toksIn[0].startsWith('#')
  const heads0 = commandHeads(foldSubstValues(toksIn))
  // card 71750834 (HEAD1): every head the walk finds, read as written (before the 687fe463 B1 alias)
  for (const h0 of heads0) if (h0 && h0.length && !cont && varargsHiddenHead(wordIndex(h0).map((i) => h0[i]), names)) return true
  // 42d8f042 (N2): a shell variable as the head (`$BASH -c STR`, `$0 <<< STR`) reads as `bash`; card 687fe463 (BE B1): AND as
  // itself, so the variable resolution (`SHELL=sendmail; $SHELL x@y < f`) still sees the original head
  for (const h of bashAliasHeads(heads0)) {
    if (headIsSendInheriting(h, depth, names, hasStdin)) return true
    if (hasStdin && h && h.length && senderAnyPositionSends(h, true)) return true // card c811d144 (M6c): a pipe-fed later sender
    // M6c (BE-1e568e15): the shell of `docker|podman exec ... sh` reads the segment's stdin as its program
    // (`docker exec -i c sh <<< STR`, `< <(...)`), judged as the same shell at position 0 would be
    const csubs = h && h.length && !cont ? containerShellHeads(h) : []
    for (const sub of csubs) {
      if ((!comment && containerStdinSeen(toksIn) && readsProgramFromStdin(sub) && stdinIsOpaque(sub, prev, structural, names)) || (stdin && stdinSends(sub, prev, depth, names))) return true
    }
    // M7a (BE-db9d98b9): a runner inside the container (`docker exec -i c npx sendmail gyuri`) and a shell's -c string
    // behind wrapper words there (`docker exec c env -u node sh -c '...'`) are read as at position 0
    for (const sub of csubs) {
      if (WRAPPER_SHELL.test(basename(sub[0])) && shellCommandStrings(sliceTok(sub, 1)).some((cs) => depth >= 3 || isSendInvocation(cs, depth + 1, names))) return true
    }
    for (const sub of (h && h.length && !cont ? containerRunnerHeads(h) : [])) {
      if (senderAnyPositionSends(sub, hasStdin) || runnerCallStrings(sub[0], sliceTok(sub, 1)).some((cs) => depth >= 3 || isSendInvocation(cs, depth + 1, names)) ||
          runnerTailSends(sub, depth, names, prev, structural)) return true
    }
    // M7b1: a wrapper / launcher / shell / runner at a runner's program position (`npx -y nice sendmail gyuri`)
    if (h && h.length && !cont && runnerTailSends(h, depth, names, prev, structural)) return true
    // M7b2 (items 8, 9): the exact container command, read as at position 0
    if (h && h.length && !cont && containerTailSends(h, toksIn, depth, names, prev, structural)) return true
    if (h && h.length && CURLISH.test(basename(h[0])) && xargsCurlSends(h, toksIn, prev, depth, names)) return true
    if (h && h.length && !comment && !nostdin && readsProgramFromStdin(h) && stdinIsOpaque(h, prev, structural, names)) return true // HIGH-2
    if (stdin && h && h.length && stdinSends(h, prev, depth, names)) return true
    if (h && h.length && !cont && (runtimeWordSends(h, depth, names, prev, structural) || opaqueVarHead(h, names, prev, structural))) return true
    const n = h ? emptyRun(h, names) : 0 // card 09e84166
    // a sender or `mail` right behind them stays with senderAnyPositionSends, which reads it behind a hidden head
    // (`$W sendmail kapu` is prose)
    if (n && n < h.length && !SENDER_PROG.test(basename(h[n])) && !MAIL_PROG.test(basename(h[n]))) {
      if (drops >= MAX_EMPTY_DROPS) return true
      const rest = sliceTok(h, n)
      for (const a of ['cont', 'piped', 'grp']) if (toksIn[a] !== undefined) rest[a] = toksIn[a]
      if (segmentIsSend(rest, depth, names, prev, structural, nostdin, drops + 1)) return true
    }
  }
  if (stdin && !cont && !comment) {
    // 42d8f042 (N1): the consumer of a pipe behind a wrapper the head walk does not step over (`| arch -arm64 bash`),
    // a shell variable (`| $BASH`) or `sudo -s` / `su`: its stdin is judged like a shell's or an interpreter's.
    // N2: the same consumer with a here-string (`sudo -s <<< STR`), read up to the first redirection, judged as the
    // same shell at position 0 would be (the opaque stdin too)
    const words = []
    for (let i = 0; i < toksIn.length; i++) {
      if (plainTok(toksIn, i) && CONSUMER_REDIR.test(toksIn[i])) break
      words.push(String(toksIn[i]))
    }
    const ck = consumerWalk(words)
    if (ck) {
      const alias = sliceTok(toksIn, ck[1], undefined, [ck[0]])
      if (prev === null && !nostdin && readsProgramFromStdin(alias) && stdinIsOpaque(alias, prev, structural, names)) return true
      if (stdinSends(alias, prev, depth, names)) return true
    }
  }
  // 9593e4c5 (T4): `<<< STR python3`, `0<<< STR python3 -W x`: the head walk steps over the leading redirections, so the
  // head has no here-string. One more reading with those redirections moved behind the words. The moved list has no
  // leading redirection, so the second call cannot recurse again.
  const front = []
  const redirs = []
  let k = 0
  while (k < toksIn.length) {
    const w = markedWidth(toksIn, k)
    if (w) for (const end = k + w; k < end;) redirs.push(k++)
    else if (ENV_ASSIGN.test(toksIn[k]) || CMD_POSITION_KEYWORDS.has(toksIn[k])) front.push(k++)
    else break
  }
  if (!redirs.length || k >= toksIn.length) return false
  const moved = pickTok(toksIn, [...front, ...Array.from({ length: toksIn.length - k }, (_, i) => k + i), ...redirs])
  for (const a of ['cont', 'piped', 'grp']) if (toksIn[a] !== undefined) moved[a] = toksIn[a]
  return segmentIsSend(moved, depth, names, prev, structural, nostdin, drops)
}

// Literal values are seen in the ORDER of the line (the shell expands `$s a@b.hu; s=sendmail` before
// the assignment: a near miss, pinned by an older golden row), unless the line can run a segment again
// or later than its place: a loop, a function body, a trap. There every literal is visible everywhere.
// The runtime-valued names (T) are always whole-line. Mirrors _segments_send / _REEXEC.
const REEXEC = /(?:^|[ \t\n\r\f\v;&|(){}])(?:for|while|until|select|function|trap)(?![A-Za-z0-9_])|\)[ \t\n\r\f\v]*\{/

function segmentsSend(segments, depth, names = null, base = null) {
  const prevOf = (k) => (k && segments[k].piped ? segments[k - 1] : null)
  // HIGH-2: a segment whose stdin the list cannot name: behind a closed group `( ... ) | bash`, or the body of a `>(...)`
  // (the segment before it ends in the lone `>` the mask leaves: `tee >(bash)`)
  const structOf = (k) => segments[k].grp === true || (k > 0 && !segments[k].piped && segments[k - 1].length > 0 && segments[k - 1][segments[k - 1].length - 1] === '>')
  if (base === null) return segments.some((toks, k) => segmentIsSend(toks, depth, names, prevOf(k), structOf(k)))
  const view = { lit: new Map([...base.lit].map(([k, v]) => [k, [...v]])), rt: names.rt }
  for (let k = 0; k < segments.length; k++) {
    const toks = segments[k]
    collectNames([toks], { lit: view.lit, rt: new Set() }) // this segment's own assignments count (`s=x $s y`), runtime ones are already in names
    if (segmentIsSend(toks, depth, view, prevOf(k), structOf(k))) return true
  }
  return false
}

const SHELL_VALUE_FLAGS = new Set(['--command', '--rcfile', '--init-file', '--init-command'])

// The command strings a shell is given -- see _shell_command_strings in outgoing-copy-gate.py.
function shellCommandStrings(rest) {
  const out = new Set()
  // GLUEDREDIR1108: a value is the next word that is no redirection (`-c>x 'STR'`), see afterRedirs
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] !== '-c') continue
    const v = afterRedirs(rest, i + 1)
    if (rest[v]) out.add(rest[v])
  }
  let cSeen = false
  let i = 0
  while (i < rest.length) {
    const t = rest[i]
    if (redirWidth(rest, i)) { i += redirWidth(rest, i); continue }
    if (t === '--') { i++; break }
    // the value index only for a word that takes a value (not per word: a long run of redirections stays linear)
    const v = SHELL_VALUE_FLAGS.has(t) || t.endsWith('o') || t.endsWith('O') ? afterRedirs(rest, i + 1) : i + 1
    if (t === '--command' && v < rest.length) { out.add(rest[v]); break }
    if (t.startsWith('--command=')) { out.add(t.slice(10)); break }
    if (t.startsWith('--')) { i = ['--rcfile', '--init-file', '--init-command'].includes(t) ? v + 1 : i + 1; continue }
    if (t.length > 1 && (t[0] === '-' || t[0] === '+')) {
      if (t[0] === '-' && t.slice(1).includes('c')) {
        cSeen = true
        // card 4637a9ac (M4d N2): a quote glued to the option (`bash -c'STR'`, `sh -lc'STR'`) reaches here as `-cSTR`: the text
        // after the first c is a command string too (an all-letter cluster adds a harmless word)
        const glued = cOpt(t)[1]
        if (glued) out.add(glued)
      }
      i = t.endsWith('o') || t.endsWith('O') ? v + 1 : i + 1
      continue
    }
    break
  }
  i = afterRedirs(rest, i)
  if (cSeen && i < rest.length && rest[i]) out.add(rest[i])
  return [...out]
}

// CURLRCDEFAULT1116 (card c1a86f44): curl reads a DEFAULT config file when its first option is not -q / --disable
// ($CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc, $HOME/.curlrc, else the passwd home; man curl, -K). Its options
// (url, request, data, upload-file, mail-rcpt ...) apply on top of the command line, so `curl -s http://127.0.0.1:9/`
// can still send. The rc is read here and its options are classified like command-line options (prepended, so the
// command line wins). The governing variables are collected from the command TEXT (every CURL_HOME= /
// XDG_CONFIG_HOME= / HOME= anywhere in the line, any nesting) next to the hook's own environment, and every
// candidate file is read (a superset of what curl reads: never weaker). A variable assigned from something
// unresolvable ($X, $(...), a glob), a relative one under an unknowable `cd`, an rc that cannot be read or is too
// large, one with a `config` / -K line, or a line this reader does not understand: a send (fail-closed).
// Mirrors _curlrc_tokens in hooks/outgoing-copy-gate.py.
const CURLRC_VARS = ['CURL_HOME', 'XDG_CONFIG_HOME', 'HOME']
const CURLRC_ASSIGN = /(?<![A-Za-z0-9_])(CURL_HOME|XDG_CONFIG_HOME|HOME)=("[^"]*"|'[^']*'|[^\s;&|()<>]*)/g
const CURLRC_CD = /(?:^|[;&|(\n])[ \t]*cd(?:[ \t]+(?:-[PLe@][ \t]+)*(?:--[ \t]+)?("[^"]*"|'[^']*'|[^\s;&|)]+))?(?=[\s;&|)]|$)/g
const CURLRC_UNRESOLVED = /[$`*?[{\\"']/
const CURLRC_LINE = /^(-{0,2}[A-Za-z0-9][A-Za-z0-9-]*|-#)(?:[ \t]*[=:][ \t]*|[ \t]+|$)(.*)$/ // -#: BE-B4
const CURLRC_READ_LIMIT = 64 * 1024
let curlrcCtx = null // { assigned: {var: [values]}, cds: [words] } of the line under judgement; a nested line inherits it

function curlrcUnquote(raw) {
  return raw.length >= 2 && raw[0] === raw[raw.length - 1] && (raw[0] === '"' || raw[0] === "'") ? raw.slice(1, -1) : raw
}

function curlrcCollect(cmd, prev) {
  const assigned = {}
  for (const k of CURLRC_VARS) assigned[k] = prev ? [...prev.assigned[k]] : []
  const cds = prev ? [...prev.cds] : []
  for (const m of cmd.matchAll(CURLRC_ASSIGN)) assigned[m[1]].push(curlrcUnquote(m[2]))
  for (const m of cmd.matchAll(CURLRC_CD)) cds.push(m[1] === undefined ? null : curlrcUnquote(m[1]))
  return { assigned, cds }
}

// { bases, bad }: where a relative directory may point -- cwd, and every literal `cd` target (cumulative)
function curlrcBases(cwd, cds) {
  let cur = cwd
  const bases = cwd ? [cwd] : []
  let bad = false
  for (const d of cds) {
    const tilde = d !== null && (d === '~' || d.startsWith('~/'))
    if (!d || d === '-' || (d.startsWith('~') && !tilde) || CURLRC_UNRESOLVED.test(d)) { bad = true; cur = null; continue }
    let next
    if (tilde) next = join(homedir(), d.slice(1))
    else if (isAbsolute(d)) next = d
    else if (cur !== null) next = join(cur, d)
    else { bad = true; cur = null; continue }
    bases.push(next)
    if (cwd && !tilde && !isAbsolute(d)) bases.push(join(cwd, d))
    cur = next
  }
  return { bases: [...new Set(bases.map((b) => normalize(b)))], bad }
}

// The rc files curl may read (a superset), or null when a governing variable cannot be resolved.
function curlrcPaths(ctx) {
  let cwd = null
  try { cwd = process.cwd() } catch { /* cwd gone */ }
  const { bases, bad } = curlrcBases(cwd, ctx.cds)
  const paths = []
  for (const v of CURLRC_VARS) {
    const dirs = []
    for (const x of ctx.assigned[v].filter((y) => y)) {
      if (CURLRC_UNRESOLVED.test(x) || (x.startsWith('~') && !(x === '~' || x.startsWith('~/')))) return null
      dirs.push(x.startsWith('~') ? join(homedir(), x.slice(1)) : x)
    }
    if (process.env[v]) dirs.push(process.env[v])
    if (v === 'HOME' && !dirs.length) {
      try { dirs.push(userInfo().homedir) } catch { /* no passwd entry */ }
    }
    for (const d of new Set(dirs)) {
      let roots
      if (isAbsolute(d)) roots = [d]
      else if (bad || !bases.length) return null
      else roots = bases.map((b) => join(b, d))
      for (const r of roots) {
        if (v === 'CURL_HOME') paths.push(join(r, '.curlrc'))
        else if (v === 'XDG_CONFIG_HOME') paths.push(join(r, 'curlrc'))
        else paths.push(join(r, '.curlrc'), join(r, '.config', 'curlrc'))
      }
    }
  }
  return [...new Set(paths)]
}

// The rc text as command-line style tokens (`url = X` -> --url X), or null when it cannot be read as options.
function curlrcParse(text) {
  const out = []
  for (const line of text.split(/\r\n|\r|\n/)) {
    const s = line.replace(/^[ \t]+|[ \t]+$/g, '')
    if (!s || s[0] === '#') continue
    const m = CURLRC_LINE.exec(s)
    if (!m) return null
    let name = m[1]
    let val = m[2].replace(/^[ \t]+|[ \t]+$/g, '')
    if (val[0] === '"') {
      let buf = ''
      let i = 1
      while (i < val.length && val[i] !== '"') {
        if (val[i] === '\\' && i + 1 < val.length) {
          buf += { t: '\t', n: '\n', r: '\r', v: '\v' }[val[i + 1]] ?? val[i + 1]
          i += 2
        } else {
          buf += val[i]
          i++
        }
      }
      val = buf
    } else {
      val = /^[^ \t]*/.exec(val)[0]
    }
    if (!name.startsWith('-')) name = (name.length === 1 ? '-' : '--') + name
    // CURLRCEXPLICIT1116 r2 (BE-B2/B4): the same config-option predicate as on the command line (-K, a cluster
    // holding K such as -sK, --config and its unique prefixes, any case: conf = x, CONFIG = x): an rc that
    // includes another config file is not followed here, it is a send (fail-closed), for the default rc too
    if (curlcfgOption(name)[0]) return null
    out.push(name)
    if (val) out.push(val)
  }
  return out
}

const CURLRC_MISSING = Symbol('curlrc-missing') // curlrcRead: no such file (for a default rc also a directory)
// r3 (BE-B3): case-insensitive, because the macOS root volume is: /DEV/fd/3 opens the same fd as /dev/fd/3
const CURLRC_FD_ALIAS = /^\/(?:dev(?:\/|$)|proc\/[^/]+\/fd(?:\/|$))/i

// True when the path is (or resolves to) something under /dev/ or /proc/<n>/fd/ (CURLRCEXPLICIT1116 r2).
// Mirrors _curlrc_fd_alias in hooks/outgoing-copy-gate.py.
function curlrcFdAlias(p) {
  const forms = [normalize(resolve(p))]
  try {
    forms.push(realpathSync(p))
  } catch (e) {
    if (!(e && (e.code === 'ENOENT' || e.code === 'ENOTDIR'))) return true
  }
  return forms.some((f) => CURLRC_FD_ALIAS.test(f))
}

// The tokens of one rc file, CURLRC_MISSING when it is absent, or null (unreadable / unparsable: a send).
function curlrcRead(p, explicit = false) {
  // CURLRCEXPLICIT1116 r2 (BE-B3): a path under /dev/ or /proc/<n>/fd/ (also through a symlink) names one of the
  // gate's OWN file descriptors (/dev/stdin, /dev/fd/3), not the command's: a send, checked before and after the
  // symlinks are resolved.
  if (curlrcFdAlias(p)) return null
  let fd = null
  let raw
  try {
    // CURLRCDEFAULT1116 r2 (BE-B1): open non-blocking and read only a regular file. A FIFO (or a symlink to one,
    // a device such as /dev/zero) would block and hang the hook: anything but a regular file is a send
    // (fail-closed); a directory is skipped like a missing file (CURLRCEXPLICIT1116: unless the file was named
    // with -K / --config, then it is a send).
    fd = openSync(p, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd)
    if (st.isDirectory()) return explicit ? null : CURLRC_MISSING
    if (!st.isFile()) return null
    const buf = Buffer.alloc(CURLRC_READ_LIMIT + 1)
    let n = 0
    for (;;) {
      const got = readSync(fd, buf, n, CURLRC_READ_LIMIT + 1 - n, null)
      if (got <= 0) break
      n += got
      if (n > CURLRC_READ_LIMIT) break
    }
    raw = buf.subarray(0, n)
  } catch (e) {
    if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR' || e.code === 'EISDIR')) return CURLRC_MISSING
    return null
  } finally {
    if (fd !== null) {
      try { closeSync(fd) } catch { /* already closed */ }
    }
  }
  if (raw.length > CURLRC_READ_LIMIT) return null
  return curlrcParse(raw.toString('utf-8'))
}

// The options of curl's default rc file(s) as tokens ([] when none exists), or null (unresolved: a send).
function curlrcTokens() {
  const ctx = curlrcCtx ?? { assigned: { CURL_HOME: [], XDG_CONFIG_HOME: [], HOME: [] }, cds: [] }
  const paths = curlrcPaths(ctx)
  if (paths === null) return null
  const out = []
  for (const p of paths) {
    const toks = curlrcRead(p)
    if (toks === CURLRC_MISSING) continue
    if (toks === null) return null
    out.push(...toks)
  }
  return out
}

// CURLRCEXPLICIT1116 (card a284da49): (is a config option, glued path or null) for one curl argv token: -K,
// --config[=P] (also curl's unique long-option prefixes, any case), a short cluster holding K (a superset: a
// false hit only costs a false send). Mirrors _curlcfg_option in hooks/outgoing-copy-gate.py.
function curlcfgOption(t) {
  if (t === '-K') return [true, null]
  if (t.startsWith('--')) {
    const body = t.slice(2)
    const eq = body.indexOf('=')
    const name = eq < 0 ? body : body.slice(0, eq)
    if (name.length >= 4 && 'config'.startsWith(name.toLowerCase())) return [true, eq < 0 ? null : body.slice(eq + 1)]
    return [false, null]
  }
  if (t.startsWith('-') && t.length > 1 && t.slice(1).includes('K')) return [true, t.slice(t.indexOf('K') + 1) || null]
  return [false, null]
}

// The files an explicit -K path may name (a superset), or null when it cannot be pinned down (a send).
function curlcfgCandidates(path, ctx) {
  if (path === '-' || CURLRC_UNRESOLVED.test(path)) return null
  let cwd = null
  try { cwd = process.cwd() } catch { /* cwd gone */ }
  const { bases, bad } = curlrcBases(cwd, ctx.cds)
  let dirs
  let tail
  if (path === '~' || path.startsWith('~/')) {
    dirs = []
    for (const v of ctx.assigned.HOME) {
      if (!v || CURLRC_UNRESOLVED.test(v) || (v.startsWith('~') && !(v === '~' || v.startsWith('~/')))) return null
      dirs.push(v.startsWith('~') ? join(homedir(), v.slice(1)) : v)
    }
    if (process.env.HOME) dirs.push(process.env.HOME)
    if (!dirs.length) {
      try { dirs.push(userInfo().homedir) } catch { return null }
    }
    tail = path.slice(2)
  } else if (path.startsWith('~')) {
    return null // ~user (and ~+ / ~-): not resolved here
  } else if (isAbsolute(path)) {
    return [path]
  } else {
    dirs = ['']
    tail = path
  }
  const out = []
  for (const d of new Set(dirs)) {
    let roots
    if (d && isAbsolute(d)) roots = [d]
    else if (bad || !bases.length) return null
    else roots = bases.map((b) => join(b, d))
    for (const r of roots) out.push(join(r, tail))
  }
  return [...new Set(out)]
}

// `rest` with every explicit config option (-K P, --config P, --config=P, -KP, a cluster such as -sK P) and its
// path replaced IN PLACE by the file's tokens, or null (a send). Mirrors _curlcfg_expand.
// r2 (BE-B1): the superset match also hits a K inside an option VALUE (-H -K smtp://...), so the option and the
// word taken as its path are KEPT and the file's tokens come right after them: more tokens can only tighten.
function curlcfgExpand(rest) {
  const ctx = curlrcCtx ?? { assigned: { CURL_HOME: [], XDG_CONFIG_HOME: [], HOME: [] }, cds: [] }
  const out = []
  const n = rest.length
  let i = 0
  while (i < n) {
    const t = rest[i]
    let [isCfg, path] = curlcfgOption(String(t))
    i++
    out.push(t)
    if (!isCfg) continue
    if (path === null) {
      if (i >= n) return null // no path after the option
      out.push(rest[i])
      path = String(rest[i])
      i++
    }
    const cands = curlcfgCandidates(path, ctx)
    if (cands === null) return null
    let found = false
    for (const p of cands) {
      const toks = curlrcRead(p, true)
      if (toks === CURLRC_MISSING) continue
      if (toks === null) return null
      found = true
      out.push(...toks)
    }
    if (!found) return null // curl fails on a missing -K file; treated as a send by decision
  }
  return out
}

function headIsSend(toks, depth, names = null) {
  if (toks === null) return true // the depth bound was hit on a wrapper: audit it
  if (!toks.length) return false
  const prog = basename(toks[0])
  const rest = sliceTok(toks, 1) // sliceTok: the quoted-operator flag goes with the words (GLUEDREDIR1108)
  if (SENDER_PROG.test(prog)) return true
  if (MAIL_PROG.test(prog) && mailProgSends(rest)) return true
  if (muaHeadSends(prog, rest)) return true // KNOWNLIMITS1127
  // Revizor 5994 M2: `builtin` / `command` in front of a mail client are the same client
  let up = prog
  let ur = rest
  while ((up === 'builtin' || up === 'command') && ur.length) {
    while (ur.length && (ur[0] === '--' || ur[0] === '-p')) ur = ur.slice(1)
    if (!ur.length) break
    up = basename(ur[0])
    ur = ur.slice(1)
  }
  if (up !== prog && (muaHeadSends(up, ur) || (MAIL_PROG.test(up) && mailProgSends(ur)))) return true
  if (GOG_PROG.test(prog) && gogSends(rest)) return true // card f2d5627b (N1)
  if (gogAnyPositionSends(toks)) return true // card daaae666 (M5): a gog send at any later word of the head
  if (senderAnyPositionSends(toks)) return true // card 1334a061 (M6): sendmail / msmtp / swaks / mail at a later word
  // CURLRCDEFAULT1116 (card c1a86f44): curl's default rc file applies unless -q / --disable is the first option
  let crest = rest
  if (prog.toLowerCase() === 'curl') {
    let rc = []
    if (!(rest.length && (rest[0] === '-q' || rest[0] === '--disable'))) {
      rc = curlrcTokens()
      if (rc === null) return true
    }
    // CURLRCEXPLICIT1116 (card a284da49): an explicit -K / --config file is read the same way, in place; -q /
    // --disable never turns it off
    const ex = curlcfgExpand(rest)
    if (ex === null) return true
    crest = [...rc, ...ex]
  }
  // MAILGATEAPIB1027: curl speaks SMTP too (an smtp:// or smtps:// URL, --mail-rcpt, --mail-from)
  if (CURLISH.test(prog) && crest.some((t) => CURL_SMTP.test(t))) return true
  // (card 11f53410: option clusters with c, `--`, option values; at the string-depth bound a
  // command string is out of sight, so it counts as a send, like the head-depth bound)
  if (WRAPPER_SHELL.test(prog)) {
    for (const cs of shellCommandStrings(rest)) {
      if (depth >= 3 || isSendInvocation(cs, depth + 1, names)) return true
    }
  }
  // eval joins its words with spaces and runs the result as a command string
  if (prog === 'eval' && rest.length) {
    if (depth >= 3 || isSendInvocation(rest.join(' '), depth + 1, names)) return true
    // EVALXARGSMAIL1126: `eval -- STR` ends the options; the string is what follows
    if (rest[0] === '--' && rest.length > 1 && isSendInvocation(rest.slice(1).join(' '), depth + 1, names)) return true
    // KNOWNLIMITS1127 (card 276b9996, mirrors the python twin): an eval whose words hold an expansion runs text made
    // at run time; it is a send when the words also carry a send mark (quote / backslash / # characters taken out too)
    const ej = rest.join(' ')
    if ((ej.includes('$') || ej.includes('`')) && (sendMarkText(ej) || sendMarkText(ej.replace(ANSI_C_STRIP, '')))) return true
  }
  // MEDIUM-2: zsh's `emulate [-LR] SHELL -c STR` evaluates STR like eval does
  if (prog === 'emulate' && rest.length) {
    for (const cs of shellCommandStrings(rest)) {
      if (depth >= 3 || isSendInvocation(cs, depth + 1, names)) return true
    }
  }
  // card 6a527354 (M4b): the -c string of a non-shell wrapper (`su x -c "..."`) is a command string too
  for (const cs of [...wrapperCStrings(prog, rest), ...runnerCallStrings(prog, rest), ...tmuxCommandStrings(prog, rest)]) { // M6c: npx / npm exec -c STR; M4d N2: tmux new
    if (depth >= 3 || isSendInvocation(cs, depth + 1, names)) return true
  }
  if (PYTHON.test(prog) || NODEISH.test(prog)) {
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] !== '-c' && rest[i] !== '-e' && rest[i] !== '--eval') continue
      const v = afterRedirs(rest, i + 1)
      if (rest[v] && codeStringSends(rest[v], langOf(prog))) return true
    }
    // EMAILGATEOPT1207: the code string as the interpreter reads it (`-Ic CODE`, `--eval=CODE`, `-p CODE`, `-pe CODE`)
    if (PYTHON.test(prog)) {
      const code = pythonArgs(rest).code
      if (code && codeStringSends(code, 'py')) return true
    } else {
      let a = runtimeArgs(prog, rest)
      if (a.inner) a = { ...a, code: [...a.code, ...runtimeArgs(a.inner.prog, a.inner.rest, 1).code] }
      if (a.code.some((c) => codeStringSends(c, 'js'))) return true
    }
  }
  if (PKG_RUNNER.test(prog)) {
    const p = pkgRunnerArgs(prog, rest)
    if (p.inner) {
      const a = runtimeArgs(p.inner.prog, p.inner.rest, 1)
      const codes = [...a.code, ...(a.inner ? runtimeArgs(a.inner.prog, a.inner.rest, 2).code : [])]
      if (codes.some((c) => codeStringSends(c, 'js'))) return true
    }
  }
  const candidates = [prog]
  if ((PYTHON.test(prog) || NODEISH.test(prog)) && rest.length) candidates.push(basename(rest[0]))
  // Issue #1853: `python3 -m send` (or -m pkg.send) is the same sender by module name.
  if (PYTHON.test(prog)) {
    for (let i = 0; i < rest.length - 1; i++) {
      if (rest[i] === '-m' && rest[i + 1].split('.').pop() === 'send') candidates.push('send.py')
    }
  }
  if (candidates.some((c) => SENDPY.test(c)) && rest.some((t) => recipientFlag(t))) return true
  if (PYTHON.test(prog) && pythonHeadSends(rest)) return true
  // An interpreter or program that cannot be resolved statically ($PY, a glob,
  // a substitution) with a recipient flag: what runs is undecidable here.
  // FLEETTOFLAG1025: the address rule -- but a send.py run by it (`$PY scripts/support-mail/send.py --to x`) keeps the bare flag rule
  const scriptTok = pythonScriptOperand(rest).script // the script position (interpreter options, redirections skipped), not a data argument
  if (UNDECIDABLE_PATH.test(toks[0]) && (undecidableRecipientSends(rest)
      || (scriptTok != null && SENDPY.test(basename(scriptTok)) && rest.some((t) => recipientFlag(t))))) return true
  // an install's own mail script with the `send` subcommand (REPOMAILSEND930)
  if (candidates.some((c) => REPO_MAILPY.test(c))) {
    let positional = rest.filter((t) => !t.startsWith('-'))
    // After a runner the first positional is the script itself, not the subcommand.
    if (positional.length && REPO_MAILPY.test(basename(positional[0]))) positional = positional.slice(1)
    if (positional.length && positional[0].toLowerCase() === 'send') return true
  }
  if (toks.some((t) => GRAPHMAIL.test(basename(t))) && rest.includes('send')) return true
  // graph-forward: the CLI run as a program -- every subcommand but the three reads
  // is a send, a missing one too (see GRAPHMAIL_READS).
  if (GRAPHMAIL.test(prog) || GRAPHMAIL_RUNNER.test(prog)) {
    for (let k = 0; k < toks.length; k++) {
      if (GRAPHMAIL.test(basename(toks[k])) && (k + 1 >= toks.length || !GRAPHMAIL_READS.has(toks[k + 1]))) return true
    }
  }
  // RESENDGETTWIN1010: only an actual send (POST/PUT/..., or a body) fires; a
  // read-only GET/HEAD passes; an undecidable method stays fail-closed.
  // MAILAPICURL1116: the real mail-API hosts join the Resend target; the same verdict decides
  // MAILAPICURL-EV B1 (card bea25259): an undecidable glob authority is a hit too (B3 has no js twin: the tokenizer unescapes)
  if (CURLISH.test(prog) && (crest.some((t) => RESEND_TARGET.test(t)) || curlMailApiTarget(crest) || curlGlobUndecidable(crest) || curlRerouteTarget(crest))) {
    if (curlResendVerdict(prog, crest) !== 'read') return true
  }
  if (CURLISH.test(prog) && mailApiUrlSends(prog, crest)) return true // CURLMAILAPI1118: the operands read as the client reads them
  return false
}

// True when some segment is still a wrapper at the depth bound (HEADDEPTH924),
// so the deny says WHY -- see wrapper_depth_hit in outgoing-copy-gate.py.
export function wrapperDepthHit(cmd) {
  // Only when the bound is the WHOLE reason: a visible send in another segment wins.
  const heads = bothReadings(cmd).flatMap((toks) => commandHeads(toks))
  return heads.some((h) => h === null) && !heads.some((h) => h !== null && headIsSend(h, 0))
}

// JSCDSEND1104 (Samu 69516): a script run counts as a send when the script (found under the cwd or a cd / env -C
// target) imports a mail library or names a mail API, and ALSO when it cannot be read: a missing script, an
// undecidable path or cd. Then the way out of a false denial is a script that exists at run time, named so the gate
// can find it.
export function buildScriptSendMsg(botName, ownerName) {
  return (
    'TILTVA (governance hard-gate): a futtatott szkript levelet kuldhet, vagy a kapu nem tudja elolvasni. ' +
    'Kuldesnek szamit, ha a szkript UTJA VALTOZOBOL JON, es a kapu nem tudja eldonteni, mi az erteke (ISSUE2582). ' +
    'Cimzettet vivo futasnal (--to/--cc/--bcc vagy e-mail-cim a parancsban), es egy cd $(...) utan mindig, kuldesnek ' +
    'szamit az is, ha a szkript a futas pillanataban NEM LETEZIK. ' +
    'Kuldesnek szamit az is, ha egy cd / env -C celkonyvtara nem dontheto el, es utana relativ uttal fut szkript. ' +
    'Ha a szkriptnek nincs koze levelhez: ellenorizd, hogy a fajl letezik, es literalis uttal (vagy literalis cd utan) ' +
    'futtasd. Valtozoval is mehet, ha UGYANEBBEN a parancsban, blokkon kivul, egyszer, literalis ertekkel allitod be ' +
    '(D=/abszolut/ut; python3 $D/x.py), es nem $(...), $HOME vagy egy elozo hivas adja az erteket. ' +
    'Kuldesnek szamit az is, ha az ertelmezo (node, python3, tsx, ts-node, deno, bun, npx) egy kapcsolojat a kapu nem ' +
    'ismeri, mert akkor nem dontheto el, melyik szkript fut; a szkript elott betoltott modult (-r, --import, --preload, ' +
    'NODE_OPTIONS) is vizsgalja. Ha nem levelkuldes: hagyd el az ismeretlen kapcsolot. ' + buildGateMsg(botName, ownerName)
  )
}

// card 354b8fc7 (S4/S5, E2): a glob in program position (`./run-*.sh $ENV`) is read as a hidden program; the way out is
// naming the program. The generic wording stays unchanged (brand-completeness pins it); the clause comes first.
export function buildGlobHeadMsg(botName, ownerName) {
  return 'TILTVA: a program helyen helyettesito karakter all. Ha ez NEM levelkuldes: nevezd meg a szkriptet pontosan (./run-x.sh) a glob helyett. ' + buildGateMsg(botName, ownerName)
}

export function buildWrapperDepthMsg() {
  return (
    'TILTVA (governance hard-gate): a parancs valodi fejet nem latom. ' +
    `A parancs a burkolo-korlatnal (${HEAD_DEPTH} egymasba agyazott burkolo: sudo, time, env, nohup, nice, timeout...) ` +
    'is meg burkolo, tehat nem tudom eldonteni, hogy levelkuldes-e, es a kapu ilyenkor fail-closed. ' +
    `Ha ez NEM levelkuldes: csokkentsd a burkolok szamat ${HEAD_DEPTH} vagy kevesebb ala. ` +
    'Ha levelkuldes: sub-agentkent Bash-bol amugy sem kuldhetsz, a kimeno emailt a fo-agens kuldi.'
  )
}

// Issue #1853, the heredoc form: the segmenter drops heredoc BODIES, but when the
// command that opens one is an interpreter (`python3 - <<'PY'`, `node <<EOF`) the body
// IS the program. Mirrors _heredoc_program_sends in hooks/outgoing-copy-gate.py.
// NARROWED (Geri's #1855 review): inside a heredoc body the exec + sender-literal half takes
// the literal only as a lowercase, QUOTED command word (an argv item or an os.system command),
// so a card id like SENDMAIL... in a report's prose no longer matches. Mirrors
// _HEREDOC_SENDER_ARGV / _heredoc_body_sends in hooks/outgoing-copy-gate.py.
// NOT COVERED, named: a program the classifier never reads -- `python3 /tmp/x.py`,
// `python3 < /tmp/x.py`, `cat /tmp/x.py | python3 -`, `python3 -c "exec(open('/tmp/x.py').read())"`;
// also a here-string fed to an interpreter (`python3 <<<'import send'`) and a CommonJS
// destructuring rename of the Graph sender (`const { sendMail: s } = require(...)`).
// A heredoc fed to a SHELL (`bash <<EOF`) is a shell program: its body is judged with
// isSendInvocation itself, one level deeper (Geri/Samu, #1855).
// WRITTEN, THEN RUN IN THE SAME COMMAND (#1855): `cat > P <<TAG` / `cat <<TAG > P`, then an
// interpreter or a shell on the same path token P: the body is judged as if fed directly.
// Exact token match; a file run by ANOTHER Bash call stays out of reach.
// PIPED (#1855): `cat <<'EOF' | bash` or `| python3 -` hands the body over the pipe on the
// heredoc's opening line; it is judged the same way.
const HEREDOC_SENDER_ARGV = /['"](?:[^'"\s]*\/)?(?:sendmail|msmtp|swaks|send\.py)(?=['"\s])/
// card 6d637454 (N1, F1j): in a JS / node body a backtick opens the literal too -- a template string (Bun.$`sendmail x`,
// zx $`...`, execa(`...`)). Only there: in a Python body a backticked word is prose (a comment, a docstring). FIX1 (BN1 / E1): the
// backtick form is read on the body with its comments blanked (a backticked word in a // or /* */ comment is prose); a regex literal holding
// a quote can shift that scan (stated limit of the lexer).
const HEREDOC_SENDER_ARGV_JS = /['"`](?:[^'"`\s]*\/)?(?:sendmail|msmtp|swaks|send\.py)(?=['"`\s])/
// MAILGATEHEREDOCFP1027 (upstream): a send marker that only sits in a prose literal or comment is masked
const heredocBodySends = (body, lang = null) => {
  if (heredocBodySendsRaw(body, lang)) return true // NFKCPYIDENT1116 (card 9b8e0141)
  const n = nfkcVariant(body, lang)
  return n !== null && heredocBodySendsRaw(n, lang)
}
const heredocBodySendsRaw = (body, lang = null) => {
  const masked = maskProseLiterals(body, lang)
  return CODE_SEND.test(masked) || CODE_SEND_MODULE.test(masked) || stringCodeSends(masked, body) ||
    (CODE_EXECISH.test(masked) && ((lang === 'js' ? HEREDOC_SENDER_ARGV.test(body) || HEREDOC_SENDER_ARGV_JS.test(maskProseLiterals(body, 'js', true)) : HEREDOC_SENDER_ARGV.test(body)) || codeGogSends(body)))
}
// CCDA9C57 (N4b, root cause H1): the shell is a WHOLE word -- `\b` took a path component such as
// `scripts/hooks/bash-egress-parser.mjs` on the opener line for a shell and judged a JS body as a script.
//
// CCDA9C57-R1 (A1, B2): the head may hold other redirects (`bash 2</dev/null <<"EOF"`), a redirect or a quote
// glued to the shell word (`bash>log <<EOF`, `bash"" <<EOF`): only a word CONTINUATION ends the word
// (`bash-egress-parser.mjs`, `bash.sh`, `bash2`). `source F` / `. F` read a heredoc the same way when F is stdin.
const HEREDOC_SHELL = /(?:^|[\s;&|(])['"]*(?:\S*\/)?(?:bash|sh|zsh|dash|ksh|mksh|csh|tcsh|fish)(?![\w.+-])[^\n]*$/i
const HEREDOC_SOURCE = /(?:^|[;&|(])[ \t]*(?:source|\.)[ \t]+[^\n]*$/
const HEREDOC_INTERP = /(?:^|[\s;&|(])(?:\S*\/)?(python3?(?:\.\d+)?|node(?:js)?|tsx|ts-node|deno|bun|zx)\b[^\n<]*$/i
// 9593e4c5 (T6, BE-1 B1): python2 / pypy are a SECOND reading, never a name in the two patterns that pick the body's language: there
// `python2 a.py; tsx - <<EOF` read the JS body as Python and lost the base's deny. HEREDOC_INTERP_PY2 / HEREDOC_PIPE_PY2 only add a send.
const HEREDOC_INTERP_PY2 = /(?:^|[\s;&|(])(?:\S*\/)?(?:python2(?:\.[0-9]+)?|pypy[23]?(?:\.[0-9]+)?)\b[^\n<]*$/i
// s6 (s4a review F4/F5), s7 (s6 review N1-N4): group or subshell opener, exec / command / env / sudo / doas / nice /
// nohup / time / timeout / stdbuf with options, assignment prefix, quoted or escaped consumer word, `$SHELL`; explicit
// classes identical to the Python twin, no prefix item crosses a `|`, past 16 prefix items a shell (fail-closed).
// s7-r1: the consumer's path prefix stops only at a bash blank (space, tab, newline) or a `|`, as bash keeps U+FEFF,
// \x1c-\x1f, \x85 and the other Unicode spaces inside a word; its first character is no separator (linear).
// Mirrors _HEREDOC_PIPE / _HEREDOC_PIPE_VAR / _HEREDOC_PIPE_OVER / _heredoc_pipe.
const HEREDOC_PIPE = /\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){0,16}(?:(?:[^\s\x1c-\x1f\x85\ufeff|][^ \t\n|]*)?\/)?(python3?(?:\.[0-9]+)?|node(?:js)?|tsx|ts-node|deno|bun|zx|bash|sh|zsh|dash|ksh|mksh|csh|tcsh|fish|at|batch|su|ksu|runuser)(?![A-Za-z0-9_])/i
const HEREDOC_PIPE_PY2 = /\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){0,16}(?:(?:[^\s\x1c-\x1f\x85\ufeff|][^ \t\n|]*)?\/)?(python2(?:\.[0-9]+)?|pypy[23]?(?:\.[0-9]+)?)(?![A-Za-z0-9_])/i
const HEREDOC_PIPE_VAR = /\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){0,16}\$(?:SHELL(?![A-Za-z0-9_])|\{SHELL\})/
const HEREDOC_PIPE_OVER = /\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){17}/i
const heredocPipe = (src) => {
  let s = src.replace(/["'\\]/g, '')
  const m = HEREDOC_PIPE.exec(s)
  if (m) return [m, s]
  const v = HEREDOC_PIPE_VAR.exec(s)
  if (v) {
    s = '| bash' + s.slice(v.index + v[0].length)
    return [HEREDOC_PIPE.exec(s), s]
  }
  if (HEREDOC_PIPE_OVER.test(s)) return [HEREDOC_PIPE.exec('| bash'), '| bash']
  const [wm, wt] = heredocPipeWalk(src) // BE B4: the walk reads the quotes itself (`flock "/tmp/a b" bash`)
  return wm ? [wm, wt] : [null, s]
}
// 42d8f042 (N1): the consumer of a heredoc or a pipe behind a wrapper the HEREDOC_PIPE prefix does not name
// (`| caffeinate bash`, `| flock -w 5 /tmp/l bash`, `| arch -arm64 bash`), and a shell variable / `sudo -s` / `su` as the
// consumer. ONE linear word walk per pipe segment, run after the three regexes; it only reads A as D. The steps are the
// WRAPPERS rows (not widened: the head walk is global) plus the table below, which only this walk reads. xargs and
// watch do not hand their stdin to the command, so `| xargs bash` stays no shell. Lookups (`command -v`, `xcrun --find`,
// `sudo -l`) run nothing. Table: name -> [option words that take a value, positional words before the command].
// Mirrors _CONSUMER_WRAPPERS_EXTRA / _consumer_walk / _heredoc_pipe_walk in hooks/outgoing-copy-gate.py.
const CONSUMER_WRAPPERS_EXTRA = new Map([
  ['arch', [['-arch', '-d', '-e'], 0]],
  ['taskset', [[], 1]],
  ['chroot', [['-u', '-g', '-G', '--userspec', '--groups'], 1]],
  ['xcrun', [['-sdk', '--sdk', '-toolchain', '--toolchain'], 0]],
  ['sandbox-exec', [['-f', '-n', '-p', '-D'], 0]],
  ['taskpolicy', [['-d', '-g', '-c', '-t', '-l', '-p'], 0]],
])
const CONSUMER_LOOKUP = ['--find', '-f', '--help', '-h', '--version', '--kill-cache']
const CONSUMER_NO_STDIN = ['xargs', 'watch']
const CONSUMER_STEPS = 16
const SHELL_VAR_WORD = /^\$(?:(?:BASH|0|SHELL|ZSH_NAME|ZSH_ARGZERO)|\{(?:BASH|0|SHELL|ZSH_NAME|ZSH_ARGZERO)(?::?[-=?+][^}]*)?\})$/
const CONSUMER_WORD = /[^\s\x1c-\x1f\x85\ufeff]+/g
const CONSUMER_SEG_END = /[|;&<>]/g
const FD_WORD = /^(?:[0-9]+|\{[A-Za-z_]\w*\})$/
const CONSUMER_REDIR = /^(?:[0-9]+|\{[A-Za-z_]\w*\})?[<>]|^&>/
const shellVarWord = (w) => SHELL_VAR_WORD.test(w)
function bashAliasHeads(heads) {
  return heads.flatMap((h0) => (h0 && h0.length && shellVarWord(h0[0]) ? [h0, sliceTok(h0, 1, undefined, ['bash'])] : [h0]))
}
// card 687fe463 (BE B4): the words of s[from, to) as the shell reads them: quotes and backslashes resolved, a quoted blank
// stays inside its word (`"/tmp/a b"`, `-p 'a b'`). One linear pass; [{text, index}] with the index of the word's first char.
// The blank set is the union of the JS and the python whitespace classes (mirrors _consumer_words).
const CONSUMER_BLANK = /[\s\x1c-\x1f\x85\ufeff]/
// Card 354b8fc7 S2/S3 (B9): inside double quotes a backslash escapes only `"`, `\`, `$`, backtick and a newline (the
// others keep it), so `"a\" b"` is ONE word; a backslash-newline (a line continuation) outside single quotes is no text.
function consumerWords(s, from = 0, to = s.length) {
  const out = []
  let i = from
  const cont = (k) => s[k] === '\\' && s[k + 1] === '\n' && k + 1 < to // a line continuation at k
  while (i < to) {
    while (i < to && (CONSUMER_BLANK.test(s[i]) || cont(i))) i += CONSUMER_BLANK.test(s[i]) ? 1 : 2
    if (i >= to) break
    const first = i
    let text = ''
    while (i < to && !CONSUMER_BLANK.test(s[i])) {
      const c = s[i]
      if (c === "'") {
        const e = s.indexOf(c, i + 1)
        const stop = e < 0 || e >= to ? to : e
        text += s.slice(i + 1, stop)
        i = stop + 1
      } else if (c === '"') {
        let k = i + 1
        while (k < to && s[k] !== '"') {
          if (s[k] === '\\' && k + 1 < to) {
            const d = s[k + 1]
            if (d === '\n') { k += 2; continue }
            if (d === '"' || d === '\\' || d === '$' || d === '`') { text += d; k += 2; continue }
          }
          text += s[k]
          k++
        }
        i = k + 1
      } else if (cont(i)) i += 2
      else if (c === '\\' && i + 1 < to) { text += s[i + 1]; i += 2 } else { text += c; i++ }
    }
    out.push({ text, index: first })
  }
  return out
}
// The index of the first `[|;&<>]` (heredocLast: also `(`) at or after `from` that no quote or backslash hides, else s.length.
// Read IN ADDITION to the plain first-character reading by the callers (the union only turns A into D); an unterminated
// quote hides the rest. Mirrors _consumer_seg_end.
function consumerSegEnd(s, from, aware, ops = '|;&<>') {
  const n = s.length
  let i = from
  while (i < n) {
    const c = s[i]
    if (aware && c === '\\') { i += 2; continue }
    if (aware && c === "'") { const e = s.indexOf("'", i + 1); if (e < 0) return n; i = e + 1; continue }
    if (aware && c === '"') {
      let k = i + 1
      while (k < n && s[k] !== '"') k += s[k] === '\\' ? 2 : 1
      if (k >= n) return n
      i = k + 1
      continue
    }
    if (ops.includes(c)) return i
    i++
  }
  return n
}
// The logical line before index `at`: the physical lines joined across the backslash-newline continuations bash removes
// before it reads words (kept inside single quotes), so `sudo -s \<nl><<'EOF'` has its head on one line. Mirrors _logical_head.
function logicalHead(cmd, at, opsRestart = true, keepEsc = true, tickRestart = false, tickSwallow = false) {
  let ls = cmd.lastIndexOf('\n', at - 1) + 1
  for (;;) {
    let b = ls - 2
    while (b >= 0 && cmd[b] === '\\') b--
    if (ls < 2 || (ls - 2 - b) % 2 === 0) break // an even run of backslashes before the newline escapes itself
    ls = cmd.lastIndexOf('\n', ls - 3) + 1
  }
  const s = cmd.slice(ls, at)
  let out = ''
  let q = ''
  let esc = false // the last char kept was the target of a backslash (`a\ #b` is one word)
  let ticks = 0 // card ae8e5d42: unquoted, unescaped backticks kept so far (odd = inside a substitution)
  let tickAt = -1 // out.length right after the last such backtick
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    const wasEsc = esc
    esc = false
    if (q === "'") { out += c; if (c === "'") q = ''; continue }
    if (c === '\\') {
      // card 1698c329 (BE5): the join keeps `a\ ` + `#x` one word; keepEsc false is the base reading (BE6: judged too)
      if (s[i + 1] === '\n') { i++; esc = keepEsc && wasEsc; continue }
      out += c + (i + 1 < s.length ? s[i + 1] : '')
      i++
      esc = true
      continue
    }
    if (q === '"') { out += c; if (c === '"') q = ''; continue }
    // Card 354b8fc7 (B12): a `#` at a word start outside quotes opens a comment that a backslash-newline does NOT continue:
    // the line it ends is the end of the comment, so the head restarts after that newline (only when one follows).
    // Card 1698c329 (B15): an unquoted operator ends a word too, so a `#` glued to `;`, `&`, `|`, `(`, `)`, `<` or `>`
    // (`echo a;# x \`) is a word start as well (only with opsRestart; the caller judges both readings). Twin: _logical_head.
    // Card ae8e5d42: with tickRestart, a `#` right after an OPENING backtick (`echo `#x \`) is a word start too (a
    // closing one is not); a head of its own, the caller judges it in addition. Twin: _logical_head.
    if (c === '#' && !wasEsc && (out === '' || (opsRestart ? /[ \t;&|()<>]$/ : /[ \t]$/).test(out) ||
        (tickRestart && ticks % 2 === 1 && out.length === tickAt))) {
      // card 5765f191 (V10): inside an opened backtick bash removes the backslash-newline before it reads the comment, so the
      // comment runs on to the heredoc opener and swallows it: tickSwallow reports that reading as null. Twin: _logical_head.
      if (tickSwallow && ticks % 2 === 1) return null
      const k = s.indexOf('\n', i)
      if (k >= 0) { out = ''; q = ''; ticks = 0; tickAt = -1; i = k; continue }
    }
    if (c === "'" || c === '"') q = c
    out += c
    if (c === '`') { ticks++; tickAt = out.length }
  }
  return out
}
// The physical line before index `at` (what the head was before the continuation join). Judged IN ADDITION to logicalHead
// (card 354b8fc7 B12): the union only turns an A into a D.
function physicalHead(cmd, at) {
  return cmd.slice(cmd.lastIndexOf('\n', at - 1) + 1, at)
}
// Card 354b8fc7 (B13): the words of a command segment without its redirections (`>f`, `2>/dev/null`, `<f`, `2>&1`, `&>f`, `> f`, `<<EOF`):
// a word that starts with an unquoted redirection operator is dropped, and when it is only the operator the next word (its target) too.
const REDIR_OP_ONLY = /^(?:[0-9]+|\{[A-Za-z_]\w*\}|&)?(?:>>?[&|]?|<<<|<<-?|<[&>]?)$/
function commandWords(seg) {
  const ws = consumerWords(seg)
  const out = []
  for (let k = 0; k < ws.length; k++) {
    const w = ws[k]
    if (!/['"\\]/.test(seg[w.index]) && CONSUMER_REDIR.test(w.text)) {
      if (REDIR_OP_ONLY.test(w.text)) k++
      continue
    }
    out.push(w.text)
  }
  return out
}
// the last word of a segment is the fd of a redirection glued to its operator (`2>&1`, `0<<EOF`, `{fd}>f`): no argument of the program
const fdGlued = (ws, seg) => ws.length > 0 && !/\s$/.test(seg) && FD_WORD.test(ws[ws.length - 1])
// BE B2: a shell the heredoc feeds when the heredoc stands BEFORE the command word (`<<'EOF' su u`, `0<<'EOF' sudo -s 2>f`):
// the words after the delimiter, up to the first redirection, read by consumerWalk. head is the text before the `<<`, opener
// the whole opener line from the `<<`, delim the marker. Mirrors _heredoc_rest_consumer.
// Card 354b8fc7 S2/S3 (B7): the heredoc is a redirection, not a word, so the words in front of it and behind it are ONE command
// (`sudo <<'EOF' -s`, `A=1 <<'EOF' sudo -s`); a plain command word in front (`cat <<EOF -n`) still ends the walk as no shell.
// Read with the quote-aware segment end and, in addition, the plain one.
function heredocRestConsumer(head, opener, delim) {
  let rest = opener.slice(opener.indexOf(delim) + delim.length)
  if (/^['"]/.test(rest)) rest = rest.slice(1)
  for (const aware of [true, false]) for (const redir of [false, true]) {
    let at = 0
    // Card 354b8fc7 (B13): the second reading keeps the redirections in front of the heredoc in the command (`>f <<'EOF' sudo -s`)
    // and drops their words, so they do not cut the command in two; the `&` of `2>&1` / `&>f` is no separator there.
    const segEnd = (str, from) => {
      let e = consumerSegEnd(str, from, aware, redir ? '|;&(' : '|;&<>(')
      while (redir && e < str.length && str[e] === '&' && (str[e - 1] === '>' || str[e - 1] === '<' || str[e + 1] === '>')) e = consumerSegEnd(str, e + 1, aware, '|;&(')
      return e
    }
    const hend = (from) => segEnd(head, from)
    for (let e = hend(0); e < head.length; e = hend(at)) at = e + 1
    const last = head.slice(at)
    const hw = redir ? commandWords(last) : consumerWords(last).map((x) => x.text)
    if (fdGlued(hw, last)) hw.pop()
    // Card 354b8fc7 (B14): the second reading drops the redirections behind the heredoc too (`<<'EOF' >f sudo -s`,
    // `<<'EOF' sudo >f -s`, `<<'EOF' 2>/dev/null sudo -s`): the segment is not cut at them, their words are skipped.
    const cut = redir ? segEnd(rest, 0) : consumerSegEnd(rest, 0, aware)
    const seg = rest.slice(0, cut)
    const ws = redir ? commandWords(seg) : consumerWords(seg).map((x) => x.text)
    if (!redir && cut < rest.length && (rest[cut] === '<' || rest[cut] === '>') && fdGlued(ws, seg)) ws.pop()
    const all = hw.concat(ws)
    const found = all.length ? consumerWalk(all) : null
    if (found && WRAPPER_SHELL.test(found[0])) return all.slice(found[1]).join(' ')
  }
  return null
}
// The consumer at words[k] itself (no wrapper step): [program, index after it] or null.
function consumerDirect(words, k) {
  if (k >= words.length) return null
  const base = basename(words[k])
  if (WRAPPER_SHELL.test(base)) return [base, k + 1]
  if (shellVarWord(words[k])) return ['bash', k + 1]
  return langOf(base) ? [base, k + 1] : null
}
// [program, index of the first argument word] of the shell or interpreter that reads a stdin through the wrappers at the
// start of `words` (a segment's words), or null. A shell variable reads as bash; `sudo -s` and `su` as a bash with no
// arguments (the index is words.length). Past CONSUMER_STEPS wrappers the consumer is out of sight: a shell.
function consumerWalk(words) {
  const n = words.length
  let i = 0
  let steps = 0
  let first = true
  while (i < n && !words[i].replace(/^[({]+/, '')) i++
  while (i < n) {
    const w = first ? words[i].replace(/^[({]+/, '') : words[i]
    first = false
    if (ENV_ASSIGN.test(w)) { i++; continue }
    const d = consumerDirect([w], 0)
    if (d) return [d[0], i + 1]
    const base = basename(w)
    const spec = WRAPPERS.get(base)
    const ex = CONSUMER_WRAPPERS_EXTRA.get(base)
    if (CONSUMER_NO_STDIN.includes(base) || (!spec && !ex && base !== 'su')) return null
    steps++
    if (steps > CONSUMER_STEPS) return ['bash', n]
    let j = i + 1
    if (base === 'su') {
      for (const t of words.slice(j)) {
        if (t === '--help' || t === '--version' || t.startsWith('--command') || (t.startsWith('-') && !t.startsWith('--') && [...'cVh'].some((c) => t.includes(c)))) return null
      }
      let k = j // N2: the operands after the user are the script of the shell (`su user script.sh`)
      while (k < n && words[k].startsWith('-')) k += ['-s', '-g', '-G', '--shell', '--group', '--supp-group'].includes(words[k]) ? 2 : 1
      return ['bash', Math.min(k + 1, n)]
    }
    if (base === 'sudo' || base === 'doas') { // card 687fe463 (U1): doas -s / -i reads the heredoc like sudo -s
      let shell = false
      while (j < n) {
        const t = words[j]
        if (t === '--') { j++; break }
        if (!(t.startsWith('-') && t.length > 1)) break
        if (t.startsWith('--')) {
          const nm = sudoLongResolve(t.slice(2).split('=')[0], base === 'sudo')
          if (['list', 'version', 'help', 'validate'].includes(nm)) return null
          shell = shell || nm === 'shell' || nm === 'login'
          j += !t.includes('=') && nm !== null && SUDO_OPT_TABLE.sudo.longVal.includes(nm) ? 2 : 1
          continue
        }
        const c = sudoShortCluster(t, base === 'sudo') // the same cluster reader as sudoShellHead (card 354b8fc7 S1)
        const lf = (base === 'sudo' ? SUDO_OPT_TABLE.sudo : SUDO_OPT_TABLE.doas).listForms
        if (c.flags.some((ch) => lf.includes(ch))) return null
        shell = shell || c.flags.some((ch) => ch === 's' || ch === 'i')
        j += c.valueNext ? 2 : 1
      }
      if (shell) return j >= n ? ['bash', n] : null
      i = j
      continue
    }
    if (spec) {
      const [shortVal, longVal, pos] = spec
      while (j < n) {
        const t = words[j]
        if (t === '--') { j++; break }
        if (t.startsWith('--')) {
          if (t.includes('=')) j++
          else if (longVal.includes(t.slice(2))) j += 2
          else {
            for (const k of [j + 1, j + 2]) { // an unknown long flag may or may not take a value: either reading
              const d2 = consumerDirect(words, k)
              if (d2) return d2
            }
            j++
          }
          continue
        }
        if (t.startsWith('-') && t.length > 1) {
          if (base === 'command' && (t.includes('v') || t.includes('V'))) return null
          let k = -1
          for (let x = 1; x < t.length; x++) if (shortVal.includes(t[x])) { k = x; break }
          j += k === t.length - 1 ? 2 : 1
          continue
        }
        break
      }
      i = j + pos
    } else {
      const [valued, pos] = ex
      while (j < n) {
        const t = words[j]
        if (t === '--') { j++; break }
        if (!(t.startsWith('-') && t.length > 1)) break
        if (base === 'xcrun' && (CONSUMER_LOOKUP.includes(t) || t.startsWith('--show-'))) return null
        j += valued.includes(t) ? 2 : 1
      }
      i = j + pos
    }
  }
  return null
}
// 42d8f042 (N2): the arguments of the shell that a heredoc opened on this line feeds (`$BASH <<EOF`, `sudo -s <<EOF`,
// `su - user <<EOF`), or null. One linear pass over the segments of the text before the heredoc, read by consumerWalk.
function heredocHeadConsumer(head) {
  for (const aware of [true, false]) { // S2/S3 (B9): the quote-aware segment end first, the plain one in addition
    let at = 0
    for (;;) {
      const e = consumerSegEnd(head, at, aware)
      const seg = head.slice(at, e)
      const sep = e < head.length ? head[e] : ''
      const ws = consumerWords(seg).map((x) => x.text)
      if ((sep === '<' || sep === '>' || sep === '') && fdGlued(ws, seg)) ws.pop() // E1: the fd of a redirection glued to its operator (`2>&1`, `{fd}>f`) is no argument of the program
      const found = ws.length ? consumerWalk(ws) : null
      if (found && WRAPPER_SHELL.test(found[0])) return ws.slice(found[1]).join(' ')
      if (e >= head.length) break
      at = e + 1
    }
  }
  return null
}
// The match and the line of the first pipe segment of `s` whose consumer consumerWalk finds, as the text
// `| PROGRAM ARGS...` the callers read (the arguments are the line after the consumer, as in the $SHELL branch).
function heredocPipeWalk(s, name = HEREDOC_PIPE) {
  let pos = s.indexOf('|')
  while (pos >= 0) {
    const start = s[pos + 1] === '&' ? pos + 2 : pos + 1
    // S2/S3 (B7a3): the quote-aware segment end (`flock "/tmp/a;b" bash`) first, the plain one in addition (it is never later)
    const plainEnd = consumerSegEnd(s, start, false)
    for (const end of new Set([consumerSegEnd(s, start, true), plainEnd])) {
      const ws = consumerWords(s, start, end)
      const texts = ws.map((x) => x.text)
      if (end < s.length && (s[end] === '<' || s[end] === '>') && fdGlued(texts, s.slice(start, end))) texts.pop() // BE B2: `| sudo -s 2>/dev/null`
      const found = consumerWalk(texts)
      if (found && name.exec('| ' + found[0])) { // a program the pattern does not name (npx) must not rescan the line
        const [prog, k] = found
        const t = '| ' + prog + ' ' + s.slice(k < texts.length ? ws[k].index : end).replace(/["'\\]/g, '')
        const m = name.exec(t)
        if (m) return [m, t]
      }
    }
    pos = s.indexOf('|', plainEnd > pos ? plainEnd : pos + 1)
  }
  return [null, s]
}
// 9593e4c5 (BE-1 B1): the body is piped into python2 / pypy (`cat <<EOF | pypy3 -`), judged in addition to heredocPipe.
const heredocPipePy2 = (src) => HEREDOC_PIPE_PY2.test(src.replace(/["'\\]/g, '')) || heredocPipeWalk(src, HEREDOC_PIPE_PY2)[0] !== null
// M-1 (b): an opening line that ends in a pipe (a trailing comment allowed), and what may sit between the closing
// marker and the consumer (blank lines, comment lines, a group opener, a backslash-newline). Mirrors _HEREDOC_PIPE_EOL / _HEREDOC_AFTER.
const HEREDOC_PIPE_EOL = /(?<![|>])\|&?(?:[ \t]*#[^\n]*)?[ \t]*$/
const HEREDOC_AFTER = /(?:[ \t\n;(){}]|\\\n|#[^\n]*)*/y
const HEREDOC_REDIRECT = /(?:^|[\s;&|(])(?:cat|tee)\b[^\n]*?(?:>>?|\btee(?:\s+-a)?)\s*(['"]?)([^\s'"<>;&|]+)\1/
function writtenThenRun(cmd, written, depth, names = null) {
  if (!written.size) return false
  for (const toks of bothReadings(cmd)) {
    for (const head of commandHeads(toks)) {
      if (!head || !head.length) continue
      const prog = basename(head[0])
      let args = head.slice(1).filter((t) => !t.startsWith('-'))
      if (prog.toLowerCase() === 'npx' && args.length) args = args.slice(1) // npx <runner> <file>
      if (!args.length || !written.has(args[0])) continue
      const body = written.get(args[0])
      if ((PYTHON.test(prog) || NODEISH.test(prog)) && heredocBodySends(body, langOf(prog))) return true
      // CCDA9C57-R1 (A5): at the depth bound the written script is out of sight: a send (fail-closed)
      if (WRAPPER_SHELL.test(prog) && (depth >= 3 || isSendInvocation(body, depth + 1, names))) return true
    }
  }
  return false
}
// CCDA9C57 (D3): the inner command strings of the `$(...)` and backtick substitutions the shell
// RUNS in an unquoted heredoc body. A backslash escapes the next character (so `\$(x)` is text);
// inside a `$(` the quotes are a new context and the parentheses are counted; an unterminated one
// runs to the end of the body (an unreadable one counts, never skipped). Nested substitutions stay
// inside their outer one: the recursion reads them. One pass over the body. Mirrors
// _body_substitutions in hooks/outgoing-copy-gate.py.
function bodySubstitutions(body) {
  const out = []
  const n = body.length
  let i = 0
  while (i < n) {
    const ch = body[i]
    if (ch === '\\') { i += 2; continue }
    if (ch === '$' && body.startsWith('$((', i) && arithExpansion(body, i) !== null) {
      // CCDA9C57-R1 (replay): arithmetic, not a command: read only what is nested in it
      const [end, inner] = arithExpansion(body, i)
      out.push(...bodySubstitutions(inner))
      i = end
      continue
    }
    if (ch === '$' && body[i + 1] === '(') {
      let depth = 1
      let j = i + 2
      let iq = null
      while (j < n && depth > 0) {
        const c = body[j]
        j++
        if (iq) { if (c === iq) iq = null; continue }
        if (c === "'" || c === '"') iq = c
        else if (c === '(') depth++
        else if (c === ')') depth--
      }
      let inner = depth === 0 ? body.slice(i + 2, j - 1) : body.slice(i + 2, j)
      if (depth === 0 && SUBST_UNSURE.test(inner)) {
        // CCDA9C57-R1 (A2): a case pattern `)` or a comment may have closed it early: judge to the end
        inner = body.slice(i + 2)
        j = n
      }
      out.push(inner)
      i = j
      continue
    }
    if (ch === '`') {
      let j = i + 1
      while (j < n && body[j] !== '`') j += body[j] === '\\' ? 2 : 1
      out.push(body.slice(i + 1, Math.min(j, n)))
      i = j + 1
      continue
    }
    i++
  }
  return out
}
// CCDA9C57 (N4b, root cause H2): `bash FILE args <<EOF` and `... <<EOF | bash FILE args` run FILE; the
// heredoc is that script's stdin DATA, not the program. A shell reads the program from stdin only
// without a script operand (bare `bash`, `bash -s`, `bash -`); `-c STR` is left as before (judged as a
// shell body). Mirrors _shell_runs_script_file / _after_first_word.
const SHELL_OPT_WITH_ARG = new Set(['-o', '+o', '-O', '+O', '--rcfile', '--init-file'])
// CCDA9C57-R1: a redirection (`2</dev/null`, `>log`, `2> log`) is no operand, and the stdin device (`/dev/stdin`,
// `/dev/fd/0`, `/proc/self/fd/0`) as operand is the heredoc itself: the program. Mirrors _STDIN_OPERAND / _REDIRECT_WORD.
const STDIN_OPERAND = /^(?:\/dev\/stdin|\/dev\/fd\/0+|\/proc\/(?:self|\d+|\$\$)\/fd\/0+)$/
const REDIRECT_WORD = /^(?:\d*|&)(?:<<?<?|>>?!?|>&|<&|<>|>\|)([\s\S]*)$/ // ZSHCLOBBER1116 (card 36478d30): `>!` / `>>!`

// text without its first word and the separator characters before it.
function afterFirstWord(text) {
  const m = /^[\s;&|(]*\S+\s*([\s\S]*)$/.exec(text)
  return m ? m[1] : ''
}

// True when the arguments of a shell (the text after the shell word) name a script file.
function shellRunsScriptFile(rest) {
  const cut = /[;&|)]/.exec(rest)
  const words = (cut ? rest.slice(0, cut.index) : rest).split(/\s+/).filter(Boolean)
  return shellRunsScriptWords(words, 0)
}

function shellRunsScriptWords(words, i) {
  while (i < words.length) {
    const w = words[i]
    const rd = REDIRECT_WORD.exec(w)
    if (rd) {
      // ZSHCLOBBER1116 r2 (BE-B1): bare >! read both ways (zsh 2 words, bash 1 word)
      if (!rd[1] && /^(?:\d*|&)>>?!$/.test(w)) return shellRunsScriptWords(words, i + 2) || shellRunsScriptWords(words, i + 1)
      i += rd[1] ? 1 : 2; continue // a bare operator takes the next word as its target
    }
    if (w === '-' || w === '-s') return false
    if (w === '--') return i + 1 < words.length
    if (SHELL_OPT_WITH_ARG.has(w)) { i += 2; continue }
    if ((w[0] === '-' || w[0] === '+') && w.length > 1) {
      if (w[0] === '-' && !w.startsWith('--') && (w.slice(1).includes('s') || w.slice(1).includes('c'))) return false
      i++
      continue
    }
    return !STDIN_OPERAND.test(w.replaceAll('/./', '/').replace(/^['"]+|['"]+$/g, '').replace(/\/+/g, '/'))
  }
  return false
}

// False while the stdin DATA of a script file is judged: R1 (a literal name) reads it, the strict R2 does not.
let wordRules = true

// A heredoc body handed to a shell: judged as a shell program, one level deeper. When the shell runs a
// script FILE the body is that script's stdin DATA (H2): the older rules and R1 (a name assigned a
// literal) still read it, as before this node, but the strict R2 (N3) does not -- prose with a variable
// that is runtime-valued, or with a braced expression, is no program word. Mirrors _body_sends.
function bodySends(body, depth, names, isData) {
  if (!isData) return isSendInvocation(body, depth + 1, names)
  const prev = wordRules
  wordRules = false
  try { return isSendInvocation(body, depth + 1, names) } finally { wordRules = prev }
}

// s5b: the body of an UNQUOTED here-doc that a shell reads as its program expands its parameters first: one the line does not
// assign (`bash <<EOF\n$1\nEOF`) is a text made at run time, no literal (paramUncertain). A quoted marker is literal.
// Mirrors _heredoc_body_unsure.
function heredocBodyUnsure(m, body, names) {
  return !HEREDOC_QUOTED.test(m[1]) && paramUncertain(body, names, true)
}

function heredocProgramSends(cmd, depth = 0, names = null) {
  const written = new Map()
  // CCDA9C57 (D3): the shell runs the substitutions of an UNQUOTED heredoc body, so each is a
  // command one level deeper; a quoted marker's body is data. All of the command's bodies go in
  // ONE nested call (no per-heredoc rescans). At the depth bound they are out of sight, so they
  // count as a send, like a shell body there (addition B, fail-closed).
  const subs = []
  for (const m of heredocMatches(cmd)) {
    if (!HEREDOC_QUOTED.test(m[1])) {
      subs.push(...bodySubstitutions(cmd.slice(m.index + m[1].length + 1, m.index + m[0].length - m[2].length)))
    }
  }
  if (subs.length && (depth >= 3 || isSendInvocation(subs.join('\n'), depth + 1, names))) return true
  for (const m of heredocMatches(cmd)) {
    const opener = cmd.slice(cmd.lastIndexOf('\n', m.index - 1) + 1, m.index) + m[1]
    const w = HEREDOC_REDIRECT.exec(opener)
    if (w) written.set(w[2], cmd.slice(m.index + m[1].length + 1, m.index + m[0].length - m[2].length))
    let src = m[1]
    let [piped, psrc] = heredocPipe(src)
    if (!piped && HEREDOC_PIPE_EOL.test(src)) {
      // M-1 (b): the pipe ends the opening line, so the command after the body is its consumer
      // (`cat <<EOF |<nl>BODY<nl>EOF<nl>bash`, also as `( bash )` / `{ bash; }`): the body is its stdin
      HEREDOC_AFTER.lastIndex = m.index + m[0].length
      HEREDOC_AFTER.exec(cmd)
      const at = HEREDOC_AFTER.lastIndex
      const eol = cmd.indexOf('\n', at)
      src = '| ' + cmd.slice(at, eol < 0 ? cmd.length : eol)
      ;[piped, psrc] = heredocPipe(src)
    }
    if (piped) {
      const pbody = cmd.slice(m.index + m[1].length + 1, m.index + m[0].length - m[2].length)
      // card 4637a9ac (M4d N2): `cat <<EOF | at now`, `| su x`: the body is the shell text the runner reads (additive)
      if (STDIN_RUNNER.test(piped[1].toLowerCase()) &&
          runnerBodySends(m, pbody, piped[1], psrc.slice(piped.index + piped[0].length).split(/[;&|)]/)[0].split(/\s+/).filter(Boolean), depth, names)) return true
      if (WRAPPER_SHELL.test(piped[1])) {
        // CCDA9C57-R1 (A5): at the depth bound the body is out of sight: a send (fail-closed)
        const data = shellRunsScriptFile(psrc.slice(piped.index + piped[0].length))
        if (!data && heredocBodyUnsure(m, pbody, names)) return true // s5b
        if (depth >= 3 || bodySends(pbody, depth, names, data)) return true
      } else if (heredocBodySends(pbody, langOf(piped[1]))) return true
    }
    // 9593e4c5 (BE-1 B1): the same line, or the line after the body when the pipe ends the opener, read for python2 / pypy
    let py2 = heredocPipePy2(m[1])
    if (!py2 && HEREDOC_PIPE_EOL.test(m[1])) {
      HEREDOC_AFTER.lastIndex = m.index + m[0].length
      HEREDOC_AFTER.exec(cmd)
      const eol = cmd.indexOf('\n', HEREDOC_AFTER.lastIndex)
      py2 = heredocPipePy2('| ' + cmd.slice(HEREDOC_AFTER.lastIndex, eol < 0 ? cmd.length : eol))
    }
    if (py2 && heredocBodySends(cmd.slice(m.index + m[1].length + 1, m.index + m[0].length - m[2].length), 'py')) return true
    if (HEREDOC_PIPE_EOL.test(m[1])) {
      // card 99a5dd62 (R3b): the consumer after the body read over its backslash-newlines with the escape-aware runner words
      // (`EOF` NL `A=a\ \` NL `#x \` NL `at \` NL `now`), in addition to the one-line reading above
      HEREDOC_AFTER.lastIndex = m.index + m[0].length
      HEREDOC_AFTER.exec(cmd)
      const rc = heredocRunnerWordsEsc(joinedLine(cmd, HEREDOC_AFTER.lastIndex))
      if (rc !== null && runnerBodySends(m, cmd.slice(m.index + m[1].length + 1, m.index + m[0].length - m[2].length), rc[0], rc[1], depth, names)) return true
    }
    const bodyStart = m.index + m[1].length + 1
    const body = cmd.slice(bodyStart, m.index + m[0].length - m[2].length)
    // S2/S3 (B7 g5): the continuation lines in front of the opener belong to its head. Card 354b8fc7 (B12): the physical line is
    // judged IN ADDITION (the union only turns an A into a D), so a line the join cannot read right is still read as on the base.
    // Card 1698c329 (B15, BE4 F1): the operator-glued comment restart is judged IN ADDITION to the old logical head too: the
    // scanner cannot tell a comment from a `#` bash reads as a pattern (`[[ a =~ (x|#y) ]]`, `@(a|#b)`), so neither reading wins.
    // BE6: the base escape reading (flag dropped at a joined newline) is a 4th head, so `A=a\ \` NL `#x \` NL `at \` keeps `at`.
    const heads = new Set([logicalHead(cmd, m.index, false, false), logicalHead(cmd, m.index, false), logicalHead(cmd, m.index), physicalHead(cmd, m.index)])
    // card ae8e5d42: the reading where a `#` glued to an opening backtick opens a comment is one more head, in addition
    heads.add(logicalHead(cmd, m.index, true, true, true))
    // card 5765f191 (V10): a comment inside an opened backtick swallows the opener (`echo `#x \` NL `cat <<'EOF'`), so the
    // body lines run as commands: judged as a shell body, in addition
    if (logicalHead(cmd, m.index, true, true, true, true) === null) {
      const data = shellRunsScriptFile('')
      if ((!data && heredocBodyUnsure(m, body, names)) || depth >= 3 || bodySends(body, depth, names, data)) return true
    }
    // card 99a5dd62 (R2): the command after an opening backtick is one more head (`echo `at now <<EOF`), in addition
    for (const h of [...heads]) { const t = openTickTail(h); if (t !== null) heads.add(t) }
    // card 99a5dd62 (BE-A 4a): the command after its opening reserved words is one more head (`! sudo -s <<EOF`), in addition
    for (const h of [...heads]) { const t = leadTail(h); if (t !== null) heads.add(t) }
    // card 83c66886: the same cut at the escape- and quote-aware command boundary, in addition (`! A="a;b" sudo -s`)
    for (const h of [...heads]) { const t = leadTailEsc(h); if (t !== null) heads.add(t) }
    for (const head of heads) {
      const interp = HEREDOC_INTERP.exec(head)
      if (interp && heredocBodySends(body, langOf(interp[1]))) return true
      if (HEREDOC_INTERP_PY2.test(head) && heredocBodySends(body, 'py')) return true // 9593e4c5 (BE-1 B1)
      // CCDA9C57-R1 (A1, A5): a shell, `source` or `.` reads the body as a program (unless it runs a script
      // file); at the depth bound the body is out of sight: a send (fail-closed). Judged IN ADDITION to the
      // interpreter reading: an interpreter word anywhere earlier on the line (`echo python3; bash <<EOF`)
      // used to pick the interpreter branch alone and hide the shell body (present on the base too).
      const sh = HEREDOC_SHELL.exec(head) ?? HEREDOC_SOURCE.exec(head)
      const args = sh ? afterFirstWord(sh[0]) : (heredocHeadConsumer(head) ?? heredocRestConsumer(head, m[1], m[2]))
      if (args !== null) {
        const data = shellRunsScriptFile(args)
        if ((!data && heredocBodyUnsure(m, body, names)) || depth >= 3 || bodySends(body, depth, names, data)) return true // s5b
      }
      // card 4637a9ac (M4d N2): `at now <<EOF`, `batch <<EOF`, `su x <<EOF` at command position: the body is shell text
      const rn = heredocRunnerWords(head)
      if (rn !== null && runnerBodySends(m, body, rn[0], rn[1], depth, names)) return true
      // card 99a5dd62 (R3): the escape-aware word reading, in addition (judged only when it reads another runner)
      const re = heredocRunnerWordsEsc(head)
      if (re !== null && JSON.stringify(re) !== JSON.stringify(rn) && runnerBodySends(m, body, re[0], re[1], depth, names)) return true
    }
  }
  return writtenThenRun(cmd, written, depth, names)
}

const HEREDOC_OPEN = /<<-?\s*['"\\]?\w+/y

// The inner command strings of the OUTERMOST `$(...)` and backtick substitutions that sit inside
// double quotes (one reading of the comments). Iterative, one pass: a stack of 'D' (inside double
// quotes) and 'P' (inside a `$(` or a `(`). Single quotes and a backslash-escaped `$(` / backtick
// are data; heredoc bodies inside a `$(` are stepped over (an apostrophe in prose must not shift
// the extent), a heredoc opener with no closing line is remembered so it is not rescanned; an
// unterminated substitution runs to the end (an unreadable one counts, never skipped). Mirrors
// _quoted_subs_scan in hooks/outgoing-copy-gate.py.
function quotedSubsScan(cmd, comments) {
  const out = []
  const stack = []
  const jumps = new Map()
  const failed = new Set()
  const hctx = {} // card 1af04dde: heredocAt index for this cmd
  const n = cmd.length
  let i = 0
  let nparen = 0
  let start = 0
  while (i < n) {
    const jmp = jumps.get(i)
    if (jmp !== undefined) { i = jmp; continue }
    const ch = cmd[i]
    const top = stack.length ? stack[stack.length - 1] : ''
    if (top === 'D') {
      if (ch === '\\') i += 2
      else if (ch === '"') { stack.pop(); i++ }
      else if (ch === '$' && nparen === 0 && cmd.startsWith('$((', i) && arithExpansion(cmd, i) !== null) {
        // CCDA9C57-R1 (replay): `"$(( $2+1 ))"` is arithmetic, not a command: read only what is nested in it
        const [end, inner] = arithExpansion(cmd, i)
        out.push(...quotedSubsScan('"' + inner + '"', comments))
        i = end
      } else if (ch === '$' && cmd.startsWith('$(', i)) {
        if (nparen === 0) start = i + 2
        stack.push('P')
        nparen++
        i += 2
      } else if (ch === '`') {
        let k = i + 1
        while (k < n && cmd[k] !== '`') k += cmd[k] === '\\' ? 2 : 1
        if (nparen === 0) out.push(cmd.slice(i + 1, Math.min(k, n)))
        i = k + 1
      } else i++
      continue
    }
    // unquoted top level (transparent: an unquoted substitution is read by the segmenter) or inside a `$(`
    if (ch === '\\') i += 2
    else if (ch === "'") {
      const k = cmd.indexOf("'", i + 1)
      i = k < 0 ? n : k + 1
    } else if (ch === '"') { stack.push('D'); i++ }
    else if (ch === '$' && i + 1 < n && cmd[i + 1] === "'") {
      const k = ansiCEnd(cmd, i)
      i = k !== -1 ? k + 1 : i + 1
    } else if (top === 'P' && ch === '$' && cmd.startsWith('$(', i)) { stack.push('P'); nparen++; i += 2 }
    else if (top === 'P' && ch === '(') { stack.push('P'); nparen++; i++ }
    else if (top === 'P' && ch === ')') {
      stack.pop()
      nparen--
      if (nparen === 0) {
        if (SUBST_UNSURE.test(cmd.slice(start, i))) {
          // CCDA9C57-R1 (A2): a case pattern `)` or a comment may have closed it early: judge to the end
          out.push(cmd.slice(start))
          return out
        }
        out.push(cmd.slice(start, i))
      }
      i++
    } else if (top === 'P' && ch === '`') {
      let k = i + 1
      while (k < n && cmd[k] !== '`') k += cmd[k] === '\\' ? 2 : 1
      i = k + 1
    } else if (comments && ch === '#' && (i === 0 || WORD_BREAK.includes(cmd[i - 1]))) {
      const k = cmd.indexOf('\n', i)
      i = k === -1 ? n : k
    } else if (ch === '<' && cmd.startsWith('<<', i)) {
      if (cmd.startsWith('<<<', i)) {
        while (i < n && cmd[i] === '<') i++
      } else {
        HEREDOC_OPEN.lastIndex = i
        const mk = HEREDOC_OPEN.exec(cmd)
        const key = mk ? cmd.slice(i, i + mk[0].length + 1) : null // opener text + the char after it (a quote pair is checked there)
        if (mk && !failed.has(key)) {
          const m = heredocAt(cmd, i, hctx)
          if (m) jumps.set(m.index + m[1].length, m.index + m[0].length)
          else failed.add(key)
        }
        i += 2
      }
    } else i++
  }
  if (nparen > 0) out.push(cmd.slice(start))
  return out
}

// CCDA9C57 (addition A): inside DOUBLE quotes the shell still runs `$(...)` and backticks, but the
// segmenter keeps a quoted word whole, so `echo "$(sendmail ...)"` was not judged. The inner command
// strings of such substitutions, read with and without shell comments (the union). Mirrors
// _quoted_substitutions in hooks/outgoing-copy-gate.py.
function quotedSubstitutions(cmd) {
  if (!cmd.includes('$(') && !cmd.includes('`')) return []
  const found = new Set()
  for (const comments of [true, false]) {
    for (const s of quotedSubsScan(cmd, comments)) found.add(s)
  }
  return [...found]
}

// card 9c19cb70 (A4-fix3): read the command as the A4-fix2 cut and as prod; a send if either reading sees one
export function isSendInvocation(cmd, depth = 0, inheritedNames = null) {
  return withBothReadings(() => isSendInvocationImpl(cmd, depth, inheritedNames))
}

function isSendInvocationImpl(cmdIn, depth = 0, inheritedNames = null) {
  if (depth === 0) dockerMayBeOther = mayRenameDocker(cmdIn)
  const cmd = plainTestOperands(cmdIn)
  // CURLRCDEFAULT1116 (card c1a86f44): the variables / cds of the whole line (and of the lines around a nested string)
  const prevCurlrc = curlrcCtx
  curlrcCtx = curlrcCollect(cmd, prevCurlrc)
  // KNOWNLIMITS1127: this text joins the texts of the outer lines (a nested string sees the line around it)
  const prevMua = muaCtx
  const muaDepth = prevMua ? prevMua.texts.length : 0
  if (!prevMua) muaCtx = { texts: [] }
  muaCtx.texts.push({ t: cmd, input: undefined, first: undefined })
  try {
    if (isSendInvocationLine(cmd, depth, inheritedNames)) return true
    // KNOWNLIMITS1127 (card 276b9996, mirrors the python twin): the same line with its simple brace words expanded is
    // one more reading (`{a,b}` is two words); a send in it counts. Judged one level down, so line state only tightens.
    if (depth === 0 && cmd.includes('{')) {
      const [exp, capped] = braceExpand(cmd)
      if (capped) return true // a brace word that cannot be read in full is a deny, not a pass
      if (exp !== cmd) return isSendInvocation(exp, 1, inheritedNames)
    }
    return false
  } finally {
    curlrcCtx = prevCurlrc
    if (prevMua) muaCtx.texts.length = muaDepth
    else muaCtx = null
  }
}

// ANSICQUOTE1127 (card 31fbe508, U1b; upstream rounds 4-5): a command with a $' in it (a backslash-newline between the $
// and the quote does not hide it) is a send when it also carries a send mark anywhere, read with the quote and backslash
// characters taken out: an address flag, an e-mail address, a mail host or a sender literal. The way a $'...' closes is
// held stricter than bash, so a program text hidden inside one still counts. Every scan is a plain search or anchored.
const ANSI_C_ADDRESS_FLAG = /--(?:to?|cc?|b(?:cc?)?)(?![\w-])/
const EMAIL_TAIL = /[\w-]+(?:\.[\w-]+)+/y
const LOCAL_PART = /[\w.+-]$/
const LOCAL_PART_OR_EXPANSION = /(?:[\w.+\-})`]|\$[*@?!$])$/ // the end of `${U}`, `$(..)`, a backtick pair or `$*` is one too
const ANSI_C_STRIP = /["'\\#]/g
// The python twin's _FALLBACK_LITERALS.
const FALLBACK_LITERALS = /send\.py|api\.resend\.com|\bsendmail\b|\bmsmtp\b|\bswaks\b|\bsmtplib\b|\bsendMail\s*\(|\bforwardMail\s*\(|\bgraph-mail\b/i
function hasEmailShape(s, localPart = LOCAL_PART) {
  for (let i = s.indexOf('@'); i >= 0; i = s.indexOf('@', i + 1)) {
    if (!localPart.test(s.slice(Math.max(0, i - 2), i))) continue
    EMAIL_TAIL.lastIndex = i + 1
    if (EMAIL_TAIL.test(s)) return true
  }
  return false
}
// card 5c4f1632: may a `}'` in the text be the end of a `${...}`? Two places are no: a plain reference (a name, at most one
// trim) that is the whole value of an assignment on a line of its own, and one that ends a `[[ ... ]]`. It ends at its first
// `}` in every shell, no quote touches it and it is no program word or argument, so a `}'` elsewhere (a quoted regex,
// '[0-9]{0,4}') is not its own. The only other expansions that may stand in the text are a bare $name inside a plain
// `[[ ... ]]`, a `"$name"` that is a redirection target, and one that stat / shasum reads. With any other the wide reading
// stays and every `}'` counts: a value may run (`eval "$x"`, zsh `[[ ${(e)x} ]]`, bash `${x@P}`), and an empty one leaves
// the send behind it (`$x curl .. -d '{..}'`).
const REF_APART = /^[ \t]*\w+=\$\{\w+(?:(?:%%?|##?)[\w*/.]+)?\}[ \t]*$|(?:^|[;&|])[ \t]*\[\[[ \t][\w \t!$&=/.-]*\$\{\w+(?:(?:%%?|##?)[\w*/.]+)?\}[ \t]+\]\]/gm
const PLAIN_TEST = /\[\[[ \t][\w \t!$&=/.-]*[ \t]\]\]/g
const READER = String.raw`(?:/usr/bin/)?(?:stat|shasum)(?:[ \t]+[\w%-]+){0,4}[ \t]+"\$\w+"`
const PLAIN_ARG = new RegExp(String.raw`>[ \t]*"\$\w+"|\$\(${READER}\)|^${READER}[ \t]*$`, 'gm')
const LOOSE_EXPANSION = /\$(?=[^\s'])|`/
function refMayTouchQuote(flat) {
  if (!flat.includes("}'") || !flat.includes('${')) return false
  return [REF_APART, PLAIN_TEST, PLAIN_ARG].reduce((t, re) => t.replace(re, ' '), flat).search(LOOSE_EXPANSION) >= 0
}
// card a2a73649: `ssh <plain options> user@192.0.2.7 '... bash --noprofile --norc -s' <<'TAG'` at the very start of the
// command: the destination word has the shape of an address, and it alone made a read-only heredoc with a `$'` or a `}'` in it a
// send. The word is set aside ONLY when the whole body is read to its end and every command in it is one of the read-only
// forms below; whatever the reader does not follow (another program, a program word from a variable, eval, a backtick, `<(`,
// another redirection, a comment) keeps the old answer. The options name no program, the host is an IPv4 number, never a name.
const SSH_DEST = /^(ssh(?:[ \t]+(?:-T|-F[ \t]+none|-[ip][ \t]+[\w~/.-]+|-o[ \t]+(?!\w*[Cc][Oo][Mm][Mm][Aa][Nn][Dd]=)\w+=\w+))*[ \t]+)\w[\w-]*@(?:\d{1,3}\.){3}\d{1,3}(?=[ \t]+\S)/
const SSH_BODY = /^[ \t]+'(?:(?!PATH=|IFS=|ENV=|BASH|LD_|SHELLOPTS=|PS4=|PY=(?!\/usr\/bin\/python3(?:\.\d+)? ))[A-Z_]+=[\w./-]+ )*bash --noprofile --norc -s' <<'(\w+)'\n/
// The simple commands of a shell text as word lists (an expansion reads as \0, a quoted heredoc body hangs on its command),
// or null for anything not followed. One pass; $( ) and ( ) are read as commands of their own.
// card d7e5da6a: the operators of TEST_EVALUATES read their operand as arithmetic or as a name with a subscript, and a $( ) in a
// subscript runs even out of single quotes: `[[ 1 -eq 'a[$(cmd)]' ]]`, `test -v 'a[$(cmd)]'`.
const TEST_EVALUATES = /^-(?:eq|ne|lt|le|gt|ge|v|R)$/
// card 21d0baa4: names the shell reads a value of as arithmetic, or keeps a number in: `RANDOM='a[$(cmd)]'` runs cmd, and so does
// `for RANDOM in`. Card 50b0ee1b: a ~ stands for the value of HOME, PWD or OLDPWD, so no text gives these one.
const SPECIAL_NAME = /^(?:S?RANDOM|OPTIND|HISTCMD|BASHPID|LINENO|SECONDS|EPOCH(?:SECONDS|REALTIME)|E?UID|PPID|HOME|(?:OLD)?PWD)(?==|$)/
// a value with a subscript that runs something, for a name that may be a number all the same
const SUBSCRIPT_RUNS = /\[[^]*(?:\$[({\w]|`)/
// card f874cc69: a function name stands for its body only where the definition has run for certain: earlier in the same list of
// commands or in one around it (the text, a ( ), a $( ), a case arm), with no if, loop, group or function around it in that list,
// no && || | before it and no & | after it. Anywhere else the name is the program of that name. A shell looks these names up
// before its functions, some only in posix mode:
const NO_FUNCTION = /^(?:break|continue|eval|exec|exit|export|readonly|return|set|shift|source|times|trap|unset|time|coproc|function|select|in|if|then|else|elif|fi|do|done|while|until|for|case|esac)$/
const BLOCK_END = { if: 'fi', while: 'done', until: 'done', for: 'done', '{': '}' }
// card f5c9b886: the text is read as written. A backslash at the end of a line joins two lines for the shell, but not in single quotes
// and not in a quoted heredoc: `cat <<'H'`, `x\`, `H` ends there, and the next line is a command. The reader takes a joined line
// between two words only (a blank before the backslash); one inside a word or in double quotes is not followed.
function shellCommands(text, outer) { // outer: the functions known around a case arm
  const cmds = []
  let defs = outer ?? new Set() // of the list being read
  let i = 0, nest = 0
  const KEY = new Set(['if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', '!', '{', '}', 'esac'])
  // a word from i: its value (quotes taken off), whether an expansion stands in it, and `bare`: outside quotes there is an expansion,
  // a brace, a file pattern or a ~, so the shell may hand on more words or other ones (`{-v,x}`, `?v`, ~ and x=a:~ with HOME=-v); $( ) is read as commands of its own
  function word() {
    let v = '', dyn = false, quoted = false, bare = false
    for (;;) {
      const c = text[i]
      if (c === undefined || /[\s;&|()<>]/.test(c)) break
      if (c === '`' || text.startsWith('\\\n', i)) return null
      if (c === '\\') { v += text[i + 1] ?? ''; i += 2; quoted = true; continue }
      if (c === "'") { const e = text.indexOf("'", i + 1); if (e < 0) return null; v += text.slice(i + 1, e); i = e + 1; quoted = true; continue }
      if (c === '"') {
        i++; quoted = true
        while (text[i] !== '"') {
          if (text[i] === undefined || text[i] === '`' || text.startsWith('\\\n', i)) return null
          if (text[i] === '\\') { v += text[i + 1] ?? ''; i += 2; continue }
          if (text[i] === '$') { if (!dollar()) return null; dyn = true; v += '\0'; continue }
          v += text[i++]
        }
        i++; continue
      }
      if (c === '$') {
        if (text.startsWith("$'\\n'", i)) { v += '\n'; i += 5; quoted = true; continue }
        if (text[i + 1] === "'" || text[i + 1] === '"') return null
        if (!dollar()) return null
        dyn = bare = true; v += '\0'; continue
      }
      if (/[{}*?[~]/.test(c)) bare = true
      v += c; i++
    }
    return { v, dyn, quoted, bare }
  }
  const joinedLine = () => text.startsWith('\\\n', i) && /[ \t\n]/.test(text[i - 1] ?? ' ')
  function dollar() { // at a $: a plain name, ${name} / ${name:-}, or $( commands )
    const m = /^\$(?:\w+|\{\w+(?::-)?\})/.exec(text.slice(i, i + 80))
    if (m) { i += m[0].length; return true }
    if (text.startsWith('$((', i)) return false
    if (text.startsWith('$(', i)) { i += 2; return list(')') }
    if (/[\s"]/.test(text[i + 1] ?? ' ')) { i++; return true } // a lone $
    return false
  }
  function list(end) { // commands up to `end` (undefined: the end of the text)
    if (++nest > 200) return false // a count of the lists read, so a deep nest ends here and not on the stack
    let cur = [], here = [], start = true
    const open = [] // the words that close the blocks around this place, 'def' for a function
    const around = defs
    defs = new Set(around)
    const close = () => { if (cur.length) cmds.push(cur); cur = []; start = true }
    for (;;) {
      const c = text[i]
      if (c === undefined) { close(); return end === undefined && !open.length }
      if (c === ' ' || c === '\t') { i++; continue }
      if (joinedLine()) { i += 2; continue }
      if (c === '\n') {
        const joined = cur.joined && !cur.length && !cur.env // a && at the end of a line goes on in the next one
        close(); i++; cur.joined = joined
        for (const tag of here) { // a quoted heredoc: its body is kept as one word of the command it feeds
          const e = text.indexOf('\n' + tag.t + '\n', i - 1)
          const last = e < 0 && text.endsWith('\n' + tag.t) ? text.length - tag.t.length - 1 : e
          if (last < 0) return false
          tag.cmd.body = text.slice(i, Math.max(i, last)); i = last + 1 + tag.t.length
        }
        here = []; continue
      }
      if (c === '#' ) return false
      if (c === ')') { close(); i++; defs = around; return end === ')' && !open.length }
      if (c === '(') { if (!start || text[i + 1] === '(') return false; i++; // (( )) is arithmetic
        if (!list(')')) return false; continue }
      if (text.startsWith('[[ ', i) && start) { // a test: its $( ) are commands, its operators are not
        i += 3
        for (;;) {
          while (/[ \t]/.test(text[i] ?? '') || joinedLine()) i += text[i] === '\\' ? 2 : 1
          if (text.startsWith(']]', i)) { i += 2; break }
          if (text.startsWith('&&', i) || text.startsWith('||', i)) { i += 2; continue }
          if (text[i] === '<' || text[i] === '>' || text[i] === '(' || text[i] === ')' || text[i] === '\n' || text[i] === ';' || text[i] === '&') return false
          if (!testWord()) return false
        }
        cur = [{ v: '[[', dyn: false }]; start = false; continue
      }
      if (c === ';' || c === '|' || c === '&') { close(); i++; cur.joined = c !== ';'; continue }
      const redir = /^(?:\d?>&\d|\d?>\/dev\/null|<<'(\w+)'|<[ ]?(\/proc\/1\/cmdline)(?=\s))/.exec(text.slice(i, i + 60))
      if (redir) { i += redir[0].length; if (start) cur.env = true; if (redir[1]) here.push({ t: redir[1], cmd: cur }); continue }
      if (c === '<' || c === '>') return false
      const at = i, w = word()
      if (w === null || i === at) return false
      if (start && !w.quoted && !w.dyn && (KEY.has(w.v) || w.v === 'for' || w.v === 'case')) {
        if (cur.env) return false // after NAME=VALUE or a redirection the shell takes it as a program name
        if (BLOCK_END[w.v]) open.push(BLOCK_END[w.v])
        else if (/^(?:fi|done|\}|esac)$/.test(w.v)) {
          const last = open.pop()
          if (last === 'def' ? w.v !== '}' || !/^[ \t]*(?:[;\n]|$)/.test(text.slice(i, i + 200)) : last !== w.v) return false
        }
      }
      if (start && !w.quoted && !w.dyn && KEY.has(w.v)) continue
      if (start && w.v === '[[') return false // a test with a tab or a newline after its [[: not read above
      if (start && w.v === 'case' && !w.quoted) { if (!caseBlock()) return false; close(); continue }
      if (start && !w.quoted && !w.dyn && text.startsWith('()', i)) {
        const body = /^\(\)[ \t\n]*\{(?=[ \t\n])/.exec(text.slice(i, i + 200))
        if (!body || cur.env || !/^\w+$/.test(w.v) || NO_FUNCTION.test(w.v)) return false
        if (!open.length && !cur.joined) defs.add(w.v)
        open.push('def'); i += body[0].length; continue
      }
      if (start && /^\w+=/.test(text.slice(at)) && !/^(?:PATH|IFS|BASH_ENV|ENV|LD_\w+|DYLD_\w+)=/.test(text.slice(at))) {
        if (text[i] === '(' || SPECIAL_NAME.test(w.v) || SUBSCRIPT_RUNS.test(w.v)) return false // NAME=( ): a subscript in it is arithmetic
        cur.env = true; continue
      }
      w.src = text.slice(at, i)
      if (!cur.length) cur.known = defs.has(w.v)
      cur.push(w); start = false
    }
  }
  function testWord() { // inside [[ ]]: a word, where a pattern may hold ( ) and |
    const at = i
    while (text[i] !== undefined && !/[\s;&<>]/.test(text[i])) {
      if (/[()|]/.test(text[i])) { i++; continue }
      const p = i, w = word()
      if (w === null || i === p || TEST_EVALUATES.test(w.v)) return false
    }
    return i > at
  }
  function caseBlock() { // case WORD in  'a') list ;; ... esac
    while (text[i] === ' ') i++
    if (word() === null || !text.startsWith(' in\n', i)) return false
    i += 4
    for (;;) {
      while (/\s/.test(text[i] ?? '')) i++
      if (text.startsWith('esac', i)) { i += 4; return true }
      const m = /^(?:'[^'\n]*'|\*|[\w|-]+)\)/.exec(text.slice(i, i + 200))
      if (!m) return false
      i += m[0].length
      const e = text.indexOf(';;', i)
      if (e < 0) return false
      const sub = shellCommands(text.slice(i, e), defs)
      if (sub === null) return false
      cmds.push(...sub.cmds); i = e + 2
    }
  }
  return list(undefined) ? { cmds } : null
}
const noProgramIn = (s) => !/[\\`]|\bprogram\b/i.test(s) // psql: no \! \o \g, no COPY ... TO PROGRAM
function awkOnlyReads(args) {
  const text = args.filter((w) => !/^-F.$/.test(w.v))
  if (text.some((w) => w.dyn && w !== text.at(-1)) || text.some((w, n) => n < 1 && (w.dyn || w.v.startsWith('-')))) return false
  if (text[0]?.bare) return false // {-f,x} is an option
  const p = text[0]?.v ?? ''
  if (/\\"|\bsystem\b|\bgetline\b|@/.test(p) || [...p.matchAll(/"([^"]*)"/g)].some((m) => m[1].includes('/'))) return false
  return !/>|(?<!\|)\|(?!\|)/.test(p.replace(/\/\^(?:\\.|[^/\\\n])*\//g, ' '))
}
const PY_READS = /^import (?:(?:datetime|hashlib|json|os|pathlib|re|stat|subprocess|sys|importlib\.metadata as md)(?:, ?|$))+$/
// card 76741322: the only uses of `os` and `subprocess` that are known, each to the letter: a directory opened read-only and
// listed, and one `systemctl list-timers` call with all of its arguments. They are taken out of the text; an `os`, a
// `subprocess` or a `flags` that is left (another program or flag, a new name for the module) keeps the old answer.
// card 5475bbcf: `import importlib.metadata` binds `importlib` itself, and `md` has an `import_module` of its own, so the
// one import form is `as md` and its one use is the list of installed packages.
const PY_READ_CALLS = [
  /^import .*$/gm,
  /^    flags = os\.O_DIRECTORY \| os\.O_NOFOLLOW \| os\.O_RDONLY$/gm,
  /\bos\.open\((?:'\/', flags|part, flags, dir_fd=fd)\)/g,
  /\bos\.(?:close|scandir)\(fd\)/g,
  /\bsubprocess\.run\(\['\/usr\/bin\/systemctl', 'list-timers', '--all', '--no-pager', '--no-legend', '--output=json'\],\n +stdin=subprocess\.DEVNULL, stdout=subprocess\.PIPE, stderr=subprocess\.DEVNULL,\n +timeout=\d+, check=True, env=\{'PATH':'\/usr\/bin:\/bin', 'LC_ALL':'C'\}\)/g,
  /\bsubprocess\.SubprocessError\b/g,
  /\bmd\.distributions\(path=\[str\(base\)\]\)/g,
]
// card 49134a01: the words a read-only python part may use, a closed list taken from the blocks in use. A word that is not on it
// (a builtin, a keyword, an attribute) keeps the deny: `EntryPoint.load`, `read_text`, `Path.touch` or `rename` are not here.
const PY_WORDS = new Set(('and as continue def elif else except finally for if in is not or return try with True False None ' +
  'FileNotFoundError OSError RecursionError ValueError bool dict enumerate float int isinstance len list next open print sorted str type ' +
  'datetime hashlib json pathlib re stat sys').split(' '))
const PY_ATTRS = new Set(('Path S_ISDIR S_ISLNK S_ISREG append argv datetime executable fromtimestamp get hexdigest is_file is_symlink ' +
  'isoformat load loads lower metadata name parent read_bytes replace sha256 split st_mode st_mtime st_size startswith stat stdout strip sub ' +
  'timezone utc version version_info').split(' '))
// Every other builtin of python 3.9 - 3.15. A text may name its own values freely, but not with one of these: a value bound in one
// scope would hide the builtin that the same word means in another.
const PY_BUILTINS = new Set(('ArithmeticError AssertionError AttributeError BaseException BaseExceptionGroup BlockingIOError ' +
  'BrokenPipeError BufferError BytesWarning ChildProcessError ConnectionAbortedError ConnectionError ConnectionRefusedError ' +
  'ConnectionResetError DeprecationWarning EOFError Ellipsis EncodingWarning EnvironmentError Exception ExceptionGroup FileExistsError ' +
  'FloatingPointError FutureWarning GeneratorExit IOError ImportCycleError ImportError ImportWarning IndentationError IndexError InterruptedError ' +
  'IsADirectoryError KeyError KeyboardInterrupt LookupError MemoryError ModuleNotFoundError NameError NotADirectoryError NotImplemented ' +
  'NotImplementedError OverflowError PendingDeprecationWarning PermissionError ProcessLookupError PythonFinalizationError ReferenceError ' +
  'ResourceWarning RuntimeError RuntimeWarning StopAsyncIteration StopIteration SyntaxError SyntaxWarning SystemError SystemExit TabError ' +
  'TimeoutError TypeError UnboundLocalError UnicodeDecodeError UnicodeEncodeError UnicodeError UnicodeTranslateError UnicodeWarning ' +
  'UserWarning Warning ZeroDivisionError _IncompleteInputError abs aiter all anext any ascii bin breakpoint bytearray bytes callable chr classmethod compile ' +
  'complex copyright credits delattr dir divmod eval exec exit filter format frozendict frozenset getattr globals hasattr hash help hex id input ' +
  'issubclass iter license locals map max memoryview min object oct ord pow property quit range repr reversed round sentinel set setattr slice ' +
  'staticmethod sum super tuple vars zip').split(' '))
// One token: blanks, a plain or b / r string on one line, a name, a number, a sign. An f-string, a triple quote, a comment, `:=`, `**`,
// `@` and the like are no token here. A name right before a quote is a string prefix that is not known.
const PY_TOKEN = /[ \n]+|(?:[bB][rR]?|[rR][bB]?)?(?:'[^'\n]*'(?!')|"[^"\n]*"(?!"))|[A-Za-z_]\w*(?!['"\w])|\d+(?:\.\d+)?(?![\w.])|[<>=!]=|:(?!=)|\*(?!\*)|[-+/%<>=.,;()[\]{}]/y
// card 27e6ae1e: a name is given in few ways: NAME = / NAME, NAME = / NAME += / NAME[KEY] = at the start of a statement, `as NAME`,
// `for NAMES in`. No target is an attribute (`h.lower = g` makes a `lower()` of its own), is in brackets, has an annotation or a
// star, and none is a word of the lists above.
const PY_BLOCK = new Set('def elif else except finally for if try with'.split(' '))
const PY_NAME = /^[A-Za-z_]\w*$/
const PY_TEXT = /^[rR]?['"]/
function pythonTargetsKnown(toks, starts) {
  const free = (n) => PY_NAME.test(n) && !PY_WORDS.has(n) && !PY_BUILTINS.has(n)
  const target = (part) => {
    if (part.length === 4 && part[1] === '[' && part[3] === ']') return free(part[0]) && (PY_NAME.test(part[2]) || PY_TEXT.test(part[2]) || /^\d+$/.test(part[2]))
    if (part.length === 2 && /^[-+]$/.test(part[1])) return free(part[0])
    return part.length > 0 && part.every((t, k) => (k % 2 ? t === ',' : free(t)))
  }
  for (let i = 0; i < toks.length; i++) {
    if (toks[i] === 'as' && !(free(toks[i + 1]) && /^[:,)]$/.test(toks[i + 2] ?? ''))) return false
    if (toks[i] === 'for') for (let k = i + 1; toks[k] !== 'in'; k++) if (!(toks[k] === ',' || toks[k] === '(' || toks[k] === ')' || free(toks[k] ?? ''))) return false
  }
  let depth = 0
  let from = 0 // where the statement, or the next target of it, starts
  let head = false // in the head of a block, up to its colon
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]
    if (starts.has(i)) { if (head) return false; from = i; head = PY_BLOCK.has(t) }
    if (/^[([{]$/.test(t)) depth++
    else if (/^[)\]}]$/.test(t)) { if (--depth < 0) return false }
    else if (depth === 0 && t === ':') { if (!head) return false; head = false; from = i + 1 }
    else if (depth === 0 && t === ';') from = i + 1
    else if (depth === 0 && t === '=') { if (head || !target(toks.slice(from, i))) return false; from = i + 1 }
  }
  return depth === 0 && !head
}
function pythonWordsKnown(body) {
  const toks = []
  const starts = new Set([0]) // the tokens that start a line outside brackets
  let depth = 0
  for (let i = 0; i < body.length;) {
    PY_TOKEN.lastIndex = i
    const m = PY_TOKEN.exec(body)
    if (!m) return false
    i += m[0].length
    if (/^[([{]$/.test(m[0])) depth++
    if (/^[)\]}]$/.test(m[0])) depth--
    if (m[0].trim()) toks.push(m[0])
    else if (depth === 0 && m[0].includes('\n')) starts.add(toks.length)
  }
  const isName = (t) => /^[A-Za-z_]\w*$/.test(t ?? '')
  const at = (i, ...want) => want.every((w, k) => (w instanceof RegExp ? w.test(toks[i + k] ?? '') : toks[i + k] === w))
  const own = new Set() // the names the text gives: NAME =, as NAME, def NAME(NAMES), for NAMES in
  for (let i = 0; i < toks.length; i++) {
    if (isName(toks[i]) && toks[i - 1] !== '.' && toks[i + 1] === '=') own.add(toks[i])
    if (toks[i] === 'as' && isName(toks[i + 1])) own.add(toks[i + 1])
    const end = { def: ')', for: 'in' }[toks[i]]
    if (end) for (let k = i + 1; k < toks.length && toks[k] !== end; k++) if (isName(toks[k])) own.add(toks[k])
  }
  // card 582be950: a parameter after a call in the head (`def f(a: g(), json)`) is a name too. It is only held against the lists,
  // it is not one of `own`: that would let more through.
  const inHeads = []
  for (let i = 0; i < toks.length; i++) {
    if (toks[i] !== 'def') continue
    let open = 0
    for (let k = i + 1; k < toks.length; k++) {
      if (/^[([{]$/.test(toks[k])) open++
      else if (/^[)\]}]$/.test(toks[k]) && --open <= 0) break
      else if (isName(toks[k])) inHeads.push(toks[k])
    }
  }
  if ([...own, ...inHeads].some((n) => PY_WORDS.has(n) || PY_BUILTINS.has(n))) return false
  if (!pythonTargetsKnown(toks, starts)) return false
  return toks.every((t, i) => {
    if (t === '.') return PY_ATTRS.has(toks[i + 1])
    if (!isName(t)) return true
    if (toks[i - 1] === '.') {
      if (t === 'load') return at(i - 2, 'json') && toks[i - 3] !== '.' // an EntryPoint has a load() too, and it imports
      if (t === 'replace') return at(i - 5, '.', 'lower', '(', ')', '.', 'replace', '(', PY_TEXT, ',', PY_TEXT, ')') // on a string; Path.replace moves a file
      return true
    }
    if (t === 'open') return at(i, 'open', '(', 'sys', '.', 'argv', '[', '1', ']', ',', "'rb'", ')') // under another name it would write
    if (t === 'type') return at(i, 'type', '(', /^[A-Za-z_]\w*$/, ')', /^(?:is|not|in|==|!=)$/) // compared, never called: type() makes classes
    return PY_WORDS.has(t) || own.has(t)
  })
}
function pythonOnlyReads(text) {
  if (/[^\n\x20-\x7e]/.test(text)) return false // python reads a full-width letter in a name as the plain one
  if (text.split('\n').some((l) => /\bimport\b/.test(l) && !PY_READS.test(l))) return false
  const body = PY_READ_CALLS.reduce((t, re) => t.replace(re, ' 0 '), text)
  if (/\b(?:subprocess|flags|importlib|md)\b/.test(body)) return false
  if (/\b(?:_getframe|f_(?:builtins|globals|locals|back)|(?:tb|gi|cr)_frame)\b/.test(body)) return false // a frame holds every builtin
  if (/__|\\|\b(?:os|exec|exec[lv]\w*|(?:posix_)?spawn\w*|eval|compile|getattr|globals|locals|vars|modules|system|popen|write\w*|unlink|breakpoint|input)\b/.test(body)) return false
  if (![...body.matchAll(/\bopen\s*\(/g)].every((m) => /^open\(sys\.argv\[1\],'rb'\)/.test(body.slice(m.index)))) return false
  return pythonWordsKnown(body)
}
const PG_ENV = /^(?:PATH=\/usr\/local\/bin:\/usr\/bin:\/bin|LC_ALL=C|PGPASSFILE=[\w/.-]+|PGCONNECT_TIMEOUT=\d+|PGOPTIONS=[\w =-]*default_transaction_read_only=on[\w =-]*)$/
const PG_ARGS = /^psql -X -w -qAt -1 -P pager=off -v ON_ERROR_STOP=1 -h \/var\/run\/postgresql -p \d+ -U \w+ -d \w+ -f -$/
function dockerOnlyReads(args, depth) {
  const v = args.map((w) => w.v)
  if (args[0]?.dyn) return false
  if (['inspect', 'logs', 'info', 'ps'].includes(v[0])) return true
  if (v[0] === 'image') return v[1] === 'inspect'
  if (v[0] !== 'exec' || args.some((w) => w.bare)) return false // more words before the program would be another program
  let k = 1
  if (v[k] === '-i') k++
  if (v[k] !== '--user' || !/^\w+$/.test(v[k + 1] ?? '')) return false
  k += 3 // --user NAME CONTAINER
  if (args[k - 1]?.v.startsWith('-') || args.slice(k).some((w) => w.dyn)) return false
  if (v[k] === 'sh') return v[k + 1] === '-ec' && args.length === k + 3 && depth < 1 && onlyReads(v[k + 2], depth + 1)
  if (v[k] !== '/usr/bin/env' || v[k + 1] !== '-i') return false
  k += 2
  while (PG_ENV.test(v[k] ?? '')) k++
  return PG_ARGS.test(v.slice(k).join(' '))
}
const any = () => true
// `test`: WORD, -f WORD or WORD = WORD, with a ! before it. The operator is written out, and no word splits into more of them.
function testOnlyCompares(args) {
  const a = args[0]?.v === '!' ? args.slice(1) : args
  if (a.length < 1 || a.length > 3 || a.some((w) => w.bare)) return false
  if (a.length === 1) return true
  const op = a.length === 2 ? a[0] : a[1]
  return !op.dyn && (a.length === 2 ? /^-[bcdefghkLnOGprsSuwxz]$/ : /^(?:==?|!=)$/).test(op.v)
}
const first = (...names) => (args) => !args[0]?.dyn && names.includes(args[0]?.v)
// `local NAME` / `local NAME=VALUE` as written: `-i` reads the value as arithmetic, `-n` and a quoted name can hold a subscript.
const localOnlyNames = (args) => args.every((w) => /^\w+(?:=|$)/.test(w.src) && !SPECIAL_NAME.test(w.v))
const forPlainName = (args) => !args[0]?.dyn && !SPECIAL_NAME.test(args[0]?.v ?? '')
const READ_FORMS = new Map(Object.entries({
  '[[': (a) => a.length === 0, test: testOnlyCompares, for: forPlainName, local: localOnlyNames, exit: any, return: any, cat: any, df: any, findmnt: any, getconf: any, id: any,
  sha256sum: any, stat: any, tr: any, uname: any, wc: any, awk: awkOnlyReads,
  set: (a) => a.every((w) => /^(?:-eu|-o|pipefail)$/.test(w.v)),
  // the format is written out, with conversions of a closed list: %n and `-v` give a value to a name, and the name can hold a subscript
  printf: (a) => a.every((w) => !/\\(?!n)|`|\bprogram\b/i.test(w.v)) && !a[0]?.dyn && !a[0]?.bare && !a[0]?.v.startsWith('-') && !/%/.test(a[0]?.v.replace(/%(?:%|[-+ #0-9.*]*(?:hh?|ll?|[jztL])?[sdiuxXocbqfFeEgGaA])/g, '') ?? ''),
  date: (a) => a[0]?.v === '-u' && a.slice(1).every((w) => !w.bare && w.v.startsWith('+')),
  command: (a) => a.length === 2 && a[0].v === '-v',
  ss: (a) => a[0]?.v === '-H' && a[1]?.v === '-ltn' && a.slice(2).every((w) => !w.bare && !w.v.startsWith('-')),
  swapon: (a) => a.length > 0 && a.every((w) => /^--(?:noheadings|show(?:=\w+)?)$/.test(w.v)),
  busctl: first('get-property'), loginctl: first('show-user'), openssl: first('version'), systemctl: first('show', '--version'),
  'systemd-analyze': first('cat-config'), timedatectl: first('show'),
}))
// card 635d3312: "$PY" is the one variable that may name the interpreter, and only where the text gives it no value but
// /usr/bin/python3. A name put together at run time (`local "$a$b=/bin/sh"`, a `local -n`, a `printf $v`) is no read form at
// all. A PY the text does not set is the remote account's own.
function pyVariableKnown(text, cmds) {
  const rest = text.replace(/\$\{PY:-\}|\$PY\b/g, ' ').replace(/(?<![^\s;(])PY=\/usr\/bin\/python3(?:\.\d+)?(?![^\s;)])/g, ' ')
  if (/\bPY\b/.test(rest)) return false
  return cmds.every((words) => !words.some((w) => /\bPY\b/.test(w.v)))
}
function onlyReads(text, depth = 0) {
  if (text.length > 20000) return false
  const read = shellCommands(text)
  return read !== null && read.cmds.length > 0 && read.cmds.every((words) => {
    const [head, ...args] = words
    const line = args.map((w) => w.v)
    if ((head.dyn ? head.src === '"$PY"' && pyVariableKnown(text, read.cmds) : /^\/usr\/bin\/python3(?:\.\d+)?$/.test(head.v))) {
      if (line.slice(0, 3).join(' ') !== '-I -S -B') return false
      if (line[3] === '--version') return !head.dyn && line.length === 4
      return line[3] === '-' && line.length <= 5 && words.body !== undefined && pythonOnlyReads(words.body)
    }
    if (head.dyn || (words.body !== undefined && !noProgramIn(words.body))) return false
    if (head.v === 'docker') return dockerOnlyReads(args, depth)
    if (READ_FORMS.has(head.v)) return READ_FORMS.get(head.v)(args)
    return words.known // a function of this text: its body was read with the rest
  })
}
// The command with the ssh destination set aside, or as it is. `flat` is `cmd` with its lines joined. The local shell joins no line
// of the quoted heredoc, so the body is read as written too (card f5c9b886), and both readings have to be read-only.
function withoutReadOnlySshDest(flat, cmd) {
  const m = SSH_DEST.exec(flat)
  if (!m) return flat
  const rest = flat.slice(m[0].length)
  const b = SSH_BODY.exec(rest)
  if (!b || !rest.endsWith(`\n${b[1]}`)) return flat
  const body = rest.slice(b[0].length, rest.length - b[1].length - 1)
  if (body.split('\n').includes(b[1]) || !onlyReads(body)) return flat
  const head = /^(?:[^\\\n]|(?<=[ \t])\\\n)*\n/.exec(cmd)?.[0]
  if (head?.replaceAll('\\\n', '') !== m[0] + b[0] || !cmd.endsWith(`\n${b[1]}`)) return flat
  const written = cmd.slice(head.length, cmd.length - b[1].length - 1)
  if (written !== body && (written.split('\n').includes(b[1]) || !onlyReads(written))) return flat
  const out = `${m[1]}host${rest}`
  return ansiCViews(out).some(sendMarkText) ? flat : out
}
function ansiCSendMark(cmd) {
  const whole = cmd.replaceAll('\\\n', '')
  // `${d}'...` with d=$ is a $' the shell builds at runtime (G08x): a braced reference closed right before a quote counts too
  if (!whole.includes("$'") && !refMayTouchQuote(whole)) return false
  const flat = withoutReadOnlySshDest(whole, cmd)
  const bare = flat.replace(/["'\\]/g, '')
  if (ANSI_C_ADDRESS_FLAG.test(bare) || hasEmailShape(bare)) return true
  // card 276b9996: the decoded views. Intended difference from the python twin, which takes a bare `@domain.tld`: a
  // local part is wanted here, so `@app.route` in a heredoc next to a `$'\n'` is not a false deny for a sub-agent.
  return flat.includes("$'") && ansiCViews(flat).some((t) => ANSI_C_ADDRESS_FLAG.test(t) || hasEmailShape(t, LOCAL_PART_OR_EXPANSION))
}

// The texts a mark is looked for in (mirrors _ansi_c_views): as written, quote / backslash / # characters taken out,
// each $'...' decoded on its own (up to its own closing quote) with the pieces joined, and the line with them in place.
function ansiCViews(flat) {
  const each = [], inplace = []
  let cur = 0, starts = 0
  for (let i = flat.indexOf("$'"); i >= 0 && starts < 128; i = flat.indexOf("$'", i + 2)) {
    starts++
    const e = ansiCEnd(flat, i)
    const body = ansiCDecode(flat.slice(i + 2, e >= 0 ? e : flat.length))
    each.push(body)
    if (i >= cur) {
      inplace.push(flat.slice(cur, i), body)
      cur = e >= 0 ? e + 1 : flat.length
    }
  }
  inplace.push(flat.slice(cur))
  return [flat, ...[flat, each.join(' '), inplace.join('')].map((t) => t.replace(ANSI_C_STRIP, ''))]
}

// Whole-line brace expansion (mirrors _brace_expand_once / _brace_expand). The class spells out python's `\s` and not
// JS's: \x1c-\x1f and \x85 end a brace word here as there, \ufeff does not.
const BRACE_CLOSE = /\{([^\t\n\v\f\r\x1c-\x1f \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000'"{}]*)\}/g
const BRACE_STOP = ' \t\n\r\'"'
// Two brace words bash leaves alone, and python (no quote model) expands: an escaped `\{`, and a url that is one quoted
// word (`curl -g "https://{a,b}/x"`, pinned for this twin by Brainy 15965). Not where the words are read by a shell again.
const READ_AGAIN = /\b(?:eval|ssh|watch|parallel|emulate|su)\b|\s-[A-Za-z]*c\b|\|\s*(?:[\w.\/-]*\/)?(?:ba|da|k|z)?sh\b/
const BRACE_URL = /^https?:\/\//i

// Every `{a,b}` word expanded as bash does, prefix and suffix kept (`x{a,b}y` -> `xay xby`). Linear: the prefix walks
// back no further than the cursor, the suffix forward to a blank or quote and the cursor jumps over it. budget =
// [bytes left, words left], checked before a group is joined; a group over it stays as written and capped is true.
function braceExpandOnce(cmd, budget) {
  const out = [], literal = !READ_AGAIN.test(cmd)
  let cur = 0
  for (const m of cmd.matchAll(BRACE_CLOSE)) {
    if (m.index < cur || !m[1].includes(',')) continue
    if (literal && cmd[m.index - 1] === '\\' && cmd[m.index - 2] !== '\\') continue
    let a = m.index
    while (a > cur && !BRACE_STOP.includes(cmd[a - 1]) && cmd[a - 1] !== '{' && cmd[a - 1] !== '}') a--
    const end = m.index + m[0].length
    let b = end
    while (b < cmd.length && !BRACE_STOP.includes(cmd[b])) b++
    const q = cmd[a - 1]
    if (literal && (q === '"' || q === "'") && cmd[b] === q && BRACE_URL.test(cmd.slice(a, a + 8))
      && (a === 1 || /\s/.test(cmd[a - 2])) && (b + 1 === cmd.length || /[\s;|&)<>]/.test(cmd[b + 1]))) {
      out.push(cmd.slice(cur, b)) // the whole word is passed over, so a run of groups in it is read once
      cur = b
      continue
    }
    const alts = m[1].split(',')
    const grew = m[1].length + alts.length * (m.index - a + b - end) - (b - a)
    if (alts.length > budget[1] || grew > budget[0]) {
      out.push(cmd.slice(cur))
      return [out.join(''), true]
    }
    budget[0] -= grew
    budget[1] -= alts.length
    const pre = cmd.slice(a, m.index), suf = cmd.slice(end, b)
    out.push(cmd.slice(cur, a), alts.map((alt) => pre + alt + suf).join(' '))
    cur = b
  }
  out.push(cmd.slice(cur))
  return [out.join(''), false]
}

// [the text with its brace words expanded, whether the bound was hit]
function braceExpand(cmd) {
  const budget = [4 * cmd.length + 4096, 4096]
  for (let round = 0; round < 4; round++) { // nested or chained words: a few rounds
    const [next, capped] = braceExpandOnce(cmd, budget)
    if (capped) return [next, true]
    if (next === cmd) break
    cmd = next
  }
  return [cmd, false]
}

const sendMarkText = (t) => ANSI_C_ADDRESS_FLAG.test(t) || hasEmailShape(t, LOCAL_PART_OR_EXPANSION) || FALLBACK_LITERALS.test(t) || CURL_ANY_HOST.test(t)

function isSendInvocationLine(cmd, depth = 0, inheritedNames = null) {
  if (ansiCSendMark(cmd)) return true // ANSICQUOTE1127
  // FLEETTOFLAG1025 v4: the fleet-agent exception is decided on the WHOLE line; a wrapper body (depth > 0) can only tighten it.
  // A module-level flag is enough: the hook is one process per tool call, and the evaluation is single-threaded.
  lineExemptOk = (depth === 0 || lineExemptOk) && lineClean(cmd)
  // CCDA9C57 (N3): the name environment of the WHOLE line (a copy of the one around a nested string),
  // built before any segment is judged -- see the block at ASSIGN_PREFIX.
  const readings = []
  for (const comments of [true, false]) {
    try { readings.push(segmentsTokens(cmd, comments)) } catch { readings.push(null) }
  }
  let names
  let base = null
  let bare = null
  let flat = null
  if (cmd.includes('$') || cmd.includes('`')) { // no `$` or backtick: no program word names a variable, nothing to collect
    names = newNames(inheritedNames)
    for (const k of ALWAYS_RUNTIME) names.rt.add(k) // CCDA9C57-R1 (A3)
    if (POSITIONAL_SET.test(cmd)) for (const k of POSITIONALS) names.rt.add(k)
    for (const segs of readings) if (segs) collectNames(segs, names)
    // CCDA9C57 (N4b): the flat reading too -- `x=a$(date)b` is a literal `x=a` to the segmenter, but the
    // name holds a runtime value (`x=a$__SUBST__b` there).
    bare = stripHeredocBodies(cmd)
    flat = flattenSubstitutions(bare)
    if (flat !== bare) {
      for (const comments of [true, false]) {
        try { collectNames(segmentsTokens(flat, comments), names) } catch { /* unparseable reading */ }
      }
    }
    for (const pm of cmd.matchAll(PARAM_ASSIGN)) names.rt.add(pm[1])
    if (names.rt.has('IFS')) names.rt.add(IFS_SET)
    finalizeNames(names)
    base = REEXEC.test(cmd) ? null : newNames(inheritedNames) // the literals the caller already holds: the order-reading starts there
  } else {
    names = inheritedNames
  }
  if (heredocProgramSends(cmd, depth, names)) return true
  // CCDA9C57 (addition A, B): the substitutions the shell runs inside double quotes are commands one
  // level deeper; at the depth bound they are out of sight, so they count as a send (fail-closed).
  const qsubs = quotedSubstitutions(cmd)
  // card a2a73649: `cat /proc/1/comm`, to the letter, is known even at the bound; any other substitution there still counts
  if (qsubs.length && (depth >= 3 ? qsubs.some((s) => s !== 'cat /proc/1/comm') : isSendInvocation(qsubs.join('\n'), depth + 1, names))) return true
  // QUOTEPARITY1018: read with and without shell comments; a send in EITHER
  // reading counts (see is_send_invocation in hooks/outgoing-copy-gate.py).
  for (const segments of readings) {
    if (segments === null) {
      // Unparseable command: fall back to the LEGACY content patterns, so on
      // this path the gate is exactly as strict as before -- never weaker.
      // MAILAPICURL1116: a real mail-API send url in the text counts too (the code-string rules)
      if (SEND_PATTERNS.some((re) => re.test(cmd)) || webMailSends(cmd)) return true
      continue
    }
    if (segmentsSend(segments, depth, names, base)) return true
  }
  // The same command with every substitution as one undecidable word (see
  // flattenSubstitutions): the outer command keeps the word it would run. Read
  // with and without shell comments like the loop above (QUOTEPARITY1018): a
  // send in EITHER reading counts.
  // CCDA9C57 (N4b, root cause Q): a heredoc body is data to this reading (the segmenter cuts it too), so
  // the substitutions and backticks INSIDE a body must not be flattened.
  if (flat === null) {
    bare = stripHeredocBodies(cmd)
    flat = flattenSubstitutions(bare)
  }
  if (flat === bare) return false
  for (const comments of [true, false]) {
    try {
      if (segmentsSend(segmentsTokens(flat, comments), depth, names, base)) return true
    } catch {
      if (SEND_PATTERNS.some((re) => re.test(cmd)) || webMailSends(cmd)) return true
    }
  }
  return false
}

// SCRIPTSENDGATE1020: a sender script under any name. isSendInvocation knows a
// Python sender only by the file name send.py, so `python3 helden_send.py --to
// x@y.hu < body.txt` -- a self-written SMTP script, the usual way a mail goes
// out on this fleet -- was no send for this gate (measured 2026-10-20). Cheap,
// local signals close it for the sub-agents. A run is a send when:
//   1. an interpreter (python, node, tsx, bun, deno) or a directly executed
//      script is given an e-mail address after --to / --cc / --bcc. This holds
//      with no script file too (`python3 -m pkg`, `python3 -c ...`);
//   2. the script file IMPORTS a mail library: an import statement of the
//      python SMTP modules (smtplib, aiosmtplib, yagmail), or a require /
//      import of nodemailer for a node script. A bare mention (a comment, a
//      mock, a regex like this file's own) is no import and passes;
//   3. one level of local helper modules imported by the script, resolved
//      next to it, imports one (`from mailhelper import send_mail`);
//   4. a shell `-c` string (sh, bash, zsh, dash) runs one of the above.
// A directly executed file (`./x`, `/abs/x`, `x.py`) is read as python or node
// by its #! line, else by its extension; an extensionless file without a
// python/node #! line is not judged.
// Deliberately NOT part of isSendInvocation: that function is the shared
// contract with the main agent's python gates (send-invocation-cases.json),
// and on the main agent the owner's single approval in the chat is the rule
// (owner decision, 2026-10-20). This narrowing is for the sub-agent hard gate
// only, where every recognised Bash send is denied anyway.
// Not seen, on purpose (docs/security-hardening.md lists them): mail sent
// without one of these libraries (Gmail API client, an HTTP mail API, raw
// socket SMTP, perl/ruby), a script read from stdin or named through a
// variable, a script reached after `cd dir &&` (resolved against the session
// cwd), helpers past the first level, an import after the first 1 MiB, and
// code assembled at runtime.
const PY_MAIL_MODULE = String.raw`(?:(?:aio)?smtplib|yagmail)`
const PY_MAIL_IMPORT = new RegExp(
  String.raw`^[ \t]*(?:import[ \t]+[^\n#]*\b${PY_MAIL_MODULE}\b|from[ \t]+${PY_MAIL_MODULE}\b[^\n]*\bimport\b)` +
  String.raw`|\bimport_module\(\s*['"]${PY_MAIL_MODULE}['"]`,
  'm',
)
const NODE_MAIL_MODULE = String.raw`['"]nodemailer['"]`
const NODE_MAIL_IMPORT = new RegExp(
  String.raw`\brequire\s*\(\s*${NODE_MAIL_MODULE}\s*\)|^[ \t]*import\b[^\n]*${NODE_MAIL_MODULE}|\bimport\s*\(\s*${NODE_MAIL_MODULE}\s*\)`,
  'm',
)
// MAILGATESCRIPT1027 R2: groups: 1 = X and 2 = NAMES of `from X import NAMES`, 3 = NAMES of `import NAMES`
const PY_LOCAL_IMPORT = /^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b(?:[ \t]*\(?[ \t]*([\w., \t]+))?|import[ \t]+([\w., \t]+))/gm
// MAILGATESCRIPT1027 R1: `export ... from './x'` (an ESM re-export) loads the helper too
// MAILGATESCRIPT1027 R2: a type-only import or export loads nothing
const NODE_LOCAL_IMPORT = /(?:^[ \t]*export(?![ \t]+type[ \t]*(?:\{|\*|[A-Za-z_$][\w$]*[ \t]+from\b))\b[^\n]*?\bfrom\s*|\brequire\s*\(\s*|^[ \t]*import(?![ \t]+type[ \t]*(?:\{|\*|[A-Za-z_$][\w$]*[ \t]+from\b))\b[^\n]*?\bfrom\s*|^[ \t]*import\s*|\bimport\s*\(\s*)['"](\.{1,2}\/[^'"\n]+)['"]/gm
const NODE_EXTS = ['', '.js', '.mjs', '.cjs', '.ts', '/index.js', '/index.mjs', '/index.ts']
const HELPER_LIMIT = 40
const ADDRESS_FLAG = /^--(?:to|cc|bcc)(?:=(.*))?$/
const SCRIPT_FILE = /\.(?:py|mjs|cjs|js|ts)$/i
const SHELL_C_FLAG = /^-[a-zA-Z]*c[a-zA-Z]*$/
const SCRIPT_READ_LIMIT = 1024 * 1024
const SHEBANG_READ_LIMIT = 512
const SHELL_C_DEPTH = 3

function readScriptHead(path, limit = SCRIPT_READ_LIMIT) {
  let fd = null
  try {
    fd = openSync(path, 'r')
    const buf = Buffer.alloc(limit)
    const n = readSync(fd, buf, 0, limit, 0)
    return buf.subarray(0, n).toString('utf-8')
  } catch {
    return null
  } finally {
    if (fd !== null) {
      try { closeSync(fd) } catch { /* already closed */ }
    }
  }
}

// JSCDSEND1104 (Bence 69475, Samu 69478): the python twin's cd handling (outgoing-copy-gate.py _cd_bases,
// MAILGATESCRIPT1027 R1/R2), ported. This twin resolved a relative script under the cwd only, so
// `cd <dir> && python3 send.py` read the cwd's file and a sender in <dir> was no send. The directories a relative
// script may be under: the cwd, and every literal `cd DIR` target of the command (cumulative over chained cds, and
// DIR alone under the cwd). undecidable: some `cd` names a directory that cannot be known here.
const CD_OPTIONS = new Set(['-P', '-L', '-e', '-@'])

// PERFMEMO502 (card 502aae6b U1b): cmdWords is the word list of the WHOLE command, one array shared by every head of a
// reading (scriptRunSends builds it once and never changes it). What depends on it alone (cdBases, the address and the
// substitution-cd tests) was computed again for every head: quadratic in the command size ('a;' repeated to 200 KB
// ran past 20 s, under 0.3 s on db495a22). It is computed once per array now; the values are the same.
const CMD_WORDS_MEMO = new WeakMap()
function cmdWordsMemo(cmdWords) {
  let m = CMD_WORDS_MEMO.get(cmdWords)
  if (!m) {
    m = { addressed: undefined, subst: undefined, cd: new Map() }
    CMD_WORDS_MEMO.set(cmdWords, m)
  }
  return m
}

function cdBases(cwd, cmdWords) {
  const memo = cmdWordsMemo(cmdWords).cd
  const key = typeof cwd === 'string' ? 's' + cwd : 'x' // a non-string cwd is never absolute: one value for all of them
  let r = memo.get(key)
  if (!r) { r = cdBasesOnce(cwd, cmdWords); memo.set(key, r) } // callers only read the result
  return r
}

function cdBasesOnce(cwd, cmdWords) {
  const cwdAbs = typeof cwd === 'string' && isAbsolute(cwd)
  let cur = cwdAbs ? cwd : null
  const bases = cwdAbs ? [cwd] : []
  let undecidable = false
  let i = 0
  while (i < cmdWords.length) {
    const word = cmdWords[i]
    if (word !== 'cd' && word !== 'pushd') { i++; continue }
    i++
    // Samu 69538: pushd DIR changes the directory like cd (its -n is stepped over: a DIR read as a target only adds a
    // candidate); pushd +N / -N rotates the stack, which cannot be known here
    while (i < cmdWords.length && (CD_OPTIONS.has(cmdWords[i]) || (word === 'pushd' && cmdWords[i] === '-n'))) i++
    if (i < cmdWords.length && cmdWords[i] === '--') i++ // `--` ends the options: the next word is DIR
    const d = i < cmdWords.length ? cmdWords[i] : null
    const tilde = d !== null && (d === '~' || d.startsWith('~/'))
    if (!d || d === '-' || (d.startsWith('~') && !tilde) || UNDECIDABLE_PATH.test(d)
      || (word === 'pushd' && /^[+-]\d+$/.test(d))) { undecidable = true; cur = null; continue }
    let next
    if (tilde) next = join(homedir(), d.slice(1))
    else if (isAbsolute(d)) next = d
    else if (cur !== null) next = join(cur, d)
    else {
      // after an undecidable cd: where DIR is cannot be known, but DIR under the cwd is still one candidate (Samu 69648)
      if (cwdAbs) bases.push(join(cwd, d))
      undecidable = true; cur = null; continue
    }
    bases.push(next)
    if (!tilde && !isAbsolute(d) && cwdAbs) bases.push(join(cwd, d))
    cur = next
  }
  return { bases: [...new Set(bases.map((b) => resolve(b)))], undecidable }
}

// A relative script-shaped operand and a cd that cannot be resolved: what runs cannot be known (a send).
function relativeUnderUndecidableCd(script, cwd, cmdWords) {
  if (!script || isAbsolute(script) || script === '~' || script.startsWith('~/')) return false
  if (!(SCRIPT_FILE.test(script) || script.includes('/'))) return false
  return cdBases(cwd, cmdWords).undecidable
}

// Every absolute path the script operand can name: itself when absolute, `~` expanded, a relative one under the
// cwd and under every literal `cd DIR` target of the command. May be empty.
function resolveScriptPaths(script, cwd, cmdWords) {
  if (!script || UNDECIDABLE_PATH.test(script)) return []
  let p = script
  if (p === '~' || p.startsWith('~/')) p = join(homedir(), p.slice(1))
  if (isAbsolute(p)) return [p]
  // PERFMEMO502: the same operand under the same command's cds gives the same list (callers only read it)
  const memo = cmdWordsMemo(cmdWords)
  if (!memo.paths) memo.paths = new Map()
  const key = (typeof cwd === 'string' ? 's' + cwd : 'x') + '\0' + p
  let r = memo.paths.get(key)
  if (!r) { r = [...new Set(cdBases(cwd, cmdWords).bases.map((b) => resolve(b, p)))]; memo.paths.set(key, r) }
  return r
}

// PERFMEMO502: within one scriptRunSends every head looks at the same candidate files; each (path, limit) is read once.
// The value is exactly what the wrapped reader returned (a throw is not cached and propagates as before).
const CACHED_READERS = new WeakSet()
function cachedReader(read) {
  if (CACHED_READERS.has(read)) return read
  const cache = new Map()
  const r = (path, limit) => {
    if (typeof path !== 'string') return read(path, limit)
    const key = (limit === undefined ? 'u' : String(limit)) + '\0' + path
    if (cache.has(key)) return cache.get(key)
    const v = read(path, limit)
    cache.set(key, v)
    return v
  }
  CACHED_READERS.add(r)
  return r
}

// EMAILGATEOPT1207: a JS runtime's own options, read per runtime, so the script (and every file or code string the
// runtime loads BEFORE it) is found past them. Before, the first word that started with `-` ended the search for
// node/tsx/ts-node/deno/bun/npx, and a script after any option ran unread. Each runtime's table names the options that
// take no value (b), a value in the same word or the next (v), an optional value after `=` (o), a V8 value that must
// follow `=` (eq), code to scan (code), -p's first operand as code (print), a
// module to load first (pre), an env file whose NODE_OPTIONS loads more (env), a package script to run (run), a file
// this gate does not read that loads code (deny, denyb without a value), and node --test's every-word-is-a-file (multi).
// An option outside the table cannot be read (does it take the next word?), so where the script is cannot be told:
// the run is a send (undecidable). node's lists are its own --help (v22); V8 flags take a value only after `=`
// (measured: `node --stack-size 900 x.js` stops with "illegal value", nothing runs).
function optTable(rows) {
  const m = new Map()
  for (const [kind, names] of rows) for (const n of names.split(/\s+/).filter(Boolean)) m.set(n, kind)
  return m
}
const NODE_OPTS = optTable([
  ['b', `--abort-on-uncaught-exception --allow-addons --allow-child-process --allow-wasi --allow-worker --build-snapshot
    --completion-bash --cpu-prof --disable-sigusr1 --disable-wasm-trap-handler
    --disallow-code-generation-from-strings --enable-etw-stack-walking --enable-fips --enable-network-family-autoselection
    --enable-source-maps --entry-url --experimental-addon-modules --experimental-async-context-frame
    --experimental-eventsource --experimental-import-meta-resolve --experimental-inspector-network-resource
    --experimental-network-inspection --experimental-permission --experimental-print-required-tla
    --experimental-require-module --experimental-test-coverage --experimental-test-module-mocks
    --experimental-transform-types --experimental-vm-modules --experimental-webstorage --experimental-worker-inspection
    --expose-gc --force-context-aware --force-fips --force-node-api-uncaught-exceptions-policy --frozen-intrinsics
    --heap-prof --help --huge-max-old-generation-size --insecure-http-parser --interactive
    --interpreted-frames-native-stack --jitless --no-addons --no-deprecation --no-experimental-detect-module
    --no-experimental-fetch --no-experimental-global-customevent --no-experimental-global-navigator
    --no-experimental-global-webcrypto --no-experimental-repl-await --no-experimental-require-module
    --no-experimental-sqlite --no-experimental-strip-types --no-experimental-websocket
    --no-extra-info-on-fatal-exception --no-force-async-hooks-checks --no-global-search-paths
    --no-network-family-autoselection --no-warnings --node-memory-debug --openssl-legacy-provider
    --openssl-shared-config --pending-deprecation --permission --preserve-symlinks --preserve-symlinks-main --prof
    --prof-process --report-compact --report-exclude-env --report-exclude-network --report-on-fatalerror
    --report-on-signal --report-uncaught-exception --test-force-exit --test-only --test-update-snapshots
    --throw-deprecation --tls-max-v1.2 --tls-max-v1.3 --tls-min-v1.0 --tls-min-v1.1 --tls-min-v1.2 --tls-min-v1.3
    --trace-atomics-wait --trace-deprecation --trace-env --trace-env-js-stack --trace-env-native-stack --trace-exit
    --trace-promises --trace-sigint --trace-sync-io --trace-tls --trace-uncaught --trace-warnings --track-heap-objects
    --use-bundled-ca --use-env-proxy --use-openssl-ca --use-system-ca --v8-options --version --watch
    --watch-preserve-output --zero-fill-buffers --experimental-strip-types --experimental-detect-module
    --experimental-sqlite --experimental-websocket --experimental-fetch --experimental-repl-await
    --expose-internals --allow-natives-syntax --harmony --no-opt --trace-gc -h -i -v`],
  // --check parses the script without running it; the modules it preloads DO run (measured, node 22)
  ['check', '-c --check'],
  ['v', `--allow-fs-read --allow-fs-write --conditions --cpu-prof-dir --cpu-prof-interval --cpu-prof-name
    --diagnostic-dir --disable-proto --disable-warning --dns-result-order --experimental-default-type
    --experimental-sea-config --experimental-test-isolation --heap-prof-dir --heap-prof-interval --heap-prof-name
    --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --input-type --inspect-port --debug-port
    --inspect-publish-uid --localstorage-file --max-http-header-size --max-old-space-size-percentage
    --network-family-autoselection-attempt-timeout --redirect-warnings --report-dir --report-directory
    --report-filename --report-signal --secure-heap --secure-heap-min --test-concurrency --test-coverage-branches
    --test-coverage-exclude --test-coverage-functions --test-coverage-include --test-coverage-lines --test-name-pattern
    --test-reporter-destination --test-shard --test-skip-pattern --test-timeout --title --tls-cipher-list --tls-keylog
    --trace-event-categories --trace-event-file-pattern --trace-require-module --unhandled-rejections
    --use-largepages --v8-pool-size --watch-kill-signal --watch-path -C`],
  ['o', '--inspect --inspect-brk --inspect-wait'],
  ['eq', '--max-old-space-size --max-semi-space-size --stack-size --stack-trace-limit'],
  ['code', '-e --eval'],
  ['print', '-p --print'],
  ['printcode', '-pe'],
  ['pre', '-r --require --import --loader --experimental-loader --test-reporter'],
  ['env', '--env-file --env-file-if-exists'],
  ['run', '--run'],
  ['deny', '--experimental-config-file --snapshot-blob --build-snapshot-config --openssl-config'],
  ['denyb', '--experimental-default-config-file'],
  ['multi', '--test'],
])
// tsx hands every option it does not own to node
const TSX_OPTS = new Map([...NODE_OPTS, ...optTable([['b', '--no-cache --no-clear-screen'], ['v', '--tsconfig --include --exclude --ignore'], ['o', '--clear-screen']])])
const TS_NODE_OPTS = optTable([
  ['b', `-h --help -v --version -i --interactive -T --transpile-only -H --compiler-host --files --pretty --skip-project
    --skip-ignore --prefer-ts-exts --log-error --esm --swc --show-config --emit --cwd-mode --script-mode --type-check
    --scope --no-experimental-repl-await`],
  ['v', `-I --ignore -P --project -C --compiler -D --ignore-diagnostics -O --compiler-options --cwd --dir --scope-dir
    --transpiler --experimental-specifier-resolution`],
  ['code', '-e --eval'],
  ['b', '-p --print'], // ts-node's -p only prints the result of --eval
  ['pre', '-r --require'],
])
// deno's lists are `deno run|test|eval --help` (2.9.5); --allow-* / --deny-* take an optional `=` value (read below)
const DENO_OPTS = optTable([
  ['b', `-A --allow-all -q --quiet --unstable --cached-only --no-remote --no-npm --no-config --no-lock --no-prompt
    --no-clear-screen --no-code-cache --use-env-proxy --cpu-prof --cpu-prof-flamegraph --cpu-prof-md -V --version
    --hide-stacktraces --parallel --clean --coverage-raw-data-only --doc --no-run --permit-no-files --sanitize-ops
    --sanitize-resources --trace-leaks -u --update-snapshots -p --print --hmr --open`],
  ['o', `-h --help --check --no-check --reload -r --watch --watch-hmr --watch-exclude --node-modules-dir --vendor --frozen
    --inspect --inspect-brk --inspect-wait --env-file --allow-scripts --permission-set -P --coverage --fail-fast
    --shuffle --changed --v8-flags --ignore-env --ignore-read -R -W -I -N -E -S
    --unsafely-ignore-certificate-errors`],
  ['v', `-c --config --import-map --cert --location --seed --ext --log-level -L --conditions --ignore --filter --reporter
    --junit-path --repeats --retry --shard --related --coverage-threshold --minimum-dependency-age --node-modules-linker
    --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --port --host`],
  ['ov', '--lock'], // measured (deno 2.9.5): the next word is its value unless it is an option
  ['denyb', '--tunnel -t'], // a Deno Deploy tunnel: not measurable offline, its arity is unknown
  ['pre', '--preload --require'],
  // card ff8723f2 C1b: `-e` is the synthetic head denoEvalHead builds from `deno eval CODE` (`deno -e CODE`); without it the
  // reading is "unknown option" and a harmless `deno eval 'console.log(1)'` became a deny (the base let it pass)
  ['code', '--eval -e'],
  ['pre', '--eval-file'],
])
// bun's lists are `bun run --help` and `bun test --help` (1.3.11)
const BUN_OPTS = optTable([
  ['b', `--silent --workspaces --parallel --sequential --no-exit-on-error --watch --hot --no-clear-screen --smol -b --bun
    --cpu-prof --cpu-prof-md --heap-prof --heap-prof-md --if-present --no-install --prefer-offline --prefer-latest
    --expose-gc --no-deprecation --throw-deprecation --zero-fill-buffers --use-system-ca --use-openssl-ca
    --use-bundled-ca --redis-preconnect --sql-preconnect --no-addons --preserve-symlinks --preserve-symlinks-main
    --no-macros --jsx-side-effects --ignore-dce-annotations --no-env-file -h --help -v --version --revision -i
    -u --update-snapshots --todo --only --pass-with-no-tests --concurrent --randomize --coverage --dots --only-failures`],
  ['o', '--inspect --inspect-wait --inspect-brk --bail'],
  ['v', `--elide-lines -F --filter --shell --cpu-prof-name --cpu-prof-dir --cpu-prof-interval --heap-prof-name
    --heap-prof-dir --install --port --conditions --fetch-preconnect --max-http-header-size --dns-result-order --title
    --unhandled-rejections --console-depth --user-agent --cron-title --cron-period --main-fields --extension-order
    --tsconfig-override -d --define --drop --feature -l --loader --jsx-factory --jsx-fragment --jsx-import-source
    --jsx-runtime --env-file --timeout --rerun-each --retry --seed --coverage-reporter --coverage-dir
    -t --test-name-pattern --reporter --reporter-outfile --max-concurrency --path-ignore-patterns`],
  ['pre', '-r --preload --require --import'],
  ['code', '-e --eval -p --print'],
  ['cfg', '-c --config'], // measured (bun 1.3.11): a value only after `=` (its preload runs); alone it takes no word
  ['cwd', '--cwd'],
])
const NPX_OPTS = optTable([
  ['b', `-y --yes --no --no-install --ignore-existing -q --quiet --silent --offline --prefer-offline --prefer-online
    --workspaces --include-workspace-root --legacy-peer-deps --no-audit --no-fund -v --version -h --help`],
  ['v', '-p --package --prefix --registry --cache --userconfig --loglevel -w --workspace'],
  ['sh', '-c --call'],
  ['deny', '--node-options'],
])
const BUN_TEST_ONLY = new Set(['--timeout', '--rerun-each', '--retry', '--seed', '--coverage-reporter', '--coverage-dir', '-t',
  '--test-name-pattern', '--reporter', '--reporter-outfile', '--max-concurrency', '--path-ignore-patterns'])
const BUN_RUN_ONLY = new Set(['--elide-lines', '-F', '--filter', '--shell'])
export const RUNTIME_OPTS = { node: NODE_OPTS, nodejs: NODE_OPTS, tsx: TSX_OPTS, 'ts-node': TS_NODE_OPTS, deno: DENO_OPTS, bun: BUN_OPTS, npx: NPX_OPTS }
const DENO_SCRIPT_SUBS = new Set(['run', 'serve'])
const DENO_FILES_SUBS = new Set(['test', 'bench'])
const DENO_QUIET_SUBS = new Set(['compile', 'check', 'fmt', 'lint', 'info', 'doc', 'install', 'uninstall', 'upgrade',
  'cache', 'completions', 'types', 'coverage', 'init', 'jupyter', 'publish', 'add', 'remove', 'outdated', 'clean', 'help'])
const BUN_QUIET_SUBS = new Set(['install', 'i', 'add', 'a', 'remove', 'rm', 'update', 'pm', 'build', 'init', 'create',
  'upgrade', 'link', 'unlink', 'outdated', 'publish', 'patch', 'patch-commit', 'info', 'why', 'audit', 'completions', 'repl'])
const NPX_RUNNERS = new Set(['tsx', 'ts-node', 'node'])
// -i / --interactive makes these run the first script word instead of the -e / -p code (node 22.22.2, ts-node 10.9.2)
const INTERACTIVE_RUNNERS = new Set(['node', 'nodejs', 'tsx', 'ts-node'])

// A package script name, not a path: `bun run dev`, `bun dev`.
const scriptNameWord = (w) => !w.includes('/') && !SCRIPT_FILE.test(w) && !/\.[cm]?[jt]sx?$/i.test(w) && w !== '.'

// What a JS runtime command line loads and runs:
//   { scripts, multi, code, shell, preloads, envFiles, runNames, inner: {prog, rest} | null, undecidable, why }
const REDIR_OP = /^(?:\d*|&)(?:>>?|<|>&|<&|>\||&>>?)$/
const REDIR_ATTACHED = /^(?:\d*|&)(?:>>?|<|>&|<&|>\||&>>?)\S/
// The words of a command with its redirections taken out (`> out.log`, `2>&1`, `2>/dev/null`): they are no operand.
function withoutRedirections(words) {
  const out = []
  for (let i = 0; i < words.length; i++) {
    if (REDIR_OP.test(words[i])) { i++; continue }
    if (REDIR_ATTACHED.test(words[i])) continue
    out.push(words[i])
  }
  return out
}

// node and nodejs drop the value of --print=<value> and read the option as a bare --print (measured on node 22.22.2):
// the next word is then its code unless it is an option, and the options after that word are read too. The older
// reading (the value is the code, the next word ends the options) is judged as well, so no verdict gets laxer: the
// result is the union of both, and a disagreement on test mode (it changes how scripts are judged) is undecidable.
export function runtimeArgs(progIn, restIn, nested = 0) {
  const a = runtimeArgsReading(progIn, restIn, nested, true)
  const prog = basename(progIn)
  if ((prog !== 'node' && prog !== 'nodejs') || !restIn.some((w) => w.startsWith('--print='))) return a
  const b = runtimeArgsReading(progIn, restIn, nested, false)
  for (const k of ['scripts', 'code', 'shell', 'preloads', 'envFiles', 'runNames', 'configs']) a[k].push(...b[k])
  if (b.undecidable && !a.undecidable) { a.undecidable = true; a.why = b.why }
  if (a.multi !== b.multi && !a.undecidable) { a.undecidable = true; a.why = 'the readings of --print=<value> disagree on --test' }
  return a
}

function runtimeArgsReading(progIn, restIn, nested, valueAsCode) {
  const prog = basename(progIn)
  const rest = withoutRedirections(restIn)
  const out = { scripts: [], multi: false, code: [], shell: [], preloads: [], envFiles: [], runNames: [], configs: [], cwdOpt: null,
    inner: null, undecidable: false, why: '' }
  const table = RUNTIME_OPTS[prog]
  if (!table) return out
  const stop = (why) => { out.undecidable = true; out.why = why; return out }
  let sub = null
  let evalGiven = false
  let printMode = false
  let checkOnly = false
  let interactive = false
  let printCode = false
  let i = 0
  const positionals = []
  while (i < rest.length) {
    const t = rest[i]
    if (t === '--') { i++; positionals.push(...rest.slice(i)); break }
    if (t === '-' || !t.startsWith('-')) {
      if (sub === null && positionals.length === 0) {
        // a subcommand word, read before the script; its own options follow it
        if (prog === 'tsx' && t === 'watch') { sub = t; i++; continue }
        if (prog === 'deno' && (DENO_SCRIPT_SUBS.has(t) || DENO_FILES_SUBS.has(t) || ['eval', 'repl', 'task', 'x'].includes(t))) { sub = t; i++; continue }
        if (prog === 'deno' && DENO_QUIET_SUBS.has(t)) return out
        if (prog === 'bun' && (t === 'run' || t === 'test' || t === 'x' || t === 'exec')) { sub = t; i++; continue }
        if (prog === 'bun' && BUN_QUIET_SUBS.has(t)) return out
      }
      // node stops reading options at its first operand; the words after it are the script's own
      positionals.push(...rest.slice(i))
      break
    }
    const eq = t.startsWith('--') ? t.indexOf('=') : -1
    let name = eq > 0 ? t.slice(0, eq) : t
    if ((prog === 'node' || prog === 'nodejs' || prog === 'tsx') && name.startsWith('--')) name = '--' + name.slice(2).replace(/_/g, '-')
    let kind = table.get(name)
    if (kind === undefined && name.startsWith('--no-') && table.get('--' + name.slice(5)) === 'b') kind = 'b'
    if (kind === undefined && prog === 'deno' && /^--(?:unstable-[\w-]+)$/.test(name)) kind = 'b'
    if (kind === undefined && prog === 'deno' && /^--(?:allow|deny)-[\w-]+$/.test(name)) kind = 'o'
    if (kind === undefined && (prog === 'node' || prog === 'nodejs' || prog === 'tsx') && /^--no-[\w-]+$/.test(name) && table.get('--' + name.slice(5)) !== undefined) kind = 'b'
    if (kind === undefined) return stop(`unknown option ${name}`)
    if ((name === '-i' || name === '--interactive') && INTERACTIVE_RUNNERS.has(prog)) interactive = true
    // a V8 flag reads its value only after `=`; without one node stops before anything runs, so nothing is lost
    if (kind === 'eq') { if (eq < 0) return stop(`${name} without =`); i++; continue }
    // measured (bun 1.3.11): a test option's value is read only by `bun test`, a run option's only outside it; elsewhere
    // the option takes no word, so the gate cannot tell which word is the script
    if (prog === 'bun' && (sub === 'test' ? BUN_RUN_ONLY : BUN_TEST_ONLY).has(name)) return stop(`${name} outside its bun subcommand`)
    if (kind === 'ov') { i += eq < 0 && rest[i + 1] !== undefined && !rest[i + 1].startsWith('-') ? 2 : 1; continue }
    if (kind === 'cfg' && eq < 0) { i++; continue }
    if (kind === 'b' || kind === 'o' || kind === 'multi' || kind === 'print' || kind === 'denyb' || kind === 'check') {
      if (kind === 'multi') out.multi = true
      if (kind === 'check') checkOnly = true
      if (kind === 'print') {
        printMode = true
        // measured (tsx 4.21.0): tsx takes the value of --print=<value> as its code (the only reading runtimeArgs asks
        // of it); node and nodejs drop it and read a bare --print (see runtimeArgs). The value is judged as code in both
        // readings.
        if (eq > 0) out.code.push(t.slice(eq + 1))
        if (eq > 0 && valueAsCode) evalGiven = true
        // measured (node 22.22.2): -p / --print takes the next word as its code unless that word is an option
        else if (rest[i + 1] !== undefined && !rest[i + 1].startsWith('-')) { out.code.push(rest[i + 1]); printCode = true; i++ }
      }
      if (kind === 'denyb') return stop(`${name} loads a file this gate does not read`)
      i++
      continue
    }
    let val
    if (eq > 0) { val = t.slice(eq + 1); i++ } else { val = rest[i + 1]; i += 2 }
    if (val === undefined) break
    if (kind === 'code' || kind === 'printcode') { out.code.push(val); evalGiven = true; if (kind === 'printcode') printMode = true }
    else if (kind === 'pre') out.preloads.push(...(name === '--eval-file' ? val.split(',') : [val]))
    else if (kind === 'env') out.envFiles.push(val)
    else if (kind === 'run') out.runNames.push(val)
    else if (kind === 'sh') out.shell.push(val)
    else if (kind === 'cfg') out.configs.push(val)
    else if (kind === 'cwd') out.cwdOpt = val
    else if (kind === 'deny') return stop(`${name} loads a file this gate does not read`)
  }
  if (prog === 'npx') {
    const pkg = positionals[0]
    if (pkg === undefined) return out
    const bin = pkg.replace(/^(@?[^@]+)@.*$/, '$1')
    if (NPX_RUNNERS.has(bin) && nested < 2) out.inner = { prog: bin, rest: positionals.slice(1) }
    return out
  }
  if (prog === 'deno' && sub === 'eval') { if (positionals.length) out.code.push(positionals[0]); return out }
  if (prog === 'deno' && (sub === 'task' || sub === 'x')) { if (sub === 'task' && positionals.length) out.runNames.push(positionals[0]); return out }
  if (prog === 'deno' && sub === 'repl') return out
  if (prog === 'bun' && sub === 'exec') { if (positionals.length) out.shell.push(positionals[0]); return out }
  if (prog === 'bun' && sub === 'x') {
    const bin = (positionals[0] ?? '').replace(/^(@?[^@]+)@.*$/, '$1')
    if (NPX_RUNNERS.has(bin) && nested < 2) out.inner = { prog: bin, rest: positionals.slice(1) }
    return out
  }
  // -e / --eval and -p <code>: the words after them are the code's arguments, nothing more runs
  // with -i / --interactive the first script word runs instead of the code (measured on node 22.22.2, ts-node 10.9.2)
  if (checkOnly || (evalGiven && !interactive)) return out
  // a bare -p / --print (an option or `--` follows it) has no code: node, nodejs and tsx run the first script word as
  // a script, as without it (measured on node 22.22.2), so only -p <code> stops here; the word is still judged as code
  // too, as before, so no verdict gets laxer
  if (printMode && printCode && !interactive) return out
  if (printMode && !interactive && positionals.length) out.code.push(positionals[0])
  const files = out.multi || (prog === 'deno' && DENO_FILES_SUBS.has(sub)) || (prog === 'bun' && sub === 'test')
  if (files) { out.multi = true; out.scripts.push(...positionals.filter((w) => w !== '-' && !w.startsWith('-'))); return out }
  const first = positionals[0]
  if (first === undefined || first === '-') return out
  if (prog === 'bun' && scriptNameWord(first)) { out.runNames.push(first); return out }
  out.scripts.push(first)
  return out
}

// The first script a runtime runs, or null (kept for the uv reader).
function nodeScriptOperand(prog, rest) {
  let a = runtimeArgs(prog, rest)
  if (a.inner) a = runtimeArgs(a.inner.prog, a.inner.rest, 1)
  return a.undecidable ? null : (a.scripts[0] ?? null)
}

// A module a runtime loads first: a path is judged like the script; a package name is an installed module, not read
// here (as `python -m`); a data: URL is code; a variable is undecidable (a send).
function dataUrlCode(spec) {
  const m = /^data:([^,]*),([\s\S]*)$/i.exec(spec)
  if (!m) return null
  try {
    return /;base64$/i.test(m[1]) ? Buffer.from(m[2], 'base64').toString('utf-8') : decodeURIComponent(m[2])
  } catch {
    return null
  }
}
function preloadSends(spec, prog, cwd, readScript, cmdWords, addressed) {
  if (/^data:/i.test(spec)) {
    const code = dataUrlCode(spec)
    return code === null || codeStringSends(code, 'js')
  }
  let p = spec
  if (/^file:/i.test(p)) {
    try { p = fileURLToPath(p) } catch { return true }
  } else if (!(p === '.' || p === '..' || p.startsWith('./') || p.startsWith('../') || isAbsolute(p) || p === '~'
      || p.startsWith('~/') || UNDECIDABLE_PATH.test(p))) {
    return false
  }
  return scriptOperandSends(p, prog, 'node', cwd, readScript, cmdWords, addressed)
}

// --env-file: a NODE_OPTIONS line in it is read like the command line's own options
const ENV_NODE_OPTIONS = /^[ \t]*(?:export[ \t]+)?NODE_OPTIONS[ \t]*=[ \t]*(.*)$/gm
function unquoteEnvValue(v) {
  const s = v.trim()
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) return s.slice(1, -1)
  return s.replace(/[ \t]+#.*$/, '')
}
function nodeOptionsSends(value, cwd, readScript, depth, cmdWords, addressed) {
  const words = value.split(/\s+/).filter(Boolean)
  if (!words.length) return false
  const a = runtimeArgs('node', words)
  // NODE_OPTIONS holds options only: an operand in it cannot be read as one
  if (a.undecidable || a.scripts.length || a.runNames.length) return true
  return optionLoadsSend(a, 'node', cwd, readScript, depth, cmdWords, addressed)
}
function envFileSends(file, cwd, readScript, depth, cmdWords, addressed) {
  if (UNDECIDABLE_PATH.test(file)) return true
  for (const path of resolveScriptPaths(file, cwd, cmdWords)) {
    const text = readScript(path)
    if (text === null) continue
    for (const m of text.matchAll(ENV_NODE_OPTIONS)) {
      if (depth >= SHELL_C_DEPTH || nodeOptionsSends(unquoteEnvValue(m[1]), cwd, readScript, depth + 1, cmdWords, addressed)) return true
    }
  }
  return false
}

// --run / bun run NAME / deno task NAME: the package script's command line is judged like a typed one
function packageScriptSends(name, cwd, readScript, depth, cmdWords) {
  if (UNDECIDABLE_PATH.test(name)) return true
  for (const base of cdBases(cwd, cmdWords).bases) {
    for (const [file, field] of [['package.json', 'scripts'], ['deno.json', 'tasks']]) {
      const text = readScript(join(base, file))
      if (text === null) continue
      let line
      try {
        const v = JSON.parse(text)?.[field]?.[name]
        line = typeof v === 'string' ? v : typeof v?.command === 'string' ? v.command : null
      } catch {
        return true // a manifest that cannot be read names a script that cannot be known
      }
      if (line === null) continue
      if (depth >= SHELL_C_DEPTH) return true
      if (isSendInvocation(line, depth + 1, base) || scriptRunSends(line, base, readScript, depth + 1)) return true
    }
  }
  return false
}

// Everything a runtime loads besides its script: code strings, shell commands, preloaded modules, env files, scripts.
function optionLoadsSend(a, prog, cwd, readScript, depth, cmdWords, addressed) {
  if (a.code.some((c) => codeStringSends(c, 'js'))) return true
  for (const s of a.shell) {
    if (depth >= SHELL_C_DEPTH) return true
    if (isSendInvocation(s, depth + 1, cwd) || scriptRunSends(s, cwd, readScript, depth + 1, cmdWords)) return true
  }
  if (a.preloads.some((p) => preloadSends(p, prog, cwd, readScript, cmdWords, addressed))) return true
  if (a.envFiles.some((f) => envFileSends(f, cwd, readScript, depth, cmdWords, addressed))) return true
  return a.runNames.some((n) => packageScriptSends(n, cwd, readScript, depth, cmdWords))
}

const NODE_OPTIONS_WORD = /^NODE_OPTIONS=([\s\S]*)$/
const BUN_OPTIONS_WORD = /^BUN_OPTIONS=([\s\S]*)$/

// EMAILGATEOPT1207 (Dani 91432 F1): NODE_OPTIONS set on this command line (VAR=.. cmd, env VAR=.., export VAR=..) is read
// by every node process the command starts, also one a package manager, npx or a tool starts (measured: npx runs the
// preload in its own process and in the child). Its modules are judged whatever program heads the command.
function envOptionsSend(cwd, readScript, depth, cmdWords) {
  const addressed = !FAIL_CLOSED_NEEDS_ADDRESS || cmdWords.includes(SUBST_MARK) || runIsAddressed([], cmdWords)
  for (const w of cmdWords) {
    const m = NODE_OPTIONS_WORD.exec(w)
    if (m && nodeOptionsSends(m[1], cwd, readScript, depth, cmdWords, addressed)) return true
  }
  return false
}

// EMAILGATEOPT1207 (Dani 91432 F2): bun's own preloads besides -r / --preload: BUN_OPTIONS on the command line (read
// like bun's options), and the `preload` list of a bunfig.toml (--config FILE, else ./bunfig.toml where bun runs, and
// the user's $XDG_CONFIG_HOME/.bunfig.toml / ~/.bunfig.toml). Measured on bun 1.3.11: both run before the script.
// The one shape read (Dani 38742): a bare `preload` key whose value is a "..." string or an array of them, the strings
// without a backslash or "]", the array without a comment. Measured on bun 1.3.11: a comment holding "]", a quoted key,
// a triple-quoted literal, a \u escape and a "]" in a string all ran. A `preload` word left outside this shape (a
// whole-line comment aside) is code this reader cannot know: a send.
// Round 4 (Samu 91612, Dani 91614): a key can be spelled without the word, only through a \ escape in a quoted key
// ("pre\u006coad"). Measured on bun 1.3.11, every one ran the preload: top level, under [test], as a dotted key, in a
// one-line or multi-line inline table (test = { "pre\u006coad" = [...] }, the key AFTER the first =), and with the
// = on the next line. So a backslash anywhere outside a whole-line comment is a send too, checked before the word.
// The shape read above holds no backslash, so nothing this reader reads is lost by it.
const BUNFIG_PRELOAD = /^[ \t]*preload[ \t]*=[ \t]*("[^"\\\]\n]*"|\[(?:[ \t\r\n,]|"[^"\\\]\n]*")*\])/gm
function bunfigSends(file, cwd, readScript, cmdWords, addressed) {
  const text = readScript(file)
  if (text === null) return false
  // Round 5 (Dani): a multi-line string hides lines from the whole-line comment rule and a triple-quoted value
  // from the shape read; bun 1.3.11 ran both. A triple quote anywhere is a send.
  if (/"""|'''/.test(text)) return true
  if (!/\bpreload\b|\\/.test(text)) return false
  let rest = text
  for (const m of text.matchAll(BUNFIG_PRELOAD)) {
    rest = rest.slice(0, m.index) + ' '.repeat(m[0].length) + rest.slice(m.index + m[0].length)
    for (const q of m[1].matchAll(/"([^"\n]*)"/g)) {
      const p = q[1].startsWith('./') || q[1].startsWith('../') ? join(dirname(file), q[1]) : q[1]
      if (preloadSends(p, 'bun', cwd, readScript, cmdWords, addressed)) return true
    }
  }
  return /\bpreload\b|\\/.test(rest.replace(/^[ \t]*#.*$/gm, ''))
}
function bunLoadsSend(a, cwd, readScript, depth, cmdWords, addressed) {
  for (const w of cmdWords) {
    const m = BUN_OPTIONS_WORD.exec(w)
    if (!m) continue
    const o = runtimeArgs('bun', m[1].split(/\s+/).filter(Boolean))
    // BUN_OPTIONS holds options only: an operand in it cannot be read as one
    if (o.undecidable || o.scripts.length || o.runNames.length) return true
    if (optionLoadsSend(o, 'bun', cwd, readScript, depth, cmdWords, addressed)) return true
    a = { ...a, configs: [...a.configs, ...o.configs] }
  }
  if (a.configs.length) {
    return a.configs.some((c) => UNDECIDABLE_PATH.test(c)
      || resolveScriptPaths(c, cwd, cmdWords).some((p) => bunfigSends(p, cwd, readScript, cmdWords, addressed)))
  }
  const { bases } = cdBases(cwd, cmdWords)
  const home = [process.env.XDG_CONFIG_HOME, homedir()].filter(Boolean).map((d) => join(d, '.bunfig.toml'))
  return [...bases.map((b) => join(b, 'bunfig.toml')), ...home].some((p) => bunfigSends(p, cwd, readScript, cmdWords, addressed))
}

// EMAILGATEOPT1207 (Dani 91432 F3): package-manager runners. bunx is `bun x`; npm exec / npm x read npx's options;
// pnpm exec / dlx read pnpm's own (pnpm help exec / dlx, pnpm 10.32.1), -c (shell mode) runs the words as a shell line;
// yarn is not installed here, so it has no option table: any yarn option with exec / dlx is undecidable. An option a table does not know hides
// which program runs: undecidable (a send).
const PKG_RUNNER = /^(bunx|pnpm|yarn|npm)$/i
export const PNPM_OPTS = optTable([
  ['b', `--color --no-color --aggregate-output -h --help --no-reporter-hide-prefix --parallel -r --recursive
    --report-summary -c --shell-mode --stream --use-stderr -w --workspace-root --fail-if-no-match -s --silent
    -v --version`],
  ['v', `-C --dir --loglevel --resume-from -F --filter --filter-prod --changed-files-ignore-pattern --test-pattern
    --allow-build --package --reporter --workspace-concurrency`],
])
export function pkgRunnerArgs(progIn, rest) {
  const prog = basename(progIn).toLowerCase()
  const out = { inner: null, shell: [], undecidable: false, why: '' }
  const stop = (why) => { out.undecidable = true; out.why = why; return out }
  const runs = (words) => words.some((w) => ['exec', 'dlx', 'x'].includes(w))
  if (prog === 'bunx') {
    const a = runtimeArgs('bun', ['x', ...rest])
    return { inner: a.inner, shell: [], undecidable: a.undecidable, why: a.why }
  }
  const words = withoutRedirections(rest)
  const table = prog === 'npm' ? NPX_OPTS : prog === 'pnpm' ? PNPM_OPTS : new Map()
  // pnpm and npm take options before and after their command; collect them, find the command and its operands
  const opts = []
  const positionals = []
  let shellMode = false
  for (let i = 0; i < words.length; i++) {
    const t = words[i]
    if (t === '--') { positionals.push(...words.slice(i + 1)); break }
    if (!t.startsWith('-') || t === '-') {
      positionals.push(t)
      // past the command and the program word, the rest belongs to the program
      if (positionals.length >= 2 && ['exec', 'dlx', 'x'].includes(positionals[0])) { positionals.push(...words.slice(i + 1)); break }
      continue
    }
    const eq = t.startsWith('--') ? t.indexOf('=') : -1
    const name = eq > 0 ? t.slice(0, eq) : t
    const kind = table.get(name)
    if (kind === undefined) return runs(words) ? stop(`unknown ${prog} option ${name}`) : out
    if (prog === 'pnpm' && (name === '-c' || name === '--shell-mode')) shellMode = true
    if (kind === 'v' && eq < 0) { opts.push(t); if (words[i + 1] !== undefined) opts.push(words[i + 1]); i++; continue }
    if (kind === 'sh') { if (eq > 0) out.shell.push(t.slice(eq + 1)); else { out.shell.push(words[i + 1] ?? ''); i++ } continue }
    if (kind === 'deny') return stop(`${name} loads code this gate does not read`)
    opts.push(t)
  }
  const sub = positionals[0]
  const runWords = positionals.slice(1)
  if (prog === 'npm') {
    if (sub !== 'exec' && sub !== 'x') return out
    const a = runtimeArgs('npx', [...opts, ...(runWords.length ? ['--', ...runWords] : [])])
    return { inner: a.inner, shell: [...out.shell, ...a.shell], undecidable: a.undecidable, why: a.why }
  }
  if (prog === 'pnpm' && sub !== 'exec' && sub !== 'dlx') return out
  if (prog === 'yarn') {
    if (sub !== 'exec' && sub !== 'dlx') return out
    if (sub === 'exec') { out.shell.push(runWords.join(' ')); return out }
  }
  if (shellMode) { out.shell.push(runWords.join(' ')); return out }
  const bin = (runWords[0] ?? '').replace(/^(@?[^@]+)@.*$/, '$1')
  if (NPX_RUNNERS.has(bin)) out.inner = { prog: bin, rest: runWords.slice(1) }
  return out
}
function pkgRunSends(prog, rest, cwd, readScript, depth, cmdWords, addressed) {
  const p = pkgRunnerArgs(prog, rest)
  if (p.undecidable) return true
  if (optionLoadsSend({ code: [], shell: p.shell, preloads: [], envFiles: [], runNames: [] }, 'node', cwd, readScript, depth, cmdWords, addressed)) return true
  if (!p.inner) return false
  if (addressFlagGiven(rest)) return true
  return runtimeRunSends(p.inner.prog, p.inner.rest, cwd, readScript, depth, cmdWords, addressed, 1)
}

// The NODEISH branch of headRunsSenderScript.
function runtimeRunSends(prog, rest, cwd, readScript, depth, cmdWords, addressed, nested = 0) {
  const a = runtimeArgs(prog, rest, nested)
  if (a.undecidable) return true
  // NODE_OPTIONS on the command line is judged in scriptRunSends, for every program (Dani 91432 F1)
  if (a.cwdOpt !== null) cmdWords = [...cmdWords, 'cd', a.cwdOpt] // bun --cwd DIR: the script and bunfig.toml are read there
  if (optionLoadsSend(a, prog, cwd, readScript, depth, cmdWords, addressed)) return true
  // a bun command that runs code (a script, a package script, code, tests, a runner) loads bun's preloads first
  const bunRuns = a.scripts.length || a.runNames.length || a.code.length || a.shell.length || a.preloads.length || a.multi || a.inner
  if (prog === 'bun' && bunRuns && bunLoadsSend(a, cwd, readScript, depth, cmdWords, addressed)) return true
  if (a.inner) {
    if (addressFlagGiven(rest)) return true
    return runtimeRunSends(a.inner.prog, a.inner.rest, cwd, readScript, depth, cmdWords, addressed, nested + 1)
  }
  // MAILGATESCRIPT1027 R1: npx with another package than the tsx / ts-node / node runner form is no script run
  if (prog === 'npx') return false
  if (addressFlagGiven(rest)) return true
  return a.scripts.some((s) => (a.multi && UNDECIDABLE_PATH.test(s) && !s.includes('$')
    ? addressed // a test-file pattern the runner expands itself: as a missing script
    : scriptOperandSends(s, prog, 'node', cwd, readScript, cmdWords, addressed)))
}

// COPYSUBST1116 (Marveen 4114): a recipient value the gate cannot read as text (a substitution, also the flattened
// $__SUBST__ word, a variable, an ANSI-C $'..' string, a backtick) may be any address; see the python twin
// (nonliteralValue is declared near the top of this file already)
// argparse takes any unambiguous prefix of a long option, so `--bc x@y` is --bcc to the program
const ADDRESS_FLAG_ABBREV = /^--(to?|cc?|b(?:cc?)?)(?:=([\s\S]*))?$/
const FLAT_SUBST_WORD = '$__SUBST__'
function addressFlagGiven(rest) {
  for (let i = 0; i < rest.length; i++) {
    const m = ADDRESS_FLAG_ABBREV.exec(rest[i])
    if (!m) continue
    const nxt = rest[i + 1] ?? ''
    let val = m[2] ?? nxt
    if (m[2] === '' && nxt === FLAT_SUBST_WORD) val = nxt // `--to=$(..)` flattened: the word is set apart by a space
    // the one-letter prefixes count an address only: `--c "$CFG"` is too often no recipient
    if (val.includes('@') || (m[1].length > 1 && nonliteralValue(val))) return true
  }
  return false
}

// ENVOPTHEAD1104: the program an `env` #! line runs; -u, -C and -P take a value, NAME=VALUE is skipped.
// Bence 69552: a #! line's env words go through the same env option parser as a command line's (see the python twin)
function shebangEnvProgram(words) {
  const progs = commandHeads(['env', ...words.filter(Boolean)]).filter((h) => h && h.length).map((h) => basename(h[0]))
  return progs.find((p) => PYTHON.test(p) || (NODEISH.test(p) && p !== 'npx')) ?? progs[0] ?? ''
}

// 'py' | 'node' | null from a #! line (`#!/usr/bin/python3`, `#!/usr/bin/env -S node`).
function shebangKind(text) {
  const m = /^#!\s*(\S+)([^\n]*)/.exec(text ?? '')
  if (!m) return null
  let prog = basename(m[1])
  if (prog === 'env' || prog === 'genv') prog = basename(shebangEnvProgram(m[2].trim().split(/\s+/)))
  if (PYTHON.test(prog)) return 'py'
  if (NODEISH.test(prog) && prog !== 'npx') return 'node'
  return null
}

// One level of local helpers: modules the script imports, resolved next to it.
function localHelperPaths(path, text, kind) {
  // MAILGATESCRIPT1027 R1: next to the script and, for a symlinked entry, next to its real path
  const dirs = [dirname(path)]
  try {
    const real = dirname(realpathSync(path))
    if (!dirs.includes(real)) dirs.push(real)
  } catch { /* lexical directory only */ }
  // MAILGATESCRIPT1027 R2: the limit applies per directory, so a symlinked entry's real-path helpers are looked at
  const lists = []
  for (const dir of dirs) {
    const out = []
    if (kind === 'py') {
      for (const m of text.matchAll(PY_LOCAL_IMPORT)) {
        if (m[1] && m[1].startsWith('.')) {
          const rest = m[1].replace(/^\.+/, '')
          let base = dir
          for (let i = 0; i < m[1].length - rest.length - 1; i++) base = dirname(base)
          const rels = rest ? [rest.split('.').join('/')] : (m[2] ?? '').split(',').map((n) => n.trim().split(/\s+/)[0])
          for (const rel of rels) {
            if (rel) out.push(join(base, `${rel}.py`), join(base, rel, '__init__.py'))
          }
          continue
        }
        const names = m[1] ? [m[1]] : (m[3] || '').split(',').map((n) => n.trim().split(/\s+/)[0])
        for (const name of names) {
          if (!name || name.startsWith('.')) continue
          const rel = name.split('.').join('/')
          out.push(join(dir, `${rel}.py`), join(dir, rel, '__init__.py'))
        }
      }
    } else {
      for (const m of text.matchAll(NODE_LOCAL_IMPORT)) {
        for (const ext of NODE_EXTS) out.push(resolve(dir, m[1] + ext))
      }
    }
    lists.push([...new Set(out)].filter((p) => p !== path).slice(0, HELPER_LIMIT))
  }
  return [...new Set(lists.flat())]
}

// MAILGATEAPIB1027: a script file's (or helper's) text: the mail imports, the web mail APIs, and a CALL that runs a
// mail program (a process-starting call whose first argument, a string or a list's first item, starts with
// sendmail, msmtp or swaks; read on the raw text). See _FILE_EXEC_SENDER in hooks/outgoing-copy-gate.py for why
// not the looser code-string rule. Mirrors _text_sends there.
// Samu 50995 N1: the call is found on the MASKED text (a call shape quoted inside a prose literal is blanked there),
// its first argument is read from the RAW text at the same position. The masker keeps the length in code points,
// not in UTF-16 units, so the position is carried over in code points.
const FILE_EXEC_CALL = new RegExp(
  String.raw`(?:\bsubprocess\.(?:run|call|check_call|check_output|Popen)|\bos\.(?:system|popen)|\bexec(?:File)?(?:Sync)?|\bspawn(?:Sync)?)\s*\(`, 'g')
const FILE_EXEC_ARG = new RegExp(
  String.raw`^\s*\[?\s*['"` + '`' + String.raw`](?:[^'"` + '`' + String.raw`\s]*\/)?(?:sendmail|msmtp|swaks)(?=['"` + '`' + String.raw`\s])`)
function fileExecSends(raw, masked) {
  // not expected; the raw text is then judged alone, which errs toward a send
  if (Array.from(raw).length !== Array.from(masked).length) masked = raw
  const width = (s, i) => (s.codePointAt(i) > 0xffff ? 2 : 1)
  let at = 0 // the same code point in the masked text and
  let rawAt = 0 // in the raw one
  for (const m of masked.matchAll(FILE_EXEC_CALL)) {
    for (const end = m.index + m[0].length; at < end;) {
      at += width(masked, at)
      rawAt += width(raw, rawAt)
    }
    if (FILE_EXEC_ARG.test(raw.slice(rawAt))) return true
  }
  return false
}
const textSends = (raw, masked, imports) =>
  imports.test(masked) || webMailSends(masked) || fileExecSends(raw, masked)
// NFKCPYIDENT1116 (card 9b8e0141): a python file is judged raw and NFKC-normalized
function fileTextSends(text, lang, imports) {
  if (textSends(text, maskProseLiterals(text, lang), imports)) return true
  const n = nfkcVariant(text, lang)
  return n !== null && textSends(n, maskProseLiterals(n, lang), imports)
}
function fileSends(path, text, kind, readScript) {
  const imports = kind === 'py' ? PY_MAIL_IMPORT : NODE_MAIL_IMPORT
  const lang = kind === 'py' ? 'py' : 'js'
  if (fileTextSends(text, lang, imports)) return true
  // The helpers are found on the raw text: a helper named only in a docstring is read too, which errs toward a send.
  return localHelperPaths(path, text, kind).some((h) => {
    const t = readScript(h)
    return t !== null && fileTextSends(t, lang, imports)
  })
}

// python runs a directory's __main__.py, and a zip app's __main__.py from inside the archive
// (MAILGATEDIRZIP1027). The archive is not unpacked here, so a zip run by python is a send.
const ZIP_MAGIC = 'PK\u0003\u0004'
// JSCDSEND1104: { readable, sends } like the python twin's _judge_candidates for one path.
function judgeScript(path, kind, readScript) {
  let p = path
  let text = readScript(p)
  if (text === null && kind === 'py') {
    p = join(path, '__main__.py')
    text = readScript(p)
  }
  // node runs DIR/package.json "main", else DIR/index.js; a main that cannot be read as named is a send
  if (text === null && kind === 'node') {
    const pkg = readScript(join(path, 'package.json'))
    let main = null
    if (pkg !== null) {
      try { main = JSON.parse(pkg)?.main ?? null } catch { return { readable: true, sends: true } }
    }
    const declared = typeof main === 'string' && main !== ''
    p = declared ? resolve(path, main) : join(path, 'index.js')
    text = readScript(p)
    if (text === null && declared) return { readable: true, sends: true }
  }
  if (text === null) return { readable: false, sends: false }
  if (kind === 'py' && text.includes(ZIP_MAGIC)) return { readable: true, sends: true }
  return { readable: true, sends: fileSends(p, text, kind, readScript) }
}

function scriptFileSends(path, kind, readScript) {
  return judgeScript(path, kind, readScript).sends
}

// Any readable candidate that sends is a send; the candidates are where the script may be (the cwd, each cd target).
function judgeCandidates(paths, kind, readScript) {
  let readable = false
  for (const path of paths) {
    const r = judgeScript(path, kind, readScript)
    if (!r.readable) continue
    readable = true
    if (r.sends) return { readable: true, sends: true }
  }
  return { readable, sends: false }
}

// MAILGATEDIRZIP1027: MOD of `-m MOD` / `-mMOD` among the interpreter options, else null (the Python twin's
// _python_module). `python -m MOD` runs MOD.py or MOD/__main__.py under cwd; an installed module cannot be
// read here, so with no readable candidate it is not a send.
function pythonModule(rest) {
  return pythonArgs(rest).module
}
// JSCDSEND1104 (Samu 69538 / 69623): a run is ADDRESSED when the command names a recipient: --to / --cc / --bcc (any
// value) or an e-mail address anywhere in it. This gate (a hard deny) calls the fail-closed branches (an undecidable cd
// or -m, a missing or unreadable script) a send ONLY on an addressed run: without an address, a script the gate cannot
// read is no send (a developer's `cd $WT && python3 -m pytest`, a script written and run in one command). ISSUE2582
// (Samu 72403): an undecidable SCRIPT PATH is no longer among them, it is a send on every run, as on the main gate.
// A READABLE sender is a send either way, as it takes the address from inside. The main agent's approval gate (the
// python twin) keeps the fail-closed branches on every run (its _FAIL_CLOSED_NEEDS_ADDRESS is false): this is the one
// place the two gates differ, and script-run-cases.json holds both verdicts per row (main / sub).
const FAIL_CLOSED_NEEDS_ADDRESS = true
// An e-mail address anywhere in the word: the match of /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/,
// found linearly (PERFMEMO502): the unanchored regex retries from every start of a long local-part run. The local part
// needs one allowed character right before an @, and the domain (which holds no @) starts right after it.
const EMAIL_LOCAL_CHAR = /^[A-Za-z0-9._%+-]$/
const EMAIL_DOMAIN_HEAD = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/
function hasEmailInWord(w) {
  for (let at = w.indexOf('@'); at !== -1;) {
    const next = w.indexOf('@', at + 1)
    if (at > 0 && EMAIL_LOCAL_CHAR.test(w[at - 1]) && EMAIL_DOMAIN_HEAD.test(w.slice(at + 1, next === -1 ? w.length : next))) return true
    at = next
  }
  return false
}
function wordIsAddress(w) {
  return ADDRESS_FLAG.test(w) || hasEmailInWord(w)
}
function runIsAddressed(rest, cmdWords) {
  if (rest.some(wordIsAddress)) return true
  const m = cmdWordsMemo(cmdWords)
  if (m.addressed === undefined) m.addressed = cmdWords.some(wordIsAddress)
  return m.addressed
}
function cmdWordsHaveSubstCd(cmdWords) {
  const m = cmdWordsMemo(cmdWords)
  if (m.subst === undefined) m.subst = cmdWords.includes(SUBST_MARK)
  return m.subst
}

function pythonModuleSends(module, cwd, readScript, cmdWords = [], addressed = false) {
  if (!/^[\w.]+$/.test(module)) return false
  const rel = module.split('.').join('/')
  const { bases, undecidable } = cdBases(cwd, cmdWords)
  if (undecidable) return true // MAILGATEBASHC1209: a cd that cannot be resolved: a send, addressed or not (as on the main gate)
  // PERFMEMO502 (review E1): the candidates depend on (module, cwd, the command's cds) only: judged once per command and reader
  const mm = cmdWordsMemo(cmdWords)
  if (mm.moduleReader !== readScript) { mm.moduleReader = readScript; mm.module = new Map() }
  const mkey = (typeof cwd === 'string' ? 's' + cwd : 'x') + '\0' + module
  let sends = mm.module.get(mkey)
  if (sends === undefined) {
    const paths = bases.flatMap((b) => [resolve(b, rel + '.py'), resolve(b, rel, '__main__.py')])
    sends = judgeCandidates(paths, 'py', readScript).sends
    mm.module.set(mkey, sends)
  }
  return sends
}

// PERFMEMO502 (review E1): a `bash -c CODE` head runs scriptRunSends on CODE with the outer command's words as its cd
// words; the same CODE under the same outer command, cwd, depth and reader gives the same answer, so it is judged once.
function nestedRunSends(code, cwd, readScript, depth, cmdWords) {
  if (typeof code !== 'string') return scriptRunSends(code, cwd, readScript, depth, cmdWords)
  const nm = cmdWordsMemo(cmdWords)
  if (nm.nestedReader !== readScript) { nm.nestedReader = readScript; nm.nested = new Map() }
  const key = [depth, typeof cwd === 'string' ? 's' + cwd : 'x', code].join('\0')
  let r = nm.nested.get(key)
  if (r === undefined) { r = scriptRunSends(code, cwd, readScript, depth, cmdWords); nm.nested.set(key, r) }
  return r
}

function headRunsSenderScript(toks, cwd, readScript, depth, cmdWords = []) {
  if (!toks || !toks.length) return false
  const prog = basename(toks[0])
  const rest = sliceTok(toks, 1)
  // M7b2 (BE-4cce85f5 F1): the argv without the here-string is judged as well as the word reading. Twin: _head_runs_sender_script.
  if ((PYTHON.test(prog) || NODEISH.test(prog)) && rest.some((t) => HERESTR_OP.test(t)) &&
      headRunsSenderScript([toks[0], ...dropHerestrings([...rest])], cwd, readScript, depth, cmdWords)) return true
  // 9593e4c5 (T2, T3): and the argv without any redirection (`python3 -W </dev/null -W x.py`); it has none left: one level
  const bare = PYTHON.test(prog) || NODEISH.test(prog) ? bareArgv(rest) : rest
  if (bare.length < rest.length && headRunsSenderScript(sliceTok(bare, 0, undefined, [toks[0]]), cwd, readScript, depth, cmdWords)) return true
  if (WRAPPER_SHELL.test(prog)) {
    if (depth >= SHELL_C_DEPTH) return false
    for (let i = 0; i < rest.length - 1; i++) {
      if (!SHELL_C_FLAG.test(rest[i])) continue
      const v = afterRedirs(rest, i + 1)
      // COPYSUBST1116: the body as written AND with the double-quote escapes undone (this only adds a verdict)
      if (v < rest.length && [...new Set([rest[v], undoDquoteEscapes(rest[v])])].some((b) => nestedRunSends(b, cwd, readScript, depth + 1, cmdWords))) return true
    }
    return false
  }
  let evalRest = rest
  let isEval = prog === 'eval'
  if (prog === 'builtin' || prog === 'command') {
    // Revizor 4123 L2, 4138 L8: `builtin eval ...`, `builtin command eval ...`, `command -p eval ...`
    let k = 0
    while (k < rest.length && (['builtin', 'command', '--'].includes(rest[k]) || /^-[pvV]+$/.test(rest[k]))) k++
    if (k < rest.length && basename(rest[k]) === 'eval') {
      isEval = true
      evalRest = rest.slice(k + 1)
    }
  }
  if (isEval) {
    // COPYSUBST1116: eval runs its joined words as a command line
    if (evalRest[0] === '--') evalRest = evalRest.slice(1) // Revizor 4123 L2: `eval -- ...`
    if (depth >= SHELL_C_DEPTH || !evalRest.length) return false
    const line = evalRest.join(' ')
    return [...new Set([line, undoDquoteEscapes(line)])].some((b) => scriptRunSends(b, cwd, readScript, depth + 1, cmdWords))
  }
  let script
  let kind
  // the fail-closed branches below fire when `addressed` (see FAIL_CLOSED_NEEDS_ADDRESS)
  // Samu 69648 (3a): after a command-substitution cd, what runs is out of sight even without an address
  const addressed = !FAIL_CLOSED_NEEDS_ADDRESS || cmdWordsHaveSubstCd(cmdWords) || runIsAddressed(rest, cmdWords)
  if (PYTHON.test(prog)) {
    if (addressFlagGiven(rest)) return true // also under -m / -c, where no file is named
    const pa = pythonArgs(rest)
    if (pa.undecidable) return true // EMAILGATEOPT1207: an option this gate cannot read hides where the script is
    // -W category / -X presite modules: python imports them from the script's folder (or the cwd) before the script
    const scriptDirs = pa.script !== null ? resolveScriptPaths(pa.script, cwd, cmdWords).map((p) => dirname(p)) : []
    const importWords = [...cmdWords, ...scriptDirs.flatMap((d) => ['cd', d])]
    if (pa.imports.some((m) => pythonModuleSends(m, cwd, readScript, importWords, addressed))) return true
    if (pa.module) return pythonModuleSends(pa.module, cwd, readScript, cmdWords, addressed)
    script = pa.script
    kind = 'py'
  } else if (NODEISH.test(prog)) {
    // EMAILGATEOPT1207: the runtime's own options are read, so the script is found past them
    // M7b2 (item 4): `node <<< X` / `nodejs <<< X`: the main gate reads the here-string operator as node's script, an
    // extensionless file that does not exist, a send (MISSINGSEND502); this gate agrees for that one shape
    // card 6a527354 (F10 N2): and for `node <<'EOF'` / `node <<EOF` / `node << EOF`: the heredoc operator is that same
    // extensionless script word, so the python twin calls the run a send whatever the body says (fail-closed); the
    // body of an exec-capable node heredoc is out of sight here, which makes this the only reading that does not miss one
    script = nodeScriptOperand(prog, rest)
    if (['node', 'nodejs'].includes(prog.toLowerCase()) && script !== null && /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<-?[^\s<]*)$/.test(script)) return true
    // card ff8723f2 C1b: the option reader drops redirections (`withoutRedirections`), so the operator is never the script
    // word any more; the base read it as one. A node run that names no script and no code but has a here-string or a
    // heredoc operator reads its program from that body, which is out of sight here: a send, as on the base.
    // (With the operator dropped, the here-string's own operand word is what the reader calls the script.)
    if (['node', 'nodejs'].includes(prog.toLowerCase())) {
      const opRx = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<-?[^\s<]*)$/
      const k = rest.findIndex((t) => opRx.test(t))
      if (k >= 0) {
        const ra = runtimeArgs(prog, rest)
        if (!ra.undecidable && !ra.code.length && !ra.inner && (script === null || script === rest[k + 1])) return true
      }
    }
    return runtimeRunSends(prog, rest, cwd, readScript, depth, cmdWords, addressed)
  } else if (PKG_RUNNER.test(prog)) {
    // EMAILGATEOPT1207 (Dani 91432 F3): bunx / pnpm exec|dlx / yarn dlx|exec / npm exec|x run a runner like npx
    return pkgRunSends(prog, rest, cwd, readScript, depth, cmdWords, addressed)
  } else if (substArtefact(toks[0])) {
    return false // Samu 69682: a piece of a cut command substitution, not a file that runs
  } else if (SCRIPT_FILE.test(toks[0]) || toks[0].includes('/')) {
    // a directly executed file: its #! line picks the interpreter, else its extension; every candidate on its own
    const extKind = /\.py$/i.test(toks[0]) ? 'py' : SCRIPT_FILE.test(toks[0]) ? 'node' : null
    if (relativeUnderUndecidableCd(toks[0], cwd, cmdWords)) return true // MAILGATEBASHC1209: addressed or not
    const addr = addressFlagGiven(rest)
    // PERFMEMO502: which candidates are readable with a kind, and whether one of them sends, depend on the operand, the
    // cwd and the command's cds only: computed once per command and reader. Same verdict as the per-head loop it
    // replaces: a readable candidate + an address flag is a send; else a send iff one readable candidate sends.
    const dm = cmdWordsMemo(cmdWords)
    if (dm.directReader !== readScript) { dm.directReader = readScript; dm.direct = new Map() }
    const dkey = [extKind ?? '', typeof cwd === 'string' ? 's' + cwd : 'x', toks[0]].join('\0')
    let direct = dm.direct.get(dkey)
    if (!direct) {
      const found = []
      for (const path of resolveScriptPaths(toks[0], cwd, cmdWords)) {
        const head = readScript(path, SHEBANG_READ_LIMIT)
        if (head === null) continue
        const k = shebangKind(head) ?? extKind
        if (k) found.push([path, k])
      }
      direct = { found, sends: undefined }
      dm.direct.set(dkey, direct)
    }
    const readable = direct.found.length > 0
    if (readable && addr) return true
    if (readable) {
      if (direct.sends === undefined) direct.sends = direct.found.some(([path, k]) => scriptFileSends(path, k, readScript))
      return direct.sends
    }
    if (!extKind) return false // no candidate with a kind is readable: a #! line cannot be known, the extension gives none
    // the kind is known and no candidate is readable: fail-closed when addressed (JSCDSEND1104); an undecidable path
    // (`$D/x.py`) always (ISSUE2582, Samu 72403, the same tightening as above)
    return addressed || UNDECIDABLE_PATH.test(toks[0])
  } else {
    return false
  }
  if (script === null) return false
  return scriptOperandSends(script, prog, kind, cwd, readScript, cmdWords, addressed)
}

// The script operand of an interpreter run (also a module a JS runtime preloads by path, EMAILGATEOPT1207).
function scriptOperandSends(script, prog, kind, cwd, readScript, cmdWords, addressed) {
  // ISSUE2582 (Samu 72403): an undecidable SCRIPT PATH (`python3 $X`, `node $D/x.js`, a variable the command does not
  // provably set) is a send on this gate too, addressed or not, as on the main gate. A TIGHTENING: before, an unaddressed
  // one passed here, so `D=$(..); python3 $D/send.py` ran unread. An undecidable cd before a relative script or -m
  // is a send on every run too (MAILGATEBASHC1209).
  if (UNDECIDABLE_PATH.test(script)) return true
  if (relativeUnderUndecidableCd(script, cwd, cmdWords)) return true // MAILGATEBASHC1209: addressed or not
  let paths = resolveScriptPaths(script, cwd, cmdWords)
  if (['node', 'nodejs'].includes(prog.toLowerCase()) && !/\.[^/]*$/.test(basename(script))) { // M7a: nodejs is node
    // Samu 69538: node loads an extensionless script as X, X.js or X.json; a native X.node addon cannot be read here
    if (addressed && paths.some((p) => readScript(p + '.node', SHEBANG_READ_LIMIT) !== null)) return true
    paths = paths.flatMap((p) => [p, p + '.js', p + '.json'])
  }
  // PERFMEMO502: the candidates depend on (operand, cwd, the command's cds, node's extension rule) only, so a repeated run of
  // the same script is judged once per command and reader
  const jm = cmdWordsMemo(cmdWords)
  if (jm.judgeReader !== readScript) { jm.judgeReader = readScript; jm.judge = new Map() }
  const jkey = [kind, ['node', 'nodejs'].includes(prog.toLowerCase()) ? 'n' : '', typeof cwd === 'string' ? 's' + cwd : 'x', script].join('\0')
  let judged = jm.judge.get(jkey)
  if (!judged) { judged = judgeCandidates(paths, kind, readScript); jm.judge.set(jkey, judged) }
  const { readable, sends } = judged
  if (readable) return sends
  // JSCDSEND1104: a missing script is a send when addressed; `bun test` is not
  return addressed && (SCRIPT_FILE.test(script) || script.includes('/'))
}

// Samu 69538: the tokenizer cuts a command substitution out of its word, so `cd $(git rev-parse --show-toplevel)` and a
// backtick cd reach cdBases as a bare `cd` (and the next segment's first word looked like its DIR). Read on the raw
// command: such a cd or pushd is an undecidable cd.
const SUBST_CD = /(?:^|[\s;&|(!{])(?:cd|pushd)(?:\s+-\S*)*\s+["']?[^\s;&|"']*(?:\$\(|`)/
// the undecidable cd word handed on for it; also what tells headRunsSenderScript a substitution cd was seen
const SUBST_MARK = '$CMD_SUBST_CD'

// Samu 69682 (1): the tokenizer does not nest quotes inside a command substitution, so `H="$(cd "$(...)" && pwd)/x"`
// comes out in pieces, and ` && pwd)/x` stood at a segment's head like a file run by path. A head that starts with
// whitespace, or has more `)` than `(`, is such a piece: no file runs under that name. The python twin agrees.
// SUBSTART502 (card 502aae6b, Brainy 11949): not called. It also passed a quoted word whose text stands unquoted in
// the outer shell (corpus 20746, 26072); db495a22 judges such a head as a file run. The python twin agrees.
// eslint-disable-next-line no-unused-vars
function substArtefact(t) {
  if (/^\s/.test(t)) return true
  let open = 0, close = 0
  for (const ch of t) { if (ch === '(') open++; else if (ch === ')') close++ }
  return close > open
}

// Samu 69682 (2): substitutions whose value is known from a literal path are resolved on the raw command before it is
// tokenized: $(dirname P), $(basename P), $(realpath P), P a literal (quoted or not), nested too. A cd after one is a
// literal cd. With a variable argument ("$0", $VAR, ${VAR}) the substitution becomes an outside variable: the cd is
// undecidable, but no command-substitution mark (a script's own `cd "$(dirname "$0")"` must not be a deny). Any other
// substitution, or one with options, stays as it is.
const DET_SUBST = /\$\(\s*(dirname|basename|realpath)\s+(?:"([^"$`\\]*)"|'([^']*)'|([^\s$`'"()|;&<>*?[\]{}\\]+)|("?)(\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*|[0-9]))\5)\s*\)/
const OUTSIDE_PATH_VAR = '$GATE_OUTSIDE_PATH'
const SAFE_LITERAL = /^[^\s$`'"()|;&<>*?[\]{}\\]+$/
function detSubstValue(fn, p, cwd) {
  if (fn === 'dirname') {
    const s = p.replace(/\/+$/, '') || '/'
    if (s === '/') return '/'
    const i = s.lastIndexOf('/')
    if (i < 0) return '.'
    return s.slice(0, i).replace(/\/+$/, '') || '/'
  }
  if (fn === 'basename') {
    const s = p.replace(/\/+$/, '')
    return s === '' ? '/' : s.split('/').pop()
  }
  const abs = isAbsolute(p) ? p : (typeof cwd === 'string' && isAbsolute(cwd) ? join(cwd, p) : null)
  if (abs === null) return null
  try { return realpathSync(abs) } catch { return resolve(abs) }
}
function resolveDeterministicSubst(cmd, cwd) {
  let s = cmd
  for (let n = 0; n < 16; n++) {
    const m = DET_SUBST.exec(s)
    if (!m) break
    let v
    if (m[6] !== undefined) v = OUTSIDE_PATH_VAR
    else {
      const p = m[2] ?? m[3] ?? m[4]
      v = p === OUTSIDE_PATH_VAR ? OUTSIDE_PATH_VAR : detSubstValue(m[1], p, cwd)
      if (v === null || !(v === OUTSIDE_PATH_VAR || SAFE_LITERAL.test(v))) break
    }
    s = s.slice(0, m.index) + v + s.slice(m.index + m[0].length)
  }
  return s
}

// Samu 69648 (2): a shell comment is no recipient and runs nothing. The python twin's shlex drops an unquoted `#...`;
// this tokenizer kept it, so `cd $WT && python3 -m pytest # ask a@x.hu` was an addressed run here only. Dropped as bash
// does: an unquoted `#` at the start of a word, up to the newline (kept, so the next line is still a command); a
// quoted `#` is text. Run on the command after its heredoc bodies are cut (a body is data, not shell).
function stripShellComments(cmd) {
  let out = ''
  let q = null
  const parens = [] // Bence 69701: 's' for an open $( , 'p' for a plain ( -- which ) closes a command substitution
  let substCloseAt = -1
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (q) {
      if (ch === '\\' && q === '"' && i + 1 < cmd.length) { out += ch + cmd[++i]; continue }
      if (ch === q) q = null
      out += ch
      continue
    }
    if (ch === '\\' && i + 1 < cmd.length) { out += ch + cmd[++i]; continue }
    if (ch === "'" || ch === '"') { q = ch; out += ch; continue }
    // a ) that closes a $( ends no word: `$(echo a)#x` is one word (Bence 69701, as the python twin's mask)
    if (ch === '#' && (i === 0 || /[\s;&|(]/.test(cmd[i - 1]) || (cmd[i - 1] === ')' && substCloseAt !== i - 1))) {
      while (i + 1 < cmd.length && cmd[i + 1] !== '\n') i++
      continue
    }
    if (ch === '$' && cmd[i + 1] === '(') { parens.push('s'); out += '$('; i++; continue }
    if (ch === '(') parens.push('p')
    else if (ch === ')' && parens.length && parens.pop() === 's') substCloseAt = i
    out += ch
  }
  return out
}

// Samu 69648 (3a): `D=dir; cd $D` (also `export D=dir`) names a directory the command itself sets. That literal dir is
// handed on as one more cd word, so a script there is read; the `cd $D` itself stays undecidable (the variable may be
// set elsewhere when the assignment does not run). A VAR set only outside the command is not resolved.
const VAR_REF = /^\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))$/
function assignedCdDirs(segments) {
  const vars = new Map()
  const out = []
  for (const toks of segments) {
    const assigns = toks[0] === 'export' ? toks.slice(1) : toks
    if (assigns.length && assigns.every((t) => ENV_ASSIGN.test(t))) {
      for (const t of assigns) {
        const eq = t.indexOf('=')
        const v = t.slice(eq + 1)
        if (v === '' || UNDECIDABLE_PATH.test(v)) vars.delete(t.slice(0, eq))
        else vars.set(t.slice(0, eq), v)
      }
      continue
    }
    for (let i = 1; i < toks.length; i++) {
      if (toks[i - 1] !== 'cd' && toks[i - 1] !== 'pushd' && !(toks[i - 1] === '--' && (toks[i - 2] === 'cd' || toks[i - 2] === 'pushd'))) continue
      const m = VAR_REF.exec(toks[i])
      const v = m ? vars.get(m[1] ?? m[2]) : undefined
      if (v !== undefined) out.push(v)
    }
  }
  return out
}

// ISSUE2582 (A): `D=/x; python3 $D/a.py` -- a variable the command itself sets to a literal is filled in where its value
// at run time is certain; everything else keeps the variable (today's verdict). The full proof is at the python twin's
// _bind_literal_vars (outgoing-copy-gate.py); the two agree, script-run-cases.json binds them.
// Samu 72415: a block keyword opens / closes a block (an assignment inside one does not bind). Dani (review of #2586):
// the NAME may appear nowhere in the command but in its one assignment and its plain uses; eval / source / `.` / alias /
// autoload / trap in command position (also behind command / builtin / exec / ...) switch the binding off.
const BIND_GLOBAL_BLOCK = new Set(['eval', 'source', '.', 'alias', 'autoload', 'trap'])
const BIND_PRECMD = new Set(['command', 'builtin', 'exec', 'noglob', 'nocorrect', '-', 'nohup', 'nice', 'time'])
const BIND_OPEN = new Set(['if', 'while', 'until', 'case', '{', 'for', 'select'])
const BIND_CLOSE = new Set(['fi', 'done', 'esac', '}'])
const BIND_LEAD = new Set(['then', 'do', 'else', 'elif', '!', 'time'])
function substEnd(cmd, i) {
  // the index just past the `$(...)` or backtick substitution that starts at i (inside double quotes), else -1
  if (cmd[i] === '`') {
    for (let j = i + 1; j < cmd.length; j++) {
      if (cmd[j] === '\\') { j++; continue }
      if (cmd[j] === '`') return j + 1
    }
    return -1
  }
  let depth = 0
  let q = null
  for (let j = i + 1; j < cmd.length; j++) {
    const c = cmd[j]
    if (q) {
      if (c === '\\' && q === '"') { j++; continue }
      if (c === q) q = null
    } else if (c === '\\') j++
    else if (c === "'" || c === '"') q = c
    else if (c === '(') depth++
    else if (c === ')') { depth--; if (depth === 0) return j + 1 }
  }
  return -1
}
const BIND_NAME = /[A-Za-z_][A-Za-z_0-9]*/y
const BIND_LITERAL = /^[^\s$`'"()|;&<>*?[\]{}\\!~#]+$/
const BIND_ASSIGN = /^([A-Za-z_][A-Za-z_0-9]*)(\[[^\]]*\])?(\+?)=/
function bindName(s, at) {
  BIND_NAME.lastIndex = at
  const m = BIND_NAME.exec(s)
  return m ? { name: m[0], end: at + m[0].length } : null
}
function heredocBodySpans(cmd) {
  return heredocRawMatches(cmd).map((m) => [m.index + m[1].length + 1, m.index + m[0].length - m[2].length])
}
function bindScan(cmd) {
  const spans = heredocBodySpans(cmd)
  // SPANMAP502: the first non-empty span at each start, looked up per character in O(1) (a search of every span per
  // character is quadratic on many heredocs); the same span the in-order search picked.
  const spanAt = new Map()
  for (const [s, e] of spans) if (e > s && !spanAt.has(s)) spanAt.set(s, e)
  const segs = []
  const stack = []
  let depth = 0
  let cur = { words: [], sepBefore: null, depth: 0 }
  let word = null
  let q = null
  const newWord = (pos) => ({ text: '', quoted: false, escaped: false, refs: [], start: pos })
  const endWord = () => { if (word !== null) { cur.words.push(word); word = null } }
  const endSeg = (sep) => {
    endWord()
    cur.sepAfter = sep
    if (cur.words.length) segs.push(cur)
    cur = { words: [], sepBefore: sep, depth }
  }
  const n = cmd.length
  let i = 0
  while (i < n) {
    // EMPTYBODY502 (card 502aae6b): the db495a22 HEREDOC_RE also matches an empty body (`<<EOF\nEOF`), whose span is
    // [s, s]; jumping to s again never moved on (a 338-byte command hung the gate). An empty body holds nothing to skip.
    const skipTo = spanAt.get(i)
    if (skipTo !== undefined) { i = skipTo; continue } // a heredoc body: data, not shell
    const ch = cmd[i]
    if (q === "'") {
      if (ch === "'") q = null
      else word.text += ch // a single-quoted `$D` is the literal text: no ref is recorded, nothing is filled in
      i++
      continue
    }
    if (ch === '\\' && i + 1 < n) { // an escaped `\$D` is literal text too: no ref
      if (word === null) word = newWord(i)
      word.escaped = true // inside "..." a backslash may stay: the value is not certain, never bound
      word.text += cmd[i + 1]
      i += 2
      continue
    }
    if (ch === '$' && i + 1 < n && (cmd[i + 1] === '{' || bindName(cmd, i + 1))) {
      if (word === null) word = newWord(i)
      if (cmd[i + 1] === '{') {
        const m = bindName(cmd, i + 2)
        if (m && cmd[m.end] === '}') {
          if (!':[('.includes(cmd[m.end + 1] ?? 'x')) word.refs.push([m.name, i, m.end + 1]) // zsh modifier / subscript
          word.text += cmd.slice(i, m.end + 1)
          i = m.end + 1
          continue
        }
        word.text += ch // ${D%x}, ${D:-x}, ...: not filled in (and ${D=x} cannot change a D set before)
        i++
        continue
      }
      const m = bindName(cmd, i + 1)
      if (!':[('.includes(cmd[m.end] ?? 'x')) word.refs.push([m.name, i, m.end]) // zsh `$D:h` modifier, `$D[1]` subscript
      word.text += cmd.slice(i, m.end)
      i = m.end
      continue
    }
    if (q === '"') {
      if (ch === '"') q = null
      else if (ch === '`' || cmd.startsWith('$(', i)) {
        const end = substEnd(cmd, i)
        if (end < 0) return null // an unclosed substitution: not read here
        // a quoted "$(...)" runs in a subshell: nothing in it is filled in (a name in it is one more occurrence)
        word.text += cmd.slice(i, end)
        i = end
        continue
      } else word.text += ch
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      if (word === null) word = newWord(i)
      word.quoted = true
      q = ch
      i++
      continue
    }
    if (ch === '#' && word === null) {
      while (i < n && cmd[i] !== '\n') i++
      continue
    }
    if (ch === ' ' || ch === '\t') { endWord(); i++; continue }
    if (ch === '\n' || ch === ';') { endSeg(';'); i++; continue }
    if (ch === '`') {
      if (stack.length && stack[stack.length - 1] === 'b') stack.pop()
      else stack.push('b')
      depth = stack.length
      endSeg('(')
      i++
      continue
    }
    if (cmd.startsWith('$(', i)) { stack.push('s'); depth = stack.length; endSeg('('); i += 2; continue }
    if (ch === '(') { stack.push('p'); depth = stack.length; endSeg('('); i++; continue }
    if (ch === ')') { if (stack.length) stack.pop(); depth = stack.length; endSeg(')'); i++; continue }
    if (ch === '&' || ch === '|') {
      const prev = i ? cmd[i - 1] : ''
      const nxt = i + 1 < n ? cmd[i + 1] : ''
      if (ch === '&' && (prev === '<' || prev === '>' || nxt === '>')) {
        if (word === null) word = newWord(i)
        word.text += ch // a redirect (2>&1, &>), not a background run
        i++
        continue
      }
      if (ch === '|' && prev === '>') { word.text += ch; i++; continue } // >| is a redirect
      if (cmd.startsWith('&&', i) || cmd.startsWith('||', i)) { endSeg(cmd.slice(i, i + 2)); i += 2; continue }
      const pipeAmp = cmd.startsWith('|&', i)
      endSeg(pipeAmp ? '|&' : ch)
      i += pipeAmp ? 2 : 1
      continue
    }
    if (word === null) word = newWord(i)
    word.text += ch
    i++
  }
  if (q) return null
  endSeg(null)
  return segs
}
export function bindLiteralVars(cmd) {
  if (!cmd.includes('$') || !cmd.includes('=')) return cmd
  const scanned = bindScan(cmd)
  if (scanned === null) return cmd
  const segs = scanned
  // BINDBODY502 (card 502aae6b U1c, BE-A1), the twin of outgoing-copy-gate.py: the skipped spans come from the
  // quote-blind heredoc regex, so a quoted / commented `<<EOF` hid a real `X=send.py` line from the count. The names
  // are counted in the WHOLE command, bodies included: a name written anywhere else is not bound.
  const outside = cmd
  if (/(?<![A-Za-z0-9_])IFS(?![A-Za-z0-9_])/.test(outside)) return cmd
  let block = 0 // how many blocks are open at the segment
  for (const seg of segs) {
    const words = seg.words
    let k = 0
    while (k < words.length && !words[k].quoted) {
      const t = words[k].text
      if (BIND_OPEN.has(t)) {
        block++
        if (t === 'for' || t === 'select' || t === 'case') { k = words.length; break } // the rest is a word list
        k++
        continue
      }
      if (BIND_CLOSE.has(t)) { block = Math.max(0, block - 1); k++; continue }
      if (BIND_LEAD.has(t)) { k++; continue }
      break
    }
    seg.block = block // eval / source / `.` ... in command position: boundIsPlain, quoted or not
  }
  const refCount = new Map()
  for (const seg of segs) for (const w of seg.words) for (const [name] of w.refs) refCount.set(name, (refCount.get(name) ?? 0) + 1)
  const binds = new Map() // name -> [segment index, value, conditional]
  segs.forEach((seg, idx) => {
    const words = seg.words
    const assigns = words.length && words[0].text === 'export' && !words[0].quoted ? words.slice(1) : words
    if (!assigns.length || !assigns.every((w) => BIND_ASSIGN.test(w.text))) return
    if (seg.depth !== 0 || seg.block !== 0 || ![null, ';', '&&', '||'].includes(seg.sepAfter)) return
    let conditional
    if (seg.sepBefore === null || seg.sepBefore === ';') conditional = false
    else if (seg.sepBefore === '&&') conditional = true
    else return
    for (const w of assigns) {
      const eq = w.text.indexOf('=')
      const name = w.text.slice(0, eq)
      const value = w.text.slice(eq + 1)
      if (w.escaped || !BIND_LITERAL.test(value) || name === 'IFS') continue
      const occurrences = (outside.match(new RegExp(String.raw`(?<![A-Za-z0-9_])` + name + String.raw`(?![A-Za-z0-9_])`, 'g')) || []).length
      if (occurrences !== 1 + (refCount.get(name) ?? 0)) continue // the name is named somewhere else: it may be set another way
      binds.set(name, [idx, value, conditional])
    }
  })
  if (!binds.size) return cmd
  const edits = []
  segs.forEach((seg, idx) => {
    const words = seg.words
    words.forEach((w, k) => {
      const prev = k ? words[k - 1].text : null
      const prev2 = k > 1 ? words[k - 2].text : null
      const atCd = prev === 'cd' || prev === 'pushd' || (prev === '--' && (prev2 === 'cd' || prev2 === 'pushd'))
      for (const [name, start, end] of w.refs) {
        const b = binds.get(name)
        if (b === undefined || idx <= b[0]) continue
        // CDABSBIND: a cd target only when the value is absolute (no CDPATH) and the use starts the word
        if (atCd && !(b[1].startsWith('/') && new RegExp(`^"?\\$\\{?${name}(?![A-Za-z0-9_])`).test(w.text))) continue
        if (b[2] && segs.slice(b[0], idx).some((s) => s.sepAfter !== '&&')) continue
        edits.push([start, end, b[1], name])
      }
    })
  })
  let bound = cmd
  for (const [start, end, value] of [...edits].sort((a, b) => b[0] - a[0])) bound = bound.slice(0, start) + value + bound.slice(end)
  // each bound name stands once in the bound command plus its uses left as they were (see the python twin)
  const expected = new Map([...binds.keys()].map((n) => [n, 1 + (refCount.get(n) ?? 0) - edits.filter((e) => e[3] === n).length]))
  return boundIsPlain(bound, expected) ? bound : cmd
}

// Dani (review of #2586, the computed name): the BOUND command is read once more; a variable-setting builtin anywhere,
// a dynamic or quoted command name, arithmetic, an assigning ${...}, a subscript or [[ ... -eq ... ]] keep today's
// verdict for the whole command (see the python twin's _bound_is_plain for the list and the shapes).
const BIND_SETTERS = new Set(['read', 'declare', 'typeset', 'local', 'readonly', 'mapfile', 'readarray', 'getopts', 'let',
  'unset', 'vared', 'zparseopts', 'zstyle', 'integer', 'float'])
const BIND_DYNAMIC_TEXT = /\(\(|\$\[|\$\{[^}]*=|\$\{?[A-Za-z_][A-Za-z_0-9]*\[/
const BIND_ARITH_TEST = /-(?:eq|ne|lt|le|gt|ge)\b/
function boundIsPlain(bound, expected = new Map()) {
  const outside = outsideBodies(bound, 0, bound.length)
  for (const [name, count] of expected) {
    if ((outside.match(new RegExp(String.raw`(?<![A-Za-z0-9_])` + name + String.raw`(?![A-Za-z0-9_])`, 'g')) || []).length !== count) return false
  }
  if (BIND_DYNAMIC_TEXT.test(outside)) return false
  if (outside.includes('[[') && BIND_ARITH_TEST.test(outside)) return false
  const segs = bindScan(bound)
  if (segs === null) return false
  for (const seg of segs) {
    const words = seg.words
    const texts = words.map((w) => w.text)
    for (let i = 0; i < texts.length; i++) {
      const t = texts[i]
      const rest = texts.slice(i + 1)
      if (BIND_SETTERS.has(t)) return false
      if (t === 'export' && !rest.every((x) => BIND_ASSIGN.test(x))) return false
      if ((t === 'printf' || t === 'print') && rest.some((x) => x.startsWith('-v'))) return false
      if (t === 'set' && rest.some((x) => x.startsWith('-A') || x.startsWith('+A'))) return false
    }
    let k = 0
    while (k < words.length && (BIND_OPEN.has(words[k].text) || BIND_CLOSE.has(words[k].text) || BIND_LEAD.has(words[k].text))) {
      if (words[k].text === 'for' || words[k].text === 'select' || words[k].text === 'case') { k = words.length; break }
      k++
    }
    while (k < words.length && BIND_ASSIGN.test(words[k].text)) k++
    while (k < words.length && BIND_PRECMD.has(words[k].text)) k++
    if (k < words.length) {
      const head = words[k]
      if (BIND_GLOBAL_BLOCK.has(head.text) || head.refs.length || head.text.includes('$') || head.text.includes('`')) return false
    }
  }
  return true
}

// ISSUE2582 (B): a script written by a heredoc and then run in the same command is judged by its body (see the python
// twin's _written_scripts for the exact conditions); every other case reads the disk as before.
// MAILGATEWRITTENAND1123: the one provable conditional write (see the python twin's _written_and_chain_ok). The run is
// python only: node resolves a missing P to P.js, P.json, P.node or P/index.js (Dani, review of #3090).
const WRITTEN_AND_CHAIN = /^(?:(?:mkdir(?:[ \t]+-p)?|cd)[ \t]+[A-Za-z0-9_./-]+[ \t]*&&[ \t]*)+$/
function writtenAndChainOk(pre, lineStart, rest, path) {
  if (lineStart !== 0 || !WRITTEN_AND_CHAIN.test(pre)) return false
  return new RegExp(String.raw`^[ \t]*\n[ \t]*python3?[ \t]+` + reEscape(path) + String.raw`(?=[ \t\n;&|]|$)`).test(rest)
}
const WRITTEN_OPENER = new RegExp(
  String.raw`^(?<pre>[^\n'"\x60\\]*(?:;|&&)[ \t]*)?[ \t]*(?:cat[ \t]+>[ \t]*(?<p1>[^\s'"<>;&|$\x60]+)[ \t]+<<-?[ \t]*(?<q1>'?)(?<t1>\w+)\k<q1>` +
  String.raw`|cat[ \t]+<<-?[ \t]*(?<q2>'?)(?<t2>\w+)\k<q2>[ \t]+>[ \t]*(?<p2>[^\s'"<>;&|$\x60]+)` +
  String.raw`|tee[ \t]+(?<p3>[^\s'"<>;&|$\x60-][^\s'"<>;&|$\x60]*)(?:[ \t]+>[ \t]*\/dev\/null)?[ \t]+<<-?[ \t]*(?<q3>'?)(?<t3>\w+)\k<q3>` +
  String.raw`)[ \t]*$`)
function lexists(p) { try { lstatSync(p); return true } catch { return false } } // a dangling symlink counts too
function outsideBodies(cmd, lo, hi) {
  let out = ''
  let pos = lo
  for (const [s, e] of heredocBodySpans(cmd)) {
    if (e <= lo || s >= hi) continue
    out += cmd.slice(pos, Math.max(s, lo))
    pos = Math.min(e, hi)
  }
  return out + cmd.slice(pos, hi)
}
const reEscape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
// Dani (review of #2586): the write must happen: only commands before it that cannot leave P there unnamed (a control
// word is none), and a P that exists now is judged on disk too, which covers noclobber (see the python twin)
const WRITTEN_SAFE_BEFORE = new Set(['mkdir', 'echo', 'printf', 'true', ':', 'test', '[', 'sleep', 'date', 'pwd', 'ls', 'cd',
  'pushd', 'rm', 'cat', 'tee', 'export', 'set'])
function writtenSafeBefore(text) {
  let segments
  try { segments = segmentsTokens(text) } catch { return false }
  for (const toks of segments) {
    const head = toks.find((t) => !ENV_ASSIGN.test(t))
    if (head !== undefined && !WRITTEN_SAFE_BEFORE.has(head)) return false
  }
  return true
}
// PERFMEMO502: /(?:^|[\s;&|(])(?:g?env)\s[^\n]*(?:-C|--chdir)/.test(cmd), linearly (the regex re-read the rest of the line
// for every `env `: 'env -S x; ' x 20000 took 1.5 s). Every start is tried; for one line end, the first env reads the most.
function envChdirOnLine(cmd) {
  const re = /(?:^|[\s;&|(])(?:g?env)\s/g
  let checkedEnd = -1
  for (let m = re.exec(cmd); m; m = re.exec(cmd)) {
    const from = m.index + m[0].length
    const nl = cmd.indexOf('\n', from)
    const e = nl === -1 ? cmd.length : nl
    if (e !== checkedEnd) {
      const s = cmd.slice(from, e)
      if (s.includes('-C') || s.includes('--chdir')) return true
      checkedEnd = e
    }
    re.lastIndex = m.index + 1
  }
  return false
}

export function writtenScripts(cmd, cwd) {
  const out = new Map()
  // a control word anywhere (outside the bodies) can make the write conditional: `if x; then :; cat > P <<TAG`
  const hasCd = /(?:^|[\s;&|(])(?:cd|pushd)(?:\s|$)/.test(cmd) || envChdirOnLine(cmd)
  for (const m of heredocRawMatches(cmd)) {
    const lineStart = cmd.lastIndexOf('\n', m.index - 1) + 1
    const openerEnd = m.index + m[1].length
    const opener = cmd.slice(lineStart, openerEnd)
    const w = WRITTEN_OPENER.exec(opener)
    if (!w) continue
    const g = w.groups
    const path = g.p1 ?? g.p2 ?? g.p3
    const quoted = Boolean(g.q1 || g.q2 || g.q3)
    const bodyEnd = m.index + m[0].length - m[2].length
    const body = cmd.slice(openerEnd + 1, bodyEnd)
    if (!quoted && (body.includes('$') || body.includes('`'))) continue
    let abs
    if (isAbsolute(path)) abs = normalize(path)
    else if (!hasCd && typeof cwd === 'string' && isAbsolute(cwd)) abs = normalize(join(cwd, path))
    else continue
    // the write runs unconditionally: the line before does not continue into it (&&, ||, |, a backslash)
    if (/(?:&&|\|\||\||\\)\s*$/.test(cmd.slice(0, lineStart))) continue
    // MAILGATEWRITTENAND1123: a write after `&&` counts only in the one shape that is provable
    if ((g.pre ?? '').trimEnd().endsWith('&&') && !writtenAndChainOk(g.pre, lineStart, cmd.slice(m.index + m[0].length), path)) continue
    // nothing before the write can have left P there unnamed (so the write does not fail on it)
    if (!writtenSafeBefore(outsideBodies(cmd, 0, lineStart) + (g.pre ?? ''))) continue
    // counted by the FILE NAME, so `./x.py`, `$D/x.py` and `/abs/x.py` are all mentions of x.py
    const mention = new RegExp(String.raw`(?<![\w.-])` + reEscape(basename(path)) + String.raw`(?![\w.-])`, 'g')
    const count = (s) => (s.match(mention) || []).length
    if (count(outsideBodies(cmd, 0, lineStart)) || count(opener) !== 1 || count(outsideBodies(cmd, bodyEnd, cmd.length)) !== 1 ||
        out.has(abs)) {
      out.delete(abs)
      continue
    }
    out.set(abs, body)
  }
  return out
}

// WORKCAP502 (card 502aae6b, Brainy 11914): every reading of every (nested) run charges the length of the word list it
// scans; past SRS_WORK_LIMIT the whole call answers "sends" (deny), in a bounded time and the same way on every machine.
// v1.50.0 rescans the outer command's words for each nested `bash -c` (bash -c x0 -c x1 ... at 200 KB ran past the
// hook's 8 s alarm). The limit sits far above every measured legitimate command (see the perfmemo test).
// The deny it gives carries kind 'script-send' like any other script send (Brainy 11918: no separate kind); about
// 1000 distinct `bash -c "echo N"` lines (19 KB) already reach the cap, so such a batch is split or run as a file.
// EXACTAPPROVALBIND (card 90a639ef; v1.54.0 card 31fbe508, Brainy 16066; ISSUE3426 / 7dffaea1, card ff8723f2 A5d): the
// approval hook command exactly as the scaffold writes it, byte for byte: this install's gate and the gate-run.sh
// launcher by absolute path (a sub-agent's $CLAUDE_PROJECT_DIR is agents/<name>, which has no scripts/), built from the
// install root (this file's folder + ..), with this fork's perl alarm branch. Keep it identical to EMAIL_APPROVAL_COMMAND
// in src/web/agent-scaffold.ts; the approval command drift test pins the equality. A constant only: the upstream
// send-exception gate that reads it (SENDAPPROVALBIND) is not taken here. The perl branch's alarm text is a string the
// gate never runs; it stays on the ONE line of emailApprovalGateCommand (hook-perl-deadline.test.ts exempts that line).
const emailApprovalRun = (root) => `/bin/sh "${root}/scripts/hooks/gate-run.sh" gate=email-approval-gate.py mark 7 python3 -I -S "${join(root, 'scripts', 'hooks', 'email-approval-gate.py')}"`
export const emailApprovalGateCommand = (root) => `if [ -x /usr/bin/timeout ]; then /usr/bin/timeout -k 1 8 ${emailApprovalRun(root)}; elif [ -x /usr/bin/perl ]; then /usr/bin/perl -e 'use POSIX (); $SIG{ALRM}="DEFAULT"; POSIX::sigprocmask(POSIX::SIG_UNBLOCK(), POSIX::SigSet->new(POSIX::SIGALRM())); alarm 8; exec @ARGV or die "exec failed\\n"' ${emailApprovalRun(root)}; else ${emailApprovalRun(root)}; fi; rc=$?; [ "$rc" = 0 ] || [ "$rc" = 2 ] || { echo "governance-kapu (fail-closed): email-approval-gate.py: a kapu nem 0-val vagy 2-vel lepett ki (rc=$rc: betoltesi hiba, hianyzo fajl, jel vagy idotullepes). A hivas ezert TILTVA. Javitas: a kapu fajlja vagy egy fuggosege hibas, a hibauzenet fent." >&2; exit 2; }; exit "$rc"`
export const EMAIL_APPROVAL_GATE_COMMAND = emailApprovalGateCommand(join(dirname(fileURLToPath(import.meta.url)), '..'))

export const SRS_WORK_LIMIT = 2_000_000
const SRS_BUDGET = { budget: true }
let srsWork = 0
let srsActive = 0
let srsLastWork = 0
export function lastScriptRunWork() { return srsLastWork }
function chargeWork(n) {
  srsWork += n
  if (srsWork > SRS_WORK_LIMIT) throw SRS_BUDGET
}
// card 9c19cb70 (A4-fix3): both readings (see withBothReadings); srsLastWork reports the larger of the two
export function scriptRunSends(cmdIn, cwd = process.cwd(), readScript = readScriptHead, depth = 0, cdWords = []) {
  if (READING) return scriptRunSendsImpl(cmdIn, cwd, readScript, depth, cdWords)
  let work = 0
  try {
    return withBothReadings(() => {
      const r = scriptRunSendsImpl(cmdIn, cwd, readScript, depth, cdWords)
      work = Math.max(work, srsLastWork)
      return r
    })
  } finally {
    if (srsActive === 0) srsLastWork = Math.max(work, srsLastWork)
  }
}
function scriptRunSendsImpl(cmdIn, cwd = process.cwd(), readScript = readScriptHead, depth = 0, cdWords = []) {
  if (srsActive === 0) srsWork = 0
  srsActive++
  try {
    return scriptRunSendsOnce(cmdIn, cwd, readScript, depth, cdWords)
  } catch (e) {
    if (e === SRS_BUDGET && srsActive === 1) return true // over the work cap: fail closed
    throw e
  } finally {
    srsActive--
    if (srsActive === 0) srsLastWork = srsWork
  }
}
function scriptRunSendsOnce(cmdIn, cwd, readScript, depth, cdWords) {
  const bound = bindLiteralVars(decodeAnsiC(cmdIn)) // Revizor 4123 L1, L3: `$'--to'`, `bash -c $'...'`
  const allWritten = writtenScripts(bound, cwd)
  // Dani (review of #2586): a P that exists now may survive the write: its body is judged next to the file on disk
  for (const [path, body] of allWritten) {
    if (!lexists(path)) continue
    const kind = shebangKind(body.slice(0, SHEBANG_READ_LIMIT)) ?? (/\.py$/.test(path) ? 'py' : SCRIPT_FILE.test(path) ? 'node' : null)
    const reader = (q, lim) => (normalize(q) === path ? body.slice(0, lim) : readScript(q, lim))
    if (kind && judgeCandidates([path], kind, reader).sends) return true
  }
  const written = new Map([...allWritten].filter(([p]) => !lexists(p)))
  if (written.size) {
    const diskRead = readScript
    readScript = (path, limit = SCRIPT_READ_LIMIT) => {
      const body = typeof path === 'string' ? written.get(normalize(path)) : undefined
      return body !== undefined ? body.slice(0, limit) : diskRead(path, limit)
    }
  }
  readScript = cachedReader(readScript)
  const cmd = resolveDeterministicSubst(bound, cwd)
  const text = stripHeredocBodies(cmd)
  // Both comment readings (QUOTEPARITY1018): upstream's comment-stripped reading, the tokenizer's own comment
  // reading of the raw text, and the no-comment reading; an unparseable reading contributes nothing:
  // isSendInvocation's legacy fallback already judged it. A reading that tokenizes like an earlier one is run once.
  const readings = []
  const seen = new Set()
  for (const [src, comments] of [[stripShellComments(text), true], [text, true], [text, false]]) {
    let segs
    try { segs = segmentsTokens(src, comments) } catch { continue /* unparseable reading */ }
    const key = JSON.stringify(segs)
    if (seen.has(key)) continue
    seen.add(key)
    readings.push(segs)
  }
  return readings.some((segments) => {
    // JSCDSEND1104: every word of the command, so a `cd DIR` before the run is seen; ENVOPTHEAD1104 (Bence 69475):
    // `env -C DIR` runs its command in DIR, handed on as a `cd DIR` word (an undecidable DIR then makes it a send).
    const flat = [...cdWords, ...segments.flat()]
    chargeWork(flat.length + 1)
    const cmdWords = [...flat, ...envChdirDirs(flat).flatMap((d) => ['cd', d]), ...assignedCdDirs(segments).flatMap((d) => ['cd', d]),
      ...(SUBST_CD.test(cmd) ? ['cd', SUBST_MARK] : [])]
    if (segments.some((toks) => commandHeads(toks).some((h) => headRunsSenderScript(h, cwd, readScript, depth, cmdWords)))) return true
    if (envOptionsSend(cwd, readScript, depth, cmdWords)) return true
    return flatAddressedRunSends(cmd, cwd, readScript, depth, cmdWords)
  })
}

const ANSI_C_ESCAPES = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' }
// the text of a bash $'...' string: its backslash escapes decoded (an unknown one keeps its backslash); see the python twin
function ansiCBody(body) {
  let out = ''
  for (let i = 0; i < body.length;) {
    const ch = body[i]
    if (ch !== '\\' || i + 1 >= body.length) { out += ch; i++; continue }
    const e = body[i + 1]
    if (Object.hasOwn(ANSI_C_ESCAPES, e)) { out += ANSI_C_ESCAPES[e]; i += 2; continue }
    const tail = body.slice(i + 1)
    let m = /^[0-7]{1,3}/.exec(tail)
    let code = m ? parseInt(m[0], 8) : null
    if (!m) {
      m = /^x([0-9A-Fa-f]{1,2})/.exec(tail) || /^u([0-9A-Fa-f]{1,4})/.exec(tail) || /^U([0-9A-Fa-f]{1,8})/.exec(tail)
      if (m) code = parseInt(m[1], 16)
    }
    if (m) {
      try { out += String.fromCodePoint(code) } catch { out += '�' }
      i += 1 + m[0].length
      continue
    }
    if (e === 'c' && i + 2 < body.length) { out += String.fromCharCode(body.charCodeAt(i + 2) & 0x1f); i += 3; continue }
    out += ch + e
    i += 2
  }
  return out
}

// COPYSUBST1116 (Revizor 4123 L1, L3): every unquoted bash $'...' word as the single-quoted text it stands for
function decodeAnsiC(cmd) {
  if (!cmd.includes("$'") && !cmd.includes('$"')) return cmd
  let out = ''
  let q = null
  for (let i = 0; i < cmd.length;) {
    const ch = cmd[i]
    if (q) {
      if (ch === '\\' && q === '"' && i + 1 < cmd.length) { out += cmd.slice(i, i + 2); i += 2; continue }
      if (ch === q) q = null
      out += ch
      i++
      continue
    }
    if (ch === '\\' && i + 1 < cmd.length) { out += cmd.slice(i, i + 2); i += 2; continue }
    if (ch === '$' && cmd[i + 1] === "'") {
      let j = i + 2
      while (j < cmd.length && cmd[j] !== "'") j += cmd[j] === '\\' ? 2 : 1
      const text = ansiCBody(cmd.slice(i + 2, Math.min(j, cmd.length)))
      out += "'" + text.replaceAll("'", "'\\''") + "'"
      i = j + 1
      continue
    }
    if (ch === '$' && cmd[i + 1] === '"') { i++; continue } // Revizor 4138 L7: a locale $"..." string is "..."
    if (ch === "'" || ch === '"') q = ch
    out += ch
    i++
  }
  return out
}

// the shell's double-quote escapes undone: \$ \` \" \\ -> the character, backslash-newline -> nothing
function undoDquoteEscapes(s) {
  return s.replace(/\\([$`"\\\n])/g, (_, c) => (c === '\n' ? '' : c))
}

// COPYSUBST1116: the tokenizer cuts an unquoted $(...), backtick or <(...) out of its word and splits the command there,
// so a --to / --cc / --bcc AFTER it fell into a segment of its own and no run was addressed. The command is judged once
// more with every substitution as one undecidable word, on the base the segmenter reads (no heredoc bodies, no
// comments), but ONLY the runs that carry an address. See _flat_addressed_run_sends in the python twin.
function flatAddressedRunSends(cmd, cwd, readScript, depth, cmdWords) {
  const base = stripShellComments(cutRawHeredocBodies(cmd))
  const flat = flattenSubstitutions(base)
  if (flat === base) return false
  let segments
  try {
    segments = segmentsTokens(flat)
  } catch {
    return false
  }
  return segments.some((toks) => commandHeads(toks).some((h) => h && h.length && addressFlagGiven(h.slice(1))
    && headRunsSenderScript(h, cwd, readScript, depth, cmdWords)))
}

// Bence 69517: GNU env reads a long option by any unique prefix (getopt_long); see the python twin.
const ENV_LONG_OPTIONS = ['argv0', 'block-signal', 'chdir', 'debug', 'default-signal', 'ignore-environment', 'ignore-signal',
  'list-signal-handling', 'null', 'split-string', 'unset', 'help', 'version']
function envLongName(t) {
  if (!t.startsWith('--') || t === '--') return null
  const word = t.slice(2).split('=')[0]
  if (ENV_LONG_OPTIONS.includes(word)) return word
  const hits = ENV_LONG_OPTIONS.filter((o) => word && o.startsWith(word))
  return hits.length === 1 ? hits[0] : null
}

// (value, index after it) when the env word t at j is -S / --split-string (also a prefix or a cluster); else null
function envSplitValue(t, words, j) {
  if (t.startsWith('--')) {
    if (envLongName(t) !== 'split-string') return null
    const eq = t.indexOf('=')
    return eq >= 0 ? [t.slice(eq + 1), j + 1] : [words[j + 1] ?? '', j + 2]
  }
  if (t.startsWith('-')) {
    let k = -1
    for (let x = 1; x < t.length; x++) if (ENV_SHORT_VALUE.includes(t[x])) { k = x; break }
    if (k > 0 && t[k] === 'S') return k < t.length - 1 ? [t.slice(k + 1), j + 1] : [words[j + 1] ?? '', j + 2]
  }
  return null
}

// JSCDSEND1104: sudo -D/--chdir DIR, the same class as env -C; see the python twin.
// card 354b8fc7 (S1): derived from SUDO_OPT_TABLE (one table for every reader of the long names)
const SUDO_LONG_OPTIONS = [...SUDO_OPT_TABLE.sudo.longVal, ...SUDO_OPT_TABLE.sudo.longFlags, ...SUDO_OPT_TABLE.sudo.longEqVal].sort()
const SUDO_LONG_VALUES = SUDO_OPT_TABLE.sudo.longVal
function longName(t, names) {
  if (!t.startsWith('--') || t === '--') return null
  const word = t.slice(2).split('=')[0]
  if (names.includes(word)) return word
  const hits = names.filter((o) => word && o.startsWith(word))
  return hits.length === 1 ? hits[0] : null
}
const CHDIR_SPECS = new Map([
  ['env', [ENV_SHORT_VALUE, 'C', ENV_LONG_OPTIONS, ENV_LONG_VALUE]],
  ['genv', [ENV_SHORT_VALUE, 'C', ENV_LONG_OPTIONS, ENV_LONG_VALUE]],
  ['sudo', [SUDO_SHORT_VALUED, 'D', SUDO_LONG_OPTIONS, SUDO_LONG_VALUES]],
])

// ENVOPTHEAD1104 / JSCDSEND1104: the directories `env -C DIR` and `sudo -D DIR` (also `--chdir DIR`, `--chdir=DIR`,
// joined, in a cluster, by a unique prefix, and for env also inside an -S value) run their command in.
// PERFMEMO502: heads = how many leading words may be a head here. The re-read of an -S value (below) looks only at the
// env itself and the words of its value: the heads after it are the caller's words too and the caller's own loop reads
// them (one level shallower, so at least as deep). Before, every -S re-read them all, once per -S before them: exponential
// in the number of `env -S` heads ('env -S x; ' x 50 took 20 s+). The directories found are the same, in the same order;
// only the repeats are gone.
function envChdirDirs(words, d = 0, heads = words.length) {
  const out = []
  for (let i = 0; i < Math.min(words.length, heads); i++) {
    const spec = CHDIR_SPECS.get(basename(words[i]))
    if (!spec) continue
    const [shortVal, chdirCh, longNames, longVals] = spec
    let j = i + 1
    while (j < words.length) {
      const t = words[j]
      if (t === '--' || !(t.startsWith('-') || ENV_ASSIGN.test(t))) break
      if (basename(words[i]) === 'env' || basename(words[i]) === 'genv') {
        const split = envSplitValue(t, words, j)
        if (split) {
          // Bence 69552: env parses the options at the start of the -S value (and the words after it) again
          let splitWords = []
          try { splitWords = segmentsTokens(split[0]).flat() } catch { /* an unsplittable value is a send already */ }
          // PERFMEMO502: the re-read only reads the words after the value while they are options, option values or
          // assignments, and the first word that is none of these (where every option scan stops): only that run is
          // copied (over-approximated: any word after a `-` word counts as a possible value), not the whole rest.
          // the word before the first one is the value's last word (an option there takes the first word as its value)
          const before = (k) => (k > split[1] ? words[k - 1] : splitWords.length ? splitWords[splitWords.length - 1] : 'env')
          let end = split[1]
          while (end < words.length && (words[end].startsWith('-') || ENV_ASSIGN.test(words[end]) || before(end).startsWith('-'))) end++
          const tail = words.slice(split[1], Math.min(words.length, end + 1))
          if (d < HEAD_DEPTH) out.push(...envChdirDirs(['env', ...splitWords, ...tail], d + 1, 1 + splitWords.length))
          break
        }
      }
      const long = t.startsWith('--') ? longName(t, longNames) : null
      if (t === '-' + chdirCh || (long === 'chdir' && !t.includes('='))) { if (j + 1 < words.length) out.push(words[j + 1]); j += 2; continue }
      if (long === 'chdir') out.push(t.slice(t.indexOf('=') + 1))
      else if (long && !t.includes('=') && longVals.includes(long)) j++ // its value
      else if (t.startsWith('-') && !t.startsWith('--')) {
        let k = -1
        for (let x = 1; x < t.length; x++) if (shortVal.includes(t[x])) { k = x; break }
        if (k > 0 && t[k] === chdirCh) {
          if (k < t.length - 1) out.push(t.slice(k + 1))
          else if (j + 1 < words.length) { out.push(words[j + 1]); j++ }
        } else if (k === t.length - 1) j++
      }
      j++
    }
  }
  return out
}

// Outbound-shaped operations of the multiplexed manage_email tool, in NORMALISED
// form (see manageEmailOpKey). Each of these sends for real unless the call
// explicitly asks for a draft.
const MANAGE_EMAIL_SEND_OPS = new Set(['send', 'reply', 'replyall', 'forward'])

// JS twin of email_extract.manage_email_op_outbound (scripts/hooks/email_extract.py,
// the main agent's gates), bound by the manage_email_ops block of
// scripts/hooks/mail-tool-action-cases.json (card 2f835ee4 r5). ASCII-whitespace
// strip (explicit, NOT trim(): trim() takes NBSP, U+FEFF... that Python's strip()
// does not), ASCII lower-case, every "-" and "_" removed, then an EXACT match.
// A non-ASCII character is never folded to ASCII. Pure, never throws; a missing
// or non-string operation is simply not outbound here (the caller owns that policy).
// Index loops, not a /^\s+|\s+$/ regex: the trailing-run pattern backtracks
// quadratically on a long run of spaces that does not end the string.
const ASCII_WS = ' \t\r\n\f\v'
export function manageEmailOpKey(op) {
  if (typeof op !== 'string') return ''
  let start = 0
  let end = op.length
  while (start < end && ASCII_WS.includes(op[start])) start++
  while (end > start && ASCII_WS.includes(op[end - 1])) end--
  return op.slice(start, end).replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32)).replace(/[-_]/g, '')
}
export function manageEmailOpOutbound(op) {
  return MANAGE_EMAIL_SEND_OPS.has(manageEmailOpKey(op))
}
// JS twin of email_extract.manage_email_op_closed (card d8d3441e): outbound OR
// unreadable (not a string, or empty after the normalisation). String() is NOT
// used: String(["send"]) would read as "send".
// E2: also closed when nothing but the EXPLICIT blank set below remains (identical
// to _CLOSED_BLANK_CHARS in email_extract.py): ASCII whitespace, U+001C-U+001F,
// U+0085, U+00A0, U+1680, U+2000-U+200B, U+2028, U+2029, U+202F, U+205F, U+3000,
// U+FEFF. manageEmailOpKey / manageEmailOpOutbound keep the ASCII-only rule.
const CLOSED_BLANK_CHARS =
  ' \t\r\n\f\v'
  + '\u001c\u001d\u001e\u001f\u0085\u00a0\u1680'
  + '\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u200b'
  + '\u2028\u2029\u202f\u205f\u3000\ufeff'
export function manageEmailOpClosed(op) {
  if (typeof op !== 'string') return true
  const key = manageEmailOpKey(op)
  if (key === '' || MANAGE_EMAIL_SEND_OPS.has(key)) return true
  for (const ch of op) if (!CLOSED_BLANK_CHARS.includes(ch)) return false
  return true
}

// --- tool-name classification ------------------------------------------------
// JS twin of email_extract.classify_mail_tool (scripts/hooks/email_extract.py,
// the main agent's gates). Both are bound by the shared case list
// scripts/hooks/mail-tool-name-cases.json, which
// src/__tests__/email-gate-matcher-drift.test.ts runs through BOTH copies; the
// full rationale is at the python twin.
//
// Classified by the base-name SUFFIX, never by what precedes it:
// vendor/gmail-mcp-fork prepends its tool prefix to every tool name verbatim
// (v2_, v2, work-, ...), so `(^|__)draft_email$`, `(^|__)manage_email$` and
// `gmail__reply_all$` missed every prefixed form: a prefixed draft skipped the
// recipient ledger, and a prefixed (or non-"gmail"-server) reply_all was no
// send at all. send_draft is a send this gate never knew. The classifier is a
// superset of the patterns this gate carried: send_email and the draft names
// keep a substring match, manage_email is the suffix (a look-alike such as
// manage_emails_bulk stays out); the generic connector words count only with
// "gmail" in the qualified name (the Telegram tool is `..._telegram__reply`).
// Kinds: 'send_email' | 'connector_send' | 'send_draft' | 'manage_email' |
// 'draft' | null (reads, search, labels, delete: not outbound).
const CONNECTOR_GENERIC_SUFFIXES = ['send_message', 'reply', 'forward']
const DRAFT_NAMES = ['draft_email', 'create_draft', 'update_draft', 'draft_gmail_message']
// The harder-mail MCP's sends (HARDERMAILGATES1019): connector_send, so the
// thread-reply narrowing (send_email only) can never release one.
const MAILBOX_SEND_SUFFIXES = ['send_mail', 'send_mail_auto']
// The Microsoft Graph MCP's names, hyphens normalized (MS365MAIL1024): the
// server names its tools with hyphens (send-mail, create-draft-email, ...),
// which no underscore-shaped suffix ever matched.
const MS365_SEND_SUFFIXES = ['send_mail', 'send_shared_mailbox_mail', 'reply_mail_message',
  'reply_all_mail_message', 'forward_mail_message', 'reply_shared_mailbox_mail',
  'reply_all_shared_mailbox_mail', 'forward_shared_mailbox_mail', 'forward_calendar_event',
  'reply_to_group_thread']
const MS365_DRAFT_SEND_SUFFIXES = ['send_draft_message', 'send_shared_mailbox_draft']
const MS365_DRAFT_SUFFIXES = ['create_draft_email', 'create_shared_mailbox_draft', 'create_reply_draft',
  'create_reply_all_draft', 'create_forward_draft', 'create_shared_mailbox_reply_draft',
  'create_shared_mailbox_reply_all_draft', 'create_shared_mailbox_forward_draft',
  'update_mail_message', 'update_shared_mailbox_message']

// CONNMAILGATE1224: the connectors.hu letter senders, twin of connectors_letter_kind and mail_server_name in
// email_extract.py. The prefixed names are letters on a server of any name; a bare send_message is one when the
// SERVER name (between the first mcp__ and the last __) holds "mail".
function isConnectorsLetter(toolName) {
  const raw = String(toolName ?? '').toLowerCase()
  const n = raw.replaceAll('-', '_')
  if (n.endsWith('send_outlook_message') || n.endsWith('icloud_mail_send_message')) return true
  const start = raw.indexOf('mcp__')
  const end = raw.lastIndexOf('__')
  return n.endsWith('send_message') && start >= 0 && end >= start + 5 && raw.slice(start + 5, end).includes('mail')
}

// CONNMAILGATE1224: a `raw` field (any case, an empty value too) holds a whole encoded letter no gate reads, and a
// server that takes it may send it INSTEAD of the visible fields. A multiplexer call counts only when it writes a
// letter: a read names every one of its operations, and none of them is a send or a draft.
const RAW_LETTER_OPS = new Set(['send', 'new', 'reply', 'reply_all', 'replyall', 'forward'])
function hasRawLetter(mailKind, toolInput) {
  if (mailKind === null || !toolInput || typeof toolInput !== 'object') return false
  if (!Object.keys(toolInput).some((k) => k.trim().toLowerCase() === 'raw')) return false
  if (mailKind !== 'manage_email') return true
  const ops = [toolInput.operation, toolInput.action]
    .filter((v) => typeof v === 'string' && v.trim()).map((v) => v.trim().toLowerCase().replaceAll('-', '_'))
  return !ops.length || ops.some((op) => RAW_LETTER_OPS.has(op) || op.includes('draft'))
}

export function buildRawLetterMsg() {
  return (
    'EMAIL-KAPU: TILTVA. A hivasban raw mezo van: ebben egy teljes, kodolt level mehet, amit a kapu nem olvas, es a ' +
    'szerver a lathato mezok helyett ezt kuldheti ki. Ez minden szinten tiltott, jovahagyassal is. Irj piszkozatot ' +
    'olvashato mezokkel (to, subject, body), raw mezo nelkul (peldaul draft_email vagy create_draft).'
  )
}

export function classifyMailTool(toolName) {
  const n = String(toolName ?? '').toLowerCase().replaceAll('-', '_')
  if (!n || n === 'bash') return null
  // send_gmail_message: the Google Workspace MCP's Gmail send tool
  if (n.includes('send_email') || n.includes('send_gmail_message')) return 'send_email'
  if (n.endsWith('reply_all')) return 'connector_send'
  if (n.includes('gmail') && CONNECTOR_GENERIC_SUFFIXES.some((b) => n.endsWith(b))) return 'connector_send'
  if (isConnectorsLetter(toolName)) return 'connector_send'
  if (MAILBOX_SEND_SUFFIXES.some((b) => n.endsWith(b))) return 'connector_send'
  if (MS365_SEND_SUFFIXES.some((b) => n.endsWith(b))) return 'connector_send'
  if (MS365_DRAFT_SEND_SUFFIXES.some((b) => n.endsWith(b))) return 'send_draft'
  if (n.endsWith('send_draft')) return 'send_draft'
  if (n.endsWith('manage_email')) return 'manage_email'
  if (MS365_DRAFT_SUFFIXES.some((b) => n.endsWith(b))) return 'draft'
  if (DRAFT_NAMES.some((d) => n.includes(d))) return 'draft'
  return null
}

// --- Microsoft Graph letters (MS365MAIL1024) ----------------------------------
// The ms365 MCP server carries the letter Graph-shaped: body.Message.{subject,
// body:{contentType, content}, toRecipients/ccRecipients/bccRecipients:
// [{emailAddress:{address, name?}}]}, a reply's Comment, a forward's
// ToRecipients. The server reads keys in ANY case (so a key twice in different
// case is ambiguous -> reason), and moves a stray top-level field into body
// (so a stray is read wherever it sits). Reading is STRICT for the recipient
// checks (an unreadable list fails closed, like the Python gate's copy).
const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)

const MS365_TOP_GRAPH_KEYS = new Set(['torecipients', 'ccrecipients', 'bccrecipients'])

export function isMs365Shaped(toolInput) {
  if (!isPlainObject(toolInput)) return false
  for (const [k, v] of Object.entries(toolInput)) {
    const lk = String(k).toLowerCase()
    if (isPlainObject(v) && (lk === 'body' || lk === 'message' || lk === 'post')) return true
    if (Array.isArray(v) && MS365_TOP_GRAPH_KEYS.has(lk)) return true
  }
  return false
}

// A Microsoft Graph MCP mail tool, decided by NAME (MS365MAIL1024 round 2): the
// Graph server names its tools with hyphens, and the last segment of the
// qualified name must contain one -- so the harder-mail server's underscored
// send_mail is never Graph, however its payload looks. Same rule as
// ms365_tool_kind in email_extract.py; the suffix lists are classifyMailTool's.
export function ms365ToolKind(toolName) {
  const raw = String(toolName ?? '').toLowerCase()
  const last = raw.split('__').pop()
  if (!last.includes('-')) return null
  const n = raw.replaceAll('-', '_')
  if (MS365_SEND_SUFFIXES.some((s) => n.endsWith(s))) return 'send'
  if (MS365_DRAFT_SEND_SUFFIXES.some((s) => n.endsWith(s))) return 'draft_send'
  if (MS365_DRAFT_SUFFIXES.some((s) => n.endsWith(s)) || n.endsWith('create_draft_email')) return 'draft'
  return null
}

export function isMs365Tool(toolName) {
  return ms365ToolKind(toolName) !== null
}

// Does the call carry Graph MATERIAL at all: an object body/Message/Post, or a
// top-level Graph recipient key in ANY shape (a non-list toRecipients is
// Graph material -- it must be read strictly, and fails there)? A Graph-named
// draft with flat-only fields has none and keeps the flat checks, which is the
// pinned contract for the ledger-checked drafts; a non-Graph tool with an
// object body never enters the Graph block.
function ms365HasGraphFields(toolInput) {
  if (!isPlainObject(toolInput)) return false
  for (const [k, v] of Object.entries(toolInput)) {
    const lk = String(k).toLowerCase()
    if (isPlainObject(v) && (lk === 'body' || lk === 'message' || lk === 'post')) return true
    if (MS365_TOP_GRAPH_KEYS.has(lk)) return true
  }
  return false
}

// A Graph-shaped call that ALSO carries flat to/cc/bcc is ambiguous: one reader
// would hide the other's addresses (SECURITY review on MS365MAIL1024).
export function ms365FlatConflict(toolInput) {
  if (!isPlainObject(toolInput)) return null
  const flat = Object.entries(toolInput)
    .filter(([k, v]) => ['to', 'cc', 'bcc'].includes(String(k).toLowerCase())
      && !(v === null || v === undefined || v === '' || (Array.isArray(v) && v.length === 0)))
    .map(([k]) => k)
  return flat.length
    ? `a hivas lapos (${flat.sort().join(', ')}) es Graph-alaku cimzettet is visz -- nem egyertelmu`
    : null
}

// (the object with lowercased keys, reason). A key twice in a different case is
// ambiguous.
export function ms365Lower(d, where) {
  const out = {}
  for (const [k, v] of Object.entries(d)) {
    const lk = String(k).toLowerCase()
    if (lk in out) {
      return [null, `${where}: a(z) '${lk}' mezo ketszer szerepel (kis/nagybetu) -- nem egyertelmu`]
    }
    out[lk] = v
  }
  return [out, null]
}

// Python-style sorted set repr, so the deny reasons read the same as the
// Python gate's: ['a', 'b'].
function ms365FieldRepr(keys) {
  const sorted = [...new Set(keys)].sort()
  return `['${sorted.join("', '")}']`
}

// Python-style repr of one short string (the quote Python's repr would pick),
// so an address named in a deny reason reads the same on both gates.
function ms365StrRepr(s) {
  const q = s.includes("'") && !s.includes('"') ? '"' : "'"
  return q + s.replace(/\\/g, '\\\\').split(q).join(`\\${q}`) + q
}

// [{emailAddress: {address, name?}}] -> (addresses, reason). Strict: nothing
// else is accepted.
export function ms365RecipientList(value, where) {
  if (value === null || value === undefined) return [[], null]
  if (!Array.isArray(value)) return [[], `${where}: nem lista`]
  const out = []
  for (let i = 0; i < value.length; i++) {
    const here = `${where}[${i}]`
    const item = value[i]
    if (!isPlainObject(item)) return [[], `${here}: nem objektum`]
    const [it, reason] = ms365Lower(item, here)
    if (reason) return [[], reason]
    const extra = Object.keys(it).filter((k) => k !== 'emailaddress')
    if (extra.length) return [[], `${here}: ismeretlen mezo ${ms365FieldRepr(extra)}`]
    const ea = it.emailaddress
    if (!isPlainObject(ea)) return [[], `${here}.emailAddress: nem objektum`]
    const [e, reason2] = ms365Lower(ea, `${here}.emailAddress`)
    if (reason2) return [[], reason2]
    const extra2 = Object.keys(e).filter((k) => k !== 'address' && k !== 'name')
    if (extra2.length) return [[], `${here}.emailAddress: ismeretlen mezo ${ms365FieldRepr(extra2)}`]
    const addr = e.address
    if (typeof addr !== 'string' || !addr.trim()) {
      return [[], `${here}.emailAddress.address: hianyzik vagy nem szoveg`]
    }
    if (!MS365_ADDR_RE.test(addr.trim())) {
      return [[], `${here}.emailAddress.address: nem egyetlen puszta cim (${ms365StrRepr(addr.slice(0, 60))})`]
    }
    if ('name' in e && typeof e.name !== 'string') {
      return [[], `${here}.emailAddress.name: nem szoveg`]
    }
    out.push(addr.trim())
  }
  return [out, null]
}

const MS365_RECIPIENT_FIELDS = ['torecipients', 'ccrecipients', 'bccrecipients']

// One bare address, nothing around it: a '"owner@x" <stranger@y>' entry would
// let a recipient check find the owner while the letter goes to the stranger.
const MS365_ADDR_RE = /^[^\s<>,;:"'()\[\]@]+@[^\s<>,;:"'()\[\]@]+$/

// {to, cc, bcc, reason} of a Graph-shaped call, for the recipient checks: only
// the recipient fields are read, each strictly, wherever the server would take
// them from -- the top level and the top-level message object (strays the server
// moves into body), body itself (create-draft-email, update-mail-message),
// body.Message, and body.ToRecipients (a forward). A flat to/cc/bcc next to the
// Graph shape is a reason first: one reader would hide the other's addresses.
// A port of ms365_recipients in email_extract.py (same logic, same reason
// texts), so the two gates cannot drift.
export function ms365Recipients(toolInput) {
  if (!isPlainObject(toolInput)) return { to: [], cc: [], bcc: [], reason: 'a hivas: nem objektum' }
  const flat = ms365FlatConflict(toolInput)
  if (flat) return { to: [], cc: [], bcc: [], reason: flat }
  const [top, topReason] = ms365Lower(toolInput, 'a hivas')
  if (topReason) return { to: [], cc: [], bcc: [], reason: topReason }
  const places = [['a hivas', top]]
  if (top.message !== null && top.message !== undefined) {
    if (!isPlainObject(top.message)) return { to: [], cc: [], bcc: [], reason: 'a hivas.Message: nem objektum' }
    const [m, msgReason] = ms365Lower(top.message, 'a hivas.Message')
    if (msgReason) return { to: [], cc: [], bcc: [], reason: msgReason }
    places.push(['a hivas.Message', m])
  }
  const body = top.body
  if (isPlainObject(body)) {
    const [b, bodyReason] = ms365Lower(body, 'body')
    if (bodyReason) return { to: [], cc: [], bcc: [], reason: bodyReason }
    places.push(['body', b])
    if (b.message !== null && b.message !== undefined) {
      if (!isPlainObject(b.message)) return { to: [], cc: [], bcc: [], reason: 'body.Message: nem objektum' }
      const [m, msgReason] = ms365Lower(b.message, 'body.Message')
      if (msgReason) return { to: [], cc: [], bcc: [], reason: msgReason }
      places.push(['body.Message', m])
    }
  }
  const to = [], cc = [], bcc = []
  const buckets = [to, cc, bcc]
  for (const [where, d] of places) {
    for (let f = 0; f < MS365_RECIPIENT_FIELDS.length; f++) {
      const field = MS365_RECIPIENT_FIELDS[f]
      const [got, reason] = ms365RecipientList(d[field], `${where}.${field}`)
      if (reason) return { to: [], cc: [], bcc: [], reason }
      const bucket = buckets[f]
      for (const x of got) if (!bucket.includes(x)) bucket.push(x)
    }
  }
  return { to, cc, bcc, reason: null }
}

// graph-forward N1b (spec G1-G5): the ACTION of a mail tool, whatever its
// server name or version prefix. The name patterns in gateDecision recognised a
// fixed list of names, so a sub-agent could send through
// mcp__gmail-v2__v2_send_draft or __v2_reply_all with no gate at all, and
// v2_draft_email skipped the ledger check. Same rules, word for word, as
// mail_tool_action in scripts/hooks/email_extract.py (the main agent's gates);
// the shared vectors (scripts/hooks/mail-tool-action-cases.json) and the
// conformance test bind the two:
//   - only MCP tools (mcp__<server>__<tool>); every "__" segment after the
//     server on its own, the most severe one wins;
//   - words: camelCase and acronyms apart, any non-alphanumeric a separator,
//     lowercase, leading v<n> dropped; a verb alone or glued to a mail noun;
//   - send: a send/resend verb anywhere, or the first verb reply/forward/fwd;
//     draft: the first verb draft/create/update/save/compose/edit;
//   - channel plugins (Telegram/Discord/Slack) are never mail.
// It only ADDS: gateDecision asks its name patterns first, unchanged.
const MAIL_SEND_VERBS = new Set(['send', 'resend', 'reply', 'replyall', 'forward', 'fwd'])
const MAIL_SEND_ANYWHERE = new Set(['send', 'resend'])
const MAIL_DRAFT_VERBS = new Set(['draft', 'create', 'update', 'save', 'compose', 'edit'])
const MAIL_OTHER_VERBS = new Set([
  'search', 'find', 'query', 'lookup', 'read', 'get', 'fetch', 'list', 'show', 'view',
  'open', 'download', 'export', 'count', 'check', 'describe', 'inspect', 'summarize',
  'delete', 'remove', 'trash', 'untrash', 'archive', 'unarchive', 'move', 'copy',
  'mark', 'label', 'unlabel', 'tag', 'untag', 'star', 'unstar', 'flag', 'unflag',
  'modify', 'set', 'unset', 'add', 'watch', 'unwatch', 'stop', 'subscribe',
  'unsubscribe', 'block', 'unblock', 'mute', 'unmute', 'snooze', 'sync', 'refresh',
  'import', 'upload', 'attach', 'detach', 'parse', 'extract', 'verify', 'validate',
  'ping', 'auth', 'authenticate', 'login', 'logout', 'revoke', 'whoami', 'poll',
  'clear', 'purge', 'restore', 'preview', 'print', 'filter', 'sort', 'scan',
  'report', 'track', 'translate', 'convert', 'render',
])
const MAIL_VERBS = new Set([...MAIL_SEND_VERBS, ...MAIL_DRAFT_VERBS, ...MAIL_OTHER_VERBS])
const MAIL_GLUE_NOUNS = ['mail', 'email', 'emails', 'message', 'messages', 'msg',
  'draft', 'drafts', 'all', 'now', 'reply']
const CHANNEL_PLUGIN_RE = /^mcp__plugin_(?:telegram|discord|slack)[-_]/

// Channel-like servers, the same exclusions the hook matcher carries
// (NON_MAIL_SERVERS in src/web/agent-scaffold.ts; card 6151bb4d): the slack
// server unless the rest of the name says "mail" (mcp__slack__send_email stays
// in), and the ms365 chat / channel / activity tools (its mail tools stay in).
// Applied to what follows "mcp__". A chat reply is the owner's channel, not a
// letter. Twin: _NON_MAIL_SERVER_RE in scripts/hooks/email_extract.py.
const NON_MAIL_SERVER_RE = /^(?:slack__(?![\s\S]*mail)|ms365[^_]*__(?![\s\S]*mail)[^\n\r]*(?:chat|channel|activity))/i
// One invariant for "create" (card 6151bb4d, direction of msg 6348, r1 B1): create
// is a DRAFT (ledger-checked) by default, whatever follows it (create_draft,
// create_reply, create_event, create_appointment, create_rsvp ...). It is not mail
// only when EVERY word after `create` is on the closed noun list or on the closed
// modifier list, and at least one is a noun (create_label, createGoogleDoc,
// create_shared_folder ...). Any other word (reply, forward, message, mail, email,
// invite, event, to, for, send ...) keeps it a draft: fail-closed, no synonym list
// of mail words to grow. rule / filter are nouns only when the tool INPUT is clean
// of forwarding (hasForwardKey); with forwarding input the call is denied outright
// (mailRuleForward).
// Twin: _CREATE_NONMAIL_NOUNS / _CREATE_MODIFIERS in scripts/hooks/email_extract.py.
const MAIL_CREATE_NOUNS = ['draft', 'drafts', 'message', 'messages', 'msg', 'mail', 'email', 'emails']
const CREATE_NONMAIL_NOUNS = new Set(['label', 'labels', 'folder', 'folders', 'doc', 'docs',
  'document', 'documents', 'googledoc', 'googledocs', 'contact', 'contacts', 'task', 'tasks',
  'note', 'notes', 'tag', 'tags', 'category', 'categories'])
const CREATE_RULE_NOUNS = new Set(['rule', 'rules', 'filter', 'filters'])
const CREATE_MODIFIERS = new Set(['google', 'new', 'shared', 'smart', 'custom', 'user', 'personal'])
// A tool that writes a rule / filter (create_rule, updateFilter, set_inbox_rules,
// createrule ...): a rule noun plus a write verb, apart or glued.
const RULE_WRITE_VERBS = new Set(['create', 'update', 'set', 'add', 'save', 'edit', 'modify', 'put',
  'patch', 'upsert', 'replace', 'new', 'insert', 'import', 'enable', 'apply'])

// Does the tool input carry forwarding anywhere (card 6151bb4d r2, B3)? Forwarding is:
//   - a KEY containing forward / redirect (forwardTo, autoForward, action.forward,
//     redirectTo, forwarding_address ...), case-insensitive;
//   - a STRING VALUE containing forward / redirect (type:"forward", a Sieve
//     `redirect :copy "x@y"`), case-insensitive, or `mailto:` (the enotify method
//     that mails out; card 61fcac1e), or an address (an "@" with a character on both
//     sides);
//   - a string value that parses as JSON is walked too (a stringified rule body,
//     also escape-hidden keys such as "forward"), double encoding included.
// Objects and arrays are walked iteratively, bounded: too deep, too many nodes, a
// string that is too long to parse, or a parse that blows the stack counts as
// forwarding (fail-closed), and so does an input that is not an object / array.
// Twin: _has_forward_key in scripts/hooks/email_extract.py.
const FORWARD_WALK_MAX_DEPTH = 12
export const FORWARD_WALK_MAX_NODES = 5000
const FORWARD_JSON_MAX_CHARS = 100000
const FORWARD_JSON_START = /^[ \t\n\r]*[{["]/

// The JSON reader of the three walkers (hasForwardKey, hasForwardKeyName, mailEndpointWrite): it accepts
// exactly what the python walkers' reader accepts (_walker_json_loads = json.loads with parse_int=float).
// Python takes the bare constants NaN, Infinity and -Infinity as values, JSON.parse throws on them, so a
// string the python walker walks (and may call a send) was stepped over here (card 5e3c31c5, 1239a7ad BE B1).
// One pass over the text, tracking whether we are inside a string (a backslash skips the next character, so
// an escaped quote does not end it); outside strings exactly those three tokens become a space-padded
// non-finite number (NaN and Infinity: " 1e999 ", -Infinity: " -1e999 "), then JSON.parse reads it as
// Infinity / -Infinity. The value is a non-null number like python's float (nan / inf), not null: the
// endpoint walker tests a body key for non-empty (null is empty, a number is not), so null here would
// let a body: NaN pass that python denies (card 5e3c31c5, review E1/B1). Everything else is left alone,
// so anything python rejects (-NaN, +Infinity, NaNx, nan, Infinity1, "- Infinity", a constant in key
// position) still throws SyntaxError. The spaces keep it so: "-NaN" becomes "- 1e999" (invalid), and
// "1NaN" / "NaN1" cannot merge with a neighbouring digit into one valid number. Twin:
// _walker_json_loads in scripts/hooks/email_extract.py.
export function parseWalkerJson(v) {
  if (!v.includes('NaN') && !v.includes('Infinity')) return JSON.parse(v)
  const out = []
  let from = 0
  let inString = false
  for (let i = 0; i < v.length;) {
    const c = v[i]
    if (inString) {
      if (c === '\\') i += 2
      else { if (c === '"') inString = false; i++ }
      continue
    }
    let len = 0
    if (c === '"') inString = true
    else if (c === 'N') len = v.startsWith('NaN', i) ? 3 : 0
    else if (c === 'I') len = v.startsWith('Infinity', i) ? 8 : 0
    else if (c === '-') len = v.startsWith('-Infinity', i) ? 9 : 0
    if (len) {
      out.push(v.slice(from, i), c === '-' ? ' -1e999 ' : ' 1e999 ')
      i += len
      from = i
    } else i++
  }
  out.push(v.slice(from))
  return JSON.parse(out.join(''))
}

export function hasForwardKey(input) {
  if (typeof input !== 'object' || input === null) return true
  let nodes = 0
  const stack = [[input, 0]]
  while (stack.length) {
    const [v, depth] = stack.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return true
    if (typeof v === 'string') {
      const low = v.toLowerCase()
      if (low.includes('forward') || low.includes('redirect') || low.includes('mailto:') || /[^@]@[^@]/.test(v)) return true
      if (FORWARD_JSON_START.test(v)) {
        if (v.length > FORWARD_JSON_MAX_CHARS) return true
        let parsed
        try { parsed = parseWalkerJson(v) } catch (err) { if (err instanceof SyntaxError) continue; return true }
        if ((typeof parsed === 'object' && parsed !== null) || typeof parsed === 'string') stack.push([parsed, depth + 1])
      }
      continue
    }
    const items = Array.isArray(v) ? v.map((x) => [null, x]) : Object.entries(v)
    for (const [k, x] of items) {
      if (++nodes > FORWARD_WALK_MAX_NODES) return true
      if (k !== null) {
        const key = k.toLowerCase()
        if (key.includes('forward') || key.includes('redirect')) return true
      }
      if (typeof x === 'string' || (typeof x === 'object' && x !== null)) stack.push([x, depth + 1])
    }
  }
  return false
}

// The recipients a draft-class call carries beyond the flat RECIPIENT_FIELDS (card e057e7bf): the values
// of an attendee key (the closed list below, key case ignored) and of every key containing forward /
// redirect, at any depth, JSON strings walked like hasForwardKey (double encoding included), and the to /
// cc / bcc of an object under an `event` / `events` key (review round 1). The flat fields stay with the
// existing path, and a flat-field name below the top level is out of scope, so a to / cc that is not under
// one of these keys (or an event object) is not collected here.
// Under such a key every value is read as recipients: a string is the parseAddresses reading, plus a
// non-empty piece without "@" (a bare name the tool may resolve to a contact) is unparseable; a
// JSON-looking string is parsed and read the same way (if it does not parse, it is read as an address
// string); a list is read item by item; an object must carry an address field (email, address,
// emailAddress: a string holding exactly one address, or an object such as Graph {address, name}), its
// other keys are walked like any key. Decision K3: under an attendee key a number or bool is
// unparseable, under a forward key a bool / number is skipped (forwardingEnabled: false); null and an
// empty string are nothing in both. The walk has the hasForwardKey bounds: past the depth, the node
// count, a JSON-looking string too long to parse, or a parse that blows the stack -> overLimit, and
// nothing else is reported (the caller denies on it).
// Returns { addresses, unparseable, overLimit }; addresses come lowercased from parseAddresses and may
// repeat. Pure, never throws (parseAddresses only throws when the ledger module did not load, and is only
// reached for a value under one of these keys). Twin: extended_recipient_values in
// scripts/hooks/email_extract.py.
// Review round 1 (card e057e7bf): the list also holds attendee, participants, attendeeEmails, attendee_emails,
// emailAddresses, organizer and the hyphen spellings required-attendees / optional-attendees; and a `to` / `cc` /
// `bcc` under an `event` / `events` object is a recipient (WALK_EVENT below), any other parent is still not.
const ATTENDEE_KEYS = new Set(['attendees', 'requiredattendees', 'optionalattendees', 'required_attendees',
  'optional_attendees', 'invitees', 'guests', 'attendee', 'participants', 'attendeeemails', 'attendee_emails',
  'emailaddresses', 'organizer', 'required-attendees', 'optional-attendees'])
const EVENT_KEYS = new Set(['event', 'events'])
const EVENT_RECIPIENT_KEYS = new Set(['to', 'cc', 'bcc'])
// Review round 2 (card e057e7bf): for a calendar-like tool (extendedRecipientValues' `calendarLike`) these keys are
// recipients under ANY parent at ANY depth (meeting, invite, appointment, payload, data, event.details ...), not only
// under an event object: the flat RECIPIENT_FIELDS plus the Graph spellings.
const CALENDAR_RECIPIENT_KEYS = new Set(['to', 'cc', 'bcc', 'recipients', 'recipient', 'recipient_email',
  'torecipients', 'ccrecipients', 'bccrecipients', 'replyto', 'reply_to', 'reply-to'])
// Card cd5dfa13 (R2): the key reading of a calendar-like or draft-class call (ff62df96 behaviour, kept so that no call the
// parent denied is allowed): a string (or a list of strings) under one of these keys, key case ignored, at any depth, is
// free text that may hold a GraphQL mutation: every address found in it is a recipient (unknown = deny). The address
// shape is the BARE_ADDRESS class of recipient-ledger.mjs, also stopping at a brace, an equals sign and a single quote.
const GRAPHQL_KEYS = new Set(['query', 'mutation', 'graphql'])
const GRAPHQL_ADDRESS = /[^ \t\r\n\f\v"'<>()[\]{}\\,;:=@]+@[^ \t\r\n\f\v"'<>()[\]{}\\,;:=@]+/g
// Card cd5dfa13 (R1): a DRAFT-class call (extendedRecipientValues' `draftLike`) is measured by VALUE SHAPE, not by key name.
// Every string anywhere in the input (any depth, object keys included; a JSON-in-JSON string is just text) that holds an
// email-address shape, after its escapes are decoded, is a recipient candidate and must be in the ledger. Key lists never
// converged (to, To, sendTo, to_recipients, recipientList, a GraphQL variable ...); a value shape does not depend on a name.
// The ONLY exemption is the closed list below of content / metadata keys (key case, "_" and "-" ignored) whose STRING value
// (or list of strings) is letter text or an id, not a recipient: body, text, html, content, subject, signature, snippet,
// preview, bodyPreview, htmlBody, textBody, message_id, in_reply_to, references, thread_id, internetMessageId.
// `headers`, `from`, `sender`, `reply_to` and `description` are NOT on it. An OBJECT under such a key is walked normally
// (a `body` that wraps the message is not text), and so is a content string that starts like JSON ({ [ "). No exemption at all when a key named query / mutation / graphql /
// document exists anywhere in the input (a GraphQL variable may be called "body"). The flat keys at the TOP level keep
// their own path (RECIPIENT_FIELDS, EXACT case-sensitive key: a top-level "To" is measured here). Twin: _shape_walk in
// scripts/hooks/email_extract.py.
const SHAPE_CONTENT_KEYS = new Set(['body', 'text', 'html', 'content', 'subject', 'signature', 'snippet', 'preview',
  'bodypreview', 'htmlbody', 'textbody', 'messageid', 'inreplyto', 'references', 'threadid', 'internetmessageid'])
const SHAPE_GRAPHQL_KEYS = new Set(['query', 'mutation', 'graphql', 'document'])
const SHAPE_FLAT_TOP_KEYS = new Set(['to', 'cc', 'bcc', 'recipients', 'recipient', 'recipient_email'])
// A run is the text between separators (whitespace, quotes, brackets, backslash, comma, semicolon, colon, equals sign); it
// is a candidate when it holds an "@" at all. R2: EVERY "@" of a scanned value must be covered by a recognised address,
// so a run whose "@" sits at its edge (a quoted local part, an IP literal, a comment before the "@") is unparseable
// (fail-closed), never dropped. Linear (no leading-class backtracking).
const SHAPE_RUN = /[^ \t\r\n\f\v"'<>()[\]{}\\,;:=]+/g
// \uXXXX, \u{X}, \xHH (one or more backslashes: a JSON-in-JSON string doubles them), a backslash before an @, %HH
// (ASCII only), &#N; &#xH; &commat; &amp;: decoded (and NFKC-normalized) until stable. The lookbehind keeps a long
// run of backslashes linear (the match starts only at the first backslash of a run).
const SHAPE_ESCAPE = /(?<!\\)\\+(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|@)|%([0-9a-fA-F]{2})|&#[xX]([0-9a-fA-F]{1,6});|&#([0-9]{1,7});|&(commat|amp);/g
const SHAPE_DECODE_PASSES = 8
// A non-ASCII space (NBSP, en / em space, ideographic space ...) would become a plain space under NFKC and so split an
// "x@<nbsp>y.de" into two harmless-looking runs while a lenient tool may still read one address: it is kept as a
// non-separator character ("_") instead, so the run stays one (unknown) address shape.
const SHAPE_UNICODE_SPACE = /[   -   　]/g
const ADDRESS_FIELD_KEYS = new Set(['email', 'address', 'emailaddress'])
// The piece split of recipient-ledger.mjs parseAddresses (ADDR_SEPARATOR, ADDR_TRIM), for the K3 name check.
const RECIPIENT_PIECE_SEPARATOR = /[,;]/
const RECIPIENT_PIECE_TRIM = /^[ \t\r\n\f\v]+|[ \t\r\n\f\v]+$/g
const UNPARSEABLE_SHOWN_MAX = 200
const WALK_NEUTRAL = 0
const WALK_ATTENDEE = 1
const WALK_FORWARD = 2
// An object under an `event` / `events` key: read as a plain object, except that its to / cc / bcc are recipients.
const WALK_EVENT = 3
// A string (or a list of strings) under a GraphQL key: read for addresses with GRAPHQL_ADDRESS.
const WALK_GRAPHQL = 4

function shownRecipientValue(v) {
  let s
  try { s = typeof v === 'string' ? v : (JSON.stringify(v) ?? String(v)) } catch { s = '[object]' }
  return s.length > UNPARSEABLE_SHOWN_MAX ? s.slice(0, UNPARSEABLE_SHOWN_MAX) + '...' : s
}

// The non-empty pieces of a recipient string that hold no "@" (parseAddresses steps over them).
function namePieces(s) {
  return s.split(RECIPIENT_PIECE_SEPARATOR).map((raw) => raw.replace(RECIPIENT_PIECE_TRIM, ''))
    .filter((piece) => piece !== '' && !piece.includes('@'))
}

// The string with its escapes decoded (SHAPE_ESCAPE) and NFKC-normalized, repeated until stable; null when it is still
// changing after SHAPE_DECODE_PASSES passes (over the limit). Twin: _shape_decode.
function shapeUnescape(m, h1, h2, h3, h4, h5, d6, named) {
  if (named !== undefined) return named === 'commat' ? '@' : '&'
  let n
  if (d6 !== undefined) n = Number.parseInt(d6, 10)
  else if (h4 !== undefined) {
    n = Number.parseInt(h4, 16)
    if (n > 0x7f) return m // a percent escape is read as ASCII only
  } else {
    const h = h1 ?? h2 ?? h3 ?? h5
    if (h === undefined) return '@' // backslashes before an @
    n = Number.parseInt(h, 16)
  }
  return n <= 0x10ffff ? String.fromCodePoint(n) : m
}
function shapeDecode(s) {
  for (let i = 0; i < SHAPE_DECODE_PASSES; i++) {
    const t = s.replace(SHAPE_ESCAPE, shapeUnescape).replace(SHAPE_UNICODE_SPACE, '_').normalize('NFKC')
    if (t === s) return s
    s = t
  }
  return null
}
const shapeNormKey = (k) => String(k).toLowerCase().replace(/[_-]/g, '')

// Read the address-shaped runs of one string into addresses / unparseable; true when over the limit.
// Twin: _shape_scan_string.
function shapeScanString(s, addresses, unparseable) {
  if (!s.includes('@') && !s.includes('\\') && !s.includes('%') && !s.includes('&') && !/[^\x00-\x7f]/.test(s)) return false
  const d = shapeDecode(s)
  if (d === null) return true
  for (const raw of d.match(SHAPE_RUN) ?? []) {
    if (!raw.includes('@')) continue
    let end = raw.length
    while (end > 0 && (raw[end - 1] === '.' || raw[end - 1] === '!' || raw[end - 1] === '?')) end--
    const r = parseAddresses(raw.slice(0, end))
    addresses.push(...r.addresses)
    unparseable.push(...r.unparseable.map(shownRecipientValue))
  }
  return false
}

// card cd5dfa13 (R1), the draftLike value-shape reading: appends the addresses / unparseable pieces of every
// address-shaped string of the input, content keys excepted (SHAPE_CONTENT_KEYS). true when over the limits (depth,
// nodes, an escape chain that never settles). Twin: _shape_walk in scripts/hooks/email_extract.py.
function shapeWalk(toolInput, addresses, unparseable) {
  let nodes = 0
  let graphql = false
  const isObj = (x) => typeof x === 'object' && x !== null
  let pre = [[toolInput, 0]]
  while (pre.length) {
    const [v, depth] = pre.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return true
    if (!isObj(v)) continue
    const items = Array.isArray(v) ? v.map((x) => [null, x]) : Object.entries(v)
    for (const [k, x] of items) {
      if (++nodes > FORWARD_WALK_MAX_NODES) return true
      if (k !== null && SHAPE_GRAPHQL_KEYS.has(shapeNormKey(k))) graphql = true
      if (isObj(x)) pre.push([x, depth + 1])
    }
  }
  nodes = 0
  const stack = [[toolInput, 0, false]]
  while (stack.length) {
    const [v, depth, exempt] = stack.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return true
    if (typeof v === 'string') {
      // a content string that starts like JSON ({ [ ") may be a request body, not letter text: read as well
      if ((!exempt || FORWARD_JSON_START.test(v)) && shapeScanString(v, addresses, unparseable)) return true
    } else if (Array.isArray(v)) {
      for (const x of v) {
        if (++nodes > FORWARD_WALK_MAX_NODES) return true
        stack.push([x, depth + 1, exempt])
      }
    } else if (isObj(v)) {
      for (const [k, x] of Object.entries(v)) {
        if (++nodes > FORWARD_WALK_MAX_NODES) return true
        if (depth === 0 && SHAPE_FLAT_TOP_KEYS.has(k)) continue // their own flat path measures them (exact key)
        if (shapeScanString(k, addresses, unparseable)) return true
        stack.push([x, depth + 1, !graphql && SHAPE_CONTENT_KEYS.has(shapeNormKey(k))])
      }
    }
  }
  return false
}

// card 4407c5bb (N1): header injection and raw MIME in a mail tool call. A line break in a single-line field can open a
// new header line (a hidden Bcc:), and a raw / MIME body hides To / Cc / Bcc lines in base64. Refusal, not measurement
// (the target tool's own encoding is not measurable here). Explicit character classes only (no \s, no multiline flag,
// no splitLines) keep this function and its twin _header_injection_reason (scripts/hooks/email_extract.py) on the same
// verdict; scripts/hooks/mail-header-cases.json binds them.
// The closed list of text-body keys (normalized): the ONLY strings that may hold line breaks. Adding to it is a loosening.
const HDR_BODY_KEYS = new Set(['body', 'text', 'html', 'content', 'message', 'htmlbody', 'textbody', 'comment',
  'forwardtext', 'signature', 'description'])
const HDR_HEADERS_KEYS = new Set(['headers', 'internetmessageheaders', 'customheaders', 'extraheaders'])
const HDR_RAW_KEYS = new Set(['raw', 'rawmessage', 'mime', 'mimecontent', 'mimemessage', 'rfc822', 'rfc2822', 'rfc5322',
  'eml'])
// NUL, LF, CR, VT, FF, FS, GS, RS, NEL, LS, PS.
const HDR_LB = /[\x00\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]/
// A line break written as text: a backslash before r / n / v / f / 0, or the HTML entity &NewLine;. ONE backslash, not a
// run: a field of N backslashes would backtrack O(N^2), and the match set is the same (a run before n still matches at
// its last backslash) (card 4407c5bb, BE-B1).
const HDR_LITERAL_ESCAPE = /\\(?:[rnvf]|0)|&newline;/i
// The UTF-8 bytes of NEL / LS / PS written as percent escapes: shapeUnescape reads a percent escape as ASCII only, so
// these stay as text after decoding, and a lenient mail library may decode them to a line break (BE-B4).
const HDR_PCT_UTF8_LB = /%c2%85|%e2%80%a[89]/i
// ASCII whitespace stripped from the ends of a key before the headers / raw membership test (BE-B2). Twin: _hdr_key.
const HDR_KEY_WS = /^[ \t\r\n\x0b\x0c]+|[ \t\r\n\x0b\x0c]+$/g
const hdrKey = (k) => shapeNormKey(k).replace(HDR_KEY_WS, '')
const HDR_ENCODED_WORD = /=\?[^?]*\?[BbQq]\?[^?]*\?=/
const HDR_B64_RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g
// What may sit between two runs of one folded base64 text: CR, LF, space, tab (R1-E2).
const HDR_B64_GAP = /^[\r\n \t]+$/
// A header line at the start of the decoded text or after any line-break character.
const HDR_LINE = /(?:^|[\n\r\x0b\x0c\x1c-\x1e\x85])(?:resent-)?(?:to|cc|bcc|from|sender|reply-to|subject)[ \t]*:/i
const HDR_B64_RUN_MAX = 65536
const HDR_B64_TOTAL_MAX = 1048576

function hdrShow(s) {
  return String(s).slice(0, 60).replace(/[^\x20-\x7e]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
}
function hdrLabel(parent, key) { return (parent + '.' + hdrShow(key)).slice(-150) }
function hdrEmpty(v) {
  if (v === null || v === undefined || v === '') return true
  if (Array.isArray(v)) return v.length === 0
  return typeof v === 'object' && Object.keys(v).length === 0
}

const HDR_THREADING_NAMES = new Set(['message-id', 'in-reply-to', 'references'])

// Lower-case ASCII letters only: no Unicode case folding (the Kelvin sign and the long s must not fold onto k and s), the
// same as the Python twin.
function hdrAsciiLower(s) { return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32)) }

// True when x is a plain object whose keys are Message-ID, In-Reply-To and References (ASCII case-insensitive, no other
// spelling) and whose values are all strings. Anything else (a list, a string, another key, a nested value) is false.
function hdrThreadingOnly(x) {
  if (x === null || typeof x !== 'object' || Array.isArray(x)) return false
  for (const [k, v] of Object.entries(x)) {
    if (typeof v !== 'string') return false
    if (!HDR_THREADING_NAMES.has(hdrAsciiLower(k))) return false
  }
  return true
}

// A reason when t (base64 / base64url, padding already stripped) is over the decode cap or decodes to bytes that hold a
// header line; else null. total: { n } the decoded bytes so far.
function hdrB64Check(t, total) {
  const size = Math.floor((t.length * 3) / 4)
  total.n += size
  if (size > HDR_B64_RUN_MAX || total.n > HDR_B64_TOTAL_MAX) return 'a base64 run above the decode cap'
  t = t.replace(/-/g, '+').replace(/_/g, '/')
  if (t.length % 4 === 1) t = t.slice(0, -1)
  t += '='.repeat((4 - (t.length % 4)) % 4)
  let dec = Buffer.from(t, 'base64').toString('latin1')
  while (dec.startsWith('\xef\xbb\xbf')) dec = dec.slice(3) // a UTF-8 BOM before the first header line (BE-B4)
  if (HDR_LINE.test(dec)) return 'a base64 run that decodes to a mail header line'
  return null
}

// A reason when a base64 / base64url run (24+ characters, padding optional) of s, or the concatenation of adjacent runs
// separated only by CR / LF / space / tab (a folded base64 text, split at any width), is over the decode cap or decodes to
// bytes that hold a header line; else null. total: { n } the decoded bytes so far.
function hdrB64Scan(s, total) {
  let chain = []
  let prevEnd = 0
  for (const m of s.matchAll(HDR_B64_RUN)) {
    const t = m[0].replace(/=+$/, '')
    const why = hdrB64Check(t, total)
    if (why) return why
    if (chain.length && HDR_B64_GAP.test(s.slice(prevEnd, m.index))) {
      chain.push(t)
    } else {
      if (chain.length > 1) {
        const w2 = hdrB64Check(chain.join(''), total)
        if (w2) return w2
      }
      chain = [t]
    }
    prevEnd = m.index + m[0].length
  }
  if (chain.length > 1) return hdrB64Check(chain.join(''), total)
  return null
}

// The reason one string value is refused, or null. exempt: a text-body value (line breaks allowed there; only the base64
// reading applies).
function hdrString(s, label, exempt, total) {
  let texts = [s]
  if (!exempt) {
    if (HDR_LB.test(s)) return `${label}: a line break character in a single-line field (${hdrShow(s)})`
    const d = shapeDecode(s)
    if (d === null) return `${label}: an escape chain that never settles`
    texts = d !== s ? [s, d] : [s]
    for (const t of texts) {
      if (HDR_LB.test(t) || HDR_LITERAL_ESCAPE.test(t)) return `${label}: an encoded line break in a single-line field (${hdrShow(s)})`
      if (HDR_PCT_UTF8_LB.test(t)) return `${label}: a percent-encoded UTF-8 line break in a single-line field (${hdrShow(s)})`
      if (HDR_ENCODED_WORD.test(t)) return `${label}: an RFC 2047 encoded word (${hdrShow(s)})`
    }
  }
  for (const t of texts) {
    const why = hdrB64Scan(t, total)
    if (why) return `${label}: ${why}`
  }
  return null
}

function headerInjectionWalk(toolInput) {
  let nodes = 0
  const total = { n: 0 }
  const stack = [[toolInput, 0, 'input', false]]
  while (stack.length) {
    const [v, depth, label, exempt] = stack.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return `${label}: nested deeper than the ${FORWARD_WALK_MAX_DEPTH}-level walk limit`
    if (typeof v === 'string') {
      const why = hdrString(v, label, exempt, total)
      if (why) return why
    } else if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        if (++nodes > FORWARD_WALK_MAX_NODES) return `${label}: more than ${FORWARD_WALK_MAX_NODES} nodes (walk limit)`
        stack.push([v[i], depth + 1, `${label}[${i}]`, exempt])
      }
    } else if (typeof v === 'object' && v !== null) {
      for (const [key, x] of Object.entries(v)) {
        if (++nodes > FORWARD_WALK_MAX_NODES) return `${label}: more than ${FORWARD_WALK_MAX_NODES} nodes (walk limit)`
        const kl = hdrLabel(label, key)
        if (HDR_LB.test(key)) return `${kl}: a line break character in a field name`
        const dk = shapeDecode(key)
        if (dk === null) return `${kl}: an escape chain that never settles in a field name`
        const names = [hdrKey(key), hdrKey(dk)] // the body-key test below stays exact: a stripped key must not exempt
        if (!hdrEmpty(x)) {
          if (names.some((n) => HDR_HEADERS_KEYS.has(n))) {
            // Decision 6: a plain `headers` object may carry the three threading headers and nothing else; the values
            // are then read by this same walk as single-line fields.
            if (!(hdrAsciiLower(key) === 'headers' && dk === key && hdrThreadingOnly(x))) {
              return `${kl}: custom header fields are refused (a hidden Bcc / Resent-To would pass)`
            }
          }
          if (names.some((n) => HDR_RAW_KEYS.has(n))) return `${kl}: a raw / MIME message body is refused (its To / Cc / Bcc lines are not measured)`
        }
        stack.push([x, depth + 1, kl, HDR_BODY_KEYS.has(shapeNormKey(key))])
      }
    }
  }
  return null
}

// A send or a draft call: the mailToolAction / classifyMailTool classes, and manage_email with an outbound or unreadable
// operation (a manage_email search is a read).
function headerInjectionInScope(toolName, toolInput) {
  const action = mailToolAction(toolName, toolInput)
  if (action === 'send' || action === 'draft') return true
  const kind = classifyMailTool(toolName)
  if (kind === 'send_email' || kind === 'connector_send' || kind === 'send_draft' || kind === 'draft') return true
  if (kind === 'manage_email' || String(toolName).toLowerCase().includes('manage_email')) {
    const ti = toolInput !== null && typeof toolInput === 'object' && !Array.isArray(toolInput) ? toolInput : {}
    return Boolean(manageEmailOpClosed(ti.operation) || (typeof ti.action === 'string' && manageEmailOpOutbound(ti.action)))
  }
  return false
}

// Why a mail send / draft call is refused for header injection or raw MIME, or null (card 4407c5bb, spec A1-A8). Out of
// scope (not a send or draft): null. Every string value at any depth whose normalized key is not on the closed text-body
// list (HDR_BODY_KEYS) must hold no line-break character, raw or decoded (shapeDecode, literal \r \n), and no RFC 2047
// encoded word; a non-empty headers-like or raw / MIME key is refused whatever it holds, except a plain `headers` object
// whose keys are only Message-ID, In-Reply-To and References with string values (those values are single-line fields
// like any other; decision 6); a base64 run of 24+ characters
// in ANY string (body included) that decodes to a header line is refused, and so is one over the decode cap. The walk
// limits are the shared ones; over them is a refusal. Never throws: an exception is a refusal (fail closed).
// Twin: header_injection_reason in scripts/hooks/email_extract.py.
export function headerInjectionReason(toolName, toolInput) {
  try {
    if (!headerInjectionInScope(toolName, toolInput)) return null
    const why = headerInjectionWalk(toolInput)
    return why ? 'header injection: ' + why : null
  } catch (err) {
    return 'header injection: the check failed closed (' + (err?.name ?? 'Error') + ')'
  }
}

// `calendarLike` (review round 2): also measure the CALENDAR_RECIPIENT_KEYS at any depth under any parent, read as
// attendee keys (a calendar reader is no exception: no verb is exempt). Default false: the collector is as before.
// `draftLike` (card cd5dfa13, R2): the UNION of two readings, a call is denied when either denies. The key-based walk below
// also reads the CALENDAR_RECIPIENT_KEYS at any depth (the flat keys at the top level excepted) and the addresses of a
// GRAPHQL_KEYS string (so does `calendarLike`), and every address-shaped
// string anywhere in the input is a recipient (shapeWalk: by value shape, content keys excepted, every "@" covered).
// Default false: the collector is as before.
export function extendedRecipientValues(toolInput, calendarLike = false, draftLike = false) {
  const addresses = []
  const unparseable = []
  const over = { addresses: [], unparseable: [], overLimit: true }
  if (toolInput === undefined || toolInput === null) return { addresses, unparseable, overLimit: false }
  let nodes = 0
  const stack = [[toolInput, 0, WALK_NEUTRAL]]
  // An entry of an object read as a plain object (not as an address): the key decides the mode of its value.
  const pushEntry = (key, x, depth) => {
    if (ATTENDEE_KEYS.has(key)) stack.push([x, depth + 1, WALK_ATTENDEE])
    else if (key.includes('forward') || key.includes('redirect')) stack.push([x, depth + 1, WALK_FORWARD])
    else if (calendarLike && CALENDAR_RECIPIENT_KEYS.has(key)) stack.push([x, depth + 1, WALK_ATTENDEE])
    // card cd5dfa13 (R2): a draft-class call is read by key AND by value shape (shapeWalk below): the recipient keys at any
    // depth, except the flat keys at the top level (their own path measures them)
    else if (draftLike && CALENDAR_RECIPIENT_KEYS.has(key) && !(depth === 0 && SHAPE_FLAT_TOP_KEYS.has(key))) {
      stack.push([x, depth + 1, WALK_ATTENDEE])
    } else if ((calendarLike || draftLike) && GRAPHQL_KEYS.has(key) && (typeof x === 'string' || Array.isArray(x))) {
      stack.push([x, depth + 1, WALK_GRAPHQL])
    } else if (typeof x === 'string' || (typeof x === 'object' && x !== null)) {
      stack.push([x, depth + 1, EVENT_KEYS.has(key) ? WALK_EVENT : WALK_NEUTRAL])
    }
  }
  while (stack.length) {
    const [v, depth, mode] = stack.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return over
    if (v === undefined || v === null) continue
    if (typeof v === 'string') {
      if (mode === WALK_GRAPHQL) {
        for (const piece of v.match(GRAPHQL_ADDRESS) ?? []) {
          const r = parseAddresses(piece)
          addresses.push(...r.addresses)
          unparseable.push(...r.unparseable.map(shownRecipientValue))
        }
        continue
      }
      if (FORWARD_JSON_START.test(v)) {
        if (v.length > FORWARD_JSON_MAX_CHARS) return over
        let parsed
        let ok = true
        try { parsed = parseWalkerJson(v) } catch (err) { if (!(err instanceof SyntaxError)) return over; ok = false }
        if (ok && ((typeof parsed === 'object' && parsed !== null) || typeof parsed === 'string')) {
          stack.push([parsed, depth + 1, mode])
          continue
        }
      }
      if (mode === WALK_NEUTRAL || mode === WALK_EVENT) continue
      const r = parseAddresses(v)
      addresses.push(...r.addresses)
      unparseable.push(...namePieces(v).map(shownRecipientValue), ...r.unparseable.map(shownRecipientValue))
      continue
    }
    if (typeof v !== 'object') {
      if (mode === WALK_ATTENDEE) unparseable.push(String(v))
      continue
    }
    if (Array.isArray(v)) {
      for (const x of v) {
        if (++nodes > FORWARD_WALK_MAX_NODES) return over
        if ((mode !== WALK_NEUTRAL && mode !== WALK_EVENT) || typeof x === 'string' || (typeof x === 'object' && x !== null)) {
          stack.push([x, depth + 1, mode])
        }
      }
      continue
    }
    if (mode === WALK_NEUTRAL || mode === WALK_EVENT || mode === WALK_GRAPHQL) {
      for (const [k, x] of Object.entries(v)) {
        if (++nodes > FORWARD_WALK_MAX_NODES) return over
        const key = k.toLowerCase()
        if (mode === WALK_EVENT && EVENT_RECIPIENT_KEYS.has(key)) stack.push([x, depth + 1, WALK_ATTENDEE])
        else pushEntry(key, x, depth)
      }
      continue
    }
    // An object under an attendee / forward key: one recipient, read from its address field(s).
    let found = false
    let bad = false
    for (const [k, x] of Object.entries(v)) {
      if (++nodes > FORWARD_WALK_MAX_NODES) return over
      const key = k.toLowerCase()
      if (!ADDRESS_FIELD_KEYS.has(key)) { pushEntry(key, x, depth); continue }
      found = true
      if (typeof x === 'object' && x !== null && !Array.isArray(x)) { stack.push([x, depth + 1, mode]); continue }
      // an address field holds exactly ONE address: not empty, not two, no name piece beside it
      const r = typeof x === 'string' ? parseAddresses(x) : null
      if (r && r.addresses.length === 1 && !r.unparseable.length && !namePieces(x).length) addresses.push(r.addresses[0])
      else bad = true
    }
    if (!found || bad) unparseable.push(shownRecipientValue(v))
  }
  // card cd5dfa13 (R2): the value-shape reading of the whole input, besides the key-based walk above
  if (draftLike && shapeWalk(toolInput, addresses, unparseable)) return over
  return { addresses, unparseable, overLimit: false }
}

// {verb, noun}: the verb a word stands for ("sendmessage" -> send + message), or null.
function mailVerb(word) {
  if (MAIL_VERBS.has(word)) return { verb: word, noun: '' }
  for (const noun of MAIL_GLUE_NOUNS) {
    if (word.endsWith(noun) && MAIL_VERBS.has(word.slice(0, -noun.length))) return { verb: word.slice(0, -noun.length), noun }
  }
  // A version or one-letter prefix glued to get / delete (v2get_draft,
  // xdelete_draft) is that read verb. It only narrows: a send or draft verb
  // behind a prefix is not touched. Twin: _GLUED_READ_VERB in email_extract.py.
  const m = /^[a-z0-9]{1,2}(get|delete)$/.exec(word)
  if (m) return { verb: m[1], noun: '' }
  return null
}

// The create verb is no letter only when every word after it is a closed noun or a
// closed modifier, with at least one noun (see above). rule / filter count as nouns
// only with a clean input (ruleOk); a glued mail noun (createmessage) is a letter.
function createNotMail(entry, words, ruleOk) {
  if (entry.noun) return false
  const after = words.slice(entry.index + 1)
  if (!after.length) return false
  let nouns = 0
  for (const w of after) {
    if (CREATE_NONMAIL_NOUNS.has(w)) nouns++
    else if (CREATE_RULE_NOUNS.has(w)) { if (!ruleOk) return false; nouns++ }
    else if (!CREATE_MODIFIERS.has(w)) return false
  }
  return nouns > 0
}

// "new" + a mail noun (new_email, newEmail, new-mail, new_message, new_draft,
// newmail) starts a letter: a draft, ledger-checked, like create + mail noun.
// "new" alone, new_folder and new_label are not mail. Only ADDS: it runs after the
// verb rules found nothing, and only when the name has no recognised verb at all
// (list_new_emails, get_new_messages stay readers; card 6151bb4d).
// Twin: _new_mail in email_extract.py.
function newMail(words) {
  return words.some((w, i) =>
    (w === 'new' && MAIL_CREATE_NOUNS.includes(words[i + 1])) ||
    (w.startsWith('new') && MAIL_CREATE_NOUNS.includes(w.slice(3))))
}

function segmentWords(segment) {
  const s = segment
    .replace(/[^\x00-\x7f]/g, '_')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
  const words = s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
  while (words.length && /^v[0-9]+$/.test(words[0])) words.shift()
  return words
}

function segmentAction(segment, ruleOk = false) {
  const words = segmentWords(segment)
  const entries = []
  words.forEach((w, index) => {
    const v = mailVerb(w)
    if (v) entries.push({ ...v, index })
  })
  if (entries.some((e) => MAIL_SEND_ANYWHERE.has(e.verb))) return 'send'
  if (entries.length && MAIL_SEND_VERBS.has(entries[0].verb)) return 'send'
  if (entries.length && MAIL_DRAFT_VERBS.has(entries[0].verb)) {
    if (entries[0].verb === 'create' && createNotMail(entries[0], words, ruleOk)) return null
    return 'draft'
  }
  return entries.length === 0 && newMail(words) ? 'draft' : null
}

// Is this action segment a rule / filter WRITE (create_rule, update_filter,
// set_inbox_rules, createRule, createrule ...)? Twin: _segment_writes_rule.
function segmentWritesRule(segment) {
  const words = segmentWords(segment)
  let noun = false
  let write = false
  for (const w of words) {
    if (CREATE_RULE_NOUNS.has(w)) noun = true
    if (RULE_WRITE_VERBS.has(w)) write = true
    for (const n of CREATE_RULE_NOUNS) {
      if (w.length > n.length && w.endsWith(n) && RULE_WRITE_VERBS.has(w.slice(0, -n.length))) { noun = true; write = true }
    }
  }
  return noun && write
}

// ---- Name-independent forwarding rule (card 3d6e5181 N3) ----------------------------
// The closed rule / filter name lists above (RULE_WRITE_VERBS, segmentWritesRule) did
// not converge: a rule or forwarding setting under a name nobody listed (manage_rules,
// define_rule, configure_filter, set_messagerules, update_auto_forwarding ...) passed.
// The rule below does not read the name's nouns at all, it asks two questions: is the
// tool a READER (isReadAction: a closed list, fail-closed), and does its input FORWARD
// (hasForwardKeyName)? A non-reader whose input forwards is mail-rule-forward under
// ANY name; a reader only when its input has a forward KEY (card 1239a7ad: a reader is a
// reader only without a forward key; a forward word in a value is exempt on a reader;
// 3d6e5181 AC11 narrows to this). The 6151bb4d rule stays on top of it, unchanged (it also counts a bare
// address, but only for rule / filter names).
//
// READER = some word of the action segment(s) is a READ word (whole word, or the start
// of a glued word: getrules, listemails) AND no word contains a write / forwarding SIGN
// (substring, so createrule, get_or_create_rule, list_and_forward are not readers).
// Nouns (rule, filter, setting, alias, vacation, label) are NOT signs: list_rules,
// get_rules and get_settings are readers. Everything else is NOT a reader: an unknown
// verb is a write. No position is looked at, so a prefix (v2_, gmail_) does not matter.
// 'watch' and 'export' are readers (spec 3.3). Benign look-alikes (address, settings,
// input, output, asset, offset ...) are stripped before the sign test: they contain
// 'add', 'set', 'put' without being verbs. A sign can only make the call a non-reader,
// i.e. stricter. Twin: _is_read_action in scripts/hooks/email_extract.py.
const READ_WORDS = ['get', 'list', 'search', 'read', 'fetch', 'count', 'watch', 'describe', 'view',
  'find', 'query', 'peek', 'show', 'check', 'download', 'export', 'lookup', 'preview', 'verify']
const NON_READ_SIGNS = ['create', 'update', 'set', 'add', 'save', 'edit', 'modify', 'put', 'patch',
  'upsert', 'replace', 'insert', 'import', 'enable', 'disable', 'apply', 'manage', 'configure',
  'define', 'toggle', 'change', 'write', 'post', 'make', 'delete', 'remove', 'move', 'mark',
  'forward', 'redirect', 'fwd', 'send', 'reply', 'delegate', 'purge', 'clear', 'empty', 'trash',
  'archive', 'unsubscribe', 'subscribe', 'block', 'snooze', 'run', 'exec', 'submit', 'grant',
  'share', 'invite', 'register', 'schedule', 'copy', 'clone', 'route', 'relay', 'bounce',
  'deliver', 'dispatch', 'publish', 'push', 'transfer', 'assign', 'link', 'append', 'attach',
  'upload', 'init', 'rename', 'reset', 'restore', 'revoke', 'sync']
const NON_READ_WORDS = new Set(['and', 'then'])
const BENIGN_LOOKALIKES = /settings?|address(?:es)?|inputs?|outputs?|assets?|datasets?|offsets?|bookmarks?|rulesets?/g
// `readWords` is the closed list of read verbs (default READ_WORDS); no caller passes a shorter one any more.
export function isReadAction(segments, readWords = READ_WORDS) {
  const words = []
  for (const s of segments) words.push(...segmentWords(String(s)))
  let read = false
  for (const w of words) {
    if (NON_READ_WORDS.has(w)) return false
    const bare = w.replace(BENIGN_LOOKALIKES, '')
    if (NON_READ_SIGNS.some((n) => bare.includes(n))) return false
    if (readWords.some((r) => w === r || w.startsWith(r))) read = true
  }
  return read
}

// Forwarding in the tool INPUT, name-independent (card 3d6e5181 N3, decisions Q3, Q4;
// the free-text invariant is card 61fcac1e, the class-bound exemptions card ea9215f6).
// A KEY containing forward / redirect (any depth, also inside a string that parses as
// JSON, double encoding included), case-insensitive; and, only with `valueWords`, a
// forward / redirect WORD in a string value (word start: "type":"forward", `redirect
// :copy`, autoForward count; "straightforward" does not). A bare address ("@") does
// NOT count here (IMAP Message-IDs).
//
// The invariant. A message can leave the house through a rule / script only by a Sieve
// `redirect` or an enotify `mailto:` (or a forward KEY of a settings API), and the
// command name cannot be encoded (encoded-character acts inside a string literal
// only), so the word test finds it whatever the syntax around it. No syntax pattern
// is kept: Sieve is an executable language and a closed list of its spellings did not
// converge (card 3d6e5181 N4 B2). So there are two modes, chosen by the CALLER from the
// tool NAME (which the installed MCP server gives, not the attacker; a name-side list
// can only err towards strict):
//   - strict (a tool that is NOT a plain draft, see isPlainDraft): every string value
//     gets the word test and the `mailto:` test, whatever its key, except the keys the
//     tool's CLASS exempts (see below). Free text is not exempt here: a rule description
//     or a settings message that says "forwarded" is denied (fail-closed price of the
//     invariant, Brainy 6415).
//   - plain draft: prose keys (FREE_TEXT_KEYS, or a key that ENDS in body / text /
//     content / html: message_body, plainText) and the file NAMES of an attachment
//     (ATTACH_FILE_KEYS: filename, attachmentName, name, but only INSIDE an attachment
//     container, ATTACH_KEYS: attachments, attachment, and files below one; the strings
//     directly in the container count too: Fwd_invoice.pdf) are letter content and exempt
//     from the word test; every other value still gets the word test, but not `mailto:`
//     (a link in a signature is no forwarding). A bare `path`, `paths`, `file`, `files`
//     key is NOT a file name (a JSON-patch `path: /forwardTo` is one), and the match is
//     exact or by suffix on purpose, so `actionName` or `bodyAction` are NOT free text,
//     and a rule script (`sieveScript`) is not either.
// No key is exempt GLOBALLY (card ea9215f6; the global INERT_KEYS of 61fcac1e let a Sieve
// command through under `label`, `folder`, `query` ... on a rule, script or settings tool,
// and every global fix of a name key reopened a hole: 61fcac1e B1, B4). Every exemption
// belongs to a tool CLASS, which the caller picks from the tool NAME (exemptionClass,
// toolExemptions), and is passed in as `ex` = {inert, name, file}, three sets of
// normalised keys. Without `ex` nothing is exempt.
//   - inert: the value is never word-tested (a selector `query` only picks messages,
//     a stored auto-reply text or signature is not executed).
//   - name: the value is exempt only if it has the shape of a label / folder NAME
//     (NAME_SHAPE: letters, digits, spaces and . _ / ( ) & + = , # - and the Latin
//     range, no quote, `;`, `:`, braces or line break, no "@"), so a Sieve command
//     (`redirect :copy "x"; stop;`) or a sentence with an address cannot hide in a
//     name key: a name does not send anything, a script does.
//   - file: the value is exempt only if it has the shape of a FILE name (FILE_SHAPE: a
//     1-10 character extension, no quote, `;`, braces, `$`, `@` and so on), so the
//     JSON-patch `filePath: /forwardTo` stays denied.
// Which class uses which keys: a plain draft (name: the label / folder value keys, file:
// the attachment name keys, inert: signature); a label / folder tool (name: its NAME keys
// and the value keys, plus to / from / newName / oldName on a non-apply label tool and
// addLabels / removeLabels on both, inert: the selector keys when it applies a label
// to a message); a
// move / copy tool (name: the target folder keys); a message-operation tool (name: the
// value keys, inert: the selectors); a reply / settings tool (inert: the auto-reply text
// keys). Any other tool (Sieve, rule, filter, B5 settings names, unknown names) has no
// exemption at all. The class lists are closed and the name is the server's, so a miss
// only makes a tool stricter. A forward KEY below an exempt key (also inside a JSON
// string in the value) still counts, in every mode and class. Same bounds and
// fail-closed exits as hasForwardKey (too deep, too many nodes, a string too long to
// parse, a non-object input = true).
// Twin: _has_forward_key_name in scripts/hooks/email_extract.py.
const FREE_TEXT_KEYS = new Set(['body', 'htmlbody', 'textbody', 'plaintext', 'plainbody', 'bodypreview',
  'subject', 'text', 'content', 'html', 'snippet',
  'title', 'description', 'comment', 'note', 'summary', 'preview', 'message', 'name'])
// label / folder identifiers: a value is a place name ("Forwarded"), not a command
const LABEL_VALUE_KEYS = new Set(['label', 'labels', 'labelids', 'addlabelids', 'removelabelids', 'labelid', 'labelname',
  'folder', 'folderid', 'foldername', 'parentfolderid', 'mailbox'])
// the name keys of a label / folder tool (exemptionClass label, label-apply)
const LABEL_NAME_KEYS = new Set(['name', 'displayname', 'label', 'labelname', 'foldername', 'title'])
// card acf545e0: a label tool's rename source / target (exemptionClass label only: `to` / `from` mean something else
// on a move or a send tool) and the labels it adds / removes (label and label-apply). Name-shaped values only: an
// address or mailto: fails NAME_SHAPE and a forward KEY below them still counts. Not part of LABEL_VALUE_KEYS,
// because the plain and msgop classes use that set.
const LABEL_RENAME_KEYS = new Set(['to', 'from', 'newname', 'oldname'])
const LABEL_APPLY_KEYS = new Set(['addlabels', 'removelabels'])
// the target folder of a move / copy tool (a bare destination / target on any other tool is a script value: 61fcac1e B4)
const FOLDER_TARGET_KEYS = new Set(['destination', 'target', 'targetfolder', 'targetfolderid', 'destinationfolder',
  'destinationfolderid'])
const SELECTOR_KEYS = new Set(['query', 'q', 'search', 'keyword', 'keywords'])
const REPLY_TEXT_KEYS = new Set(['responsebodyplaintext', 'responsebodyhtml', 'internalreplymessage', 'externalreplymessage',
  'autoreplymessage', 'signature'])
// the file-name keys of a plain draft (value must have FILE_SHAPE); a bare `path` / `file` is not one
const FILE_NAME_KEYS = new Set(['filename', 'filenames', 'filepath', 'filepaths', 'attachmentname', 'attachmentnames',
  'attachmentpath', 'attachmentpaths'])
// BMP only (the JS UTF-16 and the python code point length agree); the Latin range is written as escapes on purpose
export const NAME_SHAPE = /^[A-Za-z0-9 _.\/()&+=,#\-\u00C0-\u024F]{1,128}$/
export const FILE_SHAPE = /^[^\x00-\x1f"'`;{}<>|$*?@\uD800-\uDFFF]{1,1024}\.[A-Za-z0-9]{1,10}$/
// an attachment container (and `files` below one), and the file-name keys that count inside it
const ATTACH_KEYS = new Set(['attachments', 'attachment'])
const ATTACH_FILE_KEYS = new Set(['filename', 'attachmentname', 'name'])
const FREE_TEXT_SUFFIX = /(?:body|text|content|html)$/
const FORWARD_WORD = /(?<![A-Za-z])(?:forward|redirect|fwd)/i
const MAILTO = /mailto:/i
const FORWARD_WORD_CAMEL = /[a-z](?:Forward|Redirect)/
const EMPTY = new Set()
export const NO_EXEMPT = Object.freeze({ inert: EMPTY, name: EMPTY, file: EMPTY })
// the walk's `free` flag: 0 not free text, 1 prose, 2 inert key, 3 attachment file name,
// 4 attachment container (its own strings are file names, its keys are classified again),
// 5 name key (exempt if the value has NAME_SHAPE), 6 file key (exempt if FILE_SHAPE)
export function hasForwardKeyName(input, valueWords = true, strict = false, ex = NO_EXEMPT) {
  if (typeof input !== 'object' || input === null) return true
  let nodes = 0
  const stack = [[input, 0, 0]]
  while (stack.length) {
    const [v, depth, free] = stack.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return true
    if (typeof v === 'string') {
      const exempt = free === 2 || (free === 5 && NAME_SHAPE.test(v)) || (free === 6 && FILE_SHAPE.test(v)) ||
        (!strict && (free === 1 || free === 3 || free === 4))
      if (valueWords && !exempt && (FORWARD_WORD.test(v) || FORWARD_WORD_CAMEL.test(v))) return true
      if (valueWords && strict && !exempt && MAILTO.test(v)) return true
      if (FORWARD_JSON_START.test(v)) {
        if (v.length > FORWARD_JSON_MAX_CHARS) return true
        let parsed
        try { parsed = parseWalkerJson(v) } catch (err) { if (err instanceof SyntaxError) continue; return true }
        if (typeof parsed === 'string') stack.push([parsed, depth + 1, free])
        else if (typeof parsed === 'object' && parsed !== null) stack.push([parsed, depth + 1, 0])
      }
      continue
    }
    const isArr = Array.isArray(v)
    for (const [k, x] of (isArr ? v.map((y) => [null, y]) : Object.entries(v))) {
      if (++nodes > FORWARD_WALK_MAX_NODES) return true
      let childFree = isArr ? free : 0
      if (k !== null) {
        const key = k.toLowerCase()
        if (key.includes('forward') || key.includes('redirect')) return true
        const norm = key.replace(/[^a-z0-9]/g, '')
        childFree = ex.inert.has(norm) ? 2
          : ex.name.has(norm) ? 5
          : ex.file.has(norm) ? 6
          : ATTACH_KEYS.has(norm) || (free === 4 && norm === 'files') ? 4
          : free === 4 && ATTACH_FILE_KEYS.has(norm) ? 3
          : (FREE_TEXT_KEYS.has(norm) || FREE_TEXT_SUFFIX.test(norm)) ? 1 : 0
      }
      if (typeof x === 'string' || (typeof x === 'object' && x !== null)) stack.push([x, depth + 1, childFree])
    }
  }
  return false
}

// A call whose input forwards, under any name. A name the NAME classifier calls a send is
// left to the send branches (false here). A READER is a reader only while its input has no
// forward / redirect KEY (card 1239a7ad; it narrows 3d6e5181 AC11, where a reader never
// matched): only the KEY test runs on it (valueWords off, no exemptions), so a forward WORD
// in a value (query: "forward", a GET path, select: ["forwardTo"]) stays exempt on a reader.
// Accepted over-block (Q3): a reader's key that merely contains the word (isForwarded,
// includeRedirects) denies; a non-object input or a walk-limit overflow on a reader name
// fails closed (Q4), since an unreadable input does not prove there is no forward key.
// Every other tool, the draft class included (update_settings, create_forwarding_address,
// update_auto_forwarding: update / create are draft verbs), needs a forward / redirect
// KEY or a forward / redirect WORD in a value (decision Q4, AC10); a plain draft
// (isPlainDraft) is read in the lenient mode, every other tool in the strict one, and
// the exemptions come from the tool's class (toolExemptions; see hasForwardKeyName).
// The "looking forward" of a plain draft body is prose and a bare address is no
// forwarding, so a draft still goes the ledger way (AC8, AC12). Note: decision Q3 said
// KEY only for drafts; AC10 (update_settings with a Sieve `redirect` value, a `type:
// forward` action) needs the value words for the draft class too.
function nameIndependentForward(segments, toolInput) {
  const classes = segments.map((p) => segmentAction(p, false))
  if (classes.includes('send')) return false
  // a reader is a reader only while its input has no forward / redirect KEY (card 1239a7ad)
  if (isReadAction(segments)) return hasForwardKeyName(toolInput, false, false, NO_EXEMPT)
  // manage_email multiplexes its operations in a VALUE (operation: "forward"), and its own
  // branch below decides those (kind draft-required): only a forward KEY counts here, so the
  // kind of the existing manage_email denies does not change.
  const multiplexed = segments.some((s) => segmentWords(s).join('_') === 'manage_email')
  const plain = isPlainDraft(segments, classes)
  return hasForwardKeyName(toolInput, !multiplexed, !plain, toolExemptions(segments, plain))
}

// A mail-writing API endpoint in the input of a tool the name classifier does not know
// (card 31d8fc36; 1239a7ad gap 2a). A generic gateway tool (request, call_api, fetch ...)
// of a mail server carries a raw API request, and the name says nothing about it: any
// string value of the input (walked like hasForwardKeyName, JSON strings included, the
// same limits) that is a path of the closed table below makes the call a send.
// Table source: Microsoft Graph v1.0 mail API (sendMail, message send / reply / replyAll /
// forward, messageRules, mailboxSettings), Gmail API v1 users.* (messages.send,
// drafts.send, settings.*), JMAP RFC 8620 / 8621 and Sieve RFC 9661 (the method names).
// Matching is on path SEGMENTS, ASCII case-insensitive; a row is "first, then": one of
// `then` somewhere after one of `first` (no adjacency, so an inserted or dot segment
// hides nothing); empty `first` means `then` anywhere. Class A is a send whatever the
// method; class B (rules, settings) only with a writing request: the string's own
// request line, else the nearest method key of the object holding it or of an ancestor,
// else (no method anywhere) a non-empty body key there or in an ancestor. Reading methods
// are GET, HEAD, OPTIONS only; every other value, a non-string too, writes.
// Outside the table (accepted remainder, Q6): (a) a method in a sibling sub-object of the
// path is not read; (b) a name-shaped parameter (separate `resource` / `action` keys) has
// no slash and does not match; (c) a string with whitespace is prose, not a path; (d) a
// text field that is only a table URL denies. Not covered either (Q3): Graph createReply /
// createForward and the draft endpoints, calendar-event forward, Teams sendMessage, Gmail
// import / insert, the dotted Google method ids. Twin: MAIL_ENDPOINT_TABLE and
// mail_endpoint_write in scripts/hooks/email_extract.py; the rows are pinned by the
// endpoint_write block of scripts/hooks/mail-tool-action-cases.json.
export const MAIL_ENDPOINT_TABLE = Object.freeze([
  Object.freeze({ id: 'A1', cls: 'A', first: Object.freeze([]), then: Object.freeze(['sendmail']) }),
  Object.freeze({ id: 'A2', cls: 'A', first: Object.freeze(['messages', 'drafts']),
    then: Object.freeze(['send', 'reply', 'replyall', 'forward']) }),
  Object.freeze({ id: 'A3', cls: 'A', first: Object.freeze(['emailsubmission']), then: Object.freeze(['set']) }),
  Object.freeze({ id: 'A3', cls: 'A', first: Object.freeze(['sievescript']), then: Object.freeze(['set']) }),
  Object.freeze({ id: 'A3', cls: 'A', first: Object.freeze(['vacationresponse']), then: Object.freeze(['set']) }),
  Object.freeze({ id: 'A3', cls: 'A', first: Object.freeze(['identity']), then: Object.freeze(['set']) }),
  Object.freeze({ id: 'B1', cls: 'B', first: Object.freeze([]), then: Object.freeze(['messagerules']) }),
  Object.freeze({ id: 'B2', cls: 'B', first: Object.freeze([]), then: Object.freeze(['mailboxsettings']) }),
  Object.freeze({ id: 'B3', cls: 'B', first: Object.freeze(['settings']),
    then: Object.freeze(['filters', 'forwardingaddresses', 'autoforwarding', 'sendas', 'delegates', 'vacation']) }),
])
const ENDPOINT_READ_METHODS = Object.freeze(['get', 'head', 'options'])
const ENDPOINT_METHOD_KEYS = Object.freeze(['method', 'httpmethod', 'verb', 'requestmethod'])
const ENDPOINT_BODY_KEYS = Object.freeze(['body', 'data', 'json', 'payload', 'requestbody', 'content'])
// Explicit ASCII sets, never \s / trim() / toLowerCase(): the Python twin must agree byte for byte.
const ENDPOINT_WS = /[ \t\r\n\f\v]/
const ENDPOINT_REQ_LINE = /^(get|head|options|post|put|patch|delete|merge)[ \t]+/
const ENDPOINT_SCHEME = /^[a-z][a-z0-9+.-]*:\/\/[^/\\]*/
const ENDPOINT_PCT = /%([0-9a-fA-F]{2})/g
const endpointLower = (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32))
const ENDPOINT_WS_SET = ' \t\r\n\f\v'
// Index loops, not regexes: a trailing-blank regex backtracks quadratically on a long run (review E1/B1).
function endpointTrim(s) {
  let a = 0
  let b = s.length
  while (a < b && ENDPOINT_WS_SET.includes(s[a])) a++
  while (b > a && ENDPOINT_WS_SET.includes(s[b - 1])) b--
  return s.slice(a, b)
}
// Drops a trailing "<space/tab run>http/<digits and dots>" (t is lower-case); a loop for the same reason.
function endpointStripHttpVersion(t) {
  const i = t.lastIndexOf('http/')
  if (i <= 0 || (t[i - 1] !== ' ' && t[i - 1] !== '\t')) return t
  if (!/^[0-9.]+$/.test(t.slice(i + 5))) return t
  let j = i
  while (j > 0 && (t[j - 1] === ' ' || t[j - 1] === '\t')) j--
  return t.slice(0, j)
}

// Percent-decoding by hand (ASCII hex only; a bad escape stays), at most 3 rounds.
function endpointDecode(s) {
  for (let i = 0; i < 3; i++) {
    const d = s.replace(ENDPOINT_PCT, (_, h) => String.fromCharCode(parseInt(h, 16)))
    if (d === s) break
    s = d
  }
  return s
}
function endpointSegment(raw) {
  let x = endpointLower(raw)
  const cut = x.search(/[;(]/)
  if (cut >= 0) x = x.slice(0, cut)
  if (x.startsWith('microsoft.graph.')) x = x.slice(16)
  return x
}
// -> null (not path-shaped or no table row) or { cls, reqMethod }
function endpointOf(s) {
  let t = endpointLower(endpointTrim(s))
  let reqMethod = null
  const m = ENDPOINT_REQ_LINE.exec(t)
  if (m) {
    reqMethod = m[1]
    t = endpointStripHttpVersion(t.slice(m[0].length))
  }
  if (ENDPOINT_WS.test(t) || !/[/\\]/.test(t)) return null
  t = t.replace(ENDPOINT_SCHEME, '')
  const q = t.search(/[?#]/)
  if (q >= 0) t = t.slice(0, q)
  const segs = endpointDecode(t).split(/[/\\]+/).map(endpointSegment).filter((g) => g !== '' && g !== '.' && g !== '..')
  for (const row of MAIL_ENDPOINT_TABLE) {
    let from = 0
    if (row.first.length) {
      const i = segs.findIndex((g) => row.first.includes(g))
      if (i < 0) continue
      from = i + 1
    }
    for (let j = from; j < segs.length; j++) if (row.then.includes(segs[j])) return { cls: row.cls, reqMethod }
  }
  return null
}
const endpointNonRead = (v) => typeof v !== 'string' || !ENDPOINT_READ_METHODS.includes(endpointLower(endpointTrim(v)))
const endpointNonEmpty = (x) => x !== null && x !== undefined && x !== '' && !(typeof x === 'object' && Object.keys(x).length === 0)

// True when a string value anywhere in the input is a table endpoint (class A, or class B
// with a writing request). Walk limits as in hasForwardKeyName (the same constants):
// too deep, too many nodes, a JSON-looking string too long to parse, or a parse that
// blows the stack counts as a hit (fail-closed). A non-object input is false: the
// forward rule already denies it. Pure, never throws.
export function mailEndpointWrite(toolInput) {
  if (typeof toolInput !== 'object' || toolInput === null) return false
  let nodes = 0
  // [value, depth, a non-read method in the nearest object that has method keys (null: no such object; computed once per object, review B3: per-hit recomputation was quadratic), a body key seen]
  const stack = [[toolInput, 0, null, false]]
  while (stack.length) {
    const [v, depth, nonRead, hasBody] = stack.pop()
    if (depth > FORWARD_WALK_MAX_DEPTH) return true
    if (typeof v === 'string') {
      const e = endpointOf(v)
      if (e) {
        if (e.cls === 'A') return true
        if (e.reqMethod !== null ? !ENDPOINT_READ_METHODS.includes(e.reqMethod)
          : nonRead !== null ? nonRead : hasBody) return true
      }
      if (FORWARD_JSON_START.test(v)) {
        if (v.length > FORWARD_JSON_MAX_CHARS) return true
        let parsed
        try { parsed = parseWalkerJson(v) } catch (err) { if (err instanceof SyntaxError) continue; return true }
        if ((typeof parsed === 'object' && parsed !== null) || typeof parsed === 'string') stack.push([parsed, depth + 1, nonRead, hasBody])
      }
      continue
    }
    const isArr = Array.isArray(v)
    let ownNonRead = nonRead
    let body = hasBody
    if (!isArr) {
      const own = []
      for (const [k, x] of Object.entries(v)) {
        const norm = endpointLower(k).replace(/[^a-z0-9]/g, '')
        if (ENDPOINT_METHOD_KEYS.includes(norm)) own.push(x)
        if (ENDPOINT_BODY_KEYS.includes(norm) && endpointNonEmpty(x)) body = true
      }
      if (own.length) ownNonRead = own.some(endpointNonRead)
    }
    for (const x of isArr ? v : Object.values(v)) {
      if (++nodes > FORWARD_WALK_MAX_NODES) return true
      if (typeof x === 'string' || (typeof x === 'object' && x !== null)) stack.push([x, depth + 1, ownNonRead, body])
    }
  }
  return false
}

// The endpoint test for a call: only a name the name classifier does not know, so a
// named class (send_email, connector send, send_draft, draft, manage_email) keeps its
// verdict and kind (Q4). Same name scope as mailRuleForward. Pure, never throws.
// Twin: mail_endpoint_call in scripts/hooks/email_extract.py.
export function mailEndpointCall(toolName, toolInput = undefined) {
  if (toolInput === undefined) return false
  const name = typeof toolName === 'string' ? toolName : ''
  const parts = name.split('__')
  if (parts.length < 3 || parts[0].toLowerCase() !== 'mcp' || CHANNEL_PLUGIN_RE.test(name)) return false
  if (NON_MAIL_SERVER_RE.test(name.slice(5))) return false
  if (classifyMailTool(name) !== null) return false
  return mailEndpointWrite(toolInput)
}

// A rule / filter / script / settings / automation word in a segment: such a tool is no
// letter. A word is matched as a substring (automat: automation, automatic; auto:
// autoreply, auto_forward).
const RULE_CLASS_WORDS = ['rule', 'filter', 'script', 'sieve', 'setting', 'vacation', 'forwarding', 'alias',
  'automat', 'flow', 'policy', 'auto', 'responder', 'config', 'hook', 'trigger', 'route', 'routing', 'account',
  'profile']
// A mail or calendar item noun: a draft verb with no such noun in its name (create_label,
// create_thing) is no letter either. A noun matches a WHOLE name segment word (after the
// camelCase / _ / - split), never a substring: "profile" is not "file", "gmailbox" is not "mail".
const MAIL_NOUNS = ['draft', 'drafts', 'message', 'messages', 'mail', 'mails', 'email', 'emails', 'reply', 'replies',
  'compose', 'forward', 'event', 'events', 'appointment', 'appointments', 'calendar', 'calendars', 'rsvp',
  'response', 'responses', 'answer', 'answers', 'file', 'files', 'doc', 'docs', 'document', 'documents']
// The plain-draft grammar (card ea9215f6, B5): the words from the first plain verb on are
// all letter vocabulary (a plain verb, a mail noun, a modifier, or a verb glued to a mail
// noun: createdraft, updateemail), and at least one STANDALONE segment word is a mail
// noun (a glued name anchors the verb only: updateemail alone stays strict). What stands BEFORE the
// verb (a namespace: work-, shared_inbox_, v2) is free. update_mail_preferences,
// update_email_options, create_mail_delegate are not plain: preferences, options, delegate
// are no letter words.
const PLAIN_VERBS = ['draft', 'create', 'update', 'save', 'compose', 'edit', 'new']
const PLAIN_MODIFIERS = ['to', 'for', 'with', 'from', 'a', 'an', 'the', 'my', 'html', 'text', 'plain',
  'gmail', 'outlook', 'ms365', 'm365', 'o365', 'office365', 'graph', 'exchange', 'imap', 'jmap', 'all', 'shared', 'mailbox', 'entry']
const gluedPlain = (w) => PLAIN_VERBS.some((v) => w.length > v.length && w.startsWith(v) && MAIL_NOUNS.includes(w.slice(v.length)))
const plainWord = (w) => PLAIN_VERBS.includes(w) || MAIL_NOUNS.includes(w) || PLAIN_MODIFIERS.includes(w) || gluedPlain(w)
// A plain draft is identified POSITIVELY: the NAME classifier calls it a draft, no segment
// has a rule-class word (the rule word wins: compose_rule, draft_filter), and every draft
// segment is a plain verb followed by letter vocabulary only. Its prose and file values are
// letter content (a body that says "please forward this to x@y" is a letter, the ledger
// checks the recipients); every other non-reader tool is read in strict mode. The lists are
// closed on purpose: the name comes from the installed MCP server, not from the attacker,
// so a miss only makes a tool strict (it never opens the exemption for an unknown name).
// Twin: _is_plain_draft in scripts/hooks/email_extract.py.
export function isPlainDraft(segments, classes) {
  if (!classes.includes('draft')) return false
  if (segments.some((s) => segmentWords(s).some((w) => RULE_CLASS_WORDS.some((r) => w.includes(r))))) return false
  let noun = false
  for (let k = 0; k < segments.length; k++) {
    if (classes[k] !== 'draft') continue
    const all = segmentWords(segments[k])
    const at = all.findIndex((w) => PLAIN_VERBS.includes(w) || gluedPlain(w))
    if (at < 0) return false
    const ws = all.slice(at)
    if (!ws.every(plainWord)) return false
    // Only a standalone mail-noun segment word counts as the noun: a glued name (updateemail,
    // savedraft) anchors the verb but is no noun, so it keeps the base (strict) behaviour.
    if (ws.some((w) => MAIL_NOUNS.includes(w))) noun = true
  }
  return noun
}

// Tool CLASSES for the exemptions (card ea9215f6). The class is picked from the tool NAME
// in this order, the first that fits wins: plain draft, label / folder tool, move / copy
// tool, message-operation tool, reply / settings tool, none. All lists are closed and
// whole-word (a rule-class word in any segment word, as a substring, keeps a tool out of
// the first four classes; a forward, redirect or fwd word keeps it out of the label, move
// and message-operation classes, while in the plain class `forward` stays a mail noun, so
// createForward is a plain draft), so a miss only makes a tool stricter. A version or one-letter prefix glued to a VERB (v2modify, 2move, xcreate) is cut
// off for the verb test only; the excluding words always count as substrings.
//   label / folder tool (create_label, update_folder, delete_label, modify_labels,
//     create_mailbox ...): names a container, not a letter or a rule; its NAME ("Forwarded",
//     "Forwarded Items") is not a forward. A mailbox counts only with create / rename /
//     delete: a mailbox object carries forwarding settings, so update_mailbox stays strict.
//   move / copy tool (move_message, copy_email ...), message-operation tool
//     (modify_labels, batch_modify, mark_read, trash, archive ...): act on mail that exists.
//   reply / settings tool (set_vacation, update_settings, update_mailbox_settings ...): the
//     auto-reply text and the signature are stored text. Any rule, filter, script, sieve,
//     flow, hook, trigger, route, policy, alias, automation, forward, redirect, fwd or
//     delegate word keeps a tool out.
// Twin: _is_label_folder_tool and the siblings in scripts/hooks/email_extract.py.
const NOT_EXEMPT_WORDS = [...RULE_CLASS_WORDS, 'forward', 'redirect', 'fwd', 'delegat', 'send']
const LABEL_FOLDER_NOUNS = ['label', 'labels', 'folder', 'folders', 'category', 'categories', 'tag', 'tags']
const LABEL_FOLDER_VERBS = ['create', 'update', 'rename', 'add', 'move', 'delete', 'remove', 'modify']
const MAILBOX_VERBS = ['create', 'rename', 'delete']
const MSG_NOUNS = ['message', 'messages', 'mail', 'mails', 'email', 'emails', 'thread', 'threads',
  'conversation', 'conversations', 'item', 'items']
const MSGOP_VERBS = ['modify', 'batch', 'mark', 'trash', 'untrash', 'archive', 'delete', 'remove', 'star', 'unstar',
  'flag', 'unflag', 'snooze', 'move', 'copy', 'label', 'unlabel', 'spam']
const REPLY_SETTINGS_SIGNS = ['vacation', 'autorepl', 'automaticrepl', 'outofoffice', 'responder', 'setting', 'signature', 'sendas']
const REPLY_NOT_WORDS = ['rule', 'filter', 'script', 'sieve', 'flow', 'hook', 'trigger', 'route', 'policy', 'alias',
  'automation', 'forward', 'redirect', 'fwd', 'delegat']
const toolWords = (segments) => segments.flatMap((s) => segmentWords(String(s)))
const VERB_PREFIX = /^(?:v[0-9]{1,2}|[0-9]{1,2}|x)(?=[a-z]{3,}$)/
const verbIn = (w, list) => list.includes(w) || list.includes(w.replace(VERB_PREFIX, ''))
const anyWordHas = (ws, list) => ws.some((w) => list.some((r) => w.includes(r)))
export function isLabelFolderTool(segments) {
  const ws = toolWords(segments)
  if (anyWordHas(ws, [...RULE_CLASS_WORDS, 'forward', 'redirect', 'fwd'])) return false
  if (ws.some((w) => LABEL_FOLDER_NOUNS.includes(w)) && ws.some((w) => verbIn(w, LABEL_FOLDER_VERBS))) return true
  return ws.some((w) => w === 'mailbox' || w === 'mailboxes') && ws.some((w) => verbIn(w, MAILBOX_VERBS))
}
export function isMoveCopyTool(segments) {
  const ws = toolWords(segments)
  return !anyWordHas(ws, NOT_EXEMPT_WORDS) && ws.some((w) => verbIn(w, ['move', 'copy'])) && ws.some((w) => MSG_NOUNS.includes(w))
}
export function isMessageOpTool(segments) {
  const ws = toolWords(segments)
  return !anyWordHas(ws, NOT_EXEMPT_WORDS) && ws.some((w) => verbIn(w, MSGOP_VERBS))
}
// a label tool that applies a label to a message (modify / add / remove / move) also takes a selector
const LABEL_APPLY_VERBS = ['modify', 'add', 'remove', 'move']
const labelApplies = (segments) => toolWords(segments).some((w) => verbIn(w, LABEL_APPLY_VERBS))
export function isReplySettingsTool(segments) {
  const ws = toolWords(segments)
  const joined = ws.join('')
  return !anyWordHas(ws, REPLY_NOT_WORDS) && REPLY_SETTINGS_SIGNS.some((r) => joined.includes(r))
}
const unionSets = (...sets) => new Set(sets.flatMap((s) => [...s]))
const EX_BY_CLASS = Object.freeze({
  plain: Object.freeze({ inert: new Set(['signature']), name: LABEL_VALUE_KEYS, file: FILE_NAME_KEYS }),
  label: Object.freeze({ inert: EMPTY, name: unionSets(LABEL_NAME_KEYS, LABEL_VALUE_KEYS, LABEL_RENAME_KEYS, LABEL_APPLY_KEYS), file: EMPTY }),
  'label-apply': Object.freeze({ inert: SELECTOR_KEYS, name: unionSets(LABEL_NAME_KEYS, LABEL_VALUE_KEYS, LABEL_APPLY_KEYS), file: EMPTY }),
  move: Object.freeze({ inert: SELECTOR_KEYS, name: unionSets(FOLDER_TARGET_KEYS, LABEL_VALUE_KEYS), file: EMPTY }),
  msgop: Object.freeze({ inert: SELECTOR_KEYS, name: LABEL_VALUE_KEYS, file: EMPTY }),
  reply: Object.freeze({ inert: REPLY_TEXT_KEYS, name: EMPTY, file: EMPTY }),
  none: NO_EXEMPT,
})
// 'plain' | 'label' | 'label-apply' | 'move' | 'msgop' | 'reply' | 'none'. `plain` is the isPlainDraft verdict.
export function exemptionClass(segments, plain) {
  if (plain) return 'plain'
  if (isLabelFolderTool(segments)) return labelApplies(segments) ? 'label-apply' : 'label'
  if (isMoveCopyTool(segments)) return 'move'
  if (isMessageOpTool(segments)) return 'msgop'
  if (isReplySettingsTool(segments)) return 'reply'
  return 'none'
}
export function toolExemptions(segments, plain) {
  return EX_BY_CLASS[exemptionClass(segments, plain)]
}

// A rule / filter write whose input forwards (hasForwardKey), or any non-reader call
// whose input forwards (nameIndependentForward): a standing rule that sends mail out.
// It is not a draft the ledger could vouch for: the gate denies it outright (kind
// mail-rule-forward; card 6151bb4d r2 B2, card 3d6e5181 N3). Needs the input: name
// only, there is nothing to classify. Pure, never throws.
// Twin: mail_rule_forward in scripts/hooks/email_extract.py.
export function mailRuleForward(toolName, toolInput = undefined) {
  if (toolInput === undefined) return false
  const name = typeof toolName === 'string' ? toolName : ''
  const parts = name.split('__')
  if (parts.length < 3 || parts[0].toLowerCase() !== 'mcp' || CHANNEL_PLUGIN_RE.test(name)) return false
  if (NON_MAIL_SERVER_RE.test(name.slice(5))) return false
  const segments = parts.slice(2)
  if (segments.some(segmentWritesRule) && hasForwardKey(toolInput)) return true
  return nameIndependentForward(segments, toolInput)
}

// 'send', 'draft' or null. Pure, never throws. Name only: create + rule / filter is
// a draft (fail-closed). With the tool INPUT as the second argument the input-aware
// layer lowers create_rule / create_filter to null when the input carries no
// forwarding (hasForwardKey), and classifies a rule / filter write that forwards as
// a send (mailRuleForward). A name the classifier does not know whose input holds a
// mail-writing API endpoint is a send too (mailEndpointCall), checked after the forward
// rule so its deny kind does not move.
export function mailToolAction(toolName, toolInput = undefined) {
  const name = typeof toolName === 'string' ? toolName : ''
  const parts = name.split('__')
  if (parts.length < 3 || parts[0].toLowerCase() !== 'mcp' || CHANNEL_PLUGIN_RE.test(name)) return null
  if (NON_MAIL_SERVER_RE.test(name.slice(5))) return null
  if (mailRuleForward(name, toolInput)) return 'send'
  if (mailEndpointCall(name, toolInput)) return 'send'
  const ruleOk = toolInput !== undefined && !hasForwardKey(toolInput)
  const found = new Set(parts.slice(2).map((p) => segmentAction(p, ruleOk)))
  if (found.has('send')) return 'send'
  if (found.has('draft')) return 'draft'
  return null
}

// Is this a calendar / invite-like tool (card e057e7bf, review round 2, Brainy decision 7160)? The verb
// classifier above calls only some calendar verbs a draft, and round 1 added a reader/writer split on top; a
// reader under a compound name (get_or_create_event, list_and_invite, find_meeting_times_and_book ...) slipped
// through that split. There is NO verb exemption any more: the tool is calendar-like when the SERVER name holds
// `calendar`, or the TOOL name holds calendar, event, invite, meeting, attendee, guest or appointment (the words
// the sub-agent matcher routes on, as substrings of the lower-cased tool part), and gateDecision then treats it as
// a draft-class call whatever its verb: the flat fields, the attendee / forward keys and, at any depth under any
// parent, the to / cc / bcc / recipients keys (extendedRecipientValues with calendarLike) are measured. A reader
// with no recipient-like key passes as before; one that carries an unknown address in such a key is denied (the
// price is an over-block, never a pass). A non-ASCII character in a name stands for any ONE letter of those
// words, so a look-alike letter cannot hide a noun (ev<Cyrillic e>nt). The channel plugins and the non-mail
// servers stay out, as in mailToolAction. Pure, never throws. Twin: calendar_like_tool in
// scripts/hooks/email_extract.py.
const CALENDAR_TOOL_NOUNS = ['calendar', 'event', 'invite', 'meeting', 'attendee', 'guest', 'appointment']
const NON_ASCII_CLASS = '[^\\x00-\\x7f]'
const calendarNounPattern = (word) => [...word].map((c) => `(?:${c}|${NON_ASCII_CLASS})`).join('')
const CALENDAR_SERVER_RE = new RegExp(calendarNounPattern('calendar'), 'u')
const CALENDAR_TOOL_RE = new RegExp(CALENDAR_TOOL_NOUNS.map(calendarNounPattern).join('|'), 'u')
export function calendarLikeTool(toolName) {
  const name = typeof toolName === 'string' ? toolName : ''
  const parts = name.split('__')
  if (parts.length < 3 || parts[0].toLowerCase() !== 'mcp' || CHANNEL_PLUGIN_RE.test(name)) return false
  if (NON_MAIL_SERVER_RE.test(name.slice(5))) return false
  const tool = parts.slice(2).join('__').toLowerCase()
  return CALENDAR_SERVER_RE.test(parts[1].toLowerCase()) || CALENDAR_TOOL_RE.test(tool)
}

// RECOVERYPATH920: the recovery command in the deny message used to be the
// relative `node scripts/recipient-ledger.mjs`. Sub-agents run with cwd
// agents/<name>/, which has NO scripts/ directory, so from a gated agent the
// command died with "Cannot find module .../agents/<name>/scripts/
// recipient-ledger.mjs" -- the one path the gate offers was unreachable from
// the only place it is ever read. Resolve it from this file's own location:
// the gate script and the ledger CLI ship in the same directory, so this is
// correct from any cwd.
const LEDGER_CLI = join(dirname(fileURLToPath(import.meta.url)), 'recipient-ledger.mjs')

// Tool-input fields that carry recipient addresses across the mail tools we
// have. A reply that only names a messageId has none of these -- it is
// addressed by the thread, not by us, so there is nothing to invent.
const RECIPIENT_FIELDS = ['to', 'cc', 'bcc', 'recipients', 'recipient', 'recipient_email']

// Every address in this call that the ledger does not know. Pure: the lookup is
// injected so tests never touch the real ledger file.
export function unverifiedRecipients(toolInput, isVerified) {
  const out = []
  for (const field of RECIPIENT_FIELDS) {
    const value = toolInput?.[field]
    if (value === undefined || value === null || value === '') continue
    for (const addr of parseAddresses(value).addresses) {
      if (!isVerified(addr) && !out.includes(addr)) out.push(addr)
    }
  }
  return out
}

// Every recipient piece of this call that is not exactly ONE address
// (recipient-ledger.mjs parseAddresses): two addresses in one array item, an
// address in the display name, two <...> pairs, an object value. The ledger
// cannot vouch for what it cannot read as one address, and the mail tool may
// still deliver to it, so the gate denies on any such piece.
export function unparseableRecipients(toolInput) {
  const out = []
  for (const field of RECIPIENT_FIELDS) {
    const value = toolInput?.[field]
    if (value === undefined || value === null || value === '') continue
    for (const piece of parseAddresses(value).unparseable) {
      if (!out.includes(piece)) out.push(piece)
    }
  }
  return out
}

// card e057e7bf: the attendee and forward / redirect recipients of a draft-class call
// (extendedRecipientValues), measured after the flat fields in every draft branch: a walk past its limits
// or a value that is not an address denies as unparseable (fail-closed), an address with no ledger source
// as unverified. null when they all pass. The unparseable pieces shown are capped (a list of thousands
// of numbers is one deny, not a thousand-piece message); every unverified address is named, each needs
// its own ledger entry.
const EXTENDED_OVER_LIMIT = 'a resztvevo / tovabbito mezok tul melyek, tul sokak vagy tul hosszuak (bejarasi korlat)'
const EXTENDED_UNPARSEABLE_SHOWN = 20
function extendedRecipientDecision(toolInput, verify, calendarLike = false, draftLike = false) {
  const ext = extendedRecipientValues(toolInput, calendarLike, draftLike)
  if (ext.overLimit) return { deny: true, kind: 'unparseable-recipient', addresses: [EXTENDED_OVER_LIMIT] }
  if (ext.unparseable.length) {
    const pieces = [...new Set(ext.unparseable)]
    const shown = pieces.slice(0, EXTENDED_UNPARSEABLE_SHOWN)
    if (pieces.length > shown.length) shown.push(`... (+${pieces.length - shown.length})`)
    return { deny: true, kind: 'unparseable-recipient', addresses: shown }
  }
  // HOOKDEPLOAD1008: no attendee / forward address, no ledger. unverifiedRecipients reads an empty list
  // through parseAddresses too, which throws when the ledger module did not load, so a call that carries
  // no recipient at all (a manage_email reply by messageId, a draft without an address) would fail closed
  // at the entrypoint instead of being decided as before.
  if (!ext.addresses.length) return null
  const bad = unverifiedRecipients({ to: ext.addresses }, verify)
  if (bad.length) return { deny: true, kind: 'unverified-recipient', addresses: bad }
  return null
}

// Default lookup for the live hook: read the ledger once per invocation. A
// missing or corrupt ledger means nothing is verified, so the gate blocks --
// an evidence store that cannot be read must never open the gate silently.
function ledgerLookup() {
  const ledger = loadLedger()
  return (addr) => isVerifiedIn(ledger, addr)
}

// Pure decision: does this tool call send (or attempt to send) email?
// Returns { deny, kind? }. `kind` selects the deny wording at the hook
// entrypoint: 'draft-required' is the manage_email case (drafting is fine,
// only the actual send is refused), 'send_email' is the direct MCP send tool
// (the only path the thread-reply capability below can narrow),
// 'unverified-recipient' is a draft/manage_email address with no recorded
// source, and everything else is the sub-agent governance block.
export function gateDecision(toolName, toolInput, isVerified = null, cwd = process.cwd()) {
  const name = String(toolName ?? '')
  // A rule / filter write that forwards (card 6151bb4d r2 B2): a standing rule that
  // sends mail out is denied outright, before any name branch, whatever the ledger
  // says about an address in it (mailRuleForward).
  if (mailRuleForward(name, toolInput)) return { deny: true, kind: 'mail-rule-forward' }
  // Card 4407c5bb (N2): header injection / raw MIME in a send or draft call, before every name branch, so no branch
  // below (the thread-reply narrowing of a send_email, a draft: true manage_email, a ledger-clean draft) can pass it.
  const headerReason = headerInjectionReason(name, toolInput)
  if (headerReason) return { deny: true, kind: 'header-injection', reason: headerReason }
  // A calendar-like tool (calendarLikeTool): whatever its verb, the attendee / forward keys and the to / cc / bcc /
  // recipients keys at any depth are measured (card e057e7bf review round 2; no reader exemption).
  const calendarLike = calendarLikeTool(name)
  // Lazy: only build the ledger lookup when a call actually carries addresses,
  // so a read-shaped tool call never pays a file read.
  const verify = isVerified ?? (() => {
    let cached = null
    return (addr) => (cached ??= ledgerLookup())(addr)
  })()
  // Any MCP send_email tool, name-agnostic (gmail or a differently-named
  // server in a customer install -> the matcher + this both key on send_email).
  // Deliberately NOT ledger-checked. This branch is either an unconditional
  // deny, or -- with --allow-thread-reply -- a narrowing that only passes
  // recipients read back from the live thread the reply belongs to. A
  // participant of a thread we can read IS a sourced address in the same sense
  // the ledger means it (the From header of a mail they sent us), so gating it
  // against the file would refuse a legitimately sourced reply. The ledger
  // guards the paths where an address can be typed from memory: drafting and
  // manage_email.
  const mailKind = classifyMailTool(name)
  // CONNMAILGATE1224: before every narrowing below, none of which reads a raw field. A raw field with a body was
  // refused above as a header injection; this one takes the empty and the null value too.
  if (hasRawLetter(mailKind, toolInput)) return { deny: true, kind: 'raw-letter' }
  if (mailKind === 'send_email') return { deny: true, kind: 'send_email' }
  // The claude.ai Gmail connector (mcp__claude_ai_Gmail__*) has no send_email:
  // its sends are send_message / reply / forward. Drafts stay allowed and the
  // reads are not sends, only the three send-shaped tools are denied
  // (GMAILCONNECTOR914 -- before this line a sub-agent could send through the
  // connector with no gate at all).
  // Kind is NOT 'send_email' on purpose: the thread-reply narrowing at the
  // entrypoint reads send_email-shaped fields (threadId/to), which a connector
  // reply does not carry, so the connector stays fully gated for every agent.
  // reply_all is a send on a server of any name, and a tool prefix does not
  // hide any of the four (classifyMailTool).
  if (mailKind === 'connector_send') return { deny: true, kind: 'connector-send' }
  // send_draft sends an existing draft by draftId: a send like any other, and
  // one whose recipients this gate cannot even see. Sub-agents may not send,
  // so it gets the governance deny, with no narrowing.
  if (mailKind === 'send_draft') return { deny: true, kind: 'send-draft' }
  // Draft-creating MCP tools. Drafting is allowed (that is the whole point of
  // the draft-required rule), but the ADDRESS in a draft still has to be
  // verified: the owner presses send on what we typed, so an invented address
  // reaches the outside world through a draft just as surely as through a send.
  if (mailKind === 'draft') {
    // MS365MAIL1024, round 2: the Graph read is decided by the tool NAME, not
    // by the payload's shape -- a non-Graph tool with an object body keeps the
    // flat checks below, and a Graph draft carries its recipients as
    // toRecipients/ccRecipients/bccRecipients items, read the same strict way;
    // an unreadable recipient list fails closed. A Graph-named draft with no
    // Graph material at all (flat to/cc/bcc only) keeps the flat checks too:
    // that is the pinned draft contract, and it errs toward the flat read,
    // which checks every field it can see.
    if (isMs365Tool(name) && ms365HasGraphFields(toolInput)) {
      const r = ms365Recipients(toolInput)
      if (r.reason) return { deny: true, kind: 'unparseable-recipient', addresses: [r.reason] }
      const all = [...r.to, ...r.cc, ...r.bcc]
      const unparseable = unparseableRecipients({ to: all })
      if (unparseable.length) return { deny: true, kind: 'unparseable-recipient', addresses: unparseable }
      const bad = unverifiedRecipients({ to: all }, verify)
      if (bad.length) return { deny: true, kind: 'unverified-recipient', addresses: bad }
      return extendedRecipientDecision(toolInput, verify, calendarLike, true) ?? { deny: false }
    }
    const unparseable = unparseableRecipients(toolInput)
    if (unparseable.length) return { deny: true, kind: 'unparseable-recipient', addresses: unparseable }
    const bad = unverifiedRecipients(toolInput, verify)
    if (bad.length) return { deny: true, kind: 'unverified-recipient', addresses: bad }
    return extendedRecipientDecision(toolInput, verify, calendarLike, true) ?? { deny: false }
  }
  // @aaronsb/google-workspace-mcp multiplexes read, draft and send behind one
  // manage_email tool, so the tool NAME cannot decide this one -- the operation
  // plus the draft flag can. This is what replaces the server's own
  // draft-only-email safety policy, which blocks drafting too: that policy keys
  // on ctx.operation alone and never looks at draft:true, so with it enabled the
  // mailbox is effectively read-only (verified live, 2026-08-10).
  if (mailKind === 'manage_email') {
    // A missing or non-string operation is closed (card d8d3441e): it goes down
    // the address check + draft rule like an outbound one.
    // Card 6164c9cf: `action` can only ADD closure, never re-open a closed
    // operation (same rule as the copy gate); a non-string action adds nothing.
    const actionOutbound = typeof toolInput?.action === 'string' && manageEmailOpOutbound(toolInput.action)
    if (!manageEmailOpClosed(toolInput?.operation) && !actionOutbound) return { deny: false }
    // The address check runs before the draft rule, so it applies to the send
    // AND to the draft the deny message would send us back to write.
    const unparseable = unparseableRecipients(toolInput)
    if (unparseable.length) return { deny: true, kind: 'unparseable-recipient', addresses: unparseable }
    const bad = unverifiedRecipients(toolInput, verify)
    if (bad.length) return { deny: true, kind: 'unverified-recipient', addresses: bad }
    const ext = extendedRecipientDecision(toolInput, verify, calendarLike, true)
    if (ext) return ext
    // Fail safe: only an explicit draft request passes. A missing/ambiguous
    // flag is treated as a real send, even though the server would itself
    // force a draft when attachments are present.
    const draft = toolInput?.draft
    if (draft === true || draft === 'true') return { deny: false }
    return { deny: true, kind: 'draft-required' }
  }
  if (name === 'Bash') {
    const cmd = String(toolInput?.command ?? '')
    hiddenGlobHeadSeen = false
    if (isSendInvocation(cmd)) {
      if (wrapperDepthHit(cmd)) return { deny: true, kind: 'wrapper-depth' }
      return hiddenGlobHeadSeen ? { deny: true, kind: 'glob-head' } : { deny: true }
    }
    if (scriptRunSends(cmd, cwd)) return { deny: true, kind: 'script-send' }
  }
  // graph-forward N1b: a mail tool none of the names above lists, by its
  // action. A send is the governance block, unconditionally (never the
  // thread-reply narrowing, which reads send_email-shaped fields); a draft is
  // allowed to a sourced address only, exactly like DRAFT_TOOL_RE above.
  // A calendar-like tool under any verb the classifier does not list (modify_event, get_or_create_event, list_events
  // ...) is a draft-class call too: its attendees and recipients are measured (calendarLikeTool, card e057e7bf
  // review round 2: no reader exemption).
  // Card cd5dfa13 (R2): the value-shape reading (draftLike) is on iff the classifier itself calls the call a draft, whatever
  // the name (draft_invite, compose_meeting_mail); the pure calendar fallback (the `?? 'draft'` path) keeps the key-based
  // reading only.
  const classified = mailToolAction(name, toolInput)
  const action = classified ?? (calendarLike ? 'draft' : null)
  if (action === 'send') return { deny: true, kind: 'mail-tool-send' }
  if (action === 'draft') {
    // AC9 (card e057e7bf): the flat fields are read the strict way here too, an object or two
    // addresses in one piece deny before the ledger lookup, as in the draft branch above.
    const unparseable = unparseableRecipients(toolInput)
    if (unparseable.length) return { deny: true, kind: 'unparseable-recipient', addresses: unparseable }
    const bad = unverifiedRecipients(toolInput, verify)
    if (bad.length) return { deny: true, kind: 'unverified-recipient', addresses: bad }
    const ext = extendedRecipientDecision(toolInput, verify, calendarLike, classified === 'draft')
    if (ext) return ext
  }
  return { deny: false }
}

// Deny wording for the manage_email case. Unlike the sub-agent governance
// block this is not about who the agent is: drafting stays open, so the fix is
// to re-issue the same call with draft: true and hand the draft to the owner.
export function buildDraftOnlyMsg(ownerName) {
  return (
    'Kimeno email kuldese tiltott (draft-kapu). ' +
    'Ird meg ugyanezt draft: true kapcsoloval, es jelezd a tulajdonosnak ' +
    `(${ownerName}), hogy a Gmail piszkozatok kozott varja a jovahagyasat. ` +
    'Csak VERIFIKALT cimre. A kuldes gombot ember nyomja meg.'
  )
}

// Deny wording for an address the ledger does not know. This is the one deny
// the agent can clear on its own -- by going and finding where the address
// actually comes from. It names the exact command, so the cheap path is the
// correct path and not "write it anyway".
export function buildUnverifiedRecipientMsg(addresses) {
  const list = addresses.join(', ')
  const first = addresses[0] ?? 'cim@pelda.hu'
  return (
    `Nem igazolt cimzett: ${list}. ` +
    'Ez a kapu azert van, mert egy kitalalt cimre meno level neman elveszik ' +
    '(support@connectors.hu, 2026-08-14, 550 User doesn\'t exist). ' +
    'Ne talalgass es ne a support@/info@ szokast hasznald: keresd meg a cimet ' +
    'egy valodi forrasban -- a toluk kapott level From fejleceben ' +
    '(manage_email search: from:<domain> in:anywhere), az elo oldalukon, ' +
    'a Woo rendelesben vagy a Notion lapon. Aztan vedd fel a ledgerbe:\n' +
    `  node ${LEDGER_CLI} add ${first} --source <forras> --note "<honnan>"\n` +
    `  --source: ${SOURCE_HELP}\n` +
    'Ha nem talalsz forrast, a cim NINCS meg: mondd meg a gazdanak, ne kuldj levelet.'
  )
}

// Deny wording for a rule / filter that forwards or redirects mail. No ledger entry
// helps: the rule would send every matching mail out for good, unseen.
export function buildRuleForwardMsg() {
  return (
    'Tovabbito szabaly / szuro tiltott (mail-rule-forward): a szabaly a beerkezo leveleket ' +
    'tartosan kifele kuldene. Hozz letre szabalyt tovabbitas / atiranyitas nelkul ' +
    '(csak cimke, mappa, olvasottnak jeloles), a tovabbitast a gazda allitja be.'
  )
}

// Deny wording for header injection / raw MIME (card 4407c5bb). No ledger entry helps: the fix is clean fields.
export function buildHeaderInjectionMsg(reason) {
  return (
    'Level-fejlec injekcio / nyers MIME gyanu miatt tiltott (header-injection): ' + String(reason ?? '') + '. ' +
    'Fejlec-mezoben (targy, in_reply_to, references, nev, reply_to) nem lehet sortores vagy kodolt szo ' +
    '(egy sorba, szokozzel elvalasztva); egyedi headers-mezo es nyers MIME (raw, mime, rfc822, eml) nem megengedett.'
  )
}

// Deny wording for a recipient piece that is not exactly one address. The fix
// is on the caller's side: one clean address per item.
export function buildUnparseableRecipientMsg(pieces) {
  return (
    `Nem ertelmezheto cimzett: ${pieces.join(' | ')}. ` +
    'A cimzett-mezo minden eleme (vesszovel vagy pontosvesszovel elvalasztva) ' +
    'pontosan EGY cim legyen: "cim@pelda.hu" vagy "Nev <cim@pelda.hu>". ' +
    'Ket cim egy elemben, cim a megjelenitett nevben vagy tobb <...> ' +
    'nem ellenorizheto a cimzett-ledgerrel, ezert a kapu tilt (fail-closed). ' +
    'Ird at a mezot tiszta cimekre, aztan kuldd ujra.'
  )
}

// Wording for a call that needs the ledger while the ledger MODULE does not
// load (HOOKDEPLOAD1008). It goes to stderr with exit 2, not as the JSON deny:
// no rewrite of the call helps, the module has to be repaired, and that is the
// main agent's job -- this gate does not run in its session.
export function buildLedgerUnavailableMsg(err) {
  return (
    'EMAIL-KAPU: TILTVA. A kapu fuggosege (scripts/recipient-ledger.mjs) nem toltheto be ' +
    `(${err?.message ?? err}) -- fail-closed: a cimzett nem ellenorizheto, ezert a hivas nem mehet at. ` +
    'A modult a fo ugynok javitja (ez a kapu az o munkameneteben nem fut): jelezd neki.\n'
  )
}

// Pure builder for the deny message, so the brand/owner substitution is
// provable without spawning the hook. With the stock defaults (botName
// 'Marveen', ownerName 'Szabolcs') the wording is byte-identical to before.
export function buildGateMsg(botName, ownerName) {
  return (
    'Email-kuldes sub-agentkent tiltott (governance hard-gate). ' +
    `Kuldd a tervezett emailt (CIMZETT + TARGY + TELJES SZOVEG) ${botName}nek inter-agent uzenetben ` +
    `jovahagyasra; a kimeno emailt ${botName} kuldi. Csak VERIFIKALT cimre (soha nem nevbol talalt cim). ` +
    `Soha ne irj ala ${ownerName} nevevel, es soha ne kerj penzt senki neveben.`
  )
}

// Resolve the brand + owner display names for the deny message. The hook runs
// standalone (no config.ts), so read the install's .env directly, keyed off
// this file's own location (<root>/scripts/email-send-gate.mjs -> <root>/.env).
// Any failure falls back to the stock defaults, so the gate never breaks and a
// bare install keeps the original wording.
export function readBrandEnv(readFile = (p) => readFileSync(p, 'utf-8')) {
  const fallback = { botName: 'Marveen', ownerName: 'Szabolcs' }
  try {
    const envPath = join(dirname(fileURLToPath(import.meta.url)), '..', '.env')
    const raw = readFile(envPath)
    const pick = (key) => {
      const m = raw.match(new RegExp(`^\\s*${key}\\s*=\\s*(.*)$`, 'm'))
      if (!m) return ''
      return m[1].trim().replace(/^["']|["']$/g, '').trim()
    }
    return {
      botName: pick('BOT_NAME') || fallback.botName,
      ownerName: pick('OWNER_NAME') || fallback.ownerName,
    }
  } catch {
    return fallback
  }
}

// --- thread-scoped reply (BONIMAIL910) --------------------------------------
// Owner decision 2026-09-10: ONE named agent may send outbound email, but ONLY
// into an EXISTING Gmail thread and ONLY to addresses that already appear in
// that thread's headers. The capability is granted per agent in code
// (agent-scaffold.ts appends --allow-thread-reply to this hook's command when
// the agent's capability list contains EMAIL_THREAD_REPLY_CAPABILITY); every
// other agent keeps the unconditional deny above.
//
// Why THREAD-MEMBERSHIP and not a topic rule: the 2026-06-25 incident that
// created this gate was a sub-agent mailing a FABRICATED address in the
// owner's name. Membership in an existing thread is checkable in code; "is
// this financial" is not. The narrowing closes exactly the failure shape that
// created the rule: a new address can never be introduced.
//
// Every branch below fails CLOSED: missing threadId, unparseable recipient,
// empty participant list, credential/fetch/HTTP error, timeout -> deny.

// One address token. Deliberately simple: it must match what appears both in
// the tool input and in Gmail's From/To/Cc header values.
const ADDR_TOKEN = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi

// Parse one recipient entry ("addr" or "Name <addr>") to a bare lowercase
// address. Returns '' when the entry is not a single clean address -- the
// caller treats that as deny (an unparseable recipient must never slip past
// the membership check).
export function extractAddress(raw) {
  const s = String(raw ?? '').trim()
  // More than one '@' is ONE clean address only when the display name IS the
  // bracketed address ("jane@example.com" <jane@example.com>, a common client
  // form). "invented@example.org <known@example.com>" would otherwise pass the
  // trailing-bracket test as known@example.com, with a second address in the
  // display name the membership check never looked at.
  if ((s.match(/@/g) ?? []).length > 1) {
    const m = s.match(/^([^<>]*)<([^<>]+)>$/)
    if (!m) return ''
    const display = m[1].trim().replace(/^"(.*)"$/, '$1').trim()
    if (display.toLowerCase() !== m[2].trim().toLowerCase()) return ''
  }

  const angle = s.match(/<([^<>]+)>$/)
  const cand = (angle ? angle[1] : s).trim()
  return /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/i.test(cand) ? cand.toLowerCase() : ''
}

// Validate the send_email tool input as a thread-reply request. Pure.
// Returns { ok: true, threadId, recipients } or { ok: false, reason }.
export function threadReplyRequest(toolInput) {
  const threadId = toolInput?.threadId
  if (typeof threadId !== 'string' || !threadId.trim()) {
    return { ok: false, reason: 'threadId hianyzik (uj szal nyitasa tiltott)' }
  }
  const raw = [toolInput?.to, toolInput?.cc, toolInput?.bcc]
    .flatMap((v) => (Array.isArray(v) ? v : v == null ? [] : [v]))
  if (!raw.length) return { ok: false, reason: 'nincs cimzett' }
  const recipients = []
  for (const r of raw) {
    const addr = extractAddress(r)
    if (!addr) return { ok: false, reason: `ertelmezhetetlen cimzett: ${String(r)}` }
    recipients.push(addr)
  }
  return { ok: true, threadId: threadId.trim(), recipients }
}

// The membership decision itself. Pure. Empty participant list denies: a
// thread we could not read participants from authorizes nothing.
export function threadMembershipDecision(recipients, participants) {
  const set = new Set((participants ?? []).map((p) => String(p).toLowerCase()).filter(Boolean))
  if (!set.size) return { allow: false, reason: 'a szal resztvevo-listaja ures (fail-closed)' }
  for (const r of recipients) {
    if (!set.has(r)) return { allow: false, reason: `cimzett nincs a szalban: ${r}` }
  }
  return { allow: true }
}

// Collect every address that appears in the thread's From/To/Cc/Reply-To
// headers. Pure over the Gmail API thread payload (format=metadata).
export function extractParticipants(threadData) {
  const out = new Set()
  for (const msg of threadData?.messages ?? []) {
    for (const h of msg?.payload?.headers ?? []) {
      const n = String(h?.name ?? '').toLowerCase()
      if (n === 'from' || n === 'to' || n === 'cc' || n === 'reply-to') {
        for (const m of String(h?.value ?? '').matchAll(ADDR_TOKEN)) out.add(m[0].toLowerCase())
      }
    }
  }
  return [...out]
}

// Fetch the thread's participant addresses with the same credentials the Gmail
// MCP server uses (same mailbox the send would go through, so the gate and the
// send see the same thread). Path resolution mirrors the MCP server's own:
// GMAIL_CREDENTIALS_PATH / GMAIL_OAUTH_PATH env overrides, else ~/.gmail-mcp.
// Throws on ANY failure; per-request timeouts keep the whole check well under
// the hook's 10s budget (a hook timeout would be a NON-blocking error, i.e.
// fail-open -- the script must always decide first).
export async function fetchThreadParticipants(threadId, opts = {}) {
  const fetchImpl = opts.fetchImpl ?? fetch
  const readFile = opts.readFile ?? ((p) => readFileSync(p, 'utf-8'))
  const now = opts.now ?? (() => Date.now())
  const home = process.env.HOME || homedir()
  const credPath = process.env.GMAIL_CREDENTIALS_PATH || join(home, '.gmail-mcp', 'credentials.json')
  const keysPath = process.env.GMAIL_OAUTH_PATH || join(home, '.gmail-mcp', 'gcp-oauth.keys.json')
  // The MCP writes { tokens: {...}, scopes } and reads `tokens || file`; older files are flat.
  const stored = JSON.parse(readFile(credPath))
  const creds = stored?.tokens ?? stored
  let accessToken = creds.access_token
  const fresh = typeof creds.expiry_date === 'number' && creds.expiry_date > now() + 60_000
  if (!fresh) {
    const keys = JSON.parse(readFile(keysPath))
    const k = keys.installed ?? keys.web
    if (!k?.client_id || !k?.client_secret || !creds.refresh_token) {
      throw new Error('gmail credentials incomplete')
    }
    const res = await fetchImpl(k.token_uri || 'https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: k.client_id,
        client_secret: k.client_secret,
        refresh_token: creds.refresh_token,
        grant_type: 'refresh_token',
      }).toString(),
      signal: AbortSignal.timeout(3500),
    })
    if (!res.ok) throw new Error(`token refresh failed: ${res.status}`)
    accessToken = (await res.json())?.access_token
  }
  if (!accessToken) throw new Error('no gmail access token')
  const url = 'https://gmail.googleapis.com/gmail/v1/users/me/threads/'
    + encodeURIComponent(threadId)
    + '?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Reply-To'
  const res = await fetchImpl(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(3500),
  })
  if (!res.ok) throw new Error(`thread fetch failed: ${res.status}`)
  return extractParticipants(await res.json())
}

// Deny wording for the thread-reply case: the agent HAS a send right, the
// specific call fell outside it. Says what the right covers and the way out.
export function buildThreadDenyMsg(botName, detail) {
  return (
    'Kimeno email ezzel a jogosultsaggal CSAK meglevo szalba mehet, es csak a ' +
    `szalban mar szereplo cimzettnek (szal-kapu). Elutasitva: ${detail}. ` +
    `Uj cimzetthez vagy uj szalhoz kuldd a tervezett emailt ${botName}nek ` +
    'inter-agent uzenetben jovahagyasra.'
  )
}

function allow() { process.exit(0) }

// GATEDEADLINE1222: the decision runs in a worker thread against a deadline, as in the self-pace, db-write and download gates: a
// decision that throws, never answers or outlives the deadline is a DENY, said by the main thread, which stays responsive.
// EMAIL_SEND_GATE_DEADLINE_MS can only lower it. The thread check that may follow asks the network: the whole run ends within
// RUN_DEADLINE_MS, inside the hook's own limit.
const DECISION_DEADLINE_MS = Math.min(5000, Math.max(100, Number(process.env.EMAIL_SEND_GATE_DEADLINE_MS) || 5000))
const RUN_DEADLINE_MS = DECISION_DEADLINE_MS + 3000

function decideInWorker(toolName, toolInput, cwd) {
  return new Promise((done, fail) => {
    const w = new Worker(new URL(import.meta.url), { workerData: { emailSendGateWorker: true, toolName, toolInput, cwd } })
    const timer = setTimeout(() => {
      w.terminate()
      fail(new Error(`decision exceeded ${DECISION_DEADLINE_MS} ms`))
    }, DECISION_DEADLINE_MS)
    w.once('message', (m) => {
      clearTimeout(timer)
      w.terminate()
      if (typeof m?.decision?.deny === 'boolean') done(m.decision)
      else fail(new Error(m?.error ?? 'malformed verdict from the decision worker'))
    })
    w.once('error', (e) => { clearTimeout(timer); fail(e) })
    w.once('exit', (code) => { clearTimeout(timer); fail(new Error(`decision worker exited ${code} without a verdict`)) })
  })
}

function failClosed(err) {
  process.stderr.write(`Email-kapu: a hivas nem vizsgalhato (${String(err?.message ?? err).split('\n')[0].slice(0, 200)}), ezert TILTVA. `
    + 'Ha a parancs hosszu, bontsd kisebbre; a hosszu szoveget elobb ird fajlba a Write eszkozzel.\n')
  process.exit(2)
}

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

// Run as the hook entrypoint only when invoked directly (not when imported by a
// test). Reads the PreToolUse payload from stdin and emits a deny decision for
// email-send tool calls. realpath both sides so a symlinked install path (the
// hook command is an absolute path that may traverse a symlink, e.g. /tmp ->
// /private/tmp on macOS, or a symlinked /home on Linux) still matches -- a raw
// url-vs-argv compare would silently no-op the gate (a security bypass).
function isInvokedDirectly() {
  try {
    const self = realpathSync(fileURLToPath(import.meta.url))
    const entry = process.argv[1] ? realpathSync(process.argv[1]) : ''
    return self === entry
  } catch {
    return false
  }
}
// GATEDEADLINE1222: the worker sees the same argv, so the entry point is the main thread's alone.
if (!isMainThread && workerData?.emailSendGateWorker) {
  try {
    parentPort.postMessage({ decision: gateDecision(workerData.toolName, workerData.toolInput, null, workerData.cwd) })
  } catch (err) {
    parentPort.postMessage({ error: String(err?.message ?? err) })
  }
} else if (isMainThread && isInvokedDirectly()) {
  process.on('uncaughtException', failClosed)
  process.on('unhandledRejection', failClosed)
  // HOOKVERDICT1202: the main branch ran. The launcher lets an exit 0 through only with this mark. Loaded here, not
  // statically: a missing helper leaves no mark (the launcher then denies), it never breaks the gate itself.
  try { (await import('./hooks/gate-verdict.mjs')).markGateEntered() } catch { /* no helper, no mark */ }
  let payload
  try {
    payload = JSON.parse(readFileSync(0, 'utf-8'))
  } catch {
    allow() // malformed/empty input must never break the agent's tool calls
  }
  let decision
  try {
    decision = await decideInWorker(payload?.tool_name, payload?.tool_input, payload?.cwd || process.cwd())
  } catch (err) {
    // HOOKDEPLOAD1008: the call needed the ledger, and the ledger module did
    // not load. Anything else that fails here is a deny too (GATEDEADLINE1222).
    if (!LEDGER_LOAD_ERROR) failClosed(err)
    process.stderr.write(buildLedgerUnavailableMsg(LEDGER_LOAD_ERROR))
    process.exit(2)
  }
  const { deny: shouldDeny, kind, addresses } = decision
  if (shouldDeny) {
    const { botName, ownerName } = readBrandEnv()
    // An address with no recorded source loses before every other branch,
    // including the thread-reply narrowing below: a verified thread cannot
    // vouch for an unsourced recipient.
    if (kind === 'unparseable-recipient') deny(buildUnparseableRecipientMsg(addresses ?? []))
    if (kind === 'unverified-recipient') deny(buildUnverifiedRecipientMsg(addresses ?? []))
    if (kind === 'raw-letter') deny(buildRawLetterMsg())
    if (kind === 'draft-required') deny(buildDraftOnlyMsg(ownerName))
    if (kind === 'wrapper-depth') deny(buildWrapperDepthMsg())
    if (kind === 'glob-head') deny(buildGlobHeadMsg(botName, ownerName))
    if (kind === 'mail-rule-forward') deny(buildRuleForwardMsg())
    // a raw field on a letter-writing call is named as one (CONNMAILGATE1224), whichever check refused it first
    if (kind === 'header-injection') {
      deny(hasRawLetter(classifyMailTool(payload?.tool_name), payload?.tool_input) ? buildRawLetterMsg() : buildHeaderInjectionMsg(decision.reason))
    }
    if (kind === 'script-send') deny(buildScriptSendMsg(botName, ownerName))
    // Thread-scoped narrowing: only when the scaffold wired this agent's hook
    // command with the flag (capability-driven, regenerated on every spawn),
    // and only for the direct send_email tool. Bash send routes and
    // manage_email stay fully gated even for the capable agent.
    if (kind === 'send_email' && process.argv.includes('--allow-thread-reply')) {
      const req = threadReplyRequest(payload?.tool_input)
      if (!req.ok) deny(buildThreadDenyMsg(botName, req.reason))
      let verdict
      try {
        const participants = await Promise.race([
          fetchThreadParticipants(req.threadId),
          new Promise((_, late) => { setTimeout(() => late(new Error('late')), RUN_DEADLINE_MS - performance.now()) }),
        ])
        verdict = threadMembershipDecision(req.recipients, participants)
      } catch {
        verdict = { allow: false, reason: 'a szal resztvevoi nem olvashatok (fail-closed)' }
      }
      if (verdict.allow) allow()
      deny(buildThreadDenyMsg(botName, verdict.reason))
    }
    deny(buildGateMsg(botName, ownerName))
  }
  allow()
}
