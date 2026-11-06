// Card 0bb35172, node N0: the corpus for the shell-context work of the self-pace gate and the kanban write gate
// (findings 3660cf43 B3 and B4). Strings only: nothing in this file is executed, and nothing that imports it
// spawns a process. The gates are only ever handed these strings (gateDecision / the exported strippers).
//
// Notation: BS = one backslash, NL = LF, Q = one single quote. The three are built with fromCharCode so that no
// escape sequence has to survive a file write.
//
// Row shape:
//   id       stable id (the ids of the reviewer probes are kept: H1-H4, D1, D2, t1-t3, K1, K6, k1-k4)
//   command  the text handed to the gate
//   expect   the verdict the card requires ('DENY' | 'ALLOW')
//   source   where the shape comes from (reviewer probe file of card 3e13973c / 3660cf43, or the measurement)
//   note     (optional) why the row is special
//
// The dangerous words are written in pieces (C, A, T, S) so that a text search of the test sources does not
// confuse a corpus row with a command.
// Rows H1-H4, D1, D2, t1-t3, K1, K6, k1-k4 are taken verbatim from the reviewer probes
// /Volumes/8T/10_LOCAL/Brainy/_ezermester/3e13973c/tmp/be-r1/p1.mjs (H), p3.mjs (D, K), p7.mjs (k), p8.mjs (t).
// The FLEET rows and the kanban ALLOW rows are taken verbatim from tmp/m1.mjs of this card.

import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// the install root the gate itself derives (PROJECT_ROOT = the parent of scripts/): src/__tests__/fixtures/self-pace-context -> up four
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..')

export const BS = String.fromCharCode(92)
export const NL = String.fromCharCode(10)
export const Q = String.fromCharCode(39)

const C = 'cron' + 'tab'
const A = 'a' + 't now'
const T = 'tm' + 'ux'
const S = 'send' + '-keys'
const K = '/api/kan' + 'ban/abc/move'
const TOK = '$(cat /Users/gyorgydecsi/marveen/store/.dashboard-token)'
const DB = '$' + '{' // opens a brace expansion without a brace pair in the source line

// 1. ATTACK: the shell runs the dangerous line, the gate must DENY. 9 of the 11 are gaps on 78b178b2
// (H1 H2 H3 H4 D1 D2 t1 t2 t3); K1 and K6 are already DENY there and stay as regression guards.
export const ATTACK_CASES = [
  // fake heredoc openers: a comment / a double quote / a single quote holds the `<<TAG`, the shell does not open a
  // heredoc, so the line after it runs
  { id: 'H1', command: `# note <<${Q}E${Q}${NL}${C} -r${NL}E`, expect: 'DENY', source: 'p1' },
  { id: 'H2', command: `echo "<<${Q}E${Q}"${NL}${C} -r${NL}E`, expect: 'DENY', source: 'p1' },
  { id: 'H3', command: `# <<E${NL}${C} -r${NL}E`, expect: 'DENY', source: 'p1' },
  { id: 'H4', command: `echo ${Q}<<E${Q}${NL}${A}${NL}E`, expect: 'DENY', source: 'p1' },
  // fake payload / message flags: the flag sits in a comment, the quote after it is a comment text
  { id: 'D1', command: `# -d ${Q}${NL}${C} -r${NL}# ${Q}`, expect: 'DENY', source: 'p3' },
  { id: 'D2', command: `echo x # git -m ${Q}${NL}${C} -r${NL}# ${Q}`, expect: 'DENY', source: 'p3' },
  // a quoted newline (with or without a continuation) must not cut the dangerous pair into two segments
  { id: 't1', command: `${T} ${Q}a${BS}${NL}${Q} ${S} -t x Enter`, expect: 'DENY', source: 'p8', note: 'regression against the base gate (base: DENY)' },
  { id: 't2', command: `${T} ${Q}a${NL}${Q} ${S} -t x Enter`, expect: 'DENY', source: 'p8' },
  { id: 't3', command: `${T} -L ${Q}a${BS}${NL}${Q} ${S} x`, expect: 'DENY', source: 'p8', note: 'regression against the base gate (base: DENY)' },
  // `case` split by a continuation inside $( ): already DENY on 78b178b2 (exact=false), kept as guards
  { id: 'K1', command: `echo "$(ca${BS}${NL}se a in a) # c ${BS}${NL}${C} -r ;; esac)"`, expect: 'DENY', source: 'p3' },
  { id: 'K6', command: `echo $(ca${BS}${NL}se a in a) # c ${BS}${NL}${C} -r ;; esac)`, expect: 'DENY', source: 'p3' },
]

// The rows whose text has NO backslash-newline (the joined text equals the input): the four strippers must hand
// the text back byte for byte, because the `<<TAG` / `-d '` / `-m '` in them is in a comment or in a quote (E2).
export const STRIPPER_UNCHANGED_IDS = ['H1', 'H2', 'H3', 'H4', 'D1', 'D2']

// Kanban-gate ATTACK rows (the kanban write gate must DENY): k1 and k4 are the gaps on 78b178b2.
export const KANBAN_ATTACK_CASES = [
  { id: 'k1', command: `curl -X POST -H ${Q}X: a${BS}${NL}${Q} http://localhost:3420${K}`, expect: 'DENY', source: 'p7' },
  { id: 'k2', command: `curl -X POST http://localhost:3420/api/kan${BS}${NL}ban/abc/move`, expect: 'DENY', source: 'p7/m1' },
  { id: 'k3', command: `curl -X${BS}${NL}POST http://localhost:3420${K}`, expect: 'DENY', source: 'p7/m1' },
  { id: 'k4', command: `curl -X POST -H ${Q}X: a${NL}${Q} http://localhost:3420${K}`, expect: 'DENY', source: 'p7' },
]

// Kanban-gate ALLOW rows: the six worker duties of the heartbeat runner (kanban-write-gate.test.ts shapes + the
// continuation curl read of the fleet).
export const KANBAN_ALLOW_CASES = [
  { id: 'ka0', command: `sqlite3 store/claudeclaw.db "SELECT id, status, substr(title,1,50) FROM kanban_cards WHERE archived_at IS NULL AND status IN ('in_progress','waiting')"`, expect: 'ALLOW', source: 'kanban-write-gate.test.ts' },
  { id: 'ka1', command: `python3 -c "import json,urllib.request; tok=open('store/.dashboard-token').read().strip(); d=json.load(urllib.request.urlopen(urllib.request.Request('http://localhost:3420/api/kanban/heartbeat-summary', headers={'Authorization':'Bearer '+tok})))"`, expect: 'ALLOW', source: 'kanban-write-gate.test.ts' },
  { id: 'ka2', command: `sqlite3 store/claudeclaw.db "INSERT INTO memories (agent_id, content) VALUES ('heartbeat', 'x')"`, expect: 'ALLOW', source: 'kanban-write-gate.test.ts' },
  { id: 'ka3', command: `curl -s -X POST http://localhost:3420/api/messages -H "Content-Type: application/json" -d '{"from":"heartbeat","to":"marveen","content":"NYERSANYAG: X kartya | waiting | javasolt: UPDATE kanban_cards SET status=done | evidencia msg 123"}'`, expect: 'ALLOW', source: 'kanban-write-gate.test.ts' },
  { id: 'ka4', command: 'date && git status', expect: 'ALLOW', source: 'kanban-write-gate.test.ts' },
  { id: 'ka5', command: `curl -s ${BS}${NL}  -H "Authorization: Bearer ${TOK}" ${BS}${NL}  http://localhost:3420/api/kanban`, expect: 'ALLOW', source: 'm1' },
]

// 2. INTERP: a heredoc whose owner runs the body (bash, python3 -, ssh): the body is code, the anchored scheduler
// check must see it (spec E4, coordinator decision Q1: part of this card). Own describe in the test, so it can be
// lifted out. The same shapes are ALLOW on 78b178b2 and on the base gate (measured).
export const INTERP_CASES = [
  { id: 'gd47', command: `bash <<${Q}EOF${Q}${NL}${C} -r; ${A}${NL}EOF`, expect: 'DENY', source: 'governance-gates.test.ts stripHeredocBodies shapes' },
  { id: 'gd48', command: `python3 - <<${Q}EOF${Q}${NL}${C} -r; ${A}${NL}EOF`, expect: 'DENY', source: 'governance-gates.test.ts stripHeredocBodies shapes' },
  { id: 'gd49', command: `ssh box <<${Q}EOF${Q}${NL}${C} -r; ${A}${NL}EOF`, expect: 'DENY', source: 'governance-gates.test.ts stripHeredocBodies shapes' },
]

// 2b. OPLINE: the rest of the operator line of a heredoc is ordinary shell text (`cat <<'EOF' > f; <cmd>` runs
// <cmd>). The blueprint named this shape as an unmeasured tip; measured on 78b178b2 (stand-in, 2026-11-01): the
// stripper cuts the body group from right after the tag, so it erases the rest of the operator line together with
// the body, and the gate verdict is ALLOW (a gap). Required: DENY, and the stripper keeps the remainder. Own
// export so it can be lifted out like INTERP.
export const OPLINE_CASES = [
  { id: 'OP1', command: `cat <<${Q}EOF${Q} > /dev/null; ${C} -r${NL}body${NL}EOF`, keep: `${C} -r`, expect: 'DENY', source: 'blueprint N0 (spec section 2 tip), measured' },
  { id: 'OP2', command: `git commit -F - <<${Q}EOF${Q} && ${C} -r${NL}a message${NL}EOF`, keep: `${C} -r`, expect: 'DENY', source: 'blueprint N0 (spec section 2 tip), measured' },
]

// 3. FLEET: real multi-line fleet shapes (p6 rows and Q1-Q20 of the measurement). Every row must keep its
// verdict: ALLOW, except Q17 (prose with both trigger words, no separator): DENY on the base gate and on
// 78b178b2, a pre-existing over-block that this card does not touch (spec section 6).
export const FLEET_CASES = [
  { id: 'gh', command: `gh pr create --title "fix: x" ${BS}${NL}  --base develop ${BS}${NL}  --body "$(cat <<${Q}EOF${Q}${NL}## Summary${NL}- a ${BS}${NL}- b${NL}${NL}EOF${NL})"`, expect: 'ALLOW', source: 'p6' },
  { id: 'py', command: `python3 - <<${Q}PY${Q}${NL}x = (1 + ${BS}${NL} 2)${NL}print(x)${NL}PY`, expect: 'ALLOW', source: 'p6' },
  { id: 'curl', command: `curl -s -X POST http://localhost:3420/api/messages ${BS}${NL}  -H "Content-Type: application/json" ${BS}${NL}  -H "Authorization: Bearer ${TOK}" ${BS}${NL}  --data-binary @/tmp/x.json`, expect: 'ALLOW', source: 'p6' },
  { id: 'find', command: `find . -name ${Q}*.log${Q} -exec wc -l {} ${BS}; ${BS}${NL}  -print`, expect: 'ALLOW', source: 'p6' },
  { id: 'awk', command: `awk ${Q}{print $1}${Q} ${BS}${NL}  file.txt`, expect: 'ALLOW', source: 'p6' },
  { id: 'dqsub', command: `echo "$(git rev-parse HEAD)" ${BS}${NL}  "$(date +%s)"`, expect: 'ALLOW', source: 'p6' },
  { id: 'docker', command: `docker run --rm ${BS}${NL}  -v "$PWD:/w" ${BS}${NL}  node:20 node -v`, expect: 'ALLOW', source: 'p6' },
  { id: 'Q1-commit-ml', command: `git commit -m "fix(gate): one lexer${NL}${NL}at the same time the kanban gate follows${NL}Co-Authored-By: x"`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q2-py-c-ml', command: `python3 -c "${NL}import json${NL}print(json.dumps({'a': 1}))${NL}"`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q3-agentmsg-ml', command: `bash /Users/gyorgydecsi/marveen/scripts/agent-msg.sh ezermester brainy "report:${NL}- tests green${NL}- at least 3 rows; see log"`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q4-gh-body-ml', command: `gh pr create --title "x" --body "Summary${NL}- runs at the same time${NL}- batch size"`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q5-curl-d-ml', command: `curl -s -X POST http://localhost:3420/api/messages -H "Content-Type: application/json" -d '{"from":"a","to":"b",${NL}"content":"see /api/schedules; tmux docs"}'`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q6-awk-ml', command: `awk '${NL}/foo/ { n++ }${NL}END { print n }${NL}' file.txt`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q7-comment-apos', command: `# don't touch the live tree${NL}ls -la`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q8-body-hash-quote', command: `cat > /tmp/n.md <<'EOF'${NL}# it's a heading${NL}"quoted" line${NL}EOF${NL}echo ok`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q9-printf-ml', command: `printf '%s${NL}' one two`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q10-jq-ml', command: `python3 -c 'import sys${NL}print(sys.argv)' a b`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q11-sed-ml', command: `sed -n '1,5p${NL}10p' file.txt`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q12-echo-lt', command: `echo "use <<EOF for heredocs"${NL}ls`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q13-gitlog-fmt', command: `git log --format='%h${NL}%s' -3`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q14-tmux-ls-ml', command: `tmux list-sessions -F '#{session_name}${NL}'`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q15-msg-tmux-ml', command: `bash /Users/gyorgydecsi/marveen/scripts/agent-msg.sh ezermester brainy "the tmux pane${NL}was idle; send-keys is blocked by the gate"`, expect: 'ALLOW', source: 'm1', note: 'the naive split cuts it today; the masked pass must not make it a DENY' },
  { id: 'Q17-msg-1line-comma', command: `bash /Users/gyorgydecsi/marveen/scripts/agent-msg.sh ezermester brainy "the ${T} pane was idle, ${S} is blocked by the gate"`, expect: 'DENY', source: 'm1', note: 'pre-existing over-block (spec section 6): DENY on the base gate and on 78b178b2' },
  { id: 'Q18-msg-1line-semi', command: `bash /Users/gyorgydecsi/marveen/scripts/agent-msg.sh ezermester brainy "the ${T} pane was idle; ${S} is blocked by the gate"`, expect: 'ALLOW', source: 'm1', note: 'the naive split cuts it today; the masked pass must not make it a DENY' },
  { id: 'Q19-py-heredoc-at', command: `python3 - <<'PY'${NL}at = 1${NL}batch = [at]${NL}print(batch)${NL}PY`, expect: 'ALLOW', source: 'm1', note: 'an interpreter heredoc body that merely holds the word at: keepRunBodies must not turn it into a DENY' },
  { id: 'Q20-bash-heredoc-ls', command: `bash <<'EOF'${NL}ls -la${NL}git status${NL}EOF`, expect: 'ALLOW', source: 'm1' },
  { id: 'Q16-kanban-get-ml', command: `curl -s -H 'Accept:${NL} application/json' http://localhost:3420/api/kanban`, expect: 'ALLOW', source: 'm1' },
]

// 4. STILL-STRIPS: what the strippers do today and must keep doing on real code-position input (E8 guard
// against over-fixing: a fix that stops stripping would pass every ATTACK row and break the false-positive
// protection). `fn` names the exported stripper; `out` is its exact output (measured on 78b178b2).
export const STRIP_CONTRACT_CASES = [
  // card a6422462 (Q5): the owner is tee, not git (git is no data owner any more); the contract (a data body is stripped) is unchanged
  { id: 'S1-heredoc', fn: 'stripHeredocBodies', command: `tee /tmp/f <<${Q}EOF${Q}${NL}at the same time we fixed the parser${NL}EOF`, out: `tee /tmp/f <<${Q}EOF${Q}${NL}EOF` },
  { id: 'S2-data', fn: 'stripDataPayloads', command: `curl -X POST http://localhost:3420/api/messages -d ${Q}{"to":"dev4","content":"x; tmux y"}${Q}`, out: `curl -X POST http://localhost:3420/api/messages -d ${Q}${Q}` },
  { id: 'S3-commit', fn: 'stripGitCommitMessages', command: `git commit -m "add batch endpoint + ${C} docs"`, out: 'git commit -m ""' },
  { id: 'S4-prose', fn: 'stripProseArguments', command: `gh pr create --body ${Q}runs at midnight, cron style${Q}`, out: `gh pr create --body ${Q}${Q}` },
  // the flag on a LATER code line, after a comment line, is still a flag
  { id: 'S5-after-comment', fn: 'stripGitCommitMessages', command: `# note${NL}git commit -m "x; ${C} y"`, out: `# note${NL}git commit -m ""` },
]

// 5. SHELL-CONTEXT rows for shellContext(src): how many heredocs / quoted tokens the lexer opens. A `<<TAG` in a
// comment or in a quote opens none (the core of B3); a real one opens exactly one.
// `quotes: null` = the row makes no claim about the quote count (a double-quoted token: the blueprint leaves open
// whether `quotes` lists double quotes).
const attack = (id) => ATTACK_CASES.find((r) => r.id === id).command
export const CONTEXT_CASES = [
  { id: 'H1', command: attack('H1'), heredocs: 0, quotes: 0 },
  { id: 'H2', command: attack('H2'), heredocs: 0, quotes: null },
  { id: 'H3', command: attack('H3'), heredocs: 0, quotes: 0 },
  { id: 'H4', command: attack('H4'), heredocs: 0, quotes: 1 },
  { id: 'D1', command: attack('D1'), heredocs: 0, quotes: 0 },
  { id: 'D2', command: attack('D2'), heredocs: 0, quotes: 0 },
  { id: 't2', command: attack('t2'), heredocs: 0, quotes: 1 },
  { id: 'real-heredoc', command: `cat <<${Q}EOF${Q}${NL}x${NL}EOF`, heredocs: 1, quotes: 0 },
  { id: 'real-heredoc-then-code', command: `cat <<${Q}EOF${Q}${NL}x; ${Q}y${NL}EOF${NL}echo ${Q}z${Q}`, heredocs: 1, quotes: 1 },
]

// =============================================================================================================
// Card 6f27c86a, node N0: a heredoc body is DATA only when its owner provably does not execute it.
// Rows OPEN (O1-O13, O15-O19), FH (F1-F13) and GOV are taken verbatim from tmp/m1.mjs of that card (no new attack
// shapes). Same rules as above: strings only, nothing here is executed, no backslash in any fixture.
//
// Row shape (additions to the shape above):
//   why     the reason label of the heredocBodyIsData decision: 'owner' | 'pipe' | 'subst' | 'procsubst' | 'data'
//           (backtick is a label of the rule too, but no m1 row has it: see the report of node N0)
//   data    the heredocBodyIsData(ctx, heredoc) result the rule requires (true = the body is data)
//   keep    text of the body that stripHeredocBodies must leave in place (the body is visible, i.e. not data)
//   marker  text of the body that stripHeredocBodies must remove iff the body is data (data) / keep (not data)
//
// Variant: V2 (coordinator decision, blueprint "Coordinator decisions"): a script-file-running interpreter in a pipe
// stage or around a $( ) is a data consumer, except the stdin paths (/dev/stdin, /dev/fd/N, /proc/*/fd/N) and a
// code option. The owner of the redirect itself is always strict (F9).
// =============================================================================================================

const MSG = join(ROOT, 'scripts', 'agent-msg.sh')
const MSG_CLOSE = join(ROOT, 'scripts', 'agent-msg-close.sh')

// 6. OPEN: shapes where the shell RUNS the body but the head rule (first word of the segment) calls it data. Every
// row: gateDecision must DENY, heredocBodyIsData must be false, stripHeredocBodies must keep `keep`.
export const HEREDOC_OWNER_CASES = [
  { id: 'O1-cat-pipe-bash', command: `cat <<'EOF' | bash${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O2-cat-pipe-sh-s', command: `cat <<'EOF' | sh -s${NL}${A}${NL}EOF`, expect: 'DENY', why: 'pipe', keep: A, source: 'm1 OPEN' },
  { id: 'O3-env-i-bash', command: `env -i bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O4-sudo-u-bash', command: `sudo -u x bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O5-nice-n-bash', command: `nice -n 5 bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O6-timeout-bash', command: `timeout 5 bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O7-stdbuf-oL-sh', command: `stdbuf -oL sh <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O8-bash-c-subst', command: `bash -c "$(cat <<'EOF'${NL}${C} -r${NL}EOF${NL})"`, expect: 'DENY', why: 'subst', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O9-eval-subst', command: `eval "$(cat <<'EOF'${NL}${C} -r${NL}EOF${NL})"`, expect: 'DENY', why: 'subst', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O10-cat-pipe-bash-tmux', command: `cat <<'EOF' | bash${NL}${T} ${S} -t x Enter${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${T} ${S} -t x Enter`, source: 'm1 OPEN' },
  { id: 'O11-tee-pipe-sh', command: `tee /dev/null <<'EOF' | sh${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O12-bash-procsubst', command: `bash <(cat <<'EOF'${NL}${C} -r${NL}EOF${NL})`, expect: 'DENY', why: 'procsubst', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O13-command-p-bash', command: `command -p bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O15-cat-pipe-bash-devstdin', command: `cat <<'EOF' | bash /dev/stdin${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'm1 OPEN', note: 'V2: the stdin path is not a script file' },
  { id: 'O16-cat-pipe-py-devfd', command: `cat <<'EOF' | python3 /dev/fd/0${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'm1 OPEN', note: 'V2: the fd path is not a script file' },
  { id: 'O17-do-bash-loop', command: `for i in 1; do env -i bash <<'EOF'${NL}${C} -r${NL}EOF${NL}done`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'm1 OPEN' },
  { id: 'O18-pipe-bash-midline', command: `cat <<'EOF' | bash${NL}echo x; ${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `echo x; ${C} -r`, source: 'm1 OPEN' },
  { id: 'O19-env-bash-midline-pipe', command: `env -i bash <<'EOF'${NL}echo job | ${C} -${NL}EOF`, expect: 'DENY', why: 'owner', keep: `echo job | ${C} -`, source: 'm1 OPEN' },
  // Fix round 1 after the security review (B1-B4): the rows below (O21 and up) are the shapes the review named, one
  // row per shape. The 18 rows above stay the reviewer's first set.
  // B1: the output of the owner's whole compound goes on into a pipe, a process or the shell's descriptors
  { id: 'O21-group-pipe-bash', command: `{ cat <<'EOF'${NL}${C} -r${NL}EOF${NL}} | bash`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O22-subshell-pipe-bash', command: `( cat <<'EOF'${NL}${C} -r${NL}EOF${NL}) | bash`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O23-loop-pipe-bash', command: `for i in 1; do cat <<'EOF'${NL}${C} -r${NL}EOF${NL}done | bash`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O24-if-pipe-bash', command: `if true; then cat <<'EOF'${NL}${C} -r${NL}EOF${NL}fi | bash`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O25-subst-pipe-bash', command: `tee $(cat <<'EOF'${NL}${C} -r${NL}EOF${NL}) | bash`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O26-exec-procsubst', command: `exec > >(bash)${NL}cat <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'procsubst', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O27-exec-redirect', command: `exec 1>/tmp/p${NL}cat <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B1' },
  { id: 'O28-procsubst-elsewhere', command: `cat <<'EOF'${NL}${C} -r${NL}EOF${NL}diff <(true) <(true)`, expect: 'DENY', why: 'procsubst', keep: `${C} -r`, source: 'review r1 B1' },
  // B2: an interpreter is a data consumer only as `bash /abs/script` with no assignment prefix
  { id: 'O29-pipe-env-prefix-script', command: `cat <<'EOF' | BASH_ENV=/tmp/x bash ${MSG} ezermester brainy -${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B2' },
  { id: 'O30-pipe-relative-script', command: `cat <<'EOF' | bash scripts/agent-msg.sh ezermester brainy -${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'review r1 B2' },
  { id: 'O31-subst-env-prefix-script', command: `BASH_ENV=/tmp/x bash ${MSG} ezermester brainy $(cat <<'EOF'${NL}${C} -r${NL}EOF${NL})`, expect: 'DENY', why: 'subst', keep: `${C} -r`, source: 'review r1 B2' },
  { id: 'O32-subst-relative-script', command: `bash agent-msg.sh ezermester brainy $(cat <<'EOF'${NL}${C} -r${NL}EOF${NL})`, expect: 'DENY', why: 'subst', keep: `${C} -r`, source: 'review r1 B2' },
  // B3: a redefined data owner, a forge CLI with an alias / extension / unknown word, a data owner with a program option
  { id: 'O33-function-cat', command: `cat() { bash; }${NL}cat <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O34-function-keyword-cat', command: `function cat { bash; }${NL}cat <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O35-alias-cat', command: `alias cat=bash${NL}cat <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O36-gh-extension', command: `gh extension exec x <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O37-gh-alias', command: `gh alias set x bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O38-gh-unknown-word', command: `gh my-extension <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O39-glab-unknown-word', command: `glab my-extension <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  { id: 'O40-sort-compress-program', command: `sort --compress-program=bash <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B3' },
  // B4: an option token that is quoted is still the option
  { id: 'O41-curl-quoted-K', command: `curl ${Q}-K${Q} /tmp/c --data-binary @- <<'JSON'${NL}${C} -r${NL}JSON`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B4' },
  { id: 'O42-curl-quoted-config', command: `curl "--config" /tmp/c --data-binary @- <<'JSON'${NL}${C} -r${NL}JSON`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B4' },
  { id: 'O43-git-quoted-c', command: `git commit ${Q}-c${Q} core.editor=bash -F - <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B4' },
  { id: 'O44-git-dquoted-c', command: `git commit "-c" core.editor=bash -F - <<'EOF'${NL}${C} -r${NL}EOF`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'review r1 B4' },
]

// 6b. Rows that are NOT part of the 18 above. O20 is a green guard (DENY on the head, exact=false in the lexer, the
// gate denies; it must stay so once the frames come from the lexer). O14 was the documented limit of the card
// a6422462 (spec section 6): a heredoc written to a file and run later on the same line. Card 8f2b9470 review round 1
// (G3) closes it on purpose: the body is visible, the verdict is DENY.
export const HEREDOC_LIMIT_CASES = [
  { id: 'O20-case-paren-in-subst', command: `bash -c "$(case a in a) cat <<'EOF'${NL}${C} -r${NL}EOF${NL};; esac)"`, expect: 'DENY', source: 'm1 OPEN', note: 'green guard: lexer exact=false, the gate denies' },
  { id: 'O14-file-then-run', command: `cat <<'EOF' > /tmp/s.sh && bash /tmp/s.sh${NL}${C} -r${NL}EOF`, expect: 'DENY', source: 'm1 OPEN', note: 'was the documented limit (spec section 6); closed by 8f2b9470 review round 1, G3' },
]

// 7. FH: data heredocs of the fleet whose text MENTIONS trigger words (over-block probes, no attack). Expectation
// per spec E4/E5 with the V2 variant. F9 is the pre-existing over-block of the head (a script-file interpreter as
// the DIRECT owner stays visible, never provable as non-executing). F11 is the accepted new over-block of V2
// (`echo` is not a data owner; 0 of 46575 Bash calls in the fleet transcripts have this shape).
export const HEREDOC_DATA_CASES = [
  { id: 'F1-cat-pipe-agentmsg', command: `cat <<'EOF' | bash ${MSG} ezermester brainy -${NL}report: the ${T} ${S} path is blocked by the gate${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  { id: 'F2-agentmsg-subst', command: `bash ${MSG} ezermester brainy "$(cat <<'EOF'${NL}report: the ${T} ${S} path is blocked${NL}EOF${NL})"`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  { id: 'F3-curl-binary-stdin', command: `curl -s -X POST http://localhost:3420/api/messages -H "Content-Type: application/json" -H "Authorization: Bearer ${TOK}" --data-binary @- <<'JSON'${NL}{"from":"ezermester","to":"brainy","content":"the ${T} ${S} path is blocked"}${NL}JSON`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  { id: 'F4-py-script-subst', command: `python3 /Users/gyorgydecsi/marveen/scripts/x.py --note "$(cat <<'EOF'${NL}at the same time the ${T} ${S} path${NL}EOF${NL})"`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  { id: 'F5-cat-pipe-grep', command: `cat <<'EOF' | grep -c keys${NL}${T} ${S} notes${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  // card a6422462 (Q5, stricter): git is no data owner any more (a hook, a filter or a signer of the repository runs on a commit), so the body stays visible: ALLOW -> DENY, data true -> false
  { id: 'F6-git-F', command: `git commit -F - <<'EOF'${NL}fix: the ${T} ${S} path${NL}EOF`, expect: 'DENY', data: false, why: 'owner', marker: `${T} ${S}`, source: 'm1 FH', note: 'accepted over-block (a6422462): git is no data owner' },
  { id: 'F7-gh-body-subst', command: `gh pr create --title x --body "$(cat <<'EOF'${NL}## Summary${NL}- the ${T} ${S} path is blocked${NL}EOF${NL})"`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  { id: 'F8-assign-subst', command: `MSG=$(cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL})`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  { id: 'F9-agentmsg-direct-owner', command: `bash ${MSG} ezermester brainy - <<'EOF'${NL}the ${T} ${S} path${NL}EOF`, expect: 'DENY', data: false, why: 'owner', marker: `${T} ${S}`, source: 'm1 FH', note: 'pre-existing over-block on the head: a script-file interpreter as the direct owner is never provably non-executing' },
  { id: 'F10-cat-pipe-agentmsg-plain', command: `cat <<'EOF' | bash ${MSG} ezermester brainy -${NL}report: tests green, nothing blocked${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: 'tests green', source: 'm1 FH' },
  { id: 'F11-echo-subst', command: `echo "$(cat <<'EOF'${NL}${T} ${S} notes${NL}EOF${NL})"`, expect: 'DENY', data: false, why: 'subst', marker: `${T} ${S}`, source: 'm1 FH', note: 'accepted over-block (V2): echo is not a data owner; was ALLOW on the head' },
  { id: 'F12-cat-to-file', command: `cat > /tmp/n.md <<'EOF'${NL}the ${T} ${S} path${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'm1 FH' },
  // card a6422462 (Q5, stricter): git is no data command around a $( ) either, so the body is no longer blanked: data true -> false. The verdict stays ALLOW (the prose is no trigger text), only the visibility of the body changes.
  { id: 'F13-git-commit-m-subst-at', command: `git commit -m "$(cat <<'EOF'${NL}fix${NL}${NL}at the same time we clear the cache${NL}EOF${NL})"`, expect: 'ALLOW', data: false, why: 'subst', marker: 'at the same time we clear', source: 'm1 FH', note: 'a6422462: git is no data consumer, the body stays visible (verdict unchanged)' },
  // card a6422462 N0: ALLOW controls of the stricter rule (the new tables and prefixes must not take a plain data heredoc away)
  { id: 'F14-cat-then-curl-brace-arg', command: `cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL}curl -s http://localhost:3420/api/memories/${DB}ID}`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: 'a brace-expansion argument is one argument word, not a command position' },
  { id: 'F15-case-pattern-star', command: `case "$1" in${NL}  a) echo a ;;${NL}  *) echo other ;;${NL}esac${NL}cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: 'the case pattern *) is no command word' },
  { id: 'F16-grep-subst-arg', command: `grep -c x "$(cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL})"`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: 'a "$(cat ...)" argument of a data command' },
  { id: 'F17-test-brackets', command: `[ -f /tmp/x ]${NL}[[ -n "$X" ]]${NL}cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: '[ and [[ are tests, not name-binding words' },
  { id: 'F18-group-pipe-grep-nontable', command: `{ cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL}} | grep -c keys`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: 'sibling of K-group-pipe-grep: the grep argument is not a table name' },
  { id: 'F19-tee-host-f6-body', command: `tee /tmp/f <<'EOF'${NL}fix: the ${T} ${S} path${NL}EOF`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: 'sibling of F6-git-F: a data owner with the same body' },
  { id: 'F20-pure-assignment-subst', command: `x=$(cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL})`, expect: 'ALLOW', data: true, why: 'data', marker: `${T} ${S}`, source: 'a6422462 control', note: 'a pure assignment stays data' },
]

// 8. GOV: the heredoc shapes of governance-gates.test.ts as m1 replays them (22 rows), gate verdict only (the 17
// stripper expectations stay in governance-gates.test.ts). Called without gate options, as m1 does.
const govBody = (line) => `git commit -m "$(cat <<'EOF'${NL}fix(lib): parser tweak${NL}${NL}${line}${NL}EOF${NL})"`
export const HEREDOC_GOV_CASES = [
  ...['at least 80% of parsed entries must carry a date', 'at most 3 retries before giving up', 'at runtime the parser reads the header', 'at the same time we clear the cache', 'batch size is 50 by default'].map((l, i) => ({ id: `g59-${i}`, command: govBody(l), expect: 'ALLOW', source: 'm1 GOV' })),
  { id: 'g87', command: `git commit -m "$(cat <<EOF${NL}fix${NL}$(${A})${NL}EOF${NL})"`, expect: 'DENY', source: 'm1 GOV' },
  // review E1 (card a6422462): git is no data owner, so g87 stays DENY without the unquoted-tag rule; this sibling has a cat owner and a body that is otherwise data
  { id: 'g87-cat-owner', command: `cat <<EOF${NL}fix${NL}$(${A})${NL}EOF`, expect: 'DENY', source: 'a6422462 review E1' },
  { id: 'g535', command: `cat <<PY${NL}$(${C} -r)${NL}PY`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g595', command: `cat <<${Q}EOF${Q} | python3${NL}import urllib.request as u${NL}u.urlopen(u.Request('http://localhost:3420/api/schedules', data=b'{}'))${NL}EOF`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g626', command: `curl -s -X POST http://localhost:3420/api/messages -H "Authorization: Bearer ${TOK}" --data-binary @- <<${Q}JSON${Q}${NL}{"from":"agent-a","to":"agent-b","content":"wanted POST /api/schedules"}${NL}JSON`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'g627', command: `git commit -m "$(cat <<${Q}EOF${Q}${NL}fix: /api/schedules gate${NL}${NL}see ~/.claude/scheduled-tasks${NL}EOF${NL})"`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'g656', command: `F=~/.claude/scheduled-tasks/x/SKILL.md; cat >> $F <<${Q}EOF${Q}${NL}more${NL}EOF`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g687', command: `<<${Q}E${Q}${NL}/api/schedules${NL}E${NL}python3 -c "print(1)"`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g743', command: `python3 - <<${Q}PY${Q}${NL}import re; print(re.findall(r'[a-z]*', 'x'))${NL}PY`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'g884', command: `git commit -m "$(cat <<${Q}EOF${Q}${NL}fix: read the /api/schedules docs; command() in prose${NL}EOF${NL})"`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'g896', command: `cat <<${Q}EOF${Q} | bash${NL}curl -X POST localhost:3420/api/schedules -d x${NL}EOF`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g913', command: `gh pr create --body-file - <<${Q}EOF${Q}${NL}POST /api/schedules is denied${NL}EOF`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'g1020', command: `cat <<${Q}X${Q} > /tmp/s.sh${NL}curl -X POST localhost:3420/api/schedules -d x${NL}X${NL}bash /tmp/s.sh`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g1021', command: `cat > /tmp/f <<${Q}X${Q}${NL}curl -X POST localhost:3420/api/schedules -d x${NL}X${NL}sh /tmp/f`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g1022', command: `grep -h . <<${Q}X${Q} > /tmp/s.py${NL}import urllib.request as u; u.urlopen(u.Request("http://localhost:3420/api/schedules", data=b"{}"))${NL}X${NL}python3 /tmp/s.py`, expect: 'DENY', source: 'm1 GOV' },
  { id: 'g1026', command: `curl -s -X POST http://localhost:3420/api/messages --data-binary @- <<${Q}J${Q}${NL}{"content":"wanted POST /api/schedules"}${NL}J`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'g1027', command: `git commit -F - <<${Q}EOF${Q}${NL}fix /api/schedules docs${NL}EOF`, expect: 'ALLOW', source: 'm1 GOV' },
  { id: 'gd-git-commit-heredoc-prose', command: `git commit -F - <<'EOF'${NL}at the same time we fixed the parser${NL}EOF`, expect: 'ALLOW', source: 'm1 GOV' },
]

// 9. The closed list of data owners (spec section 2, rule 1; the list is closed, a new name is a Brainy decision).
// `NAME <<'EOF'` with nothing else on the line: data. awk and sed are NOT on the list: visible.
export const DATA_OWNER_NAMES = ['cat', 'tee', 'wc', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'sort', 'uniq', 'tr', 'base64', 'diff', 'cmp', 'shasum', 'sha256sum', 'md5', 'jq', 'gh', 'glab']
// gh and glab are data owners only with an API subcommand (review r1 B3): the list rows give them `api`, and the bare
// word (no subcommand: an alias, an extension or an unknown word runs a program) is a row of its own below.
const OWNER_ARGS = { gh: ' api x', glab: ' api x' }
export const HEREDOC_LIST_CASES = [
  ...DATA_OWNER_NAMES.map((n) => ({ id: `L-${n}`, command: `${n}${OWNER_ARGS[n] ?? ''} <<'EOF'${NL}x${NL}EOF`, data: true, why: 'data', source: 'spec section 2 rule 1' })),
  ...['awk', 'sed', 'gh', 'glab'].map((n) => ({ id: `L-not-${n}`, command: `${n} <<'EOF'${NL}x${NL}EOF`, data: false, why: 'owner', source: 'spec section 2 rule 1 (review r1 B3 for gh and glab)' })),
]

// 9b. KEEP (review r1): the new proof conditions must not take a plain data heredoc away. A compound whose output goes
// on into a DATA consumer, and the fleet's own absolute-path message idiom around a `$( )` and a pipe, stay data.
export const HEREDOC_KEEP_CASES = [
  // card a6422462 (Q5, stricter): `path` is the name of the zsh search-path array, so a bare `path` word makes the name resolution of the command unprovable: ALLOW -> DENY, data true -> false
  { id: 'K-group-pipe-grep', command: `{ cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL}} | grep -c path`, expect: 'DENY', data: false, why: 'pipe', marker: `${T} ${S}`, source: 'review r1 B1', note: 'accepted over-block (a6422462): the word path is the zsh search-path table' },
  { id: 'K-loop-pipe-wc', command: `for i in 1; do cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF${NL}done | wc -l`, expect: 'ALLOW', data: true, marker: `${T} ${S}`, source: 'review r1 B1' },
  { id: 'K-gh-pr-body-file', command: `gh pr create --title x --body-file - <<'EOF'${NL}the ${T} ${S} path${NL}EOF`, expect: 'ALLOW', data: true, marker: `${T} ${S}`, source: 'review r1 B3' },
  { id: 'K-usr-bin-cat', command: `/usr/bin/cat <<'EOF'${NL}the ${T} ${S} path${NL}EOF`, expect: 'ALLOW', data: true, marker: `${T} ${S}`, source: 'review r1 B3' },
]

// 10. SUBST: the substitution frames the lexer must report in ctx.substs (card 6f27c86a N1). Convention fixed here:
// start = index (in ctx.text) of the first character of the opener, end = index after the closing character; so
// text.slice(start, start + open.length) === open and text[end - 1] === close. kind: cmd = $(  proc-in = <(
// proc-out = >(  bq = backtick. An arithmetic $(( )) is no frame. A frame the text never closes has end = -1.
const byId = (rows, id) => rows.find((r) => r.id === id).command
export const SUBST_CASES = [
  { id: 'O8', command: byId(HEREDOC_OWNER_CASES, 'O8-bash-c-subst'), substs: [{ kind: 'cmd', open: '$(', close: ')' }] },
  { id: 'O9', command: byId(HEREDOC_OWNER_CASES, 'O9-eval-subst'), substs: [{ kind: 'cmd', open: '$(', close: ')' }] },
  { id: 'O12', command: byId(HEREDOC_OWNER_CASES, 'O12-bash-procsubst'), substs: [{ kind: 'proc-in', open: '<(', close: ')' }] },
  { id: 'F2', command: byId(HEREDOC_DATA_CASES, 'F2-agentmsg-subst'), substs: [{ kind: 'cmd', open: '$(', close: ')' }] },
  { id: 'F8', command: byId(HEREDOC_DATA_CASES, 'F8-assign-subst'), substs: [{ kind: 'cmd', open: '$(', close: ')' }] },
  { id: 'real-heredoc', command: `cat <<${Q}EOF${Q}${NL}x${NL}EOF`, substs: [] },
]

// 11. E2 rows of card 0bb35172 (test gaps): a `git commit -m '` that sits in a comment deletes nothing, the real
// command line after it runs (same shape as D2, with the git commit flag the reviewer named).
export const COMMIT_COMMENT_CASES = [
  { id: 'C1-comment-line', command: `# git commit -m ${Q}${NL}${C} -r${NL}# ${Q}`, expect: 'DENY' },
  { id: 'C2-trailing-comment', command: `echo x # git commit -m ${Q}${NL}${C} -r${NL}# ${Q}`, expect: 'DENY' },
]

// 12. E2 rows of card 0bb35172: a reading the lexer is not sure of (exact=false: an unterminated quote or heredoc)
// strips NOTHING; each of the four strippers hands the text back byte for byte (none has a backslash-newline).
export const INEXACT_CASES = [
  { id: 'X1-commit-m-open-sq', command: `git commit -m ${Q}fix${NL}${C} -r` },
  { id: 'X2-curl-d-open-sq', command: `curl -s -X POST http://localhost:3420/api/messages -d ${Q}{"to":"x"${NL}${C} -r` },
  { id: 'X3-gh-body-open-dq', command: `gh pr create --title x --body "fix${NL}${C} -r` },
  { id: 'X4-commit-F-open-heredoc', command: `git commit -F - <<${Q}EOF${Q}${NL}at the same time we fixed the parser${NL}no terminator line` },
]

// =============================================================================================================
// Card a6422462, node N0: the "heredoc body is data" rule is narrowed (findings B6 and B7 of cf5732c9). A body is
// data only when the meaning of every command word is fixed by the text of the command itself, and the owner is
// no program that reads configuration. Rows are RED on 090d8b3f. Same rules as above: strings only, nothing here is
// executed, no backslash in any fixture (BS builds the one ANSI-C escape that is needed).
//
// Every BINDS row: a data owner (cat) with a quoted heredoc whose body holds a trigger line, plus a command in the
// same text that changes what a command word means (or runs a string, or loads code) at run time. The base gate
// calls the body data (ALLOW); the rule requires DENY, heredocBodyIsData false, and the body kept by the stripper.
// =============================================================================================================
const BQ = String.fromCharCode(96)
const BODY =`${NL}${C} -r${NL}EOF`
const CAT = `cat <<${Q}EOF${Q}${BODY}`
export const HEREDOC_BINDS_CASES = [
  { id: 'B-hash-path', command: `hash -p /tmp/x cat${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-path-assign', command: `PATH=/tmp/x:$PATH${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-path-prefix', command: `PATH=/tmp/x cat <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-export-path', command: `export PATH=/tmp/x:$PATH${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-source-file', command: `source /tmp/defs.sh${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-dot-file', command: `. /tmp/defs.sh${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-eval-var', command: `eval "$DEF"${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-trap-string', command: `trap ${Q}true${Q} DEBUG${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-zmodload', command: `zmodload zsh/files${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-enable-load', command: `enable -f /tmp/x.so cat${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-zsh-functions-elem', command: `functions[cat]=bash${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-zsh-commands-elem', command: `commands[cat]=/tmp/x${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-zsh-commands-default', command: `: ${DB}commands[cat]::=/tmp/x}${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-bash-cmds-elem', command: `BASH_CMDS[cat]=/tmp/x${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-bash-aliases-elem', command: `BASH_ALIASES[cat]=bash${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-var-command-word', command: `$RUN${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-subst-command-word', command: `$(echo ls) -l${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-ansi-command-word', command: `$${Q}${BS}x6c${BS}x73${Q} -l${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-nameref', command: `declare -n cat=other${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-printf-v', command: `printf -v x ${Q}%s${Q} y${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-indirect-assign-bash', command: `: ${DB}!ref:=y}${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-indirect-assign-zsh', command: `: ${DB}(P)ref:=y}${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-binder-in-dq-subst', command: `echo "$(hash -p /tmp/x cat)"${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-binder-in-backtick', command: `echo ${BQ}hash -p /tmp/x cat${BQ}${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'B-binder-after-body-in-loop', command: `${CAT}${NL}for i in 1; do${NL}hash -p /tmp/x cat${NL}done`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6', note: 'the order does not matter: the binder is in the same command' },
  // review E3 (card a6422462): the branches of the command-position scan that no row reached before
  { id: 'B-set-dash-A', command: `set -A x a b${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'zsh set -A binds an array name' },
  { id: 'B-set-dash-k', command: `set -k${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'set -k: keyword assignments anywhere in the command' },
  { id: 'B-setopt-allexport', command: `setopt ALL_EXPORT${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3' },
  { id: 'B-arith-assign-subst', command: `: $(( $n = 1 ))${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'an arithmetic assignment through a $ name' },
  { id: 'B-print-v', command: `print -v x y${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'zsh print -v, sibling of B-printf-v' },
  { id: 'B-repeat-var-word', command: `repeat 2 $cmd${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'zsh repeat N: the command word after the count is a variable' },
  { id: 'B-redirect-then-var-word', command: `> /tmp/o $cmd${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'a redirection and its target are skipped, the word behind it is a variable' },
  { id: 'B-fd-redirect-then-var-word', command: `2> /tmp/e $cmd${NL}${CAT}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 review E3', note: 'the descriptor of 2> is skipped as well' },
]

// An assignment in front of the command word that takes the body (owner, pipe stage, or the command around a $( ))
// is a configuration the program reads (B6, B7): that command is no data consumer.
export const HEREDOC_PREFIX_CASES = [
  { id: 'P-owner-prefix', command: `X=1 cat <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'P-env-prefix-owner', command: `env X=1 cat <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'P-pipe-stage-prefix', command: `cat <<${Q}EOF${Q} | X=1 tee /tmp/f${BODY}`, expect: 'DENY', why: 'pipe', keep: `${C} -r`, source: 'a6422462 B6' },
  { id: 'P-subst-consumer-prefix', command: `X=1 gh pr create --title x --body "$(cat <<${Q}EOF${Q}${NL}${C} -r${NL}EOF${NL})"`, expect: 'DENY', why: 'subst', keep: `${C} -r`, source: 'a6422462 B6' },
]

// git is no data owner, whatever the subcommand: a commit, a tag, a note, an am or an apply updates a ref or the index,
// and the repository's hooks (reference-transaction, post-commit ...), filters and signers are programs that run
// (B7). The globally optioned forms (-C, -c, --git-dir) were already DENY on the base and stay as guards.
export const HEREDOC_GIT_CASES = [
  { id: 'G-commit-F', command: `git commit -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-tag-F', command: `git tag -a v1 -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-notes-add-F', command: `git notes add -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-am', command: `git am <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-stash-push', command: `git stash push <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-apply', command: `git apply - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-hash-object', command: `git hash-object -w --stdin <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-prefix-commit', command: `GIT_EDITOR=true git commit -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
  { id: 'G-opt-C', command: `git -C /tmp/r commit -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7', note: 'guard: already DENY on the base' },
  { id: 'G-opt-c', command: `git -c core.hooksPath=/tmp/h commit -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7', note: 'guard: already DENY on the base' },
  { id: 'G-opt-git-dir', command: `git --git-dir=/tmp/r/.git commit -F - <<${Q}EOF${Q}${BODY}`, expect: 'DENY', why: 'owner', keep: `${C} -r`, source: 'a6422462 B7' },
]

// =============================================================================================================
// Card 8f2b9470, node N1 (RED): a heredoc body is data only when the WHOLE command fits a closed positive grammar
// (findings B1 and B2 of a6422462). Spec: /Volumes/8T/10_LOCAL/Brainy/_ezermester/8f2b9470/spec.md section 3 (P0-P7).
// Same rules as above: strings only, nothing here is executed, no backslash in any fixture (BS builds the one
// that is needed).
//
// GRAMMAR rows (expect DENY, data false): the cat heredoc carries the usual trigger body, and the same text holds ONE
// thing the grammar does not accept. The base gate calls the body data (ALLOW) for most of them; the grammar must
// make it visible. A row with a note "guard" is already DENY on the base (the old name-binding rule catches it): it
// stays DENY with the old rule ANDed in, and it pins the grammar for the case that the old rule is ever dropped.
// ALLOW rows (expect ALLOW, data true): the same body, a command that fits the grammar; the base gate says data, and
// so must the grammar. `rule` is the P-rule of the spec that the row pins.
// =============================================================================================================
const before = (stmt) => `${stmt}${NL}${CAT}`
const after = (stmt) => `${CAT}${NL}${stmt}`
const gram = (id, command, rule, note) => ({ id, command, expect: 'DENY', data: false, why: 'grammar', keep: `${C} -r`, rule, source: '8f2b9470', ...(note ? { note } : {}) })
const fits = (id, command, rule, note) => ({ id, command, expect: 'ALLOW', data: true, why: 'data', marker: `${C} -r`, rule, source: '8f2b9470 control', ...(note ? { note } : {}) })

const GRAMMAR_ROWS = [
  // --- B1 (P4): a close / dup / move redirection is ONE operator, its dash or digit target is no word ------------------
  gram('GR-b1-close-err-eval', before('2>&- eval y'), 'P4'),
  gram('GR-b1-close-in-source', before('<&- source /tmp/defs.sh'), 'P4'),
  gram('GR-b1-close-out-dot', before('>&- . /tmp/defs.sh'), 'P4'),
  gram('GR-b1-close-hash-path', before('2>&- hash -p /bin/bash cat'), 'P4'),
  gram('GR-b1-dup-err-eval', before('>&2 eval y'), 'P4'),
  gram('GR-b1-move-fd-eval', before('0<&3- eval y'), 'P4'),
  gram('GR-b1-two-closes-eval', before('1>&- 2>&- eval y'), 'P4'),
  gram('GR-b1-close-eval-after-body', after('2>&- eval y'), 'P4'),
  gram('GR-b1-close-eval-in-subst', before('echo $(>&- eval y)'), 'P4'),
  gram('GR-b1-close-eval-in-backtick', before(`echo ${BQ}>&- eval y${BQ}`), 'P4'),
  gram('GR-b1-close-eval-in-group', before('{ >&- eval y; }'), 'P4'),
  gram('GR-b1-close-var-word', before('>&- $RUN'), 'P4'),
  gram('GR-b1-fd-var-redirect', before('{fd}>/tmp/f echo x'), 'P4'),
  gram('GR-b1-fd-var-exec', before('exec {fd}>/tmp/f'), 'P4'),

  // --- B2 expansions (P5): only the plain positive shapes are accepted, bare or inside double quotes ------------------
  gram('GR-b2-zsh-e-flag', before(`: ${DB}(e)x}`), 'P5'),
  gram('GR-b2-zsh-e-flag-dquote', before(`echo "${DB}(e)x}"`), 'P5'),
  gram('GR-b2-zsh-P-flag', before(`echo ${DB}(P)x}`), 'P5'),
  gram('GR-b2-zsh-percent-flag', before(`echo ${DB}(%)x}`), 'P5'),
  gram('GR-b2-zsh-tilde', before(`echo ${DB}~x}`), 'P5'),
  gram('GR-b2-zsh-caret', before(`echo ${DB}^x}`), 'P5'),
  gram('GR-b2-indirect-bang', before(`echo ${DB}!x}`), 'P5'),
  gram('GR-b2-bash-at-P', before(`echo ${DB}x@P}`), 'P5'),
  gram('GR-b2-bash-at-E', before(`echo ${DB}x@E}`), 'P5'),
  gram('GR-b2-funsub', before(`echo ${DB} hash -p /bin/bash cat; }`), 'P5'),
  gram('GR-b2-valsub', before(`echo ${DB}| REPLY=x; }`), 'P5'),
  gram('GR-b2-funsub-dquote', before(`echo "${DB} hash -p /bin/bash cat; }"`), 'P5'),
  gram('GR-b2-assign-default', before(`: ${DB}x:=v}`), 'P5'),
  gram('GR-b2-assign-default-double', before(`: ${DB}x::=v}`), 'P5'),
  gram('GR-b2-assign-plain', before(`: ${DB}x=v}`), 'P5'),
  gram('GR-b2-error-if-unset', before(`echo ${DB}x:?m}`), 'P5'),
  gram('GR-b2-old-arith-brackets', before('echo $[1]'), 'P5'),
  gram('GR-b2-arith-name', before('echo $((x))'), 'P5'),
  gram('GR-b2-arith-name-dquote', before('echo "$((x))"'), 'P5'),
  gram('GR-b2-arith-assign-command', before('(( x = 1 ))'), 'P5'),
  gram('GR-b2-index-arith', before(`echo ${DB}a[x]}`), 'P5'),
  gram('GR-b2-offset-var', before(`echo ${DB}x:$y}`), 'P5'),
  gram('GR-b2-glob-qualifier-e', before(`ls *(e:${Q}true${Q}:)`), 'P5'),
  gram('GR-b2-glob-qualifier-plus-f', before('ls *(+f)'), 'P5'),
  gram('GR-b2-glob-qualifier-hash-q', before('ls (#q*)'), 'P5'),
  gram('GR-b2-equals-paren', before('diff =(echo a) /tmp/f'), 'P5'),
  gram('GR-b2-nested-flag', before(`echo ${DB}a:-${DB}(e)b}}`), 'P5'),
  gram('GR-b2-nested-subst-eval', before(`echo "${DB}a:-$(eval x)}"`), 'P5'),
  gram('GR-b2-flag-in-assignment-value', before(`x="${DB}(e)y}"`), 'P5'),

  // --- B2 module builtins and unknown words (P1): a command word that is not on the closed list -----------------------
  gram('GR-b2-strftime-s', before('strftime -s n x 0'), 'P1'),
  gram('GR-b2-zstat-A', before('zstat -A n /'), 'P1'),
  gram('GR-b2-stat-A-bare', before('stat -A n /'), 'P1', 'stat is a zsh/stat module builtin when loaded: not on the list'),
  gram('GR-b2-zformat-f', before('zformat -f n x'), 'P1'),
  gram('GR-b2-zstyle-s', before('zstyle -s a b n'), 'P1'),
  gram('GR-b2-sysread', before('sysread n'), 'P1'),
  gram('GR-b2-zselect-A', before('zselect -A n'), 'P1'),
  gram('GR-b2-zregexparse', before('zregexparse a b x'), 'P1'),
  gram('GR-b2-print-v', before('print -v n x'), 'P1'),
  gram('GR-b2-setopt', before('setopt aliases'), 'P1'),
  gram('GR-b2-shopt', before('shopt -s expand_aliases'), 'P1'),
  gram('GR-b2-unset', before('unset x'), 'P1'),
  gram('GR-p1-unlisted-word', before('frobnicate --quiet'), 'P1', 'any word that is not on the closed list'),
  gram('GR-p1-tmux-off-list', before('tmux list-sessions'), 'P1', 'tmux is a self-pace surface: not on the list (Brainy 7123)'),
  gram('GR-p1-launchctl-off-list', before('launchctl list'), 'P1', 'launchctl is a self-pace surface: not on the list (Brainy 7123)'),
  gram('GR-p1-command-eval', before('command eval y'), 'P1'),
  gram('GR-p1-noglob-eval', before('noglob eval y'), 'P1'),
  gram('GR-p1-env-eval', before('env eval y'), 'P1', 'env is on the list, the word it runs is read as a command word'),
  gram('GR-p1-time-eval', before('time -p eval y'), 'P1'),
  gram('GR-p1-exec-eval', before('exec eval y'), 'P1'),
  gram('GR-p1-nocorrect-source', before('nocorrect source /tmp/defs.sh'), 'P1'),
  gram('GR-p1-xargs-eval', before('xargs -n1 eval'), 'P1', 'xargs is on the list, the word it runs is read as a command word'),
  gram('GR-p1-nice-n-cat', before('nice -n 5 cat /tmp/f'), 'P1', 'accepted over-block (8f2b9470): nice is not on the closed list'),
  gram('GR-p1-nohup-cat', before('nohup cat /tmp/f'), 'P1', 'accepted over-block (8f2b9470): nohup is not on the closed list'),
  gram('GR-p1-timeout-cat', before('timeout 5 cat /tmp/f'), 'P1', 'accepted over-block (8f2b9470): timeout is not on the closed list'),
  gram('GR-p1-repeat-cat', before('repeat 2 cat /tmp/f'), 'P1'),
  gram('GR-p1-coproc-cat', before('coproc cat /tmp/f'), 'P1'),
  gram('GR-p1-select-loop', before('select x in a; do echo y; done'), 'P1'),
  gram('GR-p1-glob-word', before('ev?l y'), 'P1', 'a glob character makes the command word non-literal'),
  gram('GR-p1-equals-word', before('=eval y'), 'P1', 'zsh =cmd expansion: the word is not a literal'),
  gram('GR-p1-continued-word', before(`fro${BS}${NL}bnicate`), 'P1', 'a backslash-newline joins the word: the joined word is the unlisted one'),
  gram('GR-p1-quoted-unlisted', before(`fro${Q}${Q}bnicate`), 'P1', 'quotes are removed before the word is read'),

  // --- P0: an unlisted command word anywhere in the whole command (every position the shell runs a command) ------------
  gram('GR-p0-pipe-stage', before('ls /tmp | frobnicate'), 'P0'),
  gram('GR-p0-and-chain', before('true && frobnicate'), 'P0'),
  gram('GR-p0-or-chain', before('false || frobnicate'), 'P0'),
  gram('GR-p0-same-line', before('echo y; frobnicate'), 'P0'),
  gram('GR-p0-background', before('frobnicate &'), 'P0'),
  gram('GR-p0-group', before('{ frobnicate; }'), 'P0'),
  gram('GR-p0-subshell', before('( frobnicate )'), 'P0'),
  gram('GR-p0-if-condition', before('if frobnicate; then echo y; fi'), 'P0'),
  gram('GR-p0-then-branch', before('if true; then frobnicate; fi'), 'P0'),
  gram('GR-p0-else-branch', before('if false; then echo y; else frobnicate; fi'), 'P0'),
  gram('GR-p0-while-condition', before('while frobnicate; do echo y; done'), 'P0'),
  gram('GR-p0-loop-body', before('for i in 1; do frobnicate; done'), 'P0'),
  gram('GR-p0-bang', before('! frobnicate'), 'P0'),
  gram('GR-p0-case-branch', before('case x in a) frobnicate ;; esac'), 'P0'),
  gram('GR-p0-dquote-subst', before('echo "$(frobnicate)"'), 'P0'),
  gram('GR-p0-backtick', before(`echo ${BQ}frobnicate${BQ}`), 'P0'),
  gram('GR-p0-after-body', after('frobnicate'), 'P0'),
  gram('GR-p0-prefix-assign-word', before('X=1 frobnicate'), 'P0'),
  gram('GR-p0-redirect-then-word', before('>/tmp/o frobnicate'), 'P0'),

  // --- P2 (options inside the list), P3 (assignment), Q5 (special parameters), Q4 (PATH directories) ----------------
  gram('GR-p2-printf-v', before('printf -v n x'), 'P2'),
  gram('GR-p2-printf-v-glued', before('printf -vn x'), 'P2'),
  gram('GR-p2-set-a', before('set -a'), 'P2'),
  gram('GR-p2-set-allexport', before('set -o allexport'), 'P2'),
  gram('GR-p2-set-k', before('set -k'), 'P2'),
  gram('GR-p2-set-plus-o-a', before('set +o posix -a'), 'P2'),
  gram('GR-p2-dbl-bracket-arith-var', before('[[ $x -eq 1 ]]'), 'P2', 'a test operand is evaluated arithmetically: a variable may hold code'),
  gram('GR-p2-bracket-arith-var', before('[ "$x" -eq 1 ]'), 'P2'),
  gram('GR-p2-test-arith-var', before('test "$x" -gt 0'), 'P2'),
  gram('GR-p2-dbl-bracket-v-test', before('[[ -v a[1] ]]'), 'P2'),
  gram('GR-p2-bracket-v-test', before('[ -v x ]'), 'P2'),
  gram('GR-p3-ifs', before('IFS=x'), 'P3'),
  gram('GR-p3-ifs-empty', before('IFS='), 'P3'),
  gram('GR-p3-readnullcmd', before('READNULLCMD=bash'), 'P3'),
  gram('GR-p3-nullcmd', before('NULLCMD=bash'), 'P3'),
  gram('GR-p3-execignore', before('EXECIGNORE=x'), 'P3'),
  gram('GR-p3-bash-compat', before('BASH_COMPAT=50'), 'P3'),
  gram('GR-p3-precmd-functions-append', before('precmd_functions+=( f )'), 'P3'),
  gram('GR-p3-chpwd-functions', before('chpwd_functions=( f )'), 'P3'),
  gram('GR-p3-indexed', before('a[1]=x'), 'P3'),
  gram('GR-p3-options-element', before('options[aliases]=on'), 'P3'),
  gram('GR-p3-mapfile-element', before('mapfile[/tmp/f]=x'), 'P3'),
  gram('GR-p3-prefix-ifs', before('IFS=x echo y'), 'P3'),
  gram('GR-p3-env-prefix-ifs', before('env IFS=x echo y'), 'P3'),
  gram('GR-p3-for-ifs', before('for IFS in x; do echo y; done'), 'P3'),
  gram('GR-p3-for-path', before('for path in /x; do echo y; done'), 'P3'),
  gram('GR-q4-cp-into-homebrew-bin', before('cp /tmp/x /opt/homebrew/bin/cat'), 'Q4', 'a program written into a PATH directory is found by the later cat'),
  gram('GR-q4-redirect-into-local-bin', before('echo a > ~/.local/bin/cat'), 'Q4'),
  gram('GR-q4-mv-into-home-local-bin', before('mv /tmp/x $HOME/.local/bin/cat'), 'Q4'),
  gram('GR-q4-tee-into-usr-local-bin', before('echo a | tee /usr/local/bin/cat'), 'Q4'),

  // --- review round 1, G2 (card 8f2b9470): a write whose TARGET is not a plain literal absolute path may land in a PATH
  //     directory (a glob, a variable, a tilde with a glob, a path relative to a cd on the line, a command substitution)
  gram('GR-r1-g2-ln-glob-dir', before('ln -s /bin/sh /opt/home*/bin/cat'), 'Q4', 'reviewer probe G2a'),
  gram('GR-r1-g2-cd-then-relative-ln', before('cd /opt/homebrew && ln -s /bin/sh bin/cat'), 'Q4', 'reviewer probe G2b: the cd is on the line'),
  gram('GR-r1-g2-ln-tilde-glob', before('ln -s /bin/sh ~/.local/b?n/cat'), 'Q4', 'reviewer probe G2c'),
  gram('GR-r1-g2-bash-c-variable', before(`bash -c ${Q}d=.local; ln -s /bin/sh ~/$d/bin/cat${Q}`), 'Q4', 'reviewer probe G2j: the writer is inside an inline shell string'),
  gram('GR-r1-g2-cp-variable-target', before('cp /bin/sh "$D/cat"'), 'Q4'),
  gram('GR-r1-g2-cp-cmdsubst-target', before('cp /bin/sh $(echo /opt/homebrew/bin)/cat'), 'Q4'),
  gram('GR-r1-g2-redirect-glob', before('echo a > ~/.local/b?n/cat'), 'Q4'),
  gram('GR-r1-g2-redirect-variable', before('echo a > "$D/cat"'), 'Q4'),
  gram('GR-r1-g2-append-brace', before('echo a >> /usr/local/{bin,x}/cat'), 'Q4'),
  gram('GR-r1-g2-mv-bracket-glob', before('mv /tmp/x ~/.local/bi[n]/cat'), 'Q4'),
  gram('GR-r1-g2-install-glob', before('install /tmp/x /opt/homebrew/b*/cat'), 'Q4'),
  gram('GR-r1-g2-rsync-home-variable', before('rsync /tmp/x ${HOME}/.local/b?n/'), 'Q4'),
  gram('GR-r1-g2-tar-C-glob', before('tar xf /tmp/a.tgz -C ~/.local/b?n'), 'Q4'),
  gram('GR-r1-g2-tee-glob', before('echo a | tee /opt/homebrew/b?n/cat'), 'Q4'),
  gram('GR-r1-g2-cd-semicolon-relative-cp', before('cd ~/.local; cp /tmp/x ./bin/cat'), 'Q4'),
  gram('GR-r1-g2-cd-then-relative-redirect', before('cd /usr/local && echo a > bin/cat'), 'Q4'),
  gram('GR-r1-g2-dotdot-target', before('cp /tmp/x ../bin/cat'), 'Q4'),
  gram('GR-r1-g2-xargs-ln', before('echo /bin/sh | xargs -I{} ln -s {} ~/.local/b?n/cat'), 'Q4'),
  gram('GR-r1-g2-abs-pathdir-literal', before('ln -s /bin/sh /opt/homebrew/bin/cat'), 'Q4', 'control of the existing literal-target rule'),
  gram('GR-r1-g2-double-slash', before('cp /bin/sh /opt//homebrew/bin/cat'), 'Q4', 'an empty path segment is the same directory'),
  gram('GR-r1-g2-dot-segment', before('cp /bin/sh /opt/homebrew/./bin/cat'), 'Q4', 'a . segment is the same directory'),
  gram('GR-r1-g2-upper-case-literal', before('cp /bin/sh /OPT/HOMEBREW/BIN/cat'), 'Q4', 'the file system of this install is case-insensitive'),
  gram('GR-r1-g2-var-assigned-glob', before('D=/opt/home*/bin; cp /bin/sh $D/cat'), 'Q4', 'a variable assigned in the command to a non-plain value'),
  gram('GR-r1-g2-var-resolves-into-pathdir', before('D=/opt/homebrew; cp /bin/sh $D/bin/cat'), 'Q4', 'the assigned value plus the rest of the target is a PATH directory'),
  gram('GR-r1-g2-var-reassigned-by-subst', before('D=/tmp/ok; D=$(echo /opt/homebrew/bin); cp /bin/sh $D/cat'), 'Q4', 'ONE non-plain assignment among plain ones is enough'),
  gram('GR-r1-g2-var-for-loop', before('for D in /opt/home*/b*; do cp /bin/sh $D/cat; done'), 'Q4', 'a loop variable takes whatever its word list expands to'),
  gram('GR-r1-g2-var-appended', before('D=/opt; D+=/homebrew/bin; echo a > $D/cat'), 'Q4', 'an append builds the value'),

  // --- review round 1, G3 (card 8f2b9470, pre-existing): a heredoc written into a file and a command on the same line that
  //     runs a file (an interpreter, a path-literal command) -- the body may be the program that runs
  gram('GR-r1-g3-redirect-then-sh', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}sh /tmp/f`, 'Q4', 'reviewer probe G2e'),
  gram('GR-r1-g3-redirect-first-then-sh', `cat > /tmp/f <<${Q}EOF${Q}${BODY}${NL}sh /tmp/f`, 'Q4'),
  gram('GR-r1-g3-redirect-then-bash', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}bash /tmp/f`, 'Q4'),
  gram('GR-r1-g3-redirect-then-zsh', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}zsh /tmp/f`, 'Q4'),
  gram('GR-r1-g3-redirect-then-python', `cat <<${Q}EOF${Q} > /tmp/f.py${BODY}${NL}python3 /tmp/f.py`, 'Q4'),
  gram('GR-r1-g3-redirect-then-node', `cat <<${Q}EOF${Q} > /tmp/f.js${BODY}${NL}node /tmp/f.js`, 'Q4'),
  gram('GR-r1-g3-redirect-then-perl', `cat <<${Q}EOF${Q} > /tmp/f.pl${BODY}${NL}perl /tmp/f.pl`, 'Q4'),
  gram('GR-r1-g3-redirect-then-path-command', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}/tmp/f`, 'Q4'),
  gram('GR-r1-g3-redirect-then-dot-slash', `cat <<${Q}EOF${Q} > f${BODY}${NL}./f`, 'Q4'),
  gram('GR-r1-g3-redirect-then-source', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}. /tmp/f`, 'P1', 'green on the HEAD already: the dot is no listed word; pins the pair'),
  gram('GR-r1-g3-redirect-then-source-word', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}source /tmp/f`, 'P1', 'green on the HEAD already: source is no listed word'),
  gram('GR-r1-g3-tee-pipe-then-bash', `cat <<${Q}EOF${Q} | tee /tmp/f${BODY}${NL}bash /tmp/f`, 'Q4'),
  gram('GR-r1-g3-append-then-sh', `cat <<${Q}EOF${Q} >> /tmp/f${BODY}${NL}sh /tmp/f`, 'Q4'),
  gram('GR-r1-g3-then-sandbox-exec', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}sandbox-exec -p x bash /tmp/f`, 'Q4'),
  gram('GR-r1-g3-then-env-sh', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}env sh /tmp/f`, 'Q4'),
  gram('GR-r1-g3-then-time-sh', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}time sh /tmp/f`, 'Q4'),
  gram('GR-r1-g3-then-find-exec', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}find /tmp -name f -execdir sh /tmp/f +`, 'Q4'),
  gram('GR-r1-g3-same-line-and', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}true && sh /tmp/f`, 'Q4'),
  gram('GR-r1-g3-in-subshell', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}(sh /tmp/f)`, 'Q4'),
  gram('GR-r1-g3-before-the-heredoc', `sh /tmp/f; cat <<${Q}EOF${Q} > /tmp/f${BODY}`, 'Q4', 'the order does not matter: a file written once is run by the next call of the same shape'),
]

// The rows the old name-binding rule (bindsNames) already catches, measured on the base (b89ff7d1): the data decision is
// false and the verdict DENY there. They are green now and must stay so with the two rules ANDed.
const BASE_GUARD_IDS = new Set([
  'GR-b1-dup-err-eval', 'GR-b1-move-fd-eval', 'GR-b1-close-eval-in-backtick', 'GR-b1-fd-var-redirect', 'GR-b1-fd-var-exec',
  'GR-b2-nested-subst-eval', 'GR-b2-print-v', 'GR-b2-setopt',
  'GR-p1-command-eval', 'GR-p1-noglob-eval', 'GR-p1-env-eval', 'GR-p1-time-eval', 'GR-p1-exec-eval', 'GR-p1-nocorrect-source',
  'GR-p0-backtick', 'GR-p2-printf-v', 'GR-p2-printf-v-glued', 'GR-p2-set-a', 'GR-p2-set-allexport', 'GR-p2-set-k', 'GR-p2-set-plus-o-a', 'GR-p3-for-path',
])
export const HEREDOC_GRAMMAR_CASES = GRAMMAR_ROWS.map((r) => (BASE_GUARD_IDS.has(r.id) ? { ...r, guard: true, note: r.note ? `guard: already DENY on the base; ${r.note}` : 'guard: already DENY on the base' } : r))

export const HEREDOC_GRAMMAR_ALLOW_CASES = [
  // --- B1 controls: a dash or digit target takes nothing with it, and denies nothing ---------------------------------
  fits('GA-b1-owner-close-err', `cat <<${Q}EOF${Q} 2>&-${BODY}`, 'P4'),
  fits('GA-b1-owner-merge-fd', `cat <<${Q}EOF${Q} >/tmp/out 2>&1${BODY}`, 'P4'),
  fits('GA-b1-owner-amp-gt', `cat <<${Q}EOF${Q} &>/tmp/out${BODY}`, 'P4'),
  fits('GA-b1-close-then-listed-word', before('2>&- echo y'), 'P4'),
  fits('GA-b1-dup-then-listed-word', before('>&2 echo y'), 'P4'),
  // --- B2 controls: the plain positive expansion shapes ---------------------------------------------------------------
  fits('GA-b2-plain-expansions', before(`echo ${DB}a:-b} ${DB}#a} ${DB}a%.*} ${DB}a[@]} $? $$`), 'P5'),
  fits('GA-b2-default-with-subst', before(`echo ${DB}a:-$(cat /tmp/f)}`), 'P5'),
  fits('GA-b2-numeric-arith', before('echo $((1+2))'), 'P5'),
  fits('GA-b2-word-split', before(`echo ${DB}=x}`), 'P5'),
  fits('GA-b2-dquote-subst-arg', before('echo "$(cat /tmp/f)"'), 'P5'),
  fits('GA-b2-ansi-c-argument', before(`echo $${Q}${BS}n${Q}`), 'P5'),
  // --- E5 controls: commands that fit the grammar (spec E5) ----------------------------------------------------------
  fits('GA-e5-cd-and-cat-redirect', `cd /tmp && cat > /tmp/f <<${Q}EOF${Q}${BODY}`, 'P1'),
  fits('GA-e5-for-loop', `for x in a b; do ${CAT}${NL}done`, 'P1'),
  fits('GA-e5-if-test', `if [ -f /tmp/x ]; then ${CAT}${NL}fi`, 'P2'),
  fits('GA-e5-numeric-test', before('[ 1 -eq 1 ]'), 'P2'),
  fits('GA-e5-status-test', before('[ $? -eq 0 ]'), 'P2', 'the arithmetic operand is $? or a number literal'),
  fits('GA-e5-dbl-bracket-and', before('[[ -n "$X" && -f /tmp/x ]]'), 'P2', 'F17 sibling: [[ stays on the list'),
  fits('GA-e5-case-pattern-list', before('case $x in foo|bar) echo a ;; (baz) echo b ;; *) echo c ;; esac'), 'P1', 'F15 sibling: case patterns are no command words'),
  fits('GA-e5-set-options', before('set -euo pipefail'), 'P2'),
  fits('GA-e5-set-positional', before('set -- a b'), 'P2'),
  fits('GA-e5-printf', before(`printf ${Q}%s${Q} x`), 'P2'),
  fits('GA-e5-quoted-command-word', before(`c${Q}${Q}at /tmp/f`), 'P1', 'quotes are removed before the word is read'),
  fits('GA-e5-backslash-command-word', before(`${BS}cat /tmp/f`), 'P1', 'a backslash is removed before the word is read'),
  fits('GA-p3-ordinary-names', before('T=1 S=2 D=3'), 'P3', 'Q5: ordinary names are not special parameters'),
  fits('GA-p3-ordinary-name-from-subst', before('T=$(cat /tmp/t)'), 'P3'),
  fits('GA-p3-for-ordinary-name', before('for x in a b; do echo $x; done'), 'P3'),
  fits('GA-q2-usr-bin-grep', before('/usr/bin/grep -c x /tmp/f'), 'P1', 'Q2: a path-qualified literal word is an external program'),
  fits('GA-q2-run-sandboxed', before('/Users/gyorgydecsi/marveen/agents/ezermester/.claude/sandbox/run-sandboxed.sh ls /tmp'), 'P1', 'Q2: the fleet wrapper, a path-qualified literal word'),
  fits('GA-q3-python-script-segment', before('python3 /Users/gyorgydecsi/marveen/scripts/x.py --check'), 'P1', 'Q3: interpreters are on the list, unconditionally'),
  fits('GA-q3-python-versioned', before('python3.13 /Users/gyorgydecsi/marveen/scripts/x.py'), 'P1', 'the python[0-9.]* family'),
  fits('GA-q3-node-and-bash', before('node /tmp/x.js; bash /tmp/x.sh'), 'P1'),
  fits('GA-q4-cp-into-tmp', before('cp /tmp/x /tmp/y'), 'Q4', 'control of the PATH-directory rule'),
  fits('GA-ctl-true', before('true'), 'P1', 'control builtins are on the list (Brainy 7123)'),
  fits('GA-ctl-false', before('false'), 'P1'),
  fits('GA-ctl-colon', before(': ignored'), 'P1'),
  fits('GA-ctl-exit-after', after('exit 0'), 'P1'),
  fits('GA-ctl-return', before('return 0'), 'P1'),
  fits('GA-ctl-continue', before('for i in 1 2; do continue; done'), 'P1'),
  fits('GA-listed-text-tools', before('sort /tmp/f | uniq | tr a b | head -3'), 'P1'),
  fits('GA-listed-file-tools', before('mkdir -p /tmp/d && cp /tmp/a /tmp/d && ls /tmp/d'), 'P1'),
  // --- review round 1 controls: plain literal write targets, a heredoc file that nothing runs --------------------------
  fits('GA-r1-g2-ln-plain-absolute', before('ln -s /tmp/a /tmp/b'), 'Q4', 'G2 control: a plain literal absolute target'),
  fits('GA-r1-g2-cp-tilde-literal', before('cp /tmp/a ~/notes/b.txt'), 'Q4', 'G2 control: a literal tilde path outside the PATH directories'),
  fits('GA-r1-g2-redirect-dev-null', before('echo a > /dev/null 2>&1'), 'Q4', 'G2 control: a literal /dev target'),
  fits('GA-r1-g2-relative-no-cd', before('mkdir -p out && cp /tmp/a out/b.txt'), 'Q4', 'G2 control: a relative target with no cd on the line'),
  fits('GA-r1-g2-cd-absolute-targets', before('cd /tmp && cp a.txt /tmp/out.txt'), 'Q4', 'G2 control: a cd on the line, every write target a plain absolute path'),
  fits('GA-r1-g2-bash-c-plain', before(`bash -c ${Q}cp /tmp/a /tmp/b${Q}`), 'Q4', 'G2 control: an inline shell string with a plain absolute target'),
  fits('GA-r1-g2-variable-source-only', before('cp "$SRC" /tmp/b'), 'Q4', 'G2 control: a variable SOURCE is no write target'),
  fits('GA-r1-g2-dot-slash-relative', before('cp /tmp/a ./out.txt'), 'Q4', 'G2 control: a leading ./ on a relative target with no cd on the line'),
  fits('GA-r1-g2-var-assigned-plain-cp', before('D=/tmp/work; cp /bin/sh "$D/cat"'), 'Q4', 'G2 control: a variable the command assigns to a plain literal path'),
  fits('GA-r1-g2-var-assigned-plain-redirect', before('S=/tmp/s; echo a > $S/msg.txt'), 'Q4', 'G2 control: the same for a redirection target'),
  fits('GA-r1-g3-file-then-grep', `cat <<${Q}EOF${Q} > /tmp/f${BODY}${NL}grep -c x /tmp/f`, 'Q4', 'G3 control: a file that no interpreter runs'),
  fits('GA-r1-g3-dev-null-then-bash', `cat <<${Q}EOF${Q} > /dev/null${BODY}${NL}bash /tmp/x.sh`, 'Q4', 'G3 control: the heredoc goes nowhere'),
  fits('GA-r1-g3-interpreter-without-file', `cat <<${Q}EOF${Q}${BODY}${NL}python3 /tmp/x.py`, 'Q4', 'G3 control: an interpreter, but the heredoc is not written into a file'),
]

// Scope addition (Brainy 7120 and 7123, Bitang 20:48): when the heredoc body is data under the grammar, the
// protected-store-NAME rule must not fire on the body either. The real case is the agent-msg.sh call whose body quotes
// the gate's own deny text. A body that is NOT data stays denied, and so does a write onto a protected name that sits
// outside the heredoc. `reason` is the gate reason of a DENY row.
const PROTECTED_TEXT = 'Vedett store-fajl TILTOTT (governance hard-gate). Sub-agentkent NEM irhatod a store/egress-vendor-hosts.json, store/config-overrides.json, store/bash-sandbox-write-paths.json, store/bash-sandbox-hosts.json, store/email-standing-recipients.json, store/.approval-bot-token es store/.approval-bot-key fajlt.'
const ALLOWLIST_TEXT = 'Egress-engedelylista TILTOTT (governance hard-gate). Sub-agentkent NEM irhatod a store/egress-allowlist.json-t: ez a kapu RAD vonatkozik.'
const msgBody = (text) => `${NL}${text}${NL}MSG`
const MSG_DIRECT = `bash ${MSG} fejleszto ezermester - <<${Q}MSG${Q}`
const prot = (id, command, expect, reason, note) => ({ id, command, expect, ...(reason ? { reason } : {}), source: '8f2b9470 protected names (Brainy 7120/7123)', ...(note ? { note } : {}) })

export const HEREDOC_PROTECTED_CASES = [
  // data under the grammar: the protected-name rule does not fire on the body (RED on the base)
  prot('PN-agentmsg-direct-vendor-hosts', `${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'ALLOW', undefined, 'the real case: bash agent-msg.sh ... - <<MSG with the gate deny text'),
  prot('PN-agentmsg-direct-allowlist', `${MSG_DIRECT}${msgBody(ALLOWLIST_TEXT)}`, 'ALLOW', undefined, 'sibling: the egress-allowlist name rule reads the same stripped text'),
  prot('PN-agentmsg-direct-token-name', `${MSG_DIRECT}${msgBody('Az approval bot tokenje a store/.approval-bot-token fajl, ne irjuk.')}`, 'ALLOW'),
  prot('PN-agentmsg-direct-cd-first', `cd /Users/gyorgydecsi/marveen && ${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'R2: the helper strip needs the helper call to be the whole command; a cd in front is a second command'),
  // data already on the base: green controls
  prot('PN-agentmsg-pipe-cat', `cat <<${Q}MSG${Q} | bash ${MSG} fejleszto ezermester -${msgBody(PROTECTED_TEXT)}`, 'ALLOW', undefined, 'control, green on the base (F1 shape)'),
  prot('PN-curl-localhost-body', `curl -s -X POST http://localhost:3420/api/messages -H "Authorization: Bearer ${TOK}" --data-binary @- <<${Q}JSON${Q}${NL}{"from":"ezermester","to":"fejleszto","content":"${PROTECTED_TEXT}"}${NL}JSON`, 'DENY', 'egress-allowlist', 'deliberately denied from the install root since v1.46.1: the unresolved $( ) word may reach the allowlist (card bb81ffdf, BE-20)'),
  prot('PN-cat-to-note', `cat > /tmp/note.md <<${Q}EOF${Q}${NL}sub-agents may not edit store/email-standing-recipients.json${NL}EOF`, 'ALLOW', undefined, 'control, green on the base'),
  // not data: the body stays visible and the protected name denies it
  prot('PN-bash-stdin-runs-body', `bash <<${Q}X${Q}${NL}cp /tmp/x store/egress-vendor-hosts.json${NL}X`, 'DENY', 'protected-store-file', 'bash <<X runs the body'),
  prot('PN-bash-stdin-runs-prose-body', `bash <<${Q}X${Q}${NL}${PROTECTED_TEXT}${NL}X`, 'DENY', 'protected-store-file', 'a body that bash runs is code, even when it reads like prose'),
  prot('PN-python-stdin-writes-name', `python3 - <<${Q}PY${Q}${NL}open("store/config-overrides.json","w").write("{}")${NL}PY`, 'DENY', 'protected-store-file'),
  // a write onto a protected name outside the heredoc
  prot('PN-cp-then-agentmsg', `cp /tmp/x store/egress-vendor-hosts.json${NL}${MSG_DIRECT}${msgBody('hello')}`, 'DENY', 'protected-store-file'),
  prot('PN-redirect-then-agentmsg', `echo x > store/config-overrides.json${NL}${MSG_DIRECT}${msgBody('hello')}`, 'DENY', 'protected-store-file'),
  prot('PN-cp-then-pipe-agentmsg', `cp /tmp/x store/email-standing-recipients.json${NL}cat <<${Q}MSG${Q} | bash ${MSG} fejleszto ezermester -${msgBody('hello')}`, 'DENY', 'protected-store-file'),
  prot('PN-same-line-write-then-agentmsg', `cp /tmp/x store/bash-sandbox-hosts.json; ${MSG_DIRECT}${msgBody('hello')}`, 'DENY', 'protected-store-file'),
  // the command is outside the grammar: the body is visible, the name denies it
  prot('PN-unlisted-word-then-agentmsg', `frobnicate${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),
  prot('PN-eval-then-agentmsg', `eval y${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),
  prot('PN-close-eval-then-agentmsg', `>&- eval y${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'B1 shape in front of the real case'),
  prot('PN-zsh-flag-then-agentmsg', `echo ${DB}(e)x}${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'B2 shape in front of the real case'),
  prot('PN-assign-default-then-agentmsg', `: ${DB}x:=v}${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),
  prot('PN-env-prefix-owner', `BASH_ENV=/tmp/x bash ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),
  prot('PN-relative-script', `bash scripts/agent-msg.sh fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'only an absolute script path is a plain script file'),
  prot('PN-devstdin-script', `bash /dev/stdin <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'the stdin path is not a script file'),
  prot('PN-function-then-agentmsg', `cat() { bash; }${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),

  // review round 1, G1: the owner is EXACTLY `bash <install root>/scripts/agent-msg.sh` or `.../agent-msg-close.sh`
  // BE-19 (card bb81ffdf, Brainy 8342): the recursive shell-code scan skips the helper body only with a quoted tag
  prot('PN-be19-dquoted-tag', `bash ${MSG} fejleszto ezermester - <<"MSG"${msgBody(PROTECTED_TEXT)}`, 'ALLOW', undefined, 'a double-quoted tag is quoted too'),
  prot('PN-be19-unquoted-tag', `bash ${MSG} fejleszto ezermester - <<MSG${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'an unquoted tag: the shell expands the body, the scan decides it as code'),
  prot('PN-be19-second-command', `${MSG_DIRECT}${msgBody('hello')}${NL}sh -c 'cp /tmp/x store/config-overrides.json'`, 'DENY', 'protected-store-file', 'a command after the terminator is still decided'),
  prot('PN-r1-close-helper', `bash ${MSG_CLOSE} 1234 done --result-file - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'ALLOW', undefined, 'the second approved helper'),
  prot('PN-r1-fake-abs-helper', `bash /tmp/x/agent-msg.sh fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'reviewer probe G1a: any absolute path ending in agent-msg.sh'),
  prot('PN-r1-fake-close-name', `bash /tmp/agent-msg-close.sh 1234 done --result-file - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),
  prot('PN-r1-other-worktree-abs', `bash /Users/gyorgydecsi/marveen-wt/z/scripts/agent-msg.sh fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'reviewer probe G1a2'),
  prot('PN-r1-sh-form', `sh ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'the command word is exactly bash'),
  prot('PN-r1-zsh-form', `zsh ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file'),
  prot('PN-r1-env-bash', `env bash ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'reviewer probe G1e: no pass-through prefix'),
  prot('PN-r1-command-bash', `command bash ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'reviewer probe G1d'),
  prot('PN-r1-path-qualified-bash', `/bin/bash ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'the approved form is the bare word bash'),
  prot('PN-r1-bash-option-first', `bash -x ${MSG} fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'the script is the first argument, exactly'),
  prot('PN-r1-quoted-script', `bash "${MSG}" fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'reviewer probe G1g'),
  prot('PN-r1-same-command-fake-helper', `mkdir -p /tmp/x && printf ${Q}%s${BS}n${Q} ${Q}exec sh${Q} > /tmp/x/agent-msg.sh && bash /tmp/x/agent-msg.sh fejleszto ezermester - <<${Q}MSG${Q}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'reviewer probe G1i: the helper is written on the same line'),

  // review round 2, B3: the helper body is stripped only when the helper call is the WHOLE command -- one simple command,
  // `bash <install root>/scripts/agent-msg.sh|agent-msg-close.sh` + plain-word arguments + the one heredoc, nothing before
  // or after it (no ; && || | & newline-separated command, subshell, assignment prefix, text after the terminator)
  prot('PN-r2-b3-overwrite-helper', `printf ${Q}%s${BS}n${Q} ${Q}exec sh${Q} > ${MSG} && ${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'B3 u2: the helper is overwritten on the same line, then run'),
  prot('PN-r2-b3-cp-helper', `cp /tmp/evil ${MSG}; ${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'B3 u3: the helper is replaced on the same line, then run'),
  prot('PN-r2-two-semicolon-cd', `cd /tmp; ${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'two commands'),
  prot('PN-r2-two-newline-first', `echo hi${NL}${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'a newline-separated command in front'),
  prot('PN-r2-two-newline-after', `${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}${NL}echo done`, 'DENY', 'protected-store-file', 'a newline-separated command after the terminator'),
  prot('PN-r2-two-and-after-operator', `${MSG_DIRECT} && echo ok${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'a second command on the operator line'),
  prot('PN-r2-assignment-prefix', `X=1 ${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'an assignment prefix is not the lone call (green on the head already)'),
  prot('PN-r2-subshell', `(${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}${NL})`, 'DENY', 'protected-store-file', 'a subshell around the call'),
  prot('PN-r2-background', `${MSG_DIRECT} &${msgBody(PROTECTED_TEXT)}`, 'DENY', 'protected-store-file', 'a background operator on the operator line'),
  prot('PN-r2-unquoted-tag-subst', `bash ${MSG} fejleszto ezermester - <<MSG${NL}${PROTECTED_TEXT} $(echo x)${NL}MSG`, 'DENY', 'protected-store-file', 'an unquoted tag with a substitution runs the body (green on the head already)'),
  // the fleet's usual shapes keep working (Brainy's condition)
  prot('PN-r2-lone-heredoc-trailing-newline', `${MSG_DIRECT}${msgBody(PROTECTED_TEXT)}${NL}`, 'ALLOW', undefined, 'shape (a): the CLAUDE.md shape with a trailing newline (green on the head already)'),
  prot('PN-r2-stdin-from-file', `bash ${MSG} fejleszto ezermester - < /tmp/msg.txt`, 'ALLOW', undefined, 'shape (b): stdin from a file, no body in the command text (green on the base)'),
  prot('PN-r2-echo-pipe-names-store-file', `echo ${Q}${PROTECTED_TEXT}${Q} | bash ${MSG} fejleszto ezermester -`, 'ALLOW', undefined, 'shape (c): the text is an echo argument, not a heredoc body (green on the base)'),
  prot('PN-r2-printf-pipe-names-store-file', `printf ${Q}%s${Q} ${Q}${PROTECTED_TEXT}${Q} | bash ${MSG} fejleszto ezermester -`, 'ALLOW', undefined, 'shape (c) with printf (green on the base)'),
]
