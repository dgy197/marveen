#!/bin/bash
# Card 8bf2b58e (S2a): scripts/vault-get.sh, the shell callers' signed Vault read.
#
# vault-get.sh must:
#   - print the value of ONE secret on stdout (one trailing newline) and nothing else there;
#   - hand the id to scripts/vault-resolve.mjs as one NAME=id line, and pass its exit codes through
#     (2 usage/malformed, 3 missing, 4 refused, 5 unreachable in enforce), 6 when node is missing;
#   - never put the value on stderr, and refuse an id with a line break before the resolver runs;
#   - keep a value that itself contains "=" whole.
# And the shell/Python callers moved to it must carry no bare GET /api/vault/<id> any more.
#
# Hermetic: the resolver is a stub (scripts/vault-resolve.mjs in a throwaway install, fake values only),
# so no dashboard, no Vault and no network is involved.
#
# Run:  bash scripts/__tests__/vault-get.test.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
FAILS=0; N=0
ok() { N=$((N+1)); if [ "$2" = "0" ]; then echo "PASS  $1"; else echo "FAIL  $1${3:+  -- $3}"; FAILS=$((FAILS+1)); fi; }
yes_if() { if eval "$1"; then echo 0; else echo 1; fi; }

SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/vault-get-test.XXXXXX")"
trap 'rm -rf "$SANDBOX"' EXIT
INST="$SANDBOX/install"
mkdir -p "$INST/scripts"
cp "$ROOT/scripts/vault-get.sh" "$INST/scripts/vault-get.sh"

# Stub resolver: logs the stdin it got, then plays the outcome STUB_MODE names.
cat > "$INST/scripts/vault-resolve.mjs" <<'STUB'
import { appendFileSync } from 'node:fs'
let data = ''
process.stdin.setEncoding('utf-8')
process.stdin.on('data', c => { data += c })
process.stdin.on('end', () => {
  appendFileSync(process.env.STUB_LOG, data)
  const eq = data.indexOf('=')
  const name = data.slice(0, eq)
  const id = data.slice(eq + 1).trim()
  const mode = process.env.STUB_MODE || 'ok'
  if (mode === 'ok') { process.stdout.write(`${name}=${process.env.STUB_VALUE}\n`); process.exit(0) }
  if (mode === 'missing') { process.stderr.write(`vault-resolve: no secret in the vault for label: ${id}\n`); process.exit(3) }
  if (mode === 'refused') { process.stderr.write(`vault-resolve: refused: signed identity required: ${id}\n`); process.exit(4) }
  if (mode === 'unreachable') { process.stderr.write('vault-resolve: the dashboard could not be reached; VAULT_ACL_MODE=enforce\n'); process.exit(5) }
  if (mode === 'malformed') { process.stderr.write('vault-resolve: malformed line\n'); process.exit(2) }
  process.exit(99)
})
STUB

FAKE_VALUE="fake-secret-$$-Zq9"
STUB_LOG="$SANDBOX/resolver-stdin.log"
OUT="$SANDBOX/out.txt"; ERR="$SANDBOX/err.txt"

# run_get <mode> <args...>: vault-get.sh in the throwaway install, stub resolver in the given mode.
run_get() {
  local mode="$1"; shift
  : > "$STUB_LOG"
  STUB_MODE="$mode" STUB_VALUE="${STUB_VALUE_OVERRIDE:-$FAKE_VALUE}" STUB_LOG="$STUB_LOG" \
    bash "$INST/scripts/vault-get.sh" "$@" > "$OUT" 2> "$ERR"
  RC=$?
}
has() { grep -qF -- "$2" "$1"; }

# ---- 1. happy path ----
run_get ok SOME_LABEL
ok "happy path exits 0" "$RC" "rc=$RC"
ok "stdout is the value and one newline, nothing else" "$(yes_if '[ "$(cat "$OUT")" = "$FAKE_VALUE" ] && [ "$(wc -l < "$OUT" | tr -d " ")" = 1 ]')" "$(cat "$OUT")"
ok "stderr is empty on success" "$(yes_if '[ ! -s "$ERR" ]')"
ok "the resolver got exactly one V=<id> line" "$(yes_if '[ "$(cat "$STUB_LOG")" = "V=SOME_LABEL" ]')" "$(cat "$STUB_LOG")"

# ---- 2. an id with spaces and a value with "=" ----
run_get ok "APPLE APP SPECIFIKUS PASS"
ok "an id with spaces reaches the resolver whole" "$(yes_if '[ "$(cat "$STUB_LOG")" = "V=APPLE APP SPECIFIKUS PASS" ]')" "$(cat "$STUB_LOG")"
STUB_VALUE_OVERRIDE="abc=def==ghi"
run_get ok SOME_LABEL
unset STUB_VALUE_OVERRIDE
ok "a value containing = comes back whole" "$(yes_if '[ "$(cat "$OUT")" = "abc=def==ghi" ]')" "$(cat "$OUT")"

# ---- 3. the resolver's exit codes pass through, no value on stdout ----
for pair in "missing:3" "refused:4" "unreachable:5" "malformed:2"; do
  mode="${pair%%:*}"; want="${pair##*:}"
  run_get "$mode" SOME_LABEL
  ok "resolver '$mode' -> exit $want" "$(yes_if '[ "$RC" = "$want" ]')" "rc=$RC"
  ok "resolver '$mode' -> stdout empty" "$(yes_if '[ ! -s "$OUT" ]')"
  ok "resolver '$mode' -> the value is nowhere in stdout or stderr" "$(yes_if '! has "$OUT" "$FAKE_VALUE" && ! has "$ERR" "$FAKE_VALUE"')"
done
run_get missing SOME_LABEL
ok "missing: stderr names the label" "$(yes_if 'has "$ERR" SOME_LABEL')" "$(cat "$ERR")"

# ---- 4. usage ----
run_get ok
ok "no argument -> exit 2, resolver not run" "$(yes_if '[ "$RC" = 2 ] && [ ! -s "$STUB_LOG" ]')" "rc=$RC"
run_get ok ""
ok "empty id -> exit 2, resolver not run" "$(yes_if '[ "$RC" = 2 ] && [ ! -s "$STUB_LOG" ]')" "rc=$RC"
run_get ok one two
ok "two arguments -> exit 2, resolver not run" "$(yes_if '[ "$RC" = 2 ] && [ ! -s "$STUB_LOG" ]')" "rc=$RC"
run_get ok "$(printf 'A\nSECOND=other')"
ok "an id with a line break -> exit 2, resolver not run" "$(yes_if '[ "$RC" = 2 ] && [ ! -s "$STUB_LOG" ]')" "rc=$RC"
ok "stdout stays empty on a usage error" "$(yes_if '[ ! -s "$OUT" ]')"

# ---- 5. no node: its own code, not a silent success ----
: > "$STUB_LOG"
env -i HOME="$SANDBOX/nohome" PATH="/nonexistent-bin" /bin/bash "$INST/scripts/vault-get.sh" SOME_LABEL > "$OUT" 2> "$ERR"
RC=$?
# (a node under /usr/local, /usr/bin or /opt/homebrew is a legitimate fallback; then the stub needs STUB_LOG, so only
# the "no node anywhere" outcome is asserted when the fallbacks are absent.)
if [ ! -x /usr/local/bin/node ] && [ ! -x /usr/bin/node ] && [ ! -x /opt/homebrew/bin/node ]; then
  ok "no node anywhere -> exit 6" "$(yes_if '[ "$RC" = 6 ]')" "rc=$RC"
else
  echo "SKIP  no node anywhere -> exit 6 (a fallback node exists on this host)"
fi

# ---- 6. static ----
ok "bash -n passes" "$(yes_if 'bash -n "$ROOT/scripts/vault-get.sh"')"
ok "vault-get.sh has no set -x and no echo of the value" "$(yes_if '! grep -Eq "set -[a-z]*x|xtrace" "$ROOT/scripts/vault-get.sh"')"
for f in scripts/pre-pr-review.sh scripts/supabase-q.sh scripts/supabase-logs.py scripts/support-mail/lib.py \
         scripts/support-mail/entitlement.py scripts/prechecks/feszek_gmail_triazs_precheck.py \
         scripts/prechecks/icloud_olvasatlan_precheck.py; do
  ok "$f: no bare GET /api/vault/<id> left" "$(yes_if '! grep -q "/api/vault/" "$ROOT/$f"')"
done
ok "pre-pr-review.sh reads the vault through vault-get.sh" "$(yes_if 'grep -q "scripts/vault-get.sh" "$ROOT/scripts/pre-pr-review.sh"')"
ok "supabase-q.sh reads the vault through vault-get.sh" "$(yes_if 'grep -q "scripts/vault-get.sh" "$ROOT/scripts/supabase-q.sh"')"
for f in scripts/supabase-logs.py scripts/support-mail/lib.py scripts/support-mail/entitlement.py \
         scripts/prechecks/feszek_gmail_triazs_precheck.py scripts/prechecks/icloud_olvasatlan_precheck.py; do
  ok "$f: reads through vault_client" "$(yes_if 'grep -q "vault_client" "$ROOT/$f"')"
done

echo
echo "$((N-FAILS))/$N passed"
[ "$FAILS" = 0 ]
