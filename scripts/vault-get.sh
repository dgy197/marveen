#!/bin/bash
# vault-get.sh <secret-id>: print the value of ONE Vault secret on stdout.
#
# Card 8bf2b58e (S2a). The shell callers used to GET /api/vault/<id> with the bare shared dashboard
# token. This reads through scripts/vault-resolve.mjs instead, which signs the read with the agent's
# send key (scripts/vault-dashboard-client.mjs), so the dashboard can tell the agent from a bare
# shared-token caller.
#
# Output: the value, one trailing newline, on stdout only. Nothing else goes to stdout, and the value
# never goes anywhere else (no argv, no log, no stderr). The resolver's own stderr lines name the LABEL
# only, never a value; they are passed through.
#
# Exit codes (the resolver's, passed through):
#   0  resolved
#   2  usage (no id, more than one argument, an id with a line break) or a malformed resolver line
#   3  no secret for this id
#   4  refused (allowlist, signed identity required, or an ssh-key- id)
#   5  the dashboard was unreachable and VAULT_ACL_MODE=enforce
#   6  node was not found (this script's own code)
set -uo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: vault-get.sh <secret-id>" >&2
  exit 2
fi
ID="$1"
# The id becomes one NAME=id line on the resolver's stdin: a line break would smuggle in a second line.
case "$ID" in
  *$'\n'* | *$'\r'*) echo "vault-get: the secret id must not contain a line break" >&2; exit 2 ;;
esac

# PATH first; a systemd --user timer or a LaunchAgent inherits a thin PATH, hence the fallbacks.
NODE_BIN="$(command -v node 2>/dev/null || true)"
if [ -z "$NODE_BIN" ]; then
  for candidate in "${HOME:-/nonexistent}/.local/bin/node" /usr/local/bin/node /usr/bin/node /opt/homebrew/bin/node; do
    if [ -x "$candidate" ]; then NODE_BIN="$candidate"; break; fi
  done
fi
if [ -z "$NODE_BIN" ]; then
  echo "vault-get: node not found" >&2
  exit 6
fi

# FAIL-CLOSED (card 8bf2b58e, Brainy 11788): VAULT_ACL_MODE=enforce for the resolver process only, so an
# unreachable dashboard or a missing token file is exit 5 / non-zero and never a local vault read. The
# server ignores this variable; it only switches off vault-resolve.mjs's local fallback.
OUT="$(printf 'V=%s\n' "$ID" | VAULT_ACL_MODE=enforce "$NODE_BIN" "$ROOT/scripts/vault-resolve.mjs")"
RC=$?
if [ "$RC" -ne 0 ]; then
  OUT=""
  exit "$RC"
fi
# One line "V=<value>": drop the name. (A value that is itself multi-line stays whole.)
printf '%s\n' "${OUT#V=}"
OUT=""
