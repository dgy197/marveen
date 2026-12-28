#!/bin/bash
# The startup guard of channels.sh against a fake tmux (card a719cfbd).
# The guard block is cut out of channels.sh and run as it stands; channels.sh
# itself never runs. CHANNELS_UNDER_TEST points it at another copy (the base).
# Run: bash scripts/__tests__/channels-boot-guard.test.sh
set -u
PASS=0; FAIL=0
eq() { if [ "$3" = "$2" ]; then PASS=$((PASS + 1)); echo "  PASS: $1"; else FAIL=$((FAIL + 1)); echo "  FAIL: $1 -- expected: $2, got: $3"; fi; }

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHANNELS="${CHANNELS_UNDER_TEST:-$ROOT/scripts/channels.sh}"
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

{ sed -n '/^_answer_accept_dialog() {/,/^}/p' "$CHANNELS"
  sed -n '/^_eperm_restarted=0$/,/^unset _eperm_restarted/p' "$CHANNELS"; } > "$TMPD/guard.sh"
eq "the guard block is found in channels.sh" "1 1" \
  "$(grep -c '^while \[ "\$i" -lt' "$TMPD/guard.sh") $(grep -c '^unset _eperm_restarted' "$TMPD/guard.sh")"

cat > "$TMPD/tmux" <<'FAKE'
#!/bin/bash
echo "$*" >> "$FAKE_DIR/log"
case "$1" in
  capture-pane)
    n=$(( $(cat "$FAKE_DIR/count" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FAKE_DIR/count"
    f="$FAKE_DIR/frame-$n"; [ -f "$f" ] || f="$FAKE_DIR/frame-last"
    cat "$f" ;;
  display-message) echo "${FAKE_DEAD:-0}" ;;
esac
exit 0
FAKE
chmod +x "$TMPD/tmux"

# run <frames...>: the guard over the given screens (the last one repeats).
run() {
  FAKE_DIR="$TMPD/case$RANDOM$RANDOM"; mkdir -p "$FAKE_DIR"; export FAKE_DIR
  local i=0 f
  for f in "$@"; do i=$((i + 1)); printf '%s\n' "$f" > "$FAKE_DIR/frame-$i"; cp "$FAKE_DIR/frame-$i" "$FAKE_DIR/frame-last"; done
  ( sleep() { :; }; mktemp() { mkdir -p "$FAKE_DIR/start"; echo "$FAKE_DIR/start"; }
    TMUX="$TMPD/tmux"; SESSION=main-channels; INSTALL_DIR="$ROOT"; STATE_ENV_VAR=NOPE; _AKM_ENV_UNSET=""
    AUTH_PANE_ENV=""; KEY_UNSET_ENV=""; STATE_DIR_ENV=""; MCP_BATCH_ENV=""; CFG_ENV=""; AUTH_POST_ENV=""
    CUSTOM_PROVIDER_ENV=""; GROMZO_ENV=""; CLAUDE=claude; EXTRA_SETTINGS_FLAG=""; MODEL_FLAG=""; CHANNELS_ARG=""
    CHANNELS_BOOT_GUARD_S=8
    . "$TMPD/guard.sh" ) > /dev/null 2> "$FAKE_DIR/err"
}
kills()    { grep -c '^kill-session' "$FAKE_DIR/log"; }
news()     { grep -c '^new-session' "$FAKE_DIR/log"; }
captures() { grep -c '^capture-pane' "$FAKE_DIR/log"; }
keys()     { grep -c '^send-keys' "$FAKE_DIR/log"; }

BOX=$'────────────────────\n❯ \n────────────────────\n  Opus | ctx 3%\n  ⏵⏵ bypass permissions on (shift+tab to cycle)'
WORKING=$'● Bash(tail suites.log)\n  ⎿  PermissionError: [Errno 1] Operation not permitted: /x\n     EPERM\n'"$BOX"
CRASH=$'Error: EPERM: operation not permitted, watch\n    at FSWatcher'
TRUST=$'Quick safety check:\n❯ No, exit\n  Yes, I trust this folder'
TRUST_RULE=$'Yes, I trust this folder\n❯ No, exit\n────────────────────'

run "loading" "$BOX" "$WORKING"
eq "2026-12-28: error text in a working session does not kill it" "0 0" "$(kills) $(news)"
run "$WORKING"
eq "...not even when it is on the first screen the guard sees" "0 0" "$(kills) $(news)"
eq "...and the guard ends there" "1" "$(captures)"
run "$CRASH" "$BOX"
eq "a launch that fails with EPERM still falls back, once" "1 1" "$(kills) $(news)"
eq "...and says that the gates do not run there" "1" "$(grep -c 'gates do NOT run' "$FAKE_DIR/err")"
run "$CRASH"
eq "...only once when the second start fails too" "1 1" "$(kills) $(news)"
export FAKE_DEAD=1; run "$BOX"$'\nEPERM'; unset FAKE_DEAD
eq "a dead process with a box left on screen is a failed launch" "1 1" "$(kills) $(news)"
run "$TRUST" "$BOX"
eq "the trust dialog is still answered (Down, Enter)" "2" "$(keys)"
run "$TRUST_RULE" "$BOX"
eq "a dialog whose cursor row meets a rule is not a started session" "2" "$(captures)"

echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
