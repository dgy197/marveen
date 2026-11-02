#!/bin/bash
# scripts/sms/seeme-send.py: one approval = one SMS (APPROVALCONSUME1022).
# Before this, check_approval only read status=approved, so the same approval id
# could send any number of messages. Now the script consumes the approval
# (POST /api/approvals/<id>/consume) right before the send and sends only on 200.
#
# Hermetic: a fake dashboard and a fake SeeMe gateway run on a free loopback port
# in a throwaway dir; the real store/ is never read or written. Every request the
# fakes see is appended to one ordered log, so the test can tell WHICH calls went
# out and in WHAT order.
#
# The last section re-runs the replay case on a copy with the consume call removed
# and expects the test to catch it (two SMS for one approval).
#
# Run: bash scripts/__tests__/seeme-send-consume.test.sh
set -u
INSTALL_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$INSTALL_DIR/scripts/sms/seeme-send.py"

FAILED=0
pass(){ echo "  PASS  $*"; }
fail(){ echo "  FAIL  $*"; FAILED=1; }

FIX="$(mktemp -d "${TMPDIR:-/tmp}/seeme-consume-XXXX")"
SERVER_PID=""
cleanup(){ [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; rm -rf "$FIX"; }
trap cleanup EXIT

EXT="36301234567"
APPROVAL="11111111-1111-4111-8111-111111111111"
APPROVAL2="22222222-2222-4222-8222-222222222222"
APPROVAL3="33333333-3333-4333-8333-333333333333"
GONE="00000000-0000-4000-8000-000000000404"
ANCHOR="$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps({"kind":"sms","number":sys.argv[1],"text":"teszt uzenet"},ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()).hexdigest())' "$EXT")"
REQLOG="$FIX/requests.log"
: > "$REQLOG"

# The fake: GET /api/approvals/<id> answers an approved external_message row naming
# $EXT; POST .../consume says 200 once per id, then 409 already_consumed (the real
# conditional write, in miniature); /gateway answers a SeeMe success. "gone-404"
# is an unknown approval for the consume step only.
cat > "$FIX/fake.py" <<'PY'
import hashlib, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log_path, port_file, ext = sys.argv[1], sys.argv[2], sys.argv[3]
consumed = set()
PAYLOAD = json.dumps({"kind": "sms", "number": ext, "text": "teszt uzenet"}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
ANCHOR = hashlib.sha256(PAYLOAD.encode("utf-8")).hexdigest()
lock = threading.Lock()
def note(line):
    with lock, open(log_path, "a") as fh:
        fh.write(line + "\n")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/gateway"):
            note("GATEWAY " + self.path.split("number=")[1].split("&")[0])
            return self.send_json(200, {"code": "0", "result": "OK", "split": 1, "price": 1})
        aid = self.path.rsplit("/", 1)[1]
        note("GET " + aid)
        return self.send_json(200, {"id": aid, "status": "approved", "category": "external_message",
                                    "content_hash": ANCHOR, "action_payload": PAYLOAD, "resolved_at": int(time.time()) - 5, "timeout_at": int(time.time()) + 3000, "action_description": f"SMS a {ext} szamra"})
    def do_POST(self):
        aid = self.path.split("/")[3]
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        note(f"CONSUME {aid} category={body.get('category')} consumer={body.get('consumer')} hash={body.get('content_hash')}")
        if aid == "00000000-0000-4000-8000-000000000404":
            return self.send_json(404, {"ok": False, "reason": "not_found"})
        with lock:
            first = aid not in consumed
            consumed.add(aid)
        if first:
            return self.send_json(200, {"ok": True, "approval": {"id": aid}})
        return self.send_json(409, {"ok": False, "reason": "already_consumed"})
srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
python3 "$FIX/fake.py" "$REQLOG" "$FIX/port" "$EXT" &
SERVER_PID=$!
for _ in $(seq 1 50); do [ -s "$FIX/port" ] && break; sleep 0.1; done
PORT="$(cat "$FIX/port" 2>/dev/null)"
if [ -z "$PORT" ]; then echo "SKIP (control unmet): the fake server did not start"; exit 77; fi

# Card bba8ca34: no environment variable redirects these in the production script; the
# fixtures reach it in-process through the driver (paths.json -> main(paths=...)).
DRIVER="$INSTALL_DIR/scripts/__tests__/seeme-send-driver.py"
printf '{"internal": ["36305552860"]}' > "$FIX/internal.json"
printf 'teszt-fixture-token-nem-valodi' > "$FIX/.dashboard-token"
printf 'SEEME_API_KEY=fake\nSEEME_SENDER=36300000000\nSEEME_BASE=http://127.0.0.1:%s/gateway\n' "$PORT" > "$FIX/seeme-gateway.env"
mkpaths(){ # mkpaths <file> <dash-port>
  printf '{"internal_file": "%s/internal.json", "dash_token_file": "%s/.dashboard-token", "env_file": "%s/seeme-gateway.env", "log_file": "%s/seeme-send.log", "dash_base": "http://127.0.0.1:%s"}' \
    "$FIX" "$FIX" "$FIX" "$FIX" "$2" > "$1"
}
PATHS_FIX="$FIX/paths.json"; mkpaths "$PATHS_FIX" "$PORT"
sm(){ python3 "$DRIVER" "$1" "${PATHS_USE:-$PATHS_FIX}" "${@:2}"; }

send(){ # send <script> <approval> [--dry-run]
  printf '%s' "teszt uzenet" | sm "$1" --to "$EXT" --approval "$2" ${3:-} 2>&1
}
count(){ grep -c "$1" "$REQLOG"; }

echo "--- dry-run never consumes ---"
: > "$REQLOG"
out="$(send "$SCRIPT" "$APPROVAL" --dry-run)"; rc=$?
[ $rc -eq 0 ] && [ "$(count '^CONSUME')" -eq 0 ] && [ "$(count '^GATEWAY')" -eq 0 ] \
  && pass "dry-run: exit 0, no consume, no send" \
  || fail "dry-run must neither consume nor send (rc=$rc): $(cat "$REQLOG") $out"

echo "--- first send: consume, then the gateway ---"
: > "$REQLOG"
out="$(send "$SCRIPT" "$APPROVAL")"; rc=$?
order="$(grep -E '^(CONSUME|GATEWAY)' "$REQLOG" | cut -d' ' -f1 | tr '\n' ' ')"
[ $rc -eq 0 ] && [ "$order" = "CONSUME GATEWAY " ] \
  && pass "exit 0, exactly one consume and then one send" \
  || fail "expected 'CONSUME GATEWAY', got '$order' (rc=$rc): $out"
grep -q "^CONSUME $APPROVAL category=external_message consumer=seeme-send.py hash=$ANCHOR$" "$REQLOG" \
  && pass "the consume names the category, the tool and the approval's own anchor" \
  || fail "consume body not as expected: $(grep '^CONSUME' "$REQLOG")"

echo "--- replay with the same approval: refused, nothing sent ---"
: > "$REQLOG"
out="$(send "$SCRIPT" "$APPROVAL")"; rc=$?
[ $rc -ne 0 ] && [ "$(count '^GATEWAY')" -eq 0 ] && echo "$out" | grep -q "already_consumed" \
  && pass "second send: exit $rc, already_consumed, the gateway was not called" \
  || fail "second send must be refused without a send (rc=$rc): $(cat "$REQLOG") $out"

echo "--- consume 404: no send ---"
: > "$REQLOG"
out="$(send "$SCRIPT" "$GONE")"; rc=$?
[ $rc -ne 0 ] && [ "$(count '^GATEWAY')" -eq 0 ] \
  && pass "unknown approval at consume: exit $rc, nothing sent" \
  || fail "consume 404 must not send (rc=$rc): $(cat "$REQLOG") $out"

echo "--- dashboard unreachable at consume: no send ---"
: > "$REQLOG"
DEAD="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
mkpaths "$FIX/paths-dead.json" "$DEAD"
out="$(PATHS_USE="$FIX/paths-dead.json" send "$SCRIPT" "$APPROVAL2")"; rc=$?
[ $rc -ne 0 ] && [ "$(count '^GATEWAY')" -eq 0 ] \
  && pass "no dashboard: exit $rc, nothing sent" \
  || fail "an unreachable dashboard must not send (rc=$rc): $out"

echo "--- internal recipient: nothing to consume ---"
: > "$REQLOG"
out="$(printf '%s' "teszt" | sm "$SCRIPT" --to 36305552860 2>&1)"; rc=$?
[ $rc -eq 0 ] && [ "$(count '^CONSUME')" -eq 0 ] && [ "$(count '^GATEWAY')" -eq 1 ] \
  && pass "internal number: sent once, no consume call" \
  || fail "internal send must not consume (rc=$rc): $(cat "$REQLOG") $out"

echo "--- the refusal without --approval prints a recipe that exists ---"
out="$(printf '%s' "teszt" | sm "$SCRIPT" --to "$EXT" --dry-run 2>&1)"
if echo "$out" | grep -q "approval-request.sh"; then
  fail "the refusal still names scripts/approval-request.sh, which does not exist"
elif echo "$out" | grep -q "/api/approvals" && echo "$out" | grep -q -- "--print-request"; then
  pass "the refusal names POST /api/approvals and the --print-request builder"
else
  fail "the refusal recipe is missing: $out"
fi
body="$(printf '%s' "teszt" | sm "$SCRIPT" --to "$EXT" --print-request tesztagens 2>&1)"
if printf '%s' "$body" | python3 -c '
import hashlib, json, sys
d = json.load(sys.stdin)
ext = sys.argv[1]
canon = json.dumps({"kind": "sms", "number": ext, "text": "teszt"}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
assert d["category"] == "external_message" and ext in d["action_description"]
assert d["action_payload"] == canon
assert d["content_hash"] == hashlib.sha256(canon.encode()).hexdigest()
' "$EXT"; then
  pass "--print-request builds a valid external_message request: canonical action_payload, content_hash = its sha256"
else
  fail "--print-request did not print a valid request body: $body"
fi

echo "--- a text other than the approved one: nothing consumed, nothing sent ---"
: > "$REQLOG"
out="$(printf '%s' "masik uzenet" | sm "$SCRIPT" --to "$EXT" --approval "$APPROVAL2" 2>&1)"; rc=$?
[ $rc -ne 0 ] && [ "$(count '^CONSUME')" -eq 0 ] && [ "$(count '^GATEWAY')" -eq 0 ] \
  && pass "another text than the approved envelope: exit $rc, no consume, no send" \
  || fail "a changed text must neither consume nor send (rc=$rc): $(cat "$REQLOG") $out"

echo "--- a non-UUID --approval never reaches the dashboard ---"
: > "$REQLOG"
out="$(printf '%s' "teszt uzenet" | sm "$SCRIPT" --to "$EXT" --approval "appr-ext-1" 2>&1)"; rc=$?
[ $rc -ne 0 ] && [ ! -s "$REQLOG" ] && echo "$out" | grep -q "nem UUID" \
  && pass "non-UUID --approval: exit $rc, no request at all" \
  || fail "a non-UUID --approval must be refused before any request (rc=$rc): $(cat "$REQLOG") $out"

echo "--- mutation control: without the consume call the replay sends twice ---"
MUT="$FIX/seeme-send-mutated.py"
sed 's/^        consume_approval(args.approval, anchor, reference)$/        pass/' "$SCRIPT" > "$MUT"
if diff -q "$SCRIPT" "$MUT" >/dev/null 2>&1; then
  fail "the sed pattern matched nothing: the mutation did not change the file"
else
  : > "$REQLOG"
  send "$MUT" "$APPROVAL3" >/dev/null; send "$MUT" "$APPROVAL3" >/dev/null
  [ "$(count '^GATEWAY')" -eq 2 ] \
    && pass "mutated copy sends twice for one approval: the replay case above can fail" \
    || fail "the mutation did not change the behaviour ($(count '^GATEWAY') sends): the replay case does not measure the consume"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "OSSZES PASS"
  exit 0
else
  echo "VAN BUKOTT TESZT"
  exit 1
fi
