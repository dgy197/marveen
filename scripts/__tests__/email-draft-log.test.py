#!/usr/bin/env python3
"""Card f90928e3 part B, N6: scripts/hooks/email-draft-log.py (AC17).

Proven here:
  - every draft shape the approval gate recognises (the tool-name matrix of
    mail-tool-name-cases.json, manage_email with draft true / "true") produces
    EXACTLY ONE daily-log entry for agent brainy; a literal "True", 1 or a
    missing flag does not (the gate's strict test);
  - every send shape (same matrix, manage_email sends, and the Bash corpus
    send-invocation-cases.json, which holds no MCP draft) produces none;
  - a failed tool result, an unknown tool, malformed stdin: no entry, exit 0;
  - a dashboard 500 or timeout, a forbidden port, a missing token: exit 0,
    nothing on stdout, a note on stderr;
  - the body, cc, bcc and attachments never reach the payload;
  - the entry format: recipients (to only), subject cut at 80 chars with an
    ellipsis, Budapest time.

The dashboard is a stub on an ephemeral loopback port (never 18800 / 18899).
Run: python3 <thisfile>   Exit 0 = all pass.
"""
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS = os.path.join(os.path.dirname(HERE), "hooks")
HOOK = os.path.join(HOOKS, "email-draft-log.py")
FORBIDDEN = (18800, 18899)

failed = []

# ---- loopback-only socket guard for this test process (Brainy 1769) ----------------
# connect() to anything but 127.0.0.1 / ::1, or to 18800 / 18899 / a test-only
# blocked port, is refused BEFORE the real connect. The hook runs as a
# subprocess; it has its own FORBIDDEN_PORTS check, and the OS sandbox covers
# non-loopback for it.
import socket  # noqa: E402

BLOCKED_TEST_PORT = 0
_real_connect = socket.socket.connect


def _guarded_connect(self, address):
    host, port = (address[0], address[1]) if isinstance(address, tuple) else (None, None)
    if host not in ("127.0.0.1", "::1", "localhost") or port in FORBIDDEN or port == BLOCKED_TEST_PORT:
        raise PermissionError(f"socket guard: connect to {address!r} refused")
    return _real_connect(self, address)


socket.socket.connect = _guarded_connect
_probe = socket.socket()
_probe.bind(("127.0.0.1", 0))
BLOCKED_TEST_PORT = _probe.getsockname()[1]
_probe.listen(1)
_selftests = []
for _addr in (("192.0.2.1", 80), ("127.0.0.1", 18800), ("127.0.0.1", 18899), ("127.0.0.1", BLOCKED_TEST_PORT)):
    _s = socket.socket()
    try:
        _s.connect(_addr)
        _selftests.append(False)
    except PermissionError:
        _selftests.append(True)
    except OSError:
        _selftests.append(False)
    finally:
        _s.close()
_probe.close()
if not all(_selftests):
    print("socket guard self-test FAILED", _selftests)
    sys.exit(1)
print("  [PASS] socket guard self-test (non-loopback, 18800, 18899, blocked test port refused)")


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if not ok:
        failed.append(name)


def load_hook():
    spec = importlib.util.spec_from_file_location("email_draft_log", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- in-process driver (the name matrix: hundreds of calls, no subprocess) ----
hook = load_hook()


def in_process(payload, failure=None):
    """Run main() on `payload` with _post captured. Returns the entries posted."""
    posted = []
    orig_post, orig_stdin = hook._post, sys.stdin
    hook._post = lambda gate, text: posted.append(text)
    sys.stdin = io.StringIO(payload if isinstance(payload, str) else json.dumps(payload))
    try:
        hook.main()
    finally:
        hook._post, sys.stdin = orig_post, orig_stdin
    return posted


OK_RESP = [{"type": "text", "text": "Draft created with ID: r-1"}]


def call(tool, tool_input, resp=OK_RESP, **extra):
    p = {"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": tool_input,
         "tool_response": resp}
    p.update(extra)
    return p


LETTER = {"to": ["dani@pelda.hu"], "subject": "Ajanlat", "body": "TITKOS-TORZS-JELZO"}

# ---- 1. the classifier matrix: draft kinds -> one entry, all others -> none ----
# The live tree's gates classify by the OPERATION (email_extract.mail_tool_action), so
# the matrix is servers x word-separated prefixes x bases, written out here; the
# expectation per base is stated, not derived from the classifier under test.
SERVERS = ["mcp__gmail__", "mcp__server-gmail-autoauth-mcp__", "mcp__claude_ai_Gmail__",
           "mcp__gmail-personal__", "mcp__workmail__", "mcp__harder-mail__"]
PREFIXES = ["", "v2_", "work-", "shared_inbox_", "v-2_", "V2_", "info_", "personal_", "a.b_", "gmail_"]
DRAFT_BASES = ["draft_email", "create_draft", "draft_gmail_message"]
OTHER_BASES = ["send_email", "reply_all", "send_message", "reply", "forward", "send_draft", "send_mail",
               "send_mail_auto", "update_draft", "manage_email_send", "send_gmail_message",
               "search_gmail_messages", "get_gmail_message_content", "read_email", "search_emails",
               "download_email", "get_thread", "list_inbox_threads", "modify_thread", "delete_email",
               "delete_draft", "list_drafts", "get_draft", "list_email_labels", "search_threads",
               "label_message", "list_accounts", "get_attachment", "preview_mail"]
names = []
for server in SERVERS:
    for prefix in PREFIXES:
        for base in DRAFT_BASES:
            names.append((server + prefix + base, "draft", base))
        for base in OTHER_BASES:
            names.append((server + prefix + base, "other", base))
# a send that merely carries a draft word, and the channel plugins' reply tools
for extra in ("mcp__gmail__send_draft_email", "mcp__gmail__draft_email_send", "mcp__gmail-v2__v2_send_draft",
              "mcp__plugin_telegram_telegram__reply", "mcp__plugin_telegram_telegram__edit_message"):
    names.append((extra, "other", extra))

draft_bad, other_bad, n_draft, n_other = [], [], 0, 0
for name, kind, base in names:
    if not name:
        continue
    posted = in_process(call(name, dict(LETTER)))
    is_draft = kind == "draft"
    if is_draft:
        n_draft += 1
        if len(posted) != 1:
            draft_bad.append((name, len(posted)))
    else:
        n_other += 1
        if posted:
            other_bad.append((name, len(posted)))
check(f"matrix: {n_draft} draft tool names -> exactly one entry each", n_draft > 20 and not draft_bad, str(draft_bad[:3]))
check(f"matrix: {n_other} non-draft tool names (sends, reads, update_draft, telegram) -> none", n_other > 200 and not other_bad, str(other_bad[:3]))

# ---- 2. manage_email: the strict draft flag -------------------------------------
for flag in (True, "true"):
    for op in ("draft", "reply", "send", "forward"):
        posted = in_process(call("mcp__gmail__manage_email", dict(LETTER, operation=op, draft=flag)))
        check(f"manage_email {op} draft={flag!r} -> one entry", len(posted) == 1, str(posted))
for flag in ("True", "yes", 1, "false", False, None, "TRUE"):
    posted = in_process(call("mcp__gmail__manage_email", dict(LETTER, operation="reply", draft=flag)))
    check(f"manage_email reply draft={flag!r} is a send -> none", posted == [], str(posted))
posted = in_process(call("mcp__gmail__manage_email", dict(LETTER, operation="reply")))
check("manage_email reply without the flag -> none", posted == [])
posted = in_process(call("mcp__gmail__manage_email", {"operation": "search", "query": "x"}))
check("manage_email search -> none", posted == [])

# ---- 3. Bash corpus: every send case, and every case at all -> none -------------
bash_cases = json.load(open(os.path.join(HOOKS, "send-invocation-cases.json"), encoding="utf-8"))["cases"]
sends = [c for c in bash_cases if c["expected"]]
leaks = [c["name"] for c in bash_cases
         if in_process(call("Bash", {"command": c["cmd"]}, resp={"stdout": "", "stderr": ""}))]
check(f"Bash corpus: {len(sends)} send cases of {len(bash_cases)} -> none (a Bash call is never a draft)",
      len(sends) > 10 and not leaks, str(leaks[:3]))

# ---- 4. failed results, unknown tools, bad payloads ------------------------------
dr = ("mcp__gmail__draft_email", dict(LETTER))
fail_shapes = {
    "PostToolUseFailure event": call(*dr, resp=None, hook_event_name="PostToolUseFailure"),
    "is_error dict": call(*dr, resp={"is_error": True, "content": "x"}),
    "isError dict": call(*dr, resp={"isError": True, "content": [{"type": "text", "text": "x"}]}),
    "error key": call(*dr, resp={"error": "boom"}),
    "is_error block": call(*dr, resp=[{"type": "text", "text": "x", "is_error": True}]),
    "Error text block": call(*dr, resp=[{"type": "text", "text": "Error: quota exceeded"}]),
    "Error string": call(*dr, resp="Error: invalid recipient"),
    "Error in content dict": call(*dr, resp={"content": [{"type": "text", "text": "Error 400"}]}),
    "tool_response missing": {"hook_event_name": "PostToolUse", "tool_name": dr[0], "tool_input": dr[1]},
    "tool_response null": call(*dr, resp=None),
}
for label, p in fail_shapes.items():
    check(f"failed result ({label}) -> none", in_process(p) == [])
check("successful dict result -> one entry",
      len(in_process(call(*dr, resp={"content": [{"type": "text", "text": "Draft created"}]}))) == 1)
check("successful string result -> one entry", len(in_process(call(*dr, resp="Draft created"))) == 1)
for tool in ("mcp__foo__do_something", "Read", "Edit", "mcp__plugin_telegram_telegram__reply",
             "mcp__gmail__search_emails", "mcp__gmail__list_drafts", "mcp__gmail__delete_draft", ""):
    check(f"unknown / non-mail tool {tool!r} -> none", in_process(call(tool, dict(LETTER))) == [])
for label, raw in (("not JSON", "{nope"), ("empty", ""), ("JSON list", "[1,2]"), ("JSON null", "null"),
                   ("tool_input a string", json.dumps({"tool_name": dr[0], "tool_input": "x", "tool_response": "ok"})),
                   ("no tool_name", json.dumps({"tool_input": dr[1], "tool_response": "ok"}))):
    check(f"malformed stdin ({label}) -> none", in_process(raw) == [])

# ---- 5. entry format ------------------------------------------------------------
text = in_process(call(*dr))[0]
check("format: [Levélvázlat] <to>, tárgy: <subject>, <YYYY-MM-DD HH:MM>",
      re.fullmatch(r"\[Levélvázlat\] dani@pelda\.hu, tárgy: Ajanlat, \d{4}-\d\d-\d\d \d\d:\d\d", text) is not None, text)
long_subject = "Á" * 120
text = in_process(call(dr[0], dict(LETTER, subject=long_subject)))[0]
subj = re.search(r"tárgy: (.*), \d{4}-", text).group(1)
check("subject cut to 80 chars with an ellipsis", subj == "Á" * 79 + "…" and len(subj) == 80, repr(subj))
text = in_process(call(dr[0], dict(LETTER, subject="x" * 80)))[0]
check("80-char subject is kept whole", ("x" * 80 + ", ") in text and "…" not in text)
text = in_process(call(dr[0], dict(LETTER, to=["a@x.hu", "b@x.hu"], subject="Sor\nAtores\t  tab")))[0]
check("several recipients joined; whitespace in the subject collapsed",
      "a@x.hu, b@x.hu, tárgy: Sor Atores tab," in text, text)
text = in_process(call("mcp__gmail__manage_email", {"operation": "reply", "draft": True, "messageId": "m1"}))[0]
check("no recipient / no subject (a messageId reply draft) still one readable entry",
      text.startswith("[Levélvázlat] (nincs címzett), tárgy: (nincs tárgy), "), text)
text = in_process(call(dr[0], dict(LETTER, to="Dani <dani@pelda.hu>")))[0]
check("a string `to` is accepted", text.startswith("[Levélvázlat] Dani <dani@pelda.hu>,"), text)
many = [f"u{i}@x.hu" for i in range(15)]
text = in_process(call(dr[0], dict(LETTER, to=many)))[0]
check("more than 10 recipients are capped with a count", "u9@x.hu (+5)," in text and "u10@" not in text, text)

# ---- 6. end-to-end: real subprocess against a stub dashboard ---------------------
class Stub:
    def __init__(self, status=200, delay=0.0):
        self.received, self.status, self.delay = [], status, delay
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode("utf-8")
                outer.received.append((self.path, self.headers.get("Authorization"), raw))
                if outer.delay:
                    time.sleep(outer.delay)
                try:
                    self.send_response(outer.status)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        assert self.srv.server_port not in FORBIDDEN
        self.port = self.srv.server_port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def run_hook(stdin_text, port, token="test-token-123", extra_env=None, py_flags=()):
    with tempfile.TemporaryDirectory() as td:
        store = os.path.join(td, "store")
        os.makedirs(store)
        if token is not None:
            with open(os.path.join(store, ".dashboard-token"), "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
        # ENVRELAXGATE1104: the hook reads the token from <its own install>/store, never from a
        # store named by the environment: it runs from this tmp install, whose scripts/ is linked
        # to the repo's (the hook takes its root from abspath, not realpath).
        os.symlink(os.path.dirname(HOOKS), os.path.join(td, "scripts"))
        hook = os.path.join(td, "scripts", "hooks", os.path.basename(HOOK))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "WEB_PORT": str(port), "HOME": td}
        env.update(extra_env or {})
        t0 = time.time()
        r = subprocess.run([sys.executable, *py_flags, hook], input=stdin_text, capture_output=True, text=True,
                           env=env, timeout=30)
        return r.returncode, r.stdout, r.stderr, time.time() - t0


full = call("mcp__gmail__create_draft", {
    "to": ["dani@pelda.hu"], "cc": ["CC-JELZO@pelda.hu"], "bcc": ["BCC-JELZO@pelda.hu"],
    "subject": "Ajanlat", "body": "TITKOS-TORZS-JELZO", "html": "<p>HTML-JELZO</p>",
    "attachments": ["/tmp/CSATOLMANY-JELZO.pdf"], "attachment_names": ["CSATOLMANY-JELZO.pdf"]},
    cwd="/Users/x/agents/ezermester", transcript_path="/Users/x/agents/ezermester/.claude-config/projects/a/s.jsonl")
stub = Stub()
try:
    code, out, err, _ = run_hook(json.dumps(full), stub.port)
finally:
    stub.close()
check("e2e: draft -> exit 0, stdout empty, one POST to /api/daily-log",
      code == 0 and out == "" and len(stub.received) == 1 and stub.received[0][0] == "/api/daily-log",
      f"code={code} out={out!r} err={err!r} n={len(stub.received)}")
if stub.received:
    path, auth, raw = stub.received[0]
    body = json.loads(raw)
    check("e2e: Bearer token from the store, agent_id brainy (not the writing agent)",
          auth == "Bearer test-token-123" and body["agent_id"] == "brainy", f"{auth} {body.get('agent_id')}")
    check("e2e: payload carries exactly agent_id + content", sorted(body) == ["agent_id", "content"])
    leaked = [m for m in ("TITKOS-TORZS-JELZO", "HTML-JELZO", "CC-JELZO", "BCC-JELZO", "CSATOLMANY-JELZO", "/tmp/")
              if m in raw]
    check("e2e: body, html, cc, bcc and attachments never appear in the payload", not leaked, str(leaked))
    check("e2e: content is the expected entry",
          body["content"].startswith("[Levélvázlat] dani@pelda.hu, tárgy: Ajanlat, "), body["content"])

stub = Stub()
try:
    send = call("mcp__gmail__send_email", dict(LETTER))
    code, out, err, _ = run_hook(json.dumps(send), stub.port)
    n_send = len(stub.received)
    code2, out2, _, _ = run_hook(json.dumps(call(*dr, resp={"is_error": True})), stub.port)
    code3, out3, _, _ = run_hook("{nope", stub.port)
    code4, out4, _, _ = run_hook(json.dumps(call("Bash", {"command": "echo hi"})), stub.port)
finally:
    stub.close()
check("e2e: send / failed / malformed / Bash -> exit 0, empty stdout, zero POSTs",
      (code, code2, code3, code4) == (0, 0, 0, 0) and (out, out2, out3, out4) == ("", "", "", "")
      and n_send == 0 and not stub.received, f"{(code, code2, code3, code4)} n={len(stub.received)}")

# Card 5d3f32dc: the sub-agent template runs the hook as `python3 -I -S <path>` (no user site, no script
# directory on sys.path, no site-packages). The hook puts its own directory on sys.path and imports only
# the standard library, so the isolated run must behave exactly like the plain one: one POST, same entry.
stub = Stub()
try:
    code, out, err, _ = run_hook(json.dumps(full), stub.port, py_flags=("-I", "-S"))
finally:
    stub.close()
check("e2e under python3 -I -S (the template form): draft -> exit 0, empty stdout and stderr, one POST",
      code == 0 and out == "" and err == "" and len(stub.received) == 1 and stub.received[0][0] == "/api/daily-log",
      f"code={code} out={out!r} err={err!r} n={len(stub.received)}")
if stub.received:
    check("e2e under -I -S: the entry is the same one",
          json.loads(stub.received[0][2])["content"].startswith("[Levélvázlat] dani@pelda.hu, tárgy: Ajanlat, "))

stub = Stub(status=500)
try:
    code, out, err, _ = run_hook(json.dumps(full), stub.port)
finally:
    stub.close()
check("e2e: dashboard 500 -> exit 0, no stdout, a note on stderr",
      code == 0 and out == "" and "(HTTP 500)" in err and "email-draft-log" in err, f"{code} {out!r} {err!r}")

stub = Stub(delay=5.0)
try:
    code, out, err, took = run_hook(json.dumps(full), stub.port)
finally:
    stub.close()
check("e2e: dashboard timeout -> exit 0 within ~2 s, no stdout, a note on stderr",
      code == 0 and out == "" and "email-draft-log" in err and took < 4.5, f"{code} {err!r} {took:.1f}s")

# nothing listens on this port (a socket we bound and closed): connection refused
probe = Stub()
dead_port = probe.port
probe.close()
code, out, err, _ = run_hook(json.dumps(full), dead_port)
check("e2e: dashboard down -> exit 0, no stdout, a note on stderr",
      code == 0 and out == "" and "email-draft-log" in err, f"{code} {err!r}")

for port in FORBIDDEN:
    code, out, err, _ = run_hook(json.dumps(full), port)
    check(f"e2e: WEB_PORT={port} is refused before any connection, exit 0",
          code == 0 and out == "" and "refused WEB_PORT" in err, f"{code} {err!r}")
code, out, err, _ = run_hook(json.dumps(full), 3420, token=None)
check("e2e: missing token file -> exit 0, no stdout, a note on stderr",
      code == 0 and out == "" and "email-draft-log" in err, f"{code} {err!r}")
code, out, err, _ = run_hook(json.dumps(full), "notaport")
check("e2e: non-numeric WEB_PORT -> exit 0, a note on stderr",
      code == 0 and out == "" and "email-draft-log" in err, f"{code} {err!r}")

# ---- 6b. B-B1: the bearer token never reaches stdout / stderr on ANY error branch ----
# urllib / http.client echo a bad header value in their exception text, so the hook
# validates the token first and prints only its own fixed messages or a bare type name.
CORE = "abc123XYZ"
TOKEN = "SECRETTOKEN-" + CORE


def no_leak(label, code, out, err, note):
    leaked = [m for m in (TOKEN, CORE) if m in out or m in err]
    check(f"token-leak: {label} -> exit 0, empty stdout, one stderr line, token absent, note {note!r}",
          code == 0 and out == "" and not leaked and len(err.strip().splitlines()) == 1 and note in err
          and err.startswith("email-draft-log:"), f"{code} {out!r} {err!r} leaked={leaked}")


bad_tokens = {
    "CR/LF injected": TOKEN + "\r\nX-Evil: 1",
    "LF injected": TOKEN + "\nX-Evil: 1",
    "NUL": TOKEN + "\x00tail",
    "non-ASCII char": TOKEN + "-é",
    "non-latin-1 char": TOKEN + "-中",
    "a space": TOKEN + " tail",
}
for label, tok in bad_tokens.items():
    stub = Stub()
    try:
        code, out, err, _ = run_hook(json.dumps(full), stub.port, token=tok)
        n_posts = len(stub.received)
    finally:
        stub.close()
    no_leak(f"token with {label}", code, out, err, "(invalid dashboard token format)")
    check(f"token-leak: token with {label} -> no request was sent", n_posts == 0, str(n_posts))

code, out, err, _ = run_hook(json.dumps(full), 3420, token="")
no_leak("empty token", code, out, err, "(empty dashboard token)")
code, out, err, _ = run_hook(json.dumps(full), 3420, token=None)
no_leak("missing token file", code, out, err, "(cannot read dashboard token file)")
code, out, err, _ = run_hook(json.dumps(full), "not-a-port", token=TOKEN)
no_leak("bad WEB_PORT", code, out, err, "(bad WEB_PORT)")
for port in FORBIDDEN:
    code, out, err, _ = run_hook(json.dumps(full), port, token=TOKEN)
    no_leak(f"WEB_PORT={port}", code, out, err, f"(refused WEB_PORT {port})")

stub = Stub(status=500)
try:
    code, out, err, _ = run_hook(json.dumps(full), stub.port, token=TOKEN)
finally:
    stub.close()
no_leak("HTTP 500", code, out, err, "(HTTP 500)")

stub = Stub(delay=5.0)
try:
    code, out, err, _ = run_hook(json.dumps(full), stub.port, token=TOKEN)
finally:
    stub.close()
no_leak("timeout", code, out, err, "(timeout)")

probe = Stub()
dead_port = probe.port
probe.close()
code, out, err, _ = run_hook(json.dumps(full), dead_port, token=TOKEN)
no_leak("connection refused", code, out, err, "(URLError)")

# A valid token still goes out as the Bearer header (the check is not over-strict).
stub = Stub()
try:
    code, out, err, _ = run_hook(json.dumps(full), stub.port, token=TOKEN)
    auth = stub.received[0][1] if stub.received else None
finally:
    stub.close()
check("token-leak: a valid token is still sent as the Bearer header, stderr empty",
      code == 0 and err == "" and auth == "Bearer " + TOKEN, f"{code} {err!r} {auth!r}")


# A foreign exception whose text carries the token (urlopen monkeypatched, in-process).
class _Gate:
    STORE_DIR = ""

    @staticmethod
    def _install_setting(key, default):
        return "3420"


def post_raising(exc):
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, ".dashboard-token"), "w", encoding="utf-8") as fh:
            fh.write(TOKEN)
        gate = _Gate()
        gate.STORE_DIR = td
        real = hook.urllib.request.urlopen

        def boom(*a, **k):
            raise exc
        hook.urllib.request.urlopen = boom
        try:
            hook._post(gate, "x")
        except BaseException as got:  # noqa: BLE001
            return hook._describe(got)
        finally:
            hook.urllib.request.urlopen = real
    return None


for label, exc in (
        ("ValueError", ValueError("Invalid header value b'Bearer " + TOKEN + "'")),
        ("OSError", OSError("send failed: Authorization: Bearer " + TOKEN)),
        ("http.client.InvalidURL", __import__("http.client").client.InvalidURL("bad " + TOKEN)),
        ("URLError", __import__("urllib.error").error.URLError("refused " + TOKEN))):
    got = post_raising(exc)
    check(f"token-leak: foreign {label} carrying the token -> bare type name only",
          got is not None and TOKEN not in got and CORE not in got and got == type(exc).__name__, repr(got))

# ---- 7. the gate is untouched and its functions are the ones in use -----------------
src = open(HOOK, encoding="utf-8").read()
check("the hook asks the live gates' classifier (mail_tool_action, _is_explicit_draft) for the verdict",
      "mail_tool_action" in src and "_is_explicit_draft" in src)
print()
if failed:
    print(f"FAILED {len(failed)}: {failed}")
    sys.exit(1)
print("ALL PASS")
