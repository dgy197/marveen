#!/usr/bin/env python3
"""Card 4407c5bb (N0, written RED first): header injection and raw MIME in the mail gates.

A line break in a single-line header field (subject, in_reply_to, references, message_id, names,
a custom `headers` object) can open a new header line (a hidden Bcc:), and a Gmail `raw` / MIME
body hides To/Cc/Bcc lines inside base64. The gates must refuse both (spec A1-A15), at every
autonomy level, with and without an approval. Refusal, not measurement.

Layers, all fed from scripts/hooks/mail-header-cases.json (shared with the JS twin, which
src/__tests__/mail-header-injection.test.ts runs):
  1. email_extract.header_injection_reason(tool, input) on every case (verdict + field name);
  2. the main-agent approval gate as a real hook process (level 3 shows a hole: a send at
     level 1 is denied anyway; plus a level-2 send WITH a matching approval; plus the ledger on);
  3. the outgoing copy gate as a real hook process (a clean Hungarian body, so only the header
     problem can refuse);
  4. pins that are denied today and must stay denied (gateway `raw` send, script `raw` send);
  5. the hook command grammar (classify_graph_mail) refuses every line-break character;
  6. scripts/support-mail/send.py main() in-process, network replaced by recorders;
  7. no PEP 604 (`X | None`) in the hooks (python3 3.9.6).
No network, no real mail tool, no real credentials.

Run: python3 <thisfile>   Exit 0 = all pass.
"""
import ast
import atexit
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
HOOKS = os.path.join(SCRIPTS, "hooks")
SUPPORT = os.path.join(SCRIPTS, "support-mail")
sys.path.insert(0, HERE)
from copy_gate_install import copy_gate_install  # noqa: E402

with open(os.path.join(HOOKS, "mail-header-cases.json"), encoding="utf-8") as _fh:
    DOC = json.load(_fh)

failed = []


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if not ok:
        failed.append(name)


def norm(s):
    return re.sub(r"[_-]", "", str(s)).lower()


def expand(case):
    """(tool, input) of a case, with the `gen` expansion applied."""
    inp = json.loads(json.dumps(case["input"]))
    g = case.get("gen")
    if g:
        if "repeat" in g:
            inp[g["key"]] = g["repeat"][0] * g["repeat"][1]
        elif "nest" in g:
            v = "x"
            for _ in range(g["nest"]):
                v = {"a": v}
            inp["ctx"] = v
        elif "wide" in g:
            inp["items"] = ["x"] * g["wide"]
    return case["tool"], inp


# ---- 1. the function ---------------------------------------------------------------------------------
_spec = importlib.util.spec_from_file_location("email_extract_hdr", os.path.join(HOOKS, "email_extract.py"))
ee = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ee)
FN = getattr(ee, "header_injection_reason", None)
check("email_extract.header_injection_reason exists", callable(FN))
print(f"== function-level: {len(DOC['cases'])} cases")
if not callable(FN):
    print("  [FAIL] every function-level case fails: the function does not exist yet")
    failed.extend("fn: " + c["label"] for c in DOC["cases"])
else:
    for case in DOC["cases"]:
        tool, inp = expand(case)
        try:
            reason = FN(tool, inp)
        except Exception as exc:  # noqa: BLE001 -- a crash is a failed case, with the reason
            check("fn: " + case["label"], False, f"{type(exc).__name__}: {exc}")
            continue
        if case["expect"] == "deny":
            ok = isinstance(reason, str) and bool(reason)
            detail = f"returned {reason!r}"
            if ok and case.get("field"):
                ok = norm(case["field"]) in norm(reason)
                detail = f"the reason does not name the field {case['field']!r}: {reason[:120]!r}"
            check("fn: " + case["label"], ok, detail)
        else:
            check("fn: " + case["label"], not reason, f"returned {str(reason)[:120]!r}")

# ---- 1b. BE-B1: a run of backslashes returns fast (fix round 2) -------------------------------------------
# The literal-escape regex used to backtrack O(N^2) on N backslashes (80k took 14.8 s; the hook timeout is 10 s).
import time  # noqa: E402
print("== backslash runs: under 1 s")
if callable(FN):
    for _field, _build in (("subject", lambda v: {"to": ["ok@fireeng.hu"], "subject": v, "body": "Szia"}),
                           ("body", lambda v: {"to": ["ok@fireeng.hu"], "subject": "Ajanlat", "body": v})):
        for _n in (100000, 200000):
            _t0 = time.monotonic()
            _r = FN("mcp__gmail__create_draft", _build("\\" * _n))
            _ms = (time.monotonic() - _t0) * 1000
            check("fast: %d backslashes in %s (%.1f ms)" % (_n, _field, _ms), _ms < 1000 and not _r, f"{_ms:.0f} ms, reason={_r!r}")
    _r = FN("mcp__gmail__create_draft", {"to": ["ok@fireeng.hu"], "subject": "x\\\\ny", "body": "Szia"})
    check("two backslashes then n in a subject is still refused", isinstance(_r, str) and bool(_r), f"returned {_r!r}")

# ---- install fixtures --------------------------------------------------------------------------------
OK ="ok@fireeng.hu"
TMP = tempfile.mkdtemp(prefix="mail-header-injection-")
atexit.register(shutil.rmtree, TMP, True)


def make_install(name, level, ledger=False):
    """A tmp install: store/ with the autonomy level and the approvals table, scripts/ linked to this
    checkout (the gate takes its root from abspath, not realpath). ledger=True: the recipient ledger on,
    knowing only OK."""
    root = os.path.join(TMP, name)
    store = os.path.join(root, "store")
    os.makedirs(store)
    with open(os.path.join(store, "autonomy-config.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "categories": [{"key": "email_send", "label": "Email", "level": level, "locked": False}]}, fh)
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    con.execute("""
      CREATE TABLE approvals (
        id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, category TEXT NOT NULL,
        action_description TEXT NOT NULL, action_payload TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        timeout_at INTEGER, telegram_message_id INTEGER,
        requested_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)),
        resolved_at INTEGER, resolved_by TEXT,
        content_hash TEXT, consumed_at INTEGER)""")
    con.commit()
    con.close()
    if ledger:
        with open(os.path.join(root, ".env"), "w", encoding="utf-8") as fh:
            fh.write("MAIN_AGENT_RECIPIENT_LEDGER=1\n")
        with open(os.path.join(store, "verified-recipients.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "recipients": {OK: {"source": "owner"}}}, fh)
    os.symlink(SCRIPTS, os.path.join(root, "scripts"))
    return root


def run_approval(root, payload):
    gate = os.path.join(root, "scripts", "hooks", "email-approval-gate.py")
    p = subprocess.run([sys.executable, gate], input=json.dumps(payload).encode(), capture_output=True,
                       env=dict(os.environ), timeout=60)
    return p.returncode, p.stderr.decode()


def approve(root, anchor):
    con = sqlite3.connect(os.path.join(root, "store", "claudeclaw.db"))
    con.execute(
        "INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at,"
        " resolved_at, resolved_by, content_hash, consumed_at)"
        " VALUES (hex(randomblob(6)), 'marveen', 'email_send', 'Email teszt', 'approved',"
        " CAST(strftime('%s','now') AS INTEGER)-60, CAST(strftime('%s','now') AS INTEGER), 'szabi', ?, NULL)",
        (anchor,))
    con.commit()
    con.close()


RULES = os.path.join(TMP, "copy-rules.json")
with open(RULES, "w", encoding="utf-8") as _fh:
    json.dump({"no_name_rule": True, "no_name_rule_reason": "teszt: nincs nev-szabaly"}, _fh)


def run_copy(payload):
    hook, _store = copy_gate_install(RULES)
    p = subprocess.run([sys.executable, hook], input=json.dumps(payload).encode(), capture_output=True,
                       env=dict(os.environ), timeout=60)
    return p.returncode, p.stderr.decode()


# ---- 2. approval gate (level 3, ledger off; allow cases also with the ledger on) -----------------------
hook_cases = [c for c in DOC["cases"] if "approval" in c["paths"]]
print(f"== approval gate, level 3: {len(hook_cases)} cases")
L3 = make_install("l3", 3)
L3_LEDGER = make_install("l3-ledger", 3, ledger=True)
for case in hook_cases:
    tool, inp = expand(case)
    payload = {"tool_name": tool, "tool_input": inp}
    code, err = run_approval(L3, payload)
    if case["expect"] == "deny":
        check("approval L3: " + case["label"], code == 2, f"exit={code} err={err[:160]!r}")
    else:
        check("approval L3: " + case["label"], code == 0, f"exit={code} err={err[:160]!r}")
        code, err = run_approval(L3_LEDGER, payload)
        check("approval L3, ledger on: " + case["label"], code == 0, f"exit={code} err={err[:160]!r}")

# a send with a MATCHING approval must still be refused (A2: "jovahagyas mellett is")
L2_LABELS = {"subject crlf / gmail__send_email", "subject ls / gmail__send_email",
             "field in_reply_to crlf / gmail__send_email", "headers dict Bcc / gmail__send_email",
             "raw base64 / gmail__send_email", "b64 run in body: Bcc, padded / gmail__send_email"}
print("== approval gate, level 2, WITH a matching approval")
for case in DOC["cases"]:
    if case["label"] not in L2_LABELS:
        continue
    root = make_install("l2-" + str(abs(hash(case["label"]))), 2)
    tool, inp = expand(case)
    payload = {"tool_name": tool, "tool_input": inp}
    code, err = run_approval(root, payload)
    m = re.search(r"\b([0-9a-f]{64})\b", err)
    if code != 2:
        check("approval L2 + approval: " + case["label"], False, f"first run (no approval) exit={code}")
        continue
    if m is None:
        check("approval L2 + approval: " + case["label"], True)  # refused before an anchor was issued
        continue
    approve(root, m.group(1))
    code, err = run_approval(root, payload)
    check("approval L2 + approval: " + case["label"], code == 2, f"exit={code} (the approved letter went through) err={err[:160]!r}")

# ---- 3. copy gate ------------------------------------------------------------------------------------
print(f"== copy gate: {len([c for c in DOC['cases'] if 'copy' in c['paths']])} cases")
for case in DOC["cases"]:
    if "copy" not in case["paths"]:
        continue
    tool, inp = expand(case)
    code, err = run_copy({"tool_name": tool, "tool_input": inp})
    if case["expect"] == "deny":
        check("copy: " + case["label"], code == 2, f"exit={code} err={err[:160]!r}")
    else:
        check("copy: " + case["label"], code == 0, f"exit={code} err={err[:160]!r}")

# ---- 3b. R1-E1 (Brainy decision 8643): a send whose header check cannot load is refused loudly -------------------
# The copy gate's stub for header_injection_reason used to return None. It now refuses a call the gate itself
# classifies as a send (by name or manage_email operation), naming the load failure and writing a gate-log line; a draft
# keeps None. Runs on a disposable copy of scripts/hooks + scripts/lib with email_extract.py broken.
print("== copy gate with a broken email_extract.py (R1-E1)")
BROKEN = os.path.join(TMP, "broken-tree")
_skip = shutil.ignore_patterns("__pycache__")
shutil.copytree(HOOKS, os.path.join(BROKEN, "scripts", "hooks"), ignore=_skip)
shutil.copytree(os.path.join(SCRIPTS, "lib"), os.path.join(BROKEN, "scripts", "lib"), ignore=_skip)
os.makedirs(os.path.join(BROKEN, "store"))
shutil.copy(RULES, os.path.join(BROKEN, "store", "outgoing-copy-gate-rules.json"))
with open(os.path.join(BROKEN, "scripts", "hooks", "email_extract.py"), "a", encoding="utf-8") as _fh:
    _fh.write("<" * 7 + " Updated upstream\n")  # assembled: this file holds no marker line
BROKEN_COPY = os.path.join(BROKEN, "scripts", "hooks", "outgoing-copy-gate.py")
BROKEN_LOG = os.path.join(BROKEN, "store", "outgoing-copy-gate.log")
_HU = "Kedves Ügyfelünk! Köszönjük a megkeresést, a választ hamarosan küldjük."


def run_broken_copy(payload):
    p = subprocess.run([sys.executable, BROKEN_COPY], input=json.dumps(payload).encode(), capture_output=True,
                       env=dict(os.environ), timeout=60)
    return p.returncode, p.stderr.decode()


for _name, _ti in (("mcp__gmail__send_email", {"to": [OK], "subject": "Ajanlat", "body": _HU}),
                   ("mcp__gmail__send_draft", {"draftId": "d1"}),
                   ("mcp__x__manage_email", {"operation": "send", "to": [OK], "subject": "Ajanlat", "body": _HU})):
    _code, _err = run_broken_copy({"tool_name": _name, "tool_input": _ti})
    check("copy gate, broken email_extract.py: %s refused naming the load failure" % _name,
          _code == 2 and "header_injection_reason" in _err and "nem toltheto be" in _err, f"exit={_code} err={_err[:200]!r}")
_log = open(BROKEN_LOG, encoding="utf-8").read() if os.path.exists(BROKEN_LOG) else ""
check("copy gate, broken email_extract.py: the refusals left gate-log lines",
      _log.count("a fejlec-injekcio ellenorzes nem toltheto be") == 3, f"log={_log[:300]!r}")
for _name, _ti in (("mcp__gmail__create_draft", {"to": [OK], "subject": "Ajanlat", "body": _HU}),
                   ("mcp__gmail__draft_email", {"to": [OK], "subject": "Ajanlat", "body": _HU}),
                   ("mcp__x__manage_email", {"operation": "send", "draft": True, "to": [OK], "subject": "Ajanlat", "body": _HU})):
    _code, _err = run_broken_copy({"tool_name": _name, "tool_input": _ti})
    check("copy gate, broken email_extract.py: %s is not refused by the header stub (verdict as before)" % _name,
          "header_injection_reason" not in _err, f"exit={_code} err={_err[:200]!r}")
_after = open(BROKEN_LOG, encoding="utf-8").read() if os.path.exists(BROKEN_LOG) else ""
check("copy gate, broken email_extract.py: no header-stub log line for the drafts",
      _after.count("a fejlec-injekcio ellenorzes nem toltheto be") == 3, f"log={_after[-300:]!r}")

# ---- 4. pins (denied today, must stay denied) ----------------------------------------------------------
print(f"== pins: {len(DOC['pins'])}")
# An unreadable API / script send is refused at level 2 WITHOUT an anchor (nothing an approval could be bound to);
# at level 3 the main-agent gate lets any send through, so level 2 is the level that shows the pin.
L2_PIN = make_install("l2-pin", 2)
for pin in DOC["pins"]:
    code, err = run_approval(L2_PIN, pin["payload"])
    check("pin approval L2: " + pin["label"], code == 2 and re.search(r"\b[0-9a-f]{64}\b", err) is None,
          f"exit={code} err={err[:200]!r}")

# ---- 5. hook command grammar ---------------------------------------------------------------------------
print(f"== command grammar: {len(DOC['graph_grammar'])}")
for g in DOC["graph_grammar"]:
    try:
        kind = ee.classify_graph_mail(g["cmd"])[0]
    except Exception as exc:  # noqa: BLE001
        check(g["label"], False, f"{type(exc).__name__}: {exc}")
        continue
    check(g["label"], kind == g["expect"], f"classified as {kind!r}, wanted {g['expect']!r}")

# ---- 6. support-mail/send.py ---------------------------------------------------------------------------
print(f"== support-mail send.py: {len(DOC['support_send'])}")
# Hermetic config, set before the import so lib / send read these and never a real .env value.
os.environ.update({"SUPPORT_OWNER_CC": "owner@example.test", "SUPPORT_MAILBOX": "box@example.test",
                   "SUPPORT_VAULT_KEY": "UNUSED-IN-TEST"})
sys.path.insert(0, SUPPORT)
import send  # noqa: E402
import lib   # noqa: E402

send.OWNER_CC = "owner@example.test"
_STORE = os.path.join(TMP, "support-store")
os.makedirs(_STORE)
with open(os.path.join(_STORE, "autonomy-config.json"), "w") as _fh:
    json.dump({"version": 1, "categories": [{"key": "email_send", "level": 3}]}, _fh)
send.sender_check.STORE = _STORE


class _SMTP:
    calls = []

    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def login(self, *a):
        pass

    def send_message(self, msg, to_addrs=None):
        _SMTP.calls.append({"to_addrs": list(to_addrs or [])})


class _IMAP:
    def __init__(self, *a, **k):
        pass

    def login(self, *a):
        pass

    def append(self, *a):
        pass

    def logout(self):
        pass


def run_send(argv):
    """send.main() with recorders in place of the network: (smtp call or None, how it ended)."""
    _SMTP.calls = []
    saved = (send.smtplib.SMTP_SSL, send.imaplib.IMAP4_SSL, lib.password, sys.argv)
    send.smtplib.SMTP_SSL, send.imaplib.IMAP4_SSL = _SMTP, _IMAP
    lib.password = lambda: "x"
    sys.argv = ["send.py"] + argv
    how = "returned"
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            send.main()
    except SystemExit as e:
        how = ("exit:" + str(e.code)) if e.code not in (None, 0) else "exit:0"
    except Exception as e:  # noqa: BLE001 -- measured: EmailMessage may raise before our own check
        how = "exception:" + type(e).__name__
    finally:
        send.smtplib.SMTP_SSL, send.imaplib.IMAP4_SSL, lib.password, sys.argv = saved
    return (_SMTP.calls[0] if _SMTP.calls else None), how


measured = {}
for s in DOC["support_send"]:
    argv = ["--to", s["to"], "--subject", s["subject"], "--body", "Szia"]
    if s["cc"]:
        argv += ["--cc", s["cc"]]
    call, how = run_send(argv)
    if s["expect"] == "refuse":
        # A refusal is our OWN explicit exit (A10): an uncaught exception from EmailMessage is not one.
        ok = call is None and how.startswith("exit:") and how != "exit:0"
        check(s["label"], ok, f"smtp_call={call is not None} ended={how}")
        key = how if call is None else "smtp reached"
        measured[key] = measured.get(key, 0) + 1
    else:
        check(s["label"], call is not None, f"smtp_call=False ended={how}")
print(f"  [INFO] send.py refuse-cases today (measurement for the coordinator): {measured}")

# ---- 7. A14: no PEP 604 in the hooks -------------------------------------------------------------------
print("== no PEP 604 (X | None) in the hooks")
for name in ("email_extract.py", "email-approval-gate.py", "outgoing-copy-gate.py"):
    with open(os.path.join(HOOKS, name), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    # With `from __future__ import annotations` an annotation is never evaluated: only code outside
    # annotations can break on 3.9.
    lazy = any(isinstance(n, ast.ImportFrom) and n.module == "__future__"
               and any(a.name == "annotations" for a in n.names) for n in tree.body)
    skip = set()
    if lazy:
        for n in ast.walk(tree):
            notes = []
            if isinstance(n, ast.arg) and n.annotation is not None:
                notes.append(n.annotation)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.returns is not None:
                notes.append(n.returns)
            elif isinstance(n, ast.AnnAssign):
                notes.append(n.annotation)
            for note in notes:
                skip.update(id(x) for x in ast.walk(note))
    bad = [n.lineno for n in ast.walk(tree)
           if isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr) and id(n) not in skip
           and any(isinstance(x, ast.Constant) and x.value is None for x in (n.left, n.right))]
    check(f"{name}: no `X | None`", not bad, f"lines {bad[:5]}")

print(f"\n{'ALL PASS' if not failed else str(len(failed)) + ' FAILED'}")
sys.exit(1 if failed else 0)
