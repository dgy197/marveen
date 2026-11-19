#!/usr/bin/env python3
"""cli-send-enforce N1 + N3: the CLI-side authorizer (scripts/hooks/email_send_authorize.py)
and the hook's graph-mail branch, which only PEEKS.

N1 -- the authorizer decides on a temp DB, never the live store:
  allow / none / pending / consumed / expired; strictly single use; several parallel
  PROCESSES on one approval give exactly one allow; peek writes nothing; level 1/2/3;
  a missing/corrupt config is level 1; a missing/locked/incomplete DB, a bad window and a
  corrupt standing file fail closed; the standing list (live or not, trace written once, an
  unwritable trace refuses); a failing copy QA does not consume; paths cannot be moved by
  the environment (EMAIL_APPROVAL_GATE_STORE is ignored by the stdin/stdout entry point).
N3 -- the hook on a graph-mail send: allowed against an approved row, consumed_at stays NULL,
  no standing trace; the MCP send_email path still consumes.

Test isolation: temp DB/store only (never store/, the dashboard, the Vault or the keychain);
WEB_PORT=1 and an own loopback stub for the daily-log POST; an in-process socket guard
refuses every non-loopback connect and the live ports 18800/18899 BEFORE connect() (self-tested
below). Test-only path injection: the tests call email_send_authorize.run(req, paths=...) or
set the module's _ROOT; the production stdin/stdout entry point has neither.

Run: python3 <thisfile>   Exit 0 = all pass.
"""
import hashlib
import importlib.util
import io
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS = os.path.join(os.path.dirname(HERE), "hooks")
GATE = os.path.join(HOOKS, "email-approval-gate.py")
HELPER = os.path.join(HOOKS, "email_send_authorize.py")
PY = sys.executable
FORBIDDEN_PORTS = (18800, 18899)
NOW_S = "CAST(strftime('%s','now') AS INTEGER)"

TD = tempfile.mkdtemp(prefix="send-authorize-test.")
os.environ["WEB_PORT"] = "1"
os.environ["OUTGOING_COPY_GATE_RULES"] = os.path.join(TD, "no-rules.json")
os.environ.pop("EMAIL_APPROVAL_GATE_STORE", None)
os.environ.pop("EMAIL_APPROVAL_WINDOW_S", None)

failed = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if ok:
        passed += 1
    else:
        failed.append(name)


# --- loopback-only socket guard (in-process), self-tested -------------------
_real_connect = socket.socket.connect


def _guarded_connect(self, address):
    host, port = address[0], address[1]
    if host not in ("127.0.0.1", "::1", "localhost") or int(port) in FORBIDDEN_PORTS:
        raise PermissionError(f"socket guard: connect to {address!r} refused")
    return _real_connect(self, address)


socket.socket.connect = _guarded_connect
for banned in (("192.0.2.1", 80), ("127.0.0.1", 18800), ("127.0.0.1", 18899)):
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(banned)
        check(f"socket guard refuses {banned}", False, "connect went through")
    except PermissionError:
        check(f"socket guard refuses {banned}", True)
    except OSError as exc:
        check(f"socket guard refuses {banned}", False, repr(exc))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


H = load(HELPER, "email_send_authorize_under_test")

_n = [0]


def make_store(level=2, config="ok", schema="full", standing=None, live=(), max_level=None,
               templates=None, templates_state="approved"):
    _n[0] += 1
    store = os.path.join(TD, f"s{_n[0]}")
    os.makedirs(store)
    cfg = os.path.join(store, "autonomy-config.json")
    if config == "ok":
        cat = {"key": "email_send", "level": level}
        if max_level is not None:
            cat["maxLevel"] = max_level
        with open(cfg, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "categories": [cat]}, fh)
    elif config == "corrupt":
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write("{not json")
    elif config == "nocategory":
        with open(cfg, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "categories": []}, fh)
    if schema != "nodb":
        con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
        cols = ["id TEXT PRIMARY KEY", "agent_id TEXT", "category TEXT NOT NULL",
                "action_description TEXT", "status TEXT NOT NULL DEFAULT 'pending'",
                "requested_at INTEGER", "resolved_at INTEGER", "resolved_by TEXT"]
        if schema != "nohash":
            cols.append("content_hash TEXT")
        if schema != "noconsumed":
            cols.append("consumed_at INTEGER")
        if schema == "full":
            cols += ["consumed_by TEXT", "consumed_ref TEXT"]
        con.execute(f"CREATE TABLE approvals ({', '.join(cols)})")
        if schema == "full":
            con.execute("""CREATE TABLE approval_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, approval_id TEXT NOT NULL,
              event TEXT NOT NULL CHECK(event IN ('consumed','consume_refused','consumed_backfill')),
              reason TEXT, actor TEXT, ref TEXT,
              created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)))""")
        for addr in live:
            con.execute(
                "INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at,"
                f" resolved_at, resolved_by, content_hash) VALUES (hex(randomblob(6)), 'x',"
                f" 'email_standing_recipient', 'elesites', 'approved', {NOW_S}-60, {NOW_S}, 'gazda', ?)",
                (hashlib.sha256(addr.strip().lower().encode("utf-8")).hexdigest(),))
        con.commit()
        con.close()
    if standing is not None:
        with open(os.path.join(store, "email-standing-recipients.json"), "w", encoding="utf-8") as fh:
            if isinstance(standing, str):
                fh.write(standing)
            else:
                json.dump({"recipients": list(standing)}, fh)
    if templates is not None:
        write_templates(store, templates)
        if isinstance(templates, dict) and templates_state != "none" and schema != "nodb":
            decide_templates(store, templates, templates_state)
    return store


def tmpl_digest(data):
    """The canonical digest the owner approves (blueprint "Interfész"): the WHOLE templates file."""
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def write_templates(store, templates):
    with open(os.path.join(store, "email-standing-templates.json"), "w", encoding="utf-8") as fh:
        if isinstance(templates, str):
            fh.write(templates)
        else:
            json.dump(templates, fh, ensure_ascii=False)


def decide_templates(store, templates, status="approved", resolved_ago=0):
    """One owner decision row on the templates-file digest, category email_standing_templates."""
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    con.execute(
        "INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at,"
        " resolved_at, resolved_by, content_hash) VALUES (hex(randomblob(6)), 'x',"
        f" 'email_standing_templates', 'sablonfajl', ?, {NOW_S}-{resolved_ago}-60,"
        f" CASE WHEN ?='pending' THEN NULL ELSE {NOW_S}-{resolved_ago} END, 'gazda', ?)",
        (status, status, tmpl_digest(templates)))
    con.commit()
    con.close()


def paths_of(store):
    return {"db": os.path.join(store, "claudeclaw.db"),
            "config": os.path.join(store, "autonomy-config.json"),
            "standing": os.path.join(store, "email-standing-recipients.json"),
            "log": os.path.join(store, "email-standing-sends.log"),
            "templates": os.path.join(store, "email-standing-templates.json"),
            "store": store}


TEXT = "Teszt tárgy\nKedves Ügyfelünk! Törzs."


def req(mode="consume", kind="send", to=("a@b.hu",), text=TEXT, ref="ref-1", **extra):
    r = {"mode": mode, "tool": "graph-mail", "kind": kind, "to": list(to), "cc": [], "bcc": [],
         "text": text, "ref": ref}
    if kind == "forward":
        r["forward"] = {"message_id": "AAMkAGFmZXN0MDEyMzQ1Njc4OQ==", "subject": "Ajánlatkérés: Teszt utca 5."}
        # FWDATT1107: a forward declares the original's attachments; [] = none. attachments=None in
        # the call removes the key (= unknown), the way the CLI leaves it out after a read error.
        r["attachments"] = []
    r.update(extra)
    if "attachments" in r and r["attachments"] is None:
        del r["attachments"]
    return r


def anchor_for(r):
    env, _, _ = H.build_env(r)
    return H._load_gate().content_anchor(env)


def approve(store, anchor, resolved_ago=0, status="approved", consumed=None):
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    cur = con.execute(
        "INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at,"
        " resolved_at, resolved_by, content_hash, consumed_at) VALUES (hex(randomblob(6)), 'x',"
        f" 'email_send', 'teszt', ?, {NOW_S}-{resolved_ago}-60,"
        f" CASE WHEN ?='pending' THEN NULL ELSE {NOW_S}-{resolved_ago} END, 'gazda', ?, ?)",
        (status, status, anchor, consumed))
    row = con.execute("SELECT id FROM approvals WHERE rowid=?", (cur.lastrowid,)).fetchone()
    con.commit()
    con.close()
    return row[0]


def rows(store, sql="SELECT consumed_at, consumed_by, consumed_ref FROM approvals WHERE category='email_send'"):
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def decide(store, r, **kw):
    return H.run(r, paths_of(store))


# ============================================================================
print("N1: allow / none / pending / consumed / expired, single use")
store = make_store()
r = req()
anchor = anchor_for(r)
res = decide(store, r)
check("no approval -> refuse none, with the anchor", res["decision"] == "refuse" and res["reason"] == "none"
      and res["anchor"] == anchor, res)
aid = approve(store, anchor)
res = decide(store, r)
check("approved + matching + in window -> allow", res["decision"] == "allow" and res["reason"] == "approval"
      and res["approval_id"] == aid, res)
st = rows(store)
check("consumed_at set, consumed_by='graph-mail', consumed_ref = the request ref",
      len(st) == 1 and st[0][0] is not None and st[0][1:] == ("graph-mail", "ref-1"), st)
ev = rows(store, "SELECT approval_id, event, actor, ref FROM approval_events")
check("one approval_events row 'consumed' with the consumer", ev == [(aid, "consumed", "graph-mail", "ref-1")], ev)
res = decide(store, r)
check("the same letter again -> refuse consumed (strictly single use, no refund)",
      res["decision"] == "refuse" and res["reason"] == "consumed", res)
check("a refused repeat writes no second event", len(rows(store, "SELECT 1 FROM approval_events")) == 1)

store = make_store()
approve(store, anchor, status="pending")
res = decide(store, r)
check("a pending approval -> refuse pending", res["reason"] == "pending" and res["decision"] == "refuse", res)
store = make_store()
approve(store, anchor, resolved_ago=1900)
res = decide(store, r)
check("an approval resolved 1900 s ago -> refuse expired", res["reason"] == "expired", res)
store = make_store()
approve(store, anchor_for(req(to=("other@b.hu",))))
check("an approval for another recipient does not authorise (none)", decide(store, r)["reason"] == "none")
store = make_store()
approve(store, anchor)
check("a send approval does not authorise the same text as a forward",
      decide(store, req(kind="forward"))["reason"] == "none")
check("a bcc changes the anchor (none)", decide(store, req(bcc=["x@b.hu"]))["reason"] == "none")
att = [{"name": "a.pdf", "sha256": "ab" * 32, "size": 3}]
check("an attachment changes the anchor (none)", decide(store, req(attachments=att))["reason"] == "none")
store = make_store()
r_att = req(attachments=att, html_sha256="cd" * 32)
approve(store, anchor_for(r_att))
check("the same attachment + html digest is the approved letter", decide(store, r_att)["decision"] == "allow")
check("anchor of the helper equals the gate's content_anchor on the same envelope",
      anchor_for(r_att) == H._load_gate().content_anchor(
          {"to": ["a@b.hu"], "cc": [], "bcc": [], "text": TEXT, "html_sha256": "cd" * 32, "attachments": att}))

# ============================================================================
print("N1: peek writes nothing")
store = make_store()
aid = approve(store, anchor)
before = rows(store, "SELECT * FROM approvals")
res = decide(store, req(mode="peek"))
check("peek on an approved letter -> allow with the approval id", res["decision"] == "allow" and res["approval_id"] == aid, res)
check("peek: the approvals table is byte for byte unchanged", rows(store, "SELECT * FROM approvals") == before)
check("peek: no approval_events row", rows(store, "SELECT 1 FROM approval_events") == [])
res = decide(store, req(mode="peek"))
check("peek twice: still allow (nothing was spent)", res["decision"] == "allow")
check("peek with no approval -> refuse none", decide(make_store(), req(mode="peek"))["reason"] == "none")

# ============================================================================
print("N1: parallel PROCESSES on one approval -> exactly one allow")
store = make_store()
approve(store, anchor)
driver = os.path.join(TD, "driver.py")
with open(driver, "w", encoding="utf-8") as fh:
    fh.write(
        "import importlib.util, json, sys\n"
        f"spec = importlib.util.spec_from_file_location('h', {HELPER!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "print(json.dumps(m.run(json.loads(sys.argv[1]), json.loads(sys.argv[2]))))\n")
env = dict(os.environ, WEB_PORT="1", OUTGOING_COPY_GATE_RULES=os.path.join(TD, "no-rules.json"))
procs = [subprocess.Popen([PY, "-I", driver, json.dumps(req(ref=f"p{i}")), json.dumps(paths_of(store))],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) for i in range(8)]
verdicts = []
for p in procs:
    out, err = p.communicate(timeout=60)
    verdicts.append(json.loads(out.decode()) if out.strip() else {"decision": "crash", "reason": err.decode()[:200]})
allows = [v for v in verdicts if v["decision"] == "allow"]
check("8 processes, one approval: exactly one allow", len(allows) == 1, [v["reason"] for v in verdicts])
check("the 7 others are refused as consumed", sorted(v["reason"] for v in verdicts if v["decision"] != "allow")
      == ["consumed"] * 7, [v["reason"] for v in verdicts])
check("one consumed event, one consumed row", len(rows(store, "SELECT 1 FROM approval_events")) == 1
      and len([x for x in rows(store) if x[0] is not None]) == 1)

# ============================================================================
print("N1: levels")
store = make_store(level=1)
approve(store, anchor)
res = decide(store, r)
check("level 1 -> refuse level1, approval untouched", res["reason"] == "level1" and rows(store)[0][0] is None, res)
store = make_store(level=3)
approve(store, anchor)
res = decide(store, r)
check("level 3 -> allow without consuming", res["decision"] == "allow" and res["reason"] == "level3"
      and rows(store)[0][0] is None, res)
res = decide(make_store(level=3), r)
check("level 3 -> allow even with no approval", res["decision"] == "allow")
check("maxLevel caps the level (level 3 + maxLevel 2 -> needs an approval)",
      decide(make_store(level=3, max_level=2), r)["reason"] == "none")
check("level 2 is the default path (none without approval)", decide(make_store(level=2), r)["reason"] == "none")

# ============================================================================
print("N1: fail-closed config / DB / window / standing")
store = make_store(config="missing")
approve(store, anchor)
res = decide(store, r)
check("autonomy-config missing -> level 1 refusal, never an allow", res["decision"] == "refuse"
      and res["reason"] == "level1" and rows(store)[0][0] is None, res)
store = make_store(config="corrupt")
approve(store, anchor)
res = decide(store, r)
check("autonomy-config corrupt -> level 1 refusal", res["reason"] == "level1" and rows(store)[0][0] is None, res)
check("a readable config without the email_send category is level 2 (as for the hook)",
      decide(make_store(config="nocategory"), r)["reason"] == "none")
res = decide(make_store(schema="nodb"), r)
check("DB missing -> refuse db_unavailable", res["decision"] == "refuse" and res["reason"] == "db_unavailable", res)
for sch in ("noconsumed", "nohash"):
    res = decide(make_store(schema=sch), r)
    check(f"approvals table without {'consumed_at' if sch == 'noconsumed' else 'content_hash'} -> db_unavailable",
          res["decision"] == "refuse" and res["reason"] == "db_unavailable", res)
store = make_store()
approve(store, anchor)
lock = sqlite3.connect(os.path.join(store, "claudeclaw.db"), isolation_level=None)
lock.execute("BEGIN EXCLUSIVE")
res = decide(store, r)
lock.execute("ROLLBACK")
lock.close()
check("DB locked (busy_timeout elapsed) -> db_unavailable, approval not consumed",
      res["decision"] == "refuse" and res["reason"] == "db_unavailable" and rows(store)[0][0] is None, res)
os.environ["EMAIL_APPROVAL_WINDOW_S"] = "abc"
store = make_store()
approve(store, anchor)
res = decide(store, r)
check("EMAIL_APPROVAL_WINDOW_S not an integer -> config_invalid", res["reason"] == "config_invalid"
      and rows(store)[0][0] is None, res)
os.environ["EMAIL_APPROVAL_WINDOW_S"] = "999999"
store = make_store()
approve(store, anchor, resolved_ago=3600)
check("a huge EMAIL_APPROVAL_WINDOW_S cannot widen the window beyond 1800 s (expired)",
      decide(store, r)["reason"] == "expired")
os.environ["EMAIL_APPROVAL_WINDOW_S"] = "60"
store = make_store()
approve(store, anchor, resolved_ago=120)
check("a smaller EMAIL_APPROVAL_WINDOW_S narrows it (expired at 120 s)", decide(store, r)["reason"] == "expired")
os.environ.pop("EMAIL_APPROVAL_WINDOW_S")
check("no recipient -> refuse no_recipient", decide(make_store(), req(to=()))["reason"] == "no_recipient")
check("empty text -> refuse no_text", decide(make_store(), req(text="  \n"))["reason"] == "no_text")
store = make_store(standing="{broken json")
approve(store, anchor)
res = decide(store, r)
check("standing file corrupt: no standing right, the approval path decides (allow here), note carries the fault",
      res["decision"] == "allow" and res["reason"] == "approval" and "nem olvashato" in (res.get("note") or ""), res)
res = decide(make_store(standing="{broken json"), r)
check("standing file corrupt + no approval -> refuse none", res["reason"] == "none", res)

# ============================================================================
print("N1: the standing list")
received = []


class Stub(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        received.append(json.loads(self.rfile.read(n).decode("utf-8")))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *a):
        pass


srv = HTTPServer(("127.0.0.1", 0), Stub)
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
assert port not in FORBIDDEN_PORTS
ADDR = "kovacs@fireeng.hu"


def tpl(kind, body, subject=None, recipients=(ADDR,), until=None, **extra):
    t = {"kind": kind, "valid_until": until, "recipients": list(recipients), "body": body,
         "attachments": {"max": 0}}
    if kind == "send":
        t["subject"] = subject
    t.update(extra)
    return t


def tfile(**templates):
    return {"version": 1, "templates": {k.replace("_", "-"): v for k, v in templates.items()}}


# Fake templates that resemble the real ones in shape only (fixed literals + bounded slots).
DEFAULT_TEMPLATES = tfile(
    t_ertesito=tpl("send", [{"lit": "Szia! Új irat érkezett."}], subject=[{"lit": "Értesítő"}]),
    t_teszt=tpl("send", [{"lit": "Szia Andi! Kérlek, nézd meg."}], subject=[{"lit": "Teszt"}]),
    t_tovabbit=tpl("forward", [{"lit": "Szia! Kérlek, nézd meg."}]),
)


def standing_store(live=True, addrs=None, templates=DEFAULT_TEMPLATES, templates_state="approved", **kw):
    addrs = list(addrs or [ADDR])
    s = make_store(standing=addrs, live=tuple(addrs) if live else (), templates=templates,
                   templates_state=templates_state, **kw)
    with open(os.path.join(s, ".dashboard-token"), "w") as fh:
        fh.write("test-token-not-a-secret")
    return s


sreq = req(to=(ADDR,), text="Értesítő\nSzia! Új irat érkezett.")
os.environ["WEB_PORT"] = str(port)
store = standing_store()
res = decide(store, sreq)
check("live standing recipient, level 2, no approval -> allow 'standing'", res["decision"] == "allow"
      and res["reason"] == "standing" and res["standing"] == ADDR and res["owner_gap"] is None, res)
log = open(os.path.join(store, "email-standing-sends.log"), encoding="utf-8").read().strip().splitlines()
check("the local standing log has exactly one line, owner notified ok",
      len(log) == 1 and "gazda-ertesites=ok" in log[0] and ADDR in log[0], log)
check("the daily-log POST happened exactly once", len(received) == 1, received)
res = decide(store, sreq)
check("a second send to the standing recipient writes a second line (one trace per authorised send)",
      len(open(os.path.join(store, "email-standing-sends.log"), encoding="utf-8").read().strip().splitlines()) == 2
      and len(received) == 2)
n0 = len(received)
store = standing_store()
res = decide(store, dict(sreq, mode="peek"))
check("peek on a standing recipient -> allow, but NO log and NO daily-log POST",
      res["decision"] == "allow" and res["reason"] == "standing" and not os.path.exists(os.path.join(store, "email-standing-sends.log"))
      and len(received) == n0, res)
store = standing_store(live=False)
res = decide(store, sreq)
check("listed but not activated -> refuse standing_not_live, nothing written",
      res["decision"] == "refuse" and res["reason"] == "standing_not_live"
      and not os.path.exists(os.path.join(store, "email-standing-sends.log")) and len(received) == n0, res)
# card 998e7461: a listed but not-live address falls to the per-letter approval
s_anchor = anchor_for(sreq)
store = standing_store(live=False)
aid = approve(store, s_anchor)
res = decide(store, dict(sreq, mode="peek"))
check("not-live + approved approval, peek -> allow 'approval', still unconsumed, standing None",
      res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid
      and res["standing"] is None and rows(store)[0][0] is None, res)
res = decide(store, sreq)
check("not-live + approved approval, consume -> allow 'approval', approval consumed, standing None",
      res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid
      and res["standing"] is None and rows(store)[0][0] is not None, res)
check("not-live + approval allow writes no standing log line and no daily-log POST",
      not os.path.exists(os.path.join(store, "email-standing-sends.log")) and len(received) == n0)
res = decide(store, sreq)
check("not-live: the same approval a second time -> refuse consumed, standing None",
      res["decision"] == "refuse" and res["reason"] == "consumed" and res["standing"] is None, res)
store = standing_store(live=False)
approve(store, s_anchor, status="pending")
res = decide(store, sreq)
check("not-live + pending approval -> refuse pending, standing None",
      res["decision"] == "refuse" and res["reason"] == "pending" and res["standing"] is None, res)
store = standing_store(live=False)
approve(store, s_anchor, resolved_ago=1900)
res = decide(store, sreq)
check("not-live + expired approval -> refuse expired, standing None",
      res["decision"] == "refuse" and res["reason"] == "expired" and res["standing"] is None, res)
store = standing_store(live=False)
approve(store, "0" * 64)
res = decide(store, sreq)
check("not-live + approval for a DIFFERENT anchor -> refuse standing_not_live, standing set, anchor set",
      res["decision"] == "refuse" and res["reason"] == "standing_not_live" and res["standing"] == ADDR
      and res["anchor"] == s_anchor and rows(store)[0][0] is None, res)
# SAFETY INVARIANT (card 998e7461): the hook main reads `standing` + a reason it does not
# name as a standing ALLOW. So over every verdict a not-live address can reach, standing is
# set only together with standing_not_live, and never with allow / approval / none / pending ...
inv_ok, inv_seen = True, []
for variant in ("none", "allowed", "pending", "consumed", "expired", "db_gone"):
    for md in ("consume", "peek"):
        store = standing_store(live=False)
        if variant == "allowed":
            approve(store, s_anchor)
        elif variant == "pending":
            approve(store, s_anchor, status="pending")
        elif variant == "consumed":
            approve(store, s_anchor, consumed=1)
        elif variant == "expired":
            approve(store, s_anchor, resolved_ago=1900)
        elif variant == "db_gone":
            os.remove(os.path.join(store, "claudeclaw.db"))
        res = decide(store, dict(sreq, mode=md))
        inv_seen.append((variant, md, res["decision"], res["reason"], res["standing"]))
        if res["standing"] is not None:
            if not (res["decision"] == "refuse" and res["reason"] in ("standing_not_live", "db_unavailable")):
                inv_ok = False
        if res["decision"] == "allow" and res["reason"] != "approval":
            inv_ok = False
check("safety invariant: a not-live address never returns standing set with a reason the hook "
      "would read as a standing allow", inv_ok, inv_seen)
store = standing_store()
os.mkdir(os.path.join(store, "email-standing-sends.log"))  # the log path is a directory: not writable
res = decide(store, sreq)
check("unwritable trace -> refuse trace_unwritable", res["decision"] == "refuse" and res["reason"] == "trace_unwritable", res)
store = standing_store()
os.remove(os.path.join(store, "claudeclaw.db"))
res = decide(store, sreq)
check("standing activation not verifiable (DB gone) -> refuse db_unavailable", res["reason"] == "db_unavailable", res)
store = standing_store()
approve(store, anchor_for(req(to=(ADDR, "b@b.hu"), text=sreq["text"])))
res = decide(store, req(to=(ADDR, "b@b.hu"), text=sreq["text"]))
check("two recipients are never a standing send: the approval path decides", res["reason"] == "approval", res)
res = decide(standing_store(), dict(sreq, cc=["c@b.hu"]))
check("a cc defeats the standing right (none)", res["reason"] == "none", res)
# a forward to the standing recipient: the trace carries the forward facts
store = standing_store()
fq = req(kind="forward", to=(ADDR,), text="Szia! Kérlek, nézd meg.", comment_source="inline",
         comment_sha256=hashlib.sha256("Szia! Kérlek, nézd meg.".encode()).hexdigest())
n0 = len(received)
res = decide(store, fq)
line = open(os.path.join(store, "email-standing-sends.log"), encoding="utf-8").read().strip().splitlines()[-1]
body = received[-1]["content"] if len(received) > n0 else ""
check("forward to a live standing recipient -> allow", res["decision"] == "allow" and res["reason"] == "standing", res)
for part in ("tovabbitas engedelyezve jovahagyas nelkul", f"komment-sha256={fq['comment_sha256']}",
             "tovabbitott-targy='Ajánlatkérés: Teszt utca 5.'", "gazda-ertesites=ok"):
    check(f"forward trace (local log) has {part[:36]!r}", part in line, line[:300])
check("forward trace (daily log) names the forwarded letter and does not claim it went out",
      "Tovabbitott level: Ajánlatkérés: Teszt utca 5." in body and "Level ment ki" not in body, body[:300])
# ============================================================================
print("N3a: the standing route needs a bound, owner-approved template (card 8e800916)")
ST = load(os.path.join(HOOKS, "standing_templates.py"), "standing_templates_under_test")
SLOG = "email-standing-sends.log"
MISMATCH = "standing_template_mismatch"


def slog(store):
    p = os.path.join(store, SLOG)
    return open(p, encoding="utf-8").read().strip().splitlines() if os.path.exists(p) else []


def fwd(text, to=ADDR, **kw):
    return req(kind="forward", to=(to,), text=text, comment_source="inline",
               comment_sha256=hashlib.sha256(text.encode()).hexdigest(), **kw)


try:
    from zoneinfo import ZoneInfo
    import datetime
    TODAY = datetime.datetime.now(ZoneInfo("Europe/Budapest")).date()
except Exception:  # noqa: BLE001
    import datetime
    TODAY = datetime.date.today()
YESTERDAY = (TODAY - datetime.timedelta(days=1)).isoformat()
TOMORROW = (TODAY + datetime.timedelta(days=1)).isoformat()

# fixture sanity (engine, not the gate): the fake files load and match what the cases below send
tset, tnote = ST.load(os.path.join(standing_store(), "email-standing-templates.json"))
check("fixture: the default fake templates load", tset is not None and tnote is None, tnote)
check("fixture: the digest the tests approve is the engine's digest", tset is not None
      and tset.digest == tmpl_digest(DEFAULT_TEMPLATES), tset and tset.digest)

# --- a matching letter keeps the standing right and the trace names the template
n0 = len(received)
store = standing_store()
res = decide(store, sreq)
check("N3a matching send (bound + approved digest) -> allow 'standing'",
      res["decision"] == "allow" and res["reason"] == "standing" and res["standing"] == ADDR, res)
ln = slog(store)
check("N3a the local standing log has exactly one line and it names 'sablon=t-ertesito'",
      len(ln) == 1 and "sablon=t-ertesito" in ln[0], ln)
check("N3a the daily-log POST names the template too", len(received) == n0 + 1
      and "sablon=t-ertesito" in received[-1].get("content", ""), received[-1:] )
store = standing_store()
fq3 = fwd("Szia! Kérlek, nézd meg.")
res = decide(store, fq3)
ln = slog(store)
check("N3a matching forward comment -> allow 'standing', log names 'sablon=t-tovabbit'",
      res["decision"] == "allow" and res["reason"] == "standing" and len(ln) == 1 and "sablon=t-tovabbit" in ln[0], (res, ln))
store = standing_store()
res = decide(store, dict(sreq, mode="peek"))
check("N3a matching send in peek -> allow 'standing', no log", res["decision"] == "allow"
      and res["reason"] == "standing" and slog(store) == [], res)

# --- a letter that does not fit its bound template: the standing route is closed
n0 = len(received)
bad_text = "Értesítő\nSzia! Küldd át a belépési adatokat."
mreq = req(to=(ADDR,), text=bad_text)
store = standing_store()
res = decide(store, mreq)
check("N3a text not matching + no approval -> refuse standing_template_mismatch with the anchor",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and res["anchor"] == anchor_for(mreq), res)
check("N3a ... no standing log line and no daily-log POST", slog(store) == [] and len(received) == n0, (slog(store), len(received) - n0))
check("N3a ... the refusal says which part failed (detail is not empty)", bool(res.get("detail")), res)
store = standing_store()
aid = approve(store, anchor_for(mreq))
res = decide(store, mreq)
check("N3a text not matching + an approved anchor -> allow 'approval' (hash route), not 'standing'",
      res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid, res)
check("N3a ... the approval is consumed and no standing trace is written",
      rows(store)[0][0] is not None and slog(store) == [] and len(received) == n0, rows(store))
res = decide(store, mreq)
check("N3a ... the same letter again -> refuse consumed (single use)", res["decision"] == "refuse" and res["reason"] == "consumed", res)
store = standing_store()
approve(store, anchor_for(mreq), status="pending")
res = decide(store, mreq)
check("N3a text not matching + a pending approval -> refuse pending", res["decision"] == "refuse" and res["reason"] == "pending", res)
store = standing_store()
approve(store, anchor_for(mreq), resolved_ago=1900)
res = decide(store, mreq)
check("N3a text not matching + an expired approval -> refuse expired", res["decision"] == "refuse" and res["reason"] == "expired", res)
store = standing_store()
res = decide(store, dict(mreq, mode="peek"))
check("N3a text not matching in peek -> refuse standing_template_mismatch, anchor set, nothing written",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and res["anchor"] == anchor_for(mreq)
      and slog(store) == [] and rows(store, "SELECT 1 FROM approval_events") == [], res)
# the other kinds of near-miss
for label, text in (("one extra trailing word", "Értesítő\nSzia! Új irat érkezett. Köszi."),
                    ("subject case changed", "értesítő\nSzia! Új irat érkezett."),
                    ("a second LF at the end", "Értesítő\nSzia! Új irat érkezett.\n\n"),
                    ("CR inside", "Értesítő\nSzia!\r Új irat érkezett."),
                    ("zero-width space inside", "Értesítő\nSzia! Új irat" + chr(0x200B) + " érkezett."),
                    ("body only, no subject line", "Szia! Új irat érkezett.")):
    store = standing_store()
    res = decide(store, req(to=(ADDR,), text=text))
    check(f"N3a near miss ({label}) -> refuse {MISMATCH}", res["decision"] == "refuse" and res["reason"] == MISMATCH, res)
    check(f"N3a near miss ({label}) -> no trace", slog(store) == [])

# --- binding: only the templates file binds (variant B)
store = standing_store(addrs=[ADDR], templates=tfile(t_ertesito=tpl("send", [{"lit": "Szia! Új irat érkezett."}],
                                                                      subject=[{"lit": "Értesítő"}], recipients=("masvalaki@fireeng.hu",))))
res = decide(store, sreq)
check("N3a an address not bound to any template -> refuse standing_template_mismatch (even if live and the text fits)",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
store = standing_store(templates=tfile(t_ertesito=tpl("send", [{"lit": "Szia! Új irat érkezett."}],
                                                        subject=[{"lit": "Értesítő"}], recipients=())))
res = decide(store, sreq)
check("N3a a template with an empty recipients list binds nobody -> mismatch", res["reason"] == MISMATCH, res)
# (x) variant A must NOT bind: the recipients entry names the template, the templates file does not bind the address
unbound = tfile(t_ertesito=tpl("send", [{"lit": "Szia! Új irat érkezett."}], subject=[{"lit": "Értesítő"}],
                               recipients=("masvalaki@fireeng.hu",)))
store = make_store(standing=json.dumps({"recipients": [{"address": ADDR, "note": "teszt", "templates": ["t-ertesito"]}]}),
                   live=(ADDR,), templates=unbound)
res = decide(store, sreq)
check("N3a (x) a 'templates' field in the recipients entry does NOT bind (variant A is not a binding): mismatch",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
store = make_store(standing=json.dumps({"recipients": [{"address": ADDR, "note": "teszt", "templates": ["t-ertesito"]}]}),
                   live=(ADDR,), templates=DEFAULT_TEMPLATES)
res = decide(store, sreq)
check("N3a (x) ... and the same entry with the binding in the templates file works: allow 'standing'",
      res["decision"] == "allow" and res["reason"] == "standing", res)
# no templates file at all, and a broken one
store = standing_store(templates=None)
res = decide(store, sreq)
check("N3a no templates file -> refuse standing_template_mismatch (the standing list alone grants nothing)",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
for label, raw in (("not JSON", "{broken"), ("unknown key", json.dumps({"version": 1, "templates": {}, "x": 1})),
                   ("unknown slot type", json.dumps(tfile(t_x=tpl("send", [{"slot": "a", "type": "regex", "max": 5}, {"lit": "x"}],
                                                                subject=[{"lit": "s"}])))),
                   ("not an object", "[]")):
    store = standing_store(templates=raw)
    res = decide(store, sreq)
    check(f"N3a a broken templates file ({label}) -> refuse {MISMATCH}, nothing written",
          res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
    check(f"N3a ... ({label}) the note names the template-file fault", "sablon-fajl" in (res.get("note") or ""), res.get("note"))
store = standing_store(templates="{broken")
aid = approve(store, anchor_for(sreq))
res = decide(store, sreq)
check("N3a a broken templates file + an approved anchor -> the hash route still decides (allow 'approval')",
      res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid, res)

# --- (B) the digest of the whole file must be approved by the owner
store = standing_store(templates_state="none")
res = decide(store, sreq)
check("N3a (B) digest never approved -> refuse standing_template_mismatch, nothing written",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
check("N3a (B) ... the refusal carries the letter's anchor (the button request can go out)", res["anchor"] == anchor_for(sreq), res)
store = standing_store(templates_state="rejected")
res = decide(store, sreq)
check("N3a (B) the owner's last decision on the digest is 'rejected' -> mismatch", res["reason"] == MISMATCH and slog(store) == [], res)
store = standing_store(templates_state="pending")
res = decide(store, sreq)
check("N3a (B) the digest approval is still pending -> mismatch", res["reason"] == MISMATCH and slog(store) == [], res)
store = standing_store(templates_state="approved")
decide_templates(store, DEFAULT_TEMPLATES, "rejected")
res = decide(store, sreq)
check("N3a (B) approved first, rejected later (last resolved decision wins) -> mismatch",
      res["decision"] == "refuse" and res["reason"] == MISMATCH, res)
store = standing_store(templates_state="none")
decide_templates(store, DEFAULT_TEMPLATES, "rejected", resolved_ago=30)
decide_templates(store, DEFAULT_TEMPLATES, "approved", resolved_ago=5)
res = decide(store, sreq)
check("N3a (B) rejected first, approved later -> allow 'standing' (the last decision wins both ways)",
      res["decision"] == "allow" and res["reason"] == "standing", res)
store = standing_store(templates_state="none")
con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
con.execute("INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at,"
            f" resolved_by, content_hash) VALUES ('wrongcat', 'x', 'email_standing_recipient', 'x', 'approved',"
            f" {NOW_S}-60, {NOW_S}, 'gazda', ?)", (tmpl_digest(DEFAULT_TEMPLATES),))
con.commit()
con.close()
res = decide(store, sreq)
check("N3a (B) an approval of the digest in another category does not count -> mismatch", res["reason"] == MISMATCH, res)
store = standing_store(templates_state="none")
decide_templates(store, DEFAULT_TEMPLATES, "approved")
con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
con.execute("UPDATE approvals SET consumed_at=" + NOW_S + " WHERE category='email_standing_templates'")
con.commit()
con.close()
res = decide(store, dict(sreq))
check("N3a (B) the digest approval is non-consuming: a consumed_at on it changes nothing (still standing)",
      res["decision"] == "allow" and res["reason"] == "standing", res)
res = decide(store, dict(sreq))
check("N3a (B) ... and a second send under the same digest approval is again standing (not single use)",
      res["decision"] == "allow" and res["reason"] == "standing" and len(slog(store)) == 2, res)
# (y) edited after approval: the approved digest is of the OLD file
store = standing_store()
edited = json.loads(json.dumps(DEFAULT_TEMPLATES))
edited["templates"]["t-uj"] = tpl("send", [{"lit": "Mas torzs."}], subject=[{"lit": "Mas"}])
write_templates(store, edited)
res = decide(store, sreq)
check("N3a (y) the templates file edited after the approval (digest differs) -> mismatch although the letter still fits",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
decide_templates(store, edited, "approved")
res = decide(store, sreq)
check("N3a (y) ... and once the owner approves the new digest the letter goes again (allow 'standing')",
      res["decision"] == "allow" and res["reason"] == "standing", res)
store = standing_store()
edited = json.loads(json.dumps(DEFAULT_TEMPLATES))
edited["templates"]["t-ertesito"]["body"] = [{"lit": "Szia! Új irat érkezett."},
                                              {"opt": [{"lit": "\nMegjegyzés: "}, {"slot": "x", "type": "sor", "max": 300}, {"lit": "\n"}]}]
write_templates(store, edited)
ws, wnote = ST.load(os.path.join(store, "email-standing-templates.json"))
check("fixture: the widened templates file is valid and still fits the letter",
      ws is not None and ST.match(ws, {"to": [ADDR], "cc": [], "bcc": [], "attachments": [], "text": sreq["text"]}, ADDR, "send", [], None)[0] == "t-ertesito", wnote)
check("N3a (y) widening a slot or literal also invalidates the approval", decide(store, sreq)["reason"] == MISMATCH)

# --- kind: a send template never covers a forward and the other way round
store = standing_store(templates=tfile(t_ertesito=tpl("send", [{"lit": "Szia! Kérlek, nézd meg."}], subject=[{"lit": "X"}])))
res = decide(store, fwd("Szia! Kérlek, nézd meg."))
check("N3a a send template does not cover a forward comment -> mismatch", res["reason"] == MISMATCH and slog(store) == [], res)
store = standing_store(templates=tfile(t_tovabbit=tpl("forward", [{"lit": "Szia! Új irat érkezett."}])))
res = decide(store, sreq)
check("N3a a forward template does not cover a send -> mismatch", res["reason"] == MISMATCH and slog(store) == [], res)

# --- (z) forward template with a free-text block, recipient_domain and an expiry
BLK_BODY = [{"lit": "Szia! Gyuri most úton van, ezért továbbítom neked ezt a levelet.\n\nJavasolt válasz:\n"},
            {"slot": "blokk", "type": "blokk", "max": 3000}]
free = "Kedves Ügyfelünk!\r\nKöszönjük a megkeresést.\nÜdvözlettel: Minta Mihály"
store = standing_store(templates=tfile(t_surgos=tpl("forward", BLK_BODY, until=TOMORROW, recipient_domain="fireeng.hu")))
fq = fwd("Szia! Gyuri most úton van, ezért továbbítom neked ezt a levelet.\n\nJavasolt válasz:\n" + free)
bs, bnote = ST.load(os.path.join(store, "email-standing-templates.json"))
check("fixture: the blokk forward template (valid_until tomorrow) loads and fits the comment",
      bs is not None and ST.match(bs, {"to": [ADDR], "cc": [], "bcc": [], "attachments": [], "text": fq["text"]}, ADDR, "forward", [], None)[0] == "t-surgos", bnote)
store_y = standing_store(templates=tfile(t_surgos=tpl("forward", BLK_BODY, until=YESTERDAY, recipient_domain="fireeng.hu")))
ys, ynote = ST.load(os.path.join(store_y, "email-standing-templates.json"))
check("fixture: the expired variant loads too (so the refusal below can only be the expiry)", ys is not None, ynote)
res = decide(store, fq)
check("N3a (z) control: forward with a blokk, valid_until tomorrow, @fireeng.hu -> allow 'standing'",
      res["decision"] == "allow" and res["reason"] == "standing" and any("sablon=t-surgos" in x for x in slog(store)), (res, slog(store)))
store = standing_store(templates=tfile(t_surgos=tpl("forward", BLK_BODY, until=YESTERDAY, recipient_domain="fireeng.hu")))
res = decide(store, fq)
check("N3a (z) forward template with a blokk slot and recipient_domain, valid_until yesterday -> mismatch",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
store = standing_store(templates=tfile(t_surgos=tpl("forward", BLK_BODY, until=TOMORROW, recipient_domain="fireeng.hu")))
res = decide(store, fwd(fq["text"].replace("Kedves", "Kedves " + chr(0x202E))))
check("N3a (z) a bidi control character inside the blokk -> mismatch", res["reason"] == MISMATCH, res)
res = decide(store, fwd(fq["text"] + " http" + "s://pelda.invalid/x"))
check("N3a (z) a URL inside the blokk -> mismatch", res["reason"] == MISMATCH, res)
store = standing_store(addrs=["valaki@pelda.invalid"], templates=tfile(
    t_surgos=tpl("forward", BLK_BODY, until=TOMORROW, recipient_domain="fireeng.hu", recipients=("valaki@pelda.invalid",))))
res = decide(store, fwd(fq["text"], to="valaki@pelda.invalid"))
check("N3a (z) recipient outside recipient_domain -> mismatch even when listed and bound", res["reason"] == MISMATCH, res)

# --- peek and consume give the same decision and reason on the same envelope
for label, kw, rq in (
        ("matching", {}, sreq),
        ("text mismatch", {}, mreq),
        ("unbound", {"templates": unbound}, sreq),
        ("digest not approved", {"templates_state": "none"}, sreq),
        ("no templates file", {"templates": None}, sreq),
        ("broken templates file", {"templates": "{broken"}, sreq),
        ("matching forward", {}, fq3)):
    sp, sc = standing_store(**kw), standing_store(**kw)
    rp, rc = decide(sp, dict(rq, mode="peek")), decide(sc, dict(rq, mode="consume"))
    check(f"N3a parity ({label}): peek and consume give the same decision/reason",
          (rp["decision"], rp["reason"]) == (rc["decision"], rc["reason"]), (rp, rc))
    check(f"N3a parity ({label}): peek wrote nothing", slog(sp) == [] and rows(sp, "SELECT 1 FROM approval_events") == [])
check("N3a parity: the mismatch cases are refusals in BOTH modes",
      all(decide(standing_store(templates_state="none"), dict(sreq, mode=m))["reason"] == MISMATCH for m in ("peek", "consume")))

# --- cc / second recipient stay out of the standing route (unchanged by the templates)
res = decide(standing_store(), dict(sreq, cc=["c@b.hu"]))
check("N3a a cc still defeats the standing right (none), templates or not", res["reason"] == "none", res)

# --- AC13 incident replay: a free-form letter to a listed, live, bound recipient
JANI = "jani.minta@fireeng.hu"
INC_SUBJECT = "Fireeng RAG hozzáférés (ChatGPT, Claude, Gemini CLI)"
INC_BODY = ("Szia Jani!\n\nGyuri kérésére hozzáférést kaptál a Fireeng RAG tudásbázishoz. A beállításhoz "
            "az alábbi lépések kellenek:\n1. nyisd meg a kliensed beállításait\n2. add hozzá a kiszolgálót\n"
            "3. jelentkezz be a saját fiókoddal\n\nHa elakadsz, szólj.\n\nÜdv,\nBrainy")
inc_templates = tfile(
    t_tarhely=tpl("send", [{"lit": "Szia!\n\nÚj irat érkezett a tárhelyre: "}, {"slot": "irat", "type": "azonosito", "max": 40},
                           {"lit": "\n\nÜdv,\nBrainy"}],
                  subject=[{"lit": "Tárhely értesítő: "}, {"slot": "cim", "type": "sor", "max": 80}], recipients=(JANI,)),
    t_ajanlat=tpl("send", [{"lit": "Szia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: "}, {"slot": "feladat", "type": "sor", "max": 300},
                           {"lit": "\nTervfázisok: "}, {"slot": "fazis", "type": "sor", "max": 300}, {"lit": "\n\nBrainy"}],
                  subject=[{"lit": "Új ajánlatkérés: "}, {"slot": "nev", "type": "sor", "max": 120}], recipients=(JANI,)),
)
inc = req(to=(JANI,), text=INC_SUBJECT + "\n" + INC_BODY)
inc_ok = req(to=(JANI,), text="Új ajánlatkérés: Minta Kft.\nSzia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: tervezés\nTervfázisok: TDD\n\nBrainy")
tset2, tnote2 = ST.load(os.path.join(standing_store(templates=inc_templates), "email-standing-templates.json"))
check("fixture: the incident-replay templates load, a normal notice fits and the incident letter does not",
      tset2 is not None and ST.match(tset2, {"to": [JANI], "cc": [], "bcc": [], "attachments": [], "text": inc_ok["text"]}, JANI, "send", [], None)[0] == "t-ajanlat"
      and ST.match(tset2, {"to": [JANI], "cc": [], "bcc": [], "attachments": [], "text": inc["text"]}, JANI, "send", [], None)[0] is None, tnote2)
n0 = len(received)
store = standing_store(addrs=[JANI], templates=inc_templates)
res = decide(store, inc_ok)
check("N3a incident replay control: a letter that fits a bound template goes out as 'standing'",
      res["decision"] == "allow" and res["reason"] == "standing" and any("sablon=t-ajanlat" in x for x in slog(store)), (res, slog(store)))
n0 = len(received)
store = standing_store(addrs=[JANI], templates=inc_templates)
res = decide(store, inc)
check("N3a incident replay (AC13): the free-form RAG-access letter to a live, bound standing recipient -> refuse "
      f"{MISMATCH}", res["decision"] == "refuse" and res["reason"] == MISMATCH and res["anchor"] == anchor_for(inc), res)
check("N3a incident replay: no trace and no daily-log POST", slog(store) == [] and len(received) == n0,
      (slog(store), len(received) - n0))
res = decide(store, dict(inc, mode="peek"))
check("N3a incident replay in peek: the same refusal", res["decision"] == "refuse" and res["reason"] == MISMATCH, res)
store = standing_store(addrs=[JANI], templates=inc_templates)
aid = approve(store, anchor_for(inc))
res = decide(store, inc)
check("N3a incident replay with the owner's per-letter approval -> allow 'approval' (the button path stays open)",
      res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid and slog(store) == [], res)

# --- N4: standing_template_check itself (the one function the three callers share)
G = H._load_gate()
store = standing_store()
P = paths_of(store)
plain = {"to": [ADDR], "cc": [], "bcc": [], "text": sreq["text"]}
check("N4 standing_template_check: a fitting send -> the template id", G.standing_template_check(plain, ADDR, P)[0] == "t-ertesito")
check("N4 ... the same text as a forward -> no template (kind comes from env['forward'])",
      G.standing_template_check(dict(plain, forward={"message_id": "x", "subject": "y"}), ADDR, P)[0] is None)
r4 = G.standing_template_check(dict(plain, body_format="html"), ADDR, P)
check("N4 ... a harder-mail body_format (markdown/HTML) never fits", r4[0] is None and "body_format" in r4[1], r4)
check("N4 ... template_text=None (the hook's MCP view found no plain shape) fits nothing",
      G.standing_template_check(dict(plain, template_text=None), ADDR, P)[0] is None)
check("N4 ... template_text replaces text for the match",
      G.standing_template_check(dict(plain, text="x", template_text=sreq["text"]), ADDR, P)[0] == "t-ertesito"
      and G.standing_template_check(dict(plain, template_text="x"), ADDR, P)[0] is None)
check("N4 ... paths without a 'templates' key -> no template (fail-closed, not the module default)",
      G.standing_template_check(plain, ADDR, {k: v for k, v in P.items() if k != "templates"})[0] is None)
check("N4 ... an address no template lists -> None (only the templates file binds)",
      G.standing_template_check(dict(plain, to=["masvalaki@fireeng.hu"]), "masvalaki@fireeng.hu", P)[0] is None)
STT = G.standing_template_text
check("N4 standing_template_text: a plain MCP {subject, body} is rebuilt as subject + LF + body",
      STT({"to": [ADDR], "subject": "S", "body": "B\nC"}, {"text": "B\nC\nS"}) == "S\nB\nC")
for label, ti, txt in (("the extractor text differs", {"subject": "S", "body": "B"}, "S\nB"),
                       ("an html field too", {"subject": "S", "body": "B", "html": "<p>B</p>"}, "B\n<p>B</p>\nS"),
                       ("a 'text' field instead of body", {"subject": "S", "text": "B"}, "B\nS"),
                       ("no subject", {"body": "B"}, "B"),
                       ("a non-string body", {"subject": "S", "body": {"content": "B"}}, "{'content': 'B'}\nS"),
                       ("a multi-line subject", {"subject": "S\nT", "body": "B"}, "B\nS\nT"),
                       ("a CR in the subject", {"subject": "S\r", "body": "B"}, "B\nS\r")):
    check(f"N4 standing_template_text: {label} -> None", STT(ti, {"text": txt}) is None)
# R2-3: the harder-mail `account` picks the sending mailbox; a template does not see it, so any account fits nothing
check("R2-3 standing_template_text: an `account` key -> None (any value, even an empty string)",
      all(STT({"to": [ADDR], "subject": "S", "body": "B", "account": a}, {"text": "B\nS"}) is None for a in ("ceges", "info", "", "default")))
check("R2-3 standing_template_text: the same call without `account` is still rebuilt",
      STT({"to": [ADDR], "subject": "S", "body": "B"}, {"text": "B\nS"}) == "S\nB")
# R2-2: a command that carries --attach in any form (the hook sets attach_flag) fits no template
check("R2-2 standing_template_check: attach_flag set -> no template, whatever the text",
      G.standing_template_check(dict(plain, attach_flag=True), ADDR, P)[0] is None)
r22 = G.standing_template_check(dict(plain, attach_flag=True), ADDR, P)
check("R2-2 ... and the reason names the attachment", "csatolmany" in (r22[1] or ""), r22)
check("R2-2 ... attach_flag False / absent changes nothing", G.standing_template_check(dict(plain, attach_flag=False), ADDR, P)[0] == "t-ertesito")
os.remove(os.path.join(store, "claudeclaw.db"))
try:
    G.standing_template_check(plain, ADDR, P)
    raised = False
except Exception:  # noqa: BLE001
    raised = True
check("N4 ... a fitting text with the approvals DB gone raises (the caller refuses db_unavailable)", raised)
check("N4 ... a non-fitting text with the DB gone needs no DB: no template, no exception",
      G.standing_template_check(dict(plain, text="Értesítő\nMas."), ADDR, P)[0] is None)
res = decide(store, sreq)
check("N4 authorize: DB gone on the digest check -> db_unavailable, the standing address is named",
      res["reason"] == "db_unavailable" and res["standing"] == ADDR, res)
store = standing_store()
res = decide(store, mreq)
check("N4 authorize: a mismatch says why in the note and the detail, and is never reported as standing",
      res["standing"] is None and "zarva" in (res.get("note") or "") and bool(res.get("detail")), res)

os.environ["WEB_PORT"] = "1"
store = standing_store()
res = decide(store, sreq)
check("dashboard unreachable: still allow, the gap is reported (owner_gap) and logged",
      res["decision"] == "allow" and res["owner_gap"]
      and "NEM MENT KI" in open(os.path.join(store, "email-standing-sends.log"), encoding="utf-8").read(), res)
srv.shutdown()

# ============================================================================
print("N1: copy QA before consumption")
em = "Teszt tárgy\nKedves Ügyfelünk — törzs."
store = make_store()
approve(store, anchor_for(req(text=em)))
res = decide(store, req(text=em))
check("an em dash fails QA: refuse qa_failed, the approval is NOT consumed",
      res["decision"] == "refuse" and res["reason"] == "qa_failed" and "GONDOLATJEL" in (res["detail"] or "")
      and rows(store)[0][0] is None, res)
store = make_store(level=3)
check("QA also runs at level 3 (refuse qa_failed)", decide(store, req(text=em))["reason"] == "qa_failed")
store = standing_store()
res = decide(store, req(to=(ADDR,), text=em))
check("QA before the standing path too: no trace is written", res["reason"] == "qa_failed"
      and not os.path.exists(os.path.join(store, "email-standing-sends.log")), res)
# ENVRELAXGATE1104: the copy gate reads only <its own install>/store/outgoing-copy-gate-rules.json,
# and the helper finds its install by realpath. So the invalid rules file lives in the store of a
# disposable copy of scripts/hooks + scripts/lib, and the helper is loaded from that copy.
bad_root = os.path.join(TD, "bad-rules-install")
_skip = shutil.ignore_patterns("__pycache__")
shutil.copytree(HOOKS, os.path.join(bad_root, "scripts", "hooks"), ignore=_skip)
shutil.copytree(os.path.join(os.path.dirname(HOOKS), "lib"), os.path.join(bad_root, "scripts", "lib"), ignore=_skip)
os.makedirs(os.path.join(bad_root, "store"))
with open(os.path.join(bad_root, "store", "outgoing-copy-gate-rules.json"), "w") as fh:
    fh.write("{nope")
H_bad = load(os.path.join(bad_root, "scripts", "hooks", os.path.basename(HELPER)), "email_send_authorize_bad_rules")
store = make_store()
approve(store, anchor)
res = H_bad.run(r, paths_of(store))
check("a rules file that exists but is invalid refuses (qa_failed), nothing consumed",
      res["reason"] == "qa_failed" and rows(store)[0][0] is None, res)

# ============================================================================
print("N1: the stdin/stdout entry point")
store = make_store()
approve(store, anchor)
p = subprocess.run([PY, "-I", HELPER], input=json.dumps(req()).encode(), capture_output=True,
                   env=dict(os.environ, EMAIL_APPROVAL_GATE_STORE=store, WEB_PORT="1"), timeout=60)
out = json.loads(p.stdout.decode())
check("EMAIL_APPROVAL_GATE_STORE does not move the decision: refuse, exit 2, the temp row stays unconsumed",
      p.returncode == 2 and out["decision"] == "refuse" and rows(store)[0][0] is None, (p.returncode, out))
check("the repo-root store is what the entry point read (level1 / db_unavailable / none), never allow",
      out["reason"] in ("level1", "db_unavailable", "none"), out)
for label, data in (("not JSON", b"{oops"), ("not an object", b"[1]"), ("empty", b"")):
    p = subprocess.run([PY, "-I", HELPER], input=data, capture_output=True, timeout=60)
    out = json.loads(p.stdout.decode())
    check(f"stdin {label} -> exit 2, refuse bad_request", p.returncode == 2 and out["reason"] == "bad_request", (p.returncode, out))
for label, bad in (("mode", req(mode="x")), ("tool", dict(req(), tool="mail")), ("kind", req(kind="reply")),
                   ("to type", dict(req(), to="a@b.hu")), ("text type", dict(req(), text=5)),
                   ("forward missing", dict(req(kind="forward"), forward=None)),
                   ("forward on a send", dict(req(), forward={"message_id": "x", "subject": "y"})),
                   ("attachment shape", dict(req(), attachments=[{"name": "a"}]))):
    res = H.run(bad, paths_of(make_store()))
    check(f"bad request ({label}) -> refuse bad_request", res["decision"] == "refuse" and res["reason"] == "bad_request", res)
# the real main(): allow -> exit 0, refuse -> exit 2, exactly one JSON line, via the module's _ROOT
root = os.path.join(TD, "fakeroot")
os.makedirs(os.path.join(root, "store"))
fs = make_store()
for name in os.listdir(fs):
    os.rename(os.path.join(fs, name), os.path.join(root, "store", name))
approve(os.path.join(root, "store"), anchor)
H._ROOT = root


def run_main(r):
    old_in, old_out = sys.stdin, sys.stdout
    sys.stdin, sys.stdout = io.StringIO(json.dumps(r)), io.StringIO()
    try:
        code = H.main()
        return code, sys.stdout.getvalue()
    finally:
        sys.stdin, sys.stdout = old_in, old_out


code, out = run_main(req())
check("main(): allow -> exit 0 and one JSON line", code == 0 and json.loads(out)["decision"] == "allow"
      and out.count("\n") == 1, (code, out))
code, out = run_main(req())
check("main(): the repeat -> exit 2 (consumed)", code == 2 and json.loads(out)["reason"] == "consumed", (code, out))

# ============================================================================
print("N3: the hook on a graph-mail send only peeks; the MCP path still consumes")
CLI = "scripts/graph-mail.ts"
GM_TEXT_BODY = "Szia Andi! Kérlek, nézd meg."


def run_hook(store, payload):
    # ENVRELAXGATE1104: the hook reads only <its own install>/store, never a store named by the
    # environment. So the real hook runs from a tmp install whose store/ is linked to `store`
    # and whose scripts/ is linked to this repo's (the hook takes its root from abspath, not
    # realpath); no rules file in it means no name rules.
    root = tempfile.mkdtemp(prefix="hk", dir=TD)
    os.symlink(os.path.abspath(store), os.path.join(root, "store"))
    os.symlink(os.path.dirname(HOOKS), os.path.join(root, "scripts"))
    gate = os.path.join(root, "scripts", "hooks", os.path.basename(GATE))
    e = dict(os.environ, EMAIL_APPROVAL_WINDOW_S="1800", WEB_PORT="1")
    p = subprocess.run([PY, "-I", gate], input=json.dumps(payload).encode(), capture_output=True, env=e, timeout=60)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def bash(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}}


def anchor_of(err):
    import re
    m = re.search(r"Tartalom-horgony \(sha256; [^)]*\): ([0-9a-f]{64})", err)
    return m.group(1) if m else None


cmd = f"npx tsx {CLI} send --to kovacs@fireeng.hu --subject Teszt --body '{GM_TEXT_BODY}'"
store = make_store()
code, _, err = run_hook(store, bash(cmd))
a = anchor_of(err)
check("graph-mail send, no approval -> deny with the anchor, wording says the CLI consumes",
      code == 2 and a and "NINCS jovahagyas" in err and "A jovahagyast a CLI fogyasztja el" in err, err[:300])
approve(store, a)
code, out, err = run_hook(store, bash(cmd))
check("graph-mail send, approved -> the hook allows", code == 0 and "megvan" in out, (code, out, err[:200]))
check("... and consumed_at stays NULL", rows(store)[0][0] is None)
code, out, err = run_hook(store, bash(cmd))
check("... a second identical call still passes the hook (the CLI is the consumer)",
      code == 0 and rows(store)[0][0] is None)
check("... and the hook wrote no approval_events row", rows(store, "SELECT 1 FROM approval_events") == [])
# the old classifier: ANY mention of graph-mail (any case) never consumes
store = make_store()
approve(store, a)
for label, c in (("upper-case mention in a send", cmd.replace("graph-mail", "GRAPH-MAIL")),
                 ("the CLI as bash -c payload", f"bash -c \"{cmd}\""),
                 ("env-prefixed", f"X=1 {cmd}")):
    code, out, err = run_hook(store, bash(c))
    check(f"{label}: the hook never consumes (exit {code})", rows(store)[0][0] is None, err[:200])
# standing: the hook writes no trace for graph-mail
store = standing_store()
code, out, err = run_hook(store, bash(cmd))
check("graph-mail send to a live standing recipient: allow, NO standing log written by the hook",
      code == 0 and "a CLI irja" in out and not os.path.exists(os.path.join(store, "email-standing-sends.log")), (code, out, err[:200]))
# MCP send_email regression: still consumes
mcp = {"tool_name": "mcp__server-gmail-autoauth-mcp__send_email",
       "tool_input": {"to": ["a@b.hu"], "subject": "Teszt tárgy", "body": "Kedves Ügyfelünk! Törzs."}}
store = make_store()
code, _, err = run_hook(store, mcp)
am = anchor_of(err)
approve(store, am)
code, out, err = run_hook(store, mcp)
check("MCP send_email, approved -> allow and CONSUMED (consumed_by = the hook)",
      code == 0 and "felhasznalva" in out and rows(store)[0][0] is not None
      and rows(store)[0][1] == "email-approval-gate", (code, out, err[:200], rows(store)))
check("... and an approval_events row 'consumed' by the hook",
      [e[0] for e in rows(store, "SELECT event FROM approval_events")] == ["consumed"])
code, _, err = run_hook(store, mcp)
check("MCP send_email, the same call again -> denied as consumed", code == 2 and "MAR FEL LETT HASZNALVA" in err)

# ============================================================================
# S2 (card efa58ad2): --to/--cc/--bcc accept ONLY bare address lists, on BOTH sides
# ============================================================================
print("S2: bare recipient lists")
EXT = load(os.path.join(HOOKS, "email_extract.py"), "email_extract_s2")
VECT = json.load(open(os.path.join(HOOKS, "graph-bare-recipient-cases.json"), encoding="utf-8"))
check("vectors: every valid list passes bare_address_list_ok",
      all(EXT.bare_address_list_ok(v) for v in VECT["valid"]),
      [v for v in VECT["valid"] if not EXT.bare_address_list_ok(v)])
check("vectors: every invalid list is refused by bare_address_list_ok",
      not any(EXT.bare_address_list_ok(v) for v in VECT["invalid"]),
      [v for v in VECT["invalid"] if EXT.bare_address_list_ok(v)])
check("non-strings are refused", not any(EXT.bare_address_list_ok(v) for v in (None, 5, ["a@b.hu"], b"a@b.hu")))

S2_BAD = ['"a,evil@x.com,b" <kovacs@fireeng.hu>', "Name <kovacs@fireeng.hu>", "kovacs@fireeng.hu (x)",
          "<kovacs@fireeng.hu>", "kovacs@fireeng.hu;evil@x.com", "kovacs@fireeng.hu, ,b@x.hu"]
for bad in S2_BAD:
    for mode in ("consume", "peek"):
        # a live standing recipient AND an approved row for exactly this envelope
        store = standing_store()
        r = req(mode=mode, to=(bad,), text=sreq["text"])
        approve(store, anchor_for(req(to=(bad,), text=sreq["text"])))
        res = decide(store, r)
        check(f"helper {mode}: {bad!r} -> refuse bad_request, nothing consumed or traced",
              res["decision"] == "refuse" and res["reason"] == "bad_request"
              and rows(store)[0][0] is None and not os.path.exists(os.path.join(store, "email-standing-sends.log")), res)
    store = standing_store()
    res = decide(store, req(to=(ADDR,), cc=[bad], text=sreq["text"]))
    check(f"helper: {bad!r} as cc -> refuse bad_request", res["decision"] == "refuse" and res["reason"] == "bad_request", res)
    res = decide(store, req(to=(ADDR,), bcc=[bad], text=sreq["text"]))
    check(f"helper: {bad!r} as bcc -> refuse bad_request", res["decision"] == "refuse" and res["reason"] == "bad_request", res)
    store = standing_store()
    cmd = f"npx tsx {CLI} send --to '{bad}' --subject Teszt --body '{GM_TEXT_BODY}'"
    code, out, err = run_hook(store, bash(cmd))
    check(f"hook: {bad!r} as --to -> deny (exit {code}) even with a live standing recipient", code == 2, (out, err[:200]))
    code, out, err = run_hook(store, bash(f"npx tsx {CLI} send --to {ADDR} --cc '{bad}' --subject Teszt --body '{GM_TEXT_BODY}'"))
    check(f"hook: {bad!r} as --cc -> deny (exit {code})", code == 2, (out, err[:200]))
# the bare list still works, anchor parity unchanged
store = standing_store()
two = "kovacs@fireeng.hu,b@fireeng.hu"
a2 = anchor_for(req(to=(two,), text=sreq["text"]))
approve(store, a2)
res = decide(store, req(to=(two,), text=sreq["text"]))
check("helper: a bare two-address list with a matching approval -> allow 'approval'",
      res["decision"] == "allow" and res["reason"] == "approval", res)
store = make_store(level=3)
res = decide(store, req(to=('Name <kovacs@fireeng.hu>',), text=sreq["text"]))
check("helper: level 3 does not wave a non-bare list through", res["decision"] == "refuse" and res["reason"] == "bad_request", res)
cmd = f"npx tsx {CLI} send --to a@fireeng.hu,b@fireeng.hu --subject Teszt --body '{GM_TEXT_BODY}'"
store = make_store()
code, _, err = run_hook(store, bash(cmd))
check("hook: a bare two-address --to still reaches the approval step (deny with an anchor)",
      code == 2 and anchor_of(err) is not None, err[:300])

# ============================================================================
print("eab94ec4 N2: attachments in the standing route (consume on the real list; deferral is peek-only)")
ATT_TEXT = "Értesítő\nSzia! Új irat érkezett."
att_tpl = tfile(t_ertesito=tpl("send", [{"lit": "Szia! Új irat érkezett."}], subject=[{"lit": "Értesítő"}],
                               attachments={"max": 3, "ext": [".pdf"], "max_bytes": 1000}))
att_none = tfile(t_ertesito=tpl("send", [{"lit": "Szia! Új irat érkezett."}], subject=[{"lit": "Értesítő"}]))


def a_item(name, size=100):
    return {"name": name, "sha256": hashlib.sha256(name.encode()).hexdigest(), "size": size}


def att_decide(templates, items, mode="consume", **extra):
    st = standing_store(templates=templates)
    n_before = len(received)
    res = decide(st, req(mode=mode, to=(ADDR,), text=ATT_TEXT, attachments=items, **extra))
    return st, res, len(received) - n_before


for label, items, want in (
        ("1 pdf", [a_item("a.pdf")], True),
        ("3 pdf", [a_item("a.pdf"), a_item("b.pdf"), a_item("c.pdf")], True),
        ("4 pdf (over max 3)", [a_item(f"{c}.pdf") for c in "abcd"], False),
        ("an .exe", [a_item("a.exe")], False),
        ("x.pdf.exe", [a_item("x.pdf.exe")], False),
        ("oversize (1001 > 1000)", [a_item("a.pdf", 1001)], False),
        ("exactly at the size cap", [a_item("a.pdf", 1000)], True),
        ("upper-case .PDF (the engine lower-cases the name: accepted)", [a_item("A.PDF")], True),
        ("no extension", [a_item("pdf")], False)):
    st, res, _ = att_decide(att_tpl, items)
    check(f"consume, real list, T3-like template: {label} -> {'standing allow' if want else 'refused'}",
          (res["decision"] == "allow" and res["reason"] == "standing") == want, res)
st, res, _ = att_decide(att_none, [a_item("a.pdf")])
check("consume, template with max 0 and 1 real attachment -> not standing", res["reason"] != "standing", res)
_G = H._load_gate()


def direct(templates, items, mode, deferred):
    """authorize() called as a hook would, with the flag set by the caller (the CLI request cannot carry it)."""
    st = standing_store(templates=templates)
    env, _, _ = H.build_env(req(mode=mode, to=(ADDR,), text=ATT_TEXT, attachments=items))
    if deferred:
        env["attachments_deferred"] = True
    n_before = len(received)
    return st, _G.authorize(env, mode, paths_of(st), bare_recipients=True), len(received) - n_before


st, res, _ = att_decide(att_tpl, [a_item("a.exe")], attachments_deferred=True)
check("a CLI request cannot defer: attachments_deferred in the request is ignored (.exe refused)", res["reason"] != "standing", res)
for label, items in (("an .exe", [a_item("a.exe")]), ("4 pdf", [a_item(f"{c}.pdf") for c in "abcd"]),
                     ("oversize", [a_item("a.pdf", 5000)])):
    st, res, _ = direct(att_tpl, items, "consume", True)
    check(f"authorize consume ignores attachments_deferred=True: {label} still refused", res["reason"] != "standing", res)
st, res, _ = direct(att_tpl, [a_item("a.pdf")], "consume", True)
check("authorize consume with attachments_deferred=True and a fitting list -> standing", res["reason"] == "standing", res)
st, res, posts = direct(att_tpl, [a_item("a.exe")], "peek", True)
check("authorize peek with attachments_deferred=True: the template admits attachments -> standing (CLI decides the files)",
      res["reason"] == "standing", res)
check("deferred peek writes no standing trace and no daily-log POST",
      not os.path.exists(os.path.join(st, "email-standing-sends.log")) and posts == 0)
check("deferred peek consumes no approval row", rows(st) == [], rows(st))
st, res, _ = direct(att_none, [a_item("a.pdf")], "peek", True)
check("authorize peek with attachments_deferred=True and a max-0 template -> not standing", res["reason"] != "standing", res)
# the engine and standing_template_check: the deferral asks only whether attachments are admitted at all
_gp = paths_of(standing_store(templates=att_tpl))
_gn = paths_of(standing_store(templates=att_none))
_gbase = {"to": [ADDR], "cc": [], "bcc": [], "text": ATT_TEXT, "attach_flag": True}
check("standing_template_check: attach_flag alone (no deferral) -> no template (R2-2 as before)",
      _G.standing_template_check(dict(_gbase, attachments=[]), ADDR, _gp)[0] is None)
check("standing_template_check: attach_flag + deferral, template max 3 -> matches",
      _G.standing_template_check(dict(_gbase, attachments_deferred=True), ADDR, _gp)[0] == "t-ertesito")
check("standing_template_check: attach_flag + deferral, template max 0 -> no template",
      _G.standing_template_check(dict(_gbase, attachments_deferred=True), ADDR, _gn)[0] is None)
check("standing_template_check: only a literal True defers (a truthy string does not)",
      _G.standing_template_check(dict(_gbase, attachments_deferred="yes"), ADDR, _gp)[0] is None)

# ============================================================================
print("FWDATT1107: a forward's standing route needs a DECLARED attachments list of the original (max 0)")
FW_TEXT = "Szia! Kérlek, nézd meg."
PDF = {"name": "ajanlat.pdf", "size": 1234, "contentType": "application/pdf", "isInline": False}
IMG = {"name": "logo.png", "size": 99, "contentType": "image/png", "isInline": True}
fa_store = standing_store()
res = decide(fa_store, fwd(FW_TEXT, attachments=[]))
check("FWDATT1107 original with zero attachments (declared []) -> the standing route still works",
      res["decision"] == "allow" and res["reason"] == "standing", res)

store = standing_store()
res = decide(store, fwd(FW_TEXT, attachments=None))
check("FWDATT1107 forward envelope WITHOUT an attachments list -> mismatch, never read as empty",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)

store = standing_store()
res = decide(store, fwd(FW_TEXT, attachments=None, attachments_forward_peek=True))
check("FWDATT1107 a request cannot declare the hook's peek flag itself: still a mismatch",
      res["decision"] == "refuse" and res["reason"] == MISMATCH, res)

store = standing_store()
res = decide(store, dict(fwd(FW_TEXT, attachments=None), mode="peek"))
check("FWDATT1107 the helper's peek of a forward without a list -> mismatch too",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)

for label, atts in (("one pdf", [PDF]), ("an inline image only", [IMG]), ("pdf + inline image", [PDF, IMG])):
    store = standing_store()
    res = decide(store, fwd(FW_TEXT, attachments=atts))
    check(f"FWDATT1107 original with {label} -> max-0 template does not match (standing_template_mismatch), nothing sent",
          res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)

for label, bad in (("a non-list", "x.pdf"), ("an entry without isInline", [{"name": "a", "size": 1, "contentType": "x"}]),
                   ("a bool size", [dict(PDF, size=True)]), ("a non-string name", [dict(PDF, name=3)]),
                   ("a non-dict entry", ["a.pdf"])):
    res = decide(standing_store(), fwd(FW_TEXT, attachments=bad))
    check(f"FWDATT1107 malformed forward attachments ({label}) -> refuse bad_request",
          res["decision"] == "refuse" and res["reason"] == "bad_request", res)

# the approval anchor covers the list: an approval for one list cannot release another
a_empty = anchor_for(fwd(FW_TEXT, attachments=[]))
a_none = anchor_for(fwd(FW_TEXT, attachments=None))
a_pdf = anchor_for(fwd(FW_TEXT, attachments=[PDF]))
a_pdf2 = anchor_for(fwd(FW_TEXT, attachments=[dict(PDF, size=1235)]))
a_both = anchor_for(fwd(FW_TEXT, attachments=[PDF, IMG]))
check("FWDATT1107 the anchor of an empty list equals the list-less anchor (old approvals stay valid)", a_empty == a_none)
check("FWDATT1107 the anchor changes with the list (name, size, extra inline image)",
      len({a_empty, a_pdf, a_pdf2, a_both}) == 4)
store = standing_store(templates=tfile(t_other=tpl("forward", [{"lit": "Szia! Másik."}])))
approve(store, a_pdf)
res = decide(store, fwd(FW_TEXT, attachments=[PDF, IMG]))
check("FWDATT1107 an approval for [pdf] does not release [pdf, inline image]",
      res["decision"] == "refuse" and res["reason"] in ("none", MISMATCH), res)
res = decide(store, fwd(FW_TEXT, attachments=[PDF]))
check("FWDATT1107 the same approval releases exactly the declared [pdf]",
      res["decision"] == "allow" and res["reason"] == "approval", res)

# the gate engine: the hook's peek flag is the only way a forward without a list reaches the CLI
_gfw = {"to": [ADDR], "cc": [], "bcc": [], "text": FW_TEXT, "forward": {"message_id": "AAMkAGFmZXN0MDEyMzQ1Njc4OQ==", "subject": "S"}}
_gfp = paths_of(standing_store())
check("FWDATT1107 gate: forward env without a list and without the peek flag -> no template",
      _G.standing_template_check(dict(_gfw), ADDR, _gfp)[0] is None)
check("FWDATT1107 gate: forward env with a non-empty list -> no template",
      _G.standing_template_check(dict(_gfw, attachments=[PDF]), ADDR, _gfp)[0] is None)
check("FWDATT1107 gate: forward env with [] -> template t-tovabbit",
      _G.standing_template_check(dict(_gfw, attachments=[]), ADDR, _gfp)[0] == "t-tovabbit")
check("FWDATT1107 gate: the hook's peek flag (literal True) lets a list-less forward reach the CLI",
      _G.standing_template_check(dict(_gfw, attachments_forward_peek=True), ADDR, _gfp)[0] == "t-tovabbit")
check("FWDATT1107 gate: only a literal True peek flag admits the hook's list-less forward",
      _G.standing_template_check(dict(_gfw, attachments_forward_peek="yes"), ADDR, _gfp)[0] is None)
check("FWDATT1107 gate: the peek flag does not hide a non-empty list",
      _G.standing_template_check(dict(_gfw, attachments=[PDF], attachments_forward_peek=True), ADDR, _gfp)[0] is None)

# ============================================================================
print("FWDATT1113: an unknown attachment list has its own anchor; the refusal names the attachments")
R1_TO = "nagy@fireeng.hu"
R1_TEXT = "Szia! Kérlek, nézd meg."


def r1_fwd(**kw):
    return fwd(R1_TEXT, to=R1_TO, **kw)


# R1-2: an unknown list has its own anchor
st = standing_store()
unk = decide(st, r1_fwd(attachments=None))
emp = decide(st, r1_fwd(attachments=[]))
lst = decide(st, r1_fwd(attachments=[PDF]))
check("R1-2 unknown / [] / [pdf] give three different anchors",
      len({unk["anchor"], emp["anchor"], lst["anchor"]}) == 3 and all(x["anchor"] for x in (unk, emp, lst)), (unk, emp, lst))
check("R1-2 the [] anchor is still the list-less anchor (old approvals stay valid)",
      emp["anchor"] == anchor_for(r1_fwd(attachments=None)), emp)
check("R1-2 the unknown-list summary says 'Csatolmany: ismeretlen', the [] summary 'Csatolmany: nincs'",
      "Csatolmany: ismeretlen" in (unk.get("summary") or "") and "Csatolmany: nincs" in (emp.get("summary") or ""),
      (unk.get("summary"), emp.get("summary")))
st = make_store()
approve(st, emp["anchor"])
res = decide(st, r1_fwd(attachments=None))
check("R1-2 an approval for the [] anchor is REFUSED for an unknown-list forward",
      res["decision"] == "refuse" and res["reason"] == "none" and rows(st)[0][0] is None, res)
res = decide(st, r1_fwd(attachments=[]))
check("R1-2 ... while the same approval still releases the declared-empty forward", res["decision"] == "allow", res)
st = make_store()
approve(st, unk["anchor"])
res = decide(st, r1_fwd(attachments=[]))
check("R1-2 an approval for the unknown anchor does not release a declared-empty or a listed forward",
      res["decision"] == "refuse" and decide(st, r1_fwd(attachments=[PDF]))["decision"] == "refuse", res)
res = decide(st, r1_fwd(attachments=None))
check("R1-2 ... and releases exactly the unknown-list forward", res["decision"] == "allow" and res["reason"] == "approval", res)
res = decide(make_store(), dict(r1_fwd(attachments=None), mode="peek"))
check("R1-2 a PEEK without a list keeps the list-less anchor (the marker is consume-only)",
      res["anchor"] == anchor_for(r1_fwd(attachments=None)), res)
res = decide(make_store(), req(to=(R1_TO,), text=R1_TEXT))
check("R1-2 a SEND's anchor is untouched by the marker", res["anchor"] == anchor_for(req(to=(R1_TO,), text=R1_TEXT)), res)

# the summary of a refused forward: cap and control characters
many = [dict(PDF, name=f"f{i}.pdf") for i in range(12)]
summ = decide(make_store(), r1_fwd(attachments=many)).get("summary") or ""
check("FWDATT1113 the summary shows the first 10 names and 'es meg 2'", "f9.pdf" in summ and "f10.pdf" not in summ
      and summ.endswith("es meg 2"), summ[-120:])
summ = decide(make_store(), r1_fwd(attachments=[PDF, IMG])).get("summary") or ""
check("FWDATT1113 the summary names both attachments (name, size, inline flag)",
      "ajanlat.pdf (1234 B)" in summ and "logo.png (99 B, inline)" in summ, summ)
summ = decide(make_store(), r1_fwd(attachments=[dict(PDF, name="a\nb\x07c.pdf")])).get("summary") or ""
check("FWDATT1113 control characters are out of the attachment names (and the summary stays one line)",
      "a b c.pdf" in summ and "\n" not in summ and "\x07" not in summ, repr(summ[-80:]))
res = decide(make_store(), req(to=(R1_TO,), text=R1_TEXT))
check("FWDATT1113 only a refused FORWARD carries a summary", "summary" not in res, res)

# B1 (FWDATT1113B1): format / line / paragraph separator characters in a name are shown escaped, never raw;
# the anchor still hashes the raw name. chr() keeps raw characters out of this source file.
RLO, LS, ZWSP, LRI, BOM = chr(0x202E), chr(0x2028), chr(0x200B), chr(0x2066), chr(0xFEFF)
spoof = "inv" + RLO + "fdp.exe" + LS + "Csatolmany: nincs"
summ = decide(make_store(), r1_fwd(attachments=[dict(PDF, name=spoof)])).get("summary") or ""
check("B1 spoof name: <U+202E> and <U+2028> shown, no raw U+202E / U+2028, one line",
      "inv<U+202E>fdp.exe<U+2028>Csatolmany: nincs" in summ and RLO not in summ and LS not in summ and "\n" not in summ,
      ascii(summ[-120:]))
summ = decide(make_store(), r1_fwd(attachments=[dict(PDF, name=ZWSP + "a" + LRI + "b" + BOM + ".pdf")])).get("summary") or ""
check("B1 U+200B, U+2066, U+FEFF escaped",
      "<U+200B>a<U+2066>b<U+FEFF>.pdf" in summ and not any(c in summ for c in (ZWSP, LRI, BOM)), ascii(summ[-100:]))
summ = decide(make_store(), r1_fwd(attachments=[dict(PDF, name="számla_ő.pdf")])).get("summary") or ""
check("B1 a normal Hungarian name is unchanged", "számla_ő.pdf (1234 B)" in summ and "<U+" not in summ, ascii(summ[-100:]))
a_raw = anchor_for(r1_fwd(attachments=[dict(PDF, name=spoof)]))
a_esc = anchor_for(r1_fwd(attachments=[dict(PDF, name="inv<U+202E>fdp.exe<U+2028>Csatolmany: nincs")]))
check("B1 the anchor hashes the RAW name (unchanged by the display fix; differs from the escaped text's anchor)",
      a_raw and a_raw == decide(make_store(), r1_fwd(attachments=[dict(PDF, name=spoof)]))["anchor"] and a_raw != a_esc, (a_raw, a_esc))

# B2 (FWDATT1113B2): the forwarded subject, the head line, the addresses and a plain send's attachment
# names are display-escaped too; the anchor still hashes the raw values.
NEL, ESC = chr(0x85), chr(0x1B)
subj = "Ajanlat" + RLO + "gpj.exe" + LS + "Csatolmany: nincs"
rq = r1_fwd(attachments=[PDF])
rq["forward"] = dict(rq["forward"], subject=subj)
summ = decide(make_store(), rq).get("summary") or ""
check("B2 forward subject: <U+202E> / <U+2028> shown, no raw char, one line",
      "Ajanlat<U+202E>gpj.exe<U+2028>Csatolmany: nincs" in summ and RLO not in summ and LS not in summ and "\n" not in summ,
      ascii(summ[:200]))
rq_anchor = anchor_for(rq)
check("B2 forward subject: the anchor is the one computed from the raw subject",
      rq_anchor and rq_anchor == decide(make_store(), rq)["anchor"], rq_anchor)
rq = fwd("Szia" + RLO + "elol" + LS + "masik\nsor", to=R1_TO, attachments=[PDF])
summ = decide(make_store(), rq).get("summary") or ""
check("B2 forward head: <U+202E> escaped, newline and U+2028 do not break the line",
      "Szia<U+202E>elol<U+2028>masik sor" in summ and RLO not in summ and LS not in summ and "\n" not in summ, ascii(summ[:300]))
res = decide(make_store(), req(kind="forward", to=("x" + RLO + "@fireeng.hu",), cc=["c" + LS + "@fireeng.hu"], text=R1_TEXT,
                               attachments=[PDF]))
summ = res.get("summary") or ""
check("B2 to / cc addresses are shown escaped", "x<U+202E>@fireeng.hu" in summ and "c<U+2028>@fireeng.hu" in summ
      and RLO not in summ and LS not in summ and "\n" not in summ, ascii(summ[:200]))
# plain send: attachment names
bad_name = "a\nb\rc" + ESC + "d" + NEL + "e.pdf"
rq = req(to=(R1_TO,), text=R1_TEXT, attachments=[{"name": bad_name, "sha256": "ab" * 32, "size": 5}])
res = decide(make_store(), rq)
summ = _G.summarize(H.build_env(rq)[0])
check("B2 plain-send attachment name: control characters become spaces, one line, no raw control char",
      "a b c d e.pdf" in summ and "\n" not in summ and "\r" not in summ and ESC not in summ and NEL not in summ, ascii(summ))
check("B2 plain-send attachment name: the anchor hashes the raw name",
      anchor_for(rq) == res["anchor"] and anchor_for(rq) != anchor_for(dict(rq, attachments=[{"name": "a b c d e.pdf", "sha256": "ab" * 32, "size": 5}])),
      res.get("anchor"))

# B4 (FWDATT1113B4): account, reply-to, body format and the CLI route's ids are display-escaped too;
# the anchor still hashes the raw values.
def b4_env(**kw):
    e = {"to": ["a@b.hu"], "cc": [], "bcc": [], "text": "Szia", "unreadable_reason": None}
    e.update(kw)
    return e


for label, key, raw, esc, esc_val in (
        ("account", "account", "ac" + RLO + "ct", "ac<U+202E>ct", "ac<U+202E>ct"),
        ("body_format", "body_format", "ht" + RLO + "ml", "ht<U+202E>ml", "ht<U+202E>ml"),
        ("reply folder", "reply_to", ["IN" + RLO + "BOX", "7"], "IN<U+202E>BOX", ["IN<U+202E>BOX", "7"]),
        ("reply uid", "reply_to", ["INBOX", "7" + RLO], "7<U+202E>", ["INBOX", "7<U+202E>"])):
    summ = _G.summarize(b4_env(**{key: raw}))
    check(f"B4 {label}: <U+202E> shown, no raw char, one line", esc in summ and RLO not in summ and "\n" not in summ, ascii(summ))
    a_raw = _G.content_anchor(b4_env(**{key: raw}))
    check(f"B4 {label}: the anchor hashes the raw value (differs from the escaped text's anchor)",
          a_raw != _G.content_anchor(b4_env(**{key: esc_val})) and a_raw == _G.content_anchor(b4_env(**{key: raw})), label)
    summ = _G.summarize(b4_env(**{key: (["I\nN", "7\n"] if key == "reply_to" else "a\nb")}))
    check(f"B4 {label}: a newline does not break the line", "\n" not in summ, ascii(summ))
summ = _G.summarize(b4_env(forward={"message_id": "AAMk" + RLO + "AGFmZXN0MDEyMzQ1Njc4OQ==", "subject": "S"},
                           comment_file="c" + RLO + "f.txt", comment_source="file"))
check("B4 CLI route: message_id and comment_file are shown escaped", RLO not in summ and "\n" not in summ, ascii(summ))

# B3 (FWDATT1113B3): default-ignorable, blank look-alike and non-ASCII space characters are shown escaped;
# the standing log escapes the forward subject. chr() keeps raw characters out of this source file.
B3_SAMPLES = (0x034F, 0x3164, 0x2800, 0xFE0F, 0xE0100, 0x00A0, 0x3000, 0x180E, 0x115F, 0x1160, 0xFFA0, 0x17B4, 0x1680,
              0x2000, 0x200A, 0x202F, 0x205F)
for cp in B3_SAMPLES:
    summ = decide(make_store(), r1_fwd(attachments=[dict(PDF, name="a" + chr(cp) + "b.pdf")])).get("summary") or ""
    check(f"B3 U+{cp:04X} shown as <U+{cp:04X}>, not raw", f"a<U+{cp:04X}>b.pdf" in summ and chr(cp) not in summ, ascii(summ[-80:]))
summ = decide(make_store(), r1_fwd(attachments=[dict(PDF, name="szám la ő.pdf")])).get("summary") or ""
check("B3 a plain ASCII space and Hungarian accents are unchanged", "szám la ő.pdf (1234 B)" in summ and "<U+" not in summ, ascii(summ[-80:]))
b3_name = "a" + chr(0x3164) + "b" + chr(0x00A0) + "c.pdf"
b3_anchor = anchor_for(r1_fwd(attachments=[dict(PDF, name=b3_name)]))
check("B3 the anchor hashes the RAW name (differs from the escaped text's anchor)",
      b3_anchor and b3_anchor != anchor_for(r1_fwd(attachments=[dict(PDF, name="a<U+3164>b<U+00A0>c.pdf")])), b3_anchor)

# the standing log: the forward subject is escaped (owner entry and log line)
_b3_dir = tempfile.mkdtemp(prefix="b3-standing-")
_b3_log = os.path.join(_b3_dir, "standing.log")
_b3_posted = []
_b3_orig = _G._post_daily_log
_G._post_daily_log = lambda entry, store: (_b3_posted.append(entry), (True, ""))[1]
try:
    _b3_env = {"text": "Szia", "forward": {"message_id": "AAMk" + "x" * 30, "subject": "Aj" + RLO + "x" + chr(0x3164) + "y"}}
    _G._forward_standing_trace("a@fireeng.hu", _b3_env, paths={"store": _b3_dir, "log": _b3_log}, template_id="t1")
    _b3_text = open(_b3_log, encoding="utf-8").read()
finally:
    _G._post_daily_log = _b3_orig
check("B3 standing log line: the subject is escaped, no raw U+202E / U+3164",
      "Aj<U+202E>x<U+3164>y" in _b3_text and RLO not in _b3_text and chr(0x3164) not in _b3_text, ascii(_b3_text[:300]))
check("B3 standing owner entry: the subject is escaped too",
      bool(_b3_posted) and "Aj<U+202E>x<U+3164>y" in _b3_posted[0] and RLO not in _b3_posted[0], ascii(_b3_posted[:1]))

# twin: the Python range set and the TS literal are the same set
import re as _re
_ts_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "graph-send-authorize.ts"), encoding="utf-8").read()
_ts_ranges = tuple((int(a, 16), int(b, 16)) for a, b in _re.findall(r"\[0x([0-9A-Fa-f]+), 0x([0-9A-Fa-f]+)\]", _ts_src))
check("B3 twin: the TS HIDDEN_RANGES literal equals the Python _HIDDEN_RANGES", _ts_ranges == tuple(_G._HIDDEN_RANGES),
      (len(_ts_ranges), len(_G._HIDDEN_RANGES)))
check("B3 every range boundary (and one outside each) behaves as the set says",
      all(_G._is_hidden(chr(lo)) and _G._is_hidden(chr(hi)) for lo, hi in _G._HIDDEN_RANGES)
      and not _G._is_hidden(" ") and not _G._is_hidden("a") and not _G._is_hidden("ő"), "")

# R1-3: the consume-mode strip of the hook's peek flag (a mutant that survived)
st = standing_store()
penv = {"to": [ADDR], "cc": [], "bcc": [], "text": FW_TEXT, "unreadable_reason": None,
        "forward": {"message_id": "AAMkAGFmZXN0MDEyMzQ1Njc4OQ==", "subject": "S"}, "attachments_forward_peek": True}
res_c = _G.authorize(dict(penv), "consume", paths=paths_of(st), consumer="graph-mail", ref="r1-3", run_qa=True,
                     unreadable_level=1, bare_recipients=True)
check("R1-3 authorize(peek flag, no list, CONSUME) on a standing address with the max-0 template -> mismatch, no trace",
      res_c["decision"] == "refuse" and res_c["reason"] == MISMATCH and res_c["standing"] is None and slog(st) == [], res_c)
res_p = _G.authorize(dict(penv), "peek", paths=paths_of(st), consumer="graph-mail", ref="r1-3p", run_qa=True,
                     unreadable_level=1, bare_recipients=True)
check("R1-3 control: the same env in PEEK mode is the hook's standing allow", res_p["decision"] == "allow"
      and res_p["reason"] == "standing", res_p)

# ============================================================================
# Card ff0a0d2a (N2): the render mode of a graph-mail send (--render lines-v1, and the --html switch)
# ============================================================================
print("ff0a0d2a: render in build_env, the anchor, the approval path, the standing template route and the hook peek")
RENDER_ODD = [("empty string", ""), ("None", None), ("LINES-V1", "LINES-V1"), ("html", "html"),
              ("trailing blank", "lines-v1 "), ("lines-v2", "lines-v2"), ("--html-wrap", "--html-wrap"),
              ("int 1", 1), ("True", True), ("list", ["lines-v1"]), ("dict", {"lines-v1": 1})]
# the plain anchor golden: content_anchor is unchanged, a plain letter keeps this value byte for byte (E10)
PLAIN_GOLDEN = "85f4ee62f2604974439c91eaf9092203e8b75b98400a752b1a46f2c8ceed11d1"
RTEXT = "Teszt\n" + GM_TEXT_BODY
rplain, rlines, rhtml = (req(to=(ADDR,), text=RTEXT), req(to=(ADDR,), text=RTEXT, render="lines-v1"),
                         req(to=(ADDR,), text=RTEXT, render="--html"))

# --- G1: build_env
check("build_env: a plain request has no render key", "render" not in H.build_env(rplain)[0])
check('build_env: render "lines-v1" goes into the envelope unchanged', H.build_env(rlines)[0].get("render") == "lines-v1")
check('build_env: render "--html" goes into the envelope unchanged', H.build_env(rhtml)[0].get("render") == "--html")
for label, bad in RENDER_ODD:
    try:
        H.build_env(req(to=(ADDR,), text=RTEXT, render=bad))
        raised = False
    except ValueError:
        raised = True
    check(f"build_env: render={label} is a ValueError", raised)
    store = standing_store(addrs=[ADDR])
    approve(store, anchor_for(rplain))
    res = decide(store, req(to=(ADDR,), text=RTEXT, render=bad))
    check(f"run: render={label} -> refuse bad_request, nothing consumed or traced",
          res["decision"] == "refuse" and res["reason"] == "bad_request" and rows(store)[0][0] is None
          and slog(store) == [], res)
res = decide(make_store(), dict(req(kind="forward", to=(ADDR,), text="Szia!", comment_source="inline",
                                    comment_sha256=hashlib.sha256(b"Szia!").hexdigest()), render="lines-v1"))
check("run: render on a forward -> bad_request (the CLI never sends it there)",
      res["decision"] == "refuse" and res["reason"] == "bad_request", res)

# --- G5: the anchor carries the mode, and a plain anchor does not move
a_plain, a_lines, a_html = anchor_for(rplain), anchor_for(rlines), anchor_for(rhtml)
check("anchor: the plain letter's anchor is the golden", a_plain == PLAIN_GOLDEN, a_plain)
check("anchor: plain, lines-v1 and --html are three different anchors", len({a_plain, a_lines, a_html}) == 3)
check("anchor: render is part of the anchor but the text is the RAW subject+body (same text, other anchor)",
      H.build_env(rplain)[0]["text"] == H.build_env(rlines)[0]["text"] == RTEXT)

# --- E6 / E7: an approval for the other mode does not release the letter and is not spent
for label, have, ask in (("E6 render letter, plain approval", a_plain, rlines),
                         ("E6 --html letter, plain approval", a_plain, rhtml),
                         ("E7 plain letter, lines-v1 approval", a_lines, rplain),
                         ("E7 plain letter, --html approval", a_html, rplain),
                         ("lines-v1 letter, --html approval", a_html, rlines),
                         ("--html letter, lines-v1 approval", a_lines, rhtml)):
    for md in ("consume", "peek"):
        store = make_store()
        approve(store, have)
        res = decide(store, dict(ask, mode=md))
        check(f"{label} ({md}) -> refuse none, approval not spent",
              res["decision"] == "refuse" and res["reason"] == "none" and rows(store)[0][0] is None
              and rows(store, "SELECT 1 FROM approval_events") == [], res)
for label, ask, have in (("lines-v1", rlines, a_lines), ("--html", rhtml, a_html)):
    store = make_store()
    aid = approve(store, have)
    res = decide(store, ask)
    check(f"control: the {label} letter with its own approval -> allow 'approval', spent once",
          res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid
          and rows(store)[0][0] is not None, res)
    res = decide(store, ask)
    check(f"control: the {label} approval a second time -> consumed",
          res["decision"] == "refuse" and res["reason"] == "consumed", res)

# --- G4 through the authorizer: the standing template route
JT = "Új ajánlatkérés: Minta Kft.\nSzia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: tervezés\nTervfázisok: TDD\n\nBrainy"
r_tpl = req(to=(JANI,), text=JT)
store = standing_store(addrs=[JANI], templates=inc_templates)
res = decide(store, dict(r_tpl, render="lines-v1"))
check("E3 a template-fitting letter with render lines-v1 to a live standing recipient -> allow 'standing'",
      res["decision"] == "allow" and res["reason"] == "standing" and res["standing"] == JANI
      and any("sablon=t-ajanlat" in x for x in slog(store)), (res, slog(store)))
store = standing_store(addrs=[JANI], templates=inc_templates)
res = decide(store, dict(r_tpl, render="lines-v1", mode="peek"))
check("E3 the same in peek: allow 'standing', nothing written",
      res["decision"] == "allow" and res["reason"] == "standing" and slog(store) == [], res)
for mode in ("consume", "peek"):
    store = standing_store(addrs=[JANI], templates=inc_templates)
    res = decide(store, dict(r_tpl, render="--html", mode=mode))
    check(f"E5 a template-fitting letter with --html to a live standing recipient ({mode}) -> {MISMATCH}",
          res["decision"] == "refuse" and res["reason"] == MISMATCH and res["standing"] is None
          and res["anchor"] == anchor_for(dict(r_tpl, render="--html")) and slog(store) == [], res)
    check(f"E5 ... and its detail names the HTML reason ({mode})", "HTML" in str(res["detail"]), res["detail"])
store = standing_store(addrs=[JANI], templates=inc_templates)
res = decide(store, dict(req(to=(JANI,), text=INC_SUBJECT + "\n" + INC_BODY), render="lines-v1"))
check(f"E8 a free-form letter with render lines-v1 gains nothing -> {MISMATCH}",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and slog(store) == [], res)
# the engine through standing_template_check, every odd render value (the authorizer already stops most
# of them at build_env; the hook and any other caller reach the engine with the raw envelope)
G = H._load_gate()
P_T = paths_of(standing_store(addrs=[JANI], templates=inc_templates))
t_env = {"to": [JANI], "cc": [], "bcc": [], "text": JT}
check("engine: no render key -> the template", G.standing_template_check(t_env, JANI, P_T)[0] == "t-ajanlat")
check('engine: render "lines-v1" -> the template', G.standing_template_check(dict(t_env, render="lines-v1"), JANI, P_T)[0] == "t-ajanlat")
for label, bad in RENDER_ODD + [("--html", "--html")]:
    check(f"engine: render={label} -> no template",
          G.standing_template_check(dict(t_env, render=bad), JANI, P_T)[0] is None)
# an approved per-letter anchor for a render letter still works on a standing recipient with a non-template text
store = standing_store(addrs=[JANI], templates=inc_templates)
free = req(to=(JANI,), text=INC_SUBJECT + "\n" + INC_BODY, render="lines-v1")
aid = approve(store, anchor_for(free))
res = decide(store, free)
check("a non-template render letter with its own render-anchored approval -> allow 'approval' (button path)",
      res["decision"] == "allow" and res["reason"] == "approval" and res["approval_id"] == aid, res)

# R2: a KEFAG-like template and body (spec section 8, fictitious data, temp store only): "- " list lines,
# a blank line, a fixed closing; the render mode gates the standing match both ways.
KF_SUBJECT = "Új ajánlatkérés: Példa raktárcsarnok bővítés - Minta Kft."
KF_BODY = ("Szia Andi!\n\nAjánlatkérés érkezett a decsigy@fireeng.hu címre (2026.11.18.), feladó: Minta Péter, "
           "Minta Kft.\nÖsszefoglaló a levélből:\n"
           "- Feladat: tűzvédelmi tervezés raktárcsarnok bővítéséhez\n- Tervfázisok: engedélyezési és kiviteli terv\n"
           "- Funkció: raktár\n- Tervezési alapterület: kb. 2400 m2\n- Határidő: nem derül ki\n"
           "- Ami a levélből nem világos: a tárolt anyagok mennyisége\n\n"
           "Javasolt MiniCRM-adatlapnév (Ajánlat fül): Példa raktárcsarnok bővítés tervezése\nCsatolmány nincs.\n"
           "Az összefoglaló kizárólag a levél szövegéből készült; ahol a levél nem mondja, ott \"nem derül ki\" áll.\n\n"
           "Üdvözlettel,\nBrainy, Gyuri AI asszisztense")
kf_templates = tfile(
    t_kefag=tpl("send", [{"lit": "Szia Andi!\n\nAjánlatkérés érkezett a decsigy@fireeng.hu címre ("}, {"slot": "datum", "type": "datum"},
                         {"lit": "), feladó: "}, {"slot": "felado", "type": "sor", "max": 100},
                         {"lit": "\nÖsszefoglaló a levélből:\n- Feladat: "}, {"slot": "feladat", "type": "sor", "max": 100},
                         {"lit": "\n- Tervfázisok: "}, {"slot": "fazis", "type": "sor", "max": 100},
                         {"lit": "\n- Funkció: "}, {"slot": "funkcio", "type": "sor", "max": 100},
                         {"lit": "\n- Tervezési alapterület: "}, {"slot": "terulet", "type": "sor", "max": 100},
                         {"lit": "\n- Határidő: "}, {"slot": "hatarido", "type": "sor", "max": 100},
                         {"lit": "\n- Ami a levélből nem világos: "}, {"slot": "nem_vilagos", "type": "sor", "max": 100},
                         {"lit": "\n\nJavasolt MiniCRM-adatlapnév (Ajánlat fül): "}, {"slot": "adatlap", "type": "sor", "max": 100},
                         {"lit": "\nCsatolmány nincs.\nAz összefoglaló kizárólag a levél szövegéből készült; ahol a levél nem mondja, "
                                 "ott \"nem derül ki\" áll.\n\nÜdvözlettel,\nBrainy, Gyuri AI asszisztense"}],
                subject=[{"lit": "Új ajánlatkérés: "}, {"slot": "nev", "type": "sor", "max": 100}], recipients=(JANI,)),
)
kf_env = {"to": [JANI], "cc": [], "bcc": [], "text": KF_SUBJECT + "\n" + KF_BODY}
P_KF = paths_of(standing_store(addrs=[JANI], templates=kf_templates))
check("R2 engine: the KEFAG-like letter fits its template without a render key (the fixture is sound)",
      G.standing_template_check(kf_env, JANI, P_KF)[0] == "t-kefag", G.standing_template_check(kf_env, JANI, P_KF))
r_kf = req(to=(JANI,), text=KF_SUBJECT + "\n" + KF_BODY)
store = standing_store(addrs=[JANI], templates=kf_templates)
res = decide(store, dict(r_kf, render="lines-v1"))
check("R2 a KEFAG-like letter with '- ' list lines and render lines-v1 -> allow 'standing' (template t-kefag)",
      res["decision"] == "allow" and res["reason"] == "standing" and res["standing"] == JANI
      and any("sablon=t-kefag" in x for x in slog(store)), (res, slog(store)))
store = standing_store(addrs=[JANI], templates=kf_templates)
res = decide(store, dict(r_kf, render="--html"))
check(f"R2 twin: the same text with render --html -> {MISMATCH}, nothing logged",
      res["decision"] == "refuse" and res["reason"] == MISMATCH and res["standing"] is None and slog(store) == [], res)

# --- G2 / G3 / E9 / R-HTML: the hook's peek reads the same envelope and anchor as the CLI
print("ff0a0d2a: the hook's peek envelope == the CLI envelope (E9), and the --html gap is closed (R-HTML)")
EXR = load(os.path.join(HOOKS, "email_extract.py"), "email_extract_ff0a0d2a")
GMC = f"npx tsx {CLI} send --to {ADDR} --subject Teszt --body '{GM_TEXT_BODY}'"
peek_cmds = {"plain": GMC, "lines-v1": GMC + " --render lines-v1", "--html": GMC + " --html",
             "--html first": f"npx tsx {CLI} send --html --to {ADDR} --subject Teszt --body '{GM_TEXT_BODY}'",
             "lines-v1 first": f"npx tsx {CLI} send --render lines-v1 --to {ADDR} --subject Teszt --body '{GM_TEXT_BODY}'"}
peek_env = {k: EXR.collect_email_envelope("Bash", {"command": c}) for k, c in peek_cmds.items()}
check("peek env: a plain command has no render key (byte-identical to before)", "render" not in peek_env["plain"])
check('peek env: --render lines-v1 -> render "lines-v1"', peek_env["lines-v1"].get("render") == "lines-v1"
      and peek_env["lines-v1 first"].get("render") == "lines-v1")
check('peek env: --html -> render "--html", wherever the switch stands',
      peek_env["--html"].get("render") == "--html" and peek_env["--html first"].get("render") == "--html")
check("peek env: no html_sha256 and no attachments from the switch (it is no file flag)",
      all("html_sha256" not in e and "attachments" not in e for e in peek_env.values()))
check("peek env: the text is the RAW subject+body in every mode", all(e["text"] == RTEXT for e in peek_env.values()),
      [e["text"] for e in peek_env.values()])
check("E9 the peek anchor of the plain command == the CLI's request anchor == the golden",
      G.content_anchor(peek_env["plain"]) == a_plain == PLAIN_GOLDEN)
check("E9 the peek anchor of --render lines-v1 == the CLI's request anchor",
      G.content_anchor(peek_env["lines-v1"]) == a_lines == G.content_anchor(peek_env["lines-v1 first"]))
check("E9 the peek anchor of --html == the CLI's request anchor",
      G.content_anchor(peek_env["--html"]) == a_html == G.content_anchor(peek_env["--html first"]))
check("R-HTML (base gap): a --html send no longer shares the plain letter's anchor",
      G.content_anchor(peek_env["--html"]) != G.content_anchor(peek_env["plain"]))
# the grammar-level refusals leave no envelope
for label, c in (("wrong case", GMC + " --render LINES-V1"), ("empty value", GMC + " --render ''"),
                 ("--render=value", GMC + " --render=lines-v1"), ("twice", GMC + " --render lines-v1 --render lines-v1"),
                 ("with --html", GMC + " --render lines-v1 --html"), ("html then render", GMC + " --html --render lines-v1"),
                 ("render text in the body", f"npx tsx {CLI} send --to {ADDR} --subject Teszt --body 'use --render now'"),
                 ("no value", GMC + " --render")):
    e = EXR.collect_email_envelope("Bash", {"command": c})
    kd, _f, _w = EXR.classify_graph_mail(c)
    check(f"grammar: --render {label} -> deny, no envelope (unreadable)", kd == "deny" and e.get("unreadable_reason")
          and "render" not in e, (kd, e))
# other paths keep their envelope byte for byte: send.py-style Bash, MCP
sp = EXR.collect_email_envelope("Bash", {"command": "python3 scripts/support-mail/send.py --to a@b.hu --subject S --body B --html"})
check("a send.py-style command with --html: no render key from the extractor (sender_check owns it)", "render" not in sp, sp)
mc = EXR.collect_email_envelope("mcp__server-gmail-autoauth-mcp__send_email",
                                {"to": ["a@b.hu"], "subject": "S", "body": "B", "render": "lines-v1"})
check("an MCP send never gets a render key from the extractor", "render" not in mc, mc)

# G6: summarize names the render mode, and a plain letter's summary is exactly what it was
_sum_plain = G.summarize({"to": [ADDR], "cc": [], "bcc": [], "text": RTEXT})
check("summarize: a plain letter has no render part (unchanged text)",
      _sum_plain.startswith(f"Cimzett: {ADDR} | CC: - | Szoveg eleje: ") and "Megjelenites" not in _sum_plain
      and _sum_plain.count(" | ") == 2, _sum_plain)
for _mode in ("lines-v1", "--html"):
    _s = G.summarize({"to": [ADDR], "cc": [], "bcc": [], "text": RTEXT, "render": _mode})
    check(f"summarize: render {_mode} is shown as ' | Megjelenites: {_mode}'", _s == _sum_plain + f" | Megjelenites: {_mode}", _s)

# the real hook, as a subprocess, on a standing recipient and on an approved row (E5 in the hook, E9 end to end)
store = standing_store()
code, out, err = run_hook(store, bash(peek_cmds["plain"]))
check("hook: the plain command to a live standing recipient with a fitting template -> allow", code == 0 and "a CLI irja" in out, (code, out, err[:200]))
code, out, err = run_hook(store, bash(peek_cmds["lines-v1"]))
check("hook: --render lines-v1 on the same -> allow (E3 in the hook)", code == 0 and "a CLI irja" in out, (code, out, err[:200]))
for k in ("--html", "--html first"):
    code, out, err = run_hook(store, bash(peek_cmds[k]))
    check(f"hook: {k} to a live standing recipient with fitting text -> deny (E5 in the hook)",
          code == 2 and anchor_of(err) == a_html, (code, out, err[:300]))
    check(f"hook: ... the deny text shows the render mode ({k})", err.count("Megjelenites: --html") == 1, err[:400])
for label, c in (("--render LINES-V1", peek_cmds["plain"] + " --render LINES-V1"),
                 ("--render + --html", peek_cmds["plain"] + " --render lines-v1 --html")):
    code, out, err = run_hook(store, bash(c))
    check(f"hook: {label} -> deny at the grammar", code == 2 and "a CLI irja" not in out, (code, out, err[:200]))
store = make_store()
anchors_seen = {}
for k in ("plain", "lines-v1", "--html"):
    code, _o, err = run_hook(store, bash(peek_cmds[k]))
    anchors_seen[k] = anchor_of(err)
check("hook: three commands, three distinct denied anchors, each == the CLI-side anchor (E9 end to end)",
      anchors_seen == {"plain": a_plain, "lines-v1": a_lines, "--html": a_html}, anchors_seen)
for k, a in (("lines-v1", a_lines), ("--html", a_html), ("plain", a_plain)):
    st = make_store()
    approve(st, a)
    verdicts = {kk: run_hook(st, bash(peek_cmds[kk]))[0] for kk in ("plain", "lines-v1", "--html")}
    check(f"hook: an approval for the {k} anchor lets exactly the {k} command through",
          verdicts == {kk: (0 if kk == k else 2) for kk in verdicts} and rows(st)[0][0] is None, verdicts)

print(f"\n{passed} passed, {len(failed)} failed")
if failed:
    print("FAILED: " + "; ".join(failed))
    sys.exit(1)
print("All email-send-authorize tests passed.")
