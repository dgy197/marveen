"""sender_check.check(letter, phase="pre") (APPROVALPRECHECK1122, card 31fbe508 U2a): the pre phase decides like the
full phase, but writes nothing. It consumes no approval and leaves the store as it was. An unknown phase is refused.

Every case runs against a disposable copy of scripts/hooks with its own store/, never the repo's own store.
Text-only: no letter is sent; sender_check is called in a child python with the copy's path.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
NOW_S = "CAST(strftime('%s','now') AS INTEGER)"
failed = []

CALL = r"""
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("sender_check", sys.argv[1])
sc = importlib.util.module_from_spec(spec); spec.loader.exec_module(sc)
letter = json.loads(sys.argv[2])
try:
    out = sc.check(letter, phase=sys.argv[3])
    print(json.dumps({"ok": True, "out": out}))
except sc.Refused as exc:
    print(json.dumps({"ok": False, "err": str(exc)}))
"""


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if not ok:
        failed.append(name)


def make_project(td):
    root = os.path.realpath(os.path.join(td, "proj"))
    for d in ("hooks", "lib"):
        src = os.path.join(SCRIPTS, d)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(root, "scripts", d), ignore=shutil.ignore_patterns("__pycache__"))
    store = os.path.join(root, "store")
    os.makedirs(store)
    with open(os.path.join(store, "autonomy-config.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "categories": [{"key": "email_send", "level": 2}]}, fh)
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    con.execute("""CREATE TABLE approvals (
        id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, category TEXT NOT NULL,
        action_description TEXT NOT NULL, action_payload TEXT,
        status TEXT NOT NULL DEFAULT 'pending', timeout_at INTEGER, telegram_message_id INTEGER,
        requested_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)),
        resolved_at INTEGER, resolved_by TEXT, content_hash TEXT, consumed_at INTEGER)""")
    con.commit()
    con.close()
    with open(os.path.join(root, ".env"), "w", encoding="utf-8") as fh:
        fh.write("WEB_PORT=1\n")
    return root


def run(root, letter, phase):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SUPPORT_", "EMAIL_APPROVAL"))}
    p = subprocess.run([sys.executable, "-c", CALL, os.path.join(root, "scripts", "hooks", "sender_check.py"),
                        json.dumps(letter), phase], cwd=root, capture_output=True, text=True, env=env, timeout=60)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"ok": None, "err": p.stdout + p.stderr}


def row(root, aid, anchor, status="approved", resolved_sql=NOW_S):
    con = sqlite3.connect(os.path.join(root, "store", "claudeclaw.db"))
    con.execute("INSERT INTO approvals (id, agent_id, category, action_description, status, resolved_at, content_hash)"
                f" VALUES (?, 'agent-a', 'email_send', 'x', ?, {resolved_sql}, ?)", (aid, status, anchor))
    con.commit()
    con.close()


def consumed(root, aid):
    con = sqlite3.connect(os.path.join(root, "store", "claudeclaw.db"))
    r = con.execute("SELECT consumed_at FROM approvals WHERE id=?", (aid,)).fetchone()
    con.close()
    return bool(r and r[0] is not None)


def store_state(root):
    out = []
    for dp, _, fs in os.walk(os.path.join(root, "store")):
        for f in sorted(fs):
            if f.endswith(".log"):
                continue  # diagnostic logs (outgoing-copy-gate.log from the QA run) are not approval or standing state
            p = os.path.join(dp, f)
            if f.endswith(".db"):
                con = sqlite3.connect(p)
                out.append((f, con.execute("SELECT id, status, consumed_at FROM approvals ORDER BY id").fetchall()))
                con.close()
            else:
                out.append((f, open(p, "rb").read()))
    return out


def letter(to="a@example.com", text="Targy\nKedves Ugyfel, ez a level torzse."):
    return {"to": [to], "cc": [], "text": text, "render": "", "raw_to": to, "raw_cc": None,
            "explicit_to": [to], "explicit_cc": []}


def anchor_of(err):
    import re
    m = re.search(r"\b([0-9a-f]{64})\b", err or "")
    return m.group(1) if m else None


def main():
    with tempfile.TemporaryDirectory() as td:
        root = make_project(td)
        L = letter()
        # (a) no approval: both phases refuse; the refusal names the anchor
        pre, full = run(root, L, "pre"), run(root, L, "full")
        check("no approval: pre refuses", pre["ok"] is False, str(pre))
        check("no approval: full refuses", full["ok"] is False, str(full))
        anchor = anchor_of(full.get("err")) or anchor_of(pre.get("err"))
        check("the refusal carries the anchor", anchor is not None, str(full))
        if not anchor:
            return
        # (a) a pending (not live) approval: both refuse
        row(root, "ap-p", anchor, status="pending", resolved_sql="NULL")
        pre, full = run(root, L, "pre"), run(root, L, "full")
        check("pending approval: pre refuses", pre["ok"] is False, str(pre))
        check("pending approval: full refuses", full["ok"] is False, str(full))
        # (a) the approval does not cover another recipient: both refuse
        row(root, "ap-1", anchor)
        other = letter(to="b@example.com")
        pre, full = run(root, other, "pre"), run(root, other, "full")
        check("other recipient: pre refuses", pre["ok"] is False, str(pre))
        check("other recipient: full refuses", full["ok"] is False, str(full))
        check("other recipient: the approval stays unconsumed", not consumed(root, "ap-1"))
        # (b) pre passes, writes nothing; full passes after it and consumes
        before = store_state(root)
        pre = run(root, L, "pre")
        check("approved: pre passes", pre["ok"] is True, str(pre))
        check("approved: pre did not consume the approval", not consumed(root, "ap-1"))
        after = store_state(root)
        diff = sorted({n for n, _ in before} ^ {n for n, _ in after} | {n for (n, a), (m, b) in zip(before, after) if n == m and a != b})
        check("approved: pre left the store unchanged", after == before, f"changed: {diff}")
        full = run(root, L, "full")
        check("approved: full passes after the pre phase", full["ok"] is True, str(full))
        check("approved: full consumed the approval", consumed(root, "ap-1"))
        again = run(root, L, "pre")
        check("consumed: pre refuses the same letter again", again["ok"] is False, str(again))
        # (c) an unknown phase is refused, before anything else
        for ph in ("x", "", "FULL"):
            r = run(root, L, ph)
            check(f"unknown phase {ph!r}: refused", r["ok"] is False and "fazis" in (r.get("err") or ""), str(r))


if __name__ == "__main__":
    main()
    print(f"\n{'FAILED: ' + str(len(failed)) if failed else 'all pass'}")
    sys.exit(1 if failed else 0)
