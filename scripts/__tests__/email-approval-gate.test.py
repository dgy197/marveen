#!/usr/bin/env python3
"""EMAILKAPU901 PR2: the email_send level becomes a real switch on the main agent.

Branches proven (Marveen msgs 17900/17936):
  - level 1: the send is DENIED outright.
  - level 2: denied without approval; ALLOWED against an approved, matching,
    in-window approval; the SAME send a SECOND time is denied again (one-shot
    consumption -- the feature's built-in mutation control); an expired window
    denies; a pending approval denies with its id.
  - level 3: allowed.
  - four-field anchor: an approval for the SAME subject+body but a DIFFERENT
    recipient does NOT authorize the send.
  - FAIL-CLOSED, proven separately from the happy path: missing approvals DB,
    missing/corrupt autonomy-config, unreadable letter ($VAR body), and a
    recipient that cannot be extracted all DENY (exit 2, never 1).
  - HOOKDEPLOAD1008: a dependency that does not load (email_extract.py,
    outgoing-copy-gate.py) DENIES the send with exit 2 (never 1), measured on a
    disposable copy of the hooks. The approval window is fixed (1800 s): the
    environment does not change it (ENVRELAXGATE1104).

Run: python3 <thisfile>   Exit 0 = all pass.
"""
import atexit
import json
import os
import re
import hashlib
import importlib.util
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import tokenize
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS = os.path.join(os.path.dirname(HERE), "hooks")
GATE = os.path.join(HOOKS, "email-approval-gate.py")
WINDOW = 1800


def gate_for(store, gate):
    """ENVRELAXGATE1104: the gate reads only <its own install>/store (and the
    .env next to it), never a store named by the environment. So:
      - the real gate runs from the tmp install that owns `store`: <root>/scripts
        is linked to this repo's scripts/ (the gate takes its root from abspath,
        not realpath, so <root> stays the root);
      - a disposable copy (copy_hook_tree) gets its store/ and .env linked to
        the ones of `store`, re-pointed on every run."""
    root = os.path.dirname(os.path.abspath(store))
    if gate == GATE:
        link = os.path.join(root, "scripts")
        if not os.path.lexists(link):
            os.symlink(os.path.dirname(HOOKS), link)
        return os.path.join(link, "hooks", "email-approval-gate.py")
    copy_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(gate))))
    for name, target in (("store", os.path.abspath(store)), (".env", os.path.join(root, ".env"))):
        p = os.path.join(copy_root, name)
        if os.path.islink(p):
            os.unlink(p)
        if os.path.exists(target) and not os.path.exists(p):
            os.symlink(target, p)
    return gate
# Same portability constraint as the gate: this file drives the gate through
# the HOST's python3, so its own fixtures must not need SQLite 3.38 either.
NOW_S = "CAST(strftime('%s','now') AS INTEGER)"

failed = []


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if not ok:
        failed.append(name)


def reaches_model(out, code):
    """A pass-with-warning must carry the SAME text in additionalContext: a
    systemMessage alone is shown on the terminal and never reaches the agent.
    It must also stay a PASS: exit 0, and hookSpecificOutput holds exactly
    these two keys, so a permissionDecision ("deny"/"ask") slipped into the
    warning helper fails here instead of passing because the text matches."""
    try:
        j = json.loads(out.strip().splitlines()[-1])
    except Exception:
        return False
    hso = j.get("hookSpecificOutput") or {}
    return (code == 0
            and bool(j.get("systemMessage"))
            and hso == {"hookEventName": "PreToolUse", "additionalContext": j["systemMessage"]})


def make_store(td, level=2, max_level=None, config="ok"):
    store = os.path.join(td, "store")
    os.makedirs(store, exist_ok=True)
    cfg_path = os.path.join(store, "autonomy-config.json")
    if config == "ok":
        cat = {"key": "email_send", "label": "Email", "level": level, "locked": False}
        if max_level is not None:
            cat["maxLevel"] = max_level
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "categories": [cat]}, fh)
    elif config == "corrupt":
        with open(cfg_path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
    # config == "missing": write nothing
    db_path = os.path.join(store, "claudeclaw.db")
    con = sqlite3.connect(db_path)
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
    return store


# --- card 8e800916 (N3b): the standing route needs a bound, owner-approved template.
# The fake templates below only resemble the real ones in shape (fixed literals + bounded slots).
def tpl_send(subject, body, recipients, until=None, **extra):
    t = {"kind": "send", "valid_until": until, "recipients": [a.lower() for a in recipients],
         "subject": subject, "body": body, "attachments": {"max": 0}}
    t.update(extra)
    return t


def tpl_file(**templates):
    return {"version": 1, "templates": {k.replace("_", "-"): v for k, v in templates.items()}}


def templates_digest(data):
    """The canonical digest the owner approves: the WHOLE templates file (sorted keys, no spaces)."""
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def write_templates(store, data):
    with open(os.path.join(store, "email-standing-templates.json"), "w", encoding="utf-8") as fh:
        if isinstance(data, str):
            fh.write(data)
        else:
            json.dump(data, fh, ensure_ascii=False)


def decide_templates(store, data, status="approved", resolved_ago=0):
    """One owner decision row on the templates-file digest, category email_standing_templates."""
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    con.execute(
        "INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at,"
        " resolved_at, resolved_by, content_hash, consumed_at)"
        " VALUES (hex(randomblob(6)), 'marveen', 'email_standing_templates', 'sablonfajl', ?,"
        f" {NOW_S}-?-60, CASE WHEN ?='pending' THEN NULL ELSE {NOW_S}-? END, 'szabi', ?, NULL)",
        (status, resolved_ago, status, resolved_ago, templates_digest(data)))
    con.commit()
    con.close()


def catchall_templates(addrs):
    """The fixture switch for the pre-existing standing cases: one bound template that fits any
    one-line subject and one-line body, so those cases keep testing the list and the activation."""
    return tpl_file(t_fixture=tpl_send([{"slot": "s", "type": "sor", "max": 120}],
                                       [{"slot": "b", "type": "sor", "max": 200}], addrs))


def bind_templates(store, addrs, data=None, state="approved"):
    data = data if data is not None else catchall_templates(addrs)
    write_templates(store, data)
    if state != "none":
        decide_templates(store, data, state)
    return data


def write_standing(store, value, templates="default"):
    """value: a Python object dumped as JSON, or a raw string written verbatim
    (for the corrupt-file case). templates="default": also write a bound, owner-approved
    catch-all fake template for the listed addresses (None: no templates file at all)."""
    path = os.path.join(store, "email-standing-recipients.json")
    with open(path, "w", encoding="utf-8") as fh:
        if isinstance(value, str):
            fh.write(value)
        else:
            json.dump(value, fh)
    if templates == "default" and isinstance(value, dict) and isinstance(value.get("recipients"), list) \
            and all(isinstance(a, str) for a in value["recipients"]):
        bind_templates(store, value["recipients"])
    return path


def make_daily_log_stub(received):
    """A minimal /api/daily-log endpoint. Records (parsed body, Authorization)
    so the test can assert WHAT reached the owner's log, not merely that
    something did."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 -- BaseHTTPRequestHandler's contract
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("utf-8")
            try:
                body = json.loads(raw)
            except Exception:
                body = {"_unparseable": raw}
            received.append((body, self.headers.get("Authorization")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, *a):  # keep the test output clean
            pass
    return Handler


def run_gate(store, payload, extra_env=None, gate=GATE):
    gate = gate_for(store, gate)
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run([sys.executable, gate], input=json.dumps(payload).encode(),
                          capture_output=True, env=env)
    return proc.returncode, proc.stdout.decode(), proc.stderr.decode()


def mcp_send(to="a@b.hu", cc=None, subject="Teszt tárgy", body="Kedves Ügyfelünk! Törzs."):
    ti = {"to": [to], "subject": subject, "body": body}
    if cc:
        ti["cc"] = [cc]
    return {"tool_name": "mcp__server-gmail-autoauth-mcp__send_email", "tool_input": ti}


def approve(store, anchor, resolved_ago=0, status="approved", consumed=None):
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    con.execute(
        "INSERT INTO approvals (id, agent_id, category, action_description, status,"
        " requested_at, resolved_at, resolved_by, content_hash, consumed_at)"
        " VALUES (hex(randomblob(6)), 'marveen', 'email_send', 'Email teszt', ?,"
        f" {NOW_S}-?-60, CASE WHEN ?='pending' THEN NULL ELSE {NOW_S}-? END,"
        " 'szabi', ?, ?)",
        (status, resolved_ago, status, resolved_ago, anchor, consumed))
    con.commit()
    con.close()


def activate_standing(store, addr, status="approved", resolved_ago=0):
    """Az elesites: egy MAR LEZART email_standing_recipient sor a cimre.
    A `resolved_ago` a sorrendhez kell (az utolso dontes nyer)."""
    anchor = hashlib.sha256(addr.strip().lower().encode("utf-8")).hexdigest()
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    con.execute(
        "INSERT INTO approvals (id, agent_id, category, action_description, status,"
        " requested_at, resolved_at, resolved_by, content_hash, consumed_at)"
        " VALUES (hex(randomblob(6)), 'marveen', 'email_standing_recipient',"
        f" 'Allando cimzett elesitese', ?, {NOW_S}-?-60,"
        f" CASE WHEN ?='pending' THEN NULL ELSE {NOW_S}-? END, 'szabi', ?, NULL)",
        (status, resolved_ago, status, resolved_ago, anchor))
    con.commit()
    con.close()
    return anchor


def anchor_from_stderr(err):
    m = re.search(r"\b([0-9a-f]{64})\b", err)
    return m.group(1) if m else None


def gate_anchor_of(payload):
    """The anchor the gate computes for a call, from the gate's own functions.
    A letter the copy audit refuses is denied before the gate prints its
    anchor (APPROVALPRECHECK1122), so its approval is built from this."""
    spec = importlib.util.spec_from_file_location("email_approval_gate_anchor", GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    env = mod._load_collect_email_envelope()(payload["tool_name"], payload["tool_input"])
    assert not env["unreadable_reason"], env
    return mod.content_anchor(env)


with tempfile.TemporaryDirectory() as td:
    # --- scope: what the gate must NOT touch --------------------------------
    store = make_store(os.path.join(td, "s0"), level=1)
    code, _, _ = run_gate(store, {"tool_name": "Bash", "tool_input": {"command": "ls -la"}})
    check("non-send Bash passes untouched even at level 1", code == 0, f"exit={code}")
    code, _, _ = run_gate(store, {"tool_name": "Read", "tool_input": {"file_path": "/x"}})
    check("non-email tool passes untouched", code == 0, f"exit={code}")

    # --- level 1: hard deny --------------------------------------------------
    code, _, err = run_gate(store, mcp_send())
    check("level 1: MCP send DENIED", code == 2 and "szint 1" in err, f"exit={code}")
    code, _, err = run_gate(store, {"tool_name": "mcp__x__manage_email",
                                    "tool_input": {"action": "send", "to": ["a@b.hu"], "body": "x"}})
    check("level 1: manage_email DENIED too (2026-08-10 bypass class)", code == 2, f"exit={code}")

    # --- level 3: allow ------------------------------------------------------
    store = make_store(os.path.join(td, "s3"), level=3)
    code, _, _ = run_gate(store, mcp_send())
    check("level 3: MCP send allowed", code == 0, f"exit={code}")

    # --- level 2: the approval loop -----------------------------------------
    store = make_store(os.path.join(td, "s2"), level=2)
    payload = mcp_send()
    code, _, err = run_gate(store, payload)
    anchor = anchor_from_stderr(err)
    check("level 2 without approval: DENIED and the deny carries the sha256 anchor",
          code == 2 and "NINCS jovahagyas" in err and anchor is not None, f"exit={code} err={err[:150]!r}")
    check("deny message is actionable (POST /api/approvals + resend instructions)",
          "api/approvals" in err and "content_hash" in err and "a@b.hu" in err)

    approve(store, anchor)
    code, out, _ = run_gate(store, payload)
    check("level 2 with approved+matching+in-window approval: ALLOWED",
          code == 0 and "felhasznalva" in out, f"exit={code} out={out[:120]!r}")
    check("the consumed-approval notice reaches the agent (additionalContext)",
          reaches_model(out, code), f"out={out[:200]!r}")

    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    consumed = con.execute("SELECT consumed_at FROM approvals WHERE content_hash=?", (anchor,)).fetchone()[0]
    con.close()
    check("the allow CONSUMED the approval (consumed_at set in the DB)", consumed is not None)

    code, _, err = run_gate(store, payload)
    check("the SAME send a SECOND time: DENIED (one-shot)",
          code == 2 and "FEL LETT HASZNALVA" in err, f"exit={code}")

    # window expiry: a different letter, approved too long ago
    payload_b = mcp_send(subject="Masik tárgy")
    _, _, err = run_gate(store, payload_b)
    anchor_b = anchor_from_stderr(err)
    approve(store, anchor_b, resolved_ago=WINDOW + 60)
    code, _, err = run_gate(store, payload_b)
    check("approval outside the time window: DENIED as expired",
          code == 2 and "IDOABLAKA lejart" in err, f"exit={code} err={err[:150]!r}")

    # pending approval names itself
    payload_c = mcp_send(subject="Harmadik tárgy")
    _, _, err = run_gate(store, payload_c)
    anchor_c = anchor_from_stderr(err)
    approve(store, anchor_c, status="pending")
    code, _, err = run_gate(store, payload_c)
    check("pending approval: DENIED with 'meg fuggoben'",
          code == 2 and "FUGGOBEN" in err, f"exit={code}")

    # --- the four-field anchor: recipient is part of the identity ------------
    payload_d = mcp_send(subject="Negyedik tárgy", body="Ugyanaz a törzs.")
    _, _, err = run_gate(store, payload_d)
    approve(store, anchor_from_stderr(err))
    hijacked = mcp_send(to="evil@x.hu", subject="Negyedik tárgy", body="Ugyanaz a törzs.")
    code, _, err = run_gate(store, hijacked)
    check("approved subject+body to a DIFFERENT recipient: DENIED (anchor covers to)",
          code == 2 and "NINCS jovahagyas" in err, f"exit={code}")
    cc_flip = mcp_send(cc="cc@x.hu", subject="Negyedik tárgy", body="Ugyanaz a törzs.")
    code, _, _ = run_gate(store, cc_flip)
    check("same letter with an ADDED cc: DENIED (anchor covers cc)", code == 2)

    # --- maxLevel clamps -----------------------------------------------------
    store = make_store(os.path.join(td, "sclamp"), level=3, max_level=2)
    code, _, err = run_gate(store, mcp_send())
    check("level 3 clamped by maxLevel 2: behaves as level 2 (deny w/o approval)",
          code == 2 and "level 2" in err, f"exit={code}")

    # --- Bash path end-to-end at level 2 ------------------------------------
    store = make_store(os.path.join(td, "sbash"), level=2)
    bash_payload = {"tool_name": "Bash", "tool_input": {
        "command": 'sendmail --to a@b.hu --subject "Bash tárgy" --body "Bash törzs."'}}
    code, _, err = run_gate(store, bash_payload)
    b_anchor = anchor_from_stderr(err)
    check("level 2 Bash send without approval: DENIED with anchor",
          code == 2 and b_anchor is not None, f"exit={code} err={err[:150]!r}")
    approve(store, b_anchor)
    code, _, _ = run_gate(store, bash_payload)
    check("level 2 Bash send with approval: ALLOWED", code == 0, f"exit={code}")

    # --- FAIL-CLOSED, each branch separately --------------------------------
    store = make_store(os.path.join(td, "sf1"), level=2)
    os.remove(os.path.join(store, "claudeclaw.db"))
    code, _, err = run_gate(store, mcp_send())
    check("fail-closed: approvals DB missing -> DENIED (undecidable != allowed)",
          code == 2 and "nem-eldontheto" in err, f"exit={code}")

    store = make_store(os.path.join(td, "sf2"), config="missing")
    code, _, err = run_gate(store, mcp_send())
    check("fail-closed: autonomy-config missing -> level 2 path, DENIED w/o approval",
          code == 2 and "fail-closed" in err, f"exit={code}")

    store = make_store(os.path.join(td, "sf3"), config="corrupt")
    code, _, err = run_gate(store, mcp_send())
    check("fail-closed: autonomy-config corrupt -> level 2 path, DENIED",
          code == 2, f"exit={code}")

    store = make_store(os.path.join(td, "sf4"), level=2)
    code, _, err = run_gate(store, {"tool_name": "Bash", "tool_input": {
        "command": 'sendmail --to a@b.hu --body "$LETTER"'}})
    check("fail-closed: $VAR body at level 2 -> DENIED as unanchorable",
          code == 2 and "horgonyozhato" in err, f"exit={code}")

    code, _, err = run_gate(store, {"tool_name": "mcp__x__send_email",
                                    "tool_input": {"subject": "t", "body": "b"}})
    check("fail-closed: no extractable recipient -> DENIED",
          code == 2 and "cimzett" in err, f"exit={code}")

    code, _, err = run_gate(store, {"tool_name": "mcp__x__send_email", "tool_input": "not-a-dict"})
    check("fail-closed: non-dict tool_input -> DENIED (exit 2, never 1)",
          code == 2, f"exit={code}")

    # Marveen's #1149 review: this gate AUTHORIZES, so unlike the copy gate it
    # must fail closed on an unparseable payload too -- the docstring and the
    # code now state the same contract.
    env = dict(os.environ)
    proc = subprocess.run([sys.executable, gate_for(store, GATE)], input=b"this is not json",
                          capture_output=True, env=env)
    check("fail-closed: unparseable stdin -> DENIED (exit 2, never 0/1)",
          proc.returncode == 2, f"exit={proc.returncode}")

    # --- EMAILBCCHORGONY903: bcc is part of the anchor -----------------------
    # The gap this pins closed: with a to+cc+text anchor, an approved letter
    # could be re-sent with an ADDED bcc -- identical hash, the approval was
    # consumed, and a recipient nobody approved got the letter. Both send
    # paths are covered, plus the backward-compat golden below.
    store = make_store(os.path.join(td, "bcc-mcp"))
    _, _, err = run_gate(store, mcp_send())          # harvest the letter's anchor
    bccless_anchor = anchor_from_stderr(err)
    approve(store, bccless_anchor)
    bcc_payload = mcp_send()
    bcc_payload["tool_input"]["bcc"] = ["rejtett@idegen.example"]
    code, _, _ = run_gate(store, bcc_payload)
    check("bcc/MCP: approved bcc-less letter re-sent WITH bcc -> DENIED",
          code == 2, f"exit={code}")
    code, _, _ = run_gate(store, mcp_send())
    check("bcc/MCP: the bcc-less letter itself still sends on that approval",
          code == 0, f"exit={code}")

    store = make_store(os.path.join(td, "bcc-bash"))
    bash_cmd = ('python3 scripts/send.py --to "a@b.hu" --subject "Teszt tárgy" '
                '--body "Kedves Ügyfelünk! Törzs."')
    _, _, err = run_gate(store, {"tool_name": "Bash", "tool_input": {"command": bash_cmd}})
    approve(store, anchor_from_stderr(err))
    code, _, _ = run_gate(store, {"tool_name": "Bash",
                                  "tool_input": {"command": bash_cmd + ' --bcc "rejtett@idegen.example"'}})
    check("bcc/Bash: approved bcc-less command re-sent WITH --bcc -> DENIED",
          code == 2, f"exit={code}")
    code, _, _ = run_gate(store, {"tool_name": "Bash", "tool_input": {"command": bash_cmd}})
    check("bcc/Bash: the bcc-less command itself still sends on that approval",
          code == 0, f"exit={code}")

    # Backward-compat golden: the bcc-less canon is BYTE-STABLE across the bcc
    # fix (bcc joins the hash ONLY when non-empty), so approvals recorded
    # before the change stay valid for the letters they approved. If this hash
    # ever changes, EVERY open approval silently invalidates -- that must be a
    # loud, deliberate decision failing here, never a side effect.
    check("bcc/golden: bcc-less anchor is byte-stable across the bcc fix",
          bccless_anchor == "de87bdb699dcab419b68811bb57b6fab44b34e2fe16bff11cf90b2a5848f82ec",
          f"got {bccless_anchor}")

    # --- EMAILHTMLHORGONY929: the HTML body and the attachments are in the anchor -
    # The gap this pins closed: the anchor covered to/cc/bcc/text only, so an
    # approved send.py letter could go out with a DIFFERENT --html file or with
    # an added or changed --attach: the recipient got something nobody approved.
    store = make_store(os.path.join(td, "html-bash"))
    hdir = os.path.join(td, "html-files")
    os.makedirs(hdir, exist_ok=True)
    html_path = os.path.join(hdir, "level.html")
    att_path = os.path.join(hdir, "melleklet.pdf")
    extra_att = os.path.join(hdir, "masik.pdf")

    def put(path, data):
        with open(path, "wb") as fh:
            fh.write(data)

    def bash(command):
        return run_gate(store, {"tool_name": "Bash", "tool_input": {"command": command}})

    put(html_path, "<p>Kedves Ügyfelünk!</p>\n".encode("utf-8"))
    put(att_path, b"%PDF-1.4 elso")
    put(extra_att, b"%PDF-1.4 masik")
    plain_cmd = ('python3 scripts/send.py --to "a@b.hu" --subject "Teszt tárgy" '
                 '--body "Kedves Ügyfelünk! Törzs."')
    html_cmd = plain_cmd + f' --html "{html_path}" --attach "{att_path}"'
    _, _, err = bash(plain_cmd)
    plain_anchor = anchor_from_stderr(err)
    _, _, err = bash(html_cmd)
    html_anchor = anchor_from_stderr(err)
    check("html/Bash: --html and --attach change the anchor",
          bool(plain_anchor) and bool(html_anchor) and plain_anchor != html_anchor,
          f"plain={plain_anchor} html={html_anchor}")
    approve(store, html_anchor)
    put(html_path, "<p>MAS szoveg</p>\n".encode("utf-8"))
    code, _, _ = bash(html_cmd)
    check("html/Bash: HTML changed after the approval -> DENIED", code == 2, f"exit={code}")
    put(html_path, "<p>Kedves Ügyfelünk!</p>\n".encode("utf-8"))
    put(att_path, b"%PDF-1.4 masodik")
    code, _, _ = bash(html_cmd)
    check("html/Bash: attachment changed after the approval -> DENIED", code == 2, f"exit={code}")
    put(att_path, b"%PDF-1.4 elso")
    code, _, _ = bash(html_cmd + f' --attach "{extra_att}"')
    check("html/Bash: an ADDED attachment -> DENIED", code == 2, f"exit={code}")
    code, _, _ = bash(plain_cmd)
    check("html/Bash: the same letter WITHOUT its HTML and attachment -> DENIED", code == 2, f"exit={code}")
    code, _, _ = bash(html_cmd)
    check("html/Bash: the approved letter (files as approved) sends", code == 0, f"exit={code}")
    code, _, _ = bash(html_cmd)
    check("html/Bash: ... and only once (one-shot)", code == 2, f"exit={code}")
    _, _, err_a = bash(plain_cmd + f' --attach "{att_path}" --attach "{extra_att}"')
    _, _, err_b = bash(plain_cmd + f' --attach "{extra_att}" --attach "{att_path}"')
    check("html/Bash: the order of the --attach flags does not change the anchor",
          anchor_from_stderr(err_a) is not None and anchor_from_stderr(err_a) == anchor_from_stderr(err_b))
    # Each branch by its OWN reason: a shell-expanded path must be refused as
    # such, not merely because no file carries the literal name "$LEVEL_HTML".
    for bad, label, why in ((plain_cmd + ' --html "$LEVEL_HTML"', "shell variable", "shell-behelyettesitest"),
                            (plain_cmd + ' --attach "$(ls *.pdf)"', "command substitution", "shell-behelyettesitest"),
                            (plain_cmd + f' --html "{os.path.join(hdir, "nincs.html")}"', "missing file", "nem olvashato"),
                            (plain_cmd + f' --html "{html_path}" --html "{html_path}"', "two --html", "tobb --html")):
        code, _, err = bash(bad)
        check(f"html/Bash fail-closed: {label} -> DENIED, not anchored",
              code == 2 and "nem horgonyozhato" in err and why in err, f"exit={code} err={err[:160]!r}")
    # A tester's finding: the repo's only --html is a SWITCH (scripts/support-mail/send.py, store_true). Read as
    # argparse reads it, "--html --cc x" has no file after --html: the gate must pass that letter exactly as
    # before (the regression: exit 2 "a --html fajl nem olvashato (--cc ...)" and no approval could cover it).
    sm_cmd = ('python3 scripts/support-mail/send.py --to "a@b.hu" --subject "Teszt tárgy" '
              '--body "Kedves Ügyfelünk! Törzs."')
    _, _, err = bash(sm_cmd)
    sm_plain_anchor = anchor_from_stderr(err)
    for form, label in ((sm_cmd + ' --html --cc "c@d.hu"', "--html then --cc"),
                        (sm_cmd + ' --cc "c@d.hu" --html', "--html as the last token"),
                        (sm_cmd + ' --cc "c@d.hu" --html-wrap', "--html-wrap")):
        _, _, err = bash(form)
        got = anchor_from_stderr(err)
        check(f"support-mail switch ({label}): anchored like the letter without --html, no unreadable deny",
              got is not None and "nem horgonyozhato" not in err, f"anchor={got} err={err[:160]!r}")
        approve(store, got)
        code, _, err = bash(form)
        check(f"support-mail switch ({label}): the approved letter sends", code == 0, f"exit={code} err={err[:160]!r}")
    _, _, err = bash(sm_cmd + ' --cc "c@d.hu"')
    check("support-mail switch: the --html switch does not change the anchor",
          anchor_from_stderr(err) is not None and anchor_from_stderr(err) == anchor_from_stderr(bash(sm_cmd + ' --html --cc "c@d.hu"')[2]))
    check("support-mail switch: control, a plain support-mail letter is anchored at all", bool(sm_plain_anchor))
    # A switch before a file flag must not hide it: the attachment after a --html switch is still anchored.
    _, _, err_1 = bash(plain_cmd + f' --html --attach "{att_path}"')
    put(att_path, b"%PDF-1.4 csere")
    _, _, err_2 = bash(plain_cmd + f' --html --attach "{att_path}"')
    put(att_path, b"%PDF-1.4 elso")
    check("switch then --attach: the attachment is still in the anchor (a changed file changes it)",
          anchor_from_stderr(err_1) is not None and anchor_from_stderr(err_2) is not None
          and anchor_from_stderr(err_1) != anchor_from_stderr(err_2))
    # The low finding: a quoted flag and an argparse prefix are the same flag.
    for form, label in ((plain_cmd + f' "--attach" "{att_path}"', "quoted --attach"),
                        (plain_cmd + f' --att "{att_path}"', "abbreviated --att"),
                        (plain_cmd + f' --htm "{html_path}"', "abbreviated --htm")):
        _, _, err_a = bash(form)
        target = html_path if "--htm" in form else att_path
        put(target, b"csere")
        _, _, err_b = bash(form)
        put(html_path, "<p>Kedves Ügyfelünk!</p>\n".encode("utf-8"))
        put(att_path, b"%PDF-1.4 elso")
        check(f"{label}: the file is in the anchor", anchor_from_stderr(err_a) is not None
              and anchor_from_stderr(err_a) != anchor_from_stderr(err_b) and anchor_from_stderr(err_a) != plain_anchor,
              f"a={anchor_from_stderr(err_a)} b={anchor_from_stderr(err_b)}")
    # With "=" the value is literal, even when it starts with "-": a file named "--cc" is unreadable -> denied.
    code, _, err = bash(plain_cmd + ' --html=--cc')
    check("--html=--cc: a literal value, unreadable -> DENIED", code == 2 and "nem olvashato" in err, f"exit={code} err={err[:160]!r}")
    # Backward-compat golden: a command WITHOUT --html/--attach hashes to the
    # old to/cc/text canon, so every open approval stays valid.
    old_canon = json.dumps({"to": ["a@b.hu"], "cc": [], "text": "Teszt tárgy\nKedves Ügyfelünk! Törzs."},
                           ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    check("html/golden: a plain command's anchor is the pre-change to/cc/text canon",
          plain_anchor == hashlib.sha256(old_canon.encode("utf-8")).hexdigest(), f"got {plain_anchor}")

    # MANAGEOP904: manage_email is a MULTIPLEXER, not a send tool. Scoping the
    # gate on the tool NAME alone denied `operation=search` and
    # `operation=draft` at level 1 -- measured on a live install 2026-09-04,
    # where the draft-only workflow needs exactly those two. The level exists to
    # stop the SEND, so reading and drafting must pass and sending must not.
    store1 = make_store(td, level=1)

    def manage(op=None, **extra):
        ti = {"to": ["a@b.hu"], "subject": "T", "body": "Torzs."}
        if op is not None:
            ti["operation"] = op
        ti.update(extra)
        return {"tool_name": "mcp__google-workspace__manage_email", "tool_input": ti}

    for op in ("search", "read", "draft", "label", "list", "archive"):
        code, _, _ = run_gate(store1, manage(op))
        check(f"manage_email operation={op} passes at level 1 (not a send)", code == 0,
              f"exit={code}")
    for op in ("send", "reply", "reply_all", "replyAll", "forward", "SEND"):
        code, _, _ = run_gate(store1, manage(op))
        check(f"manage_email operation={op} is DENIED at level 1 (it is a send)",
              code == 2, f"exit={code}")
    # Fail-closed on doubt: no operation, or one we cannot read, counts as send.
    code, _, _ = run_gate(store1, manage(None))
    check("manage_email without an operation is DENIED (fail-closed)", code == 2,
          f"exit={code}")
    code, _, _ = run_gate(store1, {"tool_name": "mcp__google-workspace__manage_email",
                                   "tool_input": {"operation": 42}})
    check("manage_email with a non-string operation is DENIED (fail-closed)", code == 2,
          f"exit={code}")
    # Card 6164c9cf: `action` can only ADD closure, never re-open an operation.
    for label, op, extra, want in (
        ("operation=search action=send", "search", {"action": "send"}, 2),
        ("operation=search action=Reply-All", "search", {"action": "Reply-All"}, 2),
        ("operation=search action=search", "search", {"action": "search"}, 0),
        ("operation=search action=['send'] (non-string adds nothing)", "search", {"action": ["send"]}, 0),
        ("operation=search action=send draft:true (explicit draft)", "search", {"action": "send", "draft": True}, 0),
        ("operation=send action=search (action never re-opens)", "send", {"action": "search"}, 2),
    ):
        code, _, _ = run_gate(store1, manage(op, **extra))
        check(f"manage_email {label} -> exit {want} at level 1", code == want, f"exit={code}")
    # MANAGEDRAFT905: a send OPERATION carrying an explicit draft:true is a
    # DRAFT, not a send -- `{"operation":"reply","draft":true}` is the only way
    # to write a threaded draft with this tool, and the sibling gate
    # (email-send-gate.mjs) lets exactly that shape through. Without this the
    # draft-only workflow was blocked at level 1 by its own guard.
    for op in ("send", "reply", "reply_all", "replyAll", "forward"):
        for flag in (True, "true"):
            code, _, _ = run_gate(store1, manage(op, draft=flag))
            check(f"manage_email operation={op} draft={flag!r} passes at level 1 (a draft is not a send)",
                  code == 0, f"exit={code}")
    # Fail-closed stays: anything but an explicit true is still a send.
    for flag in (False, "false", "yes", 1, None, "", "True "):
        code, _, _ = run_gate(store1, manage("reply", draft=flag))
        check(f"manage_email operation=reply draft={flag!r} is DENIED (not an explicit draft)",
              code == 2, f"exit={code}")
    # Control: the draft exemption is scoped to the multiplexer, not to the
    # dedicated send tool -- a draft flag must not buy send_email a pass.
    code, _, _ = run_gate(store1, {"tool_name": "mcp__x__send_email",
                                   "tool_input": {"to": ["a@b.hu"], "subject": "T",
                                                  "body": "Torzs.", "draft": True}})
    check("control: send_email with draft:true is still DENIED at level 1", code == 2,
          f"exit={code}")

    # Control: send_email has no operations and must stay gated unconditionally,
    # otherwise the scoping above could quietly exempt the real send tool too.
    code, _, _ = run_gate(store1, mcp_send())
    check("control: send_email is still DENIED at level 1", code == 2, f"exit={code}")
    # Control: the scoping is about the OPERATION, not about level 1 letting
    # things through -- at level 3 the same send passes, which proves the deny
    # above came from the level and not from a broken payload.
    cfg1 = os.path.join(store1, "autonomy-config.json")
    with open(cfg1, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "categories": [
            {"key": "email_send", "label": "Email", "level": 3, "locked": False}]}, fh)
    code, _, _ = run_gate(store1, manage("send"))
    check("control: manage_email operation=send passes at level 3", code == 0,
          f"exit={code}")

    # --- GMAILCONNECTOR914: the claude.ai Gmail connector -------------------
    # No send_email, no manage_email in the name: the gate exited 0 on every
    # connector send, so an unapproved send_message was never denied.
    def connector(tool, **ti):
        return {"tool_name": f"mcp__claude_ai_Gmail__{tool}", "tool_input": ti}
    store_l1 = make_store(os.path.join(td, "sconn1"), level=1)  # store1 was raised to level 3 above
    code, _, err = run_gate(store_l1, connector("send_message", to=["a@b.hu"], subject="T", body="x"))
    check("connector send_message is DENIED at level 1", code == 2 and "szint 1" in err, f"exit={code}")
    code, _, _ = run_gate(store_l1, connector("search_threads", q="x"))
    check("connector search_threads is a read: passes at level 1", code == 0, f"exit={code}")
    code, _, _ = run_gate(store_l1, connector("create_draft", to=["a@b.hu"], body="x"))
    check("connector create_draft is not a send: passes at level 1", code == 0, f"exit={code}")
    store_c = make_store(os.path.join(td, "sconn"), level=2)
    payload = connector("reply", messageId="msg-42", body="Kedves Ügyfelünk! Válasz.")
    code, _, err = run_gate(store_c, payload)
    anchor = anchor_from_stderr(err)
    check("connector reply at level 2 without approval: DENIED, anchored on messageId (no `to` field)",
          code == 2 and anchor is not None and "messageId:msg-42" in err, f"exit={code} err={err[:200]!r}")
    approve(store_c, anchor)
    code, out, _ = run_gate(store_c, payload)
    check("connector reply with a matching approval: ALLOWED", code == 0 and "felhasznalva" in out,
          f"exit={code} out={out[:120]!r}")
    code, _, err = run_gate(store_c, connector("reply", messageId="msg-43", body="Kedves Ügyfelünk! Válasz."))
    check("the same approval does not cover a reply to ANOTHER message", code == 2, f"exit={code}")

    # --- LEVELKAPUGOOGLE1201: forward original, replyAll and MCP attachments --
    # Measured before the fix: forward m1 and m2 to the same `to`, reply with and
    # without replyAll, and a send with and without an attachment anchored alike.
    payload = connector("forward", messageId="m1", to=["a@b.hu"], body="Lásd lent.")
    code, _, err = run_gate(store_c, payload)
    approve(store_c, anchor_from_stderr(err))
    code, out, _ = run_gate(store_c, payload)
    check("connector forward m1 with a matching approval: ALLOWED (control)", code == 0, f"exit={code}")
    code, _, _ = run_gate(store_c, connector("forward", messageId="m2", to=["a@b.hu"], body="Lásd lent."))
    check("LEVELKAPUGOOGLE1201: the forward-m1 approval does not forward m2", code == 2, f"exit={code}")
    # Positive control for the unanchored-key deny: a reply_all with only anchored
    # keys still gets an anchor, and its approval still lets it through.
    payload = connector("reply_all", messageId="m1", body="Lásd lent.", replyAll=True, cc=["c@d.hu"])
    code, _, err = run_gate(store_c, payload)
    approve(store_c, anchor_from_stderr(err))
    code, out, _ = run_gate(store_c, payload)
    check("connector reply_all with known keys only and a matching approval: ALLOWED (control)",
          code == 0, f"exit={code} out={out[:120]!r}")
    code, _, err = run_gate(store_c, connector("forward", messageId="m1", to=["a@b.hu"], body="Lásd lent.",
                                               threadId="t9"))
    check("connector forward m1 plus threadId: a new anchor, the approval without it does not cover it",
          code == 2 and anchor_from_stderr(err) is not None and "threadId" in err, f"exit={code} err={err[:200]!r}")
    # PR #3247 fields are anchored, so a reply_all carrying them is approvable, not denied outright.
    payload = connector("reply_all", messageId="m1", htmlBody="<p>Lásd <img src=\"cid:a\"></p>", mimeType="text/html",
                        inlineImages=[{"cid": "a", "content": "aGk=", "contentType": "image/png"}])
    code, _, err = run_gate(store_c, payload)
    check("connector reply_all with mimeType and inlineImages: anchored, approval asked",
          code == 2 and anchor_from_stderr(err) is not None, f"exit={code} err={err[:200]!r}")
    approve(store_c, anchor_from_stderr(err))
    code, out, _ = run_gate(store_c, payload)
    check("connector reply_all with mimeType and inlineImages and a matching approval: ALLOWED",
          code == 0, f"exit={code} out={out[:120]!r}")

    _ex_spec = importlib.util.spec_from_file_location("ee_1201", os.path.join(HOOKS, "email_extract.py"))
    _ex = importlib.util.module_from_spec(_ex_spec)
    _ex_spec.loader.exec_module(_ex)
    _g_spec = importlib.util.spec_from_file_location("eag_1201", GATE)
    _g = importlib.util.module_from_spec(_g_spec)
    _g_spec.loader.exec_module(_g)

    def anc(tool, **ti):
        return _g.content_anchor(_ex.collect_email_envelope(f"mcp__claude_ai_Gmail__{tool}", ti))

    def old_anchor(to, text):  # the pre-fix canon: to + cc + text only
        canon = json.dumps({"to": to, "cc": [], "text": text}, ensure_ascii=False,
                           sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()

    body = "Kedves Ügyfelünk! Válasz."
    text = _ex.collect_email_envelope("mcp__claude_ai_Gmail__reply", {"messageId": "m1", "body": body})["text"]
    check("LEVELKAPUGOOGLE1201: a plain reply's anchor is byte-identical to the pre-fix canon",
          anc("reply", messageId="m1", body=body) == old_anchor(["messageId:m1"], text))
    check("LEVELKAPUGOOGLE1201: a plain send's anchor is byte-identical to the pre-fix canon",
          anc("send_message", to=["a@b.hu"], body=body) == old_anchor(["a@b.hu"], text))
    check("LEVELKAPUGOOGLE1201: replyAll=false keeps the plain reply's anchor",
          anc("reply", messageId="m1", body=body, replyAll=False) == anc("reply", messageId="m1", body=body))
    check("LEVELKAPUGOOGLE1201: replyAll=true is another anchor than the plain reply",
          anc("reply", messageId="m1", body=body, replyAll=True) != anc("reply", messageId="m1", body=body))
    check("LEVELKAPUGOOGLE1201: forward m1 and m2 to the same `to` are different anchors",
          anc("forward", messageId="m1", to=["a@b.hu"], body=body)
          != anc("forward", messageId="m2", to=["a@b.hu"], body=body))
    inline = {"filename": "a.pdf", "mimeType": "application/pdf", "content": "QUJD"}
    plain = anc("send_message", to=["a@b.hu"], body=body)
    with_att = anc("send_message", to=["a@b.hu"], body=body, attachments=[inline])
    check("LEVELKAPUGOOGLE1201: an inline attachment changes the anchor", with_att != plain)
    check("LEVELKAPUGOOGLE1201: changed attachment content changes the anchor",
          with_att != anc("send_message", to=["a@b.hu"], body=body, attachments=[dict(inline, content="QUJE")]))
    check("LEVELKAPUGOOGLE1201: attachment order does not change the anchor",
          anc("send_message", to=["a@b.hu"], body=body, attachments=[inline, dict(inline, filename="b.pdf")])
          == anc("send_message", to=["a@b.hu"], body=body, attachments=[dict(inline, filename="b.pdf"), inline]))
    att_path = os.path.join(td, "att-1201.txt")
    with open(att_path, "w", encoding="utf-8") as fh:
        fh.write("v1")
    a1 = anc("send_message", to=["a@b.hu"], body=body, attachments=[att_path])
    with open(att_path, "w", encoding="utf-8") as fh:
        fh.write("v2")
    check("LEVELKAPUGOOGLE1201: a path attachment is hashed by content",
          a1 != plain and a1 != anc("send_message", to=["a@b.hu"], body=body, attachments=[att_path]))
    # k2: a dict that REFERENCES the bytes (path, url, Drive id) anchors the
    # reference, so the file could be swapped after the approval -> unreadable.
    fifo = os.path.join(td, "att-1201.fifo")
    os.mkfifo(fifo)
    for bad in (["rel/x.pdf"], [os.path.join(td, "nincs-ilyen.pdf")], "x.pdf", [7],
                [{"path": att_path}], [{"filename": "a.pdf", "url": "https://x/a.pdf"}],
                [{"filename": "a.pdf", "driveId": "1AbC"}], [{"filename": "a.pdf"}],
                [{"filename": "a.pdf", "content": {"path": att_path}}], [fifo], ["/dev/zero"], [td]):
        env = _ex.collect_email_envelope("mcp__claude_ai_Gmail__send_message",
                                         {"to": ["a@b.hu"], "body": body, "attachments": bad})
        check(f"LEVELKAPUGOOGLE1201: attachments={bad!r} is unreadable (fail-closed)",
              bool(env["unreadable_reason"]), f"env={env!r}")
    check("LEVELKAPUGOOGLE1201: an inline dict without a filename is still the inline form (control)",
          not _ex.collect_email_envelope("mcp__claude_ai_Gmail__send_message",
                                         {"to": ["a@b.hu"], "body": body,
                                          "attachments": [{"content": "QUJD"}]})["unreadable_reason"])
    # k2: the reply_all / forward TOOL is its own letter, and replyAll=0 is not "no flag".
    check("LEVELKAPUGOOGLE1201: the reply_all tool is another anchor than reply",
          anc("reply_all", messageId="m1", body=body) != anc("reply", messageId="m1", body=body))
    check("LEVELKAPUGOOGLE1201: a forward without `to` is another anchor than a reply",
          anc("forward", messageId="m1", body=body) != anc("reply", messageId="m1", body=body))
    check("LEVELKAPUGOOGLE1201: replyAll=0 is another anchor than the plain reply",
          anc("reply", messageId="m1", body=body, replyAll=0) != anc("reply", messageId="m1", body=body))
    # k2: the owner's summary shows what the anchor now separates.
    s_all = _g.summarize(_ex.collect_email_envelope("mcp__claude_ai_Gmail__reply",
                                                    {"messageId": "m1", "body": body, "replyAll": True}))
    s_fwd = _g.summarize(_ex.collect_email_envelope("mcp__claude_ai_Gmail__forward",
                                                    {"messageId": "m7", "to": ["a@b.hu"], "body": body}))
    s_plain = _g.summarize(_ex.collect_email_envelope("mcp__claude_ai_Gmail__reply",
                                                      {"messageId": "m1", "body": body}))
    check("LEVELKAPUGOOGLE1201: the summary shows reply-all", "MINDENKINEK" in s_all, s_all)
    check("LEVELKAPUGOOGLE1201: the summary shows the forwarded original and the operation",
          "m7" in s_fwd and "Muvelet: forward" in s_fwd, s_fwd)
    s_raw = _g.summarize(_ex.collect_email_envelope("mcp__claude_ai_Gmail__reply",
                                                    {"messageId": "m1", "body": body, "replyAll": 0}))
    check("LEVELKAPUGOOGLE1201: a non-True replyAll is shown raw, not as reply-all",
          "MINDENKINEK" not in s_raw and "replyAll mezo: 0" in s_raw, s_raw)
    check("LEVELKAPUGOOGLE1201: a plain reply's summary has none of them (control)",
          "MINDENKINEK" not in s_plain and "Muvelet" not in s_plain and "Eredeti level" not in s_plain, s_plain)

    # --- PR #3247 review: the Gmail MCP's inlineImages and optional send fields --
    # Measured on e9f1cb81: an inlineImages {cid, path} item left the anchor and
    # the summary unchanged, so one approval covered a file the owner never saw.
    gmail_tool = "mcp__server-gmail-autoauth-mcp__send_email"
    html = '<p>Szia</p><img src="cid:logo1">'

    def g_ti(**ti):
        return dict({"to": ["a@b.hu"], "subject": "T", "body": body, "htmlBody": html}, **ti)

    def g_env(**ti):
        return _ex.collect_email_envelope(gmail_tool, g_ti(**ti))

    def g_anc(**ti):
        return _g.content_anchor(g_env(**ti))

    g_base = g_env()
    g_plain = _g.content_anchor(g_base)
    check("PR3247: a Gmail MCP letter without inlineImages/from/mimeType/threadId/inReplyTo keeps the pre-fix canon",
          g_plain == old_anchor(["a@b.hu"], g_base["text"]), f"env={g_base!r}")
    img_path = os.path.join(td, "logo-3247.png")
    with open(img_path, "wb") as fh:
        fh.write(b"v1")
    p_item = {"cid": "logo1", "path": img_path}
    i1 = g_anc(inlineImages=[p_item])
    check("PR3247: an inlineImages path item changes the anchor", i1 != g_plain)
    with open(img_path, "wb") as fh:
        fh.write(b"v2")
    check("PR3247: an inlineImages path item is hashed by content", i1 != g_anc(inlineImages=[p_item]))
    check("PR3247: the cid, the filename and the contentType of a path item change the anchor",
          len({g_anc(inlineImages=[p_item]), g_anc(inlineImages=[dict(p_item, cid="logo2")]),
               g_anc(inlineImages=[dict(p_item, filename="x.png")]),
               g_anc(inlineImages=[dict(p_item, contentType="image/png")])}) == 4)
    c_item = {"cid": "logo1", "content": "iVBORw0K", "contentType": "image/png"}
    c1 = g_anc(inlineImages=[c_item])
    check("PR3247: an inlineImages content item is hashed (canonical JSON, every field)",
          c1 != g_plain and c1 != g_anc(inlineImages=[dict(c_item, content="iVBORw0L")])
          and c1 != g_anc(inlineImages=[dict(c_item, contentType="image/jpeg")]))
    check("PR3247: inlineImages order does not change the anchor",
          g_anc(inlineImages=[c_item, p_item]) == g_anc(inlineImages=[p_item, c_item]))
    img_fifo = os.path.join(td, "logo-3247.fifo")
    os.mkfifo(img_fifo)
    # relpath: an EXISTING file named relative to this cwd, which the MCP would resolve against its own cwd.
    bad_images = ([{"cid": "a", "path": "rel/logo.png"}], [{"cid": "a", "path": "~/logo.png"}],
                  [{"cid": "a", "path": os.path.relpath(img_path)}],
                  [{"cid": "a", "path": os.path.join(td, "nincs.png")}], [{"cid": "a", "path": td}],
                  [{"cid": "a", "path": img_fifo}], [{"cid": "a", "path": "/dev/zero"}],
                  [{"cid": "a", "path": img_path, "url": "https://x/a.png"}],
                  [{"cid": "a", "path": img_path, "content": "QUJD"}], [{"cid": "a"}], [{"path": img_path}],
                  [{"cid": "", "path": img_path}], [{"cid": 7, "path": img_path}],
                  [{"cid": "a", "content": {"path": img_path}}], [{"cid": "a", "path": ""}],
                  [img_path], ["x"], "x", {"cid": "a", "path": img_path})
    for bad in bad_images:
        env = g_env(inlineImages=bad)
        check(f"PR3247: inlineImages={bad!r} is unreadable (fail-closed)", bool(env["unreadable_reason"]), f"env={env!r}")
    # Deny BEFORE consume: an approval for the image-less letter (what e9f1cb81
    # computed for every one of these) stays unused when the item is unreadable.
    store_img = make_store(os.path.join(td, "simg"), level=2)
    approve(store_img, g_plain)

    def unconsumed_count(store):  # the module-level helper of the same name is defined further down
        con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
        n = con.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NULL").fetchone()[0]
        con.close()
        return n
    code, _, err = run_gate(store_img, {"tool_name": gmail_tool,
                                        "tool_input": g_ti(inlineImages=[{"cid": "logo1", "path": "rel/logo.png"}])})
    check("PR3247: a relative inlineImages path is DENIED and the approval stays unused",
          code == 2 and "nem horgonyozhato" in err and unconsumed_count(store_img) == 1,
          f"exit={code} left={unconsumed_count(store_img)} err={err[:200]!r}")
    code, _, err = run_gate(store_img, {"tool_name": gmail_tool, "tool_input": g_ti(inlineImages=[p_item])})
    check("PR3247: the image-less letter's approval does not cover the letter with an image",
          code == 2 and unconsumed_count(store_img) == 1, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store_img, {"tool_name": gmail_tool, "tool_input": g_ti()})
    check("PR3247: control: the same approval lets the image-less letter through",
          code == 0 and unconsumed_count(store_img) == 0, f"exit={code} err={err[:200]!r}")
    s_img = _g.summarize(g_env(inlineImages=[p_item]))
    check("PR3247: the summary shows the inline image (cid, name, sha256)",
          "Beagyazott kep: cid:logo1 logo-3247.png (" in s_img, s_img)
    check("PR3247: the summary of an image-less letter has no inline image (control)",
          "Beagyazott" not in _g.summarize(g_base))
    for field, val in (("from", "alias@b.hu"), ("mimeType", "text/html"), ("threadId", "t-3247"),
                       ("inReplyTo", "<m3247@b.hu>")):
        check(f"PR3247: {field} changes the anchor when present", g_anc(**{field: val}) != g_plain)
        check(f"PR3247: an empty {field} keeps the anchor", g_anc(**{field: ""}) == g_plain)
        check(f"PR3247: the summary shows {field}", val in _g.summarize(g_env(**{field: val})))

    # --- EMAILALLANDOCIMZETT926: allando cimzett-lista, CSAK level 2-n --------
    # A funkcio egyetlen dolga, hogy EGY cimre jovahagyas nelkul lehessen kuldeni,
    # ugy, hogy minden mas cimzett a regi uton maradjon. Ezert minden teszt parban
    # all: ami atmegy a listas cimre, annak TILOS lennie egy masikra.
    store = make_store(os.path.join(td, "sl1"), level=2)
    write_standing(store, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store, "dani@pelda.hu")
    code, out, err = run_gate(store, mcp_send(to="dani@pelda.hu"))
    check("standing: a listan levo cimre level 2-n jovahagyas NELKUL mehet",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:120]!r}")
    code, _, err = run_gate(store, mcp_send(to="idegen@pelda.hu"))
    check("standing: a listan NEM szereplo cimre tovabbra is jovahagyas kell",
          code == 2 and "NINCS jovahagyas" in err, f"exit={code}")

    # A reply addressed by its original carries an anchor TOKEN in `to`, not a
    # recipient: an address typed into the messageId must not read as the one
    # listed recipient (measured before the fix: exit 0, no approval).
    for mid in ("<dani@pelda.hu>", "dani@pelda.hu", "Dani <dani@pelda.hu>"):
        code, out, err = run_gate(store, connector("reply", messageId=mid, body="Kedves Ügyfelünk! Válasz."))
        check(f"standing: a connector reply with messageId={mid!r} still needs approval",
              code == 2 and anchor_from_stderr(err) is not None, f"exit={code} out={out[:120]!r}")
    # A call that names its original never takes the standing path, even with a
    # listed `to` next to the messageId: reply and reply_all reach the original's
    # sender or participants, forward carries content the gate never read
    # (PR #2098 review, measured before the fix: exit 0 for all three).
    for tool in ("reply", "reply_all", "forward"):
        code, out, err = run_gate(store, connector(tool, messageId="m1", to=["dani@pelda.hu"],
                                                   body="Kedves Ügyfelünk! Válasz."))
        check(f"standing: a connector {tool} with messageId and a listed to still needs approval",
              code == 2 and anchor_from_stderr(err) is not None, f"exit={code} out={out[:120]!r}")
    # k3: the forward/reply_all TOOL never takes the standing path, even when its
    # original is named by another key than messageId. Follow-up: such a key is not
    # in the anchor, so the call is not even approvable (forward(id=m1) and
    # forward(id=m2) would share one anchor) -- denied with no anchor to approve.
    for tool in ("forward", "reply_all"):
        for key, val in (("id", "m1"), ("ismeretlenKulcs", "x")):
            code, out, err = run_gate(store, connector(tool, to=["dani@pelda.hu"], body="Kedves Ügyfelünk! Válasz.",
                                                       **{key: val}))
            check(f"connector {tool} with the unanchored key {key!r}: DENIED, no anchor to approve",
                  code == 2 and anchor_from_stderr(err) is None and "nem horgonyozhato" in err
                  and key in err, f"exit={code} err={err[:200]!r}")
        code, out, err = run_gate(store, connector(tool, messageId="m1", threadId="t1", body="Kedves Ügyfelünk! Válasz."))
        check(f"connector {tool} with messageId AND threadId: anchored (PR #3247), approval asked",
              code == 2 and anchor_from_stderr(err) is not None and "threadId" in err, f"exit={code} err={err[:200]!r}")
        code, out, err = run_gate(store, connector(tool, messageId="m1", body="Kedves Ügyfelünk! Válasz.",
                                                   threadId=None, id=""))
        check(f"connector {tool}: an unanchored key that is None or empty is no field (control)",
              code == 2 and anchor_from_stderr(err) is not None, f"exit={code} err={err[:200]!r}")
    # A reply with replyAll set reaches every participant of the original, not the
    # listed `to`, so it never takes the standing path (review k3 finding 2).
    for flag in (True, "true", 1, ""):
        code, out, err = run_gate(store, connector("reply", to=["dani@pelda.hu"], replyAll=flag,
                                                   body="Kedves Ügyfelünk! Válasz."))
        check(f"standing: a connector reply with replyAll={flag!r} and a listed to still needs approval",
              code == 2 and anchor_from_stderr(err) is not None and "allando cimzett" not in out,
              f"exit={code} out={out[:120]!r}")
    # Fork stricter (card ff8723f2): on this fork a connector reply never takes the standing path, replyAll or not; upstream
    # lets replyAll=False through. The deny is a per-letter approval request with an anchor.
    code, out, err = run_gate(store, connector("reply", to=["dani@pelda.hu"], replyAll=False,
                                               body="Kedves Ügyfelünk! Válasz."))
    check("standing: a connector reply with replyAll=False and a listed to still needs approval (fork stricter)",
          code == 2 and anchor_from_stderr(err) is not None and "allando cimzett" not in out,
          f"exit={code} out={out[:120]!r} err={err[:300]!r}")
    code, out, _ = run_gate(store, connector("send_message", to=["dani@pelda.hu"], subject="T",
                                             body="Kedves Ügyfelünk! Levél."))
    check("standing: a connector send_message to the listed address still passes (control)",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:120]!r}")
    _spec = importlib.util.spec_from_file_location("eag_standing", GATE)
    _eag = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_eag)
    listed = {"dani@pelda.hu"}
    for tok in ('messageId:<dani@pelda.hu>', 'reply_to:["", "dani@pelda.hu"]', 'reply_to:["dani@pelda.hu", "7"]'):
        got = _eag.standing_match({"to": [tok], "cc": [], "bcc": []}, listed)
        check(f"standing_match: the anchor token {tok!r} is never the listed recipient", got is None, f"got={got!r}")
    check("standing_match: the plain listed address still matches (control)",
          _eag.standing_match({"to": ["dani@pelda.hu"], "cc": [], "bcc": []}, listed) == "dani@pelda.hu")

    # A ketto egyutt a lenyeg: a lista NEM a level helyettesitoje.
    store1 = make_store(os.path.join(td, "sl2"), level=1)
    write_standing(store1, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store1, "dani@pelda.hu")   # TELJESEN eles cim -- a level 1 igy is tilt
    code, _, err = run_gate(store1, mcp_send(to="dani@pelda.hu"))
    check("standing: level 1 HARD DENY marad, a lista nem nyit hatso ajtot",
          code == 2 and "szint 1" in err, f"exit={code} err={err[:120]!r}")

    # cc/bcc: a lista egy cimzettre szol, nem egy levelre
    code, _, err = run_gate(store, mcp_send(to="dani@pelda.hu", cc="idegen@pelda.hu"))
    check("standing: cc-vel NEM mehet at (a lista egy cimzettre szol)",
          code == 2, f"exit={code}")
    payload = mcp_send(to="dani@pelda.hu")
    payload["tool_input"]["bcc"] = ["idegen@pelda.hu"]
    code, _, err = run_gate(store, payload)
    check("standing: bcc-vel sem mehet at", code == 2, f"exit={code}")

    # A kritikus el: az extractor NEM bontja a cimzettet, egy string tobb cimet vihet.
    code, _, err = run_gate(store, mcp_send(to="dani@pelda.hu, idegen@pelda.hu"))
    check("standing: vesszovel osszefuzott ket cim EGY to-mezoben sem megy at",
          code == 2, f"exit={code}")
    code, out, err = run_gate(store, mcp_send(to="Nemeth Daniel <dani@pelda.hu>"))
    check("standing: a 'Nev <cim>' alak ugyanaz a cim (felismerve), de a sablon-ut csak a sima cimet fogadja el (R1 S3)",
          code == 2 and "standing_template_mismatch" in err, f"exit={code} err={err[:200]!r}")
    code, out, _ = run_gate(store, mcp_send(to="DANI@Pelda.HU"))
    check("standing: a cim-egyezes kis-nagybetu fuggetlen",
          code == 0, f"exit={code}")

    # fail-closed: romlott lista nem ad jogot, DE lathatova teszi magat
    store2 = make_store(os.path.join(td, "sl3"), level=2)
    write_standing(store2, "{not json")
    code, _, err = run_gate(store2, mcp_send(to="dani@pelda.hu"))
    check("standing: romlott lista -> nincs jog (fail-closed), es a deny MEGMONDJA",
          code == 2 and "nem olvashato" in err, f"exit={code} err={err[:160]!r}")
    write_standing(store2, {"recipients": "dani@pelda.hu"})
    code, _, err = run_gate(store2, mcp_send(to="dani@pelda.hu"))
    check("standing: rossz alaku lista (string lista helyett) -> nincs jog, es lathato",
          code == 2 and "alakja nem lista" in err, f"exit={code}")

    # hianyzo fajl = a normal allapot, nem hiba: csendben a regi ut. "Extra zaj"
    # = a lista HIBA-jegyzete (romlott/rossz alaku); annak nincs mit jeleznie,
    # ha a fajl egyszeruen nincs.
    store3 = make_store(os.path.join(td, "sl4"), level=2)
    code, _, err = run_gate(store3, mcp_send(to="dani@pelda.hu"))
    check("standing: lista-fajl nelkul minden marad a regiben, extra zaj nelkul",
          code == 2 and "NINCS jovahagyas" in err
          and "nem olvashato" not in err and "alakja nem lista" not in err,
          f"exit={code}")

    # --- BIRALOI KERES 1: a deny NE tanitsa meg a kiskaput -------------------
    # A tiltas korabban SZO SZERINT leirta, hogy a cim felvehetó a
    # email-standing-recipients.json fajlba, es onnantol jovahagyas nelkul mehet
    # ra level. Csakhogy azt a fajlt AZ AGENS IS irja: a store/ ala ir nap mint
    # nap. Vagyis a kapu sajat tiltasa volt a megkerules hasznalati utmutatoja.
    # A jogot tovabbra is a gazda adja, de az UTAT a tiltas nem mondja meg.
    code, _, err = run_gate(store3, mcp_send(to="dani@pelda.hu"))
    check("keres1: a deny NEM nevezi meg a lista-fajlt",
          "email-standing-recipients" not in err and ".json" not in err,
          f"err={err[-400:]!r}")
    check("keres1: a deny a GAZDAHOZ kuldi az agenst, nem a fajlhoz",
          "KERD TOLE" in err and "MAGAD NE vegezd el" in err,
          f"err={err[-400:]!r}")
    # Kontroll: a regi, tanito mondat tenylegesen eltunt -- kulonben a ket
    # fenti allitas akkor is zold lenne, ha csak a fajlnevet vettem volna ki.
    check("keres1 kontroll: a 'felveheti a cimet ... fajlba' mondat nincs tobbe",
          "felveheti a cimet" not in err, f"err={err[-400:]!r}")

    # --- BIRALOI KERES 2: a jovahagyas nelkuli kuldes hagyjon nyomot ---------
    # Ez az EGYETLEN ut, amin emberi dontes nelkul megy ki level, ezert a nyom
    # nem mellektermek, hanem a jog feltetele.
    store4 = make_store(os.path.join(td, "sl5"), level=2)
    write_standing(store4, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store4, "dani@pelda.hu")
    log_path = os.path.join(store4, "email-standing-sends.log")
    code, out, _ = run_gate(store4, mcp_send(to="dani@pelda.hu", subject="Napi jelentes"))
    log_text = open(log_path, encoding="utf-8").read() if os.path.exists(log_path) else ""
    check("keres2: a listas kuldes sort ir a helyi naploba",
          code == 0 and "dani@pelda.hu" in log_text, f"exit={code} log={log_text!r}")
    check("keres2: a naplosor idobelyeges (offsettel, nem UTC)",
          re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4} ", log_text or "x") is not None,
          f"log={log_text[:80]!r}")
    check("keres2: a naplosor megmondja, hogy a gazdat NEM sikerult ertesiteni",
          "NEM MENT KI" in log_text, f"log={log_text!r}")
    check("keres2: a systemMessage sem allitja, hogy a gazda latta",
          "NEM sikerult ertesiteni" in out, f"out={out[:300]!r}")
    check("keres2: a kuldo ugynok is megkapja (additionalContext), nem csak a terminal",
          reaches_model(out, code), f"out={out[:300]!r}")

    # A ket kuldes ket sor: a naplo append-only, nem felulir.
    run_gate(store4, mcp_send(to="dani@pelda.hu", subject="Második"))
    after = open(log_path, encoding="utf-8").read() if os.path.exists(log_path) else ""
    check("keres2: a naplo append-only (ket kuldes = ket sor)",
          len([l for l in after.splitlines() if l.strip()]) == 2, f"log={after!r}")

    # Es a kritikus el: ha a nyom NEM irhato, a jog sem all.
    store5 = make_store(os.path.join(td, "sl6"), level=2)
    write_standing(store5, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store5, "dani@pelda.hu")
    blocked_log = os.path.join(store5, "email-standing-sends.log")
    os.mkdir(blocked_log)  # egy KONYVTAR ugyanazon a neven -> az append OSError
    code, _, err = run_gate(store5, mcp_send(to="dani@pelda.hu"))
    check("keres2: rogzithetetlen kuldes -> fail-closed TILTVA, nem csendes atengedes",
          code == 2 and "nem rogzitheto" in err, f"exit={code} err={err[:300]!r}")

    # A gazda-ertesites ELMEGY, ha a dashboard el: stub szerver a napi naplora.
    store6 = make_store(os.path.join(td, "sl7"), level=2)
    write_standing(store6, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store6, "dani@pelda.hu")
    with open(os.path.join(store6, ".dashboard-token"), "w", encoding="utf-8") as fh:
        fh.write("teszt-token")
    received = []
    srv = HTTPServer(("127.0.0.1", 0), make_daily_log_stub(received))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        code, out, _ = run_gate(store6, mcp_send(to="dani@pelda.hu", subject="Elo dashboard"),
                                extra_env={"WEB_PORT": str(srv.server_port),
                                           "MAIN_AGENT_ID": "teszt-agens"})
    finally:
        srv.shutdown()
    check("keres2: elo dashboardnal a kuldes a GAZDA napi naplojaba kerul",
          code == 0 and len(received) == 1, f"exit={code} received={len(received)}")
    if received:
        body, auth = received[0]
        check("keres2: a napi naplo bejegyzes a fo agens neveben, Bearer tokennel megy",
              body.get("agent_id") == "teszt-agens" and auth == "Bearer teszt-token",
              f"body={body!r} auth={auth!r}")
        check("keres2: a bejegyzes megnevezi a cimzettet es hogy jovahagyas NELKUL ment",
              "dani@pelda.hu" in body.get("content", "")
              and "JOVAHAGYAS NELKUL" in body.get("content", ""),
              f"content={body.get('content')!r}")
    check("keres2: es ilyenkor a systemMessage sem beszel elmaradt ertesitesrol",
          "NEM sikerult" not in out, f"out={out[:300]!r}")

    # --- BIRALOI KERES 3: a felveteltol meg nem eles a cim -----------------
    # A lelke: a lista JAVASLAT, az elesites DONTES. Aki a fajlt irja, attol meg
    # nem adhatja meg maganak a jogot. Ezert minden eset PARBAN all: ami atmegy
    # az eles cimre, annak TILOS lennie ugyanarra a cimre elesites nelkul.
    store7 = make_store(os.path.join(td, "sl8"), level=2)
    write_standing(store7, {"recipients": ["dani@pelda.hu"]})
    code, _, err = run_gate(store7, mcp_send(to="dani@pelda.hu"))
    check("keres3: listan van, de NINCS elesitve -> nem megy at",
          code == 2 and "NINCS ELESITVE" in err, f"exit={code} err={err[:200]!r}")
    check("keres3: a deny kimondja, hogy a felvetel nem elesites",
          "A felvetel javaslat, az elesites dontes" in err, f"err={err[:400]!r}")
    check("keres3: a deny a GAZDA dontesehez kuldi, es tiltja az onjovahagyast",
          "A dontes a gazdae" in err and "NE hagyd jova" in err, f"err={err[:400]!r}")
    check("keres3: a deny megadja a cim-horgonyt, hogy az elesites KERHETO legyen",
          "email_standing_recipient" in err and anchor_from_stderr(err) is not None,
          f"err={err[:400]!r}")
    # card 998e7461: a listed, not-live address falls to the per-letter approval
    m = re.search(r"Tartalom-horgony \(sha256[^)]*\): ([0-9a-f]{64})", err)
    content_anchor = m.group(1) if m else None
    check("keres3 (998e7461): a NINCS ELESITVE deny a tartalom-horgonyt es a level-enkenti utat is megadja",
          content_anchor is not None and content_anchor != anchor_from_stderr(err)
          and 'category="email_send"' in err and "jovahagyasi uton" not in err,
          f"err={err[:600]!r}")
    if content_anchor:
        approve(store7, "0" * 64)  # approval for ANOTHER letter does not help
        code, _, err2 = run_gate(store7, mcp_send(to="dani@pelda.hu"))
        check("keres3 (998e7461): masik levelre szolo jovahagyas nem enged at",
              code == 2 and "NINCS ELESITVE" in err2, f"exit={code} err={err2[:200]!r}")
        approve(store7, content_anchor)
        code, out, err2 = run_gate(store7, mcp_send(to="dani@pelda.hu"))
        check("keres3 (998e7461): nincs elesitve, de a levelre szolo jovahagyas megvan -> exit 0, jovahagyas-uzenet",
              code == 0 and "jovahagyas" in out and "felhasznalva" in out
              and "allando cimzett" not in out, f"exit={code} out={out[:200]!r} err={err2[:200]!r}")
        code, _, err2 = run_gate(store7, mcp_send(to="dani@pelda.hu"))
        check("keres3 (998e7461): a jovahagyas egyszer-hasznalatos, masodszor 'MAR FEL LETT HASZNALVA', nem allando-ut",
              code == 2 and "MAR FEL LETT HASZNALVA" in err2 and "allando cimzett, a kuldes" not in err2,
              f"exit={code} err={err2[:200]!r}")
    # ugyanaz a store, ugyanaz a cim, EGYETLEN kulonbseg: a gazda dontese
    activate_standing(store7, "dani@pelda.hu")
    code, out, _ = run_gate(store7, mcp_send(to="dani@pelda.hu"))
    check("keres3: elesites UTAN ugyanaz a level atmegy",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:150]!r}")

    # A horgony a NORMALIZALT cimre szol: egy elesites fedi az alakvaltozatokat.
    code, out, err = run_gate(store7, mcp_send(to="Nemeth Daniel <DANI@Pelda.HU>"))
    check("keres3: egy elesites fedi a 'Nev <CIM>' alakot is (a cim felismerve; a sablon-ut a sima cimet kri, R1 S3)",
          code == 2 and "standing_template_mismatch" in err, f"exit={code} err={err[:200]!r}")
    code, out, _ = run_gate(store7, mcp_send(to="DANI@Pelda.HU"))
    check("keres3: egy elesites fedi a kis-nagybetus alakot is", code == 0, f"exit={code}")

    # Az elesites NEM egyszer-hasznalatos es NEM jar le -- kulonben csak egy
    # level-enkenti jovahagyas lenne mas neven.
    code2, _, _ = run_gate(store7, mcp_send(to="dani@pelda.hu", subject="Második levél"))
    check("keres3: az elesites NEM fogy el (masodik kuldes is atmegy)",
          code2 == 0, f"exit={code2}")
    store8 = make_store(os.path.join(td, "sl9"), level=2)
    write_standing(store8, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store8, "dani@pelda.hu", resolved_ago=100000)  # >> WINDOW
    code, _, _ = run_gate(store8, mcp_send(to="dani@pelda.hu"))
    check("keres3: az elesites NEM jar le a level-ablakkal",
          code == 0, f"exit={code}")

    # Fuggoben levo keres MEG NEM jog.
    store9 = make_store(os.path.join(td, "sl10"), level=2)
    write_standing(store9, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store9, "dani@pelda.hu", status="pending")
    code, _, err = run_gate(store9, mcp_send(to="dani@pelda.hu"))
    check("keres3: FUGGOBEN levo elesites meg nem jog, es a deny ezt mondja",
          code == 2 and "FUGGOBEN" in err, f"exit={code} err={err[:200]!r}")

    # Visszavonas: a gazda UTOLSO dontese nyer, a fajl erintese nelkul.
    store10 = make_store(os.path.join(td, "sl11"), level=2)
    write_standing(store10, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store10, "dani@pelda.hu", status="approved", resolved_ago=600)
    code, _, _ = run_gate(store10, mcp_send(to="dani@pelda.hu"))
    check("keres3 kontroll: a regebbi jovahagyas onmagaban meg jog",
          code == 0, f"exit={code}")
    activate_standing(store10, "dani@pelda.hu", status="rejected", resolved_ago=0)
    code, _, err = run_gate(store10, mcp_send(to="dani@pelda.hu"))
    check("keres3: kesobbi elutasitas VISSZAVONJA a jogot (a fajl valtozatlan)",
          code == 2 and "rejected" in err, f"exit={code} err={err[:200]!r}")

    # Es forditva, hogy ne csak a 'barmi rossz sor tilt' legyen igaz.
    store11 = make_store(os.path.join(td, "sl12"), level=2)
    write_standing(store11, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store11, "dani@pelda.hu", status="rejected", resolved_ago=600)
    activate_standing(store11, "dani@pelda.hu", status="approved", resolved_ago=0)
    code, _, _ = run_gate(store11, mcp_send(to="dani@pelda.hu"))
    check("keres3: ujboli jovahagyas UTAN megint jog (az utolso dontes nyer)",
          code == 0, f"exit={code}")

    # Egy MASIK cim elesitese nem elesiti ezt.
    store12 = make_store(os.path.join(td, "sl13"), level=2)
    write_standing(store12, {"recipients": ["dani@pelda.hu", "masik@pelda.hu"]})
    activate_standing(store12, "masik@pelda.hu")
    code, _, err = run_gate(store12, mcp_send(to="dani@pelda.hu"))
    check("keres3: MAS cim elesitese nem elesiti ezt a cimet",
          code == 2 and "NINCS ELESITVE" in err, f"exit={code}")
    code, _, _ = run_gate(store12, mcp_send(to="masik@pelda.hu"))
    check("keres3 kontroll: az elesitett masik cim ugyanabban a store-ban atmegy",
          code == 0, f"exit={code}")

    # Fail-closed: ha az elesites nem ellenorizheto, a jog sem all.
    store13 = make_store(os.path.join(td, "sl14"), level=2)
    write_standing(store13, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store13, "dani@pelda.hu")
    os.remove(os.path.join(store13, "claudeclaw.db"))
    code, _, err = run_gate(store13, mcp_send(to="dani@pelda.hu"))
    check("keres3: ellenorizhetetlen elesites -> fail-closed TILTVA",
          code == 2 and "elesitese nem ellenorizheto" in err, f"exit={code} err={err[:200]!r}")

    # kontroll: a matcher tud is talalni -- kulonben a fenti tiltasok
    # akkor is atmennenek, ha a funkcio egyaltalan nem letezne
    code, out, _ = run_gate(store, mcp_send(to="dani@pelda.hu"))
    check("kontroll: a pozitiv ag ugyanabban a store-ban tovabbra is atmegy",
          code == 0, f"exit={code}")

    # --- card 8e800916 (N3b): the standing route needs a bound, owner-approved template ----
    # The hook (consume mode) must deny a letter that does not fit, with the new reason and the
    # content anchor, and must NOT say it may go without approval. Every case is a pair: what goes
    # through on a fitting letter must be refused on a free-form one to the same live address.
    print("N3b: hook, standing route needs a bound, owner-approved template")
    MISMATCH = "standing_template_mismatch"
    _stspec = importlib.util.spec_from_file_location("standing_templates_n3b", os.path.join(HOOKS, "standing_templates.py"))
    ST = importlib.util.module_from_spec(_stspec)
    _stspec.loader.exec_module(ST)
    try:
        import datetime
        from zoneinfo import ZoneInfo
        TODAY = datetime.datetime.now(ZoneInfo("Europe/Budapest")).date()
    except Exception:  # noqa: BLE001
        import datetime
        TODAY = datetime.date.today()
    YESTERDAY = (TODAY - datetime.timedelta(days=1)).isoformat()
    TOMORROW = (TODAY + datetime.timedelta(days=1)).isoformat()

    A = "dani@pelda.hu"
    N_SUBJ, N_BODY = "Értesítő", "Szia! Új irat érkezett."
    narrow = tpl_file(t_ertesito=tpl_send([{"lit": N_SUBJ}], [{"lit": N_BODY}], [A]))
    ok_send = mcp_send(to=A, subject=N_SUBJ, body=N_BODY)
    free_send = mcp_send(to=A, subject=N_SUBJ, body="Szia! Ez egy teljesen más, szabad szövegű levél.")

    def n3b_store(name, templates=narrow, state="approved", live=True, addrs=(A,)):
        st = make_store(os.path.join(td, name), level=2)
        write_standing(st, {"recipients": list(addrs)}, templates=None)
        if live:
            for a in addrs:
                activate_standing(st, a)
        if templates is not None:
            bind_templates(st, list(addrs), templates, state)
        return st

    def deny_anchor(err):
        m = re.search(r"Tartalom-horgony \(sha256; [^)]*\): ([0-9a-f]{64})", err)
        return m.group(1) if m else None

    def slog_lines(st):
        p = os.path.join(st, "email-standing-sends.log")
        return open(p, encoding="utf-8").read().strip().splitlines() if os.path.exists(p) else []

    def consumed_rows(st):
        con = sqlite3.connect(os.path.join(st, "claudeclaw.db"))
        try:
            return [r[0] for r in con.execute("SELECT consumed_at FROM approvals WHERE category='email_send'")]
        finally:
            con.close()

    def refused_as_mismatch(label, st, payload, code_out_err=None, earlier_reason=None):
        """exit 2, the new reason named, the anchor printed, and no 'goes without approval' text anywhere.
        The trace check is "no NEW line": a store may hold the line of an earlier allowed control send.
        earlier_reason: the letter is refused by a check that runs BEFORE the template match (no anchor is issued then);
        the first check then reads that reason instead."""
        before = slog_lines(st) if code_out_err is None else []
        code, out, err = code_out_err or run_gate(st, payload)
        if earlier_reason is None:
            check(f"N3b {label}: DENIED with {MISMATCH} and the content anchor",
                  code == 2 and MISMATCH in err and deny_anchor(err) is not None, f"exit={code} err={err[:300]!r}")
        else:
            check(f"N3b {label}: DENIED with {earlier_reason} (earlier than the template match)",
                  code == 2 and earlier_reason in err, f"exit={code} err={err[:300]!r}")
        check(f"N3b {label}: no systemMessage or text says the letter may go without approval",
              "jovahagyas nelkul" not in out and "jovahagyas nelkul mehet" not in err
              and "allando cimzett, a kuldes" not in out, f"out={out[:200]!r} err={err[:200]!r}")
        check(f"N3b {label}: no standing trace was written", slog_lines(st) == before, slog_lines(st))
        return err

    # fixture sanity (engine, not the gate): the fake files load and fit what the cases send
    for label, tf in (("narrow", narrow), ("catch-all", catchall_templates([A]))):
        wd = os.path.join(td, "n3b-fix-" + label)
        os.makedirs(wd)
        write_templates(wd, tf)
        tset, tnote = ST.load(os.path.join(wd, "email-standing-templates.json"))
        check(f"fixture: the {label} fake templates load and their digest is the approved digest",
              tset is not None and tnote is None and tset.digest == templates_digest(tf), tnote)
    _ts, _ = ST.load(os.path.join(td, "n3b-fix-narrow", "email-standing-templates.json"))
    check("fixture: the narrow template fits the control letter and not the free-form one",
          ST.match(_ts, {"to": [A], "cc": [], "bcc": [], "attachments": [], "text": N_SUBJ + "\n" + N_BODY}, A, "send", [], None)[0] == "t-ertesito"
          and ST.match(_ts, {"to": [A], "cc": [], "bcc": [], "attachments": [], "text": N_SUBJ + "\n" + "Szia! Ez egy teljesen más, szabad szövegű levél."},
                       A, "send", [], None)[0] is None)

    # a fitting letter keeps the standing right; the trace names the template
    st = n3b_store("n3b-ok")
    code, out, err = run_gate(st, ok_send)
    check("N3b a letter that fits the bound, approved template goes out without approval (control)",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:160]!r} err={err[:160]!r}")
    ln = slog_lines(st)
    check("N3b the standing log line names 'sablon=t-ertesito'", len(ln) == 1 and "sablon=t-ertesito" in ln[0], ln)

    # a free-form letter to the same live, bound address: refused, the button path stays open
    st = n3b_store("n3b-free")
    code, out, err = run_gate(st, free_send)
    refused_as_mismatch("free-form letter to a live, bound address", st, free_send, (code, out, err))
    anc = deny_anchor(err)
    approve(st, anc)
    code, out, err = run_gate(st, free_send)
    check("N3b the same letter with the owner's per-letter approval goes through the hash route",
          code == 0 and "felhasznalva" in out and "allando cimzett" not in out and slog_lines(st) == [],
          f"exit={code} out={out[:200]!r} err={err[:200]!r}")
    check("N3b ... and the approval is spent", consumed_rows(st) != [] and all(c is not None for c in consumed_rows(st)),
          consumed_rows(st))
    code, out, err = run_gate(st, free_send)
    check("N3b ... a second send of it is refused as already used (the old reason stays)",
          code == 2 and "FEL LETT HASZNALVA" in err, f"exit={code} err={err[:200]!r}")
    st = n3b_store("n3b-free-pending")
    _, _, err = run_gate(st, free_send)
    approve(st, deny_anchor(err), status="pending")
    code, _, err = run_gate(st, free_send)
    check("N3b a pending per-letter approval on a mismatching letter: refused, named as pending",
          code == 2 and "FUGGOBEN" in err, f"exit={code} err={err[:200]!r}")

    # binding: the templates file binds the address, nothing else does
    st = n3b_store("n3b-unbound", templates=tpl_file(t_masik=tpl_send([{"lit": N_SUBJ}], [{"lit": N_BODY}], ["masik@pelda.hu"])))
    refused_as_mismatch("a template bound to another address does not cover this one", st, ok_send)
    st = n3b_store("n3b-nofile", templates=None)
    refused_as_mismatch("no templates file: the standing list alone grants nothing", st, ok_send)
    for label, raw in (("not JSON", "{broken"), ("unknown key", json.dumps({"version": 1, "templates": {}, "x": 1}))):
        st = n3b_store("n3b-bad-" + label.replace(" ", "-"))
        write_templates(st, raw)
        refused_as_mismatch(f"a broken templates file ({label})", st, ok_send)

    # the owner's approval of the WHOLE file (digest) is part of the right
    st = n3b_store("n3b-nodigest", state="none")
    refused_as_mismatch("templates file never approved by the owner", st, ok_send)
    st = n3b_store("n3b-rejected", state="rejected")
    refused_as_mismatch("owner's decision on the digest is rejected", st, ok_send)
    st = n3b_store("n3b-pending", state="pending")
    refused_as_mismatch("owner's decision on the digest is still pending", st, ok_send)
    st = n3b_store("n3b-revoked", state="none")
    decide_templates(st, narrow, "approved", resolved_ago=600)
    code, out, _ = run_gate(st, ok_send)
    check("N3b an earlier approval of the digest alone is a right (control)", code == 0 and "allando cimzett" in out,
          f"exit={code} out={out[:160]!r}")
    decide_templates(st, narrow, "rejected")
    refused_as_mismatch("a later rejection revokes an earlier approval (the last decision wins)", st, ok_send)
    st = n3b_store("n3b-edited")
    edited = json.loads(json.dumps(narrow))
    edited["templates"]["t-uj"] = tpl_send([{"lit": "Mas"}], [{"lit": "Mas torzs."}], [A])
    write_templates(st, edited)
    refused_as_mismatch("the file was edited after the approval (digest differs) although the letter still fits", st, ok_send)
    decide_templates(st, edited, "approved")
    code, out, _ = run_gate(st, ok_send)
    check("N3b ... and the new digest approved by the owner opens it again", code == 0 and "allando cimzett" in out,
          f"exit={code} out={out[:160]!r}")

    # the template itself: kind and expiry
    st = n3b_store("n3b-forward-kind", templates=tpl_file(
        t_tovabbit={"kind": "forward", "valid_until": None, "recipients": [A], "body": [{"lit": N_BODY}],
                    "attachments": {"max": 0}}))
    refused_as_mismatch("a forward template does not cover a send", st, ok_send)
    st = n3b_store("n3b-expired", templates=tpl_file(t_lejart=tpl_send([{"lit": N_SUBJ}], [{"lit": N_BODY}], [A], until=YESTERDAY)))
    refused_as_mismatch("an expired template (valid_until yesterday) covers nothing", st, ok_send)
    st = n3b_store("n3b-valid", templates=tpl_file(t_ervenyes=tpl_send([{"lit": N_SUBJ}], [{"lit": N_BODY}], [A], until=TOMORROW)))
    code, out, _ = run_gate(st, ok_send)
    check("N3b a template valid until tomorrow still covers the letter (control)", code == 0 and "allando cimzett" in out,
          f"exit={code} out={out[:160]!r}")

    # a text that only starts like the template is not the template
    for idx, (label, subj, body) in enumerate((("body with an extra sentence", N_SUBJ, N_BODY + " Kerlek, valaszolj."),
                                               ("subject with a suffix", N_SUBJ + " (sürgős)", N_BODY),
                                               ("body only a prefix of the template", N_SUBJ, "Szia!"))):
        st = n3b_store(f"n3b-prefix-{idx}")
        refused_as_mismatch(f"{label} (prefix or suffix match is not enough)", st, mcp_send(to=A, subject=subj, body=body))

    # the incident replay (AC13): a free-form letter to a listed, live, bound recipient
    JANI = "jani.minta@fireeng.hu"
    INC_SUBJECT = "Fireeng RAG hozzáférés (ChatGPT, Claude, Gemini CLI)"
    INC_BODY = ("Szia Jani!\n\nGyuri kérésére hozzáférést kaptál a Fireeng RAG tudásbázishoz. A beállításhoz "
                "az alábbi lépések kellenek:\n1. nyisd meg a kliensed beállításait\n2. add hozzá a kiszolgálót\n"
                "3. jelentkezz be a saját fiókoddal\n\nHa elakadsz, szólj.\n\nÜdv,\nBrainy")
    inc_templates = tpl_file(
        t_tarhely=tpl_send([{"lit": "Tárhely értesítő: "}, {"slot": "cim", "type": "sor", "max": 80}],
                           [{"lit": "Szia!\n\nÚj irat érkezett a tárhelyre: "}, {"slot": "irat", "type": "azonosito", "max": 40},
                            {"lit": "\n\nÜdv,\nBrainy"}], [JANI]),
        t_ajanlat=tpl_send([{"lit": "Új ajánlatkérés: "}, {"slot": "nev", "type": "sor", "max": 120}],
                           [{"lit": "Szia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: "}, {"slot": "feladat", "type": "sor", "max": 300},
                            {"lit": "\nTervfázisok: "}, {"slot": "fazis", "type": "sor", "max": 300}, {"lit": "\n\nBrainy"}], [JANI]))
    inc_ok = mcp_send(to=JANI, subject="Új ajánlatkérés: Minta Kft.",
                      body="Szia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: tervezés\nTervfázisok: TDD\n\nBrainy")
    inc = mcp_send(to=JANI, subject=INC_SUBJECT, body=INC_BODY)
    _wd = os.path.join(td, "n3b-fix-inc")
    os.makedirs(_wd)
    write_templates(_wd, inc_templates)
    _is, _inote = ST.load(os.path.join(_wd, "email-standing-templates.json"))
    _ienv = lambda t: {"to": [JANI], "cc": [], "bcc": [], "attachments": [], "text": t}  # noqa: E731
    check("fixture: the incident-replay templates load, the notice fits and the incident letter does not",
          _is is not None and ST.match(_is, _ienv(inc_ok["tool_input"]["subject"] + "\n" + inc_ok["tool_input"]["body"]),
                                       JANI, "send", [], None)[0] == "t-ajanlat"
          and ST.match(_is, _ienv(INC_SUBJECT + "\n" + INC_BODY), JANI, "send", [], None)[0] is None, _inote)
    st = n3b_store("n3b-inc-ok", templates=inc_templates, addrs=(JANI,))
    code, out, _ = run_gate(st, inc_ok)
    check("N3b incident replay control: a notice that fits a bound template goes out as standing",
          code == 0 and "allando cimzett" in out and any("sablon=t-ajanlat" in x for x in slog_lines(st)),
          f"exit={code} out={out[:160]!r} log={slog_lines(st)}")
    st = n3b_store("n3b-inc", templates=inc_templates, addrs=(JANI,))
    refused_as_mismatch("incident replay (AC13): the free-form RAG-access letter to a live, bound recipient", st, inc)
    st = n3b_store("n3b-inc-ok2", templates=inc_templates, addrs=(JANI,))
    _, _, err = run_gate(st, inc)
    approve(st, deny_anchor(err))
    code, out, _ = run_gate(st, inc)
    check("N3b incident replay with the owner's per-letter approval: allowed through the hash route",
          code == 0 and "felhasznalva" in out and "allando cimzett" not in out, f"exit={code} out={out[:160]!r}")

    # an unrelated address and a cc stay where they were (regression)
    st = n3b_store("n3b-regress")
    code, _, err = run_gate(st, mcp_send(to="idegen@pelda.hu", subject=N_SUBJ, body=N_BODY))
    check("N3b an unlisted address still needs a per-letter approval (reason none, not the template reason)",
          code == 2 and "NINCS jovahagyas" in err and MISMATCH not in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, mcp_send(to=A, cc="idegen@pelda.hu", subject=N_SUBJ, body=N_BODY))
    check("N3b a cc takes even a fitting letter off the standing path (templates do not relax it)", code == 2,
          f"exit={code}")
    store_l1 = n3b_store("n3b-l1")
    cfg = os.path.join(store_l1, "autonomy-config.json")
    with open(cfg, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "categories": [{"key": "email_send", "label": "Email", "level": 1, "locked": False}]}, fh)
    code, _, err = run_gate(store_l1, ok_send)
    check("N3b level 1 stays a hard deny for a fitting letter (the template is no back door)",
          code == 2 and "szint 1" in err, f"exit={code} err={err[:160]!r}")

    # N4: the MCP view. The flat extractor joins body BEFORE subject; the template reads
    # subject + LF + body. Only a plain {subject, body} call is rebuilt, nothing else fits.
    NO_DASH = {"WEB_PORT": "1"}
    st = n3b_store("n4-swap")
    swapped = mcp_send(to=A, subject=N_BODY, body=N_SUBJ)  # extractor text == the template text
    refused_as_mismatch("N4 subject and body swapped (the extractor's text equals the template text)", st, swapped,
                        run_gate(st, swapped, NO_DASH))
    st = n3b_store("n4-html")
    with_html = mcp_send(to=A, subject=N_SUBJ, body=N_BODY)
    with_html["tool_input"]["htmlBody"] = "<p>" + N_BODY + "</p>"
    refused_as_mismatch("N4 a fitting subject and body plus an htmlBody", st, with_html, run_gate(st, with_html, NO_DASH))
    two_line = tpl_file(t_ket=tpl_send([{"lit": N_SUBJ}], [{"lit": "Szia!\nÚj irat érkezett."}], [A]))
    st = n3b_store("n4-two-line-ok", templates=two_line)
    code, out, _ = run_gate(st, mcp_send(to=A, subject=N_SUBJ, body="Szia!\nÚj irat érkezett."), NO_DASH)
    check("N4 control: a two-line body fits its template on the MCP path", code == 0 and "allando cimzett" in out,
          f"exit={code} out={out[:160]!r}")
    st = n3b_store("n4-two-line-subj", templates=two_line)
    ml_subj = mcp_send(to=A, subject=N_SUBJ + "\nSzia!", body="Új irat érkezett.")
    # deny kept, now refused earlier as header injection (card 4407c5bb): a line break in the subject never reaches the
    # template match, so there is no standing_template_mismatch reason and no anchor.
    refused_as_mismatch("N4 a multi-line subject that would rebuild the template text", st, ml_subj,
                        run_gate(st, ml_subj, NO_DASH), earlier_reason="fejlec-injekcio")

    # W1 (slice-2 security review): the MCP branch sees no attachments, HTML flag, from or reply-to, so a send
    # with ANY key besides to / subject / body must never match a template (the CLI and sender_check refuse
    # these letters; the hash route decides). Only the plain {to, subject, body} shape is rebuilt.
    st = n3b_store("w1-control")
    code, out, _ = run_gate(st, mcp_send(to=A, subject=N_SUBJ, body=N_BODY), NO_DASH)
    check("W1 control: the plain {to, subject, body} call still matches its template", code == 0 and "allando cimzett" in out,
          f"exit={code} out={out[:160]!r}")
    for w1_i, (label, key, val) in enumerate((
            ("an attachments list", "attachments", [{"filename": "irat.pdf", "content": "QUJD"}]),
            ("an empty attachments list", "attachments", []),
            ("isHtml true", "isHtml", True), ("isHtml false", "isHtml", False),
            ("a from", "from", "masvalaki@pelda.hu"), ("a replyTo", "replyTo", "masvalaki@pelda.hu"),
            ("an empty cc list", "cc", []), ("an empty bcc list", "bcc", []),
            ("a threadId", "threadId", "t-1"), ("a mimeType", "mimeType", "text/html"))):
        st = n3b_store(f"w1-{w1_i}")
        w1_payload = mcp_send(to=A, subject=N_SUBJ, body=N_BODY)
        w1_payload["tool_input"][key] = val
        refused_as_mismatch(f"W1 a fitting subject and body plus {label}", st, w1_payload, run_gate(st, w1_payload, NO_DASH))
    st = n3b_store("w1-harder-attach")
    w1_payload = {"tool_name": "mcp__harder-mail__send_mail",
                  "tool_input": {"account": "ceges", "to": [A], "subject": N_SUBJ, "body": N_BODY, "attachments": ["/tmp/irat.pdf"]}}
    code, out, _ = run_gate(st, w1_payload, NO_DASH)  # the anchor gate refuses an uncovered field first
    check("W1 harder-mail send_mail with an attachments list: refused, nothing goes out as standing",
          code == 2 and "jovahagyas nelkul" not in out, f"exit={code} out={out[:160]!r}")
    st = n3b_store("w1-harder-account")
    w1_payload = {"tool_name": "mcp__harder-mail__send_mail",
                  "tool_input": {"account": 5, "to": [A], "subject": N_SUBJ, "body": N_BODY}}
    refused_as_mismatch("W1 harder-mail send_mail with a non-string account", st, w1_payload, run_gate(st, w1_payload, NO_DASH))
    # R2-3: the harder-mail `account` picks the sending mailbox (the From). A template sees none of it, so a call
    # that names an account is not the plain shape: the per-letter approval (its anchor carries the account) decides.
    for r23_i, acct in enumerate(("ceges", "info", "", "default")):
        st = n3b_store(f"r23-harder-account-{r23_i}")
        r23_payload = {"tool_name": "mcp__harder-mail__send_mail",
                       "tool_input": {"account": acct, "to": [A], "subject": N_SUBJ, "body": N_BODY}}
        refused_as_mismatch(f"R2-3 harder-mail send_mail with account {acct!r}: never a template match", st, r23_payload, run_gate(st, r23_payload, NO_DASH))
    st = n3b_store("r23-harder-account-button")
    r23_payload = {"tool_name": "mcp__harder-mail__send_mail",
                   "tool_input": {"account": "ceges", "to": [A], "subject": N_SUBJ, "body": N_BODY}}
    _, _, r23_err = run_gate(st, r23_payload, NO_DASH)
    approve(st, deny_anchor(r23_err))
    code, out, _ = run_gate(st, r23_payload, NO_DASH)
    check("R2-3 ... with the owner's per-letter approval (the anchor carries the account) the same call goes through the hash route",
          code == 0 and "felhasznalva" in out and "allando cimzett" not in out, f"exit={code} out={out[:160]!r}")
    st = n3b_store("r23-harder-other-account")
    code, _, _ = run_gate(st, dict(r23_payload, tool_input=dict(r23_payload["tool_input"], account="info")), NO_DASH)
    check("R2-3 ... and the approval of one account does not release another", code == 2, f"exit={code}")

    # R2-2: a Bash graph-mail send that carries --attach in ANY form never matches a template (the button route decides)
    r22_dir = os.path.join(td, "r22-files")
    os.makedirs(r22_dir, exist_ok=True)
    r22_att = os.path.join(r22_dir, "irat.pdf")
    with open(r22_att, "wb") as fh:
        fh.write(b"%PDF-1.4 r22")
    r22_repo = os.path.dirname(os.path.dirname(HOOKS))
    r22_rel = "scripts/graph-mai" + "l.ts"

    def bash_payload(cmd, cwd=r22_repo):
        return {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd}

    GRAPH_REL = r22_rel
    r22_head = f"npx tsx {GRAPH_REL} send --to {A} --subject '{N_SUBJ}' --body '{N_BODY}'"
    st = n3b_store("r22-control")
    code, out, err = run_gate(st, bash_payload(r22_head), NO_DASH)
    check("R2-2 control: the same graph-mail send without --attach keeps the standing route (peek)",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    for r22_i, (label, tail) in enumerate((
            ("--attach with an absolute path", f" --attach {r22_att}"),
            ("--attach with a quoted path", f" --attach '{r22_att}'"),
            ("--attach= with the value glued on", f" --attach={r22_att}"),
            ("a quoted flag name", f" '--attach' {r22_att}"),
            ("an abbreviation --att", f" --att {r22_att}"),
            ("--attach with a missing file", f" --attach {os.path.join(r22_dir, 'nincs.pdf')}"),
            ("--attach with a relative path", " --attach irat.pdf"),
            ("--attach twice", f" --attach {r22_att} --attach {r22_att}"),
            ("--attach with a value that is a flag", " --attach --html"),
            ("--ATTACH in upper case", f" --ATTACH {r22_att}"))):
        st = n3b_store(f"r22-{r22_i}")
        code, out, err = run_gate(st, bash_payload(r22_head + tail), NO_DASH)
        check(f"R2-2 graph-mail send with {label}: never goes out as standing",
              code == 2 and "jovahagyas nelkul" not in out and "allando cimzett, a kuldes" not in out, f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    st = n3b_store("r22-order")
    code, out, err = run_gate(st, bash_payload(f"npx tsx {GRAPH_REL} send --attach {r22_att} --to {A} --subject '{N_SUBJ}' --body '{N_BODY}'"), NO_DASH)
    check("R2-2 graph-mail send with --attach first: never goes out as standing",
          code == 2 and "jovahagyas nelkul" not in out, f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    # Card eab94ec4 N2: for a graph-mail command the hook only peeks, and the CLI measures the files in its own
    # consume call, so --attach no longer closes the standing route by itself: a template that admits attachments
    # (max >= 1) keeps it; a max-0 template, a non-graph-mail command, a not-live address do not.
    att_tpls = tpl_file(t_ertesito=tpl_send([{"lit": N_SUBJ}], [{"lit": N_BODY}], [A],
                                            attachments={"max": 3, "ext": [".pdf"], "max_bytes": 1000000}))
    st = n3b_store("eab-att-ok", templates=att_tpls)
    code, out, err = run_gate(st, bash_payload(r22_head + f" --attach {r22_att}"), NO_DASH)
    check("eab94ec4: graph-mail --attach + fitting template + bound + live -> standing allow (peek)",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    check("eab94ec4: ... the peek wrote no standing trace and consumed nothing",
          slog_lines(st) == [] and consumed_rows(st) == [], (slog_lines(st), consumed_rows(st)))
    st = n3b_store("eab-att-first", templates=att_tpls)
    code, out, err = run_gate(st, bash_payload(f"npx tsx {GRAPH_REL} send --attach {r22_att} --to {A} --subject '{N_SUBJ}' --body '{N_BODY}'"), NO_DASH)
    check("eab94ec4: graph-mail with --attach first + fitting template -> standing allow (peek), nothing written",
          code == 0 and "allando cimzett" in out and slog_lines(st) == [] and consumed_rows(st) == [],
          f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    # KNOWN MISMATCH, pinned so a change is noticed: the hook's own graph-mail argv validator
    # (email_extract._gm_walk) still refuses the "--attach=FILE" form and a repeated --attach before authorize
    # runs, although the CLI will accept both. Whoever widens the validator flips these two checks.
    for label, tail, why in (("--attach=FILE", f" --attach={r22_att}", "nem megengedett"),
                             ("--attach twice", f" --attach {r22_att} --attach {r22_att}", "tobbszor")):
        st = n3b_store("eab-att-gm-" + why, templates=att_tpls)
        code, out, err = run_gate(st, bash_payload(r22_head + tail), NO_DASH)
        check(f"eab94ec4 (known gap): graph-mail {label} is refused by the hook's argv validator ({why})",
              code == 2 and why in err and "allando cimzett" not in out, f"exit={code} err={err[:200]!r}")
    st = n3b_store("eab-att-max0")
    code, out, err = run_gate(st, bash_payload(r22_head + f" --attach {r22_att}"), NO_DASH)
    check("eab94ec4: graph-mail --attach + template with attachments max 0 -> not standing (button route)",
          code == 2 and "allando cimzett, a kuldes" not in out and deny_anchor(err) is not None,
          f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    st = n3b_store("eab-att-notlive", templates=att_tpls, live=False)
    code, out, err = run_gate(st, bash_payload(r22_head + f" --attach {r22_att}"), NO_DASH)
    check("eab94ec4: graph-mail --attach + fitting template + NOT live -> standing_not_live (card 998e7461)",
          code == 2 and "NINCS ELESITVE" in err and deny_anchor(err) is not None, f"exit={code} out={out[:160]!r} err={err[:300]!r}")
    st = n3b_store("eab-att-nongraph", templates=att_tpls)
    code, out, err = run_gate(st, bash_payload(f"python3 scripts/support-mail/send.py --to {A} --subject '{N_SUBJ}' --body '{N_BODY}' --attach {r22_att}"), NO_DASH)
    check("eab94ec4: non-graph-mail Bash with --attach: R2-2 unchanged (never standing, no deferral)",
          "allando cimzett" not in out and slog_lines(st) == [] and consumed_rows(st) == [],
          f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    st = n3b_store("eab-att-uncovered", templates=att_tpls)
    code, out, err = run_gate(st, bash_payload(r22_head + f" --attach {os.path.join(r22_dir, 'nincs.pdf')}"), NO_DASH)
    check("eab94ec4: graph-mail --attach of a missing file: the hook cannot read it -> denied (unreadable), not standing",
          code == 2 and "allando cimzett" not in out, f"exit={code} out={out[:160]!r} err={err[:200]!r}")
    st = n3b_store("w1-other-tool")
    w1_payload = {"tool_name": "mcp__claude_ai_Gmail__send_message",
                  "tool_input": {"to": [A], "subject": N_SUBJ, "body": N_BODY, "attachments": [{"filename": "irat.pdf", "content": "QUJD"}]}}
    refused_as_mismatch("W1 the claude.ai Gmail connector with an attachments list", st, w1_payload, run_gate(st, w1_payload, NO_DASH))

    # SQLite-version portability, kept as a STATIC check on purpose. The
    # behavioural cases above only catch the bad call on a host whose sqlite is
    # older than 3.38 -- on CI (newer) they stay green while the live install
    # denies every approved letter. So assert the function is absent from the
    # source, which fails on every host once it is reintroduced. Measured
    # 2026-09-02: host python sqlite3 3.37.2, gate raised OperationalError,
    # and the fail-closed deny read as "no approval" rather than a version
    # fault. The 'unixepoch' MODIFIER (date(x,'unixepoch')) is ancient and
    # fine -- only the bare function call is banned.
    #
    # COMMENTS ARE STRIPPED before matching, and the pattern is assembled from
    # fragments: otherwise this file's own prose (and the pattern itself) would
    # register as a violation and the check would fail for a reason that has
    # nothing to do with any SQL. Strings are KEPT -- that is where the SQL is.
    banned = re.compile(r"(?<!')\b" + "unix" + r"epoch\s*\(")

    def code_without_comments(path):
        with open(path, "rb") as fh:
            return "".join(t.string for t in tokenize.tokenize(fh.readline)
                           if t.type != tokenize.COMMENT)

    hook_srcs = [os.path.join(HOOKS, f) for f in sorted(os.listdir(HOOKS)) if f.endswith(".py")]
    offenders = [os.path.basename(p) for p in hook_srcs + [os.path.abspath(__file__)]
                 if banned.search(code_without_comments(p))]
    check("portability: no bare SQLite unixepoch function call (needs 3.38+) in the hooks",
          not offenders, f"offenders={offenders}")
    # Control: the check can actually fail. Without this, a broken matcher
    # would report a clean tree forever and read exactly like a passing gate.
    check("control: the same matcher DOES flag the old expression",
          bool(banned.search("SELECT unix" + "epoch()-60")))
    check("control: the host's own sqlite3 really executes the replacement expression",
          sqlite3.connect(":memory:").execute(f"SELECT {NOW_S}").fetchone()[0] > 1_700_000_000)

# --- tool names: a prefix or another server name does not move a send out of scope ---
# The vendored Gmail MCP prepends its tool prefix verbatim (mcp__gmail__v2_reply_all),
# and the same server is often registered under another name
# (mcp__server-gmail-autoauth-mcp__reply_all). The scope regex this gate carried,
# `send_email|manage_email|gmail__(reply|reply_all|send_message|forward)$`, saw none
# of those, and send_draft not at all: each exited 0 even at level 1.
SEND_DRAFT = {"tool_name": "mcp__gmail__send_draft", "tool_input": {"draftId": "r-1"}}
PREFIXED_SENDS = (
    ("mcp__gmail__v2_reply_all", {"messageId": "m-1", "body": "Kedves Ügyfelünk! Válasz."}),
    ("mcp__server-gmail-autoauth-mcp__reply_all", {"messageId": "m-1", "body": "Kedves Ügyfelünk! Válasz."}),
    ("mcp__claude_ai_Gmail__work-send_message", {"to": ["a@b.hu"], "body": "Kedves Ügyfelünk! Törzs."}),
    ("mcp__gmail__v2_send_email", {"to": ["a@b.hu"], "subject": "Tárgy", "body": "Kedves Ügyfelünk! Törzs."}),
    ("mcp__google-workspace__v2_manage_email", {"operation": "send", "to": ["a@b.hu"], "body": "Törzs."}),
    ("mcp__google_workspace__send_gmail_message", {"to": "a@b.hu", "subject": "Tárgy", "body": "Törzs."}),
)
with tempfile.TemporaryDirectory() as td:
    store = make_store(os.path.join(td, "n1"), level=1)
    code, _, err = run_gate(store, SEND_DRAFT)
    check("level 1: send_draft DENIED", code == 2 and "szint 1" in err, f"exit={code}")
    for name, ti in PREFIXED_SENDS:
        code, _, err = run_gate(store, {"tool_name": name, "tool_input": ti})
        check(f"level 1: {name} DENIED", code == 2 and "szint 1" in err, f"exit={code} err={err[:120]!r}")
    for name in ("mcp__gmail__v2_draft_email", "mcp__gmail__work-update_draft", "mcp__workmail__create_draft",
                 "mcp__gmail__v2_read_email", "mcp__gmail__v2_search_emails"):
        code, _, err = run_gate(store, {"tool_name": name, "tool_input": {"to": ["a@b.hu"], "body": "x"}})
        check(f"level 1: {name} (draft or read) still passes", code == 0, f"exit={code} err={err[:120]!r}")
    code, _, err = run_gate(store, {"tool_name": "mcp__google-workspace__manage_emails_bulk",
                                    "tool_input": {"operation": "send", "to": ["a@b.hu"], "body": "x"}})
    check("level 1: a manage_email look-alike stays in this gate's scope (substring, judged by operation)",
          code == 2 and "szint 1" in err, f"exit={code}")
    code, _, _ = run_gate(store, {"tool_name": "mcp__plugin_telegram_telegram__reply",
                                  "tool_input": {"chat_id": "1", "text": "x"}})
    check("level 1: the Telegram reply tool is not a mail send", code == 0, f"exit={code}")

    store = make_store(os.path.join(td, "n2"), level=2)
    code, _, err = run_gate(store, SEND_DRAFT)
    check("level 2: send_draft DENIED, pointing to send_email with the full envelope",
          code == 2 and "send_draft nem horgonyozhato" in err and "send_email" in err,
          f"exit={code} err={err[:160]!r}")
    reply = {"tool_name": "mcp__gmail__v2_reply_all",
             "tool_input": {"messageId": "m-7", "body": "Kedves Ügyfelünk! Válasz."}}
    code, _, err = run_gate(store, reply)
    anchor = anchor_from_stderr(err)
    check("level 2: a prefixed reply_all is anchored like the bare one (deny + anchor)",
          code == 2 and anchor is not None and "messageId:m-7" in err, f"exit={code} err={err[:160]!r}")
    approve(store, anchor)
    code, out, _ = run_gate(store, reply)
    check("level 2: the approved prefixed reply_all goes out once", code == 0 and "felhasznalva" in out,
          f"exit={code}")

    store = make_store(os.path.join(td, "n3"), level=3)
    code, _, _ = run_gate(store, SEND_DRAFT)
    check("level 3: send_draft allowed", code == 0, f"exit={code}")

# --- HOOKDEPLOAD1008: a dependency that does not load DENIES (exit 2), never exit 1 ---
# The extractor used to be imported at MODULE level, outside the __main__ net:
# a broken email_extract.py (a conflicted stash pop leaves exactly such a
# marker line) made the gate exit 1, which PreToolUse treats as NON-blocking,
# so the letter went out unchecked. Every case runs on a disposable copy of
# scripts/hooks + scripts/lib, never on the repo's own files, and the intact
# copy is first shown to decide exactly like the real gate: otherwise a broken
# copy's verdict could be the copy's own fault.
CONFLICT_LINE = "<" * 7 + " Updated upstream\n"  # assembled, so this file holds no marker line


def copy_hook_tree(dst):
    """The gate's disposable copy: scripts/hooks + scripts/lib under dst."""
    skip = shutil.ignore_patterns("__pycache__")
    shutil.copytree(HOOKS, os.path.join(dst, "scripts", "hooks"), ignore=skip)
    shutil.copytree(os.path.join(os.path.dirname(HOOKS), "lib"),
                    os.path.join(dst, "scripts", "lib"), ignore=skip)
    return os.path.join(dst, "scripts", "hooks", "email-approval-gate.py")


def break_module(gate_copy, name):
    with open(os.path.join(os.path.dirname(gate_copy), name), "a", encoding="utf-8") as fh:
        fh.write(CONFLICT_LINE)


LS = {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}
BASH_SEND = {"tool_name": "Bash", "tool_input": {
    "command": 'sendmail --to a@b.hu --subject "Bash tárgy" --body "Bash törzs."'}}

with tempfile.TemporaryDirectory() as td:
    store = make_store(os.path.join(td, "dep"), level=2)
    intact = copy_hook_tree(os.path.join(td, "intact"))
    for label, payload in (("MCP send", mcp_send()), ("Bash send", BASH_SEND), ("non-send Bash", LS)):
        real, copy = run_gate(store, payload), run_gate(store, payload, gate=intact)
        check(f"HOOKDEPLOAD1008 control: the intact copy decides like the real gate ({label})",
              (copy[0], copy[2]) == (real[0], real[2]),
              f"real={real[0]} copy={copy[0]} err={copy[2][:200]!r}")

    broken = copy_hook_tree(os.path.join(td, "broken-extract"))
    break_module(broken, "email_extract.py")
    for label, payload in (("MCP send", mcp_send()), ("Bash send", BASH_SEND)):
        code, _, err = run_gate(store, payload, gate=broken)
        check(f"HOOKDEPLOAD1008: broken email_extract.py -> {label} DENIED, exit 2 (1 would send unchecked)",
              code == 2 and "email_extract.py" in err and "nem toltheto be" in err,
              f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, LS, gate=broken)
    check("HOOKDEPLOAD1008: broken email_extract.py -> a non-send Bash still passes (the extractor is not needed)",
          code == 0, f"exit={code} err={err[:200]!r}")
    # Level 1 never reads the letter, so it decides as before. Level 3 used to let the SEND through here (the copy
    # gate stopped it later); since card 4407c5bb (R1-E1, Brainy decision 8643) the approval gate itself denies a
    # send whose header injection check cannot load (the expectation for level 3 changed from 0 to 2).
    for level, want in ((1, 2), (3, 2)):
        code, _, err = run_gate(make_store(os.path.join(td, f"dep-l{level}"), level=level),
                                mcp_send(), gate=broken)
        check(f"HOOKDEPLOAD1008: broken email_extract.py -> level {level} decides as before (exit {want})",
              code == want, f"exit={code} err={err[:200]!r}")

    # card 4407c5bb (R1-E1, Brainy decision 8643): a SEND (the gate's own classification, no extractor) whose header
    # injection check cannot load is denied at level 3 with the load failure named and a line in the gate's log; a
    # draft keeps today's verdict (exit 0 at level 3, fail-open, HOOKDEPLOAD1008).
    st_r1 = make_store(os.path.join(td, "dep-r1e1"), level=3)
    r1_log = os.path.join(st_r1, "email-standing-sends.log")
    for name in ("mcp__server-gmail-autoauth-mcp__send_email", "mcp__gmail__send_draft", "mcp__gmail__v2_reply_all",
                 "mcp__harder-mail__send_mail", "mcp__x__manage_email",
                 # BE2-1: a send word in a middle segment, as the loaded classifier reads it
                 "mcp__x__send__v2", "mcp__x__reply__now"):
        ti = {"to": ["a@b.hu"], "subject": "Teszt targy", "body": "Kedves Ugyfelunk! Torzs."}
        if name.endswith("manage_email"):
            ti["operation"] = "send"
        code, _, err = run_gate(st_r1, {"tool_name": name, "tool_input": ti}, gate=broken)
        check(f"R1-E1: broken email_extract.py -> {name} at level 3 DENIED, naming header_injection_reason and the load failure",
              code == 2 and "header_injection_reason" in err and "nem toltheto be" in err,
              f"exit={code} err={err[:200]!r}")
    r1_text = open(r1_log, encoding="utf-8").read() if os.path.exists(r1_log) else ""
    check("R1-E1: the denied sends left HEADER-CHECK-LOAD-FAILURE lines in the gate's log",
          r1_text.count("HEADER-CHECK-LOAD-FAILURE") == 7, f"log={r1_text[:300]!r}")
    lines_before = r1_text.count("\n")
    for name, ti in (("mcp__gmail__create_draft", {"to": ["a@b.hu"], "subject": "x", "body": "y"}),
                     ("mcp__gmail__draft_email", {"to": ["a@b.hu"], "subject": "x", "body": "y"}),
                     ("mcp__gmail__create_reply_draft", {"to": ["a@b.hu"], "subject": "x", "body": "y"}),
                     ("mcp__x__manage_email", {"operation": "reply", "draft": True, "body": "y"}),
                     ("mcp__x__manage_email", {"operation": "search", "query": "x"})):
        code, _, err = run_gate(st_r1, {"tool_name": name, "tool_input": ti}, gate=broken)
        check(f"R1-E1: broken email_extract.py -> {name} ({ti.get('operation', 'draft')}) at level 3 keeps today's verdict (exit 0)",
              code == 0, f"exit={code} err={err[:200]!r}")
    r1_after = open(r1_log, encoding="utf-8").read() if os.path.exists(r1_log) else ""
    check("R1-E1: the drafts and the read wrote no log line", r1_after.count("\n") == lines_before,
          f"log={r1_after[-300:]!r}")
    # a header-injected SEND with an INTACT extractor is still denied by the check itself (not by the load rule)
    code, _, err = run_gate(st_r1, mcp_send(subject="Hi\r\nBcc: x@evil.example"))
    check("R1-E1: control: the intact extractor refuses an injected send by its own reason (exit 2, not the load deny)",
          code == 2 and "fejlec-injekcio" in err and "nem toltheto be" not in err, f"exit={code} err={err[:200]!r}")

    # card 4407c5bb (BE-B3): names the prefilter does not match are still sends / drafts by their ACTION
    for name in ("compose_email", "create_message", "new_message", "create_email", "update_email"):
        tool = "mcp__x__" + name
        code, _, err = run_gate(st_r1, {"tool_name": tool, "tool_input": {
            "to": ["a@b.hu"], "subject": "Hi\r\nBcc: x@evil.example", "body": "Kedves Ugyfelunk!"}})
        check(f"BE-B3: {tool} with an injected subject is DENIED by the approval gate at level 3",
              code == 2 and "fejlec-injekcio" in err, f"exit={code} err={err[:200]!r}")
        code, _, err = run_gate(st_r1, {"tool_name": tool, "tool_input": {
            "to": ["a@b.hu"], "subject": "Teszt targy", "body": "Kedves Ugyfelunk!"}})
        check(f"BE-B3: {tool} with a clean subject keeps today's verdict (exit 0 at level 3)",
              code == 0, f"exit={code} err={err[:200]!r}")

    broken = copy_hook_tree(os.path.join(td, "broken-classifier"))
    break_module(broken, "outgoing-copy-gate.py")
    code, _, err = run_gate(store, LS, gate=broken)
    check("HOOKDEPLOAD1008: broken outgoing-copy-gate.py -> Bash DENIED, exit 2, naming the file",
          code == 2 and "outgoing-copy-gate.py" in err and "nem toltheto be" in err,
          f"exit={code} err={err[:200]!r}")
    # APPROVALPRECHECK1122: at level 2 the copy audit runs before the consume,
    # so a broken copy gate is a fail-closed deny that names it, and a live
    # approval of the letter stays UNCONSUMED (it used to be decided without it).
    real = run_gate(store, mcp_send())
    approve(store, anchor_from_stderr(real[2]))
    copy = run_gate(store, mcp_send(), gate=broken)
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    left = con.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NULL").fetchone()[0]
    con.close()
    check("HOOKDEPLOAD1008: broken outgoing-copy-gate.py -> a level-2 MCP send is DENIED, naming the file, "
          "and its approval is NOT consumed",
          copy[0] == 2 and "outgoing-copy-gate.py" in copy[2] and left == 1,
          f"copy={copy[0]} unconsumed={left} err={copy[2][:200]!r}")
    for level, want in ((1, 2), (3, 0)):
        code, _, err = run_gate(make_store(os.path.join(td, f"dep-cg-l{level}"), level=level),
                                mcp_send(), gate=broken)
        check(f"HOOKDEPLOAD1008: broken outgoing-copy-gate.py -> level {level} MCP send decided as before (exit {want})",
              code == want, f"exit={code} err={err[:200]!r}")

    # card 8e800916 (N4): a broken template engine closes the standing route; it neither
    # crashes the gate nor lets the letter through.
    tst = make_store(os.path.join(td, "dep-templates"), level=2)
    write_standing(tst, {"recipients": ["dani@pelda.hu"]})
    activate_standing(tst, "dani@pelda.hu")
    fit = mcp_send(to="dani@pelda.hu")
    tlog = os.path.join(tst, "email-standing-sends.log")
    code, out, err = run_gate(tst, fit, extra_env={"WEB_PORT": "1"}, gate=intact)
    check("N4 control: the intact copy sends a fitting letter on the standing route",
          code == 0 and "allando cimzett" in out, f"exit={code} out={out[:160]!r} err={err[:160]!r}")
    n_before = len(open(tlog, encoding="utf-8").read().splitlines()) if os.path.exists(tlog) else 0
    broken = copy_hook_tree(os.path.join(td, "broken-templates"))
    break_module(broken, "standing_templates.py")
    code, out, err = run_gate(tst, fit, extra_env={"WEB_PORT": "1"}, gate=broken)
    n_after = len(open(tlog, encoding="utf-8").read().splitlines()) if os.path.exists(tlog) else 0
    check("N4 broken standing_templates.py -> DENIED (exit 2) with standing_template_mismatch, naming the module, no trace",
          code == 2 and "standing_template_mismatch" in err and "standing_templates.py" in err
          and "jovahagyas nelkul mehet" not in err and n_after == n_before,
          f"exit={code} err={err[:300]!r} lines={n_before}->{n_after}")

    bad_window = {"EMAIL_APPROVAL_WINDOW_S": "abc"}
    code, _, err = run_gate(store, mcp_send(), extra_env=bad_window)
    check("HOOKDEPLOAD1008: malformed EMAIL_APPROVAL_WINDOW_S -> send DENIED, exit 2, naming the variable",
          code == 2 and "EMAIL_APPROVAL_WINDOW_S" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, LS, extra_env=bad_window)
    check("HOOKDEPLOAD1008: malformed EMAIL_APPROVAL_WINDOW_S -> a non-send Bash still passes",
          code == 0, f"exit={code} err={err[:200]!r}")
    # ENVRELAXGATE1104: the window is fixed. An environment value neither breaks the gate nor stretches it.
    code, _, err = run_gate(store, LS, extra_env={"EMAIL_APPROVAL_WINDOW_S": "abc"})
    check("ENVRELAXGATE1104: an EMAIL_APPROVAL_WINDOW_S in the environment is ignored (a non-send Bash passes)",
          code == 0, f"exit={code} err={err[:200]!r}")
    wstore = make_store(os.path.join(td, "window-env"), level=2)
    _, _, err = run_gate(wstore, mcp_send(subject="Ablak"))
    approve(wstore, anchor_from_stderr(err), resolved_ago=WINDOW + 60)
    code, _, err = run_gate(wstore, mcp_send(subject="Ablak"), extra_env={"EMAIL_APPROVAL_WINDOW_S": "999999"})
    check("ENVRELAXGATE1104: a longer window in the environment does not revive an expired approval",
          code == 2 and "lejart" in err, f"exit={code} err={err[:200]!r}")

print("\nMAILCCGATE1016: the owner's copy is a gate at every level")
OWNER = "owner@example.com"


def owner_store(root, level, value=OWNER):
    """A store whose install root (its parent) has a .env with MAIL_OWNER_CC."""
    store = make_store(root, level=level)
    if value is not None:
        with open(os.path.join(root, ".env"), "w", encoding="utf-8") as fh:
            fh.write(f"MAIL_OWNER_CC={value}\n")
    return store


with tempfile.TemporaryDirectory() as td:
    for lvl in (2, 3):
        store = owner_store(os.path.join(td, f"l{lvl}"), lvl)
        code, _, err = run_gate(store, mcp_send())
        check(f"level {lvl}: send_email without the owner in to/cc/bcc -> DENIED, naming the address",
              code == 2 and OWNER in err and "cc" in err, f"exit={code} err={err[:200]!r}")
    store = owner_store(os.path.join(td, "l3b"), 3)
    code, _, err = run_gate(store, mcp_send(cc=OWNER))
    check("level 3: the owner in cc -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, mcp_send(cc="Owner Name <OWNER@Example.com>"))
    check("level 3: the owner in cc as a display-name form, other case -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, mcp_send(to=OWNER))
    check("level 3: the owner as the recipient (to) -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    bcc = mcp_send()
    bcc["tool_input"]["bcc"] = [OWNER]
    code, _, err = run_gate(store, bcc)
    check("level 3: the owner in bcc -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, mcp_send(cc="other@example.org"))
    check("level 3: a cc that is not the owner -> DENIED", code == 2, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, mcp_send(cc="xowner@example.com"))
    check("level 3: an address that only CONTAINS the owner's -> DENIED", code == 2, f"exit={code} err={err[:200]!r}")
    mixed = owner_store(os.path.join(td, "mixed"), 3, value="Owner@Example.COM")
    code, _, err = run_gate(mixed, mcp_send(cc=OWNER))
    check("level 3: a mixed-case MAIL_OWNER_CC still matches the owner in cc -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    off = owner_store(os.path.join(td, "off"), 3, value=None)
    code, _, err = run_gate(off, mcp_send())
    check("level 3: no MAIL_OWNER_CC in the install .env -> the check is off, allowed", code == 0, f"exit={code} err={err[:200]!r}")
    empty = owner_store(os.path.join(td, "empty"), 3, value="")
    code, _, err = run_gate(empty, mcp_send())
    check("level 3: MAIL_OWNER_CC empty in the install .env -> off, allowed", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, mcp_send(), extra_env={"MAIL_OWNER_CC": ""})
    check("an EMPTY MAIL_OWNER_CC in the process env does NOT switch the gate off (.env only)",
          code == 2, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(off, mcp_send(), extra_env={"MAIL_OWNER_CC": OWNER})
    check("a MAIL_OWNER_CC in the process env alone does not switch it on either (.env only)",
          code == 0, f"exit={code} err={err[:200]!r}")
    reply = {"tool_name": "mcp__claude_ai_Gmail__reply", "tool_input": {"messageId": "m1", "body": "y"}}
    code, _, err = run_gate(store, reply)
    check("a messageId-addressed reply (no recipient field) -> DENIED, and the message points to send_email with the owner in cc",
          code == 2 and "send_email" in err and "messageId" in err and OWNER in err, f"exit={code} err={err[:300]!r}")
    draft = {"tool_name": "mcp__server-gmail-autoauth-mcp__draft_email",
             "tool_input": {"to": ["a@b.hu"], "subject": "x", "body": "y"}}
    code, _, err = run_gate(store, draft)
    check("a draft without the owner -> DENIED (send_draft can only be checked here)",
          code == 2 and "piszkozat" in err, f"exit={code} err={err[:200]!r}")
    draft["tool_input"]["cc"] = [OWNER]
    code, _, err = run_gate(store, draft)
    check("a draft with the owner in cc -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    l1 = owner_store(os.path.join(td, "l1"), 1)
    code, _, err = run_gate(l1, draft)
    check("level 1: a draft with the owner in cc is still not a send -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    mdraft = {"tool_name": "mcp__x__manage_email",
              "tool_input": {"operation": "reply", "draft": True, "body": "y"}}
    code, _, err = run_gate(store, mdraft)
    check("manage_email reply draft without the owner -> DENIED", code == 2, f"exit={code} err={err[:200]!r}")
    msearch = {"tool_name": "mcp__x__manage_email", "tool_input": {"operation": "search", "query": "x"}}
    code, _, err = run_gate(store, msearch)
    check("manage_email search -> not checked, allowed", code == 0, f"exit={code} err={err[:200]!r}")
    upd = {"tool_name": "mcp__claude_ai_Gmail__update_draft", "tool_input": {"draftId": "d1", "body": "y"}}
    code, _, err = run_gate(store, upd)
    check("update_draft (only the changed fields) -> not checked, allowed", code == 0, f"exit={code} err={err[:200]!r}")
    msend = {"tool_name": "mcp__x__manage_email",
             "tool_input": {"operation": "send", "to": "a@b.hu", "cc": OWNER, "subject": "x", "body": "y"}}
    code, _, err = run_gate(store, msend)
    check("level 3: manage_email send with the owner in cc (string field) -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    msend["tool_input"].pop("cc")
    code, _, err = run_gate(store, msend)
    check("level 3: manage_email send without the owner -> DENIED", code == 2, f"exit={code} err={err[:200]!r}")
    conn = {"tool_name": "mcp__claude_ai_Gmail__send_message",
            "tool_input": {"to": "a@b.hu, " + OWNER, "subject": "x", "body": "y"}}
    code, _, err = run_gate(store, conn)
    check("level 3: connector send with the owner in a comma-separated to -> allowed", code == 0, f"exit={code} err={err[:200]!r}")
    LSX = {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}
    code, _, err = run_gate(store, LSX)
    check("a non-send Bash -> not checked, allowed", code == 0, f"exit={code} err={err[:200]!r}")
    # Scope through the shared classifier (#1995): prefixed and off-server names
    # are in the owner-CC check, send_draft and update_draft are not.
    for name in ("mcp__gmail__v2_send_email", "mcp__server-gmail-autoauth-mcp__reply_all",
                 "mcp__gmail__v2_reply_all", "mcp__workspace__send_gmail_message"):
        code, _, err = run_gate(store, {"tool_name": name,
                                        "tool_input": {"to": ["a@b.hu"], "subject": "x", "body": "y"}})
        check(f"level 3: {name} without the owner -> DENIED", code == 2 and OWNER in err,
              f"exit={code} err={err[:200]!r}")
    for name in ("mcp__gmail__v2_draft_email", "mcp__workspace__draft_gmail_message"):
        code, _, err = run_gate(store, {"tool_name": name,
                                        "tool_input": {"to": ["a@b.hu"], "subject": "x", "body": "y"}})
        check(f"{name} without the owner -> DENIED as a draft", code == 2 and "piszkozat" in err,
              f"exit={code} err={err[:200]!r}")
    for name in ("mcp__gmail__send_draft", "mcp__gmail__v2_update_draft"):
        code, _, err = run_gate(store, {"tool_name": name, "tool_input": {"draftId": "d1"}})
        check(f"level 3: {name} (no envelope) -> not owner-CC checked, allowed", code == 0,
              f"exit={code} err={err[:200]!r}")

    # The classifier lives in email_extract.py too: a broken extractor must not
    # change what levels 1 and 3 decide for a name-classified tool either.
    broken = copy_hook_tree(os.path.join(td, "broken-extract-names"))
    break_module(broken, "email_extract.py")
    # (3, SEND_DRAFT): a send_draft is a send; since card 4407c5bb (R1-E1) a broken extractor denies it at level 3 (was 0).
    for level, payload, want in ((1, SEND_DRAFT, 2), (3, SEND_DRAFT, 2),
                                 (1, {"tool_name": "mcp__gmail__v2_reply_all", "tool_input": {"messageId": "m"}}, 2),
                                 (1, {"tool_name": "mcp__gmail__read_email", "tool_input": {"messageId": "m"}}, 0),
                                 (1, {"tool_name": "mcp__x__manage_email", "tool_input": {"operation": "search"}}, 0)):
        code, _, err = run_gate(make_store(os.path.join(td, f"dn-{level}-{want}-{payload['tool_name']}"), level=level),
                                payload, gate=broken)
        check(f"broken email_extract.py -> {payload['tool_name']} at level {level} exits {want}",
              code == want, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(make_store(os.path.join(td, "dn-2"), level=2), SEND_DRAFT, gate=broken)
    check("broken email_extract.py -> send_draft at level 2 DENIED, naming the module",
          code == 2 and "email_extract.py" in err, f"exit={code} err={err[:200]!r}")
    # With the classifier gone every tool is "unclassified", and owner_cc_scope
    # falls back to the #2012 send regex: a send must stay owner-checked, or a
    # broken extractor would switch the owner-CC check off at level 3.
    code, _, err = run_gate(owner_store(os.path.join(td, "dn-owner-3"), 3), mcp_send(), gate=broken)
    check("broken email_extract.py -> level 3 send_email without the owner DENIED, naming the owner",
          code == 2 and OWNER in err, f"exit={code} err={err[:200]!r}")
    # Prefilter on a load failure (card 31d8fc36, package P): a NAMED reader still
    # passes, an unknown-named (gateway-style) tool is denied whatever its input.
    for level in (1, 2):
        for name in ("mcp__gmail__read_email", "mcp__gmail__search_emails",
                     "mcp__outlook__list_messages", "mcp__ms365__get_message"):
            code, _, err = run_gate(make_store(os.path.join(td, f"dn-rd-{level}-{name}"), level=level),
                                    {"tool_name": name, "tool_input": {"messageId": "m"}}, gate=broken)
            check(f"broken email_extract.py -> named reader {name} at level {level} exits 0",
                  code == 0, f"exit={code} err={err[:200]!r}")
        for name in ("mcp__harder-mail__request", "mcp__outlook__call_api"):
            for label, tin in (("mail-writing endpoint", {"path": "/me/sendMail"}),
                               ("plain read input", {"path": "/me/messages"})):
                code, _, err = run_gate(make_store(os.path.join(td, f"dn-gw-{level}-{name}-{label[:4]}"), level=level),
                                        {"tool_name": name, "tool_input": tin}, gate=broken)
                check(f"broken email_extract.py -> unknown-named {name} ({label}) at level {level} exits 2",
                      code == 2, f"exit={code} err={err[:200]!r}")

# --- the level-2 pass-through for this project's own senders -----------------
# The senders consume the level-2 approval themselves (scripts/hooks/sender_check.py).
# The hook passes a Bash send through WITHOUT consuming only when the whole command
# is one literal call of THIS project's own sender; every other form is levelled by
# the hook as before (so a sender copy elsewhere, which may check nothing, never
# goes out unlevelled).
# ENVRELAXGATE1104: the gate reads only its own install's store, and the
# pass-through only trusts a project root that is a REAL path (no symlink on the
# way, _canonical_sender). So this block runs a real copy of the hook tree in a
# tmp install whose path is already resolved (macOS: /var -> /private/var).
PT_TD = os.path.realpath(tempfile.mkdtemp(prefix="eag-pt-"))
atexit.register(shutil.rmtree, PT_TD, True)
REPO = os.path.join(PT_TD, "install")
copy_hook_tree(REPO)
# the project's own senders, as real files: the hook recognises them by path
for _rel in ("scripts/support-mail/" + "se" + "nd.py", "scripts/graph-mai" + "l.ts"):
    os.makedirs(os.path.dirname(os.path.join(REPO, _rel)), exist_ok=True)
    shutil.copy(os.path.join(os.path.dirname(os.path.dirname(HOOKS)), _rel), os.path.join(REPO, _rel))
SENDER_REL = "scripts/support-mail/" + "se" + "nd.py"
GRAPH_REL = "scripts/graph-mai" + "l.ts"
SENDER_ABS = os.path.join(REPO, SENDER_REL)
LETTER = " --to a@example.com --subject 'Teszt targy' --body 'Kedves Ugyfelunk! Torzs.'"


def bash_payload(cmd, cwd=REPO):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd}


def unconsumed_count(store):
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    n = con.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NULL").fetchone()[0]
    con.close()
    return n


with tempfile.TemporaryDirectory() as td:
    store = make_store(REPO, level=2)
    canonical = {
        "relative, cwd = project root": bash_payload("python3 " + SENDER_REL + LETTER),
        "absolute project path": bash_payload("python3 " + SENDER_ABS + LETTER, cwd="/"),
        "graph sender via npx tsx": bash_payload("npx tsx " + GRAPH_REL + " send" + LETTER),
        "heredoc with a quoted delimiter": bash_payload(
            "python3 " + SENDER_REL + " --to a@example.com --subject T <<'EOF'\nTorzs.\nEOF"),
        "with 2>&1 | tail -5": bash_payload("python3 " + SENDER_REL + LETTER + " 2>&1 | tail -5"),
    }
    for label, payload in canonical.items():
        code, out, err = run_gate(store, payload)
        check(f"pass-through at level 2: {label} -> allowed, the hook consumes nothing",
              code == 0 and "a kuldo maga ellenorzi" in out and unconsumed_count(store) == 0,
              f"exit={code} out={out[:120]!r} err={err[:160]!r}")
        check(f"pass-through at level 2: {label} -> the notice reaches the agent",
              reaches_model(out, code), f"out={out[:200]!r}")
    own_noncanonical = {
        "a cd prefix": bash_payload("cd " + REPO + " && python3 " + SENDER_REL + LETTER),
        "a relative cd": bash_payload("cd scripts/support-mail && python3 " + "se" + "nd.py" + LETTER),
        "a second command": bash_payload("python3 " + SENDER_REL + LETTER + "; ls"),
        "a variable in a value": bash_payload("python3 " + SENDER_REL + LETTER.replace("'Teszt targy'", '"$S"')),
        "an unquoted heredoc delimiter": bash_payload(
            "python3 " + SENDER_REL + " --to a@example.com --subject T <<EOF\nTorzs.\nEOF"),
        "a path with /./ in it": bash_payload("python3 " + REPO + "/scripts/./support-mail/" + "se" + "nd.py" + LETTER, cwd="/"),
        "an unknown flag": bash_payload("python3 " + SENDER_REL + LETTER + " --bcc x@example.org"),
        "an env prefix": bash_payload("A=1 python3 " + SENDER_REL + LETTER),
        "a wrapper": bash_payload("timeout 30 python3 " + SENDER_REL + LETTER),
        "a display-name recipient": bash_payload("timeout 30 python3 " + SENDER_REL
                                                 + LETTER.replace("--to a@example.com", "--to 'Ann <a@example.com>'")),
    }
    # an approval the owner granted must survive every one of these calls
    approve(store, "e" * 64)
    for label, payload in own_noncanonical.items():
        code, _, err = run_gate(store, payload)
        check(f"own sender, not canonical, level 2: {label} -> denied WITHOUT consuming and without an anchor",
              code == 2 and "nem a kanonikus alakban" in err and anchor_from_stderr(err) is None
              and "a projekt gyokerebol, cd nelkul" in err and unconsumed_count(store) == 1,
              f"exit={code} err={err[:200]!r}")
    levelled = {
        "a sender copy at another path": bash_payload("python3 /tmp/other/" + SENDER_REL + LETTER),
        "the relative path from another cwd": bash_payload("python3 " + SENDER_REL + LETTER, cwd="/tmp"),
        "another mailer": bash_payload("sendmail --to a@example.com --subject T --body 'Torzs.'"),
    }
    for label, payload in levelled.items():
        code, _, err = run_gate(store, payload)
        check(f"levelled by the hook at level 2: {label} -> denied without an approval, with the anchor",
              code == 2 and "NINCS jovahagyas" in err and anchor_from_stderr(err) is not None,
              f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, levelled["a sender copy at another path"])
    anchor = anchor_from_stderr(err)
    approve(store, anchor)
    code, out, _ = run_gate(store, levelled["a sender copy at another path"])
    check("a sender copy elsewhere is consumed BY THE HOOK with an approval, as before",
          code == 0 and "felhasznalva" in out, f"exit={code} out={out[:200]!r}")
    store1 = make_store(os.path.join(td, "pt1"), level=1)
    code, _, err = run_gate(store1, canonical["relative, cwd = project root"])
    check("level 1: the canonical sender form is still denied by the hook", code == 2 and "szint 1" in err,
          f"exit={code}")

# --- the recipient ledger on the main agent, opt-in (MAIN_AGENT_RECIPIENT_LEDGER) ---
# Read from the .env next to the store the gate uses, never from the environment.
# Off (no .env line): the gate behaves exactly as before.
def ledger_store(td, name, level, switch, recipients):
    store = make_store(os.path.join(td, name), level=level)
    if switch:
        with open(os.path.join(td, name, ".env"), "w", encoding="utf-8") as fh:
            fh.write("MAIN_AGENT_RECIPIENT_LEDGER=1\n")
    if recipients is not None:
        with open(os.path.join(store, "verified-recipients.json"), "w", encoding="utf-8") as fh:
            if isinstance(recipients, str):
                fh.write(recipients)
            else:
                json.dump({"version": 1, "recipients": {a: {"source": "owner"} for a in recipients}}, fh)
    return store


with tempfile.TemporaryDirectory() as td:
    off = ledger_store(td, "off", 3, False, ["known@example.com"])
    code, _, _ = run_gate(off, mcp_send(to="invented@example.org"))
    check("ledger off: an unknown address passes at level 3 (unchanged)", code == 0, f"exit={code}")
    code, _, _ = run_gate(off, {"tool_name": "Bash", "tool_input": {"command": "sendmail invented@example.org"}},
                          extra_env={"MAIN_AGENT_RECIPIENT_LEDGER": "1"})
    check("ledger off: the switch in the ENVIRONMENT changes nothing", code == 0, f"exit={code}")

    on = ledger_store(td, "on", 3, True, ["known@example.com"])
    code, _, err = run_gate(on, mcp_send(to="invented@example.org"))
    check("ledger on: an unknown MCP recipient is denied, with the add command",
          code == 2 and "Nem igazolt cimzett: invented@example.org" in err and "recipient-ledger.mjs add" in err,
          f"exit={code} err={err[:200]!r}")
    code, _, _ = run_gate(on, mcp_send(to="Known <KNOWN@example.com>"))
    check("ledger on: a known recipient passes", code == 0, f"exit={code}")
    code, _, err = run_gate(on, {"tool_name": "mcp__gmail__v2_draft_email",
                                 "tool_input": {"to": ["Known <known@example.com>, Bad <invented@example.org>"], "body": "x"}})
    check("ledger on: a draft hiding an unknown address is denied", code == 2 and "invented@example.org" in err,
          f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(on, {"tool_name": "mcp__gmail__draft_email",
                                 "tool_input": {"to": "invented@example.org <known@example.com>", "body": "x"}})
    check("ledger on: an address in the display name is unparseable and denied",
          code == 2 and "Nem ertelmezheto cimzett" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(on, {"tool_name": "Bash", "tool_input": {"command": "sendmail invented@example.org < /dev/null"}})
    check("ledger on: a Bash send with a positional (unreadable) recipient is denied",
          code == 2 and "nem nyerheto ki cimzett" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(on, bash_payload("python3 " + SENDER_REL + LETTER.replace("a@example.com", "invented@example.org")))
    check("ledger on: a Bash send to an unknown --to is denied by the hook too",
          code == 2 and "invented@example.org" in err, f"exit={code}")
    code, _, _ = run_gate(on, {"tool_name": "mcp__gmail__send_draft", "tool_input": {"draftId": "r-1"}})
    check("ledger on: a send_draft (no address field) is decided by the level only", code == 0, f"exit={code}")

    on2 = ledger_store(td, "on2", 2, True, ["known@example.com"])
    payload = mcp_send(to="invented@example.org")
    approve(on2, "f" * 64)
    code, _, err = run_gate(on2, payload)
    check("ledger on: the ledger runs BEFORE the level-2 anchor (no approval is looked up or consumed)",
          code == 2 and "Nem igazolt cimzett" in err and "Tartalom-horgony" not in err, f"err={err[:200]!r}")

    bad = ledger_store(td, "bad", 3, True, '{"version":1,"recipients":')
    code, _, err = run_gate(bad, mcp_send(to="known@example.com"))
    check("ledger on: an unusable ledger denies, naming that `add` refuses to overwrite it",
          code == 2 and "nem hasznalhato" in err and "megtagadja" in err, f"err={err[:200]!r}")
    missing = ledger_store(td, "missing", 3, True, None)
    code, _, err = run_gate(missing, mcp_send(to="known@example.com"))
    check("ledger on: a missing ledger denies, with the command that creates it",
          code == 2 and "letrehozza" in err, f"err={err[:200]!r}")

# --- card e057e7bf N1 (RED first): attendee and nested forward addresses on the ledger ----------
# The `ledger_recipients` block of scripts/hooks/mail-tool-action-cases.json is shared with the JS gate
# (src/__tests__/email-send-gate.test.ts, mail-tool-action-conformance.test.ts). Before the fix the main
# agent's ledger gate read only RECIPIENT_FIELDS, so an unknown attendee or forwardTo address passed.
# Decision K3: under an attendee key a name string / number / bool / address-less object is unparseable; under
# a forward key a bool / number / null is skipped, a string must be an address. The hook has no mail-rule-forward
# rule (that is the JS gate), so a forward row here is decided by the ledger alone. The fallback group
# (a calendar tool) is not reached by this hook and is skipped.
with open(os.path.join(HOOKS, "mail-tool-action-cases.json"), encoding="utf-8") as _fh:
    LR = json.load(_fh)["ledger_recipients"]


def lr_input(row):
    g = row.get("gen")
    if g is None:
        return json.loads(json.dumps(row["input"]))
    if g["kind"] == "nest":
        v = json.loads(json.dumps(g["leaf"]))
        for _ in range(g["depth"]):
            v = {"a": v}
        return v
    if g["kind"] == "wide":
        return {g["key"]: [g["item"]] * g["count"]}
    return {g["key"]: "{" + " " * (g["chars"] - 2) + "}"}


with tempfile.TemporaryDirectory() as td:
    lr_store = ledger_store(td, "lr", 3, True, LR["known"])
    for row in LR["decisions"]:
        for grp in row["groups"]:
            if grp in ("fallback", "reader", "insert", "invite", "meetmail"):  # a calendar tool: not reached by this hook
                continue
            tool = LR["tools"][grp]
            payload = {"tool_name": tool["name"], "tool_input": {**tool["base"], **lr_input(row)}}
            want = row["py"] if "py" in row else row["js"]
            addrs = row.get("py_addresses", row.get("addresses", []))
            code, _, err = run_gate(lr_store, payload)
            name = f"ledger e057e7bf {grp}: {row['label']} -> {want or 'allow'}"
            if want is None:
                check(name, code == 0, f"exit={code} err={err[:200]!r}")
            elif want == "deny":
                check(name, code == 2, f"exit={code} err={err[:200]!r}")
            elif want == "unverified-recipient":
                check(name, code == 2 and "Nem igazolt cimzett" in err and all(a in err for a in addrs),
                      f"exit={code} err={err[:200]!r}")
            else:
                check(name, code == 2 and "Nem ertelmezheto cimzett" in err, f"exit={code} err={err[:200]!r}")

# the collector itself, imported as the hook imports it (email_extract.extended_recipient_values)
_spec = importlib.util.spec_from_file_location("email_extract_lr", os.path.join(HOOKS, "email_extract.py"))
_ee = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_ee)
check("ledger e057e7bf: email_extract.extended_recipient_values exists", hasattr(_ee, "extended_recipient_values"))
for row in LR["gatherer"]:
    name = f"ledger e057e7bf collector: {row['label']}"
    try:
        kw = {}
        if row.get("calendar_like"):
            kw["calendar_like"] = True
        if row.get("draft_like"):
            kw["draft_like"] = True
        a, u, o = _ee.extended_recipient_values(lr_input(row), **kw)
        got = [sorted(set(a)), len(u) > 0, bool(o)]
    except Exception as exc:  # noqa: BLE001 -- a missing function is a failed row, not a crashed suite
        check(name, False, f"{type(exc).__name__}: {exc}")
        continue
    want = [row["addresses"], row["unparseable"], row["over_limit"]]
    check(name, got == want, f"got={got!r} want={want!r}")
    if "shown" in row:
        # card e057e7bf R1 (be-review L3): the displayed unparseable pieces equal the JS twin's
        check(f"{name} -- shown", list(u) == row["shown"], f"got={list(u)!r} want={row['shown']!r}")

# card e057e7bf R2: the calendar-like predicate (no verb exemption), name only; the twin of calendarLikeTool
# (scripts/email-send-gate.mjs). The hook uses it in ledger_gate for the tools that reach it.
check("ledger e057e7bf R2: email_extract.calendar_like_tool exists", hasattr(_ee, "calendar_like_tool"))
for row in LR["calendar_tools"]:
    try:
        got = _ee.calendar_like_tool(row["tool"])
    except Exception as exc:  # noqa: BLE001 -- a missing function is a failed row, not a crashed suite
        check(f"ledger e057e7bf R2: calendar_like_tool({row['tool']!r})", False, f"{type(exc).__name__}: {exc}")
        continue
    check(f"ledger e057e7bf R2: calendar_like_tool({row['tool']!r}) -> {row['calendar_like']}",
          got is row["calendar_like"], f"got={got!r}")
check("ledger e057e7bf R2: calendar_like_tool is False for a non-string name",
      _ee.calendar_like_tool(None) is False and _ee.calendar_like_tool(42) is False
      if hasattr(_ee, "calendar_like_tool") else False)

# card e057e7bf R2: ledger_gate reads a calendar-like tool's to / cc / bcc / recipients keys at ANY depth. A
# draft-class invite tool (mcp__x__create_draft_invite) reaches this hook; a plain mail draft keeps its flat read.
with tempfile.TemporaryDirectory() as td:
    st = ledger_store(td, "lr-r2", 3, True, ["known@example.com"])
    inv = lambda **ti: {"tool_name": "mcp__x__create_draft_invite", "tool_input": {"subject": "T", **ti}}
    for label, ti in (("payload.to", {"payload": {"to": ["invented@example.org"]}}),
                      ("meeting.cc", {"meeting": {"cc": "invented@example.org"}}),
                      ("event.details.toRecipients (Graph)",
                       {"event": {"details": {"toRecipients": [{"emailAddress": {"address": "invented@example.org"}}]}}}),
                      ("data.recipients", {"data": {"recipients": ["invented@example.org"]}}),
                      ("a JSON string holding payload.bcc", {"body": '{"payload": {"bcc": "invented@example.org"}}'})):
        code, _, err = run_gate(st, inv(**ti))
        check(f"ledger e057e7bf R2: a calendar-like draft with an unknown {label} is denied, named",
              code == 2 and "Nem igazolt cimzett: invented@example.org" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, inv(payload={"to": ["known@example.com"]}))
    check("ledger e057e7bf R2: a calendar-like draft with a known payload.to passes", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, inv(payload={"to": "Bob"}))
    check("ledger e057e7bf R2: a calendar-like draft with a nested name without @ is unparseable and denied",
          code == 2 and "Nem ertelmezheto cimzett" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, inv(location="Room 4"))
    check("ledger e057e7bf R2: a calendar-like draft with no recipient key passes", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, {"tool_name": "mcp__gmail__draft_email",
                                 "tool_input": {"to": ["known@example.com"], "body": "x", "payload": {"to": ["invented@example.org"]}}})
    check("ledger cd5dfa13 R3: a plain mail draft now measures a nested to too (was out of scope before R3)",
          code == 2 and "Nem igazolt cimzett: invented@example.org" in err, f"exit={code} err={err[:200]!r}")
    broken_r2 = copy_hook_tree(os.path.join(td, "lr-r2-broken"))
    break_module(broken_r2, "email_extract.py")
    code, _, err = run_gate(st, inv(payload={"to": ["known@example.com"]}), gate=broken_r2)
    check("ledger e057e7bf R2: broken extractor -> a calendar-like call that may carry a nested to is DENIED, naming the module",
          code == 2 and "email_extract" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, inv(location="Room 4"), gate=broken_r2)
    check("ledger e057e7bf R2: broken extractor -> a calendar-like call with no recipient key passes as before",
          code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, {"tool_name": "mcp__gmail__draft_email",
                                 "tool_input": {"to": ["known@example.com"], "body": "x", "payload": {"to": ["known@example.com"]}}},
                            gate=broken_r2)
    check("ledger cd5dfa13 R3: broken extractor -> a plain mail draft with a nested to is DENIED, naming the module",
          code == 2 and "email_extract" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, {"tool_name": "mcp__gmail__draft_email",
                                 "tool_input": {"to": ["known@example.com"], "cc": "known@example.com", "body": "Please reply to this letter, to be sure.", "subject": "T"}},
                            gate=broken_r2)
    check("ledger cd5dfa13 R3: broken extractor -> a plain mail draft with flat keys and the words to / reply to in prose passes as before",
          code == 0, f"exit={code} err={err[:200]!r}")

# card cd5dfa13 R3: the draft tools that reach this hook (gmail create_draft, ms365 create-draft-email) measure the
# nested and Graph-shaped recipient keys and the addresses of a GraphQL string, as the JS gate does. The singles
# are the shared vectors (the five measured inputs and the replyTo / GraphQL / ms365 variants).
with tempfile.TemporaryDirectory() as td:
    st = ledger_store(td, "lr-r3", 3, True, LR["known"])
    r3_tools = {"mcp__gmail__create_draft", "mcp__ms365__create-draft-email"}
    r3_rows = [s for s in LR["singles"] if s["label"].startswith(("R3:", "R3-R1:", "R3-R2:", "R2 -> R3:")) and s["tool"] in r3_tools]
    check("ledger cd5dfa13 R3: the python hook runs at least 60 shared single rows (R1, R2: the review probes too)",
          len(r3_rows) >= 60, f"n={len(r3_rows)}")
    check("ledger cd5dfa13 R3-R2: the python hook runs every round-2 probe single (V1q-V3cm, V4, V5, V5b, V6, E1-E3, C1, C2)",
          all(any(s["label"].startswith(f"R3-R2: {pid} ") for s in r3_rows)
              for pid in ["V1q", "V2ip", "V3cm", "V4", "V5", "V5b", "V6", "E1", "E2", "E3", "C1", "C2"]))
    check("ledger cd5dfa13 R3-R1: the python hook runs every review probe single (A1-A14, G1-G8, O1-O2)",
          all(any(s["label"].startswith(f"R3-R1: {pid} ") for s in r3_rows)
              for pid in [f"A{n}" for n in range(1, 15)] + [f"G{n}" for n in range(1, 9)] + ["O1", "O2"]))
    for s in r3_rows:
        code, _, err = run_gate(st, {"tool_name": s["tool"], "tool_input": json.loads(json.dumps(s["input"]))})
        # `py` / `py_addresses` override `js` / `addresses` for a row the JS gate refuses earlier as header injection
        # (card 4407c5bb): the hook decides it in its ledger gate first, so its reason is the old one.
        want = s["py"] if "py" in s else s["js"]
        addrs = s.get("py_addresses", s.get("addresses", []))
        name = f"ledger cd5dfa13 R3 {s['tool']}: {s['label']} -> {want or 'allow'}"
        if want is None:
            check(name, code == 0, f"exit={code} err={err[:200]!r}")
        elif want == "unverified-recipient":
            check(name, code == 2 and "Nem igazolt cimzett" in err and all(a in err for a in addrs),
                  f"exit={code} err={err[:200]!r}")
        else:
            check(name, code == 2 and "Nem ertelmezheto cimzett" in err, f"exit={code} err={err[:200]!r}")
    # a send keeps the ledger on its flat fields only: a nested key is not what a send is levelled on here
    code, _, err = run_gate(st, mcp_send(to="ok@example.com"))
    check("ledger cd5dfa13 R3: a plain send to a known address is untouched", code == 0, f"exit={code} err={err[:200]!r}")
    # manage_email search with a query string holding an address is a read, not a recipient
    code, _, err = run_gate(st, {"tool_name": "mcp__google-workspace__manage_email",
                                 "tool_input": {"operation": "search", "query": "from:invented@example.org"}})
    check("ledger cd5dfa13 R3: a manage_email search query with an address is not read as a recipient",
          code == 0, f"exit={code} err={err[:200]!r}")

# card e057e7bf N3: the iterative validity check behind the RecursionError branch accepts exactly what
# _walker_json_loads accepts (json.loads + bare NaN / Infinity / -Infinity), shallow and deep.
for text in ('[1,]', '{"a":1,}', '[01]', '[1.]', '[1e+5]', '[-]', '["\\u004"]', '["\\ud800"]', '["a\u0001"]', '[NaN, -Infinity]',
             '[-NaN]', '[Infinity1]', '{NaN: 1}', '{"a" 1}', '[1 2]', '  [ {"a": [true, null, "x@y"]} ]  ', '[]x', '"abc', '{}'):
    try:
        _ee._walker_json_loads(text)
        truth = True
    except ValueError:
        truth = False
    check(f"ledger e057e7bf N3: _walker_json_valid({text!r}) is json.loads' verdict ({truth})",
          _ee._walker_json_valid(text) is truth)
check("ledger e057e7bf N3: a 1200-deep valid JSON string is valid without recursing",
      _ee._walker_json_valid("[" * 1200 + "]" * 1200) is True)
check("ledger e057e7bf N3: a 1200-deep string with a bad tail is not valid",
      _ee._walker_json_valid("[" * 1200 + "]" * 1199 + ",]") is False)

# card e057e7bf N3: the hook's own order and its degraded mode. The flat fields are decided first, as in the
# JS gate (an unknown flat address wins over an unparseable attendee); the walk limit is an unparseable deny.
# With an extractor that does not load (or predates the collector), a call whose input cannot carry an
# attendee / forward key is decided by its flat read as before, any other is denied naming the module.
with tempfile.TemporaryDirectory() as td:
    st = ledger_store(td, "lr-n3", 3, True, ["known@example.com"])
    draft = lambda **ti: {"tool_name": "mcp__gmail__draft_email", "tool_input": {"subject": "T", "body": "B", **ti}}
    code, _, err = run_gate(st, draft(to=["invented@example.org"], attendees=[5]))
    check("ledger e057e7bf N3: an unknown flat address is named before an unparseable attendee",
          code == 2 and "Nem igazolt cimzett: invented@example.org" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, draft(to=["known@example.com"], attendees=["known@example.com"] * 5001))
    check("ledger e057e7bf N3: 5001 attendees -> the walk-limit deny, as unparseable",
          code == 2 and "Nem ertelmezheto cimzett" in err and "bejarasi korlat" in err, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, draft(to=["known@example.com"], body="Please forward this to the team."))
    check("ledger e057e7bf N3: the word forward in the text is no key, the draft passes",
          code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(st, mcp_send(to="known@example.com"))
    check("ledger e057e7bf N3: a send to a known address with no attendee passes at level 3",
          code == 0, f"exit={code} err={err[:200]!r}")
    send_att = mcp_send(to="known@example.com")
    send_att["tool_input"]["attendees"] = ["invented@example.org"]
    code, _, err = run_gate(st, send_att)
    check("ledger e057e7bf N3: a send carries an unknown attendee -> denied, named",
          code == 2 and "Nem igazolt cimzett: invented@example.org" in err, f"exit={code} err={err[:200]!r}")

    broken = copy_hook_tree(os.path.join(td, "lr-broken"))
    break_module(broken, "email_extract.py")
    stale = copy_hook_tree(os.path.join(td, "lr-stale"))
    stale_path = os.path.join(os.path.dirname(stale), "email_extract.py")
    with open(stale_path, encoding="utf-8") as fh:
        src = fh.read()
    with open(stale_path, "w", encoding="utf-8") as fh:
        fh.write(src.replace("def extended_recipient_values(", "def extended_recipient_values_renamed("))
    for label, gate_copy in (("broken", broken), ("without the collector", stale)):
        code, _, err = run_gate(st, mcp_send(to="known@example.com"), gate=gate_copy)
        # card 4407c5bb (R1-E1): a send whose extractor does not load at all is denied (was: passes as before); the
        # stale copy still loads, so its header check runs and the send passes.
        want_flat = 2 if label == "broken" else 0
        check(f"ledger e057e7bf N3: {label} extractor -> a flat-only send to a known address "
              f"{'is denied: the header check cannot load' if want_flat == 2 else 'passes as before'}",
              code == want_flat, f"exit={code} err={err[:200]!r}")
        code, _, err = run_gate(st, mcp_send(to="invented@example.org"), gate=gate_copy)
        check(f"ledger e057e7bf N3: {label} extractor -> the flat ledger check still denies an unknown address",
              code == 2 and "Nem igazolt cimzett" in err, f"exit={code} err={err[:200]!r}")
        for key in ("attendees", "forwardTo", "payload"):
            att = mcp_send(to="known@example.com")
            att["tool_input"][key] = (["known@example.com"] if key == "attendees" else "known@example.com"
                                      if key == "forwardTo" else '{"\\u0066orwardTo": "x@y.hu"}')
            code, _, err = run_gate(st, att, gate=gate_copy)
            check(f"ledger e057e7bf N3: {label} extractor -> a call that may carry {key} is DENIED, naming the module",
                  code == 2 and "email_extract.py" in err and "nem toltheto be" in err, f"exit={code} err={err[:200]!r}")

# --- harder-mail (HARDERMAILGATES1019): only the SEND asks for approval ---------
def hm(tool, **fields):
    ti = {"account": "ceges", "subject": "Teszt tárgy", "body": "Kedves Ügyfelünk! Törzs."}
    ti.update(fields)
    return {"tool_name": f"mcp__harder-mail__{tool}", "tool_input": ti}


with tempfile.TemporaryDirectory() as td:
    store = make_store(td, level=1)
    code, _, err = run_gate(store, hm("send_mail", to=["a@b.hu"]))
    check("harder-mail level 1: send_mail -> DENIED", code == 2 and "szint 1" in err, f"exit={code} err={err[:160]!r}")
    code, _, err = run_gate(store, hm("send_mail_auto", to=["a@b.hu"]))
    check("harder-mail level 1: send_mail_auto -> DENIED", code == 2, f"exit={code} err={err[:160]!r}")
    code, _, err = run_gate(store, hm("create_draft", to=["a@b.hu"]))
    check("harder-mail level 1: create_draft -> no approval asked, allowed", code == 0, f"exit={code} err={err[:160]!r}")

with tempfile.TemporaryDirectory() as td:
    store = make_store(td, level=2)
    code, _, err = run_gate(store, hm("create_draft", to=["a@b.hu"]))
    check("harder-mail level 2: create_draft -> allowed without approval", code == 0, f"exit={code} err={err[:160]!r}")
    code, _, err = run_gate(store, hm("create_draft", reply_to_uid=7, reply_folder="INBOX"))
    check("harder-mail level 2: reply draft (no to) -> allowed", code == 0, f"exit={code} err={err[:160]!r}")

    new = hm("send_mail", to=["a@b.hu"])
    code, _, err = run_gate(store, new)
    anchor = anchor_from_stderr(err)
    check("harder-mail level 2: unapproved new-thread send -> DENIED with an anchor",
          code == 2 and anchor is not None, f"exit={code} err={err[:160]!r}")
    approve(store, anchor)
    code, _, err = run_gate(store, new)
    check("harder-mail level 2: the approved send goes out", code == 0, f"exit={code} err={err[:160]!r}")
    code, _, err = run_gate(store, new)
    check("harder-mail level 2: the approval is one-shot", code == 2, f"exit={code}")

    other_account = hm("send_mail", to=["a@b.hu"], account="info")
    _, _, err = run_gate(store, other_account)
    check("harder-mail: the same letter from another account has another anchor",
          anchor_from_stderr(err) not in (None, anchor), f"err={err[:160]!r}")

    reply7 = hm("send_mail", reply_to_uid=7, reply_folder="INBOX")
    code, _, err = run_gate(store, reply7)
    a7 = anchor_from_stderr(err)
    check("harder-mail reply without to: anchored on the original message, not 'nincs cimzett'",
          code == 2 and a7 is not None and "nem nyerheto ki cimzett" not in err, f"exit={code} err={err[:200]!r}")
    _, _, err = run_gate(store, hm("send_mail", reply_to_uid=8, reply_folder="INBOX"))
    check("harder-mail reply to another uid: another anchor", anchor_from_stderr(err) not in (None, a7))
    approve(store, a7)
    code, _, err = run_gate(store, reply7)
    check("harder-mail approved reply goes out", code == 0, f"exit={code} err={err[:160]!r}")

    # Fail-closed on a field the anchor does not cover (e.g. a future body_format or
    # attachment): an approval for a plain letter must not release another shape.
    code, _, err = run_gate(store, hm("send_mail", to=["a@b.hu"], attachments=["/tmp/x.pdf"]))
    check("harder-mail send with an unknown field -> DENIED as unanchorable",
          code == 2 and "nem horgonyozhato" in err and "attachments" in err, f"exit={code} err={err[:200]!r}")

    # APPROVALPRECHECK1122: a formatted letter is copy-audited on its RENDERED
    # text before the consume, so these cases need the server's render; a
    # stand-in like the copy gate's own tests use (tags stripped, entities decoded).
    render_stub = os.path.join(td, "fake-python")
    with open(render_stub, "w", encoding="utf-8") as fh:
        fh.write("#!" + sys.executable + "\n"
                 "import html, json, re, sys\n"
                 "assert sys.argv[1:5] == ['-I', '-m', 'harder_mail_mcp.render', '--format'], sys.argv\n"
                 "body = sys.stdin.read()\n"
                 "print(json.dumps({'text': html.unescape(re.sub(r'<[^>]+>|[*_]', '', body)), 'html': ''}))\n")
    os.chmod(render_stub, 0o755)
    os.environ["HARDER_MAIL_PYTHON"] = render_stub

    # Design 6.3b: body_format joins the anchor (only when not plain).
    fresh = hm("send_mail", to=["a@b.hu"], body="Harmadik level.")
    _, _, err = run_gate(store, fresh)
    plain_anchor = anchor_from_stderr(err)
    _, _, err = run_gate(store, hm("send_mail", to=["a@b.hu"], body="Harmadik level.", body_format="plain"))
    check("harder-mail: an explicit body_format=plain keeps the plain anchor byte-identical",
          anchor_from_stderr(err) == plain_anchor, f"{anchor_from_stderr(err)} vs {plain_anchor}")
    html_letter = hm("send_mail", to=["a@b.hu"], body="Harmadik level.", body_format="html")
    approve(store, plain_anchor)
    code, _, err = run_gate(store, html_letter)
    html_anchor = anchor_from_stderr(err)
    check("harder-mail: a plain approval does NOT release the same body as html",
          code == 2 and html_anchor not in (None, plain_anchor), f"exit={code} err={err[:200]!r}")
    approve(store, html_anchor)
    code, _, err = run_gate(store, html_letter)
    check("harder-mail: the approved html send goes out", code == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, fresh)
    check("harder-mail: the plain approval is still unused and releases the plain letter", code == 0,
          f"exit={code} err={err[:200]!r}")
    _, _, err = run_gate(store, hm("send_mail", to=["a@b.hu"], body="Harmadik level.", body_format="markdown"))
    check("harder-mail: markdown and html anchors differ", anchor_from_stderr(err) not in (None, html_anchor))
    # The rendered text, not the raw markup, decides: a tag splits "kuldom" so
    # the RAW text passes the audit, the rendered one does not; it is refused
    # before the consume, and its approval stays unused.
    dash_html = hm("send_mail", to=["a@b.hu"], body_format="html",
                   body="<p>Köszönöm szépen a megkeresést, holnap k<b>uldom</b> a számlát és a részleteket is.</p>")
    dstore = make_store(os.path.join(td, "hm-dash"), level=2)
    approve(dstore, gate_anchor_of(dash_html))
    code, _, err = run_gate(dstore, dash_html)
    con = sqlite3.connect(os.path.join(dstore, "claudeclaw.db"))
    left = con.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NULL").fetchone()[0]
    con.close()
    check("APPROVALPRECHECK1122: harder-mail html whose RENDERED text the copy audit refuses -> DENIED, "
          "approval UNCONSUMED", code == 2 and "KIMENO-SZOVEG" in err and left == 1,
          f"exit={code} unconsumed={left} err={err[:200]!r}")
    del os.environ["HARDER_MAIL_PYTHON"]
    # The reply anchor is structured: a ':' in the folder cannot collide with another uid.
    _, _, e1 = run_gate(store, hm("send_mail", reply_to_uid="b:7", reply_folder="a"))
    _, _, e2 = run_gate(store, hm("send_mail", reply_to_uid="7", reply_folder="a:b"))
    check("harder-mail reply anchor: folder/uid split is unambiguous",
          anchor_from_stderr(e1) not in (None, anchor_from_stderr(e2)))

    auto = hm("send_mail_auto", to=["a@b.hu"], body="Masik level.")
    code, _, err = run_gate(store, auto)
    check("harder-mail send_mail_auto is gated like send_mail", code == 2 and anchor_from_stderr(err), f"exit={code}")

    # The account/reply fields join the anchor ONLY for harder-mail: a send_email
    # anchor stays byte-identical to its pre-change value.
    plain = mcp_send()
    _, _, err = run_gate(store, plain)
    sys.path.insert(0, HOOKS)
    import importlib.util as _ilu
    _spec = _ilu.spec_from_file_location("eag", GATE)
    _eag = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_eag)
    from email_extract import collect_email_envelope as _cee
    legacy = {"to": ["a@b.hu"], "cc": [], "text": "Kedves Ügyfelünk! Törzs.\nTeszt tárgy"}
    legacy_hash = hashlib.sha256(json.dumps(legacy, ensure_ascii=False, sort_keys=True,
                                            separators=(",", ":")).encode()).hexdigest()
    check("send_email anchor unchanged by the harder-mail fields",
          anchor_from_stderr(err) == _eag.content_anchor(_cee(plain["tool_name"], plain["tool_input"])))
    check("send_email anchor equals the pre-change canon", anchor_from_stderr(err) == legacy_hash,
          f"got={anchor_from_stderr(err)} legacy={legacy_hash}")

# --- harder-mail and the standing list (security review): a reply is addressed by
# its original, so an address typed into reply_to_uid / reply_folder must never
# be read as the one listed recipient that skips the approval.
with tempfile.TemporaryDirectory() as td:
    store = make_store(os.path.join(td, "hm-standing"), level=2)
    write_standing(store, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store, "dani@pelda.hu")
    code, out, err = run_gate(store, hm("send_mail", to=["dani@pelda.hu"]))
    # R2-3: the call names an `account` (the From mailbox); a template carries none, so it takes the per-letter route
    check("harder-mail standing: a new-thread send to the listed address names an account -> no template, the button route (R2-3)",
          code == 2 and "standing_template_mismatch" in err and anchor_from_stderr(err) is not None and "allando cimzett" not in out,
          f"exit={code} out={out[:120]!r} err={err[:200]!r}")
    for uid, folder in (("dani@pelda.hu", ""), (7, "dani@pelda.hu"), ("Dani <dani@pelda.hu>", "")):
        code, out, err = run_gate(store, hm("send_mail", reply_to_uid=uid, reply_folder=folder))
        check(f"harder-mail standing: a reply with the address in uid={uid!r} folder={folder!r} still needs approval",
              code == 2 and anchor_from_stderr(err) is not None, f"exit={code} out={out[:120]!r}")

# --- harder-mail tool-name fixture: the outcome per NAME and per gate, at every
# approval level, so a classifier change that moves one of these names to
# another kind fails here, whatever the classifier is called.
print("\nHARDERMAILGATES1019: shared harder-mail tool-name fixture, gate by gate")
with open(os.path.join(HERE, "fixtures", "harder-mail-tool-names.json"), encoding="utf-8") as fh:
    HM_NAMES = json.load(fh)
check("fixture names the three harder-mail letter tools",
      HM_NAMES["names"] == ["mcp__harder-mail__send_mail", "mcp__harder-mail__send_mail_auto",
                            "mcp__harder-mail__create_draft"]
      and sorted(HM_NAMES["cases"]) == sorted(HM_NAMES["names"]), f"names={HM_NAMES['names']}")
sys.path.insert(0, HOOKS)
import email_extract as _ee  # noqa: E402
for name in HM_NAMES["names"]:
    check(f"{name}: the shared classifier gives {HM_NAMES['cases'][name]['kind']}",
          _ee.classify_mail_tool(name) == HM_NAMES["cases"][name]["kind"], _ee.classify_mail_tool(name))
HM_SHAPES = {"new thread": {"to": ["a@b.hu"]}, "reply": {"reply_to_uid": 7, "reply_folder": "INBOX"}}
with tempfile.TemporaryDirectory() as td:
    stores = {
        "approval_level1": make_store(os.path.join(td, "l1"), level=1),
        "approval_level2": make_store(os.path.join(td, "l2"), level=2),
        "approval_level3": make_store(os.path.join(td, "l3"), level=3),
        "owner_cc_missing": owner_store(os.path.join(td, "owner"), 3),
        "owner_cc_present": owner_store(os.path.join(td, "owner-ok"), 3),
    }
    for name in HM_NAMES["names"]:
        for shape, fields in HM_SHAPES.items():
            for key, store in stores.items():
                ti = {"account": "ceges", "subject": "Teszt tárgy", "body": f"Kedves Ügyfelünk! {shape}.", **fields}
                if key == "owner_cc_present":
                    ti["cc"] = [OWNER]
                payload = {"tool_name": name, "tool_input": ti}
                want = HM_NAMES["cases"][name][key]
                code, _, err = run_gate(store, payload)
                if want == "approval":
                    # level 2: denied with the letter's anchor, released by approving
                    # exactly that anchor, once.
                    anchor = anchor_from_stderr(err)
                    ok = code == 2 and anchor is not None
                    if ok:
                        approve(store, anchor)
                        code2, _, err2 = run_gate(store, payload)
                        code3, _, _ = run_gate(store, payload)
                        ok = code2 == 0 and code3 == 2
                    check(f"{name} ({shape}) {key}: denied, then released by its approval once", ok,
                          f"exit={code} err={err[:160]!r}")
                    continue
                check(f"{name} ({shape}) {key}: {want}", code == (2 if want == "deny" else 0),
                      f"exit={code} err={err[:160]!r}")

    # A broken email_extract.py takes the classifier with it: every harder-mail
    # letter must stay owner-CC checked (the fallback regex), and the sends keep
    # their level-1 deny / level-3 pass, as for every other send.
    broken = copy_hook_tree(os.path.join(td, "broken-extract-harder"))
    break_module(broken, "email_extract.py")
    for name in HM_NAMES["names"]:
        payload = {"tool_name": name, "tool_input": {"account": "ceges", "to": ["a@b.hu"],
                                                     "subject": "Teszt tárgy", "body": "Kedves Ügyfelünk!"}}
        code, _, err = run_gate(owner_store(os.path.join(td, f"hm-owner-{name}"), 3), payload, gate=broken)
        check(f"broken email_extract.py -> {name} at level 3 without the owner DENIED, naming the owner",
              code == 2 and OWNER in err, f"exit={code} err={err[:200]!r}")
        if HM_NAMES["cases"][name]["kind"] == "connector_send":
            # card 4407c5bb (R1-E1): the level-3 expectation changed from 0 to 2 (a send whose header check cannot load)
            for level, want in ((1, 2), (3, 2)):
                code, _, err = run_gate(make_store(os.path.join(td, f"hm-dn-{level}-{name}"), level=level),
                                        payload, gate=broken)
                check(f"broken email_extract.py -> {name} at level {level} exits {want}",
                      code == want, f"exit={code} err={err[:200]!r}")


# --- ENVRELAXGATE1104: the environment cannot choose the gate's store -------------
with tempfile.TemporaryDirectory() as td:
    own = make_store(os.path.join(td, "own"), level=2)
    open_store = make_store(os.path.join(td, "elsewhere"), level=3)
    code, _, err = run_gate(own, mcp_send(), extra_env={"EMAIL_APPROVAL_GATE_STORE": open_store})
    check("ENVRELAXGATE1104: a level-3 store named in the environment does not open a level-2 install",
          code == 2 and "NINCS jovahagyas" in err, f"exit={code} err={err[:200]!r}")
    code, _, _ = run_gate(open_store, mcp_send(), extra_env={"EMAIL_APPROVAL_GATE_STORE": own})
    check("ENVRELAXGATE1104 control: the level-3 install itself lets the send through", code == 0, f"exit={code}")

# --- EMAILMESSAGESMUX1108: the `email` MCP server's `messages` multiplexer -------
# Measured on the live install 2026-11-08: a real letter went out through
# mcp__email__messages (action=new) with NO approval and NO copy audit, because
# the tool was in neither gate's matcher list and the classifier did not know the
# name. The matcher-drift test could not catch it: it checks settings.json
# AGAINST the canonical constant, so a gap in the constant passes green.
# Its operation key is `action` (not `operation`) and its send op is `new`.
with tempfile.TemporaryDirectory() as td:
    store1 = make_store(os.path.join(td, "mux1"), level=1)

    def mux(action=None, to="a@b.hu", subject="Teszt tárgy", body="Kedves Ügyfelünk! Törzs.", **extra):
        ti = {"account": "x@y.hu", "to": to, "subject": subject, "body": body}
        if action is not None:
            ti["action"] = action
        ti.update(extra)
        return {"tool_name": "mcp__email__messages", "tool_input": ti}

    # The read/manage half of the multiplexer is not a send: it must pass even at level 1.
    for action in ("search", "read", "mark_read", "mark_unread", "flag", "unflag",
                   "move", "archive", "trash"):
        code, _, _ = run_gate(store1, mux(action))
        check(f"email__messages action={action} passes at level 1 (not a send)", code == 0, f"exit={code}")
    # The send half is a send: denied at level 1, whatever the casing.
    for action in ("new", "reply", "forward", "NEW", "Reply"):
        code, _, _ = run_gate(store1, mux(action))
        check(f"email__messages action={action} is DENIED at level 1 (it is a send)", code == 2, f"exit={code}")
    # Fail-closed on doubt: no action, or one we cannot read, counts as a send.
    code, _, _ = run_gate(store1, mux(None))
    check("email__messages without an action is DENIED (fail-closed)", code == 2, f"exit={code}")
    code, _, _ = run_gate(store1, {"tool_name": "mcp__email__messages", "tool_input": {"action": 42}})
    check("email__messages with a non-string action is DENIED (fail-closed)", code == 2, f"exit={code}")

    # level 2: denied without an approval, and the deny hands over the anchor;
    # the SAME call then passes against that approval, and only once.
    store2 = make_store(os.path.join(td, "mux2"), level=2)
    code, _, err = run_gate(store2, mux("new"))
    check("email__messages action=new at level 2 is DENIED without an approval", code == 2, f"exit={code}")
    anchor = anchor_from_stderr(err)
    check("the deny hands over a usable content anchor", bool(anchor), f"err={err[:200]!r}")
    if anchor:
        approve(store2, anchor)
        code, _, err = run_gate(store2, mux("new"))
        check("the same send passes against its approval", code == 0, f"exit={code} err={err[:200]!r}")
        code, _, err = run_gate(store2, mux("new"))
        check("the same send a second time is DENIED (one-shot consumption)", code == 2, f"exit={code}")

    # The four-field anchor still binds the recipient: an approval for this
    # letter must not release the same text to somebody else.
    store3 = make_store(os.path.join(td, "mux3"), level=2)
    _, _, err = run_gate(store3, mux("new", to="a@b.hu"))
    anchor3 = anchor_from_stderr(err)
    if anchor3:
        approve(store3, anchor3)
        code, _, _ = run_gate(store3, mux("new", to="idegen@masik.hu"))
        check("an approval for one recipient does NOT release the same text to another",
              code == 2, f"exit={code}")

    # EMAILMUXFOLLOWUP1111 (Dani's #2635 review, Samu 75811), measured on the
    # #2635 head before this fix: each row below passed at level 1.
    # F1: a decoy `operation` must not hide the `action` the server reads, in
    # either order, on both multiplexers.
    for ti_extra, label in (
        ({"operation": "search"}, "operation=search + action=new"),
        ({"operation": "read"}, "operation=read + action=new"),
    ):
        code, _, _ = run_gate(store1, mux("new", **ti_extra))
        check(f"email__messages {label} is DENIED (any op key names a send)", code == 2, f"exit={code}")
    code, _, _ = run_gate(store1, {"tool_name": "mcp__email__messages", "tool_input": {
        "action": "search", "operation": "reply", "to": "a@b.hu", "subject": "T", "body": "B."}})
    check("email__messages action=search + operation=reply is DENIED (the other order)", code == 2, f"exit={code}")
    code, _, _ = run_gate(store1, {"tool_name": "mcp__google-workspace__manage_email", "tool_input": {
        "operation": "read", "action": "send", "to": ["a@b.hu"], "subject": "T", "body": "B."}})
    check("manage_email operation=read + action=send is DENIED (any op key)", code == 2, f"exit={code}")
    # F2: draft:true is no exemption on this tool (measured for manage_email only).
    code, _, _ = run_gate(store1, mux("new", draft=True))
    check("email__messages action=new + draft:true is DENIED (no draft exemption here)", code == 2, f"exit={code}")
    # F3: an allow list of the measured reads -- any other operation is a send.
    for action in ("send_draft", "compose", "send", "reply_all", "reply-all", "Forward"):
        code, _, _ = run_gate(store1, mux(action))
        check(f"email__messages unknown/send action={action} is DENIED (allow list)", code == 2, f"exit={code}")
    code, _, _ = run_gate(store1, mux("read", operation="search"))
    check("email__messages two read ops still pass", code == 0, f"exit={code}")
    code, _, _ = run_gate(store1, {"tool_name": "mcp__email__messages", "tool_input": {
        "operation": "search", "action": ["new"], "to": "a@b.hu", "subject": "T", "body": "B."}})
    check("email__messages a non-string action next to a read operation is DENIED (closed)", code == 2, f"exit={code}")

    # Control, so the narrow name test is proven narrow: a CHAT server's
    # `messages` tool is not a mail tool and must stay untouched, even at level 1.
    code, _, _ = run_gate(store1, {"tool_name": "mcp__slack__messages",
                                   "tool_input": {"action": "new", "channel": "#x", "text": "szia"}})
    check("a chat server's messages tool is NOT gated as mail (mcp__slack__messages)",
          code == 0, f"exit={code}")

# graph-mail.ts --signature / --reply-to are the sender's own flags (it anchors
# them itself, sender_check.py): a literal signed or threaded send of THIS
# project's sender is passed through like --html, an unknown flag still is not.
_gm_spec = importlib.util.spec_from_file_location("eag_gm_flags", GATE)
_gm = importlib.util.module_from_spec(_gm_spec)
_gm_spec.loader.exec_module(_gm)
if os.path.realpath(_gm._ROOT) == _gm._ROOT:
    _gm_base = (f"npx tsx {_gm._ROOT}/scripts/graph-mail.ts send --to a@b.hu "
                "--subject 'Teszt' --body 'Kedves Ugyfel!'")
    for extra, want in ((" --signature", True), (" --reply-to AAMkAGI-orig", True),
                        (" --signature --reply-to AAMkAGI-orig", True), (" --reply-to=AAMkAGI-orig", True),
                        (" --reply-to --signature", False), (" --nonsense", False)):
        check(f"graph-mail canonical send with{extra}: {'passed through' if want else 'not canonical'}",
              _gm.canonical_sender_send(_gm_base + extra, "/") is want)
else:
    print("  [SKIP] graph-mail canonical-flag check: the checkout path runs through a symlink")

# --- APPROVALPRECHECK1122: the copy audit runs BEFORE the consume -----------
# Claude Code starts the copy gate and this gate in parallel, and a deny by one
# does not stop the other's side effect: a letter the copy gate refused had
# already used up its approval here. Negative control (asked for by the owner's
# operator): a letter the copy audit refuses, at level 2, with a LIVE matching
# approval, is DENIED and the approval is still UNCONSUMED afterwards.
def unconsumed_rows(store):
    con = sqlite3.connect(os.path.join(store, "claudeclaw.db"))
    n = con.execute("SELECT COUNT(*) FROM approvals WHERE category='email_send' AND consumed_at IS NULL").fetchone()[0]
    con.close()
    return n


def write_copy_rules(store, value):
    with open(os.path.join(store, "outgoing-copy-gate-rules.json"), "w", encoding="utf-8") as fh:
        fh.write(value if isinstance(value, str) else json.dumps(value))


with tempfile.TemporaryDirectory() as td:
    cases = (
        ("an em dash", mcp_send(body="Kedves Ügyfelünk! Törzs — vége."), {"no_name_rule": True}),
        ("missing Hungarian accents", mcp_send(subject="Koszonjuk",
                                               body="Koszonom a levelet, udvozlettel es tehat holnap kuldom."),
         {"no_name_rule": True}),
        ("a forbidden name (store rules)", mcp_send(body="Kedves Rossz Nev! Törzs."),
         {"bad_name_patterns": ["Rossz Nev"], "correction": "Jó Név"}),
        ("an INVALID rules file", mcp_send(), "{not json"),
        ("an em dash on the Bash path", {"tool_name": "Bash", "tool_input": {
            "command": 'sendmail --to a@b.hu --subject "Bash tárgy" --body "Bash törzs — vége."'}},
         {"no_name_rule": True}),
    )
    for i, (label, payload, rules) in enumerate(cases):
        store = make_store(os.path.join(td, f"pre{i}"), level=2)
        write_copy_rules(store, rules)
        approve(store, gate_anchor_of(payload))
        code, out, err = run_gate(store, payload)
        check(f"APPROVALPRECHECK1122: {label} + a live approval at level 2 -> DENIED by the approval gate",
              code == 2 and "KIMENO-SZOVEG" in err, f"exit={code} err={err[:200]!r}")
        check(f"APPROVALPRECHECK1122: {label} -> the approval is still UNCONSUMED",
              unconsumed_rows(store) == 1, f"unconsumed={unconsumed_rows(store)}")
        check(f"APPROVALPRECHECK1122: {label} -> the deny says the approval was not used",
              "NEM lett felhasznalva" in err, f"err={err[-200:]!r}")

    # Positive case: a clean letter with its approval still consumes exactly once.
    store = make_store(os.path.join(td, "pre-clean"), level=2)
    write_copy_rules(store, {"no_name_rule": True})
    approve(store, gate_anchor_of(mcp_send()))
    code, out, err = run_gate(store, mcp_send())
    check("APPROVALPRECHECK1122: a clean letter with its approval -> ALLOWED and consumed",
          code == 0 and "felhasznalva" in out and unconsumed_rows(store) == 0, f"exit={code} err={err[:200]!r}")
    code, _, err = run_gate(store, mcp_send())
    check("APPROVALPRECHECK1122: ... exactly once (the replay is denied as used)",
          code == 2 and "FEL LETT HASZNALVA" in err, f"exit={code}")

    # A MISSING rules file passes, with the loud warning on the allow.
    store = make_store(os.path.join(td, "pre-norules"), level=2)
    approve(store, gate_anchor_of(mcp_send()))
    code, out, err = run_gate(store, mcp_send())
    check("APPROVALPRECHECK1122: a MISSING rules file -> allowed with the HIANYZIK warning, consumed",
          code == 0 and "HIANYZIK" in out and unconsumed_rows(store) == 0, f"exit={code} out={out[:200]!r}")

    # The standing path: a refused letter leaves no trace and sends nothing.
    store = make_store(os.path.join(td, "pre-standing"), level=2)
    write_copy_rules(store, {"no_name_rule": True})
    write_standing(store, {"recipients": ["dani@pelda.hu"]})
    activate_standing(store, "dani@pelda.hu")
    code, _, err = run_gate(store, mcp_send(to="dani@pelda.hu", body="Kedves Dani! Törzs — vége."))
    check("APPROVALPRECHECK1122: a refused letter to a live standing recipient -> DENIED, no trace written",
          code == 2 and "KIMENO-SZOVEG" in err
          and not os.path.exists(os.path.join(store, "email-standing-sends.log")), f"exit={code} err={err[:200]!r}")

# --- LEVELKAPUGOOGLE1201 (v1.56.0 8fd1d3f2 + c22d03ff, card ff8723f2 A6): the connector anchor names the
# original of a forward, reply-all, the reply_all/forward tool and the MCP attachments. Each row: an approval
# for one letter must not release the other one, and the other one's approval stays unconsumed.
print("\nLEVELKAPUGOOGLE1201: a connector approval covers only its own letter")
_CON = "mcp__claude_ai_Gmail__"
_con_cases = [
    ("forward m1 -> forward m2", {"tool_name": _CON + "forward", "tool_input": {"messageId": "m1", "to": ["a@b.hu"], "subject": "Továbbítás", "body": "Továbbítom a levelet."}},
     {"tool_name": _CON + "forward", "tool_input": {"messageId": "m2", "to": ["a@b.hu"], "subject": "Továbbítás", "body": "Továbbítom a levelet."}}),
    ("reply -> reply_all (same messageId and body)", {"tool_name": _CON + "reply", "tool_input": {"messageId": "m1", "subject": "Köszönöm", "body": "Köszönöm a levelet."}},
     {"tool_name": _CON + "reply_all", "tool_input": {"messageId": "m1", "subject": "Köszönöm", "body": "Köszönöm a levelet."}}),
    ("reply -> reply with replyAll", {"tool_name": _CON + "reply", "tool_input": {"messageId": "m1", "subject": "Köszönöm", "body": "Köszönöm a levelet."}},
     {"tool_name": _CON + "reply", "tool_input": {"messageId": "m1", "subject": "Köszönöm", "body": "Köszönöm a levelet.", "replyAll": True}}),
    ("reply_all m1 -> reply_all m2", {"tool_name": _CON + "reply_all", "tool_input": {"messageId": "m1", "subject": "Köszönöm", "body": "Köszönöm a levelet."}},
     {"tool_name": _CON + "reply_all", "tool_input": {"messageId": "m2", "subject": "Köszönöm", "body": "Köszönöm a levelet."}}),
]
with tempfile.TemporaryDirectory() as td:
    for i, (label, approved, other) in enumerate(_con_cases):
        store = make_store(os.path.join(td, f"con{i}"), level=2)
        approve(store, gate_anchor_of(approved))
        check(f"LEVELKAPUGOOGLE1201: {label}: the two anchors differ",
              gate_anchor_of(approved) != gate_anchor_of(other))
        code, _, err = run_gate(store, other)
        check(f"LEVELKAPUGOOGLE1201: {label}: the other letter is DENIED", code == 2, f"exit={code} err={err[:160]!r}")
        check(f"LEVELKAPUGOOGLE1201: {label}: the approval stays UNCONSUMED", unconsumed_rows(store) == 1)
        code, _, err = run_gate(store, approved)
        check(f"LEVELKAPUGOOGLE1201: {label}: its own letter is released once", code == 0 and unconsumed_rows(store) == 0,
              f"exit={code} err={err[:160]!r}")

    # An MCP attachment is hashed: swapping the file's bytes after the approval is another letter.
    att = os.path.join(td, "attachment.txt")
    with open(att, "w", encoding="utf-8") as fh:
        fh.write("first version")
    send = {"tool_name": "mcp__server-gmail-autoauth-mcp__send_email",
            "tool_input": {"to": ["a@b.hu"], "subject": "Teszt", "body": "Kedves Ügyfelünk! Csatolva.", "attachments": [att]}}
    store = make_store(os.path.join(td, "att"), level=2)
    approve(store, gate_anchor_of(send))
    with open(att, "w", encoding="utf-8") as fh:
        fh.write("second version")
    code, _, err = run_gate(store, send)
    check("LEVELKAPUGOOGLE1201: an MCP attachment swapped after the approval -> DENIED, approval unconsumed",
          code == 2 and unconsumed_rows(store) == 1, f"exit={code} err={err[:160]!r}")
    # A reference-form attachment object (a path/URL the MCP reads later) cannot be anchored: denied at once.
    ref = {"tool_name": "mcp__server-gmail-autoauth-mcp__send_email",
           "tool_input": {"to": ["a@b.hu"], "subject": "Teszt", "body": "Kedves Ügyfelünk! Csatolva.",
                          "attachments": [{"filename": "x.txt", "path": att, "content": "QQ=="}]}}
    store = make_store(os.path.join(td, "attref"), level=2)
    code, _, err = run_gate(store, ref)
    check("LEVELKAPUGOOGLE1201: a reference-form attachment object -> DENIED as unreadable", code == 2 and "nem inline" in err,
          f"exit={code} err={err[:160]!r}")

    # A reply_all/forward call with a key the anchor does not cover (an `id` naming the original) is unreadable.
    unk = {"tool_name": _CON + "forward", "tool_input": {"id": "m1", "to": ["a@b.hu"], "subject": "Továbbítás", "body": "Továbbítom a levelet."}}
    store = make_store(os.path.join(td, "unk"), level=2)
    approve(store, gate_anchor_of(_con_cases[0][1]))  # the readable forward the unanchored call would otherwise share an anchor with
    code, _, err = run_gate(store, unk)
    check("LEVELKAPUGOOGLE1201: a forward with an unanchored key -> DENIED, the forward approval stays unconsumed",
          code == 2 and unconsumed_rows(store) == 1, f"exit={code} err={err[:160]!r}")

    # A reply-all (or a reply_all/forward tool) never goes the standing-recipient route, whatever `to` says.
    for label, call in (("reply_all tool", {"tool_name": _CON + "reply_all", "tool_input": {"to": ["dani@pelda.hu"], "subject": "Köszönöm", "body": "Köszönöm a levelet."}}),
                        ("reply with replyAll", {"tool_name": _CON + "reply", "tool_input": {"to": ["dani@pelda.hu"], "subject": "Köszönöm", "body": "Köszönöm a levelet.", "replyAll": True}}),
                        ("reply with an empty replyAll", {"tool_name": _CON + "reply", "tool_input": {"to": ["dani@pelda.hu"], "subject": "Köszönöm", "body": "Köszönöm a levelet.", "replyAll": ""}})):
        store = make_store(os.path.join(td, "st-" + label.replace(" ", "-")), level=2)
        write_standing(store, {"recipients": ["dani@pelda.hu"]})
        activate_standing(store, "dani@pelda.hu")
        code, _, err = run_gate(store, call)
        check(f"LEVELKAPUGOOGLE1201: {label} to a live standing recipient -> DENIED, no standing trace",
              code == 2 and not os.path.exists(os.path.join(store, "email-standing-sends.log")), f"exit={code} err={err[:160]!r}")

print()
if failed:
    print(f"{len(failed)} FAILED: {failed}", file=sys.stderr)
    sys.exit(1)
print("All email-approval-gate tests passed.")
