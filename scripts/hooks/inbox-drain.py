#!/usr/bin/env python3
"""UserPromptSubmit hook: PULL the MAIN agent's inter-agent inbox into context.

The main agent's channel session is effectively always busy, so the message
router cannot reliably tmux-inject inter-agent messages into it -- they stall as
'pending' (the ~1h silent-delivery incidents). This hook delivers them the other
way: on each main-agent turn it calls the dashboard
  POST /api/agents/<main>/drain-inbox
which ATOMICALLY claims the pending messages and returns them ALREADY WRAPPED
(the trusted/untrusted/channel-inbound security framing is single-sourced in TS
-- never duplicated here), and prints them so they enter the agent's context.

Main-agent ONLY: agent_id is derived from the session cwd; sub-agents keep the
router's tmux-push path (draining them here too would double-deliver). The
router skips main-agent delivery, so this is the main agent's sole inbound path.
Never blocks the prompt (always exit 0); a drain error just retries next turn.
"""
import sys
import os
import json
import re
import signal
import subprocess
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ledger_lib  # noqa: E402
import command_prompt  # noqa: E402


def _web_port():
    """Dashboard port: WEB_PORT env, then the install .env, default 3420. Never
    hardcode an install-specific value (distribution rule)."""
    v = os.environ.get("WEB_PORT")
    if v and v.strip().isdigit():
        return v.strip()
    try:
        with open(os.path.join(ledger_lib._install_dir(), ".env")) as f:
            for line in f:
                if line.startswith("WEB_PORT="):
                    p = line.split("=", 1)[1].strip()
                    if p.isdigit():
                        return p
    except Exception:
        pass
    return "3420"


_MOD_DIR_RE = re.compile(r"^[0-9a-f]{12}$")
_MOD_TIMEOUT_S = 4


def _elohivas_script():
    """Path of the elohivas mod's hooks/elohivas.py, or None. ONE source only:
    env CLAUDE_CODE_PLUGIN_DIRS (colon separated). The element must resolve to
    <install>/store/mods/elohivas/<12 lowercase hex> of THIS install, and
    hooks/elohivas.py in it must be a regular file, not a symlink. No REGISTRY
    fallback: no match means no call."""
    raw = os.environ.get("CLAUDE_CODE_PLUGIN_DIRS") or ""
    roots = [os.path.realpath(d) for d in ledger_lib._install_dirs()]
    for elem in raw.split(":"):
        elem = elem.strip()
        if not elem:
            continue
        moddir = os.path.realpath(elem)
        parent, name = os.path.split(moddir)
        if not _MOD_DIR_RE.match(name):
            continue
        if not any(parent == os.path.join(r, "store", "mods", "elohivas") for r in roots):
            continue
        script = os.path.join(moddir, "hooks", "elohivas.py")
        # realpath(script) == script also rules out a symlinked hooks/ dir
        if os.path.islink(script) or not os.path.isfile(script) or os.path.realpath(script) != script:
            continue
        return script
    return None


def _drained_blocks(session_id, text):
    """Extra context blocks from the elohivas mod for the drained text, or "".
    Any failure (no mod, timeout, non-zero exit, broken pipe, ...) yields ""."""
    try:
        script = _elohivas_script()
        if not script:
            return ""
        stdin = json.dumps({"session_id": session_id, "text": text}).encode("utf-8")
        # own session: on a timeout the whole group dies, so a grandchild that
        # holds the stdout pipe cannot stretch the wait past the 4 s
        proc = subprocess.Popen(
            ["/usr/bin/python3", "-E", "-s", script, "--event", "drained-blocks"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            # communicate() swallows a BrokenPipe on stdin (a mod that ignores it)
            out, _ = proc.communicate(stdin, timeout=_MOD_TIMEOUT_S)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
            try:
                proc.communicate(timeout=1)
            except BaseException:
                pass
            return ""
        if proc.returncode != 0:
            return ""
        return out.decode("utf-8")
    except BaseException:
        return ""


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        sys.exit(0)

    agent_id = ledger_lib.agent_id_from_payload(payload)
    if agent_id != ledger_lib.main_agent_id():
        sys.exit(0)  # sub-agents are delivered by the router push path
    if command_prompt.command_block(payload.get("prompt") or "") is not None:
        sys.exit(0)  # the command hook may block this prompt: do not drain into it

    try:
        token_path = os.path.join(ledger_lib._install_dir(), "store", ".dashboard-token")
        with open(token_path) as f:
            token = f.read().strip()
        if not token:
            sys.exit(0)
        url = "http://127.0.0.1:%s/api/agents/%s/drain-inbox" % (_web_port(), agent_id)
        req = urllib.request.Request(
            url,
            data=b"{}",
            method="POST",
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.load(resp)
        text = (data or {}).get("text") or ""
        if text:
            # UserPromptSubmit hook stdout is prepended to the agent's context.
            sys.stdout.write(text)
            sys.stdout.write("\n")
            sys.stdout.flush()  # the claimed messages are out BEFORE the mod runs
            blocks = _drained_blocks(payload.get("session_id") or "", text)
            if blocks:
                sys.stdout.write(blocks)
                sys.stdout.flush()
    except Exception:
        pass  # never block the prompt on a drain error -- the next turn retries

    sys.exit(0)


if __name__ == "__main__":
    main()
