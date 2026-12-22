#!/usr/bin/env python3
"""UserPromptSubmit hook: PULL the MAIN agent's inter-agent inbox into context.

The main agent's channel session is effectively always busy, so the message
router cannot reliably tmux-inject inter-agent messages into it -- they stall as
'pending' (the ~1h silent-delivery incidents). This hook delivers them the other
way: on each main-agent turn it runs a reserve + acknowledge protocol against
the dashboard endpoint /api/agents/<main>/drain-inbox (protocol 2):
  1. GET            -> the server states {"protocol": 2}; anything else and the
                       hook stops WITHOUT a POST (old server: nothing consumed)
  1b. POST ack S    -> only when an earlier run left a saved receipt S (below):
                       it is sent again BEFORE anything is reserved
  2. POST reserve   -> {"count": N, "text": "...", "receipt": R}; the server
                       LEASES the messages to this receipt for a short time
  3. print text     -> ALREADY WRAPPED (the trusted/untrusted/channel-inbound
                       security framing is single-sourced in TS -- never
                       duplicated here); flush
  3b. mod blocks    -> the elohivas mod's extra context blocks (card 7a9e6c75),
                       if the mod is installed; flush
  3c. save R        -> R goes to a 0600 file under store/ (card ff8723f2, B2)
  4. POST ack R     -> only after text AND blocks are flushed; the messages are
                       then marked delivered, and the saved file is removed
Delivery is AT-LEAST-ONCE: if the print or the ack fails, or the ack is lost,
the messages stay pending. A lost ACK is repaired by step 1b of the NEXT run
(the server honours a receipt whose lease lapsed, as long as nobody reserved
the rows again), so the same messages are not handed out twice; only when the
receipt file is missing too (the run died between the flush and the save) do
the rows come round again, with the server's redelivery note. A message is
never dropped for a failed ack; at worst it repeats.

Main-agent ONLY: agent_id is derived from the session cwd; sub-agents keep the
router's tmux-push path (draining them here too would double-deliver). The
router skips main-agent delivery, so this is the main agent's sole inbound path.
Never blocks the prompt (always exit 0); a drain error just retries next turn.

Time budget (the hook's timeout in .claude/settings.json is 15 s, the server
lease 30 s): one 8 s monotonic budget covers every HTTP request (GET, saved ACK,
reserve, ACK); the elohivas mod runs inside its own 4 s kill-timer (plus at most
1 s to reap it). Worst case: 8 + 4 + 1 = 13 s. An ACK that finds the 8 s gone
after a slow mod is simply skipped: the saved receipt is sent by the next run.
"""
import sys
import os
import re
import json
import stat
import time
import signal
import subprocess
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ledger_lib  # noqa: E402
import command_prompt  # noqa: E402

PROTOCOL = 2
TOTAL_BUDGET_SECONDS = 8.0
MIN_REMAINING_SECONDS = 0.05
_RECEIPT_RX = re.compile(r"^[0-9a-f]{64}$")

# The receipt of a printed batch whose ACK is not confirmed yet. Only the
# receipt and a timestamp live in it; it is never logged or printed.
ACK_FILE_NAME = ".inbox-drain-ack.json"
_ACK_FILE_MAX_BYTES = 512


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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the bearer credential goes to the dashboard URL
    only, never to whatever a 3xx points at (a 3xx becomes an HTTPError)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener():
    return urllib.request.build_opener(_NoRedirect())


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _valid_protocol(data):
    return isinstance(data, dict) and _is_int(data.get("protocol")) and data.get("protocol") == PROTOCOL


def _valid_reserve(data):
    """True when a reserve reply satisfies the protocol exactly."""
    if not _valid_protocol(data):
        return False
    count = data.get("count")
    text = data.get("text")
    receipt = data.get("receipt")
    if not _is_int(count) or not 0 <= count <= 10:
        return False
    if not isinstance(text, str):
        return False
    if count > 0:
        return bool(text) and isinstance(receipt, str) and bool(_RECEIPT_RX.match(receipt))
    return text == "" and receipt is None


def _valid_ack_reply(data):
    """True when an ACK reply is the protocol's {"protocol": 2, "acknowledged": N}."""
    return _valid_protocol(data) and _is_int(data.get("acknowledged")) and data.get("acknowledged") >= 0


def _ack_file_path():
    return os.path.join(ledger_lib._install_dir(), "store", ACK_FILE_NAME)


def _save_pending_ack(path, receipt):
    """Write the receipt to the 0600 file, atomically (temp + rename). The temp
    file is created with O_EXCL | O_NOFOLLOW, so a planted symlink at its name
    is refused, and the rename replaces whatever stands at `path` (a symlink
    there is replaced, not followed). The directory is never created. Returns
    True when the file is in place; any failure just returns False."""
    tmp = "%s.%d.tmp" % (path, os.getpid())
    created = False
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, 0o600)
        created = True
        try:
            f = os.fdopen(fd, "w")
        except BaseException:
            os.close(fd)
            raise
        with f:
            f.write(json.dumps({"receipt": receipt, "ts": int(time.time())}, separators=(",", ":")))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        return True
    except Exception:
        if created:
            try:
                os.unlink(tmp)
            except Exception:
                pass
        return False


def _load_pending_ack(path):
    """The saved receipt, or None. Nothing but a regular file of this user with
    mode 0600, at most 512 bytes, holding exactly {"receipt": <64 hex>, "ts":
    <int>} counts: a missing, symlinked, foreign, loose-mode or malformed file
    is ignored (the next save overwrites it)."""
    fd = None
    try:
        # O_NONBLOCK: a FIFO planted at the receipt path must not block the hook on open
        # (card ff8723f2, BE-4); it is not a regular file and is ignored below.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None
        if (st.st_mode & 0o077) != 0 or st.st_size > _ACK_FILE_MAX_BYTES:
            return None
        data = json.loads(os.read(fd, _ACK_FILE_MAX_BYTES + 1).decode("utf-8"))
        if not isinstance(data, dict) or set(data.keys()) != {"receipt", "ts"}:
            return None
        receipt, ts = data["receipt"], data["ts"]
        if not isinstance(receipt, str) or not _RECEIPT_RX.match(receipt):
            return None
        if not _is_int(ts) or ts <= 0 or ts > time.time() + 3600:
            return None
        return receipt
    except Exception:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass


def _clear_pending_ack(path, receipt):
    """Remove the file, but only while it still holds THIS receipt (a later run
    may have saved a newer one)."""
    try:
        if _load_pending_ack(path) == receipt:
            os.unlink(path)
    except Exception:
        pass


def _request(opener, url, headers, body, deadline, clock):
    """One HTTP request with the remaining time budget as its timeout. Returns
    the decoded JSON, or None when the request was skipped or failed."""
    remaining = deadline - clock()
    if remaining <= MIN_REMAINING_SECONDS:
        return None
    req = urllib.request.Request(
        url,
        data=body,
        method="POST" if body is not None else "GET",
        headers=headers,
    )
    with opener.open(req, timeout=remaining) as resp:
        raw = resp.read()
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    # Never logged: the body may carry message text.


def _ack(opener, url, headers, receipt, deadline, clock):
    """POST the ACK for `receipt`. True when the server SETTLED it: a valid
    protocol-2 reply (whatever it acknowledged, 0 included: the receipt is
    spent or superseded then) or a 400 (the server will never accept it).
    False when the outcome is unknown: budget gone, transport error, any other
    HTTP status, an unreadable reply. The receipt is kept for the next run then."""
    body = json.dumps({"protocol": PROTOCOL, "action": "ack", "receipt": receipt}, separators=(",", ":")).encode("utf-8")
    try:
        reply = _request(opener, url, headers, body, deadline, clock)
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            e.close()
        except Exception:
            pass
        return code == 400
    except Exception:
        return False
    return _valid_ack_reply(reply)


def drain(agent_id, token, port, opener, out, clock, session_id="", ack_path=None, mod=None):
    """Reserve, print, acknowledge. One monotonic budget covers every request.
    Nothing here raises to the caller and nothing is logged; an incomplete run
    simply leaves the lease to expire and the saved receipt for the next run."""
    try:
        if mod is None:
            mod = _drained_blocks
        deadline = clock() + TOTAL_BUDGET_SECONDS
        url = "http://127.0.0.1:%s/api/agents/%s/drain-inbox" % (port, agent_id)
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}

        # 1. Negotiation. No protocol-2 answer: no stdout, no POST (the saved
        # receipt, if any, stays for a server that speaks the protocol again).
        hello = _request(opener, url, headers, None, deadline, clock)
        if not _valid_protocol(hello):
            return

        # 1b. A receipt an earlier run printed but could not acknowledge goes
        # FIRST, so those rows are closed before anything is reserved. If the
        # outcome is unknown (server trouble, no time left), stop here: reserving
        # now could hand the same rows out a second time.
        if ack_path:
            saved = _load_pending_ack(ack_path)
            if saved is not None:
                if not _ack(opener, url, headers, saved, deadline, clock):
                    return
                _clear_pending_ack(ack_path, saved)

        # 2. Reserve.
        reserve_body = json.dumps({"protocol": PROTOCOL, "action": "reserve"}, separators=(",", ":")).encode("utf-8")
        batch = _request(opener, url, headers, reserve_body, deadline, clock)
        if not _valid_reserve(batch) or batch["count"] == 0:
            return

        # 3. Print. Deliberately NOT in a finally: a failed print must not ack.
        out.write(batch["text"])
        out.write("\n")
        out.flush()  # the reserved messages are out BEFORE the mod runs
        extra = mod(session_id, batch["text"])
        if extra:
            out.write(extra)
            out.flush()

        # 3c. Save the receipt before the ACK, so a lost ACK is sent again by
        # the next run. A failed save is not fatal: the ACK still goes.
        if ack_path:
            _save_pending_ack(ack_path, batch["receipt"])

        # 4. Acknowledge, only after a successful flush of everything printed.
        if _ack(opener, url, headers, batch["receipt"], deadline, clock) and ack_path:
            _clear_pending_ack(ack_path, batch["receipt"])
    except Exception:
        pass  # never block the prompt on a drain error -- the next turn retries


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
        port = _web_port()
        opener = _build_opener()
        drain(agent_id, token, port, opener, sys.stdout, time.monotonic,
              session_id=payload.get("session_id") or "", ack_path=_ack_file_path())
    except Exception:
        pass  # never block the prompt on a drain error -- the next turn retries

    sys.exit(0)


if __name__ == "__main__":
    main()
