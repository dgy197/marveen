"""Send key for the scripts that POST /api/messages themselves (card c83bbcd2 N1).

agent-msg.sh and marveen_api.py sign with the key file named by MARVEEN_AGENT_KEY_FILE. The watcher and gate
scripts (memoria_heartbeat_gate.py, garmin_run_gate.py, hook-load-watch.py, disk-free-watch.py) build their own
urllib request, so they sent unsigned. This module gives them the same key, read the same way:

- the path comes ONLY from MARVEEN_AGENT_KEY_FILE (the launcher's choice: the schedule runner names the task
  agent's file, channels.sh the main agent's), never from an argument;
- the file is opened and checked by marveen_api.load_key_file (O_NOFOLLOW, regular, own uid, 0600, <= 256 bytes)
  and must hold exactly one "X-Agent-Key: <key>" line;
- the key is used only when the file belongs to the claimed sender (its name is store/.agent-keys/<id>): the
  server verifies a key against `from`, so another principal's key would turn today's `unsigned` into a
  `mismatch`;
- anything else returns None: the caller sends unsigned, as before, and exactly ONE warning line goes to
  stderr. The line names the script and the reason, never the path or any file content.

The key is returned to the caller for a request header: it is in no argv, log line or exception text.
"""
import contextlib
import importlib.util
import io
import os
import sys

KEY_FILE_ENV = 'MARVEEN_AGENT_KEY_FILE'
WARN_PREFIX = 'WARN: no usable send key'
_LIB = None


def _marveen_api():
    global _LIB
    if _LIB is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'marveen_api.py')
        spec = importlib.util.spec_from_file_location('marveen_api_sender_key', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _LIB = mod
    return _LIB


def _warn(label, reason):
    print('%s (%s: %s); sending unsigned.' % (WARN_PREFIX, label, reason), file=sys.stderr)


def sender_key(sender, label):
    """The X-Agent-Key value for a message sent as `sender`, or None (send unsigned, one stderr line)."""
    path = os.environ.get(KEY_FILE_ENV) or ''
    if not path:
        _warn(label, KEY_FILE_ENV + ' is not set')
        return None
    if os.path.basename(path) != sender:
        _warn(label, 'the key file is not the sender\'s own')
        return None
    buf = io.StringIO()
    try:
        lib = _marveen_api()
        with contextlib.redirect_stderr(buf):
            raw = lib.load_key_file(path)
        line_re = lib.KEY_LINE_RE
    except Exception:  # the reader itself must never cost the message
        _warn(label, 'key reader unavailable')
        return None
    if raw is None:
        said = buf.getvalue().strip().splitlines()
        if said:
            # load_key_file's own refusal line (no path, no content): it is the one warning.
            print(said[0], file=sys.stderr)
        else:
            _warn(label, 'key file missing or unreadable')
        return None
    if raw.endswith('\n'):
        raw = raw[:-1]
    m = line_re.match(raw)
    if not m or '\n' in raw or '\r' in raw:
        _warn(label, 'key file malformed')
        return None
    return m.group(1)


def add_key_header(req, sender, label):
    """Put the sender's key on a urllib Request; True if it was added."""
    key = sender_key(sender, label)
    if key:
        req.add_header('X-Agent-Key', key)
        return True
    return False
