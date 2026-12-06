#!/usr/bin/env python3
"""The scripts that POST /api/messages themselves sign with the sender's key (card c83bbcd2 N1).

scripts/lib/sender_key.py and its four callers (memoria_heartbeat_gate.py, garmin_run_gate.py, hook-load-watch.py,
disk-free-watch.py). Checked on the constructed urllib Request, never on a live send: urlopen and the notify.sh
subprocess are replaced in-process, and a loopback-only socket guard (that also refuses 18800/18899 before the
connect) stands behind them in case anything slips through.

  - a valid key file that belongs to the sender -> X-Agent-Key header, no warning;
  - unset variable, missing file, wrong mode, another sender's file, malformed file -> no header, the message still
    goes out, exactly ONE stderr line, which carries neither the key nor the path;
  - the key is in no argv (the notify.sh call is recorded) and in no output;
  - disk-free-watch sends as the configured MAIN_AGENT_ID, not a hard-coded "marveen".

Run (from the worktree root, without an inherited key path):
  env -u MARVEEN_AGENT_KEY_FILE python3 -I -B scripts/__tests__/sender-key-scripts.test.py
"""
import contextlib
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)

_BANNED_PORTS = (18800, 18899, 18997)
_real_connect = socket.socket.connect


def _guarded_connect(self, address):
    host, port = address[0], address[1]
    if host not in ('127.0.0.1', '::1', 'localhost') or port in _BANNED_PORTS:
        raise PermissionError('test guard: connect to %s:%s refused' % (host, port))
    return _real_connect(self, address)


socket.socket.connect = _guarded_connect

FAILS = []
KEY = 'mvak_TESTONLYkey0123456789abcdefghijklmnopq'


def check(name, cond, detail=''):
    print(('  ok   ' if cond else '  FAIL ') + name + ('' if cond else ' -- ' + detail))
    if not cond:
        FAILS.append(name)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def key_file(d, owner, mode=0o600, text=None):
    path = os.path.join(d, owner)
    with open(path, 'w') as fh:
        fh.write(text if text is not None else 'X-Agent-Key: %s\n' % KEY)
    os.chmod(path, mode)
    return path


def header(req):
    # urllib stores header names capitalize()d ("X-agent-key"): compare case-insensitively.
    return {k.lower(): v for k, v in req.header_items()}.get('x-agent-key')


def run_capture(fn):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        out = fn()
    return out, err.getvalue()


def set_key_env(path):
    if path is None:
        os.environ.pop('MARVEEN_AGENT_KEY_FILE', None)
    else:
        os.environ['MARVEEN_AGENT_KEY_FILE'] = path


def selftest_guard():
    s = socket.socket()
    try:
        s.connect(('127.0.0.1', 18997))
        check('socket guard refuses a banned loopback port', False, 'connected')
    except PermissionError:
        check('socket guard refuses a banned loopback port', True)
    finally:
        s.close()


def cases_module():
    print('sender_key.py')
    sk = load('sender_key_t', os.path.join(SCRIPTS, 'lib', 'sender_key.py'))
    with tempfile.TemporaryDirectory() as d:
        good = key_file(d, 'boss')
        variants = [
            ('valid own file', good, 'boss', KEY, 0),
            ('variable unset', None, 'boss', None, 1),
            ('file missing', os.path.join(d, 'nobody'), 'nobody', None, 1),
            ('another sender\'s file', good, 'hook-load-watch', None, 1),
            ('mode 0644', key_file(d, 'loose', 0o644), 'loose', None, 1),
            ('malformed', key_file(d, 'bad', 0o600, 'X-Agent-Key: %s\nX-Other: 1\n' % KEY), 'bad', None, 1),
        ]
        for name, path, sender, want, lines in variants:
            set_key_env(path)
            got, err = run_capture(lambda: sk.sender_key(sender, 'unit'))
            check('%s: key %s' % (name, 'returned' if want else 'withheld'), got == want, repr(got is not None))
            check('%s: %d stderr line(s)' % (name, lines), len(err.splitlines()) == lines, repr(err))
            check('%s: no key, no path in stderr' % name, KEY not in err and d not in err, repr(err))
    set_key_env(None)


def cases_wiring():
    print('the four callers: add_send_key on a constructed Request')
    mods = {
        'memoria_heartbeat_gate': load('mhg_t', os.path.join(SCRIPTS, 'memoria_heartbeat_gate.py')),
        'garmin_run_gate': load('grg_t', os.path.join(SCRIPTS, 'garmin_run_gate.py')),
        'hook-load-watch': load('hlw_t', os.path.join(SCRIPTS, 'hook-load-watch.py')),
        'disk-free-watch': load('dfw_t', os.path.join(SCRIPTS, 'disk-free-watch.py')),
    }
    with tempfile.TemporaryDirectory() as d:
        good = key_file(d, 'boss')
        for name, mod in mods.items():
            for label, path, want, lines in (('present', good, KEY, 0), ('missing', os.path.join(d, 'boss-x'), None, 1)):
                set_key_env(path if label == 'present' else os.path.join(d, 'gone', 'boss'))
                req = urllib.request.Request('http://127.0.0.1:9/api/messages', data=b'{}', method='POST')
                _, err = run_capture(lambda: mod.add_send_key(req, 'boss'))
                check('%s: header %s' % (name, label), header(req) == want, repr(header(req) is not None))
                check('%s (%s): %d stderr line(s), no key' % (name, label, lines),
                      len(err.splitlines()) == lines and KEY not in err, repr(err))
            src = open(mod.__file__, encoding='utf-8').read()
            check('%s: the send path calls add_send_key on its request' % name, 'add_send_key(req, ' in src)
    set_key_env(None)


class _Resp:
    def __init__(self, body):
        self.status, self._body = 200, body

    def read(self, n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def cases_disk_free_send():
    print('disk-free-watch.send: whole send path, urlopen and notify.sh replaced')
    dfw = load('dfw_send_t', os.path.join(SCRIPTS, 'disk-free-watch.py'))
    seen, argvs = [], []
    dfw.urllib.request.urlopen = lambda req, timeout=None: (seen.append(req), _Resp(b'{"id":1}'))[1]

    class _Done:
        returncode = 0

    dfw.subprocess.run = lambda argv, **kw: (argvs.append(list(argv)), _Done())[1]
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, 'store'))
        with open(os.path.join(root, 'store', '.dashboard-token'), 'w') as fh:
            fh.write('test-token-123\n')
        with open(os.path.join(root, '.env'), 'w') as fh:
            fh.write('WEB_PORT=1\nMAIN_AGENT_ID=boss\n')
        keys = os.path.join(root, 'store', '.agent-keys')
        os.makedirs(keys)
        set_key_env(key_file(keys, 'boss'))
        ok, err = run_capture(lambda: dfw.send('teszt', root))
        body = json.loads(seen[-1].data)
        check('send counted', ok is True)
        check('from/to = configured MAIN_AGENT_ID', (body['from'], body['to']) == ('boss', 'boss'), repr(body))
        check('X-Agent-Key header on the request', header(seen[-1]) == KEY)
        check('key not in the body', KEY not in seen[-1].data.decode())
        check('key in no subprocess argv', all(KEY not in ' '.join(a) for a in argvs), repr(argvs))
        check('no warning with a valid key', err == '', repr(err))
        set_key_env(os.path.join(keys, 'gone'))
        os.rename(os.path.join(keys, 'boss'), os.path.join(keys, 'gone-x'))
        set_key_env(os.path.join(keys, 'boss'))
        ok, err = run_capture(lambda: dfw.send('teszt', root))
        check('missing key: still sent', ok is True and len(seen) == 2)
        check('missing key: no header', header(seen[-1]) is None)
        check('missing key: one warning line', len(err.splitlines()) == 1, repr(err))
        os.remove(os.path.join(root, '.env'))
        run_capture(lambda: dfw.send('teszt', root))
        check('no .env: the product fallback "marveen"', json.loads(seen[-1].data)['from'] == 'marveen')
    set_key_env(None)


def cases_hook_load_watch_send():
    print('hook-load-watch.send: whole send path, urlopen replaced')
    hlw = load('hlw_send_t', os.path.join(SCRIPTS, 'hook-load-watch.py'))
    seen = []
    hlw.urllib.request.urlopen = lambda req, timeout=None: (seen.append(req), _Resp(b'{"id":7}'))[1]
    hlw.log = lambda msg: None
    os.environ.pop('HOOK_LOAD_WATCH_ALERT_DRYRUN', None)
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, 'store', '.agent-keys'))
        with open(os.path.join(root, 'store', '.dashboard-token'), 'w') as fh:
            fh.write('test-token-123\n')
        with open(os.path.join(root, '.env'), 'w') as fh:
            fh.write('MAIN_AGENT_ID=boss\n')
        hlw.ROOT = root
        set_key_env(key_file(os.path.join(root, 'store', '.agent-keys'), 'boss'))
        ok, err = run_capture(lambda: hlw.send('alert'))
        check('sent as the main agent with its key', ok and header(seen[-1]) == KEY and err == '', repr(err))
        with open(os.path.join(root, '.env'), 'w') as fh:
            fh.write('MAIN_AGENT_ID=boss\nSYSTEM_SENDER_IDS=hook-load-watch\n')
        ok, err = run_capture(lambda: hlw.send('alert'))
        check('as hook-load-watch: the main key is NOT sent (it would be a mismatch)',
              ok and header(seen[-1]) is None, repr(header(seen[-1]) is not None))
        check('as hook-load-watch: one warning line, no key', len(err.splitlines()) == 1 and KEY not in err, repr(err))
    set_key_env(None)


if __name__ == '__main__':
    set_key_env(None)
    selftest_guard()
    cases_module()
    cases_wiring()
    cases_disk_free_send()
    cases_hook_load_watch_send()
    if FAILS:
        print('FAILED: %d -- %s' % (len(FAILS), ', '.join(FAILS)))
        sys.exit(1)
    print('ALL OK')
