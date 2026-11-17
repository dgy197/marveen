#!/usr/bin/env python3
"""Card 646f3f37 (S1): scripts/lib/vault_client.py, the signed vault read for Python callers.

The client must:
  - GET /api/vault/<id> on 127.0.0.1 with the shared token, X-Agent-Id (argument, else MARVEEN_AGENT_ID) and,
    when MARVEEN_AGENT_KEY_FILE names a valid key file, X-Agent-Key;
  - send unsigned (no error) for an unset, missing, unreadable, directory, wrong-mode or malformed key file;
  - keep the secret value, the token and the key out of every exception text and out of stderr;
  - not follow a redirect, percent-encode the id, and print only the value on stdout in the CLI.

Everything talks to a fake server on 127.0.0.1 (ephemeral port) with fake keys and a fake token; nothing reaches a
real dashboard. This process also refuses any non-loopback connect and the live CDP ports 18800/18899 before the
connect (Brainy 1769), and the self-test below proves the guard on a test-only blocked port, never on 18800.

Run:  python3 scripts/__tests__/vault-client.test.py
"""
import contextlib
import http.server
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'scripts', 'lib'))

# --- loopback-only socket guard (in this process), checked before any connect -------------------
_BANNED_PORTS = [18800, 18899]
_real_connect = socket.socket.connect


def _guarded_connect(self, address):
    host, port = address[0], address[1]
    if host not in ('127.0.0.1', '::1', 'localhost') or port in _BANNED_PORTS:
        raise PermissionError('test guard: connect to %s:%s refused' % (host, port))
    return _real_connect(self, address)


socket.socket.connect = _guarded_connect

import vault_client  # noqa: E402  (after the guard, so its own sockets are guarded too)

TOKEN = 'fake-dashboard-token-0123456789'
KEY = 'mvak_FAKEkey0123456789abcdefghijklmnopqrstuvwx'
VALUE = 'fake-secret-value-9f3a'
FAILS = []
N = [0]
SEEN = []
MODE = {'v': 'ok'}


def check(name, cond, detail=''):
    N[0] += 1
    if cond:
        print('PASS  ' + name)
    else:
        print('FAIL  ' + name + (('  -- ' + detail) if detail else ''))
        FAILS.append(name)


class Stub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        SEEN.append({'path': self.path, 'key': self.headers.get_all('X-Agent-Key'), 'auth': self.headers.get('Authorization'),
                     'agent': self.headers.get('X-Agent-Id')})
        if self.path.startswith('/redirected'):
            code, body, loc = 200, b'{"id":"x","value":"' + VALUE.encode() + b'"}', None
        elif MODE['v'] == 'ok':
            code, body, loc = 200, ('{"id":"x","value":"%s"}' % VALUE).encode(), None
        elif MODE['v'] == 'refused':
            # a server that echoes everything it received: the client must not carry it into an exception
            echo = (self.headers.get('X-Agent-Key') or '') + ' ' + (self.headers.get('Authorization') or '') + ' ' + VALUE
            code, body, loc = 403, ('{"error":"signed identity required %s"}' % echo).encode(), None
        elif MODE['v'] == 'missing':
            code, body, loc = 404, b'{"error":"Not found"}', None
        elif MODE['v'] == 'redirect':
            code, body, loc = 302, b'', '/redirected'
        elif MODE['v'] == 'novalue':
            code, body, loc = 200, b'{"id":"x","value":42}', None
        else:
            code, body, loc = 200, b'not json', None
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        if loc:
            self.send_header('Location', loc)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Stub)
PORT = srv.server_address[1]
assert PORT not in _BANNED_PORTS, 'ephemeral port collided with a banned port; rerun'
threading.Thread(target=srv.serve_forever, daemon=True).start()

SANDBOX = tempfile.mkdtemp(prefix='vaultclient.')
INST = os.path.join(SANDBOX, 'install')
KEYS = os.path.join(SANDBOX, 'keys')
os.makedirs(os.path.join(INST, 'store'))
os.makedirs(KEYS)
with open(os.path.join(INST, 'store', '.dashboard-token'), 'w') as f:
    f.write(TOKEN + '\n')


def keyfile(name, content, mode=0o600):
    p = os.path.join(KEYS, name)
    with open(p, 'w') as f:
        f.write(content)
    os.chmod(p, mode)
    return p


def set_env(key_file=None, agent=None, root=INST):
    for k in ('MARVEEN_AGENT_KEY_FILE', 'MARVEEN_AGENT_ID'):
        os.environ.pop(k, None)
    os.environ['MARVEEN_ROOT'] = root
    os.environ['WEB_PORT'] = str(PORT)
    if key_file is not None:
        os.environ['MARVEEN_AGENT_KEY_FILE'] = key_file
    if agent is not None:
        os.environ['MARVEEN_AGENT_ID'] = agent


def read(secret_id='x', **kw):
    """(value or None, exception text or None, stderr text)"""
    SEEN.clear()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            return vault_client.get_secret(secret_id, **kw), None, err.getvalue()
        except vault_client.VaultError as e:
            return None, str(e), err.getvalue()


def clean(*texts):
    blob = ' '.join(t or '' for t in texts)
    return TOKEN not in blob and KEY not in blob and VALUE not in blob


MODE['v'] = 'ok'

# 1. signed: valid key file -> X-Agent-Key, token, claimed agent
set_env(keyfile('valid', 'X-Agent-Key: %s\n' % KEY), agent='zz-agent')
v, e, se = read()
check('valid key file: value returned', v == VALUE and e is None, repr((v, e)))
check('valid key file: key, token and agent sent', SEEN and SEEN[0]['key'] == [KEY] and SEEN[0]['auth'] == 'Bearer ' + TOKEN
      and SEEN[0]['agent'] == 'zz-agent', repr(SEEN))
check('valid key file: nothing on stderr', se == '', repr(se))

# 2. the agent argument wins over MARVEEN_AGENT_ID; a bad agent name is refused before any request
v, e, se = read(agent='iroda')
check('agent argument overrides the environment', SEEN and SEEN[0]['agent'] == 'iroda', repr(SEEN))
v, e, se = read(agent='a b;c')
check('a bad agent name is refused, nothing sent', v is None and e is not None and not SEEN, repr((e, SEEN)))

# 3. unsigned for every unusable key file (and no key header at all), never an error
set_env(None, agent='zz-agent')
v, e, se = read()
check('no key file variable: unsigned read works', v == VALUE and SEEN[0]['key'] is None, repr((v, SEEN)))
cases = {
    'missing': os.path.join(KEYS, 'does-not-exist'),
    'directory': KEYS,
    'malformed': keyfile('malformed', 'Authorization: Bearer %s\n' % KEY),
    'extra-line': keyfile('extra', 'X-Agent-Key: %s\nX-Evil: 1\n' % KEY),
    'bad-chars': keyfile('badchars', 'X-Agent-Key: %s;rm\n' % KEY),
    'empty': keyfile('empty', ''),
    'wrong-mode': keyfile('mode644', 'X-Agent-Key: %s\n' % KEY, mode=0o644),
    'unreadable': keyfile('unreadable', 'X-Agent-Key: %s\n' % KEY, mode=0o000),
}
for name, path in cases.items():
    set_env(path, agent='zz-agent')
    v, e, se = read()
    check('key file %s: read goes out unsigned, no error' % name, v == VALUE and e is None and SEEN and SEEN[0]['key'] is None,
          repr((v, e, SEEN)))
    check('key file %s: no key or token in stderr' % name, clean(se), repr(se))
os.chmod(cases['unreadable'], 0o600)

# 4. failures carry no value, token or key, even when the server echoes them
set_env(keyfile('valid2', 'X-Agent-Key: %s\n' % KEY), agent='zz-agent')
MODE['v'] = 'refused'
v, e, se = read()
check('403: VaultError, no value', v is None and e is not None and 'refused' in e, repr((v, e)))
check('403: exception and stderr carry no token, key or value', clean(e, se), repr((e, se)))
MODE['v'] = 'missing'
v, e, se = read()
check('404: VaultError names not found', v is None and e is not None and 'not found' in e, repr((v, e)))
MODE['v'] = 'novalue'
v, e, se = read()
check('a value that is not a string is an error', v is None and e == 'unexpected answer', repr((v, e)))
MODE['v'] = 'garbage'
v, e, se = read()
check('a non-JSON answer is an error', v is None and e == 'unexpected answer', repr((v, e)))
MODE['v'] = 'redirect'
v, e, se = read()
check('a redirect is not followed (no token carried off)', v is None and e is not None and len(SEEN) == 1, repr((v, e, SEEN)))
check('a redirect: no value in the exception', clean(e, se), repr((e, se)))
MODE['v'] = 'ok'

# 5. id handling
v, e, se = read('a/b c')
check('the id is percent-encoded into one path segment', SEEN and SEEN[0]['path'] == '/api/vault/a%2Fb%20c', repr(SEEN))
for bad in ('', '   ', 'x' * 201):
    v, e, se = read(bad)
    check('an empty or over-long id is refused before any request (%d chars)' % len(bad), v is None and e is not None and not SEEN, repr((e, SEEN)))

# 6. token problems: missing / empty / malformed token file
for label, content in (('missing', None), ('empty', '\n'), ('malformed', 'tok en\n')):
    root = os.path.join(SANDBOX, 'root-' + label)
    os.makedirs(os.path.join(root, 'store'))
    if content is not None:
        with open(os.path.join(root, 'store', '.dashboard-token'), 'w') as f:
            f.write(content)
    set_env(None, root=root)
    v, e, se = read()
    check('%s token file: VaultError, nothing sent' % label, v is None and e is not None and not SEEN, repr((e, SEEN)))
set_env(None)
os.environ['WEB_PORT'] = '99999'
v, e, se = read()
check('a bad WEB_PORT is refused, nothing sent', v is None and e is not None and not SEEN, repr((e, SEEN)))

# 7. build_headers is pure
h = vault_client.build_headers('t', 'a', 'k')
check('build_headers: all three', h['Authorization'] == 'Bearer t' and h['X-Agent-Id'] == 'a' and h['X-Agent-Key'] == 'k', repr(h))
h = vault_client.build_headers('t')
check('build_headers: token only', 'X-Agent-Id' not in h and 'X-Agent-Key' not in h, repr(h))

# 8. CLI: the value alone on stdout; failures on stderr, rc 1, nothing leaked
CLI = os.path.join(ROOT, 'scripts', 'lib', 'vault_client.py')


def cli(args, key_file=None, root=INST):
    SEEN.clear()
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': SANDBOX, 'MARVEEN_ROOT': root, 'WEB_PORT': str(PORT),
           'MARVEEN_AGENT_ID': 'zz-agent'}
    if key_file:
        env['MARVEEN_AGENT_KEY_FILE'] = key_file
    return subprocess.run([sys.executable, CLI] + args, env=env, capture_output=True, text=True, timeout=60)


r = cli(['x'], key_file=os.path.join(KEYS, 'valid2'))
check('CLI: value on stdout, nothing else', r.returncode == 0 and r.stdout == VALUE and r.stderr == '', repr((r.returncode, r.stdout, r.stderr)))
check('CLI: the key went out as a header', SEEN and SEEN[0]['key'] == [KEY], repr(SEEN))
MODE['v'] = 'refused'
r = cli(['x'], key_file=os.path.join(KEYS, 'valid2'))
check('CLI refused: rc 1, empty stdout, no secret in stderr', r.returncode == 1 and r.stdout == '' and clean(r.stderr), repr((r.returncode, r.stdout, r.stderr)))
MODE['v'] = 'ok'
r = cli([])
check('CLI without an id: usage, rc 2', r.returncode == 2 and r.stdout == '', repr((r.returncode, r.stdout)))
r = cli(['x'], root=os.path.join(SANDBOX, 'root-missing'))
check('CLI without a token file: rc 2, empty stdout', r.returncode == 2 and r.stdout == '' and clean(r.stderr), repr((r.returncode, r.stdout, r.stderr)))

# 9. the guard itself (self-test on a test-only blocked port, never the live CDP port)
_BANNED_PORTS.append(PORT + 1 if PORT + 1 < 65535 else PORT - 1)
blocked = _BANNED_PORTS[-1]
try:
    socket.create_connection(('127.0.0.1', blocked), timeout=1)
    check('guard: a banned loopback port is refused', False, 'connect was not refused')
except PermissionError:
    check('guard: a banned loopback port is refused', True)
except OSError as ex:
    check('guard: a banned loopback port is refused', False, repr(ex))
try:
    socket.create_connection(('192.0.2.1', 80), timeout=1)
    check('guard: a non-loopback host is refused', False, 'connect was not refused')
except PermissionError:
    check('guard: a non-loopback host is refused', True)
except OSError as ex:
    check('guard: a non-loopback host is refused', False, repr(ex))

srv.shutdown()
shutil.rmtree(SANDBOX, ignore_errors=True)
print('\n%d checks, %d failed' % (N[0], len(FAILS)))
sys.exit(1 if FAILS else 0)
