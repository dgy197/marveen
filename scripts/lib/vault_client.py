#!/usr/bin/env python3
"""vault_client.py -- read one vault secret through the dashboard, signed with the agent's send key.

Card 646f3f37 (S1). GET /api/vault/<id> on 127.0.0.1 with the shared dashboard token, the claimed agent
(X-Agent-Id) and, when MARVEEN_AGENT_KEY_FILE names a valid key file, the per-agent send key (X-Agent-Key),
so the dashboard can tell this agent from a bare shared-token caller. With VAULT_SIGNED_READS=enforce an
unsigned read is refused (403); in shadow mode it is answered as before.

The token and the key go out as request headers (never an argv); neither, and never the secret value, appears in
an exception text. The key file is vetted by scripts/lib/marveen_api.py (read_agent_key: regular file, our own uid,
mode 0600, at most 256 bytes, one "X-Agent-Key: <key>" line); an unusable file means an unsigned read, not an error.

Library:  get_secret(secret_id, agent=None, timeout=10) -> str     (raises VaultError)
CLI:      python3 scripts/lib/vault_client.py <secret-id>          (value to stdout only; exit 0 ok, 1 refused or
          not found or unreachable, 2 usage or no token)
"""
import importlib.util
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ROOT = '/Users/gyorgydecsi/marveen'
AGENT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$')
PORT_RE = re.compile(r'[0-9]{1,5}', re.ASCII)
MAX_ID_LEN = 200
MAX_BODY_BYTES = 1 << 20


class VaultError(Exception):
    """A read that did not return a value. The message never carries the value, the token or the key."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would forward every header, the token included, to a redirect target; the dashboard never redirects.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _root():
    return os.environ.get('MARVEEN_ROOT') or DEFAULT_ROOT


def _port():
    raw = os.environ.get('WEB_PORT', '3420')
    if PORT_RE.fullmatch(raw) is None or not 1 <= int(raw) <= 65535:
        raise VaultError('WEB_PORT must be digits only, 1-65535')
    return raw


def _read_token():
    path = os.path.join(_root(), 'store', '.dashboard-token')
    try:
        with open(path, encoding='utf-8') as f:
            token = f.read().strip()
    except (OSError, UnicodeDecodeError):
        raise VaultError('no readable dashboard token file')
    if not token or not re.fullmatch(r'[\x21-\x7e]+', token):
        raise VaultError('the dashboard token file is empty or malformed')
    return token


def _read_agent_key():
    """The send key from MARVEEN_AGENT_KEY_FILE, or None (unsigned). Never raises."""
    if not os.environ.get('MARVEEN_AGENT_KEY_FILE'):
        return None
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'marveen_api.py')
        spec = importlib.util.spec_from_file_location('_vault_client_marveen_api', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.read_agent_key()
    except Exception:
        return None


def build_headers(token, agent=None, key=None):
    """The request headers of one read. Pure: the caller supplies the token, the claimed agent and the key."""
    headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}
    if agent:
        headers['X-Agent-Id'] = agent
    if key:
        headers['X-Agent-Key'] = key
    return headers


def get_secret(secret_id, *, agent=None, timeout=10):
    """The value of one secret. Raises VaultError (message free of value, token and key) on any failure."""
    if not isinstance(secret_id, str) or not secret_id.strip() or len(secret_id) > MAX_ID_LEN:
        raise VaultError('secret id must be a non-empty string of at most %d characters' % MAX_ID_LEN)
    claimed = (agent or os.environ.get('MARVEEN_AGENT_ID') or '').strip()
    if claimed and not AGENT_RE.match(claimed):
        raise VaultError('the agent name is not a plain name')
    token = _read_token()
    key = _read_agent_key()
    url = 'http://127.0.0.1:%s/api/vault/%s' % (_port(), urllib.parse.quote(secret_id.strip(), safe=''))
    req = urllib.request.Request(url, headers=build_headers(token, claimed or None, key), method='GET')
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY_BYTES + 1)
    except urllib.error.HTTPError as e:
        if e.code == 403:
            raise VaultError('refused (HTTP 403)')
        if e.code == 404:
            raise VaultError('secret not found (HTTP 404)')
        raise VaultError('dashboard answered HTTP %d' % e.code)
    except (urllib.error.URLError, OSError, ValueError):
        raise VaultError('dashboard not reachable')
    if len(raw) > MAX_BODY_BYTES:
        raise VaultError('unexpected answer')
    try:
        body = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise VaultError('unexpected answer')
    value = body.get('value') if isinstance(body, dict) else None
    if not isinstance(value, str):
        raise VaultError('unexpected answer')
    return value


def main(argv):
    if len(argv) != 1 or argv[0] in ('-h', '--help'):
        print('usage: python3 scripts/lib/vault_client.py <secret-id>', file=sys.stderr)
        return 2
    try:
        value = get_secret(argv[0])
    except VaultError as e:
        print('vault_client: ' + str(e), file=sys.stderr)
        return 2 if str(e).startswith('no readable dashboard token') else 1
    sys.stdout.write(value)
    sys.stdout.flush()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
