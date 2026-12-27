// Card 76741322: a read-only `ssh user@IPv4 ... <<'TAG'` whose python part lists directories and asks systemctl for its
// timers is no send. Each denied row is the allowed command with one change.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/email-send-gate.mjs'

const deny = (command: string) => gateDecision('Bash', { command }, () => false, '/tmp').deny

const PYTHON = `import datetime
import json
import os
import re
import stat
import subprocess


def timers():
    try:
        p = subprocess.run(['/usr/bin/systemctl', 'list-timers', '--all', '--no-pager', '--no-legend', '--output=json'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=6, check=True, env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C'})
        return [re.sub('[^a-z]+', '_', entry['unit']) for entry in json.loads(p.stdout)]
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def scan(path):
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open('/', flags)
    try:
        for part in path.strip('/').split('/'):
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        with os.scandir(fd) as entries:
            return [entry.name for entry in entries if stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode)]
    finally:
        os.close(fd)


print(timers(), scan('/var/backups'), datetime.timezone.utc)`
const COMMAND = `ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 'EXPECTED_ID=d7 bash --noprofile --norc -s' <<'REMOTE'
meta() { docker inspect --type container --format "$1" "$EXPECTED_ID"; }
identity() {
  [[ \${EXPECTED_ID:-} =~ ^d7[0-9a-f]{52}$ && \${EXPECTED_CLUSTER:-} =~ ^[0-9]+$ ]] || return 1
  [[ $(meta '{{.State.Running}}') == 'true' ]] || return 1
}
( set -eu -o pipefail; identity
  /usr/bin/python3.12 -I -S -B - 2>/dev/null <<'PY'
${PYTHON}
PY
)
REMOTE`

const LAST = "print(timers(), scan('/var/backups'), datetime.timezone.utc)"
const FLAGS = 'os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY'
const ARGV = "['/usr/bin/systemctl', 'list-timers', '--all', '--no-pager', '--no-legend', '--output=json']"
const DENIED: [string, string, string][] = [
  // a real send in the same shape
  ['sendmail in the shell part', '( set -eu', 'sendmail -t < /tmp/m\n( set -eu'],
  ['curl in the shell part', '( set -eu', 'curl -s -d @/tmp/m "$U"\n( set -eu'],
  ['sendmail as the program', ARGV, "['/usr/sbin/sendmail', '-t']"],
  ['curl as the program', ARGV, "['/usr/bin/curl', '-d', '@/tmp/m', U]"],
  ['a second call', LAST, "subprocess.run(['/usr/sbin/sendmail', '-t'])"],
  ['a second call, curl', LAST, "subprocess.run(['/usr/bin/curl', '-d', '@/tmp/m', U])"],
  ['os.system', LAST, "os.system('sendmail -t < /tmp/m')"],
  ['os.popen', LAST, "os.popen('curl -d @/tmp/m h')"],
  ['os.execv', LAST, "os.execv('/usr/sbin/sendmail', ['sendmail', '-t'])"],
  ['smtplib', 'import json', 'import smtplib'],
  // the call or the module in another form
  ['another systemctl verb', "'list-timers'", "'start', 'mail.service'"],
  ['systemctl on another host', "'--all'", "'--all', '-H', 'h'"],
  ['list-timers --now', "'list-timers', ", "'list-timers', '--now', "],
  ['an argument at the end', "'--output=json'", "'--output=json', '--now'"],
  ['executable=', 'check=True', "check=True, executable='/usr/sbin/sendmail'"],
  ['shell=', 'check=True', 'check=True, shell=True'],
  ['another PATH', "'/usr/bin:/bin'", "'/tmp'"],
  ['another variable', "'LC_ALL':'C'", "'LC_ALL':'C', 'LD_PRELOAD':'/tmp/x'"],
  ['subprocess.Popen', 'subprocess.run(', 'subprocess.Popen('],
  ['a new name for subprocess', LAST, 's = subprocess\ns.run(X)'],
  ['a new name for os', LAST, 'o = os\no.remove(X)'],
  ['import as', 'import subprocess', 'import subprocess as s'],
  ['from import', 'import subprocess', 'from subprocess import run'],
  ['import on a line with more', 'import json', 'import json; import socket'],
  ['two imports on a line', 'import json', "import json, socket"],
  ['a full-width name', LAST, "\uFF4Fs.\uFF53ystem('x')"],
  ['a name in a string', LAST, "getattr(X, 'run')"],
  // a file that may be written
  ['a write flag', FLAGS, 'os.O_WRONLY | os.O_CREAT'],
  ['a write flag added', FLAGS, `${FLAGS} | os.O_CREAT`],
  ...['O_WRONLY', 'O_RDWR', 'O_CREAT', 'O_TRUNC'].flatMap((f): [string, string, string][] => [
    [`${f} for O_RDONLY`, 'os.O_RDONLY', `os.${f}`],
    [`${f} added`, FLAGS, `${FLAGS} | os.${f}`],
    [`${f} in the call`, 'os.open(part, flags,', `os.open(part, os.${f},`],
  ]),
  ['flags set again', '    fd = os.open(', '    flags = 1\n    fd = os.open('],
  ['flags from a loop', '    fd = os.open(', '    for flags in (1, 2): pass\n    fd = os.open('],
  ['flags in the call', "os.open('/', flags)", "os.open('/tmp/x', 1)"],
  ['os.remove', LAST, "os.remove('/tmp/x')"],
  ['open()', LAST, "open('/tmp/x', 'w')"],
]

// Card 5475bbcf: a python part that lists the installed packages. `importlib.metadata` is known only as `md`, and only in
// the one call; `importlib` itself can load any module.
const PACKAGES = `import hashlib, importlib.metadata as md, pathlib, sys
base = pathlib.Path(sys.executable).parent.parent / 'lib' / ('python%d.%d' % sys.version_info[:2]) / 'site-packages'
for dist in md.distributions(path=[str(base)]):
    name = dist.metadata['Name'].lower().replace('_','-')
    if name in {'asyncpg','mcp'}:
        print(name,dist.version)
print(hashlib.sha256((base / 'mcp/types.py').read_bytes()).hexdigest())`
const PACKAGES_COMMAND = COMMAND.replace(PYTHON, () => PACKAGES)
const IMPORT = 'import hashlib, importlib.metadata as md, pathlib, sys'
const LOOP = 'md.distributions(path=[str(base)])'
const END = 'print(hashlib'
const PACKAGES_DENIED: [string, string, string][] = [
  ['importlib.import_module', PACKAGES, "import importlib.metadata\nm = importlib.import_module('o'+'s')\nm.execv('/usr/bin/id', ['id'])"],
  ['importlib.import_module, no exec', PACKAGES, "import importlib.metadata\nprint(importlib.import_module('o'+'s').getpid())"],
  ['the import alone, no alias', PACKAGES, 'import importlib.metadata\nprint(1)'],
  ['both imports', IMPORT, `${IMPORT}, importlib.metadata`],
  ...['os', 'subprocess', 'flags', 'm', 'mdx'].map((n): [string, string, string] => [`import as ${n}`, PACKAGES, `import importlib.metadata as ${n}\nprint(1)`]),
  ['importlib alone', IMPORT, 'import hashlib, importlib, pathlib, sys'],
  ['importlib.util', IMPORT, 'import hashlib, importlib.util as md, pathlib, sys'],
  ['importlib by name', END, 'x = importlib\nprint(hashlib'],
  ['md.import_module', END, "md.import_module('o'+'s').getpid()\nprint(hashlib"],
  ['another name for md', END, 'x = md\nprint(hashlib'],
  ['another md call', LOOP, "md.entry_points(group='x')"],
  ['another path', LOOP, "md.distributions(path=['/tmp'])"],
  ...['execv', 'execve', 'execvp', 'execvpe', 'execl', 'execle', 'execlp', 'execlpe', 'spawnv', 'spawnlp', 'posix_spawn', 'posix_spawnp']
    .map((f): [string, string, string] => [f, END, `base.${f}('/usr/bin/id', ['id'])\nprint(hashlib`]),
  // a frame holds every builtin, under a name that can be built
  ['a builtin through a frame', END, "sys._getframe().f_builtins['ex'+'ec']('x')\nprint(hashlib"],
  ...['_getframe', 'f_builtins', 'f_globals', 'f_locals', 'f_back', 'tb_frame', 'gi_frame', 'cr_frame']
    .map((f): [string, string, string] => [f, END, `print(base.${f})\nprint(hashlib`]),
]

describe('installed packages in an ssh heredoc (card 5475bbcf)', () => {
  it('allowed: md.distributions of one path', () => { expect(deny(PACKAGES_COMMAND)).toBe(false) })
  it.each(PACKAGES_DENIED)('denied: %s', (_name, from, to) => {
    const command = PACKAGES_COMMAND.replace(from, () => to)
    expect(command).not.toBe(PACKAGES_COMMAND)
    expect(deny(command)).toBe(true)
  })
})

describe('a read-only python part in an ssh heredoc (card 76741322)', () => {
  it('allowed: list-timers and a directory listing', () => { expect(deny(COMMAND)).toBe(false) })
  it.each(DENIED)('denied: %s', (_name, from, to) => {
    const command = COMMAND.replace(from, () => to)
    expect(command).not.toBe(COMMAND)
    expect(deny(command)).toBe(true)
  })
})
