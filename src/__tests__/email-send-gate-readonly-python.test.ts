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

// Card 49134a01: the words of a python part are a closed list, so no attribute of an allowed object leads to a program or a write.
const FACTS = `import json,sys
try:
    with open(sys.argv[1],'rb') as f: data=json.load(f)
except (OSError,ValueError,RecursionError):
    data={}
value=data.get('age');print('age',value if type(value) is int and value>=0 else 'unknown')`
const FACTS_COMMAND = COMMAND.replace(PYTHON, () => FACTS).replace('-B - 2>/dev/null', '-B - "$F"')
const before = (line: string): [string, string] => [END, `${line}\nprint(hashlib`]
const WORDS_DENIED: [string, string, string][] = [
  // the installed packages: a program through an entry point, a file through a path
  ['EntryPoint.load', ...before("for ep in dist.entry_points: ep.load()('x')")],
  ['load alone', ...before('for ep in base: ep.load()')],
  ['load on x.json', ...before('for ep in base: ep.json.load()')],
  ['load, not called', ...before('f = base.load')],
  ['entry_points', ...before('print(dist.entry_points)')],
  ['dist.read_text', ...before("print(dist.read_text('RECORD'))")],
  ['dist.locate_file', ...before("print(dist.locate_file('x'))")],
  ['dist.files', ...before('print(dist.files)')],
  // type(): a class of its own, a function from a code object
  ['type() with three arguments', ...before("c = type('C', (), {})")],
  ['type() called', ...before("c = type(base)('/tmp/x')")],
  ['type() kept', ...before('c = type(base)')],
  ['type under another name', ...before("t = type\nc = t('C', (), {})")],
  // a write through pathlib
  ...["touch()", "mkdir()", "rmdir()", "rename('/tmp/y')", "replace('/tmp/y')", 'chmod(511)', "symlink_to('/tmp/y')", "hardlink_to('/tmp/y')", 'open(mode)', "copy('/tmp/y')", "move('/tmp/y')"]
    .map((c): [string, string, string] => [`Path.${c}`, ...before(`base.${c}`)]),
  ['Path.replace, not called', ...before('f = base.replace')],
  ['Path.touch over two lines', ...before('(base.\n  touch)()')],
  // a builtin under another name or in a place that is not a call
  ['open under another name', ...before("o = open\no('/tmp/x', 'w')")],
  ['open in brackets', ...before("(open)('/tmp/x', 'w')")],
  ['open in a list', ...before("[open][0]('/tmp/x', 'w')")],
  ...['setattr', 'delattr', 'hasattr', 'dir', 'help', 'object', 'super', 'map', 'bytes', 'memoryview', 'exit']
    .map((n): [string, string, string] => [n, ...before(`print(${n})`)]),
  ['a builtin hidden in another scope', ...before("def f(setattr): return 0\nsetattr(sys, 'x', 1)")],
  ['a module name given again', ...before('for json in base: json.load(0)')],
  ['a name that is not known', ...before('print(credits_)')],
  // the grammar
  ['an f-string', ...before("f = 1\nprint(f'{base}')")],
  ['an rf-string', ...before("rf = 1\nprint(rf'{base}')")],
  ['a triple quote', ...before("print('''x''')")],
  ['a comment', ...before('# x')],
  ['lambda', ...before('f = lambda: 0')],
  ['class', ...before('class C: x = 1')],
  ['a decorator', ...before('@print\ndef f(): return 0')],
  ['a walrus', ...before('print((sys := base))')],
  ['a dict spread', ...before('print(**{})')],
  ['an attribute of a number', ...before('print(1.real)')],
  // the other modules
  ...['sys.settrace', 'sys.path', 'sys.meta_path', 'sys.stdin', 'sys.exc_info', 'sys.addaudithook', 'hashlib.file_digest', 'pathlib.io']
    .map((c): [string, string, string] => [c, ...before(`print(${c})`)]),
]

describe('a closed list of words in the python part (card 49134a01)', () => {
  it('allowed: the facts file is read', () => { expect(deny(FACTS_COMMAND)).toBe(false) })
  it('allowed: a path is asked and read', () => {
    expect(deny(PACKAGES_COMMAND.replace(...before("p = base / 'x'\nif p.is_file() and not p.is_symlink(): print(p.read_bytes())")))).toBe(false)
  })
  it.each(WORDS_DENIED)('denied: %s', (_name, from, to) => {
    const command = PACKAGES_COMMAND.replace(from, () => to)
    expect(command).not.toBe(PACKAGES_COMMAND)
    expect(deny(command)).toBe(true)
  })
  it.each([["'rb'", "'wb'"], ["'rb'", "'rb', 0"], ['argv[1]', 'argv[2]'], ['json.load(f)', 'f.load()'], ['value) is', 'value)(']])('denied: %s -> %s', (from, to) => {
    const command = FACTS_COMMAND.replace(from, () => to)
    expect(command).not.toBe(FACTS_COMMAND)
    expect(deny(command)).toBe(true)
  })
})

// Card 27e6ae1e: how the python part may give a name, and the one `replace` it may call.
const NAMES_DENIED: [string, string, string][] = [
  ['a lower() of its own', ...before("def lower(): return base / 'x'\nlower().replace('/tmp/y', 'z')")],
  ['lower as an attribute', ...before("def g(): return base / 'x'\ndef h(): return 0\nh.lower = g\nh.lower().replace('/tmp/y', 'z')")],
  ['lower as an attribute, by for', ...before("def g(): return base / 'x'\ndef h(): return 0\nfor h.lower in [g]: h.lower().replace('/tmp/y', 'z')")],
  ['lower as an attribute, by with', ...before("def h(): return 0\nwith base as h.lower: print(h)")],
  ['replace with one argument', ...before("print('a'.lower().replace('/tmp/y'))")],
  ['replace with a name', ...before("k = 'a'\nprint('a'.lower().replace(k, 'b'))")],
  ['replace, not called', ...before("k = 'a'.lower().replace")],
  ['a module in a tuple', ...before('json, k = base, 0')],
  ['a module second in a tuple', ...before('k, json = 0, base')],
  ['a module in brackets', ...before('(sys) = base')],
  ['a module in a list', ...before('[sys] = [base]')],
  ['a module with an annotation', ...before('k = 0\nsys: k = base')],
  ['a module after a semicolon', ...before('k = 0; json, k = base, 0')],
  ['a module in a block', ...before('k = 0\nif k: json, k = base, 0')],
  ['a module in a chain', ...before('k = json, k = base, 0')],
  ['a module with a sign', ...before('json += base')],
  ['a module by with', ...before('k = 0\nwith base as (json, k): print(k)')],
  ['a starred name', ...before('k = 0\n*json, k = [base, 0]')],
  ['sys.argv', ...before("sys.argv = ['x', '/etc/hostname']")],
  ['an item of sys.argv', ...before("sys.argv[1] = '/etc/hostname'")],
  ['sys.stdout', ...before('sys.stdout = base')],
]
const NAMES_ALLOWED: [string, string][] = [
  ['one name, a tuple, a chain', 'k = 1\nv = 2\nk, v = v, k\nk = v = 3; k = 4'],
  ['a sign, an item', "k = 1\nk += 2\nd = {}\nd['x'] = k\nd[k] = 0"],
  ['in a block', "k = 1\nif k == 1: k = 2\nelse: k = 3\nfor (a, b) in [(1, 2)]: k = a"],
  ['over two lines', "k = dict(\n  a=1,\n  b=2)\nprint(k)"],
  ['lower and replace', "print('A_b'.lower().replace('_', '-'))"],
]

describe('the names a python part gives (card 27e6ae1e)', () => {
  it.each(NAMES_ALLOWED)('allowed: %s', (_name, line) => {
    const command = PACKAGES_COMMAND.replace(...before(line))
    expect(command).not.toBe(PACKAGES_COMMAND)
    expect(deny(command)).toBe(false)
  })
  it.each(NAMES_DENIED)('denied: %s', (_name, from, to) => {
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
