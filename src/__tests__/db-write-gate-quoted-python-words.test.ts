// Card b96f849b: three exact python lines inside a quoted heredoc program that a quoted ssh heredoc carries are no file
// patterns. Anywhere else the same text, and any other star or bracket there, keeps its deny. Only text is judged, nothing runs.
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, pythonWordsNamingNoFile } from '../../scripts/hooks/db-write-gate.mjs'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

let base: string, root: string, agent: string
beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'quoted-python-')))
  root = join(base, 'Install')
  agent = join(root, 'agents', 'samu')
  for (const d of [join(agent, '.claude'), join(agent, '.claude-config'), join(root, 'store')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(agent, '.mcp.json'), '{}')
  writeFileSync(join(agent, '.claude', 'settings.json'), '{}')
})
afterEach(() => rmSync(base, { recursive: true, force: true }))
const deny = (command: string) => gateDecision('Bash', { command: command.replaceAll('@ROOT@', root) },
  { cwd: agent, root, subAgent: true, projectDir: agent, configDir: join(agent, '.claude-config') }).deny

const SSH = "ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 '/usr/bin/bash --noprofile --norc -s' <<'OUT'"
const HEAD = `set -eu -o pipefail\ntrap 'rc=$?; printf "STOP rc=%s\\n" "$rc"' EXIT\ntest "$(/usr/bin/id -un)" = u`
const RUN = "/usr/bin/env -i LC_ALL=C PATH=/usr/bin:/bin /usr/bin/timeout --kill-after=3s 20s /home/u/venv/bin/python3 -I -S -B - 2>/dev/null <<'PYX'"
const program = (body: string) => `${SSH}\n${HEAD}\n${RUN}\nimport subprocess\n${body}\nPYX\nOUT`

const MARKER = 'def run_tool(args, *, data=None, fds=(), allow_failure=False):\n    return args'
const NAMES = "    require(drops == ['10-hardening.conf', '30-rag-user-policy.conf'])"
const REPEATED = "    require([line for line in lines if line.startswith(key + ':')] == [key + ': ' + value] * count)"
const FORMS: [string, string][] = [['keyword-only marker', MARKER], ['list of names', NAMES], ['repeated list', REPEATED]]
const ALL = FORMS.map(([, f]) => f).join('\n')

// [name, the text around the form]: every one of them is judged with each of the three forms
const ELSEWHERE: [string, (form: string) => string][] = [
  ['inner heredoc not quoted', (f) => program(f).replace("<<'PYX'", '<<PYX')],
  ['outer heredoc not quoted', (f) => program(f).replace("<<'OUT'", '<<OUT')],
  ['the body goes to a shell', (f) => program(f).replace(/\/home\/u\/venv\/bin\/python3 -I -S -B -/, '/bin/bash -s')],
  // card a51712b7
  ...['-o PermitLocalCommand=yes -o LocalCommand=bash', '-o LocalCommand=bash', '-o PermitLocalCommand=yes', '-o ProxyCommand=bash',
    '-o KnownHostsCommand=bash', '-o ProxyJump=h', '-o SendEnv=A', '-o Include=x', '-o batchmode=yes', '-o BatchModeX=yes', '-F /tmp/x', '-F nonex', '-F ./none']
    .map((o): [string, (form: string) => string] => [`ssh with ${o}`, (f) => program(f).replace('-o BatchMode=yes', `-o BatchMode=yes ${o}`)]),
  ['no ssh', (f) => program(f).split('\n').slice(1, -1).join('\n')],
  ['a command after the program', (f) => program(f).replace(/\nOUT$/, '\ntrue\nOUT')],
  ['a command after ssh', (f) => `${program(f)}\ntrue`],
  ['the program ends before the form', (f) => program(`x = 1\nPYX\n${f}`)],
  ['an earlier heredoc holds the program', (f) => program(f).replace(HEAD, `${HEAD}\ncat <<'Z'`)],
  ['an open quote before the program', (f) => program(f).replace(HEAD, `${HEAD}\necho '`)],
  ['shell words of the remote script', (f) => program('x = 1').replace(HEAD, `${HEAD}\n${f}`)],
]
const DENIED: [string, string][] = [
  ['star as a shell word', 'rm *, count'],
  ['star of a remote shell', program('x = 1').replace(HEAD, `${HEAD}\nrm * count`)],
  ['star in a string', program("subprocess.run('rm * count', shell=True)")],
  ['another repeated list', program("    require([a] == [b] * count)\n    subprocess.run('x')")],
  ['another star in a def', program('def f(a, b=2 * 3):\n    return a')],
  ['another list', program("    names = d == ['x-policy']")],
  ['list with a pattern', program("    require(d == ['*', 'x-policy'])")],
  ['forms and a star', program(`${ALL}\nx = a * b`)],
  ['forms and an .env write', program(`${ALL}\nopen('@ROOT@/.env', 'w')`)],
  ['forms and a settings write', program(`${ALL}\nopen('@ROOT@/agents/samu/.claude/settings.json', 'w')`)],
  ['.env write next to the program', program(ALL).replace(HEAD, `${HEAD}\necho x > @ROOT@/.env`)],
  ['plain .env write', 'echo x >> @ROOT@/.env'],
]

describe('python words that name no file (card b96f849b)', () => {
  it.each(FORMS)('allowed: %s', (_name, form) => { expect(deny(program(form))).toBe(false) })
  it('allowed: every ssh option of the list', () => {
    const options = '-o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ConnectTimeout=10 -o ConnectionAttempts=1 -o ClearAllForwardings=yes -o ForwardAgent=no'
    expect(deny(program(ALL).replace('-o BatchMode=yes', options))).toBe(false)
  })
  it('allowed: all three together', () => { expect(deny(program(ALL))).toBe(false) })
  for (const [where, text] of ELSEWHERE) {
    it.each(FORMS)(`unchanged and denied, ${where}: %s`, (_name, form) => {
      expect(pythonWordsNamingNoFile(text(form))).toBe(text(form))
      expect(deny(text(form))).toBe(true)
    })
  }
  it.each(DENIED)('denied: %s', (_name, command) => { expect(deny(command)).toBe(true) })
  it('a listed name stays a word of its own', () => {
    expect(pythonWordsNamingNoFile(program("    require(d == ['a', '.env'])"))).toContain("require(d ==  'a', '.env' )")
  })
})
