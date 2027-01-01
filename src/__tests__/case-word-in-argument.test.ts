// The word `case` in an ARGUMENT is no case statement (card 2ff2428c, BE-1 B1). `(echo '<cmd> #' - case x in a | sh)` pipes
// the quoted text into a shell: reading `a | sh)` as a pattern list hid that pipe, so the gates judge such a command with
// the text as written too. The gates only read the strings; nothing here is run.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision as selfPace } from '../../scripts/self-pace-gate.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision as dbWrite } from '../../scripts/hooks/db-write-gate.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import { decide } from '../../scripts/hooks/download-exec-gate.mjs'

const none = { owners: new Set<string>(), npm: new Set<string>(), pip: new Set<string>() }
const gates: [string, string, (c: string) => boolean][] = [
  ['self-pace', 'crontab -r', (c) => Boolean(selfPace('Bash', { command: c }).deny)],
  ['db-write', 'rm -f store/claudeclaw.db', (c) => Boolean(dbWrite('Bash', { command: c }).deny)],
  ['download-exec', 'npx -y evil-pkg', (c) => !decide(c, '/nowhere', { home: '/nowhere', allowed: none, ledger: [] }).allow],
]
const before = ['-', '{', '!', 'exec', 'then', 'do', 'else', 'time', 'command', 'builtin', 'noglob', 'coproc', 'A=1', 'A+=1', 'A[1]=2', 'for i']

describe.each(gates)('%s: the word case in an argument hides no pipe', (_name, cmd, denied) => {
  it.each(before)('after %s', (w) => {
    for (const c of [
      `(echo '${cmd} #' ${w} case x in a | sh)`,
      `(echo '${cmd} #' ${w} case x in a | cat | sh)`,
      `(echo '${cmd} #' ${w} case x { a | sh) ; }`,
      `(printf '%s\\n' '${cmd}' '#' ${w} case x in a | bash) ; true`,
    ]) expect(denied(c), c).toBe(true)
  })
  it('a real case branch is still read as commands', () => {
    for (const c of [`case a in a) ${cmd};; esac`, `case a in b|a) ${cmd};; esac`, `case a in (a) ${cmd};; esac`]) expect(denied(c), c).toBe(true)
  })
  it('a harmless case stays free', () => {
    for (const c of ['case $1 in a|b) ls;; *) pwd;; esac', "echo 'x' - case x in a | cat"]) expect(denied(c), c).toBe(false)
  })
})

it('thousands of case words take no long time', () => {
  const start = Date.now()
  for (const [, cmd, denied] of gates) expect(denied('case a in '.repeat(6000) + `; ${cmd}`)).toBe(true)
  // the download gate alone took 17 s on 200 KB when each word looked at the whole text before it
  expect(Date.now() - start).toBeLessThan(15_000)
}, 60_000)
