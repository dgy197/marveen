// Card 6bca30c5: a line continuation (backslash + newline) in a Bash command. The gate handed the text to the shared
// parser unjoined, the parser threw, and the hook denied every multi-line `cmd \` call of every sub-agent. The text is
// joined first now, and no protected name may slip through in two halves.
// Decisions only: nothing here opens a path. The protected names are spelled in pieces, as in mxd-path-gate.test.ts.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision, codexHomesPaths } from '../../scripts/hooks/mxd-path-gate.mjs'

const RUN = '/run/marveen-' + 'mxd'
const NAME = 'marveen-' + 'mxd'
const TOKEN = 'support-' + 'access.token'
const ENV = 'MXD_' + 'AGENT'
const HOMES = codexHomesPaths()[0] as string
const CWD = '/Users/someone/ClaudeClaw/agents/samu'
const BR = '\\\n'

type V = { deny: boolean, reason?: string }
const bash = (command: string): V => gateDecision('Bash', { command }, { cwd: CWD })

describe('ALLOW: an everyday multi-line command', () => {
  it.each([
    ['two lines', `git log ${BR}  --oneline`],
    ['three lines', `printf '%s\\n' ${BR}  'a  b' ${BR}  'c  d'`],
    ['ends with a continuation', `git log --oneline ${BR}`],
    ['then a pipe', `git log ${BR}  --oneline |\n  head -3`],
    ['then a quoted heredoc', `printf x ${BR}  y\npython3 - <<'E'\nprint(1)\nE`],
    ['on the heredoc operator line', `python3 - ${BR}  <<'E'\nprint(1)\nE`],
    ['in an unquoted heredoc body', `cat <<E\none ${BR}two\nE`],
    ['in a double-quoted shell text', `bash -c "git log ${BR} --oneline"`],
    ['in a single-quoted shell text', `bash -c 'git log ${BR} --oneline'`],
    ['in a shell heredoc', `bash <<'E'\ngit log ${BR}  --oneline\nE`],
    ['in a function body', `f() { git log ${BR}  --oneline; }; f`],
    ['in a substitution, with a for loop', `echo "$(for x in a b; do echo ${BR} $x; done)"`],
    ['in backticks', `echo \`git log ${BR} --oneline\``],
  ])('%s', (_n, command) => {
    expect(bash(command)).toEqual({ deny: false })
  })
})

describe('DENY: a protected name or place, broken at every position', () => {
  it.each([
    ['the path', `cat ${RUN}/agent.sock`],
    ['the path in double quotes', `cat "${RUN}/agent.sock"`],
    ['a cd, then a relative path', `cd /run && cat ${NAME}/agent.sock`],
    ['through a variable', `d=${RUN}; ls $d/tokens`],
    ['the support token by its name', `cat ~/.marveen/support/${TOKEN}`],
    ['the support token in a single-quoted shell text', `bash -c 'cat ~/.marveen/support/${TOKEN}'`],
    ['a relative path in a single-quoted shell text', `bash -c 'cd /run; ls ${NAME}/tokens'`],
    ['the env name', `export ${ENV}=samu; ls`],
    ['the entry point', 'node ~/.claude/plugins/gromzo-' + 'channel/dist/server.js'],
    ['a Codex home', `cat ${HOMES}/a/auth.json`],
    ['a recursive read of an ancestor', 'grep -r token /run'],
    ['a substitution', `echo $(cat ${RUN}/agent.sock)`],
    ['backticks', `echo \`cat ${RUN}/agent.sock\``],
    ['a shell heredoc', `bash <<E\ncd /run\ncat ${NAME}/agent.sock\nE`],
    ['a function body', `f() { cd /run; cat ${NAME}/dash.sock; }; f`],
  ])('%s', (_n, command) => {
    expect(bash(command).deny).toBe(true)
    const open: number[] = []
    for (let i = 0; i <= command.length; i++) if (!bash(command.slice(0, i) + BR + command.slice(i)).deny) open.push(i)
    expect(open).toEqual([])
  })

  it('the support token by its name alone, in a nested text whose folder the gate cannot follow', () => {
    const half = TOKEN.slice(0, 9)
    const rest = TOKEN.slice(9)
    expect(bash(`bash -c 'cat "$(pick)"/${half}${BR}${rest}'`)).toEqual({ deny: true, reason: 'support-token' })
    expect(bash(`bash -c "cat x/${half}\\\\\n${rest}"`)).toEqual({ deny: true, reason: 'support-token' })
  })

  it.each([
    ['python -c, the env name', `python3 -c 'import os; os.environ["MXD_${BR}AGENT"] = "x"'`],
    ['a quoted python heredoc, the env name', `python3 - <<'E'\nimport os\nos.environ["MXD_AG${BR}ENT"] = "x"\nE`],
    ['node -e, the entry point', `node -e 'require("/x/gromzo-${BR}channel/dist/server.js")'`],
    ['a quoted node heredoc, the entry point', `node - <<'E'\nrequire("/x/gromzo-channel/dist/ser${BR}ver.js")\nE`],
  ])('a name broken inside a code string: %s', (_n, command) => {
    expect(bash(command.replace(BR, '')).deny).toBe(true)
    expect(bash(command).deny).toBe(true)
    expect(bash(`ls ${BR} -l; ${command}`).deny).toBe(true)
  })

  it('where the lexer loses the context (a case pattern in a substitution), every continuation is joined too', () => {
    const cmd = `echo "$(case x in a) echo "don't"; cd /run; cat marveen-${BR}mxd/agent.sock;; esac)"`
    expect(bash(cmd).deny).toBe(true)
  })
})
