// Card 635d3312: a read-only ssh text may run its python part through "$PY" only while the text itself cannot make PY another
// program. Only text is judged, nothing runs.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/email-send-gate.mjs'

const deny = (command: string) => gateDecision('Bash', { command }, () => false, '/tmp').deny
const RUN = `"$PY" -I -S -B - <<'P'\nimport hashlib, sys\nprint(sys.version)\nP`
const remote = (script: string, env = 'A=1') =>
  `ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 '${env} bash --noprofile --norc -s' <<'E'\n${script}\n[[ $t != *$'\\n'* ]]\nE` // the last line: denied without the read-only reading

const ALLOWED: [string, string][] = [
  ['PY is not set by the text', remote(`[[ \${PY:-} == /* && -x $PY ]] || exit 0\n${RUN}`)],
  ['PY is the system python', remote(`PY=/usr/bin/python3\n${RUN}`)],
  ['PY is a system python with a version', remote(`PY=/usr/bin/python3.12; ${RUN}`)],
  ['PY comes with ssh', remote(RUN, 'PY=/usr/bin/python3')],
  ['a plain local next to it', remote(`f() {\n  local a b=1\n  printf '%s\\n' "$b"\n}\nf\n${RUN}`)],
  ['the interpreter by its path', remote(RUN.replace('"$PY"', '/usr/bin/python3'))],
]
const DENIED: [string, string][] = [
  ['another program', remote(`PY=/bin/bash\n${RUN}`)],
  ['a python elsewhere', remote(`PY=/tmp/python3\n${RUN}`)],
  ['a longer path', remote(`PY=/usr/bin/python3/../bash\n${RUN}`)],
  ['set twice', remote(`PY=/usr/bin/python3\nPY=/bin/bash\n${RUN}`)],
  ['set after the test', remote(`[[ -x $PY ]] || exit 0\nPY=/bin/bash; ${RUN}`)],
  ['set from a command', remote(`PY=$(cat /tmp/x)\n${RUN}`)],
  ['set from a variable', remote(`PY=$A\n${RUN}`)],
  ['set in quotes', remote(`PY="/bin/bash"\n${RUN}`)],
  ['added to', remote(`PY=/usr/bin/python3\nPY+=x\n${RUN}`)],
  ['set for one command', remote(`PY=/bin/bash ${RUN}`)],
  ['set by for', remote(`for PY in /bin/bash; do\n${RUN}\ndone`)],
  ['set by local', remote(`f() {\nlocal PY=/bin/bash\n${RUN}\n}\nf`)],
  ['set by local, name escaped', remote(`f() {\nlocal P\\Y=/bin/bash\n${RUN}\n}\nf`)],
  ['set by local, name in pieces', remote(`f() {\nlocal 'P''Y=/bin/bash'\n${RUN}\n}\nf`)],
  ['set by local, name at run time', remote(`a=P; b=Y\nf() {\nlocal "$a$b=/bin/bash"\n${RUN}\n}\nf`)],
  ['set through a nameref', remote(`b=Y\nf() {\nlocal -n r=P$b\nr=/bin/bash\n${RUN}\n}\nf`)],
  ['set by printf', remote(`v=-v; a=P\nprintf $v \${a}Y /bin/bash\n${RUN}`)],
  ['set by ssh', remote(RUN, 'PY=/bin/bash')],
  ['set by ssh, second', remote(RUN, 'A=1 PY=/tmp/python3')],
  ['another variable', remote(RUN.replace('$PY', '$PX'))],
  ['the variable of ssh', remote(RUN.replace('$PY', '$A'), 'A=/bin/bash')],
  ['no quotes', remote(RUN.replace('"$PY"', '$PY'))],
  ['braces', remote(RUN.replace('$PY', '${PY:-}'))],
  ['a command', remote(RUN.replace('"$PY"', '$(cat /tmp/x)'))],
  ['--version of another variable', remote('"$A" -I -S -B --version')],
]

describe('the interpreter of a python part by a variable (card 635d3312)', () => {
  it.each(ALLOWED)('allowed: %s', (_name, command) => { expect(deny(command)).toBe(false) })
  it.each(DENIED)('denied: %s', (_name, command) => { expect(deny(command)).toBe(true) })
})
