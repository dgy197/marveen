// Card f874cc69: in a read-only ssh text a function name stands for its body only where the definition has run for certain. Anywhere
// else it is the program of that name. Only text is judged, nothing runs.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/email-send-gate.mjs'

const deny = (command: string) => gateDecision('Bash', { command }, () => false, '/tmp').deny
const remote = (script: string) =>
  `ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 'A=1 bash --noprofile --norc -s' <<'E'\n${script}\n[[ $t != *$'\\n'* ]]\nE` // the last line: denied without the read-only reading
const DEF = `apt() { cat /dev/null; }`

const ALLOWED: [string, string][] = [
  ['defined, then called', `${DEF}\napt x`],
  ['the brace on the next line', `apt()\n{\ncat /dev/null\n}\napt x`],
  ['defined after a ;', `set -eu; ${DEF}; apt x`],
  ['called from a later function', `${DEF}\ng() {\n  apt x\n}\ng`],
  ['called in an if, a loop, a case, a subshell and $( )', `${DEF}\nif apt x; then apt y; fi\nfor i in 1 2; do apt $i; done\ncase $x in\n'a') apt z ;;\nesac\n( apt u )\nprintf '%s' "$(apt v)"`],
  ['called with a value and a redirection', `${DEF}\nx=1 apt x 2>/dev/null`],
  ['defined after a block', `if id; then\n  id\nfi\nwhile id; do exit; done\n{ id; }\n${DEF}\napt x`],
  ['defined after a joined command', `id && id || exit 1\n${DEF}\napt x`],
  ['defined and called in one subshell', `( set -eu; id\n  ${DEF}\n  if x=$(apt 10m); then id; fi\n)`],
  ['defined and called in one case arm', `case $x in\n'a') ${DEF}; apt x ;;\nesac`],
  ['a function with a block in it', `apt() {\n  if id; then id; fi\n  { id; } 2>/dev/null\n}\napt x`],
]
const DENIED: [string, string][] = [
  ['defined after the call', `apt x\n${DEF}`],
  ['defined after the call, in a function', `g() {\n  apt x\n}\ng\n${DEF}`],
  ['defined in an if', `if test -f /x; then\n${DEF}\nfi\napt x`],
  ['defined in an else', `if id; then id; else\n${DEF}\nfi\napt x`],
  ['defined in a loop', `while test -f /x; do\n${DEF}\ndone\napt x`],
  ['defined in a for', `for i in $x; do\n${DEF}\ndone\napt x`],
  ['defined in a case', `case $x in\n'a') ${DEF} ;;\nesac\napt x`],
  ['defined in one arm, called in another', `case $x in\n'a') ${DEF} ;;\n*) apt x ;;\nesac`],
  ['defined in a subshell', `( ${DEF} )\napt x`],
  ['defined in a subshell of a subshell', `( ( ${DEF} )\napt x )`],
  ['defined in an if of a subshell', `( if test -f /x; then\n${DEF}\nfi\napt x )`],
  ['defined in $( ) of a word before', `( id "$(${DEF}; apt y)"\napt x )`],
  ['defined in $( )', `x=$(${DEF}; id)\napt x`],
  ['defined in a function that is not called', `g() {\n${DEF}\n}\napt x`],
  ['defined after &&', `test -f /x && ${DEF}\napt x`],
  ['defined after ||', `id || ${DEF}\napt x`],
  ['defined after && and a newline', `test -f /x &&\n${DEF}\napt x`],
  ['defined after &&, a heredoc and a newline', `cat <<'H' &&\nb\nH\n${DEF}\napt x`],
  ['defined after && and !', `test -f /x && ! ${DEF}\napt x`],
  ['defined after a pipe', `id | ${DEF}\napt x`],
  ['defined in a pipe', `${DEF} | cat\napt x`],
  ['defined in the background', `${DEF} &\napt x`],
  ['a fi that is a program name', `if test -f /x; then\nA=1 fi\n${DEF}\nA=1 if\nfi\napt x`],
  ['a fi after a redirection', `if test -f /x; then\n2>/dev/null fi\n${DEF}\n2>/dev/null if\nfi\napt x`],
  ['a } that does not close the if', `if test -f /x; then\n}\n${DEF}\n{\nfi\napt x`],
  ['a block that is not closed', `${DEF}\napt x\nif id; then id`],
  ['eval as a function', `eval() { cat /dev/null; }\neval x`],
  ['exec as a function', `exec() { cat /dev/null; }\nexec x`],
  ['trap as a function', `trap() { cat /dev/null; }\ntrap x EXIT`],
  ['time as a function', `time() { cat /dev/null; }\ntime apt`],
  ['a ( ) body in the inner shell', `docker exec --user postgres "$ID" sh -ec 'apt x; apt() { cat /dev/null; }'`],
  ['a name that is only like one', `${DEF}\napt2 x`],
]

describe('function names in a read-only ssh text (card f874cc69)', () => {
  it.each(ALLOWED)('allowed: %s', (_name, script) => { expect(deny(remote(script))).toBe(false) })
  it.each(DENIED)('denied: %s', (_name, script) => { expect(deny(remote(script))).toBe(true) })
})
