// Card d7e5da6a: a read-only ssh text may not hold a form that reads a value as arithmetic: a $( ) in a subscript runs there even
// out of single quotes. Only text is judged, nothing runs.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/email-send-gate.mjs'

const deny = (command: string) => gateDecision('Bash', { command }, () => false, '/tmp').deny
const remote = (script: string) =>
  `ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 'A=1 bash --noprofile --norc -s' <<'E'\n${script}\n[[ $t != *$'\\n'* ]]\nE` // the last line: denied without the read-only reading
const SUB = `'a[$(id)]'`

const ALLOWED: [string, string][] = [
  ['[[ ]] with strings, files and a pattern', `[[ -f $A && ! -L $A && $h =~ ^[0-9a-f]{64}$ || $x == "$y/b" ]]`],
  ['[[ ]] with a group in the pattern', `[[ $x == a@(b|c) ]]`],
  ['[[ ]] with a redirection after it', `[[ -n $x ]] 2>/dev/null || exit 1`],
  ['an operator as a part of a word', `[[ $x == a-eq && $y == -eqx ]]`],
  ['test, string', `test "$u" = fireeng`],
  ['test, a command in quotes', `test "$(id -un)" = fireeng`],
  ['test, not a file', `test ! -e "$D/x" && test ! -L "$f"`],
  ['test, a file', `test -x /home/f/venv/bin/python3`],
  ['test, not the same', `test ! "$x" = y; test "$x" != y`],
  ['test, one word', `test "$x"`],
  ['local with plain names', `f() {\nlocal a b=$x c="$(id -un)"\n}\nf`],
  ['printf with a written format', `printf '%s %d%%\\n' "$a" "$b"`],
  ['printf with a percent sign before a word', `printf '5%%name\\n'`],
  ['test, a brace, a star and ~ in quotes', `test "$x" = '{a,b}*?[c]~'`],
  ['test, ~ inside a word', `test -f a~`],
  ['printf with braces and stars as text', `printf '%s {a,b} * %5.2f %-10s %x\\n' {a,b} * $x`],
  ['cat and stat with a pattern', `cat /etc/*.conf; stat -c %s {a,b}`],
  ['date and ss as they are used', `date -u +%FT%TZ; date -u "+$x"; ss -H -ltn "$x"`],
  ['docker inspect of a value', `docker inspect $x`],
  ['a subshell in a subshell', `( (id) )`],
]
const DENIED: [string, string][] = [
  ...['eq', 'ne', 'lt', 'le', 'gt', 'ge'].flatMap((op): [string, string][] => [
    [`[[ -${op}`, `[[ 1 -${op} ${SUB} ]]`],
    [`test -${op}`, `test 1 -${op} ${SUB}`],
  ]),
  ['[[ -eq, left side', `[[ ${SUB} -eq 1 ]]`],
  ['[[ -eq, from a variable', `x=${SUB}\n[[ 1 -eq $x ]]`],
  ['[[ -eq, a name put together', `a=P; b=Y\n[[ 0 -eq "$a$b=5" ]]`],
  ['[[ -eq after &&', `[[ -n $x && 1 -eq ${SUB} ]]`],
  ['[[ -eq after || with no blank', `[[ -z $x||1 -eq ${SUB} ]]`],
  ['[[ -eq in a group', `[[ !(1 -eq ${SUB}) ]]`],
  ['[[ -v', `[[ -v ${SUB} ]]`],
  ['[[ ! -v', `[[ ! -v ${SUB} ]]`],
  ['[[ -v in a group', `[[ !(-v ${SUB}) ]]`],
  ['[[ -R', `[[ -R ${SUB} ]]`],
  ['[[ and a tab', `[[\t1 -eq ${SUB} ]]`],
  ['[[ and a newline', `[[\ncat -eq ${SUB} ]]`],
  ['[[ that goes on after a ]]', `[[ ]]x -eq ${SUB} ]]`],
  ['test -v', `test -v ${SUB}`],
  ['test ! -v', `test ! -v ${SUB}`],
  ['test -R', `test -R ${SUB}`],
  ['test, operator from a variable', `o=-v\ntest "$o" ${SUB}`],
  ['test, middle operator from a variable', `o=-eq\ntest 1 "$o" ${SUB}`],
  ['test, a word that splits', `x='-v a[$(id)]'\ntest $x`],
  ['test, a word that splits before =', `x='-v a[$(id)] -o b'\ntest $x = y`],
  ['test, a quoted start and a tail that splits', `x=' -o -v a[$(id)]'\ntest "b"$x`],
  ['test, joined tests', `test "$x" = y -o -v ${SUB}`],
]
// the other places where a value is arithmetic, or a name can hold a subscript
const DENIED_ELSEWHERE: [string, string][] = [
  ['local -i', `f() {\nlocal -i x=${SUB}\n}\nf`],
  ['local -i, a value later', `f() {\nlocal -i x\nx=${SUB}\n}\nf`],
  ['local with a subscript', `f() {\nlocal 'a[$(id)]=1'\n}\nf`],
  ['local, a quoted name and a value that splits', `y='1 a[$(id)]=1'\nf() {\nlocal 'x'=$y\n}\nf`],
  ['local, all from a variable', `y='-i x=a[$(id)]'\nf() {\nlocal $y\n}\nf`],
  ['local -n', `f() {\nlocal -n r=${SUB}\ncat $r\n}\nf`],
  ['printf, -v from a variable', `v=-v\nprintf "$v" ${SUB} 1`],
  ['printf %n', `printf '%n' ${SUB}`],
  ['printf %n with a width and a length', `printf 'x%%%-5ln' ${SUB}`],
  ['an array with a subscript', `x=(cat ['a[$(id)]']=1)`],
  ['(( ))', `((cat a['$(id)']))`],
  ['(( )) after &&', `id && ((cat a['$(id)']))`],
]
// one written word that the shell makes more or other words of: a brace, a file pattern, a leading ~, a value that splits
const DENIED_WORDS: [string, string][] = [
  ['test, -v in braces', `test {-v,${SUB}}`],
  ['test, ! and -v in braces', `test {!,-v,${SUB}}`],
  ['test, -v in braces with a quote', `test {'-v',${SUB}}`],
  ['test, a brace sequence', `test {a..c}`],
  ['test, a brace in the middle', `test x{=,-eq}y`],
  ['test, ? for a letter', `test ?v ${SUB}`],
  ['test, a set of letters', `test [-]v ${SUB}`],
  ['test, a star', `test * = x`],
  ['test, a star after quotes', `test "x"* = x`],
  ['test, ~ with a HOME', `HOME=-v\ntest ~ ${SUB}`],
  ['printf, -v in braces', `printf {-v,${SUB}} x`],
  ['printf, ? for a letter', `printf ?v ${SUB} x`],
  ['printf, ~ with a HOME', `HOME=-v\nprintf ~ ${SUB} x`],
  ['printf %n with an apostrophe', `printf "%'n" PATH`],
  ['printf %n after a known conversion', `printf '%s%hhn' a PATH`],
  ['printf %n after a percent sign', `printf '%%%n' PATH`],
  ['printf, a conversion that is not known', `printf '%(%s)T' 1`],
  ['ss, an option in braces', `ss -H -ltn {x,-K}`],
  ['ss, an option from a value', `x=-K\nss -H -ltn $x`],
  ['date, a value that splits', `x='s -s 0'\ndate -u +%$x`],
  ['awk, an option in braces', `awk {-f,/tmp/x} y`],
  ['docker exec, the container in braces', `docker exec --user u {c,apt} sh -ec 'id'`],
  ['docker exec, a container that splits', `x='c apt y'\ndocker exec --user u $x sh -ec 'id'`],
]

describe('no arithmetic in a read-only ssh text (card d7e5da6a)', () => {
  it.each(ALLOWED)('allowed: %s', (_name, script) => { expect(deny(remote(script))).toBe(false) })
  it.each(DENIED)('denied: %s', (_name, script) => { expect(deny(remote(script))).toBe(true) })
  it.each(DENIED_ELSEWHERE)('denied: %s', (_name, script) => { expect(deny(remote(script))).toBe(true) })
  it.each(DENIED_WORDS)('denied: %s', (_name, script) => { expect(deny(remote(script))).toBe(true) })
})
