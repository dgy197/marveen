// Card f5c9b886: a backslash at the end of a line joins no lines in single quotes and in a quoted heredoc, so the read-only ssh text
// is read as it is written. Only text is judged, nothing runs.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/email-send-gate.mjs'

const deny = (command: string) => gateDecision('Bash', { command }, () => false, '/tmp').deny
const MARK = `[[ $t != *$'\\n'* ]]` // denied without the read-only reading
const HEAD = `ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 'A=1 bash --noprofile --norc -s' <<'E'`
const remote = (script: string) => `${HEAD}\n${script}\n${MARK}\nE`
const J = '\\\n' // a backslash and a newline

const ALLOWED: [string, string][] = [
  ['between two words', remote(`cat a ${J}  b`)],
  ['twice in a command', remote(`stat -c %s ${J}  a ${J}  b`)],
  ['a joined line that is empty', remote(`cat a ${J}${J}  b`)],
  ['at the start of a line', remote(`${J}cat a`)],
  ['before a pipe', remote(`cat a ${J}  | wc -l`)],
  ['after &&', remote(`test -f a && ${J}  cat a`)],
  ['in a [[ ]]', remote(`[[ -f a && ${J}  -f b ]]`)],
  ['before a heredoc, on its command line', remote(`cat ${J}  <<'H'\nx\nH`)],
  ['after a heredoc sign, on its command line', remote(`cat <<'H' ${J}  -\nx\nH`)],
  ['in a function', remote(`ro() {\n  docker exec -i --user postgres c /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C ${J}    psql -X -w -qAt -1 -P pager=off -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U u -d d -f -\n}\nro <<'S'\nselect 1;\nS`)],
  ['in the ssh line itself', remote('cat a').replace(' -T ', ` -T ${J}  `)],
  ['two backslashes at the end of a line', remote(`cat a\\\\\nid`)],
]
const DENIED: [string, string][] = [
  ['a heredoc line before the closing tag', remote(`cat <<'H'\nx${J}H\napt x\nH`)],
  ['the same with a blank before the backslash', remote(`cat <<'H'\nx ${J}H\napt x\nH`)],
  ['an empty heredoc line but for the backslash', remote(`cat <<'H'\n${J}H\napt x\nH`)],
  ['the closing tag itself is joined', remote(`cat <<'H'\nx\nH${J}\napt x\nH`)],
  ['two heredocs', remote(`cat <<'H' <<'K'\nx\nH\ny${J}K\napt x\nK`)],
  ['a heredoc in a function', remote(`f() {\ncat <<'H'\nx${J}H\napt x\nH\n}\nf`)],
  ['a heredoc in $( )', remote(`cat "$(cat <<'H'\nx${J}H\napt x\nH\n)"`)],
  ['a heredoc in a case arm', remote(`case $x in\n'a')\ncat <<'H'\nx${J}H\napt x\nH\n;;\nesac`)],
  ['a heredoc in docker exec sh -ec', remote(`docker exec -i --user u c sh -ec 'cat <<"H"\nx${J}H\napt x\nH'`)],
  ['a python heredoc', remote(`/usr/bin/python3 -I -S -B - <<'P'\nprint(1)${J}P\napt x\nP`)],
  ['two backslashes, then a program', remote(`cat a\\\\\napt x`)],
  ['two backslashes in double quotes, then a program', remote(`cat "a\\\\\n" \\\\\napt x`)],
  ['four backslashes, then a program', remote(`cat a \\\\\\\\\napt x`)],
  ['the tag of the ssh heredoc after a joined line: the rest runs here', `${HEAD}\ncat a ${J}E\napt x\n${MARK}\nE`],
  ['the same in a remote heredoc', `${HEAD}\ncat <<'H'\nx${J}E\napt x\nH\n${MARK}\nE`],
  ['a joined line in the tag of the ssh heredoc', remote('cat a').replace(`<<'E'`, `<<'${J}E'`)],
  ['a joined line in a word', remote(`c${J}at a`)],
  ['a joined line in double quotes', remote(`cat "a${J}b"`)],
  ['a joined line in $( )', remote(`cat $${J}(apt x)`)],
  ['a joined line in &&, then a program', remote(`id &${J}& apt x`)],
]

describe('email-send-gate: joined lines in a read-only ssh text (card f5c9b886)', () => {
  it.each(ALLOWED)('allows: %s', (_name, cmd) => expect(deny(cmd)).toBe(false))
  it.each(DENIED)('denies: %s', (_name, cmd) => expect(deny(cmd)).toBe(true))
})
