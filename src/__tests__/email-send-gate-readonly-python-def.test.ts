// Card 582be950: a read-only python part may not give a listed name (json, sys, sorted ...) to a parameter, also not to one that
// stands after a call in the head of the def. Only text is judged, nothing runs.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/email-send-gate.mjs'

const deny = (command: string) => gateDecision('Bash', { command }, () => false, '/tmp').deny
const python = (body: string) =>
  `ssh -i ~/.ssh/k -p 2222 -F none -T -o BatchMode=yes u@192.0.2.7 'A=1 bash --noprofile --norc -s' <<'E'\n/usr/bin/python3 -I -S -B - <<'P'\nimport json, sys\nbase = 1\ndef g():\n    return 1\n${body}\nP\n[[ $t != *$'\\n'* ]]\nE` // the last line: denied without the read-only reading

const ALLOWED: [string, string][] = [
  ['plain parameters', 'def f(a, b):\n    return b\nprint(f(1, 2))'],
  ['a call in the head, last', 'def f(a, b=g()):\n    return a\nprint(f(1))'],
  ['a listed word in the body', 'def f(a: g()):\n    return len(a)\nprint(json.loads(sys.argv[1]))'],
  ['two defs', 'def f(a: g()):\n    return a\ndef h(b):\n    return sorted(b)\nprint(h(f(1)))'],
]
const DENIED: [string, string][] = [
  ['a module after an annotation', 'def f(a: g(), json):\n    return json.load'],
  ['a module with an annotation of its own', 'def f(a=g(), sys: base = base):\n    return sys.stdout'],
  ['a builtin after an annotation', 'def f(a: g(), print):\n    print(a)'],
  ['two builtins', 'def f(a: g(), str, sorted):\n    return sorted(str)'],
  ['after two calls', 'def f(a: g(), b: g(), len):\n    return len(a)'],
  ['after a call in a call', 'def f(a: g(g()), len):\n    return len(a)'],
  ['after a call in a list', 'def f(a: [g()], len):\n    return len(a)'],
  ['the builtin of python 3.13', '_IncompleteInputError = 1\nprint(_IncompleteInputError)'],
  // denied before this card too: the names after the call do not become known names
  ['a new name after a call', 'def f(a: g(), b):\n    return b'],
]

describe('the head of a def in a read-only python part (card 582be950)', () => {
  it.each(ALLOWED)('allowed: %s', (_name, body) => { expect(deny(python(body))).toBe(false) })
  it.each(DENIED)('denied: %s', (_name, body) => { expect(deny(python(body))).toBe(true) })
})
