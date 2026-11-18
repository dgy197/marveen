import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
// @ts-expect-error -- plain .mjs module without types
import { scriptRunSends } from '../../scripts/email-send-gate.mjs'

// BINDBODY502 (card 502aae6b U1c, BE-A1): the literal-variable binder skipped the spans of the quote-blind heredoc
// regex, so a `<<EOF` that is NOT a heredoc (quoted, here-string, comment, escaped, inside bash -c) hid a real
// `X=send.py` line and `python3 $X` was bound to the harmless first value. A name written anywhere else in the command,
// bodies included, is no longer bound: the run stays undecidable, a send. Text only: the gate reads the string.

let D = ''
beforeAll(() => {
  D = mkdtempSync(join(tmpdir(), 'bindbody502-'))
  writeFileSync(join(D, 'clean.py'), 'print(1)\n')
  writeFileSync(join(D, 'send.py'), "import smtplib\nsmtplib.SMTP('h').sendmail('a', ['b'], 'x')\n")
})
afterAll(() => { if (D) rmSync(D, { recursive: true, force: true }) })

const HIDDEN: Array<[string, string]> = [
  ['double-quoted <<EOF', 'X=clean.py; echo "<<EOF"\nX=send.py\nEOF\npython3 $X'],
  ['single-quoted <<EOF', "X=clean.py; echo '<<EOF'\nX=send.py\nEOF\npython3 $X"],
  ['here-string <<<EOF', 'X=clean.py; cat <<<EOF\nX=send.py\nEOF\npython3 $X'],
  ['comment # <<EOF', 'X=clean.py # <<EOF\nX=send.py\nEOF\npython3 $X'],
  ['escaped \\<<EOF', 'X=clean.py; echo \\<<EOF\nX=send.py\nEOF\npython3 $X'],
  ["inside bash -c 'cat <<EOF'", "X=clean.py; bash -c 'cat <<EOF'\nX=send.py\nEOF\npython3 $X"],
]

describe('BINDBODY502: a hidden reassignment keeps the variable unbound', () => {
  for (const [what, cmd] of HIDDEN) {
    it(`${what}: a send`, () => {
      expect(scriptRunSends(cmd, D)).toBe(true)
    })
  }
  it('control: the plain literal binding still judges the bound harmless script (not a send)', () => {
    expect(scriptRunSends('X=clean.py; python3 $X', D)).toBe(false)
  })
  it('control: the plain literal binding to the sender is a send', () => {
    expect(scriptRunSends('X=send.py; python3 $X', D)).toBe(true)
  })
})
