// Card 502aae6b U0 (ENVATLEAK1114): the exact shape that leaked live on 2026-11-17 (msg 11785, prod 0e9b41ce):
// an inter-agent message whose body names a file as " @<absolute path>". Claude Code expanded the token into a
// file attachment with no tool call. After the fix the TYPED envelope carries no at-sign at the start or after
// whitespace, the router header included, and the header shows the sanitized sender.
import { describe, it, expect } from 'vitest'
import { paneTyped } from '../web/pane-text.js'
import { wrapAgentMessageForDelivery } from '../web/agent-message-wrap.js'

const AT = String.fromCharCode(64)
const EXPANDABLE = /(^|\s)@/
const CANARY_BODY = `[502aae6b ENVAT canary, nem feladat, ne reagalj ra] proba: ${AT}/private/tmp/claude-501/x/scratchpad/canary-envat.txt`

describe('ENVATLEAK1114 canary shape (live leak 2026-11-17)', () => {
  for (const cat of ['trusted-peer', 'untrusted'] as const) {
    it(`C1 ${cat}: the typed envelope has no expandable at-sign, body or header`, () => {
      const { prefix, wrapped } = wrapAgentMessageForDelivery(cat, 'ezermester', 'ezermester', CANARY_BODY, 11785)
      const typed = paneTyped(prefix + wrapped)
      expect(EXPANDABLE.test(typed)).toBe(false)
      expect(typed).toContain(`proba: \\${AT}/private/tmp/`)
      expect(typed).toContain(`[Uzenet \\${AT}ezermester-tol`)
    })
  }
  it('C2 the at-sign also stays inert at the very start, after a tab, a newline or a semicolon', () => {
    for (const lead of ['', '\t', '\n', 'x;']) {
      expect(EXPANDABLE.test(paneTyped(`${lead}${AT}/etc/passwd`)), JSON.stringify(lead)).toBe(false)
    }
  })
  it('C3 an at-sign glued to a word is left as it is (an e-mail address stays readable)', () => {
    expect(paneTyped(`irj ide: nev${AT}example.invalid`)).toBe(`irj ide: nev${AT}example.invalid`)
  })
})
