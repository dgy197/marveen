/**
 * Memory write gate, rubric g2 (card 3e9f6c28, b2): the shadow week showed 21 of 49 decided rows with a
 * non-CREATE op below its threshold, nearly all for a merely RELATED earlier entry. g2 tells the model that
 * related is not the same and that a low-confidence link is a CREATE. The parser stays as in g1: it never
 * rewrites the model's op from the reason text (review b2-E1: a reason regex also matched reasons that
 * confirm the same fact, e.g. "does not replace X but confirms it").
 */
import { describe, it, expect } from 'vitest'
import { buildSystem, RUBRIC } from '../memory-gate/prompt.js'
import { parseGateOutput } from '../memory-gate/parse.js'

const NONCE = '0123456789abcdef'
const LABELS = ['C1', 'C2']
const ans = (op: string, target: string | null, confidence: number, reason: string) =>
  JSON.stringify({ op, target, confidence, reason })

describe('g2 rubric text', () => {
  const sys = buildSystem(NONCE)
  // g3 (card 943bc128) only changed the answer-format lines; the g2 wording below is still in the prompt.
  it('is rubric g3', () => {
    expect(RUBRIC).toBe('g3')
  })
  it('says a related entry is a CREATE, not a link', () => {
    expect(sys).toMatch(/related is not the same/i)
    expect(sys).toMatch(/same project, person or topic is not enough/i)
  })
  it('says a non-CREATE operation needs confidence 0.7 or more, otherwise CREATE', () => {
    expect(sys).toMatch(/below 0\.7.*CREATE/i)
  })
  it('says the reason must agree with the operation', () => {
    expect(sys).toMatch(/if your reason says the entries differ.*CREATE/i)
  })
})

describe('g2 parser: the op is the model\'s, never rewritten from the reason text', () => {
  it.each([
    ['REINFORCE', 'The new entry does not replace C2 but confirms it'],
    ['REINFORCE', 'Nem ugyanaz a megfogalmazás, de ugyanaz a tény, mint C2'],
    ['REINFORCE', 'not the same wording, same fact'],
    ['SUPERSEDE', 'Deadline is not the same as in C2, the newer date replaces it'],
    ['REINFORCE', 'no overlap with C1; C2 states the same rule'],
  ])('keeps %s for "%s"', (op, reason) => {
    const r = parseGateOutput(ans(op, 'C2', 0.9, reason), LABELS, NONCE)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.decision.op).toBe(op)
    expect(r.decision.target).toBe('C2')
    expect(r.decision.confidence).toBe(0.9)
    expect(r.decision.reason).toBe(reason)
  })

  it('a CREATE parses as a CREATE with target null', () => {
    const r = parseGateOutput(ans('CREATE', null, 0.8, 'no overlap with any earlier entry'), LABELS, NONCE)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.decision.op).toBe('CREATE')
    expect(r.decision.target).toBeNull()
  })
})
