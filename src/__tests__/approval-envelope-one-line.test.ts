// Ported from the upstream v1.57.0 approval-envelope.test.ts (card a3ca0dd7). The hash twin of the Python gate is
// covered by our own approval-envelope.test.ts; display never enters the hash.
import { describe, it, expect } from 'vitest'
import { contentAnchor, envelopeText, oneLine, type MailEnvelope } from '../approval-envelope.js'
import { ONE_LINE_FIELDS, CONTROL_RX, BREAK, BELL, BIDI_GROUPS, BIDI_RX, INVISIBLE_GROUPS, INVISIBLE_RX, PROPERTY_GROUPS, CONFUSE_GROUPS, CONFUSE_RX, ADDRESS_FIELDS, ADDRESS_CASES, BREAK_IN_ADDRESS_TOKEN } from './helpers/envelope-one-line-fields.js'

// ENVTEXTONELINE1218 (Dani's #3617 review): a field value can add no line to the owner's text. Per field: a line break
// that would forge "Szöveg:"/"Text:" and a false line, and one control character; both languages. The letter's own
// text keeps its line breaks, and the anchor is the envelope's, not the text's.
describe('envelopeText: every field value is one line (ENVTEXTONELINE1218)', () => {
  const base: MailEnvelope = { envelope_v: 1, to: ['a@example.com'], cc: [], bcc: [], text: 'Tárgy\n\nElső sor\nMásodik sor' }
  for (const lang of ['hu', 'en'] as const) {
    const textLabel = lang === 'hu' ? 'Szöveg:' : 'Text:'
    const lineCount = (env: MailEnvelope) => envelopeText(env, 'h', lang).split('\n').length
    for (const [name, make] of ONE_LINE_FIELDS) {
      it(`${lang}: ${name}: a line break adds no line, the break shows as \\n`, () => {
        const clean = { ...base, ...make('') }
        const forged = { ...base, ...make(BREAK) }
        const s = envelopeText(forged, 'h', lang)
        expect(lineCount(forged)).toBe(lineCount(clean))
        expect(s.split('\n').filter((l) => l === textLabel || l === 'Szöveg:')).toEqual([textLabel])
        expect(s.split('\n')).not.toContain('HAMIS SOR')
        expect(s).toContain(BREAK_IN_ADDRESS_TOKEN.has(name) ? '\\nSz\\u00f6veg:\\nHAMIS SOR' : '\\nSzöveg:\\nHAMIS SOR')
      })
      it(`${lang}: ${name}: a control character shows in a visible form`, () => {
        const clean = { ...base, ...make('') }
        const forged = { ...base, ...make(BELL) }
        const s = envelopeText(forged, 'h', lang)
        expect(lineCount(forged)).toBe(lineCount(clean))
        expect(s).not.toMatch(CONTROL_RX)
        expect(s).toContain('x\\u0007y\\u2028z\\u0085w')
      })
    }
    it(`${lang}: the letter's own text keeps its line breaks; the anchor line is the one given`, () => {
      const s = envelopeText(base, 'h', lang).split('\n')
      expect(s.slice(s.indexOf(textLabel) + 1, s.indexOf(textLabel) + 5)).toEqual(['Tárgy', '', 'Első sor', 'Második sor'])
      expect(s[s.length - 1]).toMatch(/: h$/)
    })
  }

  it('the anchor is unchanged: it is taken from the envelope, the display does not enter it', () => {
    for (const [, make] of ONE_LINE_FIELDS) {
      const env = { ...base, ...make(BREAK) }
      expect(contentAnchor(env)).toBe(contentAnchor(JSON.parse(JSON.stringify(env))))
      expect(contentAnchor(env)).not.toBe(contentAnchor({ ...base, ...make('\\nSzöveg:\\nHAMIS SOR') }))
    }
  })

  for (const [group, raw, shown] of BIDI_GROUPS) {
    it(`a text-direction control (${group}) in a field shows in a visible form (Samu 103355)`, () => {
      const env: MailEnvelope = { ...base, from: `x${raw}@example.hu` }
      for (const lang of ['hu', 'en'] as const) {
        const s = envelopeText(env, 'h', lang)
        expect(s).not.toMatch(BIDI_RX)
        expect(s).toContain(`x${shown}@example.hu`)
      }
    })
  }

  for (const [group, raw, shown] of INVISIBLE_GROUPS) {
    for (const [name, make] of ONE_LINE_FIELDS) {
      it(`a zero-width/invisible character (${group}) in ${name} shows in a visible form (APPROVALAGENTID1218)`, () => {
        const env: MailEnvelope = { ...base, ...make(`x${raw}y`) }
        for (const lang of ['hu', 'en'] as const) {
          const s = envelopeText(env, 'h', lang)
          expect(s.slice(0, s.indexOf(lang === 'hu' ? 'Szöveg:' : 'Text:'))).not.toMatch(INVISIBLE_RX)
          expect(s).toContain(`x${shown}y`)
        }
      })
    }
  }

  for (const [group, raw, shown] of PROPERTY_GROUPS) {
    for (const [name, make] of ONE_LINE_FIELDS) {
      it(`a Default_Ignorable/Cf character (${group}) in ${name} shows in a visible form (ONELINEDEFIGN1218)`, () => {
        const env: MailEnvelope = { ...base, ...make(`x${raw}y`) }
        for (const lang of ['hu', 'en'] as const) {
          const s = envelopeText(env, 'h', lang)
          expect(s.slice(0, s.indexOf(lang === 'hu' ? 'Szöveg:' : 'Text:'))).not.toMatch(INVISIBLE_RX)
          expect(s).toContain(`x${shown}y`)
        }
      })
    }
  }

  for (const [group, raw, shown] of CONFUSE_GROUPS) {
    for (const [name, make] of ONE_LINE_FIELDS) {
      it(`a confusable character (${group}) in ${name} shows in a visible form (ONELINECONFUSE1218)`, () => {
        const env: MailEnvelope = { ...base, ...make(`x${raw}y`) }
        for (const lang of ['hu', 'en'] as const) {
          const s = envelopeText(env, 'h', lang)
          expect(s.slice(0, s.indexOf(lang === 'hu' ? 'Szöveg:' : 'Text:'))).not.toMatch(CONFUSE_RX)
          expect(s).toContain(`x${shown}y`)
        }
      })
    }
  }

  for (const [name, make] of ADDRESS_FIELDS) {
    for (const [what, raw, shown] of ADDRESS_CASES) {
      it(`${name}: ${what} (ONELINECONFUSE1218, the address token)`, () => {
        const env: MailEnvelope = { ...base, ...make(raw) }
        for (const lang of ['hu', 'en'] as const) expect(envelopeText(env, 'h', lang)).toContain(`: ${shown}`)
      })
    }
  }

  it('a field that is not an address keeps its non-ASCII characters readable (ONELINECONFUSE1218)', () => {
    const env: MailEnvelope = { ...base, message_id: 'béla@exámple.hu', attachments: [{ name: 'Árvíz@tűrő.pdf', sha256: 'cd'.repeat(32), size: 3 }] }
    for (const lang of ['hu', 'en'] as const) {
      expect(envelopeText(env, 'h', lang)).toContain(': béla@exámple.hu')
      expect(envelopeText(env, 'h', lang)).toContain(': Árvíz@tűrő.pdf (sha256')
    }
  })

  it('a real U+200B and the six characters "\\u200b" never show alike, in any field (ONELINECONFUSE1218)', () => {
    for (const [name, make] of ONE_LINE_FIELDS) {
      const real = { ...base, ...make('x\u200by') }
      const literal = { ...base, ...make('x\\u200by') }
      for (const lang of ['hu', 'en'] as const) {
        expect(envelopeText(real, 'h', lang), name).not.toBe(envelopeText(literal, 'h', lang))
        expect(envelopeText(real, 'h', lang), name).toContain('x\\u200by')
        expect(envelopeText(literal, 'h', lang), name).toContain('x\\\\u200by')
      }
    }
  })

  it('oneLine escapes every C0, DEL, C1, line/paragraph separator, text-direction control, zero-width/invisible, Default_Ignorable, Cf, Zs (but U+0020), U+2800, Co and Cn character, a lone surrogate and the backslash, and nothing else', () => {
    // ONELINEDEFIGN1218: the hand list of #3624/#3627, kept as it was, and the two properties.
    const handList = (c: number) => c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c === 0x2028 || c === 0x2029
      || c === 0x061c || c === 0x200e || c === 0x200f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)
      || c === 0x00ad || (c >= 0x200b && c <= 0x200d) || c === 0x2060 || c === 0xfeff
    // ONELINECONFUSE1218: U+2800 and the backslash by hand; Zs, Co and Cn by property; U+0020 is the one space kept.
    const confuseHand = (c: number) => c === 0x2800 || c === 0x5c
    const property = /^[\p{Default_Ignorable_Code_Point}\p{Cf}\p{Zs}\p{Co}\p{Cn}]$/u
    let escaped = 0
    for (let c = 0; c <= 0x10ffff; c++) {
      if (c >= 0xd800 && c <= 0xdfff) continue // lone surrogates: below, one by one
      const ch = String.fromCodePoint(c)
      const control = c !== 0x20 && (handList(c) || confuseHand(c) || property.test(ch))
      const out = oneLine(ch)
      if ((out === ch) === control) expect(out === ch, `U+${c.toString(16).padStart(4, '0')}`).toBe(!control)
      if (control) {
        escaped++
        if (!/^\\(\\|n|r|t|u[0-9a-f]{4}|u\{[0-9a-f]{5,6}\})$/.test(out)) expect(out).toMatch(/^\\(\\|n|r|t|u[0-9a-f]{4}|u\{[0-9a-f]{5,6}\})$/)
      }
      // the new class is a superset of the #3627 one: every hand-list character is still escaped
      if (handList(c) && out === ch) expect(out, `U+${c.toString(16)} left the class`).not.toBe(ch)
    }
    // the unassigned code points alone are some hundred thousands: the class cannot have shrunk to the old one
    expect(escaped).toBeGreaterThan(700000)
    // a lone surrogate (Cs), each of the 2048, alone and next to a character; a valid pair stays as written
    for (let c = 0xd800; c <= 0xdfff; c++) {
      const shown = `\\u${c.toString(16)}`
      if (oneLine(String.fromCharCode(c)) !== shown) expect(oneLine(String.fromCharCode(c))).toBe(shown)
      if (oneLine(`a${String.fromCharCode(c)}b`) !== `a${shown}b`) expect(oneLine(`a${String.fromCharCode(c)}b`)).toBe(`a${shown}b`)
    }
    expect(oneLine('\ud83d\ude00')).toBe('\ud83d\ude00')
    expect(oneLine('a b')).toBe('a b')
    expect(oneLine('ékezet 😀 "q" <a> \\')).toBe('ékezet 😀 "q" <a> \\\\')
    // the other direction: plain text stays as written (Hungarian accents, Latin, digits, an emoji without a selector)
    expect(oneLine('Árvíztűrő tükörfúrógép ÁÉÍÓÖŐÚÜŰ áéíóöőúüű 0123456789 ❤ 👍 🏴 ⌛')).toBe('Árvíztűrő tükörfúrógép ÁÉÍÓÖŐÚÜŰ áéíóöőúüű 0123456789 ❤ 👍 🏴 ⌛')
    // the accepted cost, measured: a selector, a keycap or a tag flag in a value shows its escaped part
    expect(oneLine('Szerződés \u2764\ufe0f.pdf')).toBe('Szerződés \u2764\\ufe0f.pdf')
    expect(oneLine('1\ufe0f\u20e3')).toBe('1\\ufe0f\u20e3')
    expect(oneLine('\u{1f3f4}\u{e0067}\u{e007f}')).toBe('\u{1f3f4}\\u{e0067}\\u{e007f}')
    // APPROVALAGENTID1218: the zero-width characters no longer stay as they are (this assert was the opposite in #3624)
    expect(oneLine('a\u200bb\u200cc\u200dd\ufeffe\u2060f\u00adg')).toBe('a\\u200bb\\u200cc\\u200dd\\ufeffe\\u2060f\\u00adg')
  })

  it("the letter's own text is not a field value: a zero-width character in it stays as written", () => {
    const s = envelopeText({ ...base, text: 'Tárgy\n\nszó\u200bköz' }, 'h', 'hu')
    expect(s).toContain('szó\u200bköz')
  })
})
