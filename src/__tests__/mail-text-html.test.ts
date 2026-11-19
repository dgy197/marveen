import { describe, it, expect } from 'vitest'
import { RENDER_MODES, renderLinesV1 } from '../mail-text-html.js'

const P = '<p style="margin:0 0 12pt 0">'
const LI = '<li style="margin:0 0 6pt 0">'

const html = (body: string): string => {
  const r = renderLinesV1(body)
  if (!r.ok) throw new Error(`unexpected refusal: ${r.error}`)
  return r.html
}
const refusal = (body: string): string => {
  const r = renderLinesV1(body)
  return r.ok ? '' : r.error
}

// The KEFAG-like sample of the spec (fictitious data): the mandatory branch of the
// andi-ajanlat-ertesito shape, no optional blocks.
const SAMPLE_BODY = [
  'Szia Andi!',
  '',
  'Ajánlatkérés érkezett a decsigy@fireeng.hu címre (2026-11-18), feladó: Minta Péter (minta.peter@example.hu), Minta Kft.',
  'Összefoglaló a levélből:',
  '- Feladat: tűzvédelmi tervezés raktárcsarnok bővítéséhez',
  '- Tervfázisok: engedélyezési és kiviteli terv',
  '- Funkció: raktár',
  '- Tervezési alapterület: kb. 2400 m2',
  '- Határidő: nem derül ki',
  '- Ami a levélből nem világos: a tárolt anyagok mennyisége',
  '',
  'Javasolt MiniCRM-adatlapnév (Ajánlat fül): Példa raktárcsarnok bővítés tervezése',
  'Csatolmány nincs.',
  'Az összefoglaló kizárólag a levél szövegéből készült; ahol a levél nem mondja, ott "nem derül ki" áll.',
  '',
  'Üdvözlettel,',
  'Brainy, Gyuri AI asszisztense',
].join('\n')

const SAMPLE_HTML = [
  `${P}Szia Andi!</p>`,
  `${P}Ajánlatkérés érkezett a decsigy@fireeng.hu címre (2026-11-18), feladó: Minta Péter (minta.peter@example.hu), Minta Kft.</p>`,
  `${P}Összefoglaló a levélből:</p>`,
  '<ul>',
  `${LI}Feladat: tűzvédelmi tervezés raktárcsarnok bővítéséhez</li>`,
  `${LI}Tervfázisok: engedélyezési és kiviteli terv</li>`,
  `${LI}Funkció: raktár</li>`,
  `${LI}Tervezési alapterület: kb. 2400 m2</li>`,
  `${LI}Határidő: nem derül ki</li>`,
  `${LI}Ami a levélből nem világos: a tárolt anyagok mennyisége</li>`,
  '</ul>',
  `${P}Javasolt MiniCRM-adatlapnév (Ajánlat fül): Példa raktárcsarnok bővítés tervezése</p>`,
  `${P}Csatolmány nincs.</p>`,
  `${P}Az összefoglaló kizárólag a levél szövegéből készült; ahol a levél nem mondja, ott &quot;nem derül ki&quot; áll.</p>`,
  `${P}Üdvözlettel,</p>`,
  `${P}Brainy, Gyuri AI asszisztense</p>`,
].join('\n')

describe('RENDER_MODES', () => {
  it('lists exactly lines-v1', () => {
    expect([...RENDER_MODES]).toEqual(['lines-v1'])
  })
})

describe('renderLinesV1: the KEFAG-like sample (spec point 8)', () => {
  it('is the exact expected HTML: 8 paragraphs, one <ul> with 6 items, order 3 p / ul / 5 p', () => {
    const out = html(SAMPLE_BODY)
    expect(out).toBe(SAMPLE_HTML)
    expect(out.split(P).length - 1).toBe(8)
    expect(out.split('<ul>').length - 1).toBe(1)
    expect(out.split(LI).length - 1).toBe(6)
    expect(out.indexOf('<ul>')).toBeGreaterThan(out.indexOf('Összefoglaló a levélből:'))
    expect(out).not.toMatch(/<br|<html|<body|<div/)
    expect(out.endsWith('\n')).toBe(false)
  })
})

describe('renderLinesV1: L3 blank lines', () => {
  it('leading, trailing and repeated blank lines and the final LF add nothing', () => {
    expect(html('\n\nA\n\n\n\nB\n\n')).toBe(`${P}A</p>\n${P}B</p>`)
    expect(html('A\n')).toBe(`${P}A</p>`)
    expect(html('A')).toBe(`${P}A</p>`)
  })

  it('a line of only spaces and tabs is blank', () => {
    expect(html('A\n \t \nB')).toBe(`${P}A</p>\n${P}B</p>`)
    expect(html('  \nA\n\t')).toBe(`${P}A</p>`)
  })

  it('a blank line closes an open list, so two groups make two <ul>', () => {
    expect(html('- a\n\n- b')).toBe(`<ul>\n${LI}a</li>\n</ul>\n<ul>\n${LI}b</li>\n</ul>`)
    expect(html('- a\n \t\n- b')).toBe(`<ul>\n${LI}a</li>\n</ul>\n<ul>\n${LI}b</li>\n</ul>`)
  })
})

describe('renderLinesV1: L4 list lines', () => {
  it('consecutive list lines are one <ul>; the content is line.slice(2), untrimmed', () => {
    expect(html('- A\n- B')).toBe(`<ul>\n${LI}A</li>\n${LI}B</li>\n</ul>`)
    expect(html('-   spaced  ')).toBe(`<ul>\n${LI}  spaced  </li>\n</ul>`)
  })

  it('an empty list item (just "- ", or "- " and spaces) is an empty <li>, not an error', () => {
    expect(html('- ')).toBe(`<ul>\n${LI}</li>\n</ul>`)
    expect(html('-  ')).toBe(`<ul>\n${LI} </li>\n</ul>`)
  })

  it('"-", "-x", " - x" and a tab-led "- x" are paragraphs', () => {
    expect(html('-')).toBe(`${P}-</p>`)
    expect(html('-x')).toBe(`${P}-x</p>`)
    expect(html(' - x')).toBe(`${P} - x</p>`)
    expect(html('\t- x')).toBe(`${P}\t- x</p>`)
    expect(html('-\tx')).toBe(`${P}-\tx</p>`)
    expect(html('-- x')).toBe(`${P}-- x</p>`)
  })

  it('a non-list line closes the list; a list after text opens a new one', () => {
    expect(html('A\n- b\nC\n- d')).toBe(`${P}A</p>\n<ul>\n${LI}b</li>\n</ul>\n${P}C</p>\n<ul>\n${LI}d</li>\n</ul>`)
  })
})

describe('renderLinesV1: L5 paragraphs', () => {
  it('no trim: leading and trailing spaces stay in the source text', () => {
    expect(html('  A  ')).toBe(`${P}  A  </p>`)
  })

  it('a single LF is NOT merged into the previous line: every line is its own paragraph', () => {
    expect(html('A\nB')).toBe(`${P}A</p>\n${P}B</p>`)
  })
})

describe('renderLinesV1: L6 escaping', () => {
  it('escapes exactly & < > " \' and nothing else', () => {
    expect(html('a & b < c > d " e \' f')).toBe(`${P}a &amp; b &lt; c &gt; d &quot; e &#39; f</p>`)
  })

  it('does not double-escape: an input that already reads like an entity gets its & escaped', () => {
    expect(html('&lt;')).toBe(`${P}&amp;lt;</p>`)
    expect(html('&amp;')).toBe(`${P}&amp;amp;</p>`)
  })

  it('keeps accents, emoji and other characters as UTF-8', () => {
    expect(html('árvíztűrő tükörfúrógép ŐŰ 😀 €')).toBe(`${P}árvíztűrő tükörfúrógép ŐŰ 😀 €</p>`)
  })

  it('an injected tag, link or script is inert in a paragraph and in a list item', () => {
    const evil = '<a href="x">y</a><script>alert(1)</script>'
    const out = html(`${evil}\n- ${evil}`)
    const stripped = out
      .split(P).join('')
      .split('</p>').join('')
      .split('<ul>').join('')
      .split('</ul>').join('')
      .split(LI).join('')
      .split('</li>').join('')
    expect(stripped).not.toMatch(/[<>"']/)
    expect(out).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
    expect(out).not.toContain('<a ')
    expect(out).not.toContain('<script')
  })
})

describe('renderLinesV1: refusals', () => {
  it('L1: a CR anywhere is refused, also as part of CRLF and a lone CR', () => {
    expect(refusal('A\r\nB')).toMatch(/carriage return/)
    expect(refusal('A\rB')).toMatch(/carriage return/)
    expect(refusal('\r')).toMatch(/carriage return/)
    expect(refusal('- a\r')).toMatch(/carriage return/)
  })

  it('L8: a body with no non-blank line is refused', () => {
    for (const body of ['', '\n', '\n\n\n', ' ', ' \t \n \t', '\t']) {
      expect(refusal(body), JSON.stringify(body)).toMatch(/nothing to render/)
    }
  })

  it('a refusal carries no html key and never echoes the body', () => {
    const r = renderLinesV1('titkos\rszoveg')
    expect(r.ok).toBe(false)
    expect('html' in r).toBe(false)
    expect(r.ok ? '' : r.error).not.toContain('titkos')
  })
})

describe('renderLinesV1: L9 determinism', () => {
  it('the same input gives the same bytes on every call', () => {
    const a = html(SAMPLE_BODY)
    const b = html(SAMPLE_BODY)
    expect(a).toBe(b)
    expect(Buffer.from(a, 'utf-8').equals(Buffer.from(b, 'utf-8'))).toBe(true)
  })

  it('does not depend on the clock or the locale', () => {
    const before = html(SAMPLE_BODY)
    const savedLang = process.env.LANG
    const savedLc = process.env.LC_ALL
    try {
      process.env.LANG = 'tr_TR.UTF-8'
      process.env.LC_ALL = 'tr_TR.UTF-8'
      expect(html(SAMPLE_BODY)).toBe(before)
    } finally {
      if (savedLang === undefined) delete process.env.LANG
      else process.env.LANG = savedLang
      if (savedLc === undefined) delete process.env.LC_ALL
      else process.env.LC_ALL = savedLc
    }
  })
})
