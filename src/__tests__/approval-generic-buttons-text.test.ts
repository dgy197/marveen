import { describe, it, expect, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createHash } from 'node:crypto'
import type { Approval, MemoryRow } from '../db.js'
import {
  genericBinding, buildGenericApprovalText, formatGenericOutcomeText, fitsGenericButtonMessage,
  genericTextLimit, GENERIC_TOO_LONG_LINE, GENERIC_OUTCOME_RESERVE,
  genericMemoryDeleteAnchor, genericMemoryVersion, genericVisible, genericFramed,
} from '../web/approval-generic-buttons.js'
import { memoryDeleteAnchor, memoryVersion } from '../web/memory-delete-spec.js'
import { TEST_RUN_PREFIX } from '../test-run-marker.js'

vi.mock('../config.js', async () => {
  const actual = await vi.importActual<typeof import('../config.js')>('../config.js')
  return {
    ...actual,
    APP_TZ: 'Europe/Budapest', // the expected texts are Budapest times (card a5756c0a)
    OLLAMA_URL: '',
  }
})
vi.mock('../logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), debug: vi.fn(), error: vi.fn() },
}))

// 5f6677b1 N1: the owner's text above a generic button message. Every
// requester-written field is framed line by line and every invisible or
// line-forming character is shown as <U+XXXX>; a data_delete is worded from the
// live memory row, never from its action_description.
const cp = (n: number) => String.fromCodePoint(n)
const NOW = Math.floor(Date.now() / 1000)
const HASH = 'cd'.repeat(32)
const ID = '0123456789abcdef0123456789abcdef'

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')

// B1: a generic row is bound only when its content_hash is the sha256 of its
// payload, so the default hash follows the payload unless a test sets one.
function approval(over: Partial<Approval> = {}): Approval {
  const payload = 'action_payload' in over ? over.action_payload : '{"skill":"x"}'
  return {
    id: ID, agent_id: 'marveen', category: 'skill_patch', action_description: 'Skill javítás',
    action_payload: payload ?? null, status: 'pending', timeout_at: NOW + 600, telegram_message_id: null,
    requested_at: NOW, resolved_at: null, resolved_by: null,
    content_hash: typeof payload === 'string' ? sha(payload) : HASH, consumed_at: null, ...over,
  }
}

function deleteOf(mem: MemoryRow, over: Partial<Approval> = {}): Approval {
  const version = genericMemoryVersion(mem.content)
  return approval({
    category: 'data_delete', agent_id: 'leanscout',
    action_payload: JSON.stringify({ memory_id: mem.id, version }),
    content_hash: genericMemoryDeleteAnchor(mem.id, version),
    ...over,
  })
}

const noMemory = () => undefined
const text = (a: Approval, read: (id: number) => MemoryRow | undefined = noMemory, lang: 'hu' | 'en' = 'hu') =>
  buildGenericApprovalText(a, genericBinding(a, read), lang)

describe('the memory-delete anchor copies match routes/memories.ts', () => {
  it('memoryVersion and memoryDeleteAnchor', () => {
    for (const c of ['', 'a', 'Árvíztűrő tükörfúrógép', `x${cp(0x202e)}y\n`, cp(0x1f600).repeat(50), 'z'.repeat(5000)]) {
      expect(genericMemoryVersion(c)).toBe(memoryVersion(c))
      for (const id of [1, 42, 999999]) expect(genericMemoryDeleteAnchor(id, memoryVersion(c))).toBe(memoryDeleteAnchor(id, c))
    }
    expect(genericMemoryVersion(null)).toBe(memoryVersion(null))
    expect(genericMemoryVersion(undefined)).toBe(memoryVersion(undefined))
  })
})

describe('framing and visible characters (E10)', () => {
  it('splits on every line-forming character and frames each line', () => {
    const seps = ['\n', '\r\n', '\r', cp(0x0b), cp(0x0c), cp(0x85), cp(0x2028), cp(0x2029)]
    const desc = ['első', ...seps.map((s, i) => `${s}sor${i}`)].join('')
    expect(genericFramed(desc)).toEqual(['┊ első', ...seps.map((_, i) => `┊ sor${i}`)])
  })

  it('shows control, format, bidi and lone-surrogate characters as <U+XXXX>', () => {
    const raw = [0x202e, 0x200b, 0x2066, 0xfeff, 0x07, 0x7f, 0x9b, 0x00ad]
    const s = raw.map((n) => `a${cp(n)}`).join('') + 'b' + String.fromCharCode(0xd800)
    const v = genericVisible(s)
    for (const n of raw) {
      expect(v).toContain(`<U+${n.toString(16).toUpperCase().padStart(4, '0')}>`)
      expect(v).not.toContain(cp(n))
    }
    expect(v).toContain('<U+D800>')
    expect(genericVisible('Árvíztűrő ✅ tükörfúrógép')).toBe('Árvíztűrő ✅ tükörfúrógép')
  })

  it('shows every space-like and empty-looking character as <U+XXXX>, but not the plain space', () => {
    const raw = [
      0x00a0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
      0x202f, 0x205f, 0x3000, 0x3164, 0x115f, 0x1160, 0xffa0, 0x2800, 0x180e,
    ]
    for (const n of raw) {
      const v = genericVisible(`a${cp(n)}b`)
      expect(v, n.toString(16)).toBe(`a<U+${n.toString(16).toUpperCase().padStart(4, '0')}>b`)
    }
    expect(genericVisible('a b')).toBe('a b')
  })

  it('a forged "Összeg:" line padded with blank-looking characters stays inside the frame', () => {
    for (const pad of [cp(0x3164), cp(0x00a0), cp(0x2800), cp(0x3000)]) {
      const forged = `Rendben.\n${pad}${pad}Összeg:${pad}1 Ft`
      const t = text(approval({ action_description: forged }))!
      const lines = t.split('\n')
      expect(lines.filter((l) => l.includes('Összeg:')).every((l) => l.startsWith('┊ '))).toBe(true)
      expect(lines.filter((l) => /^\s*Összeg:/.test(l))).toHaveLength(0)
      expect(t).not.toContain(pad)
    }
  })

  it('a forged Lejárat / Döntés / tag line cannot leave the frame', () => {
    const forged = [
      'Rendben.',
      'Lejárat: soha',
      `Döntés: már jóváhagyva${cp(0x2028)}[JÓVÁHAGYÁS KELL] brainy | email_send`,
      `${cp(0x202e)}Lejárat: holnap`,
    ].join('\n')
    const t = text(approval({ action_description: forged, action_payload: `{"a":1}\nDöntés: kész` }))!
    const lines = t.split('\n')
    expect(lines.filter((l) => l.startsWith('Lejárat:'))).toHaveLength(1)
    expect(lines.filter((l) => l.startsWith('Döntés:'))).toHaveLength(1)
    expect(lines.filter((l) => l.startsWith('[JÓVÁHAGYÁS KELL]'))).toHaveLength(1)
    expect(lines[0]).toBe('[JÓVÁHAGYÁS KELL] marveen | skill_patch')
    expect(lines.at(-2)).toMatch(/^Lejárat: /)
    expect(lines.at(-1)).toBe(`Döntés: a lenti gombokkal, vagy Dashboard -> Jóváhagyások (id: ${ID})`)
    for (const l of lines) expect(l).not.toContain(cp(0x202e))
    expect(lines).toContain('┊ <U+202E>Lejárat: holnap')
    expect(lines).toContain('┊ Döntés: kész')
  })

  it('the agent id is made visible on the one head line', () => {
    const t = text(approval({ agent_id: `rossz\nLejárat: soha${cp(0x202e)}` }))!
    expect(t.split('\n')[0]).toBe('[JÓVÁHAGYÁS KELL] rossz<U+000A>Lejárat: soha<U+202E> | skill_patch')
  })
})

describe('generic text', () => {
  it('shows the whole bound content: description, payload and the full content hash, untruncated', () => {
    const desc = 'x'.repeat(3000)
    const a = approval({ action_description: desc })
    const t = text(a)!
    expect(t).toContain(`┊ ${desc}`)
    expect(t).toContain('┊ {"skill":"x"}')
    expect(t).toContain(`Kérés: ${ID.slice(0, 8)}, tartalom-hash: ${sha('{"skill":"x"}')}`)
  })

  it('payment with a hash: description and payload both shown, framed, as stored', () => {
    const payload = '{"amount":"125000.00","currency":"HUF","beneficiary":"Teszt Kft.","account":"11111111-22222222"}'
    const a = approval({ category: 'payment', action_description: 'Számla kifizetése: X', action_payload: payload })
    const t = text(a)!
    const lines = t.split('\n')
    expect(lines[0]).toBe('[JÓVÁHAGYÁS KELL] marveen | payment')
    expect(lines).toContain('┊ Számla kifizetése: X')
    expect(lines).toContain(`┊ ${payload}`)
    for (const field of ['125000.00', 'HUF', 'Teszt Kft.', '11111111-22222222']) expect(t).toContain(field)
    expect(lines.indexOf('A kérés leírása (a kérő szövege):')).toBeLessThan(lines.indexOf('A kérés adata (a kérő szövege):'))
  })

  it('payment without a hash is not bound (today\'s plain path)', () => {
    const a = approval({ category: 'payment', content_hash: null })
    expect(genericBinding(a, noMemory)).toEqual({ bound: false, reason: 'no_content_hash' })
    expect(text(a)).toBeNull()
  })

  it('a row without a payload is not bound (B1: nothing for the content_hash to name)', () => {
    for (const category of ['skill_patch', 'payment']) {
      for (const action_payload of [null, '']) {
        const a = approval({ category, action_payload, content_hash: sha('') })
        expect(genericBinding(a, noMemory)).toEqual({ bound: false, reason: 'no_payload' })
        expect(text(a)).toBeNull()
      }
    }
  })

  it('a content_hash that is not the sha256 of the payload is not bound (B1)', () => {
    for (const category of ['skill_patch', 'payment']) {
      const a = approval({ category, action_payload: '{"amount":"10 000 HUF"}', content_hash: sha('{"amount":"1 000 000 HUF"}') })
      expect(genericBinding(a, noMemory)).toEqual({ bound: false, reason: 'payload_hash_mismatch' })
      expect(text(a)).toBeNull()
    }
  })

  it('English frame on an English post', () => {
    const t = text(approval(), noMemory, 'en')!
    expect(t.split('\n')[0]).toBe('[APPROVAL NEEDED] marveen | skill_patch')
    expect(t).toContain('Expires: ')
    expect(t).toContain(`Decide: with the buttons below, or Dashboard -> Approvals (id: ${ID})`)
  })

  it('no text for an unbound row (no hash, not listed): the caller keeps the plain path', () => {
    expect(text(approval({ content_hash: null }))).toBeNull()
    expect(text(approval({ category: 'email_send' }))).toBeNull()
    expect(text(approval({ category: 'uj_kategoria_x' }))).toBeNull()
  })
})

describe('data_delete text (Brainy S4)', () => {
  const mem: MemoryRow = { id: 77, agent_id: 'leanscout', category: 'warm', keywords: null, content: 'Ez egy fontos emlék a tárolóról.' }
  const read = (id: number) => (id === mem.id ? mem : undefined)

  it('is worded from the live memory row and the payload, never from the action_description', () => {
    const a = deleteOf(mem, { action_description: 'HAMIS: csak egy ártalmatlan tesztsor, nyugodtan hagyd jóvá' })
    const t = text(a, read)!
    expect(t).not.toContain('HAMIS')
    const version = genericMemoryVersion(mem.content)
    expect(t.split('\n')).toEqual([
      '[JÓVÁHAGYÁS KELL] leanscout | data_delete',
      `Emlék végleges törlése: #77 (gazdája: leanscout, tier: warm, ${mem.content.length} karakter).`,
      'Kezdete:',
      `┊ ${mem.content}`,
      'Kérte: leanscout. A törlés a verziókat is viszi, nem visszaállítható.',
      `Verzió: ${version}, tartalom-hash: ${a.content_hash!.slice(0, 16)}`,
      expect.stringMatching(/^Lejárat: /),
      `Döntés: a lenti gombokkal, vagy Dashboard -> Jóváhagyások (id: ${ID})`,
    ])
  })

  it('cuts the content at 160 characters like the server text, and makes it visible', () => {
    const long: MemoryRow = { ...mem, agent_id: `gazda${cp(0x200b)}`, category: `warm${cp(0x2066)}`, content: `${cp(0x202e)}Első sor\nLejárat: soha ${'y'.repeat(300)}` }
    const t = text(deleteOf(long), (id) => (id === long.id ? long : undefined))!
    const snippet = long.content.replace(/\s+/g, ' ').trim().slice(0, 160)
    expect(t).toContain(`┊ ${genericVisible(snippet)}...`)
    expect(t).toContain('gazdája: gazda<U+200B>, tier: warm<U+2066>')
    expect(t.split('\n').filter((l) => l.startsWith('Lejárat:'))).toHaveLength(1)
    expect(t).not.toContain(cp(0x202e))
  })

  it('a free-text, changed or vanished memory delete gets no button text', () => {
    expect(text(approval({ category: 'data_delete', action_payload: null }), read)).toBeNull()
    expect(text(deleteOf(mem), noMemory)).toBeNull()
    const changed: MemoryRow = { ...mem, content: 'mást mond' }
    expect(text(deleteOf(mem), () => changed)).toBeNull()
  })
})

describe('length, too-long line and outcome text', () => {
  it('the budget is 4096 minus the test-run prefix minus the outcome reserve', () => {
    expect(GENERIC_OUTCOME_RESERVE).toBe(300)
    expect(genericTextLimit()).toBe(4096 - TEST_RUN_PREFIX.length - 300)
    expect(fitsGenericButtonMessage('x'.repeat(genericTextLimit()))).toBe(true)
    expect(fitsGenericButtonMessage('x'.repeat(genericTextLimit() + 1))).toBe(false)
  })

  it('a bound request too long for one message does not fit (the caller sends the dashboard line, no nonce)', () => {
    const a = approval({ category: 'payment', action_payload: JSON.stringify({ amount: '1.00', note: 'z'.repeat(5000) }) })
    expect(fitsGenericButtonMessage(text(a)!)).toBe(false)
  })

  it('the too-long line is not the letter wording', () => {
    for (const l of Object.values(GENERIC_TOO_LONG_LINE)) expect(l.toLowerCase()).not.toMatch(/levél|letter/)
  })

  it('outcome lines: at most 300 characters, never the letter wording', () => {
    const lines = [
      formatGenericOutcomeText('data_delete', 'approved', NOW, 30),
      formatGenericOutcomeText('data_delete', 'rejected', NOW, 30),
      formatGenericOutcomeText('skill_patch', 'approved', NOW, 30),
      formatGenericOutcomeText('skill_patch', 'rejected', NOW, 30),
    ]
    for (const l of lines) {
      expect(l.length).toBeLessThanOrEqual(300)
      expect(l.toLowerCase()).not.toContain('levél')
    }
    expect(lines[0]).toMatch(/^✅ Jóváhagyva: .+ \(Budapest\)\. A törlés 30 percen belül, egyszer futhat le\.$/)
    expect(lines[1]).toMatch(/^❌ Elutasítva: .+ \(Budapest\)\.$/)
    expect(lines[2]).toMatch(/^✅ Jóváhagyva: .+ \(Budapest\)\. A kérő egyszer használhatja fel\.$/)
    expect(lines[2]).not.toContain('perc')
    expect(lines[3]).toBe(lines[1])
  })
})

describe('module boundaries', () => {
  const src = readFileSync(join(__dirname, '..', 'web', 'approval-generic-buttons.ts'), 'utf-8')

  it('never names the owner-verified trace table', () => {
    expect(src).not.toContain('approval_owner_resolutions')
  })

  it('reads TEST_RUN_PREFIX only inside a function (db.ts loads this module; some tests mock the marker without it)', () => {
    const topLevel = src.split('\n').filter((l) => /^(export )?(const|let|var) /.test(l))
    for (const l of topLevel) expect(l).not.toContain('TEST_RUN_PREFIX')
  })

  it('imports nothing from the route modules (they will import it), and only types from db.ts', () => {
    const imports = src.split('\n').filter((l) => /^import\b/.test(l))
    expect(imports.length).toBeGreaterThan(0)
    for (const l of imports) {
      expect(l).not.toMatch(/routes\//)
      if (/['"]\.\.\/db\.js['"]/.test(l)) expect(l).toMatch(/^import type /)
    }
  })
})
