import { describe, it, expect } from 'vitest'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import {
  parseEnvelopePayload, computeContentAnchor, canonicalAnchorJson, envelopeBinding, isEnvelopeBound,
  contentAnchor, parseEnvelope, envelopeOfPayload, verifiedEnvelope, envelopeText, canonicalJson,
  connectorFacts,
  type AnchorFields, type EnvelopeAttachment,
} from '../approval-envelope.js'

// Card 345f34e2 (N1a): the server shows a letter and offers buttons for it only
// when the payload hashes to the approval's content_hash the way the SEND GATE
// hashes it. The parity suite therefore runs the gate's own content_anchor
// (loaded with importlib, the gate file untouched) on every vector and demands
// the same hex from the TS port; a lone surrogate must be unhashable on both.
const ROOT = join(__dirname, '..', '..')
const GATE = join(ROOT, 'scripts', 'hooks', 'email-approval-gate.py')

const PY_ANCHOR = [
  'import importlib.util, json, sys',
  'spec = importlib.util.spec_from_file_location("marveen_email_approval_gate", sys.argv[1])',
  'gate = importlib.util.module_from_spec(spec)',
  'spec.loader.exec_module(gate)',
  'out = []',
  'for env in json.loads(sys.stdin.buffer.read().decode("utf-8")):',
  '    try:',
  '        out.append(gate.content_anchor(env))',
  '    except UnicodeEncodeError:',
  '        out.append(None)',
  'sys.stdout.write(json.dumps(out))',
].join('\n')

function pythonAnchors(vectors: AnchorFields[]): (string | null)[] {
  const res = spawnSync('python3', ['-I', '-c', PY_ANCHOR, GATE], {
    input: JSON.stringify(vectors),
    encoding: 'utf-8',
    timeout: 60_000,
  })
  if (res.status !== 0) {
    console.error(res.stdout)
    console.error(res.stderr)
  }
  expect(res.status).toBe(0)
  return JSON.parse(res.stdout) as (string | null)[]
}

const H1 = '0123456789abcdef'.repeat(4)
const H2 = 'fedcba9876543210'.repeat(4)
const ATT_A: EnvelopeAttachment = { name: 'ajánlat.pdf', sha256: H1, size: 48213 }
const ATT_B: EnvelopeAttachment = { name: 'melléklet 2.docx', sha256: H2, size: 0 }

let controls = ''
for (let c = 0; c < 0x20; c++) controls += String.fromCharCode(c)

const FIXED: { label: string; env: AnchorFields }[] = [
  { label: 'ascii minimal', env: { to: ['a@b.hu'], cc: [], text: 'Subject\nBody' } },
  { label: 'hungarian accents', env: { to: ['Árvíztűrő Tükörfúrógép <arviz@pelda.hu>'], cc: ['őű@pelda.hu'], text: 'Tárgy: ÁÉÍÓÖŐÚÜŰ\náéíóöőúüű' } },
  { label: 'emoji incl. ZWJ and flags', env: { to: ['x@y.hu'], cc: [], text: 'Szia 👋🏽 👨‍👩‍👧 🇭🇺 😀\n🎉' } },
  { label: 'CRLF and tab', env: { to: ['x@y.hu'], cc: [], text: 'line1\r\nline2\tcol\r\n\ttrailing\r' } },
  { label: 'all C0 controls', env: { to: ['x@y.hu'], cc: [], text: 'c:' + controls + ':end' } },
  { label: 'NUL in recipient', env: { to: ['x\u0000@y.hu'], cc: [], text: 'nul' } },
  { label: 'quote and backslash', env: { to: ['"Kiss, Péter" <k@p.hu>'], cc: ['a\\b@c.hu'], text: 'say "hi" \\ path C:\\temp\\x "\\"' } },
  { label: 'DEL, C1, U+2028/2029, BOM, private use, U+FFFF', env: { to: ['x@y.hu'], cc: [], text: 'del\u007f c1\u0085\u009f ls\u2028ps\u2029 bom\ufeff pua\ue000 max\uffff' } },
  { label: 'bidi controls and slash/html chars', env: { to: ['\u202eevil@y.hu', 'a/b@<c>&d\'e'], cc: [], text: '</script>\u2066x\u2069 \u200b' } },
  { label: 'empty bcc (excluded)', env: { to: ['x@y.hu'], cc: [], bcc: [], text: 't' } },
  { label: 'non-empty bcc', env: { to: ['x@y.hu'], cc: ['c@y.hu'], bcc: ['rejtett@y.hu', 'második@y.hu'], text: 't' } },
  { label: 'html_sha256', env: { to: ['x@y.hu'], cc: [], text: 't', html_sha256: H1 } },
  { label: 'sorted attachments', env: { to: ['x@y.hu'], cc: [], text: 't', attachments: [ATT_A, ATT_B] } },
  { label: 'unsorted attachments (order hashed as given)', env: { to: ['x@y.hu'], cc: [], text: 't', attachments: [ATT_B, ATT_A] } },
  { label: 'everything', env: { to: ['a@b.hu', 'c@d.hu'], cc: ['e@f.hu'], bcc: ['g@h.hu'], text: 'Tárgy\nTörzs 😀', html_sha256: H2, attachments: [ATT_A] } },
  { label: 'large attachment size', env: { to: ['x@y.hu'], cc: [], text: 't', attachments: [{ name: 'big.bin', sha256: H1, size: 2 ** 40 + 7 }] } },
  { label: 'connector messageId recipient', env: { to: ['messageId:18f2a9c0d1e2b3a4'], cc: [], text: 'reply body' } },
  { label: 'empty text', env: { to: ['x@y.hu'], cc: [], text: '' } },
  { label: '20000-char emoji text', env: { to: ['x@y.hu'], cc: [], text: '😀á\n'.repeat(5000) } },
]

const LONE: { label: string; env: AnchorFields }[] = [
  { label: 'lone high surrogate in text', env: { to: ['x@y.hu'], cc: [], text: 'a\ud83db' } },
  { label: 'lone low surrogate in text', env: { to: ['x@y.hu'], cc: [], text: 'a\ude00b' } },
  { label: 'reversed pair', env: { to: ['x@y.hu'], cc: [], text: '\ude00\ud83d' } },
  { label: 'high surrogate at end', env: { to: ['x@y.hu'], cc: [], text: 'end\ud800' } },
  { label: 'lone surrogate in to', env: { to: ['x\udfff@y.hu'], cc: [], text: 't' } },
  { label: 'lone surrogate in bcc', env: { to: ['x@y.hu'], cc: [], bcc: ['\ud800'], text: 't' } },
  { label: 'lone surrogate in attachment name', env: { to: ['x@y.hu'], cc: [], text: 't', attachments: [{ name: 'a\udbff.pdf', sha256: H1, size: 1 }] } },
]

// Seeded, so a parity failure reproduces.
function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const POOL: string[] = [
  ...Array.from({ length: 0x20 }, (_, i) => String.fromCharCode(i)),
  ' ', '!', '"', '\\', '/', '<', '>', '&', "'", '@', ',', ':', '{', '}', '[', ']', 'a', 'Z', '0', '9', '\u007f',
  'á', 'ő', 'ű', 'Ő', 'Ű', '\u0080', '\u0085', '\u009f', '\u00a0', '\u0301', '中', '文', '\u2028', '\u2029',
  '\u202a', '\u202e', '\u2066', '\u2069', '\u200b', '\u200d', '\ufeff', '\ue000', '\uffff', '\ufffd',
  '😀', '🇭', '🏽', '𝔘', '\u{10ffff}', '\u{1f9d1}',
]

function randomEnv(rnd: () => number): AnchorFields {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!
  const str = (max: number) => {
    let s = ''
    const n = Math.floor(rnd() * max)
    for (let i = 0; i < n; i++) s += pick(POOL)
    return s
  }
  const list = (max: number) => Array.from({ length: Math.floor(rnd() * (max + 1)) }, () => str(24))
  const hex = () => Array.from({ length: 64 }, () => '0123456789abcdef'[Math.floor(rnd() * 16)]).join('')
  const env: AnchorFields = { to: [str(24) || 'x', ...list(2)], cc: list(2), text: str(200) }
  if (rnd() < 0.5) env.bcc = list(2)
  if (rnd() < 0.3) env.html_sha256 = hex()
  if (rnd() < 0.3) {
    env.attachments = Array.from({ length: Math.floor(rnd() * 3) }, () => ({
      name: str(16), sha256: hex(), size: Math.floor(rnd() * 2 ** 40),
    }))
  }
  return env
}

describe('computeContentAnchor: byte parity with the gate content_anchor (345f34e2 N1a)', () => {
  it('fixed vectors hash identically to the python gate', () => {
    const py = pythonAnchors(FIXED.map(v => v.env))
    FIXED.forEach((v, i) => {
      expect(py[i], v.label).toMatch(/^[0-9a-f]{64}$/)
      expect(computeContentAnchor(v.env), v.label).toBe(py[i])
    })
  })

  it('300 seeded random vectors hash identically to the python gate', () => {
    const rnd = mulberry32(0x345f34e2)
    const vectors = Array.from({ length: 300 }, () => randomEnv(rnd))
    const py = pythonAnchors(vectors)
    vectors.forEach((env, i) => {
      expect(py[i], `vector ${i}`).toMatch(/^[0-9a-f]{64}$/)
      expect(computeContentAnchor(env), `vector ${i}: ${JSON.stringify(env)}`).toBe(py[i])
    })
  })

  it('a lone surrogate is unhashable on both sides', () => {
    const py = pythonAnchors(LONE.map(v => v.env))
    LONE.forEach((v, i) => {
      expect(py[i], v.label).toBeNull()
      expect(computeContentAnchor(v.env), v.label).toBeNull()
      expect(canonicalAnchorJson(v.env), v.label).toBeNull()
    })
  })

  it('the canonical text is sorted, compact and raw-unicode', () => {
    expect(canonicalAnchorJson({ to: ['ő@b.hu'], cc: [], bcc: ['z@b.hu'], text: 'a\n"b"', html_sha256: H1 }))
      .toBe(`{"bcc":["z@b.hu"],"cc":[],"html_sha256":"${H1}","text":"a\\n\\"b\\"","to":["ő@b.hu"]}`)
    expect(canonicalAnchorJson({ to: ['x'], cc: [], text: '\u0001\u001f\b' })).toBe('{"cc":[],"text":"\\u0001\\u001f\\b","to":["x"]}')
    const canon = canonicalAnchorJson({ to: ['x'], cc: [], text: 't' })!
    expect(computeContentAnchor({ to: ['x'], cc: [], text: 't' })).toBe(createHash('sha256').update(canon, 'utf8').digest('hex'))
  })

  it('bcc, html_sha256 and attachments join the anchor only when non-empty', () => {
    const base = { to: ['x@y.hu'], cc: [], text: 't' }
    const plain = computeContentAnchor(base)
    expect(computeContentAnchor({ ...base, bcc: [] })).toBe(plain)
    expect(computeContentAnchor({ ...base, bcc: null, html_sha256: null, attachments: null })).toBe(plain)
    expect(computeContentAnchor({ ...base, html_sha256: '' })).toBe(plain)
    expect(computeContentAnchor({ ...base, attachments: [] })).toBe(plain)
    expect(computeContentAnchor({ ...base, bcc: ['b@y.hu'] })).not.toBe(plain)
    expect(computeContentAnchor({ ...base, html_sha256: H1 })).not.toBe(plain)
    expect(computeContentAnchor({ ...base, attachments: [ATT_A] })).not.toBe(plain)
  })

  it('a value the gate could not have produced is unhashable, not approximated', () => {
    const base = { to: ['x@y.hu'], cc: [], text: 't' }
    expect(computeContentAnchor({ ...base, attachments: [{ name: 'a', sha256: H1, size: 2 ** 53 }] })).toBeNull()
    expect(computeContentAnchor({ ...base, attachments: [{ name: 'a', sha256: H1, size: 1.5 }] })).toBeNull()
    expect(computeContentAnchor({ ...base, attachments: [{ name: 'a', sha256: H1, size: -1 }] })).toBeNull()
    expect(computeContentAnchor({ ...base, to: [1 as unknown as string] })).toBeNull()
    expect(computeContentAnchor({ ...base, cc: 'c@y.hu' as unknown as string[] })).toBeNull()
    expect(computeContentAnchor({ ...base, bcc: [null as unknown as string] })).toBeNull()
    expect(computeContentAnchor({ ...base, text: 5 as unknown as string })).toBeNull()
    expect(computeContentAnchor({ ...base, html_sha256: 7 as unknown as string })).toBeNull()
    const att = (a: unknown) => ({ ...base, attachments: [a as EnvelopeAttachment] })
    expect(computeContentAnchor(att({ name: 'a', sha256: H1, size: 1, path: '/x' }))).toBeNull()
    expect(computeContentAnchor(att({ name: 'a', sha256: H1 }))).toBeNull()
    expect(computeContentAnchor(att({ name: 1, sha256: H1, size: 1 }))).toBeNull()
    expect(computeContentAnchor(att({ name: 'a', sha256: H1, size: '1' }))).toBeNull()
  })
})

function payload(over: Record<string, unknown> = {}, drop: string[] = []): string {
  const obj: Record<string, unknown> = { envelope_v: 1, to: ['x@y.hu'], cc: [], bcc: [], text: 'Tárgy\nTörzs', ...over }
  for (const k of drop) delete obj[k]
  return JSON.stringify(obj)
}

describe('parseEnvelopePayload: strict', () => {
  it('accepts a minimal envelope and defaults bcc to []', () => {
    expect(parseEnvelopePayload(payload({}, ['bcc']))).toEqual({ envelope_v: 1, to: ['x@y.hu'], cc: [], bcc: [], text: 'Tárgy\nTörzs' })
    expect(parseEnvelopePayload(payload({ bcc: null }))?.bcc).toEqual([])
  })

  it('accepts a full envelope and keeps every field exactly', () => {
    const env = parseEnvelopePayload(payload({
      to: ['a@b.hu', 'c@d.hu'], cc: ['e@f.hu'], bcc: ['g@h.hu'], text: 'Tárgy\r\nTörzs 😀\u0000',
      subject: 'Tárgy', html_sha256: H1, attachments: [ATT_A, ATT_B],
    }))
    expect(env).toEqual({
      envelope_v: 1, to: ['a@b.hu', 'c@d.hu'], cc: ['e@f.hu'], bcc: ['g@h.hu'], text: 'Tárgy\r\nTörzs 😀\u0000',
      subject: 'Tárgy', html_sha256: H1, attachments: [ATT_A, ATT_B],
    })
  })

  it('treats null optionals as absent and drops an empty attachment list', () => {
    const env = parseEnvelopePayload(payload({ subject: null, html_sha256: null, attachments: [] }))!
    expect(env).not.toHaveProperty('subject')
    expect(env).not.toHaveProperty('html_sha256')
    expect(env).not.toHaveProperty('attachments')
  })

  it('accepts an escaped, well-formed surrogate pair', () => {
    expect(parseEnvelopePayload('{"envelope_v":1,"to":["x@y.hu"],"cc":[],"text":"\\ud83d\\ude00"}')?.text).toBe('😀')
  })

  const bad: [string, string | null | undefined][] = [
    ['null', null],
    ['undefined', undefined],
    ['empty string', ''],
    ['not JSON', '{envelope_v:1}'],
    ['JSON null', 'null'],
    ['JSON array', '[]'],
    ['JSON number', '1'],
    ['JSON string', '"x"'],
    ['leading BOM', '\ufeff' + payload()],
    ['missing envelope_v', payload({}, ['envelope_v'])],
    ['envelope_v 2', payload({ envelope_v: 2 })],
    ['envelope_v "1"', payload({ envelope_v: '1' })],
    ['envelope_v true', payload({ envelope_v: true })],
    ['unknown key', payload({ reply_to: 'z@y.hu' })],
    ['__proto__ key', '{"envelope_v":1,"to":["x@y.hu"],"cc":[],"text":"t","__proto__":{}}'],
    ['missing to', payload({}, ['to'])],
    ['to is a string', payload({ to: 'x@y.hu' })],
    ['to holds a number', payload({ to: ['x@y.hu', 1] })],
    ['to holds null', payload({ to: [null] })],
    ['empty to', payload({ to: [] })],
    ['missing cc', payload({}, ['cc'])],
    ['cc null', payload({ cc: null })],
    ['bcc is a string', payload({ bcc: 'b@y.hu' })],
    ['missing text', payload({}, ['text'])],
    ['text is a number', payload({ text: 5 })],
    ['blank text', payload({ text: ' \n\t' })],
    ['subject is a number', payload({ subject: 1 })],
    ['html_sha256 uppercase', payload({ html_sha256: H1.toUpperCase() })],
    ['html_sha256 63 chars', payload({ html_sha256: H1.slice(1) })],
    ['html_sha256 empty', payload({ html_sha256: '' })],
    ['attachments is an object', payload({ attachments: ATT_A })],
    ['attachment with an extra key', payload({ attachments: [{ ...ATT_A, path: '/tmp/a' }] })],
    ['attachment missing size', payload({ attachments: [{ name: 'a', sha256: H1 }] })],
    ['attachment size as string', payload({ attachments: [{ ...ATT_A, size: '10' }] })],
    ['attachment size negative', payload({ attachments: [{ ...ATT_A, size: -1 }] })],
    ['attachment size fractional', payload({ attachments: [{ ...ATT_A, size: 1.5 }] })],
    ['attachment size beyond 2^53', payload({ attachments: [{ ...ATT_A, size: 2 ** 53 }] })],
    ['attachment sha256 bad', payload({ attachments: [{ ...ATT_A, sha256: 'xyz' }] })],
    ['attachment name number', payload({ attachments: [{ ...ATT_A, name: 7 }] })],
    ['lone surrogate in text', '{"envelope_v":1,"to":["x@y.hu"],"cc":[],"text":"a\\ud800b"}'],
    ['lone surrogate in to', '{"envelope_v":1,"to":["\\udc00@y.hu"],"cc":[],"text":"t"}'],
    ['lone surrogate in subject', '{"envelope_v":1,"to":["x@y.hu"],"cc":[],"text":"t","subject":"\\ud800"}'],
    ['lone surrogate in attachment name', `{"envelope_v":1,"to":["x@y.hu"],"cc":[],"text":"t","attachments":[{"name":"\\udbff","sha256":"${H1}","size":1}]}`],
  ]
  it.each(bad)('rejects: %s', (_label, raw) => {
    expect(parseEnvelopePayload(raw)).toBeNull()
  })
})

describe('envelopeBinding / isEnvelopeBound', () => {
  const env = { to: ['Tulajdonos <g@pelda.hu>'], cc: ['c@pelda.hu'], bcc: ['b@pelda.hu'], text: 'Tárgy\nTörzs 😀', attachments: [ATT_A] }
  const raw = JSON.stringify({ envelope_v: 1, subject: 'Tárgy', ...env })

  it('binds when the payload hashes to the content_hash the python gate computes', () => {
    const [gateHash] = pythonAnchors([env])
    const approval = { category: 'email_send', content_hash: gateHash!, action_payload: raw }
    expect(envelopeBinding(approval)).toEqual({ bound: true, envelope: { envelope_v: 1, subject: 'Tárgy', ...env } })
    expect(isEnvelopeBound(approval)?.text).toBe('Tárgy\nTörzs 😀')
  })

  it('names why an approval is not bound, without hash or content', () => {
    const good = computeContentAnchor(env)!
    const cases: [Record<string, unknown>, string][] = [
      [{ category: 'email_standing_recipient', content_hash: good, action_payload: raw }, 'not_email_send'],
      [{ category: 'email_send', content_hash: null, action_payload: raw }, 'no_content_hash'],
      [{ category: 'email_send', content_hash: good.toUpperCase(), action_payload: raw }, 'no_content_hash'],
      [{ category: 'email_send', content_hash: good, action_payload: null }, 'no_payload'],
      [{ category: 'email_send', content_hash: good, action_payload: '' }, 'no_payload'],
      [{ category: 'email_send', content_hash: good, action_payload: '{"to":["x"]}' }, 'bad_payload'],
      [{ category: 'email_send', content_hash: 'ab'.repeat(32), action_payload: raw }, 'hash_mismatch'],
      // The same letter with one more bcc must not ride on the original approval.
      [{ category: 'email_send', content_hash: good, action_payload: JSON.stringify({ envelope_v: 1, ...env, bcc: ['b@pelda.hu', 'x@evil.hu'] }) }, 'hash_mismatch'],
      // One trailing space more in the text is another letter.
      [{ category: 'email_send', content_hash: good, action_payload: JSON.stringify({ envelope_v: 1, ...env, text: 'Tárgy\nTörzs 😀 ' }) }, 'hash_mismatch'],
    ]
    for (const [approval, reason] of cases) {
      const b = envelopeBinding(approval as never)
      expect(b, reason).toEqual({ bound: false, reason })
      expect(isEnvelopeBound(approval as never)).toBeNull()
    }
  })

  it('the subject hint does not take part in the binding', () => {
    const good = computeContentAnchor(env)!
    const other = JSON.stringify({ envelope_v: 1, ...env, subject: 'Egészen más tárgy' })
    expect(isEnvelopeBound({ category: 'email_send', content_hash: good, action_payload: other })?.subject).toBe('Egészen más tárgy')
  })
})

// ---------------------------------------------------------------------------
// v1.46.1 merge: the cases of upstream's src/__tests__/approval-envelope.test.ts (Slack-reaction path, APPROVALSLACK1030
// (2)), ported onto this install's strict v1 design. Upstream's module threw in canonicalJson and took a flat
// {to, cc, text, render?, account?, reply_to?, body_format?} envelope inside {"envelope": {...}}; here the payload IS the
// v1 envelope and everything the strict parse or the anchor cannot hold is null / not verified. Every case that had to
// change is marked "ADAPTED" with the reason.
type Vec = AnchorFields & Record<string, unknown>

const UP_VECTORS: Record<string, Vec> = {
  plain: { to: ['a@example.com'], cc: [], text: 'Tárgy: Szia\n\nRövid levél.' },
  accents_emoji: { to: ['tüttő.sára@example.hu'], cc: ['b@example.com'], text: 'Árvíztűrő tükörfúrógép 🚀 “idézet” — ok' },
  control_chars: { to: ['a@example.com'], cc: [], text: 'tab\there\r\nback\\slash "quote" \u0001\u001f\u007f end' },
  with_bcc: { to: ['a@example.com'], cc: [], bcc: ['hidden@example.com'], text: 'x' },
  empty_optionals_left_out: { to: ['a@example.com'], cc: [], bcc: [], render: '', attachments: [], text: 'x' },
  // ADAPTED: upstream had render: 'html' and attachments without size; the strict anchor holds no render and needs a size.
  html_and_attachments: { to: ['a@example.com'], cc: ['c@example.com'], text: 'x', html_sha256: 'ab'.repeat(32),
    attachments: [{ name: 'számla.pdf', sha256: 'cd'.repeat(32), size: 1234 }, { name: 'b.txt', sha256: 'ef'.repeat(32), size: 0 }] },
  no_recipients: { to: [], cc: [], text: '' },
}

// Upstream's harder-mail vector: the gate hashes account, reply_to, body_format and render; the strict module holds none of them.
// reply_to keeps upstream's numeric uid (the python gate hashes it as given); the strict type says string[], hence the cast.
const HARDER_MAIL: Vec = { to: ['a@example.com'], cc: [], text: 'x', account: 'info@example.hu', reply_to: ['INBOX', 4242] as unknown as string[], body_format: 'html' }

describe('upstream surface (v1.46.1): contentAnchor agrees with the python gate', () => {
  it('every shared vector gives the same anchor on both sides', () => {
    const names = Object.keys(UP_VECTORS)
    const py = pythonAnchors(names.map(n => UP_VECTORS[n]!))
    names.forEach((n, i) => expect(contentAnchor(UP_VECTORS[n]!), n).toBe(py[i]))
  })

  it('an empty optional field is left out, as Python leaves a falsy one out', () => {
    expect(contentAnchor(UP_VECTORS['empty_optionals_left_out']!)).toBe(contentAnchor({ to: ['a@example.com'], cc: [], text: 'x' }))
  })

  it('each field the anchor covers changes it', () => {
    const base = UP_VECTORS['html_and_attachments']!
    // ADAPTED: render, account, reply_to and body_format variants dropped (not anchored here, see the harder-mail case).
    const variants: Vec[] = [
      { ...base, to: ['z@example.com'] }, { ...base, cc: [] }, { ...base, bcc: ['x@example.com'] }, { ...base, text: 'y' },
      { ...base, html_sha256: 'aa'.repeat(32) }, { ...base, attachments: [] },
    ]
    for (const v of variants) expect(contentAnchor(v)).not.toBe(contentAnchor(base))
  })

  it('ADAPTED (harder-mail fields): the python anchor covers account/reply_to/body_format, the strict one does not, so such a letter never binds', () => {
    // Upstream pinned equality here. The strict anchor omits those fields, so it can only MISS the gate's hash (no
    // buttons, no Slack reaction), never bind a different letter; and the strict parse refuses the fields outright.
    const [py] = pythonAnchors([HARDER_MAIL])
    expect(py).toMatch(/^[0-9a-f]{64}$/)
    expect(contentAnchor(HARDER_MAIL)).not.toBe(py)
    expect(parseEnvelope({ envelope_v: 1, ...HARDER_MAIL })).toBeNull()
    const payload = JSON.stringify({ envelope_v: 1, ...HARDER_MAIL })
    expect(verifiedEnvelope({ category: 'email_send', action_payload: payload, content_hash: py! })).toBeNull()
  })

  it('canonical JSON sorts keys and uses no spaces, as json.dumps(sort_keys, separators) does', () => {
    expect(canonicalJson({ b: [1, 'x'], a: { d: 'é', c: '"' } })).toBe('{"a":{"c":"\\"","d":"é"},"b":[1,"x"]}')
  })

  it('ADAPTED (no throw): canonicalJson returns null where upstream threw', () => {
    for (const bad of [undefined, null, 1.5, -1, true, () => 1, Symbol('x'), { a: 'x\ud800' }]) {
      expect(canonicalJson(bad), String(bad)).toBeNull()
    }
  })
})

describe('upstream surface (v1.46.1): parseEnvelope takes only what the strict parse takes', () => {
  it('ADAPTED: takes the v1 shape (envelope_v, size, no render/account/reply_to/body_format); upstream\'s flat shapes are refused', () => {
    const html = UP_VECTORS['html_and_attachments']!
    expect(parseEnvelope({ envelope_v: 1, ...html })).toEqual({ envelope_v: 1, ...html, bcc: [] })
    // Upstream accepted these two; the strict parse refuses them (no envelope_v / unknown fields / attachments without size).
    expect(parseEnvelope(HARDER_MAIL)).toBeNull()
    expect(parseEnvelope({ to: ['a@example.com'], cc: [], text: 'x' })).toBeNull()
    expect(parseEnvelope({ ...html, render: 'html' })).toBeNull()
  })

  it('refuses an unknown field, a wrong type, a float, a lone surrogate, a malformed attachment', () => {
    const bad: unknown[] = [
      null, [], 'x', {}, { to: 'a@example.com', cc: [], text: 'x' }, { to: [], cc: [], text: 1 },
      { to: [], cc: [], text: 'x', extra: 1 }, { to: [], cc: [], text: 'x', reply_to: ['INBOX', 1.5] },
      { to: [], cc: [], text: 'bad \uD800 surrogate' }, { to: [], cc: [], text: 'x', attachments: [{ name: 'a' }] },
      { to: [], cc: [], text: 'x', attachments: [{ name: 'a', sha256: 'b', extra: 'c' }] }, { to: [1], cc: [], text: 'x' },
    ]
    for (const b of bad) expect(parseEnvelope(b), JSON.stringify(b)).toBeNull()
    // The same list with a valid v1 frame must stay refused too (the frame alone is not what made them null).
    for (const b of bad) if (b && typeof b === 'object' && !Array.isArray(b)) expect(parseEnvelope({ envelope_v: 1, ...(b as object) }), JSON.stringify(b)).toBeNull()
  })

  it('refuses a value that is not plain JSON data, and the upstream {"envelope": ...} wrapper', () => {
    const ok = { envelope_v: 1, to: ['a@example.com'], cc: [], text: 'x' }
    expect(parseEnvelope(ok)).toEqual({ ...ok, bcc: [] })
    expect(parseEnvelope({ ...ok, bcc: undefined })).toBeNull()
    expect(parseEnvelope({ ...ok, text: new String('x') })).toBeNull()
    expect(parseEnvelope({ ...ok, to: [new Date(0)] })).toBeNull()
    expect(parseEnvelope({ ...ok, cc: [Number.NaN] })).toBeNull()
    const cyclic: Record<string, unknown> = { ...ok }
    cyclic['self'] = cyclic
    expect(parseEnvelope(cyclic)).toBeNull()
    expect(parseEnvelope({ envelope: ok })).toBeNull()
    expect(envelopeOfPayload(JSON.stringify({ envelope: ok }))).toBeNull()
  })
})

describe('upstream surface (v1.46.1): verifiedEnvelope, the letter only when its anchor is the request\'s hash', () => {
  // ADAPTED: the payload is the v1 envelope itself, not {"envelope": {...}}.
  const env = UP_VECTORS['accents_emoji']!
  const payload = JSON.stringify({ envelope_v: 1, ...env })
  const hash = contentAnchor(env)!

  it('an email_send request whose envelope anchors to its content_hash', () => {
    expect(verifiedEnvelope({ category: 'email_send', action_payload: payload, content_hash: hash })).toEqual({ envelope_v: 1, ...env, bcc: [] })
  })

  // Card 2ff2428c: upstream's signature digest (f44ed8319) is not taken, our gate does not anchor it; an envelope
  // carrying one is refused as a whole, so no letter is shown for it.
  it('a signature key is refused even in an otherwise valid envelope', () => {
    const ok = { envelope_v: 1, to: ['a@example.com'], cc: [], text: 'x' }
    expect(parseEnvelope(ok)).not.toBeNull()
    const signature = { files: [{ name: 'signature.html', sha256: 'cd'.repeat(32) }], old_address: '' }
    expect(parseEnvelope({ ...ok, signature })).toBeNull()
  })

  it('no letter: another hash, no hash, no envelope, a broken payload, another category', () => {
    expect(verifiedEnvelope({ category: 'email_send', action_payload: payload, content_hash: 'f'.repeat(64) })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: payload, content_hash: null })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: JSON.stringify({ note: 'x' }), content_hash: hash })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: '{not json', content_hash: hash })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: null, content_hash: hash })).toBeNull()
    expect(verifiedEnvelope({ category: 'data_delete', action_payload: payload, content_hash: hash })).toBeNull()
    expect(envelopeOfPayload('[]')).toBeNull()
  })

  it('ADAPTED (fail closed, never throws): upstream\'s wrapped payload, odd inputs and a hash of the wrong shape are all null', () => {
    const wrapped = JSON.stringify({ envelope: { envelope_v: 1, ...env } })
    expect(verifiedEnvelope({ category: 'email_send', action_payload: wrapped, content_hash: hash })).toBeNull()
    // Upstream's flat, un-versioned envelope never verifies, even with its own correct anchor.
    expect(verifiedEnvelope({ category: 'email_send', action_payload: JSON.stringify({ envelope: env }), content_hash: hash })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: JSON.stringify(env), content_hash: hash })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: payload, content_hash: hash.toUpperCase() })).toBeNull()
    expect(verifiedEnvelope({ category: 'email_send', action_payload: '', content_hash: hash })).toBeNull()
    expect(() => verifiedEnvelope({ category: 5, action_payload: 7, content_hash: {} } as never)).not.toThrow()
    expect(verifiedEnvelope({ category: 5, action_payload: 7, content_hash: {} } as never)).toBeNull()
  })

  it('agrees with envelopeBinding / isEnvelopeBound on every request', () => {
    const reqs = [
      { category: 'email_send', action_payload: payload, content_hash: hash },
      { category: 'email_send', action_payload: payload, content_hash: 'f'.repeat(64) },
      { category: 'email_send', action_payload: null, content_hash: hash },
      { category: 'data_delete', action_payload: payload, content_hash: hash },
    ]
    for (const r of reqs) expect(verifiedEnvelope(r)).toEqual(isEnvelopeBound(r))
  })
})

describe('upstream surface (v1.46.1): envelopeText shows every field the anchor covers and the whole body', () => {
  it('shows recipients, bcc, html digest, attachments, the full text and the anchor', () => {
    const html = parseEnvelope({ envelope_v: 1, ...UP_VECTORS['html_and_attachments']! })!
    const t = envelopeText(html, 'h'.repeat(64))
    // ADAPTED: an attachment line also carries its size (the anchor covers it), so the closing parenthesis moved.
    for (const s of ['Címzett: a@example.com', 'Másolat: c@example.com', `HTML sha256: ${'ab'.repeat(32)}`,
      `számla.pdf (sha256 ${'cd'.repeat(32)}, 1234 bájt)`, 'Szöveg:\nx', `Horgony (sha256): ${'h'.repeat(64)}`]) expect(t).toContain(s)
    // ADAPTED: no "Megjelenítés:" line, the strict envelope has no render field.
    expect(t).not.toContain('Megjelenítés')
    const withBcc = parseEnvelope({ envelope_v: 1, ...UP_VECTORS['with_bcc']! })!
    expect(envelopeText(withBcc, 'h')).toContain('Titkos másolat: hidden@example.com')
    expect(envelopeText(parseEnvelope({ envelope_v: 1, ...UP_VECTORS['plain']! })!, 'h')).not.toContain('Titkos másolat')
  })
})

// LEVELKAPUGOOGLE1201 (v1.56.0 8fd1d3f2, card ff8723f2 A6): the connector fields join the anchor on both sides.
describe('connector anchor fields (message_id, reply_all, mcp_op, inline_images, Gmail MCP fields)', () => {
  const IMG = { cid: 'i1', name: 'logo.png', sha256: H1, size: 12, content_type: 'image/png' }
  const BASE: AnchorFields = { to: ['a@b.hu'], cc: [], text: 'Tovabbitom.' }
  const VECTORS: { label: string; env: AnchorFields }[] = [
    { label: 'forward m1', env: { ...BASE, message_id: 'm1', mcp_op: 'forward' } },
    { label: 'forward m2', env: { ...BASE, message_id: 'm2', mcp_op: 'forward' } },
    { label: 'reply_all', env: { to: ['messageId:m1'], cc: [], text: 'k', mcp_op: 'reply_all' } },
    { label: 'reply with replyAll', env: { to: ['messageId:m1'], cc: [], text: 'k', reply_all: 'True' } },
    { label: 'reply with replyAll=0 (flag value)', env: { to: ['messageId:m1'], cc: [], text: 'k', reply_all: '0' } },
    { label: 'inline image', env: { ...BASE, inline_images: [IMG] } },
    { label: 'MCP attachment', env: { ...BASE, attachments: [ATT_A] } },
    { label: 'Gmail MCP fields', env: { ...BASE, from: 'x@y.hu', mime_type: 'text/html', thread_id: 't1', in_reply_to: '<m@y.hu>' } },
    { label: 'connectors.hu iCloud letter', env: { ...BASE, sender_tool: 'mcp__a__icloud_mail_send_message' } },
    { label: 'connectors.hu Outlook letter', env: { ...BASE, sender_tool: 'mcp__a__send_outlook_message' } },
  ]

  it('Python and TS compute the same anchor on every vector', () => {
    const py = pythonAnchors(VECTORS.map(v => v.env))
    VECTORS.forEach((v, i) => expect(computeContentAnchor(v.env), v.label).toBe(py[i]))
  })

  it('an approval for forward m1 is not the anchor of forward m2; a reply is not a reply_all or a replyAll reply', () => {
    const [m1, m2] = VECTORS.map(v => computeContentAnchor(v.env))
    expect(m1).not.toBe(m2)
    const reply = computeContentAnchor({ to: ['messageId:m1'], cc: [], text: 'k' })
    expect(reply).not.toBe(computeContentAnchor(VECTORS[2]!.env))
    expect(reply).not.toBe(computeContentAnchor(VECTORS[3]!.env))
    expect(computeContentAnchor(VECTORS[4]!.env)).not.toBe(computeContentAnchor(VECTORS[3]!.env))
    // the same letter through another tool, or through no named one, needs its own approval
    expect(new Set([BASE, VECTORS[8]!.env, VECTORS[9]!.env].map(computeContentAnchor)).size).toBe(3)
  })

  it('an attachment swap changes the anchor; an envelope without the new keys keeps the old anchor', () => {
    expect(computeContentAnchor({ ...BASE, attachments: [ATT_A] })).not.toBe(computeContentAnchor({ ...BASE, attachments: [{ ...ATT_A, sha256: H2 }] }))
    expect(computeContentAnchor({ ...BASE, message_id: null, reply_all: null, mcp_op: null, inline_images: null, from: null })).toBe(computeContentAnchor(BASE))
    expect(computeContentAnchor({ ...BASE, message_id: '', reply_all: '', mcp_op: '', inline_images: [] })).toBe(computeContentAnchor(BASE))
  })

  it('parseEnvelope keeps the fields strictly: wrong types and unknown image keys are refused', () => {
    const payload = { envelope_v: 1, ...BASE, message_id: 'm1', reply_all: 'True', mcp_op: 'forward', inline_images: [IMG], from: 'x@y.hu' }
    const env = parseEnvelope(payload)!
    expect(env.message_id).toBe('m1')
    expect(env.inline_images).toEqual([IMG])
    expect(computeContentAnchor(env)).toBe(computeContentAnchor(payload))
    expect(parseEnvelope({ ...payload, message_id: 5 })).toBeNull()
    expect(parseEnvelope({ ...payload, sender_tool: ['mcp__a__send_outlook_message'] })).toBeNull()
    expect(parseEnvelope({ ...payload, sender_tool: 'mcp__a__send_outlook_message' })!.sender_tool).toBe('mcp__a__send_outlook_message')
    expect(parseEnvelope({ ...payload, inline_images: [{ ...IMG, path: '/etc/passwd' }] })).toBeNull()
    expect(parseEnvelope({ ...payload, inline_images: [{ ...IMG, sha256: 'zz' }] })).toBeNull()
    expect(parseEnvelope({ ...payload, inline_images: 'x' })).toBeNull()
  })

  it('connectorFacts and envelopeText show what the anchor separates; a replyAll other than True is shown raw', () => {
    const env = parseEnvelope({ envelope_v: 1, ...BASE, message_id: 'm1', reply_all: 'True', mcp_op: 'forward', inline_images: [IMG] })!
    const titles = connectorFacts(env, 'en').map(f => f.title)
    expect(titles).toEqual(['Operation', 'Original message (messageId)', 'Reply to all', 'Inline image'])
    const text = envelopeText(env, 'h'.repeat(64), 'hu')
    for (const s of ['Művelet: forward', 'Eredeti levél (messageId): m1', 'Válasz mindenkinek: igen', 'cid:i1 logo.png']) expect(text).toContain(s)
    const raw = parseEnvelope({ envelope_v: 1, ...BASE, reply_all: '0' })!
    expect(connectorFacts(raw, 'hu')).toEqual([{ title: 'replyAll mező', value: '0' }])
    expect(connectorFacts(parseEnvelope({ envelope_v: 1, ...BASE })!)).toEqual([])
  })
})
