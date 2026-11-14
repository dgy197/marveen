import { describe, it, expect } from 'vitest'
import { CLIENT_CALLER_RE, callerStopPath, parseCreditGateConfig } from '../web/credit-gate/config.js'
import { configObject } from './fixtures/credit-gate/gate-harness.js'

// Card 42e7c9b8 N1: the optional callerAliases table and the per-caller STOP file name.

const base = () => configObject('/tmp/x/usage.jsonl', '/tmp/x/batch/STOP')
const parse = (o: unknown) => parseCreditGateConfig(JSON.stringify(o))
/** The base config text with a raw `callerAliases` JSON fragment spliced in (for keys JSON.stringify cannot write). */
const withRaw = (rawAliases: string): string => {
  const text = JSON.stringify(base())
  return `${text.slice(0, -1)},"callerAliases":${rawAliases}}`
}

describe('callerAliases in config.json', () => {
  it('a missing key gives an empty map', () => {
    const r = parse(base())
    expect(r.ok).toBe(true)
    if (r.ok) {
      expect(r.config.callerAliases).toBeInstanceOf(Map)
      expect(r.config.callerAliases.size).toBe(0)
    }
  })

  it('a valid table is read into a Map', () => {
    const r = parse({ ...base(), callerAliases: { gold: 'rag-gold-label', 'a.b_C-1': 'hajcsar-ajanlat', x: '0abc' } })
    expect(r.ok).toBe(true)
    if (r.ok) {
      expect(r.config.callerAliases.get('gold')).toBe('rag-gold-label')
      expect(r.config.callerAliases.get('a.b_C-1')).toBe('hajcsar-ajanlat')
      expect(r.config.callerAliases.get('x')).toBe('0abc')
      expect(r.config.callerAliases.size).toBe(3)
    }
  })

  it('an empty table is accepted', () => {
    const r = parse({ ...base(), callerAliases: {} })
    expect(r.ok && r.config.callerAliases.size).toBe(0)
  })

  it('a client caller of exactly 48 characters is accepted', () => {
    const r = parse({ ...base(), callerAliases: { gold: 'a'.repeat(48) } })
    expect(r.ok).toBe(true)
  })

  const badValues: Array<[string, unknown]> = [
    ['../x', '../x'],
    ['a/b', 'a/b'],
    ['.x', '.x'],
    ['a.b', 'a.b'],
    ['A', 'A'],
    ['a_b', 'a_b'],
    ['49 characters', 'a'.repeat(49)],
    ['empty', ''],
    ['credit-gate-tmp', 'credit-gate-tmp'],
    ['credit-gate-release.<32hex>', `credit-gate-release.${'0123456789abcdef'.repeat(2)}`],
    ['credit-gate alone', 'credit-gate'],
    ['leading dash', '-x'],
    ['number', 5],
    ['null', null],
    ['object', { a: 'b' }],
    ['array', ['a']],
  ]
  for (const [label, value] of badValues) {
    it(`rejects the value ${label}`, () => {
      const r = parse({ ...base(), callerAliases: { gold: value } })
      expect(r.ok).toBe(false)
      if (!r.ok) expect(r.reason).toBe('invalid')
    })
  }

  for (const [label, value] of [['an array', []], ['a string', 'gold'], ['null', null], ['a number', 3]] as Array<[string, unknown]>) {
    it(`rejects a table that is ${label}`, () => {
      const r = parse({ ...base(), callerAliases: value })
      expect(r.ok).toBe(false)
      if (!r.ok) expect(r.reason).toBe('invalid')
    })
  }

  it('rejects a key outside the reservation-caller alphabet', () => {
    for (const k of ['', 'a/b', 'a b', 'a'.repeat(65), 'é']) {
      expect(parse({ ...base(), callerAliases: { [k]: 'ok' } }).ok, JSON.stringify(k)).toBe(false)
    }
  })

  it('accepts 32 entries and rejects 33', () => {
    const table = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`c${i}`, `h${i}`]))
    expect(parse({ ...base(), callerAliases: table(32) }).ok).toBe(true)
    expect(parse({ ...base(), callerAliases: table(33) }).ok).toBe(false)
  })

  it('a __proto__ key is plain data in the Map, and does not pollute', () => {
    const r = parseCreditGateConfig(withRaw('{"__proto__":"rag-gold-label"}'))
    expect(r.ok).toBe(true)
    if (r.ok) {
      expect(r.config.callerAliases.get('__proto__')).toBe('rag-gold-label')
      expect(r.config.callerAliases.size).toBe(1)
    }
    expect(({} as Record<string, unknown>).gold).toBeUndefined()
    expect(parseCreditGateConfig(withRaw('{"__proto__":"A"}')).ok).toBe(false)
  })

  it('a duplicated key inside the table is a duplicate_key reject', () => {
    const r = parseCreditGateConfig(withRaw('{"gold":"a","gold":"b"}'))
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.reason).toBe('duplicate_key')
  })

  it('a duplicated callerAliases key is a duplicate_key reject', () => {
    const text = withRaw('{"gold":"a"}')
    const r = parseCreditGateConfig(`${text.slice(0, -1)},"callerAliases":{"gold":"b"}}`)
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.reason).toBe('duplicate_key')
  })
})

describe('CLIENT_CALLER_RE', () => {
  it('matches the spec alphabet', () => {
    expect(CLIENT_CALLER_RE.test('rag-gold-label')).toBe(true)
    expect(CLIENT_CALLER_RE.test('a')).toBe(true)
    expect(CLIENT_CALLER_RE.test('a.b')).toBe(false)
    expect(CLIENT_CALLER_RE.test('a_b')).toBe(false)
    expect(CLIENT_CALLER_RE.test('A')).toBe(false)
    expect(CLIENT_CALLER_RE.test('a'.repeat(49))).toBe(false)
  })
})

describe('callerStopPath', () => {
  it('appends the caller to the global STOP path', () => {
    expect(callerStopPath('/tmp/x/batch/STOP', 'rag-gold-label')).toBe('/tmp/x/batch/STOP.rag-gold-label')
  })

  it('throws on an invalid caller', () => {
    for (const c of ['../x', 'a/b', '.x', 'a.b', 'A', 'a_b', '', 'a'.repeat(49), 'credit-gate-tmp', 'credit-gate-release', 'x\0y', 'x\ny']) {
      expect(() => callerStopPath('/tmp/x/batch/STOP', c), JSON.stringify(c)).toThrow()
    }
  })

  it('throws on a non-string caller', () => {
    expect(() => callerStopPath('/tmp/x/batch/STOP', undefined as unknown as string)).toThrow()
    expect(() => callerStopPath('/tmp/x/batch/STOP', 5 as unknown as string)).toThrow()
  })
})
