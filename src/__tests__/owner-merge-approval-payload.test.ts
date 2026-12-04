// Card 4e0013c8 N1: the strict parse of a prod_merge approval payload and its binding to the content_hash.
import { describe, it, expect } from 'vitest'
import { createHash } from 'node:crypto'
import { canonicalJson } from '../approval-envelope.js'
import {
  PROD_MERGE_CATEGORY,
  MAX_PROD_MERGE_PAYLOAD_CHARS,
  parseProdMergePayload,
  prodMergeBinding,
  prodMergeContentHash,
} from '../web/owner-merge/approval-payload.js'

const BASE = 'a'.repeat(40)
const TIP = '0123456789abcdef0123456789abcdef01234567'

function valid(): Record<string, unknown> {
  return { v: 1, kind: 'prod_merge', base_sha: BASE, tip_sha: TIP, branch: 'main', source_ref: 'deploy/4e0013c8' }
}

function canon(o: Record<string, unknown>): string {
  const c = canonicalJson(o)
  if (c === null) throw new Error('fixture has no canonical form')
  return c
}

function sha256(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex')
}

describe('parseProdMergePayload', () => {
  it('accepts a valid canonical payload and returns its text and sha256', () => {
    const raw = canon(valid())
    const r = parseProdMergePayload(raw)
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.canonical).toBe(raw)
    expect(r.contentHash).toBe(sha256(raw))
    expect(r.contentHash).toBe(prodMergeContentHash(raw))
    expect(r.payload).toEqual(valid())
  })

  it('has the exact byte form from the spec (sorted keys, no spaces)', () => {
    expect(canon(valid())).toBe(
      `{"base_sha":"${BASE}","branch":"main","kind":"prod_merge","source_ref":"deploy/4e0013c8","tip_sha":"${TIP}","v":1}`,
    )
    expect(PROD_MERGE_CATEGORY).toBe('prod_merge')
  })

  it('refuses a missing field, naming it', () => {
    for (const k of Object.keys(valid())) {
      const o = valid()
      delete o[k]
      const r = parseProdMergePayload(JSON.stringify(o))
      expect(r, k).toEqual({ ok: false, field: k })
    }
  })

  it.each([
    ['v', 2],
    ['v', '1'],
    ['v', 1.5],
    ['v', null],
    ['kind', 'credit_gate_canary'],
    ['kind', 'Prod_merge'],
    ['kind', 1],
    ['base_sha', 123],
    ['base_sha', null],
    ['base_sha', ['a'.repeat(40)]],
    ['tip_sha', true],
    ['tip_sha', {}],
    ['branch', 5],
    ['branch', null],
    ['branch', ''],
    ['source_ref', 5],
    ['source_ref', null],
    ['source_ref', ''],
  ])('refuses a wrong type or value of %s (%j)', (field, value) => {
    const o = valid()
    o[field as string] = value
    expect(parseProdMergePayload(JSON.stringify(o))).toEqual({ ok: false, field })
  })

  it('refuses an extra key, and a repository key by its name', () => {
    for (const extra of ['repo', 'repo_path', 'cwd', 'path', 'note']) {
      const o = { ...valid(), [extra]: '/Users/gyorgydecsi/marveen' }
      expect(parseProdMergePayload(canon(o)), extra).toEqual({ ok: false, field: extra })
    }
    // an odd key name is not echoed back as a field
    const odd = { ...valid(), ['a b\n<x>']: 1 } as Record<string, unknown>
    expect(parseProdMergePayload(JSON.stringify(odd))).toEqual({ ok: false, field: 'keys' })
    expect(parseProdMergePayload(JSON.stringify({ ...valid(), ['x'.repeat(41)]: 1 }))).toEqual({ ok: false, field: 'keys' })
  })

  it('refuses short, long, uppercase and non-hex shas', () => {
    for (const bad of ['a'.repeat(39), 'a'.repeat(41), 'a'.repeat(7), 'A'.repeat(40), 'g'.repeat(40), `${'a'.repeat(39)} `, '', 'a'.repeat(64)]) {
      for (const f of ['base_sha', 'tip_sha']) {
        const o = valid()
        o[f] = bad
        expect(parseProdMergePayload(canon(o)), `${f}=${bad}`).toEqual({ ok: false, field: f })
      }
    }
  })

  it('source_ref: the alphabet, no "..", no leading "-", 120 characters at most', () => {
    const ok = ['deploy/4e0013c8', 'feat/x.y_z-1', 'a', 'v1.2.3', 'a'.repeat(120), 'x/-y']
    for (const s of ok) {
      const o = valid()
      o['source_ref'] = s
      expect(parseProdMergePayload(canon(o)).ok, s).toBe(true)
    }
    const bad = ['a..b', '..', '../x', 'x/..', '-x', '-', '--force', 'a'.repeat(121), 'a b', 'a\nb', 'a;b', 'a$b', 'a`b`', 'a<b', 'é', 'a\\b']
    for (const s of bad) {
      const o = valid()
      o['source_ref'] = s
      const raw = JSON.stringify(o)
      expect(parseProdMergePayload(raw), JSON.stringify(s)).toEqual({ ok: false, field: 'source_ref' })
    }
  })

  it('branch: the same ref-name rule', () => {
    for (const s of ['main', 'develop', 'release/1.0']) {
      const o = valid()
      o['branch'] = s
      expect(parseProdMergePayload(canon(o)).ok, s).toBe(true)
    }
    for (const s of ['-main', 'a..b', 'a b', 'ma\nin']) {
      const o = valid()
      o['branch'] = s
      expect(parseProdMergePayload(JSON.stringify(o)), s).toEqual({ ok: false, field: 'branch' })
    }
  })

  it('refuses a non-canonical spelling of an otherwise valid payload', () => {
    const o = valid()
    const canonical = canon(o)
    // pretty-printed, key order, spaces after separators
    expect(parseProdMergePayload(JSON.stringify(o, null, 2))).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(JSON.stringify(o))).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(canonical.replace(',', ', '))).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(canonical.replace(':', ': '))).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(` ${canonical}`)).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(`${canonical}\n`)).toEqual({ ok: false, field: 'canonical_form' })
    // reversed key order
    const reversed = `{${Object.keys(o).sort().reverse().map((k) => `${JSON.stringify(k)}:${JSON.stringify(o[k])}`).join(',')}}`
    expect(parseProdMergePayload(reversed)).toEqual({ ok: false, field: 'canonical_form' })
    // an escaped spelling of a plain letter: same value, other bytes
    expect(parseProdMergePayload(canonical.replace('"main"', '"\\u006dain"'))).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(canonical.replace('"kind"', '"\\u006bind"'))).toEqual({ ok: false, field: 'canonical_form' })
    // a slash escape
    expect(parseProdMergePayload(canonical.replace('deploy/', 'deploy\\/'))).toEqual({ ok: false, field: 'canonical_form' })
    // the number spelled otherwise
    expect(parseProdMergePayload(canonical.replace('"v":1', '"v":1.0'))).toEqual({ ok: false, field: 'canonical_form' })
    expect(parseProdMergePayload(canonical.replace('"v":1', '"v":1e0'))).toEqual({ ok: false, field: 'canonical_form' })
  })

  it('refuses a duplicate key (the last value would win in JSON.parse)', () => {
    const dup = canon(valid()).replace('"v":1}', '"v":1,"v":1}')
    expect(dup).not.toBe(canon(valid()))
    expect(parseProdMergePayload(dup)).toEqual({ ok: false, field: 'canonical_form' })
    const dupTip = canon(valid()).replace(`"tip_sha":"${TIP}"`, `"tip_sha":"${BASE}","tip_sha":"${TIP}"`)
    expect(parseProdMergePayload(dupTip)).toEqual({ ok: false, field: 'canonical_form' })
  })

  it('refuses non-object input, bad JSON, the empty string, and an oversized text', () => {
    expect(parseProdMergePayload(undefined)).toEqual({ ok: false, field: 'action_payload' })
    expect(parseProdMergePayload(null)).toEqual({ ok: false, field: 'action_payload' })
    expect(parseProdMergePayload(5)).toEqual({ ok: false, field: 'action_payload' })
    expect(parseProdMergePayload({})).toEqual({ ok: false, field: 'action_payload' })
    expect(parseProdMergePayload('')).toEqual({ ok: false, field: 'action_payload' })
    expect(parseProdMergePayload('{not json')).toEqual({ ok: false, field: 'json' })
    expect(parseProdMergePayload('[]')).toEqual({ ok: false, field: 'json' })
    expect(parseProdMergePayload('null')).toEqual({ ok: false, field: 'json' })
    expect(parseProdMergePayload('"x"')).toEqual({ ok: false, field: 'json' })
    expect(parseProdMergePayload(' '.repeat(MAX_PROD_MERGE_PAYLOAD_CHARS + 1))).toEqual({ ok: false, field: 'size' })
  })
})

describe('prodMergeBinding', () => {
  function approval(over: Partial<{ category: string; content_hash: string | null; action_payload: string | null }> = {}) {
    const raw = canon(valid())
    return { category: 'prod_merge', content_hash: sha256(raw), action_payload: raw, ...over }
  }

  it('binds a payload to its own hash', () => {
    const b = prodMergeBinding(approval())
    expect(b.bound).toBe(true)
    if (b.bound) expect(b.payload).toEqual(valid())
  })

  it('names why it is not bound', () => {
    expect(prodMergeBinding(approval({ category: 'credit_gate_canary' }))).toEqual({ bound: false, reason: 'not_prod_merge' })
    expect(prodMergeBinding(approval({ category: 'email_send' }))).toEqual({ bound: false, reason: 'not_prod_merge' })
    expect(prodMergeBinding(approval({ content_hash: null }))).toEqual({ bound: false, reason: 'no_content_hash' })
    expect(prodMergeBinding(approval({ content_hash: 'abc' }))).toEqual({ bound: false, reason: 'no_content_hash' })
    expect(prodMergeBinding(approval({ content_hash: sha256('x').toUpperCase() }))).toEqual({ bound: false, reason: 'no_content_hash' })
    expect(prodMergeBinding(approval({ action_payload: null }))).toEqual({ bound: false, reason: 'no_payload' })
    expect(prodMergeBinding(approval({ action_payload: '' }))).toEqual({ bound: false, reason: 'no_payload' })
    expect(prodMergeBinding(approval({ action_payload: JSON.stringify(valid()) }))).toEqual({ bound: false, reason: 'bad_payload' })
  })

  it('a hash of another payload does not bind (hash mismatch), tip or base swapped', () => {
    const other = { ...valid(), tip_sha: 'b'.repeat(40) }
    expect(prodMergeBinding(approval({ content_hash: sha256(canon(other)) }))).toEqual({ bound: false, reason: 'hash_mismatch' })
    expect(prodMergeBinding(approval({ content_hash: sha256('x') }))).toEqual({ bound: false, reason: 'hash_mismatch' })
    const swapped = { ...valid(), base_sha: TIP, tip_sha: BASE }
    expect(prodMergeBinding(approval({ action_payload: canon(swapped) }))).toEqual({ bound: false, reason: 'hash_mismatch' })
  })
})
