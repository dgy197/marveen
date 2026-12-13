import { describe, it, expect } from 'vitest'
import { mkdtempSync, readdirSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  TVMI_HIGHWATER_FILE, advanceTvmiHighwater, classifyTvmiHighwater, genesisTvmiHighwater, readTvmiHighwater, type TvmiHighwater,
} from '../web/tvmi-candidate/highwater.js'

// Card 06497daa (2b): the record module on its own, in a temp dir (never the real ~/Library).
const G: TvmiHighwater = { v: 1, generation: 1, consumed: 0, head: null, runs: [], reconciled_at: 0 }
const N1: TvmiHighwater = { ...G, generation: 2, consumed: 1, head: { id: 'a1', binding: 'ab'.repeat(32), run_ref: 'run-1' }, runs: ['run-1'] }

describe('tvmi high-water record', () => {
  it('monotonic advance, genesis never overwrites', () => {
    const d = mkdtempSync(join(tmpdir(), 'tvmi-hw-'))
    genesisTvmiHighwater(G, d)
    expect(() => genesisTvmiHighwater({ ...G, generation: 9 }, d)).toThrow('exists')
    expect(readTvmiHighwater(d)).toEqual({ ok: true, rec: G })
    expect(statSync(join(d, TVMI_HIGHWATER_FILE)).mode & 0o777).toBe(0o600)
    expect(() => advanceTvmiHighwater(G, { ...N1, generation: 3 }, d)).toThrow()
    expect(() => advanceTvmiHighwater({ ...G, consumed: 5 }, N1, d)).toThrow()
    advanceTvmiHighwater(G, N1, d)
    expect(readTvmiHighwater(d)).toEqual({ ok: true, rec: N1 })
    expect(() => advanceTvmiHighwater(G, N1, d)).toThrow()
    expect(readdirSync(d)).toEqual([TVMI_HIGHWATER_FILE])
  })

  it('classifies DB against record: ok, stale, ahead, forked', () => {
    expect(classifyTvmiHighwater(G, { count: 0, headOk: false })).toBe('ok')
    expect(classifyTvmiHighwater(N1, { count: 1, headOk: true })).toBe('ok')
    expect(classifyTvmiHighwater(N1, { count: 0, headOk: false })).toBe('stale')
    expect(classifyTvmiHighwater(N1, { count: 2, headOk: true })).toBe('ahead')
    expect(classifyTvmiHighwater(N1, { count: 1, headOk: false })).toBe('forked')
  })
})
