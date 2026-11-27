// a9e275b1: the LIGHT profile's idle flush is 160k (a fresh Lángész session starts at ~115k), and the previous LIGHT
// tuple (idle flush 120k) still reads as LIGHT for the transition. Pure functions, no server.
import { describe, expect, it } from 'vitest'
import {
  CONTEXT_PROFILES,
  CONTEXT_PROFILE_LEGACY_KONNYU,
  contextGuardRefusalsAfterProfileException,
  matchedContextProfile,
} from '../context-guard-profiles.js'
import type { ContextGuardConfig } from '../context-guard.js'

const cfg = (t: { limitTokens: number | null; idleFlushTokens: number; idleMinutes: number }) => t as unknown as ContextGuardConfig
const REFUSED = ['limitTokens', 'idleFlushTokens', 'idleMinutes']

describe('context profiles, a9e275b1', () => {
  it('LIGHT: 300k limit, 160k idle flush, 20 minutes; DEEP unchanged', () => {
    expect(CONTEXT_PROFILES.konnyu).toEqual({ limitTokens: 300_000, idleFlushTokens: 160_000, idleMinutes: 20 })
    expect(CONTEXT_PROFILES.mely).toEqual({ limitTokens: null, idleFlushTokens: 450_000, idleMinutes: 90 })
  })
  it('the idle flush leaves at least 40k above the measured 115k fresh start', () => {
    expect(CONTEXT_PROFILES.konnyu.idleFlushTokens! - 115_417).toBeGreaterThanOrEqual(40_000)
  })
  it('the matcher: the new LIGHT, the old LIGHT (transitional) and DEEP match; neighbours do not', () => {
    expect(matchedContextProfile(cfg({ limitTokens: 300_000, idleFlushTokens: 160_000, idleMinutes: 20 }))).toBe('konnyu')
    expect(CONTEXT_PROFILE_LEGACY_KONNYU).toEqual([{ limitTokens: 300_000, idleFlushTokens: 120_000, idleMinutes: 20 }])
    expect(matchedContextProfile(cfg({ limitTokens: 300_000, idleFlushTokens: 120_000, idleMinutes: 20 }))).toBe('konnyu')
    expect(matchedContextProfile(cfg({ limitTokens: null, idleFlushTokens: 450_000, idleMinutes: 90 }))).toBe('mely')
    for (const t of [
      { limitTokens: 300_000, idleFlushTokens: 140_000, idleMinutes: 20 },
      { limitTokens: 300_000, idleFlushTokens: 120_000, idleMinutes: 21 },
      { limitTokens: 300_001, idleFlushTokens: 120_000, idleMinutes: 20 },
      { limitTokens: null, idleFlushTokens: 120_000, idleMinutes: 20 },
      { limitTokens: 300_000, idleFlushTokens: 160_000, idleMinutes: 90 },
    ]) expect(matchedContextProfile(cfg(t)), JSON.stringify(t)).toBeNull()
  })
  it('the token exception: lifted for both LIGHT tuples on a profile agent, never for another agent or a non-profile tuple', () => {
    for (const t of [CONTEXT_PROFILES.konnyu, CONTEXT_PROFILE_LEGACY_KONNYU[0]]) {
      expect(contextGuardRefusalsAfterProfileException('tuzvedelem', REFUSED, cfg(t as never))).toEqual([])
      expect(contextGuardRefusalsAfterProfileException('paragrafus', [...REFUSED, 'enabled'], cfg(t as never))).toEqual(['enabled'])
      expect(contextGuardRefusalsAfterProfileException('iroda', REFUSED, cfg(t as never))).toEqual(REFUSED)
      expect(contextGuardRefusalsAfterProfileException('brainy', REFUSED, cfg(t as never))).toEqual(REFUSED)
    }
    expect(contextGuardRefusalsAfterProfileException('tuzvedelem', REFUSED,
      cfg({ limitTokens: 300_000, idleFlushTokens: 140_000, idleMinutes: 20 }))).toEqual(REFUSED)
  })
})
