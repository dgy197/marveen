import { describe, it, expect, beforeEach, vi } from 'vitest'

// Card a5756c0a: the zone label and the time formatter follow APP_TZ, read at call time.

const state = vi.hoisted(() => ({ tz: 'Europe/Budapest' }))

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return { ...real, get APP_TZ() { return state.tz } }
})

import { formatInstallTime, installZoneLabel } from '../web/install-time.js'

beforeEach(() => {
  state.tz = 'Europe/Budapest'
})

describe('installZoneLabel', () => {
  it.each([
    ['Europe/Budapest', 'Budapest'],
    ['America/New_York', 'New York'],
    ['America/Argentina/Buenos_Aires', 'Buenos Aires'],
    ['UTC', 'UTC'],
    ['Etc/GMT-1', 'Etc/GMT-1'],
  ])('%s -> %s', (tz, label) => {
    expect(installZoneLabel(tz)).toBe(label)
  })

  it('defaults to APP_TZ at call time', () => {
    expect(installZoneLabel()).toBe('Budapest')
    state.tz = 'America/New_York'
    expect(installZoneLabel()).toBe('New York')
  })
})

describe('formatInstallTime', () => {
  it('formats epoch seconds in APP_TZ, read at call time', () => {
    const at = Date.UTC(2026, 11, 23, 15, 45, 0) / 1000
    expect(formatInstallTime(at)).toBe('2026. 12. 23. 16:45:00')
    state.tz = 'America/New_York'
    expect(formatInstallTime(at)).toBe('2026. 12. 23. 10:45:00')
  })
})
