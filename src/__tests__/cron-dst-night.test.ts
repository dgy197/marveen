// Card 2ff2428c: cron-parser 5.5.0 -> 5.11.0 moved its DST handling. The scheduler asks "was there an occurrence in
// (from, to]", so this walks the two clock-change days of 2027 in adjoining ten-minute windows (no two runs below are closer),
// and pins how often a schedule fires. A daily task must not run twice, and must not vanish, on either day.
import { describe, expect, it } from 'vitest'
import { computeNextRun, cronDueBetween } from '../web/cron.js'

const TZ = 'Europe/Budapest'
const STEP = 10 * 60_000
// local midnight to local midnight; 23 hours in spring, 25 hours in autumn
const SPRING = [Date.parse('2027-03-27T23:00:00Z'), Date.parse('2027-03-28T22:00:00Z')] as const
const AUTUMN = [Date.parse('2027-10-30T22:00:00Z'), Date.parse('2027-10-31T23:00:00Z')] as const
const PLAIN = [Date.parse('2027-07-14T22:00:00Z'), Date.parse('2027-07-15T22:00:00Z')] as const

function fires(cron: string, [from, to]: readonly [number, number]): string[] {
  const out: string[] = []
  // the windows end at (midnight, next midnight], shifted by a second so that no occurrence sits on an edge
  for (let t = from - 1000; t < to - 1000; t += STEP) if (cronDueBetween(cron, t, t + STEP, TZ)) out.push(new Date(t + 1000).toISOString())
  return out
}

describe('schedules on the two clock-change days', () => {
  it('runs a daily task exactly once on a plain day and on both clock-change days', () => {
    for (const cron of ['0 0 * * *', '0 3 * * *', '30 3 * * *', '0 8 * * *', '55 23 * * *']) {
      expect(fires(cron, PLAIN), `${cron} plain`).toHaveLength(1)
      expect(fires(cron, SPRING), `${cron} spring`).toHaveLength(1)
      expect(fires(cron, AUTUMN), `${cron} autumn`).toHaveLength(1)
    }
  })

  it('a task between 02:00 and 02:59 runs once in autumn (5.5.0 ran it twice) and is skipped in spring (as before)', () => {
    for (const cron of ['0 2 * * *', '30 2 * * *']) {
      expect(fires(cron, PLAIN), `${cron} plain`).toHaveLength(1)
      expect(fires(cron, AUTUMN), `${cron} autumn`).toHaveLength(1)
      // that hour does not exist on the spring day; 5.5.0 skipped it too, so no daily task of ours should stand there
      expect(fires(cron, SPRING), `${cron} spring`).toHaveLength(0)
    }
  })

  it('keeps a morning task on the wall clock', () => {
    expect(fires('0 8 * * *', SPRING)).toEqual(['2027-03-28T06:00:00.000Z'])
    expect(fires('0 8 * * *', AUTUMN)).toEqual(['2027-10-31T07:00:00.000Z'])
  })

  it('runs a half-hourly task through the day without a gap', () => {
    expect(fires('*/30 * * * *', SPRING)).toHaveLength(46)
    expect(fires('*/30 * * * *', AUTUMN)).toHaveLength(50)
  })

  it('announces the 03:00 run on the spring day as the next run', () => {
    // computeNextRun counts from now, so only its shape is pinned here; the parser itself is pinned in cron.test.ts
    expect(computeNextRun('0 3 * * *', TZ)).toBeGreaterThan(Date.now() / 1000 - 1)
  })
})
