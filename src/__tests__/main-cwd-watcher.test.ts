import { describe, it, expect, vi } from 'vitest'
import { PROJECT_ROOT } from '../config.js'
import {
  INITIAL_MAIN_CWD_STATE, MAIN_CWD_REALERT_MS, isInside, mainCwdAlertText, runMainCwdTick, stepMainCwd,
} from '../web/main-cwd-watcher.js'

const ROOT = '/srv/app'
const TMP = '/private/tmp/marveen-channels-BJ51h8'

/** Feeds readings one minute apart, returns the minutes that alerted. */
function alerts(readings: Array<string | null>): number[] {
  let s = INITIAL_MAIN_CWD_STATE
  const out: number[] = []
  readings.forEach((r, i) => {
    const step = stepMainCwd(s, r, ROOT, i * 60_000)
    s = step.state
    if (step.alert) out.push(i)
  })
  return out
}

describe('main session folder watcher (card a719cfbd)', () => {
  it('accepts the install folder and what is below it, not a sibling with the same prefix', () => {
    expect([ROOT, `${ROOT}/x/y`].map((d) => isInside(d, ROOT))).toEqual([true, true])
    expect(['/srv/app2', '/srv', TMP].map((d) => isInside(d, ROOT))).toEqual([false, false, false])
  })

  it('alerts on the second wrong reading in a row, then once an hour', () => {
    const hour = MAIN_CWD_REALERT_MS / 60_000
    expect(alerts(Array(hour + 3).fill(TMP))).toEqual([1, 1 + hour])
  })

  it('does not alert on one odd reading, and a good one starts the count again', () => {
    expect(alerts([TMP, ROOT, TMP, ROOT])).toEqual([])
    expect(alerts([TMP, TMP, ROOT, TMP, TMP])).toEqual([1, 4])
  })

  it('an unreadable pane neither alerts nor clears the count', () => {
    expect(alerts([null, null, null])).toEqual([])
    expect(alerts([TMP, null, TMP])).toEqual([2])
  })

  it('the tick sends the alert with the folder in it, and survives a failing read', async () => {
    const alert = vi.fn()
    const io = { read: async () => TMP, alert, now: () => 1 }
    await runMainCwdTick(io)
    expect(alert).not.toHaveBeenCalled()
    await runMainCwdTick(io)
    expect(alert.mock.calls).toEqual([[mainCwdAlertText(TMP)]])
    expect(mainCwdAlertText(TMP)).toContain(TMP)
    await expect(runMainCwdTick({ ...io, read: async () => { throw new Error('x') } })).resolves.toBeUndefined()
    await runMainCwdTick({ ...io, read: async () => PROJECT_ROOT })
    expect(alert).toHaveBeenCalledTimes(1)
  })
})
