// Card ff8723f2 (B2), case (vi): the pending-mail watcher (inbox-nudge-watcher) and the reserve lease.
// A reserved row stays 'pending' until its ACK, so getPendingMessages still lists it and the watcher can see it while
// the hook has it printed or is about to. The watcher is NOT changed by the reserve/ack drain (upstream #3355 left it
// alone). What keeps it from signalling twice for one batch is its own debounce, which must outlast the lease: this
// file pins that relation and the spell bookkeeping around it, on the pure decision functions.
import { describe, it, expect } from 'vitest'
import {
  decideNudgePreflight,
  recordNudge,
  INITIAL_NUDGE_STATE,
  NUDGE_DEBOUNCE_MS,
  MIN_PENDING_AGE_MS,
  type NudgeState,
} from '../web/inbox-nudge-watcher.js'
import { INBOX_DELIVERY_LEASE_SECONDS } from '../db.js'

const NOW = 1_750_000_000_000
const LEASE_MS = INBOX_DELIVERY_LEASE_SECONDS * 1000
const st = (o: Partial<NudgeState> = {}): NudgeState => ({ ...INITIAL_NUDGE_STATE, ...o })
const OLD = Math.max(MIN_PENDING_AGE_MS, 60_000)

describe('inbox nudge watcher under an inbox reserve lease', () => {
  it('the nudge debounce outlasts one lease, so a batch cannot be signalled twice inside its lease', () => {
    expect(NUDGE_DEBOUNCE_MS).toBeGreaterThan(LEASE_MS)
  })

  it('a tick inside the lease after a nudge for the same oldest row does not nudge again', () => {
    const afterNudge = recordNudge(st(), NOW, 77)
    for (const dt of [1_000, LEASE_MS - 1, LEASE_MS, LEASE_MS + 1]) {
      const r = decideNudgePreflight({ now: NOW + dt, oldestId: 77, oldestAgeMs: OLD + dt }, afterNudge)
      expect(r.proceed, `dt=${dt}`).toBe(false)
    }
  })

  it('once the ACK (or the saved-receipt ACK of the next turn) emptied the inbox, the spell ends and the stale counter resets', () => {
    const afterNudge = recordNudge(st(), NOW, 77)
    const r = decideNudgePreflight({ now: NOW + LEASE_MS, oldestId: null, oldestAgeMs: 0 }, afterNudge)
    expect(r.proceed).toBe(false)
    expect(r.state.lastNudgeOldestId).toBeNull()
    expect(r.state.staleNudges).toBe(0)
    // the global debounce floor survives the empty inbox: a stream of new rows cannot re-nudge faster than it
    expect(r.state.lastNudgeAt).toBe(NOW)
  })

  it('a batch whose ACK never arrives nudges again only after the debounce, and that nudge is the stale-spell one', () => {
    const afterNudge = recordNudge(st(), NOW, 77)
    const later = decideNudgePreflight({ now: NOW + NUDGE_DEBOUNCE_MS + 1, oldestId: 77, oldestAgeMs: OLD + NUDGE_DEBOUNCE_MS }, afterNudge)
    // same oldest id after a nudge: the long stale cooldown applies (5 min), not the plain debounce
    expect(later.proceed).toBe(false)
  })
})
