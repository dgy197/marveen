import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import Database from 'better-sqlite3'
import { applyGateSchema } from '../web/credit-gate/schema-gate.js'
import {
  classifyReservation, deleteHoldIfNoStop, endCallerHolds, getCallerHold, listCallerHolds,
  recordCallerHold, setCallerPlaceFailed, setCallerReleaseFailed, setCallerStopOwner,
} from '../web/credit-gate/caller-holds.js'

let db: Database.Database
beforeEach(() => {
  db = new Database(':memory:')
  applyGateSchema(db)
})
afterEach(() => db.close())

function addRes(id: string, status: string, kind = 'batch', caller: string | null = 'gold'): void {
  db.prepare(`INSERT INTO credit_reservations (id, kind, amount_micro, status, caller, created_at, updated_at)
    VALUES (?, ?, 1000, ?, ?, 1, 1)`).run(id, kind, status, caller)
}
function setStatus(id: string, status: string): void {
  db.prepare('UPDATE credit_reservations SET status = ? WHERE id = ?').run(status, id)
}

describe('classifyReservation', () => {
  const aliases = new Map([['gold', 'rag-gold-label'], ['gold-2', 'rag-gold-label']])
  it('maps an aliased batch reservation', () => {
    expect(classifyReservation({ kind: 'batch', caller: 'gold' }, aliases)).toBe('rag-gold-label')
  })
  it('leaves other callers, NULL, headless, canary and a different case global', () => {
    expect(classifyReservation({ kind: 'batch', caller: 'hajcsar-ajanlat' }, aliases)).toBeNull()
    expect(classifyReservation({ kind: 'batch', caller: null }, aliases)).toBeNull()
    expect(classifyReservation({ kind: 'headless', caller: 'gold' }, aliases)).toBeNull()
    expect(classifyReservation({ kind: 'canary', caller: 'gold' }, aliases)).toBeNull()
    expect(classifyReservation({ kind: 'batch', caller: 'Gold' }, aliases)).toBeNull()
  })
  it('two aliases of one client caller give the same caller', () => {
    expect(classifyReservation({ kind: 'batch', caller: 'gold-2' }, aliases)).toBe('rag-gold-label')
  })
})

describe('recordCallerHold', () => {
  it('two aliases of one client caller are one row with merged reasons and ids', () => {
    recordCallerHold(db, 'rag-gold-label', 'reservation_unknown', 'r1', 3, 100)
    recordCallerHold(db, 'rag-gold-label', 'batch_overrun', 'r2', 3, 200)
    const all = listCallerHolds(db)
    expect(all).toHaveLength(1)
    expect(all[0].reasons).toEqual(['batch_overrun', 'reservation_unknown'])
    expect(all[0].reservation_ids).toEqual(['r1', 'r2'])
    expect(all[0].since).toBe(100)
    expect(all[0].ended_at).toBeNull()
  })
  it('is idempotent for the same cause', () => {
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 100)
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 150)
    const h = getCallerHold(db, 'c')!
    expect(listCallerHolds(db)).toHaveLength(1)
    expect(h.reasons).toEqual(['reservation_unknown'])
    expect(h.reservation_ids).toEqual(['r1'])
    expect(h.since).toBe(100)
  })
  it('an ending row becomes active again with a fresh since and latch', () => {
    addRes('r1', 'unknown')
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 100)
    setStatus('r1', 'released')
    expect(endCallerHolds(db, 3, 200)).toEqual(['c'])
    expect(getCallerHold(db, 'c')!.ended_at).toBe(200)
    recordCallerHold(db, 'c', 'reservation_unknown', 'r2', 5, 300)
    const h = getCallerHold(db, 'c')!
    expect(h.ended_at).toBeNull()
    expect(h.since).toBe(300)
    expect(h.latch_cal_id).toBe(5)
    expect(h.reservation_ids).toEqual(['r1', 'r2'])
  })
})

describe('endCallerHolds', () => {
  it('unknown: ends when no listed reservation is unknown any more', () => {
    addRes('r1', 'unknown')
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 100)
    expect(endCallerHolds(db, 3, 200)).toEqual([])
    setStatus('r1', 'settled')
    expect(endCallerHolds(db, 3, 300)).toEqual(['c'])
    expect(getCallerHold(db, 'c')!.ended_at).toBe(300)
  })
  it('unknown: a missing reservation row counts as gone', () => {
    recordCallerHold(db, 'c', 'reservation_unknown', 'nope', 3, 100)
    expect(endCallerHolds(db, 3, 200)).toEqual(['c'])
  })
  it('unknown: a newer calibration ends it while the reservation is still unknown', () => {
    addRes('r1', 'unknown')
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 100)
    expect(endCallerHolds(db, 4, 200)).toEqual(['c'])
  })
  it('overrun: a settle does not end it, a newer calibration does', () => {
    addRes('r1', 'open')
    recordCallerHold(db, 'c', 'batch_overrun', 'r1', 3, 100)
    setStatus('r1', 'settled')
    expect(endCallerHolds(db, 3, 200)).toEqual([])
    expect(endCallerHolds(db, null, 250)).toEqual([])
    expect(endCallerHolds(db, 4, 300)).toEqual(['c'])
  })
  it('partial end: one id still unknown keeps the hold active', () => {
    addRes('r1', 'unknown')
    addRes('r2', 'unknown')
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 100)
    recordCallerHold(db, 'c', 'reservation_unknown', 'r2', 3, 110)
    setStatus('r1', 'released')
    expect(endCallerHolds(db, 3, 200)).toEqual([])
    expect(getCallerHold(db, 'c')!.ended_at).toBeNull()
  })
  it('does not touch an already ending row again', () => {
    recordCallerHold(db, 'c', 'reservation_unknown', 'nope', 3, 100)
    endCallerHolds(db, 3, 200)
    expect(endCallerHolds(db, 3, 300)).toEqual([])
    expect(getCallerHold(db, 'c')!.ended_at).toBe(200)
  })
})

describe('setters and deleteHoldIfNoStop', () => {
  it('place and release failed episodes keep their first time and clear on null', () => {
    recordCallerHold(db, 'c', 'reservation_unknown', 'r1', 3, 100)
    setCallerPlaceFailed(db, 'c', 500)
    setCallerPlaceFailed(db, 'c', 600)
    setCallerReleaseFailed(db, 'c', 700)
    expect(getCallerHold(db, 'c')!.stop_place_failed_at).toBe(500)
    expect(getCallerHold(db, 'c')!.stop_release_failed_at).toBe(700)
    setCallerPlaceFailed(db, 'c', null)
    setCallerReleaseFailed(db, 'c', null)
    expect(getCallerHold(db, 'c')!.stop_place_failed_at).toBeNull()
    expect(getCallerHold(db, 'c')!.stop_release_failed_at).toBeNull()
  })
  it('deletes only an ending row with no owner record', () => {
    recordCallerHold(db, 'c', 'reservation_unknown', 'nope', 3, 100)
    expect(deleteHoldIfNoStop(db, 'c')).toBe(false) // still active
    setCallerStopOwner(db, 'c', '{"nonce":"x"}')
    endCallerHolds(db, 3, 200)
    expect(deleteHoldIfNoStop(db, 'c')).toBe(false) // own STOP still there
    setCallerStopOwner(db, 'c', null)
    expect(deleteHoldIfNoStop(db, 'c')).toBe(true)
    expect(getCallerHold(db, 'c')).toBeNull()
  })
})
