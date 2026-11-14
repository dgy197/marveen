import { describe, it, expect, afterEach } from 'vitest'
import { existsSync } from 'node:fs'
import { getCallerHold, listCallerHolds } from '../web/credit-gate/caller-holds.js'
import { asMicro } from '../web/credit-gate/money.js'
import {
  Harness,
  HOUR,
  simpleCal,
  USD,
  type HarnessOptions,
} from './fixtures/credit-gate/gate-harness.js'

// Credit gate, card 42e7c9b8 node N4 (part 1): the per-caller hold
// classification (stale / overrun / unknown_outcome) and the caller_stopped
// admission. The STOP.<caller> files are part 2 (node N5).

const ALIASES = { gold: 'rag-gold-label' }

let h: Harness
function harness(o: HarnessOptions = {}): Harness {
  h = new Harness(o)
  return h
}
afterEach(() => h?.cleanup())

function aliased(): Harness {
  return harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES } })
}

function batchFor(caller: string, input = 1000, requests = 1) {
  return { kind: 'batch' as const, model: 'claude-sonnet-5-5', input_tokens_total: input, max_output_tokens_total: 0, request_count: requests, caller }
}

function admitted(caller: string, input = 1000) {
  const r = h.gate.reserve(batchFor(caller, input))
  if (!('ok' in r) || !r.ok) throw new Error(`reserve failed: ${JSON.stringify(r)}`)
  return r
}

function stateOf(x: Harness) {
  const s = x.state()
  return { state: s.state, reason: s.reason }
}

describe('N4: an aliased batch caller\'s stale reservation is a per-caller hold', () => {
  it('stale gold batch: no global HOLD, a hold for rag-gold-label, R_est drops by the full amount, gold gets 409 caller_stopped', () => {
    aliased()
    expect(h.gate.tick()).toMatchObject({ state: 'OPEN', r_est_micro: 100 * USD })
    const r = admitted('gold')
    h.now += HOUR + 1
    h.writePricing('2026-10-16')
    const t = h.gate.tick()
    expect(t.state).toBe('OPEN')
    expect(t.r_est_micro).toBe(asMicro(100 * USD - r.amount_micro))
    expect(h.reservations()[0].status).toBe('unknown')
    const holds = listCallerHolds(h.db)
    expect(holds).toHaveLength(1)
    expect(holds[0]).toMatchObject({ client_caller: 'rag-gold-label', reasons: ['reservation_unknown'], reservation_ids: [r.reservation_id], ended_at: null })
    const ev = h.events('reservation_unknown')
    expect(ev).toHaveLength(1)
    expect(JSON.parse(ev[0]!.detail_json as string)).toMatchObject({ reservation_id: r.reservation_id, client_caller: 'rag-gold-label' })
    // gold is refused, with the client caller as the detail.
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ enforced: true, ok: false, reason: 'caller_stopped', detail: 'rag-gold-label' })
    // Another caller (not in the table) still gets in.
    expect(h.gate.reserve(batchFor('hajcsar-ajanlat'))).toMatchObject({ enforced: true, ok: true })
  })

  it('release(unknown_outcome) of an aliased batch: hold, no HOLD state, no STOP file; the reservation still counts', () => {
    aliased()
    h.gate.tick()
    const r = admitted('gold')
    expect(h.gate.release(r.reservation_id, 'unknown_outcome')).toMatchObject({ ok: true, status: 'unknown', changed: true })
    expect(stateOf(h)).toEqual({ state: 'OPEN', reason: expect.any(String) })
    expect(existsSync(h.stopPath)).toBe(false)
    expect(h.gate.status().reservations.open_count).toBe(1)
    expect(getCallerHold(h.db, 'rag-gold-label')).toMatchObject({ reasons: ['reservation_unknown'], reservation_ids: [r.reservation_id] })
    // Idempotent: a second call changes nothing and records nothing more.
    expect(h.gate.release(r.reservation_id, 'unknown_outcome')).toMatchObject({ ok: true, changed: false })
    expect(listCallerHolds(h.db)).toHaveLength(1)
  })

  it('overrun of an aliased batch: a hold (batch_overrun), once, no HOLD state', () => {
    aliased()
    h.gate.tick()
    const r = admitted('gold')
    h.gate.bind(r.reservation_id, 'msgbatch_01Y', 1)
    h.batchUsage('msgbatch_01Y', 'q-1', 'claude-sonnet-5-5', 1000, 1000)
    h.now += 30_000
    expect(h.gate.tick().state).toBe('OPEN')
    h.now += 30_000
    h.gate.tick()
    const ev = h.events('batch_overrun')
    expect(ev).toHaveLength(1)
    expect(JSON.parse(ev[0]!.detail_json as string)).toMatchObject({ reservation_id: r.reservation_id, client_caller: 'rag-gold-label' })
    expect(getCallerHold(h.db, 'rag-gold-label')).toMatchObject({ reasons: ['batch_overrun'], ended_at: null })
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'caller_stopped' })
  })
})

describe('N4: everything else keeps the global path (addition A, fail-closed)', () => {
  it('a batch caller that is not in the alias table: HOLD reservation_unknown, no hold row', () => {
    aliased()
    h.gate.tick()
    admitted('some-other-job')
    h.now += HOUR + 1
    h.writePricing('2026-10-16')
    expect(h.gate.tick()).toMatchObject({ state: 'HOLD', reason: 'reservation_unknown' })
    expect(listCallerHolds(h.db)).toHaveLength(0)
  })

  it('release(unknown_outcome) of a non-aliased caller: HOLD as today', () => {
    aliased()
    h.gate.tick()
    const r = admitted('some-other-job')
    expect(h.gate.release(r.reservation_id, 'unknown_outcome')).toMatchObject({ ok: true, status: 'unknown' })
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'reservation_unknown' })
    expect(listCallerHolds(h.db)).toHaveLength(0)
  })

  it('no callerAliases in the config: gold is a global HOLD, bit for bit', () => {
    harness({ cal: simpleCal(1, '100.00') })
    h.gate.tick()
    const r = admitted('gold')
    expect(h.gate.release(r.reservation_id, 'unknown_outcome')).toMatchObject({ ok: true, status: 'unknown' })
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'reservation_unknown' })
    expect(listCallerHolds(h.db)).toHaveLength(0)
  })

  it('a headless reservation never becomes a hold, even under an aliased caller name', () => {
    harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: { ezermester: 'ezermester-x' } } })
    h.gate.tick()
    const r = h.gate.reserve({ kind: 'headless', budget_micro: asMicro(1 * USD), model: 'claude-opus-5-5', ref: 'node-1', caller: 'ezermester' })
    if (!('ok' in r) || !r.ok) throw new Error('reserve failed')
    h.now = h.now + 24 * HOUR
    h.writePricing('2026-10-16')
    expect(h.gate.tick()).toMatchObject({ state: 'HOLD', reason: 'reservation_unknown' })
    expect(h.reservations()[0].status).toBe('unknown')
    expect(listCallerHolds(h.db)).toHaveLength(0)
  })
})

describe('N4: the end of a hold', () => {
  it('voiding the unknown reservation: the next tick puts the hold into ending (the gate state is untouched)', () => {
    aliased()
    h.gate.tick()
    const r = admitted('gold')
    expect(h.gate.release(r.reservation_id, 'unknown_outcome')).toMatchObject({ ok: true })
    h.now += 25 * HOUR
    h.writePricing('2026-10-16')
    const row = h.reservations().find((x) => x.id === r.reservation_id) as { amount_micro: number; caller: string; created_at: number }
    expect(h.gate.voidReservation(r.reservation_id, { amount_micro: row.amount_micro, caller: row.caller, created_at_ms: row.created_at }, {})).toEqual({ ok: true })
    // Still active until a tick sees the cause gone.
    expect(getCallerHold(h.db, 'rag-gold-label')?.ended_at).toBeNull()
    h.now += 30_000
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')?.ended_at).toBe(h.now)
    // An ending hold (its STOP not yet taken away) still refuses the caller.
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'caller_stopped' })
  })

  it('a newer calibration ends an overrun hold', () => {
    aliased()
    h.gate.tick()
    const r = admitted('gold')
    h.gate.bind(r.reservation_id, 'msgbatch_01Y', 1)
    h.batchUsage('msgbatch_01Y', 'q-1', 'claude-sonnet-5-5', 1000, 1000)
    h.now += 30_000
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')?.ended_at).toBeNull()
    h.cal = simpleCal(2, '100.00')
    h.now += 30_000
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')?.ended_at).not.toBeNull()
  })
})
