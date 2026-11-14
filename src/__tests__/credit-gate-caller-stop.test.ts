import { describe, it, expect, afterEach } from 'vitest'
import { existsSync, lstatSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { getCallerHold, listCallerHolds, recordCallerHold } from '../web/credit-gate/caller-holds.js'
import { asMicro } from '../web/credit-gate/money.js'
import {
  inspectStop,
  nodeStopFs,
  parseStopOwner,
  stopContent,
  type StopFs,
  type StopOwnerRecord,
} from '../web/credit-gate/stop-file.js'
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

  it('release(unknown_outcome) of an aliased batch: hold, no HOLD state, only STOP.<caller> (no global STOP); the reservation still counts', () => {
    aliased()
    h.gate.tick()
    const r = admitted('gold')
    expect(h.gate.release(r.reservation_id, 'unknown_outcome')).toMatchObject({ ok: true, status: 'unknown', changed: true })
    expect(stateOf(h)).toEqual({ state: 'OPEN', reason: expect.any(String) })
    expect(existsSync(h.stopPath)).toBe(false)
    expect(existsSync(`${h.stopPath}.rag-gold-label`)).toBe(true)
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
    expect(existsSync(`${h.stopPath}.rag-gold-label`)).toBe(true)
    h.now += 30_000
    h.gate.tick()
    // N5: the same tick takes the gate's own STOP.<caller> away and deletes the row.
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
    expect(existsSync(`${h.stopPath}.rag-gold-label`)).toBe(false)
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: true })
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
    // Ended, and (N5) the STOP.<caller> released and the row deleted in the same tick.
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// Part 2 (node N5): the STOP.<caller> files. Real tempdir, a recording StopFs.

const CSTOP = () => `${h.stopPath}.rag-gold-label`
const EACCES = Object.assign(new Error('EACCES'), { code: 'EACCES' })
const EIO = Object.assign(new Error('EIO'), { code: 'EIO' })

/** A StopFs that records the mutating calls and lets a test inject a failure per call. */
function faultyFs(hooks: {
  openExclusive?: (p: string) => void
  lstat?: (p: string) => void
  rename?: (a: string, b: string) => void
} = {}): { fs: StopFs; calls: string[] } {
  const calls: string[] = []
  const fs: StopFs = {
    ...nodeStopFs,
    openExclusive: (p) => { hooks.openExclusive?.(p); return nodeStopFs.openExclusive(p) },
    lstat: (p) => { hooks.lstat?.(p); return nodeStopFs.lstat(p) },
    link: (a, b) => { calls.push(`link ${a} ${b}`); nodeStopFs.link(a, b) },
    unlink: (p) => { calls.push(`unlink ${p}`); nodeStopFs.unlink(p) },
    rename: (a, b) => { calls.push(`rename ${a} ${b}`); hooks.rename?.(a, b); nodeStopFs.rename(a, b) },
  }
  return { fs, calls }
}

/** An aliased gold batch gone stale: one tick later the hold is active and its STOP is (to be) down. */
function staleGold(o: HarnessOptions = {}, armed?: () => void): { id: string } {
  harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES }, ...o })
  h.gate.tick()
  const r = admitted('gold')
  armed?.()
  h.now += HOUR + 1
  h.writePricing('2026-10-16')
  h.gate.tick()
  return { id: r.reservation_id }
}

function globalOwner(): unknown {
  return h.state().stop_owner_json
}

function endHoldByNewCalibration(n = 2): void {
  h.cal = simpleCal(n, '100.00')
  h.now += 30_000
  h.gate.tick()
}

describe('N5: the gate\'s own STOP.<caller> follows the hold (AC-20, AC-21, AC-22)', () => {
  it('a stale gold batch: only STOP.rag-gold-label is created, the global STOP is not, the state stays OPEN', () => {
    staleGold()
    expect(stateOf(h)).toMatchObject({ state: 'OPEN' })
    expect(h.batchDirEntries()).toEqual(['STOP.rag-gold-label'])
    expect(existsSync(h.stopPath)).toBe(false)
    expect(readFileSync(CSTOP(), 'utf8')).toMatch(/^credit-gate v1 [0-9a-f]{32}$/)
    const hold = getCallerHold(h.db, 'rag-gold-label')
    const rec = parseStopOwner(hold?.stop_owner_json)
    expect(rec).not.toBeNull()
    expect(inspectStop(nodeStopFs, CSTOP(), rec)).toEqual({ kind: 'gate' })
    // The global owner record and the hold's are separate; the global one stays empty.
    expect(globalOwner()).toBeNull()
    // gold is refused, another caller is not.
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'caller_stopped' })
    expect(h.gate.reserve(batchFor('hajcsar-ajanlat'))).toMatchObject({ ok: true })
    // Idempotent: a further tick neither rewrites nor duplicates the file.
    const before = lstatSync(CSTOP()).ino
    h.now += 30_000
    h.gate.tick()
    expect(lstatSync(CSTOP()).ino).toBe(before)
    expect(h.events('stop_placed')).toHaveLength(1)
  })

  it('the path comes from the hold row: after release(unknown_outcome) the file is down at once', () => {
    harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES } })
    h.gate.tick()
    const r = admitted('gold')
    h.gate.release(r.reservation_id, 'unknown_outcome')
    expect(h.batchDirEntries()).toEqual(['STOP.rag-gold-label'])
    expect(stateOf(h).state).toBe('OPEN')
  })

  it('a global cause plus a hold: both files; when the hold ends only STOP.<caller> goes (AC-21, AC-22)', () => {
    harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES } })
    h.gate.tick()
    admitted('gold')
    h.gate.raiseIncident('test_incident', null)
    h.now += HOUR + 1
    h.writePricing('2026-10-16')
    h.gate.tick()
    expect(stateOf(h).state).toBe('INCIDENT')
    expect(h.batchDirEntries()).toEqual(['STOP', 'STOP.rag-gold-label'])
    const owner = globalOwner()
    expect(owner).not.toBeNull()
    endHoldByNewCalibration()
    expect(h.batchDirEntries()).toEqual(['STOP'])
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
    expect(globalOwner()).toBe(owner)
  })

  it('shadow mode writes no file (the hold row alone does not make the gate touch the disk)', () => {
    const { fs, calls } = faultyFs()
    harness({ mode: 'shadow', cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES }, stopFs: fs })
    recordCallerHold(h.db, 'rag-gold-label', 'reservation_unknown', 'res-1', 1, h.now)
    h.gate.tick()
    h.now += 30_000
    h.gate.tick()
    expect(h.batchDirEntries()).toEqual([])
    expect(calls).toEqual([])
  })
})

describe('N5: a STOP that is not the gate\'s stays (AC-23, AC-30, Q3)', () => {
  it('a human STOP.<caller> without a hold: that caller is refused (caller_stopped), nobody else, the gate stays OPEN', () => {
    harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES } })
    h.gate.tick()
    writeFileSync(CSTOP(), 'ember: allj\n')
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ enforced: true, ok: false, reason: 'caller_stopped', detail: 'rag-gold-label' })
    expect(h.gate.reserve(batchFor('hajcsar-ajanlat'))).toMatchObject({ ok: true })
    h.now += 30_000
    expect(h.gate.tick().state).toBe('OPEN')
    expect(readFileSync(CSTOP(), 'utf8')).toBe('ember: allj\n')
    expect(existsSync(h.stopPath)).toBe(false)
    // The file goes: gold gets in again.
    unlinkSync(CSTOP())
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: true })
  })

  it('a human STOP.<caller> already there when the hold arrives: untouched, no record of ours, kept after the hold ends, gold stays refused', () => {
    const { fs, calls } = faultyFs()
    harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES }, stopFs: fs })
    h.gate.tick()
    admitted('gold')
    writeFileSync(CSTOP(), 'ember: allj\n')
    h.now += HOUR + 1
    h.writePricing('2026-10-16')
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')).toMatchObject({ ended_at: null, stop_owner_json: null })
    expect(readFileSync(CSTOP(), 'utf8')).toBe('ember: allj\n')
    expect(stateOf(h).state).toBe('OPEN')
    endHoldByNewCalibration()
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
    expect(readFileSync(CSTOP(), 'utf8')).toBe('ember: allj\n')
    expect(calls.filter((c) => c.startsWith('unlink') || c.startsWith('rename'))).toEqual([])
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'caller_stopped' })
  })

  it('a file with the gate\'s nonce content but another inode is human: the release leaves it and deletes the row', () => {
    const { fs, calls } = faultyFs()
    staleGold({ stopFs: fs })
    const rec = parseStopOwner(getCallerHold(h.db, 'rag-gold-label')?.stop_owner_json) as StopOwnerRecord
    const copy = readFileSync(CSTOP(), 'utf8')
    expect(copy).toBe(stopContent(rec.nonce))
    unlinkSync(CSTOP())
    writeFileSync(CSTOP(), copy)
    const ino = lstatSync(CSTOP()).ino
    calls.length = 0
    endHoldByNewCalibration()
    expect(calls.filter((c) => c.includes('rag-gold-label') && (c.startsWith('unlink') || c.startsWith('rename')))).toEqual([])
    expect(lstatSync(CSTOP()).ino).toBe(ino)
    expect(readFileSync(CSTOP(), 'utf8')).toBe(copy)
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
    expect(stateOf(h).state).toBe('OPEN')
    // The foreign file still refuses gold.
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'caller_stopped' })
  })
})

describe('N5: fail-closed branches (AC-24, AC-25, AC-27)', () => {
  it('rename race while releasing: the swapped-in file is put back and the whole gate HOLDs stop_race (AC-25)', () => {
    let swap = false
    const { fs } = faultyFs({
      rename: (a) => {
        if (swap && a === CSTOP()) {
          unlinkSync(a)
          writeFileSync(a, 'ember: allj\n')
        }
      },
    })
    staleGold({ stopFs: fs })
    swap = true
    endHoldByNewCalibration()
    expect(readFileSync(CSTOP(), 'utf8')).toBe('ember: allj\n')
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'stop_race' })
    expect(existsSync(h.stopPath)).toBe(true)
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
    expect(h.events('stop_race')).toHaveLength(1)
    expect(JSON.parse(h.events('stop_race')[0]!.detail_json as string)).toMatchObject({ client_caller: 'rag-gold-label', restored: true })
  })

  it('EACCES on putting STOP.<caller> down: global HOLD caller_stop_place_failed and the global STOP down, no caller file (AC-24)', () => {
    let fail = true
    const { fs } = faultyFs({ openExclusive: (p) => { if (fail && p.includes('.rag-gold-label.')) throw EACCES } })
    staleGold({ stopFs: fs })
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'caller_stop_place_failed' })
    expect(h.batchDirEntries()).toEqual(['STOP'])
    expect(globalOwner()).not.toBeNull()
    expect(getCallerHold(h.db, 'rag-gold-label')?.stop_place_failed_at).not.toBeNull()
    expect(h.events('stop_place_failed')).toHaveLength(1)
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'gate_closed' })
    // Still failing next tick: one report per episode, the HOLD stands.
    h.now += 30_000
    h.gate.tick()
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'caller_stop_place_failed' })
    expect(h.events('stop_place_failed')).toHaveLength(1)
    // Recovered: the caller STOP goes down, the failure flag is cleared, the global HOLD stays (latched).
    fail = false
    h.now += 30_000
    h.gate.tick()
    expect(h.batchDirEntries()).toEqual(['STOP', 'STOP.rag-gold-label'])
    expect(getCallerHold(h.db, 'rag-gold-label')?.stop_place_failed_at).toBeNull()
    expect(stateOf(h).state).toBe('HOLD')
  })

  it('lstat EIO on STOP.<caller>: the same escalation (it cannot be checked, so it cannot be shown down) (AC-24)', () => {
    let armed = false
    const { fs } = faultyFs({ lstat: (p) => { if (armed && p === CSTOP()) throw EIO } })
    staleGold({ stopFs: fs }, () => { armed = true })
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'caller_stop_place_failed' })
    expect(h.batchDirEntries()).toEqual(['STOP'])
    expect(getCallerHold(h.db, 'rag-gold-label')?.stop_place_failed_at).not.toBeNull()
  })

  it('the caller STOP cannot be taken away: the hold row stays (stop_release_failed_at), gold stays refused, the gate stays OPEN; the next good tick releases it', () => {
    let fail = false
    const { fs } = faultyFs({ rename: (a) => { if (fail && a === CSTOP()) throw EACCES } })
    staleGold({ stopFs: fs })
    fail = true
    endHoldByNewCalibration()
    const hold = getCallerHold(h.db, 'rag-gold-label')
    expect(hold).toMatchObject({ stop_release_failed_at: expect.any(Number) })
    expect(hold?.ended_at).not.toBeNull()
    expect(existsSync(CSTOP())).toBe(true)
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: false, reason: 'caller_stopped' })
    expect(stateOf(h).state).toBe('OPEN')
    h.now += 30_000
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')?.stop_release_failed_at).toBe(hold?.stop_release_failed_at)
    fail = false
    h.now += 30_000
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
    expect(existsSync(CSTOP())).toBe(false)
    expect(h.gate.reserve(batchFor('gold'))).toMatchObject({ ok: true })
  })

  it('the alias key is deleted while the hold is active: the file is still taken away when the hold ends (AC-27)', () => {
    staleGold()
    expect(existsSync(CSTOP())).toBe(true)
    h.writeConfig({})
    h.now += 30_000
    h.gate.tick()
    expect(getCallerHold(h.db, 'rag-gold-label')).toMatchObject({ ended_at: null })
    expect(existsSync(CSTOP())).toBe(true)
    endHoldByNewCalibration()
    expect(existsSync(CSTOP())).toBe(false)
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
  })

  it('an invalid config while the hold is active: the last valid STOP path is used (AC-27)', () => {
    staleGold()
    writeFileSync(join(h.gateDir, 'config.json'), '{ not json')
    h.now += 30_000
    h.gate.tick()
    expect(existsSync(CSTOP())).toBe(true)
    endHoldByNewCalibration()
    expect(existsSync(CSTOP())).toBe(false)
    expect(getCallerHold(h.db, 'rag-gold-label')).toBeNull()
  })

  it('no STOP path at all (a hold row, no config, no last STOP file): the hold fails closed into a global HOLD', () => {
    const { fs } = faultyFs()
    harness({ cal: simpleCal(1, '100.00'), config: { callerAliases: ALIASES }, stopFs: fs })
    writeFileSync(join(h.gateDir, 'config.json'), '{ not json')
    // batch_overrun, latched at the current calibration: a hold that stays
    // active in this tick. (A reservation_unknown hold on a reservation id the
    // table does not hold as unknown ends at once, and the scenario would not run.)
    recordCallerHold(h.db, 'rag-gold-label', 'batch_overrun', 'res-1', 1, h.now)
    h.gate.tick()
    expect(stateOf(h)).toEqual({ state: 'HOLD', reason: 'caller_stop_place_failed' })
    expect(getCallerHold(h.db, 'rag-gold-label')).toMatchObject({ ended_at: null, stop_place_failed_at: expect.any(Number) })
    expect(JSON.parse(h.events('stop_place_failed')[0]!.detail_json as string)).toMatchObject({ client_caller: 'rag-gold-label', why: 'no_stop_path' })
  })
})
