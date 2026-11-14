// Per-caller holds (card 42e7c9b8, node N3): the store behind `STOP.<caller>`.
//
// A hold ties one CLIENT caller (the alias value, never a reservation caller)
// to the reservations that caused it. Life cycle: active (`ended_at IS NULL`)
// -> ending (`ended_at` set, the gate's own STOP file still to be taken away)
// -> the row is deleted once there is no own STOP (`deleteHoldIfNoStop`).
// A new cause on an ending row makes it active again.
//
// Pure DB functions: none opens a transaction of its own, the caller's
// transaction covers them. Times are epoch milliseconds.

import type Database from 'better-sqlite3'

export type CallerHoldReason = 'reservation_unknown' | 'batch_overrun'

export interface CallerHold {
  readonly client_caller: string
  readonly reasons: readonly string[]
  readonly reservation_ids: readonly string[]
  readonly since: number
  readonly latch_cal_id: number
  readonly ended_at: number | null
  readonly stop_owner_json: string | null
  readonly stop_place_failed_at: number | null
  readonly stop_release_failed_at: number | null
}

interface HoldRow {
  client_caller: string
  reasons_json: string
  reservation_ids_json: string
  since: number
  latch_cal_id: number
  ended_at: number | null
  stop_owner_json: string | null
  stop_place_failed_at: number | null
  stop_release_failed_at: number | null
}

function parseList(json: string): string[] {
  try {
    const v: unknown = JSON.parse(json)
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

function toHold(r: HoldRow): CallerHold {
  return {
    client_caller: r.client_caller,
    reasons: parseList(r.reasons_json),
    reservation_ids: parseList(r.reservation_ids_json),
    since: r.since,
    latch_cal_id: r.latch_cal_id,
    ended_at: r.ended_at,
    stop_owner_json: r.stop_owner_json,
    stop_place_failed_at: r.stop_place_failed_at,
    stop_release_failed_at: r.stop_release_failed_at,
  }
}

/**
 * The client caller a reservation maps to, or null (the global path). Only a
 * `batch` reservation with an exact alias-table match is classified: headless,
 * canary, a NULL caller and a different spelling stay global (fail-closed).
 */
export function classifyReservation(
  r: { readonly kind: string; readonly caller: string | null },
  aliases: ReadonlyMap<string, string>,
): string | null {
  if (r.kind !== 'batch' || r.caller === null) return null
  return aliases.get(r.caller) ?? null
}

/** Record (upsert) a hold: reasons and reservation ids are merged as sets; an ending row becomes active. */
export function recordCallerHold(
  db: Database.Database,
  clientCaller: string,
  reason: CallerHoldReason,
  reservationId: string,
  latchCalId: number,
  nowMs: number,
): void {
  const row = db.prepare('SELECT * FROM credit_caller_holds WHERE client_caller = ?').get(clientCaller) as HoldRow | undefined
  if (!row) {
    db.prepare(`INSERT INTO credit_caller_holds (client_caller, reasons_json, reservation_ids_json, since, latch_cal_id)
      VALUES (?, ?, ?, ?, ?)`).run(clientCaller, JSON.stringify([reason]), JSON.stringify([reservationId]), nowMs, latchCalId)
    return
  }
  const reasons = new Set(parseList(row.reasons_json))
  const ids = new Set(parseList(row.reservation_ids_json))
  reasons.add(reason)
  ids.add(reservationId)
  const wasEnding = row.ended_at !== null
  db.prepare(`UPDATE credit_caller_holds SET reasons_json = ?, reservation_ids_json = ?,
      since = ?, latch_cal_id = ?, ended_at = NULL WHERE client_caller = ?`).run(
    JSON.stringify([...reasons].sort()),
    JSON.stringify([...ids].sort()),
    wasEnding ? nowMs : row.since,
    wasEnding ? latchCalId : Math.max(row.latch_cal_id, latchCalId),
    clientCaller,
  )
}

/**
 * Move active holds whose cause is gone to ending; returns the callers moved.
 * A hold ends when a calibration newer than its latch calibration exists, or
 * (only when no `batch_overrun` is among its reasons -- that one is lifted by a
 * newer calibration alone) when none of its reservations is still `unknown`.
 */
export function endCallerHolds(db: Database.Database, calibrationId: number | null, nowMs: number): string[] {
  const rows = db.prepare('SELECT * FROM credit_caller_holds WHERE ended_at IS NULL').all() as HoldRow[]
  const stillUnknown = db.prepare("SELECT 1 FROM credit_reservations WHERE id = ? AND status = 'unknown'")
  const mark = db.prepare('UPDATE credit_caller_holds SET ended_at = ? WHERE client_caller = ? AND ended_at IS NULL')
  const ended: string[] = []
  for (const row of rows) {
    let end = calibrationId !== null && calibrationId > row.latch_cal_id
    if (!end && !parseList(row.reasons_json).includes('batch_overrun')) {
      end = !parseList(row.reservation_ids_json).some((id) => stillUnknown.get(id) !== undefined)
    }
    if (end) {
      mark.run(nowMs, row.client_caller)
      ended.push(row.client_caller)
    }
  }
  return ended
}

export function listCallerHolds(db: Database.Database): CallerHold[] {
  const rows = db.prepare('SELECT * FROM credit_caller_holds ORDER BY client_caller').all() as HoldRow[]
  return rows.map(toHold)
}

export function getCallerHold(db: Database.Database, clientCaller: string): CallerHold | null {
  const row = db.prepare('SELECT * FROM credit_caller_holds WHERE client_caller = ?').get(clientCaller) as HoldRow | undefined
  return row ? toHold(row) : null
}

/** The own-STOP owner record (JSON text from stop-file.ts) or null once the file is gone. */
export function setCallerStopOwner(db: Database.Database, clientCaller: string, ownerJson: string | null): void {
  db.prepare('UPDATE credit_caller_holds SET stop_owner_json = ? WHERE client_caller = ?').run(ownerJson, clientCaller)
}

/** `atMs` starts a place-failed episode (kept if already set); null clears it. */
export function setCallerPlaceFailed(db: Database.Database, clientCaller: string, atMs: number | null): void {
  db.prepare(`UPDATE credit_caller_holds SET stop_place_failed_at = ${atMs === null ? 'NULL' : 'COALESCE(stop_place_failed_at, ?)'}
    WHERE client_caller = ?`).run(...(atMs === null ? [clientCaller] : [atMs, clientCaller]))
}

/** `atMs` starts a release-failed episode (kept if already set); null clears it. */
export function setCallerReleaseFailed(db: Database.Database, clientCaller: string, atMs: number | null): void {
  db.prepare(`UPDATE credit_caller_holds SET stop_release_failed_at = ${atMs === null ? 'NULL' : 'COALESCE(stop_release_failed_at, ?)'}
    WHERE client_caller = ?`).run(...(atMs === null ? [clientCaller] : [atMs, clientCaller]))
}

/** Delete an ending hold that has no own STOP left; returns whether a row went. */
export function deleteHoldIfNoStop(db: Database.Database, clientCaller: string): boolean {
  const r = db.prepare(`DELETE FROM credit_caller_holds
    WHERE client_caller = ? AND ended_at IS NOT NULL AND stop_owner_json IS NULL`).run(clientCaller)
  return r.changes > 0
}
