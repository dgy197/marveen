// Card aa93af76 (N1): what happens to a row the delivery paths must not type into a pane or send outward.
//
// Every path that frames a row for delivery asks deliveryVerdict (db.ts) first. An ok row goes on as before. A row with
// no key to check it against (`no_key`) waits: it stays pending and a rate-limited error says so, nothing is failed.
// Any other refusal is final: the row becomes FAILED with a fixed reason, a warning names {id, from, to, reason}, and
// the main agent gets one signed system alert that carries those four values and NOTHING of the row's text (no content,
// no origin_note): a forged row must not reach a pane through its own alert.
//
// The alert is built here and nowhere else. Loop guard: a refused row that is itself such an alert raises none.
// Rate limit: one alert per ALERT_WINDOW_MS; it carries the number of refusals since the previous alert.
import { MAIN_AGENT_ID } from '../config.js'
import { createAgentMessage, markMessageFailed, type AgentMessage, type DeliveryVerdict } from '../db.js'
import { logger } from '../logger.js'

export const REFUSAL_ALERT_PREFIX = '[KEZBESITES-ELUTASITVA]'

type Refusal = Extract<DeliveryVerdict, { ok: false }>

/** The stored result of a refused row, per reason. Fixed texts: nothing of the row goes into them. */
export const REFUSED_REASON: Record<Exclude<Refusal['reason'], 'no_key'>, string> = {
  unsigned: 'Refused: row is not server-signed (inbound signature missing)',
  malformed: 'Refused: inbound signature is malformed',
  bad_signature: 'Refused: inbound signature does not match the row',
  replay: 'Refused: signed row was already delivered (replay)',
}

export const ALERT_WINDOW_MS = 10 * 60 * 1000
const ID_MAX = 64

let lastAlertAt: number | null = null
let refusalsSinceAlert = 0
let lastNoKeyLogAt: number | null = null

/** Test hook: forget the rate-limit state. */
export function _resetRefusalStateForTest(): void {
  lastAlertAt = null
  refusalsSinceAlert = 0
  lastNoKeyLogAt = null
}

/** A sender or recipient id as it may appear in a log line or an alert: [a-z0-9_./-], at most 64 characters. */
export function sanitizeRefusalId(v: unknown): string {
  return String(v ?? '').toLowerCase().replace(/[^a-z0-9_./-]/g, '_').slice(0, ID_MAX)
}

function isRefusalAlert(row: Pick<AgentMessage, 'from_agent' | 'content'>): boolean {
  return row.from_agent === 'system' && typeof row.content === 'string' && row.content.startsWith(REFUSAL_ALERT_PREFIX)
}

function raiseAlert(row: AgentMessage, reason: string, now: number): void {
  refusalsSinceAlert++
  if (isRefusalAlert(row)) return
  if (lastAlertAt !== null && now - lastAlertAt < ALERT_WINDOW_MS) return
  const text = `${REFUSAL_ALERT_PREFIX} id=${row.id} from=${sanitizeRefusalId(row.from_agent)} to=${sanitizeRefusalId(row.to_agent)} reason=${reason} refusals=${refusalsSinceAlert}`
  try {
    createAgentMessage('system', MAIN_AGENT_ID, text)
    lastAlertAt = now
    refusalsSinceAlert = 0
  } catch (err) {
    logger.warn({ err, id: row.id }, 'delivery refusal: the alert row could not be written')
  }
}

/**
 * Refuse a row the delivery verdict rejected. `no_key`: nothing is failed and no alert goes (only a rate-limited error
 * log); the caller leaves the row pending. Everything else: FAILED + warning + one rate-limited alert.
 */
export function refuseUndeliverableRow(row: AgentMessage, verdict: Refusal, now: number = Date.now()): void {
  if (verdict.reason === 'no_key') {
    if (lastNoKeyLogAt === null || now - lastNoKeyLogAt >= ALERT_WINDOW_MS) {
      lastNoKeyLogAt = now
      logger.error({ id: row.id }, 'delivery refusal: no inbound signature key, rows wait undelivered until it is back (card aa93af76)')
    }
    return
  }
  const closed = markMessageFailed(row.id, REFUSED_REASON[verdict.reason])
  logger.warn(
    { id: row.id, from: sanitizeRefusalId(row.from_agent), to: sanitizeRefusalId(row.to_agent), reason: verdict.reason },
    'agent message refused: the row is not deliverable (card aa93af76)',
  )
  if (!closed) return
  raiseAlert(row, verdict.reason, now)
}
