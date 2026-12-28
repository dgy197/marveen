// Card a719cfbd (C): a message stored for the main agent that never reaches its
// session. The router does not type into the main session (its drain hook pulls
// the queue), so when that hook does not run, the rows stay 'pending' and the
// router's own stuck-session alert never fires for it. On 2026-12-28 five
// results waited like that. The alert goes to the owner, not to the main agent:
// a note to the agent would land in the same queue. It only reports.
import { countUnreadInbox, type InboxBacklog } from '../db.js'
import { MAIN_AGENT_ID } from '../config.js'
import { logger } from '../logger.js'
import { sendAlert } from './channel-monitor.js'
import { whileNotFrozen } from './fleet-freeze.js'

export const MAIN_INBOX_INTERVAL_MS = 60_000
/** Longer than an ordinary busy turn: the hook drains the queue at every prompt. */
export const MAIN_INBOX_STALE_SEC = 20 * 60
export const MAIN_INBOX_REALERT_MS = 60 * 60_000

/** Pure step: when to alert. An empty backlog clears the state, so the next one alerts at once. */
export function stepMainInbox(
  lastAlertAt: number | null, backlog: InboxBacklog, now: number,
): { lastAlertAt: number | null; alert: boolean } {
  if (backlog.count === 0) return { lastAlertAt: null, alert: false }
  const alert = lastAlertAt === null || now - lastAlertAt >= MAIN_INBOX_REALERT_MS
  return { lastAlertAt: alert ? now : lastAlertAt, alert }
}

/** Ids and age only: the text of a message never goes into the alert. */
export function mainInboxAlertText(backlog: InboxBacklog, nowSec: number): string {
  const min = Math.floor((nowSec - (backlog.oldestAt ?? nowSec)) / 60)
  return `⚠️ ${backlog.count} üzenet a sorban áll, de nem érkezett meg a fő ügynökhöz (${MAIN_AGENT_ID}). `
    + `A legrégebbi (msg_id:${backlog.oldestId}) ${min} perce vár.\n`
    + 'Teendő: írj neki egy rövid üzenetet; ha ettől sem olvassa be a sort, a fő csatorna-szolgáltatást kell újraindítani.'
}

let lastAlertAt: number | null = null

export function runMainInboxTick(
  io: { read: (beforeSec: number) => InboxBacklog; alert: (text: string) => void; now: () => number }
    = { read: (beforeSec) => countUnreadInbox(MAIN_AGENT_ID, beforeSec), alert: sendAlert, now: Date.now },
): void {
  try {
    const now = io.now()
    const nowSec = Math.floor(now / 1000)
    const backlog = io.read(nowSec - MAIN_INBOX_STALE_SEC)
    const step = stepMainInbox(lastAlertAt, backlog, now)
    lastAlertAt = step.lastAlertAt
    if (!step.alert) return
    logger.error({ agent: MAIN_AGENT_ID, ...backlog }, 'messages stored for the main agent did not reach its session')
    io.alert(mainInboxAlertText(backlog, nowSec))
  } catch (err) {
    logger.warn({ err }, 'main-inbox watcher: tick error')
  }
}

export function startMainInboxWatcher(): NodeJS.Timeout {
  return setInterval(whileNotFrozen('main-inbox', () => { runMainInboxTick() }), MAIN_INBOX_INTERVAL_MS)
}
