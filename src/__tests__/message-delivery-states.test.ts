// Card a719cfbd (C): stored, in the recipient's session, accepted -- three separate facts.
import { describe, it, expect, vi, beforeAll } from 'vitest'
import { readFileSync } from 'node:fs'
import {
  initDatabase, getDb, createAgentMessage, markMessageDelivered, markMessageDone, markMessagesSeen,
  getAgentMessage, countUnreadInbox,
} from '../db.js'
import { attachFreshness } from '../web/routes/messages.js'
import {
  MAIN_INBOX_REALERT_MS, MAIN_INBOX_STALE_SEC, mainInboxAlertText, runMainInboxTick, stepMainInbox,
} from '../web/main-inbox-watcher.js'

beforeAll(() => { initDatabase(':memory:') })

const served = (id: number) => attachFreshness([getAgentMessage(id)!])[0] as any
const send = (to = 'garas') => createAgentMessage('brainy', to, 'szia').id

describe('the three delivery states of a message (card a719cfbd)', () => {
  it('stored, then in the pane, then accepted, each with its own time', () => {
    const id = send()
    const stored = served(id)
    expect(stored.delivery).toEqual({ state: 'stored', storedAt: stored.created_at, inPaneAt: null, acceptedAt: null, closedWithoutPane: false })
    markMessageDelivered(id)
    expect(served(id).delivery).toMatchObject({ state: 'in_pane', inPaneAt: expect.any(Number), acceptedAt: null })
    markMessagesSeen([id], 1234)
    expect(served(id).delivery).toMatchObject({ state: 'accepted', inPaneAt: expect.any(Number), acceptedAt: 1234 })
  })

  it('a row closed while pending never reached a pane, although the close fills delivered_at', () => {
    const id = send()
    markMessageDone(id, 'ok')
    expect(getAgentMessage(id)!.delivered_at).not.toBeNull()
    expect(served(id).delivery).toMatchObject({ state: 'stored', inPaneAt: null, closedWithoutPane: true })
  })

  it('a row the older paths closed without delivery says so too', () => {
    const trigger = send() // a raw status write: the delivered_at trigger stamps it and leaves the prefix
    getDb().prepare("UPDATE agent_messages SET status = 'delivered' WHERE id = ?").run(trigger)
    const old = send() // closed before the marker column existed
    getDb().prepare("UPDATE agent_messages SET status = 'done', delivered_at = 5, result = 'closed-without-delivery: bulk' WHERE id = ?").run(old)
    for (const id of [trigger, old]) {
      expect(getAgentMessage(id)!.delivered_at).not.toBeNull()
      expect(served(id).delivery).toMatchObject({ state: 'stored', inPaneAt: null, closedWithoutPane: true })
    }
  })

  it('a delivered row stays delivered after its close', () => {
    const id = send()
    markMessageDelivered(id)
    markMessageDone(id, 'ok')
    expect(served(id).delivery).toMatchObject({ state: 'in_pane', closedWithoutPane: false })
  })

  it('no close statement fills delivered_at without the mark', () => {
    const src = readFileSync(new URL('../db.ts', import.meta.url), 'utf-8')
    expect(src.match(/delivered_at = COALESCE\(delivered_at, \?\)/g)).toHaveLength(1) // the shared constant only
    expect(src.match(/\$\{CLOSE_FILLS_DELIVERY\}/g)!.length).toBeGreaterThanOrEqual(4)
  })

  it('the raw marker column is not served', () => {
    const id = send()
    markMessageDone(id, 'ok')
    expect(served(id)).not.toHaveProperty('delivery_backfilled')
  })
})

describe('messages that do not reach the main agent (card a719cfbd)', () => {
  it('counts only this agent\'s pending rows stored before the limit', () => {
    const old = send('m1'); const fresh = send('m1'); const read = send('m1'); send('m2')
    getDb().prepare('UPDATE agent_messages SET created_at = 1000 WHERE id IN (?, ?)').run(old, read)
    markMessageDelivered(read)
    expect(countUnreadInbox('m1', 2000)).toEqual({ count: 1, oldestId: old, oldestAt: 1000 })
    expect(fresh).toBeGreaterThan(old)
    expect(countUnreadInbox('m3', 2000)).toEqual({ count: 0, oldestId: null, oldestAt: null })
  })

  it('a row put back into the queue counts from then, not from its creation', () => {
    const id = send('m4')
    getDb().prepare('UPDATE agent_messages SET created_at = 1000, requeued_at = 5000 WHERE id = ?').run(id)
    expect(countUnreadInbox('m4', 2000).count).toBe(0)
    expect(countUnreadInbox('m4', 5000)).toEqual({ count: 1, oldestId: id, oldestAt: 5000 })
  })

  it('alerts at once, then hourly, and again at once after the queue was empty', () => {
    const some = { count: 1, oldestId: 7, oldestAt: 0 }
    const none = { count: 0, oldestId: null, oldestAt: null }
    const a = stepMainInbox(null, some, 10)
    expect(a).toEqual({ lastAlertAt: 10, alert: true })
    expect(stepMainInbox(10, some, 10 + MAIN_INBOX_REALERT_MS - 1).alert).toBe(false)
    expect(stepMainInbox(10, some, 10 + MAIN_INBOX_REALERT_MS).alert).toBe(true)
    expect(stepMainInbox(stepMainInbox(10, none, 11).lastAlertAt, some, 12).alert).toBe(true)
  })

  it('the tick asks for rows past the limit, alerts with id and age, and survives a failing read', () => {
    const alert = vi.fn()
    const now = 10_000_000
    const nowSec = now / 1000
    const backlog = { count: 5, oldestId: 21669, oldestAt: nowSec - 25 * 60 }
    const read = vi.fn(() => backlog)
    expect(() => runMainInboxTick({ read: () => { throw new Error('x') }, alert, now: () => now })).not.toThrow()
    runMainInboxTick({ read, alert, now: () => now })
    expect(read).toHaveBeenCalledWith(nowSec - MAIN_INBOX_STALE_SEC)
    expect(alert.mock.calls).toEqual([[mainInboxAlertText(backlog, nowSec)]])
    expect(alert.mock.calls[0][0]).toMatch(/^⚠️ 5 üzenet .*msg_id:21669\) 25 perce/s)
  })
})
