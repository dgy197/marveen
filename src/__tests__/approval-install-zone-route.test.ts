import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { randomBytes, randomUUID } from 'node:crypto'

// Card a5756c0a: the "already decided" lines of the approvals route (private functions), reached by a button press
// on a decided row. The DB is in memory; only the DB's verdict on the press is stubbed (already_resolved, plus the
// owner-verified trace), the texts are the route's own. No network: fetch throws.

const state = vi.hoisted(() => ({ tz: 'Europe/Budapest', owner: '1000000001', generic: false, verified: false }))

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return {
    ...real,
    MAIN_AGENT_ID: 'marveen',
    TELEGRAM_BOT_TOKEN: '',
    get ALLOWED_CHAT_ID() { return state.owner },
    get APP_TZ() { return state.tz },
  }
})

vi.mock('../owner-chat.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../owner-chat.js')>()
  // The live access.json never decides a test: no file, only the .env owner.
  const read = () => { throw new Error('ENOENT') }
  return {
    ...real,
    resolveOwnerChatId: vi.fn((_read?: unknown, configured?: string | null) => real.resolveOwnerChatId(read, configured)),
    resolveAlertOwnerChat: vi.fn((_read?: unknown, configured?: string | null) => real.resolveAlertOwnerChat(read, configured)),
  }
})

vi.mock('../db.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../db.js')>()
  const decided = ({ id }: { id: string }) => ({ ok: false as const, reason: 'already_resolved' as const, approval: real.getApproval(id) })
  return {
    ...real,
    resolveApprovalFromTelegram: vi.fn(decided),
    resolveGenericApprovalFromTelegram: vi.fn(decided),
    isGenericButtonIssued: vi.fn(() => state.generic),
    isOwnerVerified: vi.fn(() => state.verified),
  }
})

import { initDatabase, getDb, createApproval } from '../db.js'
import { tryHandleApprovals } from '../web/routes/approvals.js'
import type { RouteContext } from '../web/routes/types.js'

const OWNER = '1000000001'
const AT = Date.UTC(2026, 11, 23, 15, 45, 0) / 1000

interface Row {
  category: string
  status: 'approved' | 'rejected'
  byButton?: boolean
  consumed?: boolean
  generic?: boolean
  verified?: boolean
  /** Seconds between the decision and the second press. */
  after?: number
}

async function pressDecided(row: Row): Promise<{ status: number; body: any }> {
  state.generic = row.generic ?? false
  state.verified = row.verified ?? false
  const id = randomUUID()
  createApproval({
    id, agent_id: 'marveen', category: row.category, action_description: 'teszt', content_hash: 'ab'.repeat(32),
    timeout_at: AT + 7200,
  })
  getDb().prepare('UPDATE approvals SET status = ?, resolved_at = ?, resolved_by = ?, consumed_at = ? WHERE id = ?')
    .run(row.status, AT, row.byButton === false ? 'dashboard' : `owner:telegram:${OWNER}`, row.consumed ? AT + 1 : null, id)
  vi.setSystemTime((AT + (row.after ?? 60)) * 1000)

  const raw = JSON.stringify({
    status: 'approved', resolved_by: `owner:telegram:${OWNER}`, telegram_message_id: 4242, telegram_chat_id: OWNER,
    telegram_chat_type: 'private', callback_nonce: randomBytes(16).toString('base64url'), callback_protocol: 1,
  })
  const out = { status: 0, body: null as any }
  const res: any = {
    writeHead(status: number) { out.status = status; return res },
    end(chunk?: string) { if (chunk) out.body = JSON.parse(chunk) },
  }
  const req: any = {
    headers: {},
    on(event: string, cb: (chunk?: Buffer) => void) {
      if (event === 'data') cb(Buffer.from(raw))
      if (event === 'end') cb()
    },
  }
  const path = `/api/approvals/${id}/telegram`
  const url = new URL(`http://localhost:3420${path}`)
  expect(await tryHandleApprovals({ req, res, path, method: 'POST', url } as RouteContext)).toBe(true)
  return out
}

/** [name, row, line(time, label, end of the 30 minute window)] */
const cases: [string, Row, (t: string, l: string, until: string) => string][] = [
  ['alreadyResolvedOutcomeText: send window open', { category: 'email_send', status: 'approved' },
    (t, l, u) => `✅ Jóváhagyva: ${t} (${l}). A levél ${u}-ig, egyszer küldhető el.`],
  ['alreadyResolvedOutcomeText: send window closed', { category: 'email_send', status: 'approved', after: 3600 },
    (t, l, u) => `✅ Jóváhagyva: ${t} (${l}). A küldési ablak lejárt (${u}).`],
  ['creditGateAlreadyResolvedText: rejected', { category: 'credit_gate_incident_clear', status: 'rejected', byButton: false },
    (t, l) => `Már eldöntve, nem gombbal: ❌ Elutasítva: ${t} (${l}).`],
  ['creditGateAlreadyResolvedText: approved without the button', { category: 'credit_gate_incident_clear', status: 'approved' },
    (t, l) => `Már eldöntve, nem gombbal: ✅ Jóváhagyva: ${t} (${l}). A kredit-kapu a nem gombos jóváhagyást nem fogadja el.`],
  ['creditGateAlreadyResolvedText: consumed', { category: 'credit_gate_incident_clear', status: 'approved', verified: true, consumed: true },
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A kredit-kapu már feldolgozta.`],
  ['genericAlreadyResolvedText: used', { category: 'skill_patch', status: 'approved', generic: true, consumed: true },
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A jóváhagyást már felhasználták.`],
  ['genericAlreadyResolvedText: delete window over', { category: 'data_delete', status: 'approved', generic: true, after: 3600 },
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A törlési ablak lejárt.`],
]

beforeEach(() => {
  initDatabase(':memory:')
  state.tz = 'Europe/Budapest'
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.stubGlobal('fetch', () => { throw new Error('approval-install-zone-route: fetch is not allowed') })
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('already decided lines in Europe/Budapest (unchanged from the base)', () => {
  it.each(cases)('%s', async (_name, row, line) => {
    const out = await pressDecided(row)
    expect(out.status).toBe(409)
    expect(out.body.outcome_text).toBe(line('2026. 12. 23. 16:45:00', 'Budapest', '2026. 12. 23. 17:15:00'))
  })
})

describe('already decided lines in another install zone', () => {
  it.each(cases)('%s', async (_name, row, line) => {
    state.tz = 'America/New_York'
    const out = await pressDecided(row)
    expect(out.status).toBe(409)
    expect(out.body.outcome_text).toBe(line('2026. 12. 23. 10:45:00', 'New York', '2026. 12. 23. 11:15:00'))
  })
})
