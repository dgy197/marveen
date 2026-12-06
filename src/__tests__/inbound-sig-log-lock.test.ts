// Card ff5c4e91 (E10): the replay lock on inbound_sig_log. A signed row with NO log row is a replay: every writer of a
// signed row creates its log row (delivered 0, allowed 1) in the same transaction as the row and the signature, a
// one-shot boot migration covers the pending rows that predate that, and the server re-queue creates a missing row
// (requeueDeliveredOpenForAgent) or refuses to (requeueAbandonedForAgent, no abandon credit). The row store is the real
// database (a temp file, shared by the dashboard and the coordinator handle); only the session side is faked.
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { randomBytes } from 'node:crypto'

const TMP = mkdtempSync(join(tmpdir(), 'inbound-sig-log-lock-'))
const sent = vi.hoisted(() => ({ calls: [] as Array<{ session: string; text: string }> }))

vi.mock('../logger.js', () => {
  const l: any = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, trace: () => {}, fatal: () => {} }
  l.child = () => l
  return { logger: l }
})
vi.mock('../config.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../config.js')>()),
  MAIN_AGENT_ID: 'orin',
  SUBAGENT_TELEGRAM_WAKE_ENABLED: false,
  STORE_DIR: TMP,
}))
vi.mock('../web/voice-directive.js', () => ({ resolveAgentChannelStateDir: () => '/tmp/none' }))
vi.mock('../web/agent-config.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../web/agent-config.js')>()),
  readAgentRemoteHost: () => null,
  readAgentVoiceConfig: () => ({ responseMode: 'text' }),
  readAgentWorksourceChannel: () => false,
  readAgentPullDelivery: () => false,
  isKnownAgent: () => false,
  readAgentChannelProvider: () => null,
}))
vi.mock('../web/agent-process.js', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  withTmuxBatch: (fn: () => unknown) => fn(),
  clearFeedbackModalAndRecheck: () => false,
  agentSessionName: (name: string) => `agent-${name}`,
  isSessionReadyForPrompt: vi.fn(async () => true),
  clearStaleParkedInput: vi.fn(async () => false),
  sendPromptToSession: vi.fn(async (session: string, text: string) => { sent.calls.push({ session, text }); return 'sent' as const }),
  sessionExistsOnHost: () => true,
  capturePane: () => '',
}))
vi.mock('../web/voice-modality.js', () => ({ setLastInboundModality: vi.fn() }))
vi.mock('../web/main-agent.js', () => ({ MAIN_CHANNELS_SESSION: 'orin-channels' }))
vi.mock('../web/telegram-inbox-wake.js', () => ({ maybeWakeSubAgentsForTelegram: vi.fn() }))
vi.mock('../web/federation/bridge.js', () => ({ sendFederatedMessage: vi.fn(async () => ({ kind: 'delivered' as const, remoteId: 'r1' })) }))

const sig = await import('../inbound-sig.js')
const dbm = await import('../db.js')
const ingest = await import('../channel-coordinator/ingest.js')
const { runMessageRouterTick } = await import('../web/message-router.js')
const { REFUSED_REASON, _resetRefusalStateForTest } = await import('../web/delivery-refusal.js')
const { insertSignedTestRow } = await import('./helpers/inbound-sig.js')
import type { AgentMessage } from '../db.js'

const DB = join(TMP, 'test.db')
const KEY = randomBytes(32)
const db = () => dbm.getDb()
const row = (id: number) => dbm.getAgentMessage(id) as AgentMessage
type LogRow = { delivered: number; allowed: number }
const logRow = (id: number) => db().prepare('SELECT delivered, allowed FROM inbound_sig_log WHERE msg_id = ?').get(id) as LogRow | undefined
const dropLog = (id: number) => { db().prepare('DELETE FROM inbound_sig_log WHERE msg_id = ?').run(id) }
const backToPending = (id: number) => { db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(id) }
const rawInsert = (from: string, to: string, content: string, status = 'pending') =>
  Number(db().prepare('INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(from, to, content, status, Math.floor(Date.now() / 1000)).lastInsertRowid)
const textTo = (agent: string) => sent.calls.filter((c) => c.session === `agent-${agent}`).map((c) => c.text).join('\n')
const clearFlag = () => { db().prepare('DELETE FROM inbound_sig_log WHERE msg_id = ?').run(dbm.SIGNED_PENDING_LOG_BACKFILL_MARKER_ID) }

async function tickUntilNotPending(id: number): Promise<void> {
  for (let i = 0; i < 3 && row(id).status === 'pending'; i++) await runMessageRouterTick()
}

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  dbm.initDatabase(DB)
  ingest.initIngestDb(DB)
})
afterAll(() => {
  sig._setInboundSigKeyForTest(undefined)
  rmSync(TMP, { recursive: true, force: true })
})
beforeEach(() => {
  sig._setInboundSigKeyForTest(KEY)
  db().prepare('DELETE FROM agent_messages').run()
  db().prepare('DELETE FROM inbound_sig_log').run()
  _resetRefusalStateForTest()
  sent.calls.length = 0
})

describe('createAgentMessage creates the log row with the signature', () => {
  it('a new row has (delivered 0, allowed 1); its first delivery makes it (1, 1) and it is not a replay before that', () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'hello')
    expect(logRow(m.id)).toEqual({ delivered: 0, allowed: 1 })
    expect(dbm.signedRowReplayed(m.id)).toBe(false)
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: true, version: 'v2' })
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    expect(logRow(m.id)).toEqual({ delivered: 1, allowed: 1 })
  })

  it('a log row that cannot be stored rolls the whole row back (same rule as the signature)', () => {
    db().exec("CREATE TRIGGER ff5c_no_log BEFORE INSERT ON inbound_sig_log BEGIN SELECT RAISE(ABORT, 'no log'); END")
    try {
      const before = (db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n
      expect(() => dbm.createAgentMessage('carol', 'dex', 'not written')).toThrow(/no log/)
      expect((db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n).toBe(before)
    } finally {
      db().exec('DROP TRIGGER ff5c_no_log')
    }
  })

  it('a pending signed row whose log row was deleted is a replay: verdict replay, and the router fails it with the replay reason', async () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'DELETED-LOG-TEXT')
    dropLog(m.id)
    expect(dbm.signedRowReplayed(m.id)).toBe(true)
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
    await runMessageRouterTick()
    expect(row(m.id).status).toBe('failed')
    expect(row(m.id).result).toBe(REFUSED_REASON.replay)
    expect(textTo('dex')).not.toContain('DELETED-LOG-TEXT')
  })

  it('old behaviour kept: a delivered row put back to pending by a raw UPDATE is a replay', async () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'ONCE-ONLY')
    await tickUntilNotPending(m.id)
    expect(row(m.id).status).toBe('delivered')
    expect(textTo('dex')).toContain('ONCE-ONLY')
    backToPending(m.id)
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
    await runMessageRouterTick()
    expect(row(m.id).status).toBe('failed')
    expect(row(m.id).result).toBe(REFUSED_REASON.replay)
  })
})

describe('server re-queue', () => {
  it('requeueDeliveredOpenForAgent: a delivered row goes out exactly once more, then a raw UPDATE is a replay again', async () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'REDELIVER-ME')
    await tickUntilNotPending(m.id)
    expect(dbm.requeueDeliveredOpenForAgent('dex')).toEqual([m.id])
    expect(logRow(m.id)).toEqual({ delivered: 1, allowed: 2 })
    await tickUntilNotPending(m.id)
    expect(row(m.id).status).toBe('delivered')
    expect(sent.calls.filter((c) => c.text.includes('REDELIVER-ME'))).toHaveLength(2)
    expect(dbm.requeueDeliveredOpenForAgent('dex')).toEqual([]) // once per row
    backToPending(m.id)
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
  })

  it('requeueDeliveredOpenForAgent with the log row deleted first: the upsert creates (0, 1), the row is delivered once more', async () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'REDELIVER-NO-LOG')
    await tickUntilNotPending(m.id)
    dropLog(m.id)
    expect(dbm.requeueDeliveredOpenForAgent('dex')).toEqual([m.id])
    expect(logRow(m.id)).toEqual({ delivered: 0, allowed: 1 })
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: true, version: 'v2' })
    await tickUntilNotPending(m.id)
    expect(row(m.id).status).toBe('delivered')
    expect(sent.calls.filter((c) => c.text.includes('REDELIVER-NO-LOG'))).toHaveLength(2)
    expect(logRow(m.id)).toEqual({ delivered: 1, allowed: 1 })
    backToPending(m.id)
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
  })

  it('requeueAbandonedForAgent with the log row deleted: no abandon credit, no grant, the revived row is a replay', async () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'ABANDONED-NO-LOG')
    expect(dbm.markPendingMessageFailed(m.id, dbm.ABANDONED_SESSION_ABSENT)).toBe(true)
    dropLog(m.id)
    expect(dbm.requeueAbandonedForAgent('dex')).toEqual([m.id])
    expect(row(m.id).status).toBe('pending')
    expect(logRow(m.id)).toBeUndefined() // the abandoned path never creates a log row
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
    await runMessageRouterTick()
    expect(row(m.id).status).toBe('failed')
    expect(row(m.id).result).toBe(REFUSED_REASON.replay)
    expect(textTo('dex')).not.toContain('ABANDONED-NO-LOG')
  })

  it('control: requeueAbandonedForAgent with its log row and credit still grants one redelivery', () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'ABANDONED-WITH-LOG')
    expect(dbm.markPendingMessageFailed(m.id, dbm.ABANDONED_SESSION_ABSENT)).toBe(true)
    expect(dbm.requeueAbandonedForAgent('dex')).toEqual([m.id])
    expect(logRow(m.id)).toEqual({ delivered: 1, allowed: 2 })
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: true, version: 'v2' })
  })
})

describe('the coordinator (a separate process writing the same database)', () => {
  it('createHandoffMessage creates the log row (0, 1) and the row delivers', () => {
    const id = ingest.createHandoffMessage('<channel source="telegram">hi</channel>')
    expect(logRow(id)).toEqual({ delivered: 0, allowed: 1 })
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v2' })
  })

  it('a log row that cannot be stored rolls the handoff row back', () => {
    db().exec("CREATE TRIGGER ff5c_no_log2 BEFORE INSERT ON inbound_sig_log BEGIN SELECT RAISE(ABORT, 'no log'); END")
    try {
      const before = (db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n
      expect(() => ingest.createHandoffMessage('not written')).toThrow(/no log/)
      expect((db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n).toBe(before)
    } finally {
      db().exec('DROP TRIGGER ff5c_no_log2')
    }
  })

  it('initIngestDb creates inbound_sig_log (with abandon_credit) when the coordinator wins the boot race', () => {
    ingest.closeIngestDb() // initIngestDb returns the open handle when there is one
    try {
      const handle = ingest.initIngestDb(':memory:')
      const cols = (handle.prepare("SELECT name FROM pragma_table_info('inbound_sig_log')").all() as Array<{ name: string }>).map((c) => c.name)
      expect(cols).toEqual(expect.arrayContaining(['msg_id', 'delivered', 'allowed', 'abandon_credit']))
      const id = ingest.createHandoffMessage('fresh store')
      expect(handle.prepare('SELECT delivered, allowed FROM inbound_sig_log WHERE msg_id = ?').get(id)).toEqual({ delivered: 0, allowed: 1 })
    } finally {
      ingest.closeIngestDb()
      ingest.initIngestDb(DB)
    }
  })
})

describe('one-shot boot migration (backfillSignedPendingLogRows)', () => {
  it('a pending signed row without a log row gets (0, 1); delivered, failed and unsigned rows get none', () => {
    const pending = insertSignedTestRow({ from: 'carol', to: 'dex', content: 'pending signed' })
    const delivered = insertSignedTestRow({ from: 'carol', to: 'dex', content: 'delivered signed', status: 'delivered' })
    const failed = insertSignedTestRow({ from: 'carol', to: 'dex', content: 'failed signed', status: 'failed' })
    const unsigned = rawInsert('carol', 'dex', 'unsigned pending')
    for (const id of [pending, delivered, failed]) dropLog(id)
    clearFlag()
    expect(dbm.backfillSignedPendingLogRows()).toBe(1)
    expect(logRow(pending)).toEqual({ delivered: 0, allowed: 1 })
    expect(logRow(delivered)).toBeUndefined()
    expect(logRow(failed)).toBeUndefined()
    expect(logRow(unsigned)).toBeUndefined()
    expect(dbm.deliveryVerdict(row(pending))).toEqual({ ok: true, version: 'v2' })
    expect(dbm.deliveryVerdict(row(unsigned))).toEqual({ ok: false, reason: 'unsigned' })
  })

  it('the second run is a no-op: a log row deleted afterwards is not re-granted (the flag is the lock)', () => {
    const pending = insertSignedTestRow({ from: 'carol', to: 'dex', content: 'pending signed' })
    dropLog(pending)
    clearFlag()
    expect(dbm.backfillSignedPendingLogRows()).toBe(1)
    dropLog(pending)
    expect(dbm.backfillSignedPendingLogRows()).toBeNull()
    expect(logRow(pending)).toBeUndefined()
    expect(dbm.deliveryVerdict(row(pending))).toEqual({ ok: false, reason: 'replay' })
  })

  it('the flag is set even when there was nothing to insert, and a row with a log row keeps its counts', () => {
    const m = dbm.createAgentMessage('carol', 'dex', 'has its log row')
    clearFlag()
    expect(dbm.backfillSignedPendingLogRows()).toBe(0)
    expect(dbm.backfillSignedPendingLogRows()).toBeNull()
    expect(logRow(m.id)).toEqual({ delivered: 0, allowed: 1 })
  })

  it('BE B1: after the migration ran, a signed pending row without a log row is counted (read only) and stays a replay', () => {
    dbm.backfillSignedPendingLogRows() // make sure the marker is there (the migration has run)
    const m = dbm.createAgentMessage('carol', 'dex', 'written by an older build')
    dropLog(m.id)
    expect(dbm.signedPendingWithoutLogCount()).toBe(1)
    expect(dbm.backfillSignedPendingLogRows()).toBeNull()
    expect(logRow(m.id)).toBeUndefined()
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
    expect(dbm.signedPendingWithoutLogCount()).toBe(1)
  })

  it('initDatabase runs it once: the flag exists after a boot', () => {
    dbm.initDatabase(DB)
    expect(db().prepare('SELECT delivered, allowed FROM inbound_sig_log WHERE msg_id = ?').get(dbm.SIGNED_PENDING_LOG_BACKFILL_MARKER_ID)).toEqual({ delivered: 0, allowed: 0 })
  })
})

describe('unsigned rows keep their old verdict (unsigned, never replay)', () => {
  it('deliveryVerdict says unsigned for a raw row, with or without a log row', () => {
    const a = rawInsert('carol', 'dex', 'forged')
    expect(dbm.deliveryVerdict(row(a))).toEqual({ ok: false, reason: 'unsigned' })
    db().prepare('INSERT INTO inbound_sig_log (msg_id, delivered, allowed) VALUES (?, 1, 1)').run(a)
    expect(dbm.deliveryVerdict(row(a))).toEqual({ ok: false, reason: 'unsigned' })
  })

  it('the router fails an unsigned row with the unsigned reason, not the replay one', async () => {
    const id = rawInsert('carol', 'dex', 'FORGED-UNSIGNED')
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(row(id).result).toBe(REFUSED_REASON.unsigned)
    expect(textTo('dex')).not.toContain('FORGED-UNSIGNED')
  })
})
