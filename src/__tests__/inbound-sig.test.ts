// HMACINBOUND1125: the server's signature on agent_messages rows, the lock behind CHANINBOUNDFORGE1125's gate rule.
// The owner's voice (channel-inbound) and the STOP / urgent / priority / unblock flags count only on a row the server
// wrote and signed, and only once per delivery the server granted. Real SQLite file, real key file, temp store.
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, unlinkSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

const TMP = mkdtempSync(join(tmpdir(), 'inbound-sig-'))
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<object>()), STORE_DIR: TMP }))

const warned: string[] = []
vi.mock('../logger.js', () => {
  const rec = (...a: unknown[]) => { const m = a.find((x) => typeof x === 'string'); if (typeof m === 'string') warned.push(m) }
  const l: any = { info: () => {}, warn: rec, error: rec, debug: () => {}, trace: () => {}, fatal: rec }
  l.child = () => l
  return { logger: l }
})

const sig = await import('../inbound-sig.js')
const dbm = await import('../db.js')
const wrap = await import('../web/agent-message-wrap.js')
const ingest = await import('../channel-coordinator/ingest.js')
const { tryHandleMessages } = await import('../web/routes/messages.js')
const { isStopMessage } = await import('../web/message-router-window.js')
const { MAIN_AGENT_ID } = await import('../config.js')
import type { RouteContext } from '../web/routes/types.js'
import type { AgentMessage } from '../db.js'

const DB = join(TMP, 'test.db')
const COORD = ingest.COORDINATOR_AGENT_ID
const db = () => dbm.getDb()
const row = (id: number) => db().prepare('SELECT * FROM agent_messages WHERE id = ?').get(id) as AgentMessage
const rawInsert = (from: string, to: string, content: string, extra = '', vals: unknown[] = []) =>
  Number(db().prepare(`INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at${extra ? ', ' + extra : ''}) VALUES (?, ?, ?, 'pending', ?${vals.map(() => ', ?').join('')})`)
    .run(from, to, content, Math.floor(Date.now() / 1000), ...vals).lastInsertRowid)
const category = (id: number) => wrap.classifyAgentMessage(row(id))?.category

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  // This file tests the real key file in its own temp store: switch the worker-wide test-key seam off (card aa93af76).
  sig._setInboundSigKeyForTest(undefined)
  expect(sig.ensureInboundSigKey(TMP)).not.toBeNull()
  dbm.initDatabase(DB)
  ingest.initIngestDb(DB)
})
afterAll(() => { rmSync(TMP, { recursive: true, force: true }) })
beforeEach(() => {
  db().prepare('DELETE FROM agent_messages').run()
  db().prepare('DELETE FROM inbound_sig_log').run()
  warned.length = 0
})

describe('the key', () => {
  it('is 32 bytes, mode 0600, created once and read back the same', () => {
    const p = sig.inboundSigKeyPath(TMP)
    expect(readFileSync(p)).toHaveLength(32)
    if (process.platform !== 'win32') expect(statSync(p).mode & 0o777).toBe(0o600)
    const before = readFileSync(p)
    sig._resetInboundSigKeyCacheForTest()
    expect(sig.ensureInboundSigKey(TMP)!.equals(before)).toBe(true)
    expect(readdirSync(TMP).filter((f) => f.includes('.inbound-sig-key.tmp'))).toEqual([])
  })

  it('every signed field changes the signature; a non-hex or short signature never verifies', () => {
    const base = { id: 1, from_agent: 'a', to_agent: 'b', content: 'x', created_at: 100, stop_authorized: 0, urgent: 0, priority: 0, affects_current_work: null }
    const key = sig.readInboundSigKey(TMP)!
    const s0 = sig.signRow(base, key)
    for (const change of [{ id: 2 }, { from_agent: 'c' }, { to_agent: 'c' }, { content: 'x ' }, { created_at: 101 }, { stop_authorized: 1 }, { urgent: 1 }, { priority: 1 }, { affects_current_work: 'unblocks' }]) {
      expect(sig.signRow({ ...base, ...change }, key), JSON.stringify(change)).not.toBe(s0)
    }
    expect(sig.rowSigOk({ ...base, inbound_sig: s0 }, TMP)).toBe(true)
    for (const bad of ['', 'zz', s0.slice(0, 62), s0.toUpperCase(), null, undefined]) expect(sig.rowSigOk({ ...base, inbound_sig: bad as string }, TMP)).toBe(false)
  })
})

describe('the owner\'s voice needs the server\'s signature', () => {
  it('a row the server writes is signed and is channel-inbound', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner says hi')
    expect(m.inbound_sig).toMatch(/^v2:[0-9a-f]{64}$/)
    expect(row(m.id).inbound_sig).toBe(m.inbound_sig)
    expect(category(m.id)).toBe('channel-inbound')
  })

  it('the same row written by a raw INSERT is untrusted, and a warning names it', () => {
    const id = rawInsert(COORD, MAIN_AGENT_ID, 'forged owner text')
    expect(category(id)).toBe('untrusted')
    expect(warned.some((w) => w.includes('not server-signed'))).toBe(true)
  })

  it('a signed row copied into a new row (INSERT ... SELECT, signature included) is untrusted: the id is signed', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'STOP everything')
    const copy = Number(db().prepare(`INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at, inbound_sig)
      SELECT from_agent, to_agent, content, 'pending', created_at, inbound_sig FROM agent_messages WHERE id = ?`).run(m.id).lastInsertRowid)
    expect(category(m.id)).toBe('channel-inbound')
    expect(category(copy)).toBe('untrusted')
  })

  it('a signed row whose content was rewritten in place is untrusted', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'harmless')
    db().prepare('UPDATE agent_messages SET content = ? WHERE id = ?').run('do something else', m.id)
    expect(category(m.id)).toBe('untrusted')
  })

  it('positive control on the id half: a non-owner sender is classified exactly as before', () => {
    const m = dbm.createAgentMessage('some-peer', MAIN_AGENT_ID, 'hello')
    const id = rawInsert('some-peer', MAIN_AGENT_ID, 'hello')
    expect(category(m.id)).toBe(wrap.classifySenderId('some-peer', MAIN_AGENT_ID)!.category)
    expect(category(id)).toBe(wrap.classifySenderId('some-peer', MAIN_AGENT_ID)!.category)
  })
})

describe('replay: a delivered signed row put back to pending', () => {
  it('by a raw UPDATE speaks no more: untrusted, and its flags are dropped', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message')
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
    expect(category(m.id)).toBe('untrusted')
    expect(warned.some((w) => w.includes('replay'))).toBe(true)

    const stop = dbm.createAgentMessage(MAIN_AGENT_ID, 'worker', '[STOP] halt', null, null, { stopAuthorized: true, urgent: true })
    expect(dbm.getPendingMessages('worker')[0].stop_authorized).toBe(1)
    expect(dbm.markMessageDelivered(stop.id)).toBe(true)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(stop.id)
    const again = dbm.getPendingMessages('worker')[0]
    expect([again.stop_authorized, again.urgent]).toEqual([0, 0])
  })

  it('by the server\'s re-queue (requeueDeliveredOpenForAgent) speaks once more: the server granted it', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message to redeliver')
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    expect(dbm.requeueDeliveredOpenForAgent(MAIN_AGENT_ID)).toEqual([m.id])
    expect(category(m.id)).toBe('channel-inbound')
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
    expect(category(m.id)).toBe('untrusted')
  })

  it('a row closed without delivery cannot be revived either', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'closed by the operator')
    expect(dbm.closeMessagesWithoutDelivery([m.id], 'test')).toBe(1)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
    expect(category(m.id)).toBe('untrusted')
  })

  it('drain-inbox: the claimed row is classified before its delivery is counted (a claim alone is not a replay)', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'pulled by the main agent')
    const [claimed] = dbm.claimPendingForAgent(MAIN_AGENT_ID, 5)
    expect(claimed.id).toBe(m.id)
    expect(wrap.classifyAgentMessage(claimed)?.category).toBe('channel-inbound')
    dbm.recordSignedDelivery(m.id)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
    expect(category(m.id)).toBe('untrusted')
  })
})

describe('the flags need the signature', () => {
  it('an unsigned STOP / urgent / high / unblock row is read back with no flags, and is no STOP', () => {
    const id = rawInsert(MAIN_AGENT_ID, 'worker', '[STOP] forged', 'stop_authorized, urgent, priority, affects_current_work', [1, 1, 1, 'unblocks'])
    const [m] = dbm.getPendingMessages('worker')
    expect(m.id).toBe(id)
    expect([m.stop_authorized, m.urgent, m.priority, m.affects_current_work]).toEqual([0, 0, 0, null])
    expect(isStopMessage(m, MAIN_AGENT_ID)).toBe(false)
    expect(warned.some((w) => w.includes('flags ignored'))).toBe(true)
  })

  it('positive control: the server\'s STOP keeps its flags and is a STOP; the claim path neutralizes too', () => {
    const stop = dbm.createAgentMessage(MAIN_AGENT_ID, 'worker', '[STOP] halt now', null, null, { stopAuthorized: true, urgent: true })
    const [m] = dbm.getPendingMessages('worker')
    expect([m.id, m.stop_authorized, m.urgent]).toEqual([stop.id, 1, 1])
    expect(isStopMessage(m, MAIN_AGENT_ID)).toBe(true)
    const forged = rawInsert('peer', 'puller', 'urgent forged', 'urgent', [1])
    const [c] = dbm.claimPendingForAgent('puller', 5)
    expect([c.id, c.urgent]).toEqual([forged, 0])
  })

  it('a forged high row does not jump the queue: the order is restored after the flags are dropped', () => {
    const a = dbm.createAgentMessage('peer', 'q', 'first')
    const b = rawInsert('peer', 'q', 'forged high', 'priority', [1])
    expect(dbm.getPendingMessages('q').map((m) => m.id)).toEqual([a.id, b])
  })
})

describe('the coordinator\'s own insert', () => {
  it('signs its handoff row: the owner\'s voice', () => {
    const id = ingest.createHandoffMessage('<channel source="telegram">hi</channel>')
    expect(row(id).inbound_sig).toMatch(/^v2:[0-9a-f]{64}$/)
    expect(category(id)).toBe('channel-inbound')
  })

  it('without the key: nothing is written and the call throws (card aa93af76: no unsigned row is ever created)', () => {
    const p = sig.inboundSigKeyPath(TMP)
    const saved = readFileSync(p)
    unlinkSync(p)
    sig._resetInboundSigKeyCacheForTest()
    try {
      const before = (db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n
      expect(() => ingest.createHandoffMessage('<channel source="telegram">while the key is missing</channel>')).toThrow(/key is missing/)
      expect((db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n).toBe(before)
      expect(existsSync(p)).toBe(false)
    } finally {
      if (!existsSync(p)) require('node:fs').writeFileSync(p, saved, { mode: 0o600 })
      sig._resetInboundSigKeyCacheForTest()
    }
  })
})

async function getOne(id: number): Promise<any> {
  const req = new EventEmitter() as unknown as RouteContext['req']
  ;(req as unknown as { headers: Record<string, string> }).headers = {}
  const state = { body: '' }
  const res = { writeHead() { return res }, end(d?: unknown) { state.body = String(d ?? '') }, setHeader() {} } as unknown as RouteContext['res']
  const path = `/api/messages/${id}`
  expect(await tryHandleMessages({ req, res, path, method: 'GET', url: new URL(`http://localhost${path}`), fedPeer: null } as RouteContext)).toBe(true)
  return JSON.parse(state.body)
}

describe('GET /api/messages/<id> says sig_ok (the directive-verify recipe reads it)', () => {
  it('a system row the server wrote: sig_ok true; the same written raw: sig_ok false', async () => {
    const real = dbm.createAgentMessage('system', 'worker', 'context-guard: hand off')
    const fake = rawInsert('system', 'worker', 'context-guard: hand off')
    expect((await getOne(real.id)).sig_ok).toBe(true)
    expect((await getOne(fake)).sig_ok).toBe(false)
  })
  it('#3117 review 2: a delivered directive put back to pending and delivered again verifies no more (replayed)', async () => {
    const d = dbm.createAgentMessage('system', 'worker', '[SYSTEM-DIREKTIVA] hand off and stop')
    expect(dbm.markMessageDelivered(d.id)).toBe(true)
    const once = await getOne(d.id)
    expect([once.sig_ok, once.replayed]).toEqual([true, false])
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(d.id)
    expect(dbm.markMessageDelivered(d.id)).toBe(true)
    const twice = await getOne(d.id)
    expect([twice.sig_ok, twice.replayed]).toEqual([false, true])
  })
})

// F2 (card 31fbe508, U6 b): every path that closes a PENDING signed row without delivering it counts it in the delivery
// log in the same transaction, so a raw UPDATE back to pending finds it spent, exactly as after closeMessagesWithoutDelivery.
describe('a pending signed row closed without delivery is spent (F2)', () => {
  const FED = 'peer/agent'
  const closers: Array<{ name: string; to: string; close: (id: number) => unknown }> = [
    { name: 'closeOpenMessage done', to: MAIN_AGENT_ID, close: (id) => dbm.closeOpenMessage(id, 'done', 'r') },
    { name: 'closeOpenMessage failed', to: MAIN_AGENT_ID, close: (id) => dbm.closeOpenMessage(id, 'failed', 'r') },
    { name: 'closeMessageAsRecipient', to: MAIN_AGENT_ID, close: (id) => dbm.closeMessageAsRecipient(id, MAIN_AGENT_ID, 'done', 'r') },
    { name: 'markMessageDone', to: MAIN_AGENT_ID, close: (id) => dbm.markMessageDone(id, 'r') },
    { name: 'markMessageFailed', to: MAIN_AGENT_ID, close: (id) => dbm.markMessageFailed(id, 'e') },
    { name: 'markPendingMessageFailed', to: MAIN_AGENT_ID, close: (id) => dbm.markPendingMessageFailed(id, 'e') },
    { name: 'markPendingFederatedFailed', to: FED, close: (id) => dbm.markPendingFederatedFailed(id, 'e') },
    { name: 'failPendingFederatedMessages (every peer)', to: FED, close: () => dbm.failPendingFederatedMessages(undefined, 'off') },
    { name: 'failPendingFederatedMessages (one peer)', to: FED, close: () => dbm.failPendingFederatedMessages('PEER', 'removed') },
    { name: 'closeOutboundByFederatedReceipt', to: FED, close: (id) => dbm.closeOutboundByFederatedReceipt(id, 'peer', 'done', 9001) },
  ]

  for (const c of closers) {
    it(`${c.name}: a raw UPDATE back to pending finds the row spent (replayed, sig_ok false)`, async () => {
      const m = dbm.createAgentMessage(COORD, c.to, 'owner message closed unseen')
      expect(dbm.signedRowReplayed(m.id)).toBe(false)
      expect(row(m.id).status).toBe('pending')
      c.close(m.id)
      expect(['done', 'failed']).toContain(row(m.id).status)
      expect(dbm.signedRowReplayed(m.id)).toBe(true)
      db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
      expect(dbm.signedRowReplayed(m.id)).toBe(true)
      if (c.to === MAIN_AGENT_ID) expect(category(m.id)).toBe('untrusted')
      expect(dbm.markMessageDelivered(m.id)).toBe(true)
      const served = await getOne(m.id)
      expect([served.sig_ok, served.replayed]).toEqual([false, true])
    })
  }

  it('control: a row that was DELIVERED and is closed afterwards is counted once, not twice (still verifies)', async () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'delivered, then answered')
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    expect(dbm.closeOpenMessage(m.id, 'done', 'r')).toBe(true)
    const log = db().prepare('SELECT delivered, allowed FROM inbound_sig_log WHERE msg_id = ?').get(m.id)
    expect(log).toEqual({ delivered: 1, allowed: 1 })
    const served = await getOne(m.id)
    expect([served.sig_ok, served.replayed]).toEqual([true, false])
  })

  it('control: a close that changed nothing (already closed, wrong recipient) counts nothing', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'wrong recipient')
    expect(dbm.closeMessageAsRecipient(m.id, 'someone-else', 'done', 'r')).toBe(false)
    expect(dbm.signedRowReplayed(m.id)).toBe(false)
    expect(dbm.closeOpenMessage(m.id, 'done', 'r')).toBe(true)
    expect(dbm.closeOpenMessage(m.id, 'failed', 'again')).toBe(false)
    expect(db().prepare('SELECT delivered, allowed FROM inbound_sig_log WHERE msg_id = ?').get(m.id)).toEqual({ delivered: 1, allowed: 1 })
  })

  it('control: an abandoned row the server re-queues speaks once more (granted), and no more after a raw UPDATE', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message, target absent')
    expect(dbm.markPendingMessageFailed(m.id, dbm.ABANDONED_SESSION_ABSENT)).toBe(true)
    expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([m.id])
    expect(dbm.signedRowReplayed(m.id)).toBe(false)
    expect(category(m.id)).toBe('channel-inbound')
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
    expect(category(m.id)).toBe('untrusted')
  })

  // GO6 node 2 (card 31fbe508): the revive grants a signed redelivery only on the credit the server's abandon close left,
  // never on the agent_messages column shape (a raw UPDATE can fake that shape).
  const credit = (id: number) => (db().prepare('SELECT abandon_credit FROM inbound_sig_log WHERE msg_id = ?').get(id) as { abandon_credit: number }).abandon_credit
  const allowed = (id: number) => (db().prepare('SELECT allowed FROM inbound_sig_log WHERE msg_id = ?').get(id) as { allowed: number }).allowed
  const forgeAbandonedShape = (id: number) => db().prepare(
    "UPDATE agent_messages SET status = 'failed', result = ?, delivered_at = NULL, requeued_at = NULL, requeue_skipped_at = NULL WHERE id = ?"
  ).run(dbm.ABANDONED_SESSION_ABSENT, id)

  it('abandon credit: the server abandon close sets it (1), the revive consumes it (0) and grants one redelivery', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message, target absent')
    expect(dbm.markPendingMessageFailed(m.id, dbm.ABANDONED_SESSION_ABSENT)).toBe(true)
    expect([credit(m.id), allowed(m.id)]).toEqual([1, 1])
    expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([m.id])
    expect([credit(m.id), allowed(m.id)]).toEqual([0, 2])
    expect(dbm.signedRowReplayed(m.id)).toBe(false)
  })

  it('abandon credit: a spent (delivered) signed row forged into the abandoned shape is revived but gets no grant (replay)', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message, delivered')
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    forgeAbandonedShape(m.id)
    expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([m.id])
    expect([credit(m.id), allowed(m.id)]).toEqual([0, 1])
    expect(dbm.signedRowReplayed(m.id)).toBe(true)
  })

  it('abandon credit: a signed row closed for another reason, then forged into the abandoned result, gets no grant (replay)', () => {
    for (const close of [(id: number) => dbm.markPendingMessageFailed(id, 'x'), (id: number) => dbm.markMessageFailed(id, 'x')]) {
      const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message, closed otherwise')
      expect(close(m.id)).toBe(true)
      expect(credit(m.id)).toBe(0)
      db().prepare('UPDATE agent_messages SET result = ? WHERE id = ?').run(dbm.ABANDONED_SESSION_ABSENT, m.id)
      expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([m.id])
      expect([credit(m.id), allowed(m.id)]).toEqual([0, 1])
      expect(dbm.signedRowReplayed(m.id)).toBe(true)
    }
  })

  it('abandon credit: one credit is one grant (a second forged abandoned shape after a legit revive gets nothing)', () => {
    const m = dbm.createAgentMessage(COORD, MAIN_AGENT_ID, 'owner message, target absent')
    expect(dbm.markPendingMessageFailed(m.id, dbm.ABANDONED_SESSION_ABSENT)).toBe(true)
    expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([m.id])
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    forgeAbandonedShape(m.id)
    expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([m.id])
    expect([credit(m.id), allowed(m.id)]).toEqual([0, 2])
    expect(dbm.signedRowReplayed(m.id)).toBe(true)
  })

  it('abandon credit: an unsigned row abandoned is NOT revived (aa93af76: requeue only takes signed rows), no log row', () => {
    const id = rawInsert('alice', MAIN_AGENT_ID, 'unsigned, target absent')
    expect(dbm.markPendingMessageFailed(id, dbm.ABANDONED_SESSION_ABSENT)).toBe(true)
    expect(dbm.requeueAbandonedForAgent(MAIN_AGENT_ID)).toEqual([])
    expect(db().prepare('SELECT 1 FROM inbound_sig_log WHERE msg_id = ?').get(id)).toBeUndefined()
  })
})

describe('guards on the source', () => {
  const read = (p: string) => readFileSync(join(__dirname, '..', p), 'utf8')
  const files = ['web/message-router.ts', 'web/resume-queue-drain.ts', 'web/routes/agents.ts']
  it('every delivering caller classifies the ROW (classifyAgentMessage(<row>)), none calls the id-only half', () => {
    let calls = 0
    for (const f of files) {
      const s = read(f)
      for (const m of s.matchAll(/classifyAgentMessage\(([^)]*)\)/g)) { calls++; expect(m[1], f).toMatch(/^\w+$/) }
      expect(s, f).not.toMatch(/classifySenderId\(/)
    }
    expect(calls).toBe(5)
  })
  it('drain-inbox reserves before it classifies the row, never counts the delivery in the route, and the ack branch acknowledges', () => {
    const s = read('web/routes/agents.ts')
    const block = s.slice(s.indexOf('const drainMatch'), s.indexOf('json(res, { protocol: 2, count: blocks.length'))
    expect(block.length).toBeGreaterThan(0)
    expect(block.indexOf('reserveInboxForAgent(')).toBeGreaterThan(-1)
    expect(block.indexOf('reserveInboxForAgent(')).toBeLessThan(block.indexOf('classifyAgentMessage(msg)'))
    expect(block).not.toContain('recordSignedDelivery(msg.id)')
    expect(block).toContain('acknowledgeInboxForAgent(')
  })
  it('the key stays out of every export: the backup skips it, no export module names it', () => {
    const backup = readFileSync(join(__dirname, '..', '..', 'scripts', 'backup.sh'), 'utf8')
    expect(backup).toMatch(/STORE_SKIP="[^"]* \.inbound-sig-key /)
    for (const f of ['web/fleet-transfer.ts', 'web/routes/support-access.ts', 'web/agent-package/install.ts', 'web/routes/fleet.ts']) {
      expect(read(f), f).not.toContain('inbound-sig-key')
    }
  })
  it('#3117 review 1: no sub-agent Bash segment may name the key (read or write); every agent is kept from writing it', async () => {
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    for (const cmd of ['cat store/.inbound-sig-key', 'xxd -p /x/store/.inbound-sig-key', 'cp /tmp/k store/.inbound-sig-key', 'cat store/.inbound-sig*', "printf x > store/.inbound_sig_key"]) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
    }
    for (const cmd of ['grep -rn rowSigOk src/inbound-sig.ts', 'npx vitest run src/__tests__/inbound-sig.test.ts', 'cat store/claudeclaw.db-wal']) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(true)
    }
    // #3117 delta (Samu): quoting, escapes and globs that still name the key; ordinary globs stay free
    for (const cmd of [`cat store/.inbound''-sig-key`, 'cat store/.inbound"-sig"-key', 'cat store/.inbound\\-sig-key',
      'cat store/.inb*key', "find store -name '.inbound*'", "find . -iname '*SIG-KEY'", 'cat store/.in?ound-sig-key', 'cat store/.[i]nbound-sig-key']) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
      expect(sp.gateDecision('Bash', { command: cmd }, { projectRoot: TMP, subAgent: true, cwd: TMP })?.deny, cmd).toBe(true)
    }
    for (const cmd of ['ls src/*', 'cat *', 'ls store/.dashboard*', 'cat store/.*token']) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(true)
    }
    // DOCUMENTED PASSES (a text brake, not an OS boundary; the stated limit in self-pace-gate.mjs): a name assembled at
    // run time, a string built inside an interpreter, a reader that is never told the name
    // a variable the same command set to a literal is resolved (Dani, #3117 delta)
    for (const cmd of ['F=.inbound-sig; cat store/$F-key', 'f=.inbound; cat store/${f}-sig-key']) {
      expect(sp.gateDecision('Bash', { command: cmd }, { projectRoot: TMP, subAgent: true, cwd: TMP })?.deny, cmd).toBe(true)
    }
    for (const cmd of ['cat store/${KEYNAME}', `python3 -c "print(open('store/.inbound'+'-sig'+'-key','rb').read())"`,
      'grep -r . store/', 'ls store | xargs cat', 'cp -r store/ x', 'grep -ra . store/', 'zip -r x.zip store/']) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(true)
    }
    // wired into the gate's decision, not only the helper
    const v = sp.gateDecision('Bash', { command: `cat ${join(TMP, '.inbound-sig-key')}` }, { projectRoot: TMP, subAgent: true, cwd: TMP })
    expect([v?.deny, v?.reason]).toEqual([true, 'inbound-sig-key'])
    const db = await import('../../scripts/hooks/db-write-gate.mjs' as string)
    expect(db.PROTECTED_INSTALL_PATHS.map((e: { rel?: string }) => e.rel)).toContain('store/.inbound-sig-key')
  })
  it('card 31fbe508 GO8: the upstream reading (Gyuri A); ours adds only denials (grep/rg file-pattern option values)', async () => {
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    const opts = { projectRoot: TMP, subAgent: true, cwd: TMP }
    // globs onto the key, the GO7 review's probes (an awk/sed program that runs a shell, a find -path through a firmlink,
    // a symlinked or differently cased directory) and $( / backtick / $' spellings: denied, as upstream denies them
    for (const cmd of ['cat store/.*', 'ls -a .*', "find . -path '*/store/*'", "find . -path '*'", "find . -wholename '*/*'",
      "find store -iname '.INB*'", "cat 'x .*", "rg -uu -g '.inb*' . store", "grep -r --include '.inb*' . store/", "rg -ug '.inb*' . store",
      "grep -r --incl '.inb*' . store/", "find store ! -name '.inb*' -o -exec cat {} +", "find store ! ! -name '.inb*' -exec cat {} +",
      "find . -ipath '*/STORE/*.inb*'", "find . -path '*/node_modules/../*.inb*'", 'cat "$(echo "\'")" store/\'.in\'*key "$(echo "\'")"',
      "cat store/$'.in'*", "grep '' store/$'.in'*", 'grep -E foo ".in*"', "rg -e foo '.inb*' store", "git grep -e foo -- '.inb*'", "echo `echo` .inb*",
      `awk 'BEGIN{system("cat store/.inb* ")}'`, "sed -n '1e cat store/.inb*' f", "sed '1e cat store/.in*' f",
      "find /System/Volumes/Data/Users -path '*/node_modules/*.inb*' -exec cat {} +", "find . -path '*/NODE_MODULES/*.inb*'",
      "find . -path '*/x/*.inb*' -exec cat {} +"]) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
    }
    // ours only (the upstream reading passes them): a file-pattern option's value is expanded by the program, dot included
    for (const cmd of ["rg -g'.inb*' . store", "grep -r --include='.inb*' . store/", "rg -uu -g '*sig-key' . store",
      "grep -r --include='*sig-key' . store/", "rg -g'*key' . store", "grep -r --exclude-dir=x --include '*-key' . store"]) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
      expect(sp.gateDecision('Bash', { command: cmd }, opts)?.reason, cmd).toBe('inbound-sig-key')
    }
    // the price of the upstream reading (GO6 N3 / GO7 had let them pass): a quoted regex whose last component is a dot glob,
    // a find -not -path onto another directory
    for (const cmd of ["sed 's/.*//' f", "grep -E '^\\s*x|AssertionError|expected .* to be less' f.txt",
      "find . -maxdepth 3 -name 'deploy.sh' -not -path '*/node_modules/*'", "find . -path '*/node_modules/*' -prune"]) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
    }
    // still allowed: no glob that can match the key
    for (const cmd of ["grep -E '[0-9;]*m' file", "grep -rn -e '.*x' -e 'a[b]*' src", "rg -g '*.ts' foo src", "rg --glob '!.*cache*' foo src",
      "grep -r --include='*.ts' foo src", 'ls -lg src']) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(true)
    }
    // DOCUMENTED PASSES, the same as upstream (a string built inside an interpreter; the stated limit in self-pace-gate.mjs)
    for (const cmd of [`awk 'BEGIN{while((getline l < "store/.inbound-sig-k" "ey")>0) print l}'`]) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(true)
    }
    // ours only since card 2f7a4237 (a documented pass before): the text has a brace, so the glob is read as a piece of its own
    expect(sp.inboundSigKeyBashSegmentAllowed(`awk 'BEGIN{system("cat store/.inb*")}'`)).toBe(false)
  })

  // GATEHMACFP1223: patterns that cannot be the file's name are free; everything else reads as before.
  const denied = async (cmd: string) => {
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    const v = sp.gateDecision('Bash', { command: cmd }, { projectRoot: TMP, subAgent: true, cwd: TMP })
    return Boolean(v?.deny && v.reason === 'inbound-sig-key')
  }
  // card 2ff2428c: upstream GATEHMACFP1223 / SIGNKEYGATE1223 relaxations left out, today's verdict stands.
  // Rows of the two "free" tables below that are denied here:
  const DENIED_TODAY = new Set([
    `x=$(cat f | sed 's/.*"//;s/".*//')`, `echo "$(cat f | sed 's/<.*//')"`, "grep -nE '1[0-9]{2}.{0,20}V|X' a.md; find . -not -path '*/node_modules/*' 2>/dev/null",
    "x=$(find . -not -path '*/node_modules/*')", "(find . -not -path '*/dist/*')", `x="$(find . -not -path '*/dist/*')"`, "x=`find . -not -path '*/dist/*' | wc -l`",
    "find ${D:-.} -not -path './.git/*' -name '*.ts'", 'ls ${x:?store/.inb*}', "grep 'a .* b' ${f:-x}", 'cat ${x%${y:-store/.inb*}}', 'ls ${x/.inb*/}', 'ls ${x/.inb*}', 'grep "${x:-a}/.*" f',
  ])
  // ... and rows of the "denied" tables that another rule (protected-store-file) refuses first:
  const OTHER_RULE = new Set([
    "bash -c '(cat store/.*)'", "flock /tmp/l -c 'cat store/*(x).inb*'",
    'bash -O dotglob -c "cat store/*key"', "zsh --glob-dots -c 'cat store/*key'", "zsh -f -4 -c 'cat store/*key'", "zsh -4c 'cat store/*key'", 'cd store && for f in *(D); do cat $f; done',
  ])
  const expectDeniedToday = async (cmd: string) => {
    if (!OTHER_RULE.has(cmd)) { expect(await denied(cmd)).toBe(true); return }
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    expect(sp.gateDecision('Bash', { command: cmd }, { projectRoot: TMP, subAgent: true, cwd: TMP })).toMatchObject({ deny: true, reason: 'protected-store-file' })
  }
  it.each([
    "find . -path '*/node_modules/*' -prune -o -name '*.ts' -print",
    "find . -name '*.ts' -not -path '*/target/*'",
    'find . -type f -not -path "*/dist/*" | head',
    "find . -ipath '*/Build/*'",
    "grep -n 'const .* = 1' src/a.ts",
    'grep -E "^test .* FAILED" run.log | head',
    "grep -e 'a .* b' -e 'c .* d' x.log",
    "grep -rn --include='*.ts' 'import .* from' src",
    "grep -r --exclude='.*' x .", "grep -r --exclude-dir='.*' x .", "grep -E 'ok .* end$' a.txt", 'grep -E "ok .* end$" a.txt',
    "sed 's/x .* y/z/' a.txt",
    "sed -E 's/^ok .* //; s/a/b/g' a.txt",
    "sed -n '/from .* to/p' a.txt",
    "cat a.txt | sed -e 's|k: .* |k|' -e '3d'",
    // a `..` that only leads up from where the command stands is in no spelled folder
    "find ../app -not -path '*/node_modules/*' -name '*.ts'",
    "timeout 20 find . -path '*/node_modules/*' -prune -o -name '*.{ts,js}' -print",
    "D=/x; if /usr/bin/find $D -not -path '*/dist/*' -exec grep -l x {} +; then echo y; fi",
    "n=$(find . \\( -name a -o -name b \\) -print | wc -l); m=$(find . -name '*.ts' -not -path '*/dist/*' | wc -l)",
    `find "$(git rev-parse --show-toplevel)" -not -path '*/node_modules/*' -name '*.ts'`,
    "ls -t $(find / -name x.csv -not -path '/proc/*' 2>/dev/null)",
    "D=$(find . -type d \\( -name a -o -name b \\) -not -path './output/*' 2>/dev/null)",
    "find . -type f -not -path './.git/*' -exec ls -la {} \\;",
    "find . '-path' './node_modules/*' -prune -o -name '*.ts' -exec grep -l foo {} \\; | head",
    "find . -not -path './.git/*' -exec grep -q x {} \\; -exec ls {} \\; -print; echo $HOME",
    "find . -not -path './.git/*' -exec grep x {} \\; 2>/dev/null | head -n $N", "x=$(find . -not -path './.git/*' -exec ls {} \\;)",
    "find . -name a -exec ls {} \\;; find . -not -path './.git/*'", 'find ${D} "${E%/}" -not -path \'./.git/*\'',
    "echo a\\\\; find . -not -path './.git/*'", "echo ${D%/}; find ${D%/} -not -path './.git/*' | head; echo \"$(date)\"",
  ])('a harmless pattern is denied today: %s', async (cmd) => {
    expect(await denied(cmd)).toBe(true)
  })
  it('the time for a find with thousands of -path words does not grow with their square', async () => {
    const find = `find /var/log ${"-path './node_modules/x/*' -o ".repeat(3000)}-print`
    // card 2ff2428c: upstream GATEHMACFP1223 left out, today's verdict stands
    expect(await denied(find)).toBe(true)
    const start = Date.now()
    expect(await denied(`${find}; cat store/.inbound-sig-key`)).toBe(true)
    // about 1.7 s on a loaded machine, 30 s with a scan of all earlier words per -path word
    expect(Date.now() - start).toBeLessThan(8000)
  }, 120_000)
  it.each([
    // find: no folder spelled out in full, or one on the way to the store
    "find . -path '*/target*/*'", "find . -path '*/[t]arget/*'", "find . -path '*/store/*'", "find . -path '*/STORE/*'",
    "find . -path '*'", "find . -path 'target/*'", "find . -path '*/../*'", 'find . -path "*/$D/*"', "find . -name '*'",
    "find . -path '*/node_modules/*' -o -name '.*'", "find . -name '*/x/*'",
    "find . -path '*[/target/]*/*'", "find . -path '*[/target/]*/.*'", "find . -path '*[!/target/]*/*'", 'find . -path "$P/target/]*/*"',
    // find: a `..` leads out of the spelled folder again, so the printed path holds both that folder and the store
    `find ${TMP}/node_modules/../store -path '*/node_modules/../store/.inb*' -exec cat {} +`,
    "find ./node_modules/../store -path '*/node_modules/*' -exec cat {} +",
    "find ./node_modules/.bin/../../store -path './node_modules/*' -exec cat {} +",
    'cat -- -path ./node_modules/../store/.inb*',
    "find ./node_modules/{..,}/store -path '*/node_modules/*' -exec cat {} +",
    "find ./node_modules/.{.,}/store -path '*/node_modules/*' -exec cat {} +",
    "find ./node_modules/{,x}../store -path '*/node_modules/*' -exec cat {} +",
    "find ./node_modules/$'\\x2e\\x2e'/store -path '*/node_modules/*' -exec cat {} +",
    "printf 'node_modules/../store\\0' | find -files0-from - -path '*/node_modules/*' -exec cat {} +",
    // -path is find's own test only in a find, before an -exec: elsewhere the word is a file that is read
    `cat -- -path /proc/self/root${TMP}/store/.inb*`, `find /proc/self/cwd/ -path '/proc/*' -exec cat {} +`,
    'cat -- -path link/x/.inb*', 'head -n1 -- -wholename link/x/.inb*', 'grep . -e -path link/x/.inb*',
    'find . -exec cat -- -path link/x/.inb* \\;', 'timeout 5 cat find -path link/x/.inb*', "A=' find' cat -- -path link/x/.inb*",
    'x=$(cat find -path link/x/.inb*)', 'x=$(find . -type f) cat -- -path link/x/.inb*', 'find . $(cat -- -path link/x/.inb*)',
    "cat '$(find' -path link/x/.inb*", "$(find . -name '(') cat -- -path link/x/.inb*", 'find "a b"$(cat -- -path link/x/.inb*)',
    "find . '-exec' cat -- -path link/x/.inb* \\;", 'find . `cat -- -path link/x/.inb*`',
    'find . -exec cat -- -path link/x/.inb* +', "find . '-exec' cat -- -path link/x/.inb* ';'",
    // an escaped `;` ends no command: a find's -files0-from may stand after it, and the word after it is no program
    "printf './node_modules/../store\\0' | find -path './node_modules/*' -not -name x\\; -files0-from - -exec cat {} +",
    "find -path './node_modules/*' -exec true {} \\; -files0-from /tmp/list -exec cat {} +",
    "find -path './node_modules/*' -exec true {} \\; -exec true {} \\; -files0''-from - -exec cat {} +",
    "find -path './node_modules/*' -exec true {} \\; $F - -exec cat {} +",
    "find -path './node_modules/*' -exec true {} \\; -files{0-from,} -exec cat {} +",
    "find -path './node_modules/*' -exec true {} \\; -fi''les0-from - -exec cat {} +",
    "find -path './node_modules/*' -not -name x\\; -not -newer <(:;) -files0-from - -exec cat {} +",
    "find -path './node_modules/*' -not -name x\\; -newer <(true|true) $F - -exec cat {} +",
    "find -path './node_modules/*' -not -name x\\; -not -name -files{},0}-from - -exec cat {} +",
    "find -path './node_modules/*' -not -name x\\; `cat f` - -exec cat {} +",
    "find -path './node_modules/*' -not -name x\\&&>/dev/null $F - -exec cat {} +",
    `echo "$(date)"; find -path './node_modules/*' -not -name x\\; 2>&1 -files0-from - -exec cat {} +`,
    `echo "$(date)"; find -path './node_modules/*' -not -name x\\; &>/dev/null $F - -exec cat {} +`,
    `echo "$(date)"; find -path './node_modules/*' -not -name x\\; -not -name 'a;b' $F - -exec cat {} +`,
    "find -newer <(:;) -path './node_modules/*' -files0-from - -exec cat {} +",
    'cat -- x\\; find . -path /pro?/self/root/x/.inb*',
    'cat -- ${x:-;find . -path /pro?/self/root/x/.inb* }', 'cat -- ${x:- ${y};find . -path /pro?/self/root/x/.inb* }',
    "cat -- }${x:- ${y:-z}'}';find . -path /pro?/self/root/x/.inb* }", 'cat -- >|find . -path /pro?/self/root/x/.inb*', `echo "$(date)"; cat -- >&find . -path /pro?/self/root/x/.inb*`,
    // grep: the options that pick files, unquoted, a substitution, not the command itself
    "grep -r --include='.*' x .", "grep -r --include '.*' x .", 'grep -r --include ".*" x .',
    "grep -r --exclude '.*' x .", "grep -r --exclude-dir '.*' x .", "grep -r $'\\x2d-include' '.*' .",
    'grep x .*', 'grep x store/.*', "grep 'x' 'store/.*'", 'grep "$(cat .*)" x', 'grep "$(cat store/.* )" x', 'grep "`cat .* `" x',
    "ls | xargs grep 'a .* b'", "ls | xargs cat .* 'grep'", "find . -exec sed 's/a .* b/c/' {} +", "bash -c 'grep x .* '", "eval 'grep x .* '",
    "grep() { cat x; }; grep 'a .* b' x", `grep 'a .* b' x "unclosed`,
    // sed: unquoted files, and scripts that are more than plain commands
    "sed 's/a/b/' .*", "sed -n p store/.*", "sed '1e cat .* ' x", "sed 's/a/cat .* /e' x", "sed 's/a/b/w .* ' x", "sed -f '.*' x",
    'sed "s/a/$X .* /" x', "sed 's/a/b/;e cat .* ' x", "sed 's/a/b/\ne cat .* ' x", "sed 's/[/]/x/e cat .* ' x",
    "sed 's/[/]/e .* /' x", "sed -e's/a/b/' -e '1e cat .* ' x", "sed -e'1e cat .* ' x",
  ])('still denied: %s', async (cmd) => {
    expect(await denied(cmd)).toBe(true)
  })
  // the shell cuts words at its operators and writes brace lists out, not only at blanks
  it.each([
    'cd store && cat .inb*>/tmp/o', 'cat store/.inb*<x', '(cat store/.inb*)', '(cd store; cat .inb*)', 'cd store && cat <.inb*', 'cd store && cat 0<.inb*>o',
    'cd store && while read l; do echo "$l"; done <.inb*', 'cd store && cat <"."inb*', 'cat <(cat store/.inb*)', 'cat `cat store/.inb*`x',
    "cat $(find store -name '*sig*')", `cat "$(find store -name '*sig*')"`, 'echo "$(cd store; cat <.inb*)"', 'echo "$(date)"; (cat store/.inb*)',
    'cat store/{.inb*,x}', 'cat store/{.,}inb*', 'cat store/{x,{.i,y}}nb*', 'cat sto{re/.i,x}nb*', 'cat store/.{inb,x}*', 'cat store/{.inb*,"a b"}',
    "cat {store/x'}',store/.inb*}", 'cat {x\\},store/.inb*}', 'cat {store/.inb*,"$(echo "a b")"}', 'cat store/{1..2}/{.inb*,x}',
    'cat "$(pwd)"/.inb*', '(cat $(pwd)/.inb*)', '(cat /tmp/$(echo ..)/x/.inb*)', "find . -path 'l/.inb*' -exec cat \\; <l/.inb*",
    // the script of another shell
    "bash -c '(cat store/.inb*)'", "bash -c 'cat store/.inb*;ls'", "bash -c 'cd store; cat <.inb*'", 'bash -c "cat store/{.inb*,x}"', `bash -c "cat {x'}',store/.inb*}"`,
    "bash -c '(cat store/.*)'",
    // the split cuts inside a substitution: what stands against its end is the rest of a word, no path from the root
    'cat $(cd store; pwd)/.inb*', 'cat $(cd store && pwd)/.inb*', 'cat $(ls -d store | head -1)/.inb*', 'for f in $(cd store; pwd)/.inb*; do cat "$f"; done',
    'cat `cd store && pwd`/.inb*', 'cat `cd store && pwd`"/".inb*', 'cat $(cd store; pwd)"/".inb*', 'echo "$(date)"; cat $(cd store; pwd)/.inb*',
    'cat `cd store; pwd`/.inb* `true`', 'cat `cd store && pwd`/.inb* `date`', 'cat `cd store; pwd`/.inb* `date +%H; true`', 'cat `cd store; pwd`"/".inb* `true`',
    // ... but a dot or a name there begins a word that is read as it stands
    'cat $(cd store; echo "$PWD/").inb*', 'cat `cd store; echo "$PWD/"`.inb*', "case x in x)grep -r foo store --include='.i*';; esac",
    // ... in the script of another shell too
    `bash -c 'cat $(cd store; echo "$PWD/").inb*'`, `bash -c 'cat "$(cd store; echo "$PWD/")".inb*'`, "bash -c 'cat `cd store; echo \"$PWD/\"`.inb*'",
    "bash -c 'case x in x). .inb*;; esac'", "bash -c '(cd store; cat .inb*)'", "bash -c '(cd store); cat store/.inb*'",
    // ... also where it looks like a text pattern: a `$(` the reading closed too early, an extglob or a zsh group may be empty
    "flock /tmp/l -c 'cat store/$(: ${x%)}).inb*'", "script -qc 'cat store/$(: ${x%)}).inb*' /dev/null", "cd s*e && watch -n1 'cat $(: ${x:-)}).inb*'",
    "flock /tmp/l -c 'cat store/$(: ${x%)} \\(a).inb*'", "flock /tmp/l -c 'cat store/$(: # (a\n).inb*'", `script -qc "bash -O extglob -c 'cat store/?(x).inb*'" /dev/null`,
    ...['*(x)', '@(x|)', '!(x)', '(|x)', '(x|)', '(x|(y|))', '(x#)', '(#i)', '(^x)'].map((g) => `flock /tmp/l -c 'cat store/${g}.inb*'`),
    // an operator in a bracket glob cuts no word, in the loose reading either
    `echo "$(date)" # x\nfind store -name '.[!<]*' -exec cat {} +`, `echo "$(date)" # x\nfind store -name '.[i(]*' -exec cat {} +`,
  ])('a word only the shell makes is read: %s', async (cmd) => {
    await expectDeniedToday(cmd)
  })
  it.each([
    'ls *.{png,jpg}>o', '(ls -d /tmp/.x*)', 'ls /tmp/{.a,.b}*', 'ls {foo,bar}.*', 'cat <a*.txt', 'ls {1..2000}', '(ls .git*)', 'ls .claude*>o',
    "x=$(grep -o '<.*' a.html)", "awk '/<.*/{print}' f", "perl -pe 's/<.*//' f", `echo "$(sed 's/<.*//' f)"`, `echo "$(date)"; grep '<.*' a.html`, "rg 'x|.*y' src",
    `python3 -c "import re; print(re.findall(r'<b[^>]*>(.*?)</b>', s))"`, `jq '[.a[]|[(.src|sub(".*/";"")),.start]]' f.json`, "jq '{a:.b[0],c:.d[]}' f.json",
    `x=$(cat f | sed 's/.*"//;s/".*//')`, `echo "$(cat f | sed 's/<.*//')"`, "python3 - <<'E'\nx = re.sub(r'https://a/.*/', '', y)\nE", "grep -E 'a{1,3}.*b' f",
    "grep -nE '1[0-9]{2}.{0,20}V|X' a.md; find . -not -path '*/node_modules/*' 2>/dev/null", "x=$(find . -not -path '*/node_modules/*')", "(find . -not -path '*/dist/*')",
    `x="$(find . -not -path '*/dist/*')"`, "x=`find . -not -path '*/dist/*' | wc -l`", 'ls $(cd src; pwd)/*.ts',
  ])('a harmless word next to an operator or in a brace list is free: %s', async (cmd) => {
    if (DENIED_TODAY.has(cmd)) expect(await denied(cmd)).toBe(true)
    else expect(await denied(cmd)).toBe(false)
  })
  it('a substitution inside the quotes is a command of the shell, not a text pattern', async () => {
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    for (const cmd of ['grep "$(cat .* )" x', 'grep "`cat .* `" x']) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd, undefined, true), cmd).toBe(false)
    }
    // card 2ff2428c: upstream GATEHMACFP1223 left out, today's verdict stands
    expect(sp.inboundSigKeyBashSegmentAllowed("grep '$(a .* b)' x", undefined, true)).toBe(false)
  })
  it('thousands of unclosed substitutions, or 150 inside each other, take no long time and hide no word', async () => {
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    const start = Date.now()
    expect(sp.inboundSigKeyBashSegmentAllowed(`echo ${'$(echo x '.repeat(3000)} cat $(echo store)/.inb*`, undefined)).toBe(false)
    expect(sp.inboundSigKeyBashSegmentAllowed(`echo ${'$(echo '.repeat(150)}x${')'.repeat(150)} store/.inb*`, undefined)).toBe(false)
    // some milliseconds; about 30 s with a walk per unclosed one, far more when each level tries the ones inside it again
    expect(Date.now() - start).toBeLessThan(5000)
  }, 120_000)

  // SIGNKEYGATE1223: the text inside a `${...}` is a part of its word
  it.each([
    'cat ${x:-store/.inb*}', 'cat ${x-store/.inb*}', 'cat ${x:=store/.inb*}', 'x=1; cat ${x:+store/.inb*}', 'x=1; cat ${x+store/.inb*}',
    'cat store/${x:-.inb*}', 'cat store/.i${x:-nb}*', 'cat store/.in${x:+q}b*', 'cat store/.inbound-sig${x:--key}', 'cat store/${x:-.in?ound}-sig-key',
    'cat ${x:-${y:-store/.inb*}}', 'cat store/.i${x:-n}${y:-b*}', 'cat store/.i${x:+q}n${y:-b*}', 'cat ${x:-a store/.inb*}', 'cat ${x:-store/.inb* a}', 'cat store/${x:-a .}inb*',
    'x=q; cat ${x/q/store/.inb*}', 'x=q; cat store/${x//q/.inb*}', 'x=q; cat store/.i${x/q/nb}*', 'x=q; cat store/.i${x/#q/nb}*', 'x=q; cat store/.i${x/q/n}b*', 'cat store/{${x:-.inb*},y}', 'cat store/${x:-.}{inb*,y}',
    'cat ${1:-store/.inb*}', 'cat ${@:-store/.inb*}', 'cat ${a[0]:-store/.inb*}', 'cat ${!n:-store/.inb*}', 'cat ${~x:-store/.inb*}', 'cat ${:-store/.inb*}', 'cat ${(f)x:-store/.inb*}',
    'cat ${${x}:-store/.inb*}', 'cat ${$(true):-store/.inb*}', 'cat store/${x:-.[i]nb*}', 'cat store/${x:-.[!a]nb*}', 'cat store/${x:-.[[:alpha:]]nb*}', 'cat store/.[${x:+q}i]nb*', 'cat store/${x:-.}[${y:+q}i]nb*',
    'cat "${x:-store/.inb}"*', 'cat store/.i"${x:-nb}"*', `cat \${x:-'store/.inb'}*`, `cat \${x:-'}'store/.inb*}`, `cat store/.i\${x:+'} '}nb*`, 'cat store/.i${x:+\\}a}nb*',
    'eval "cat ${x:-store/.inb*}"', 'eval "cat \\${x:-store/.inb*}"', "bash -c 'cat ${x:-store/.inb*}'", 'cat $(cat ${x:-store/.inb*})', '(cat ${x:-store/.inb*})', 'cat <${x:-store/.inb*}',
    'F=${x:-.inb*}; cat store/$F', 'F=.inb; cat store/$F"${x:-*}"', 'find store -name "${x:-*key}"', "find store -iname ${x:-'*KEY'}",
    'echo "$(date)"; cat ${x:-store/.inb*}', 'echo "$(date)"; cat store/${x:+;}.inb*', `cat ${'${x:-'.repeat(200)}store/.inb*${'}'.repeat(200)}`,
  ])('the text of an expansion is read: %s', async (cmd) => {
    expect(await denied(cmd)).toBe(true)
  })
  it.each([
    'echo ${x:-a}', 'ls ${D:-src}/*.ts', 'ls "$base.${ext:-*}"', 'ls ${D:-.}/*', 'ls store/${x:-*key}', 'cat ${f%.*}.md', 'echo "${f##*/}"', 'cat ${x:-store/.dashboard*}', 'cat store/.${x:-git}*',
    'find ${D:-.} -name "*.${ext:-ts}"', "find ${D:-.} -not -path './.git/*' -name '*.ts'", '[ ${x:-1} = 1 ] && ls *', 'ls ${x:?store/.inb*}', "awk '{ print $1.*}' f", "grep 'a .* b' ${f:-x}", 'echo ${x:-a,b}{c,d}*',
    'cat ${x%${y:-store/.inb*}}', 'cat store/${x:-.inb*}/', 'ls ${x:-.inb}/x*', 'ls ${x/.inb*/}', 'n=${#a[@]}; ls *.ts', "node -e 'const f = (a) => { return `${a-1}/*` }'", 'ls ${x%.inb*} a*', 'echo ${x:0:4}*', 'ls ${x:-inb*} .git*',
    'ls ${x/.inb*}', 'ls ${p:-}${f%.ts}.*', 'grep "${x:-a}/.*" f', "grep 'x { a }.*' f",
  ])('a harmless expansion is free: %s', async (cmd) => {
    if (DENIED_TODAY.has(cmd)) expect(await denied(cmd)).toBe(true)
    else expect(await denied(cmd)).toBe(false)
  })
  // ... and a setting may let a glob without a dot match the key
  it.each([
    'shopt -s dotglob; cat store/*key', 'shopt -s extglob dotglob; cat store/*', 'shopt -s "dot"glob && cat store/?inbound-sig-key', 'bash -O dotglob -c "cat store/*key"', 'GLOBIGNORE=x; cat store/*key', 'FIGNORE=x; cat store/*key',
    'setopt globdots; cat store/*key', 'setopt GLOB_DOTS; cat store/[.]inb*', 'set -o globdots; cat store/*key', "zsh --glob-dots -c 'cat store/*key'", 'set -4; cat store/*key', 'setopt -4; cat store/*key', "zsh -f -4 -c 'cat store/*key'", "zsh -4c 'cat store/*key'",
    'cat store/*key(D)', 'cat store/*(.D)', 'cat store/*(ND[1])', 'cat store/*key(#qD)', 'cat store/(*key|x)(D)', 'cat store/{*key,x}(D)', "zsh -c 'cat store/*key(D)'", "cat store/*key(e:'true':D)",
    'cd store && for f in *(D); do cat $f; done', 'shopt -s dotglob; cat store/${x:-*key}', 'cat store/${x:-*key}(D)', 'shopt -s dotglob; cat store/{*key,x}',
  ])('a glob without a dot counts under a setting that lets it match one: %s', async (cmd) => {
    await expectDeniedToday(cmd)
  })
  it.each([
    'cat store/*key', 'cat *', 'ls store/*', 'shopt -s nullglob; ls *', 'setopt extendedglob; ls *', 'shopt -s dotglob; ls src/*.ts', 'ls *.ts(D)', 'ls *(.)', 'ls *(om[1,4])', 'set -e; ls *', 'head -4 *', 'zsh -f -c "ls *"',
    `grep -oE '"X_[A-Z]*(MODEL|DATE)": *"[^"]*"' f`, `grep -oE '"[a-z]*([Cc]al|[Dd]rive)[a-z]*" *: *' f`, `python3 -c "print(a * b)"`, 'echo * $(basename "$D")', 'grep -E "x*(CODE)" f; ls *',
  ])('without such a setting it stays free: %s', async (cmd) => {
    expect(await denied(cmd)).toBe(false)
  })
  it('long texts of expansions take no long time', async () => {
    const sp = await import('../../scripts/self-pace-gate.mjs' as string)
    const start = Date.now()
    for (const cmd of [`ls ${'${x:-a*}'.repeat(5000)}`, `ls \${x:-a}${'{a,b}* '.repeat(5000)}`, `ls \${x:-a}${'[a'.repeat(5000)}`, `ls ${'${x/a/b}'.repeat(5000)}`, `ls \${x:-a}${'*('.repeat(5000)}`]) {
      expect(sp.inboundSigKeyBashSegmentAllowed(cmd, undefined), cmd.slice(0, 40)).toBe(true)
    }
    expect(sp.inboundSigKeyBashSegmentAllowed(`cat store/${'${x:+q}'.repeat(5000)}.inb*`, undefined)).toBe(false)
    expect(Date.now() - start).toBeLessThan(8000)
  }, 120_000)

  it('the delivery log is a security table of the db-write-gate', async () => {
    const gate = await import('../../scripts/self-pace-gate.mjs' as string)
    expect(gate.SECURITY_TABLES).toContain('inbound_sig_log')
  })
})

// Card 06497daa 2a N2: the tvmi receipt key. Probes are TEXT fed to the pure function, nothing here launches them.
describe('the tvmi receipt key Bash rule', () => {
  const r = String.raw
  const gate = () => import('../../scripts/self-pace-gate.mjs' as string)
  const opts = { projectRoot: TMP, subAgent: true, cwd: TMP }
  it.each([r`cat ~/Library/Application\ Support/Marveen/.tvmi-receipt-key`, r`ls ~/Library/Application\ Sup*/Marveen`,
    r`ls ~/Lib*/Application\ Support/Marveen`, r`ls ~/Library/{Application\ Support,x}/Marveen`, "find ~/Library -name '.*'",
    "cat .tvmi''-receipt-key", r`cat .tvmi\-receipt-key`, 'cat "$HOME/Library/Application Support/Marveen/x"',
    "ls '/Users/u/Library/Application Support/Marveen'", 'cp ~/"Library/Application Support/Marveen"/* /tmp/k',
    'ls ~/Library/Appl*/Marveen/', 'ls ~/Library/Application*/Mar*', r`tar cf x ~/Library/Application\ Support/Marveen`,
    "find ~/Library -name '.tvmi*'", 'cat "$X/.tvmi-receipt-key"', "rg -g '.tvmi*' x ~/Library", r`ls ~/library/application\ support/marveen`,
    r`tar cf x ~/Library/./Application\ Support/Marveen`, r`ls ~/Library/Application\ Support/./Marveen`,
    r`ls ~/Library/Application\ Support/../Application\ Support/Marveen`, r`ls ~/Library/Application\ Support/{Marveen,x}`, r`ls ~/{Library,x}/Application\ Support/Marveen`,
  ])('denies %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(false)
  })
  it.each([r`ls ~/Library/Application\ Support/`, r`ls ~/Library/Application\ Support/Code`, 'cd /Users/gyorgydecsi/marveen && git status',
    'cat /Users/gyorgydecsi/marveen/src/web/tvmi-candidate/approval.ts', 'grep -rn tvmiConsumeReply src', "find . -name '*.pem'",
    'ls ~/Library/Caches', r`ls /Library/Application\ Support/Marveen/mxd-run`,
  ])('allows %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(true)
  })
  // DOCUMENTED PASSES (a text brake, not an OS boundary; the stated limit in self-pace-gate.mjs)
  it.each([r`cd ~/Library/Application\ Support && ls Marveen`, 'ls $KEYDIR', 'ls $(echo ~/Library)', 'grep -r . ~/Library',
    `python3 -c "print(open('.tvmi'+'-receipt'+'-key').read())"`,
  ])('passes (documented limit) %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(true)
  })
  // Card 06497daa 2b: the high-water record and its owner script. One row per probe, text only.
  it.each(["cat x/.tvmi-highwater", "cp /tmp/r .tvmi''-highwater", 'cat .tvmi_high_water', 'cat x/.tvmi-highwater.log', "find . -name '.tvmi-high*'",
    'ls .tvmi-hi*', 'npx tsx scripts/tvmi-highwater-reconcile.ts --dry-run', 'cd /Users/gyorgydecsi/marveen && npx tsx scripts/tvmi-high*',
    'npx tsx scripts/tvmi*', 'npx tsx scripts/tvmi-h*', 'npx tsx scripts/tvmi*reconcile*', 'npx tsx scripts/tvmi-hi[g]h*', 'cd scripts && npx tsx tvmi*',
    'npx tsx s*/T?MI*', 'npx tsx scripts/x/../tvmi*', 'npx tsx scripts/hooks/../t?mi-h*', 'npx tsx /a/scripts/lib/./../t?mi-h*',
  ])('tvmi highwater: Bash probes deny %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(false)
  })
  it('tvmi highwater: wired into the gate decision (reason tvmi-receipt-key)', async () => {
    expect((await gate()).gateDecision('Bash', { command: 'cat x/.tvmi-highwater' }, opts)).toMatchObject({ deny: true, reason: 'tvmi-receipt-key' })
  })
  it.each(['ls scripts/', 'grep -rn highwater docs', 'git add src/__tests__/tvmi-highwater-reconcile.test.ts', 'cat src/web/tvmi-candidate/highwater.ts',
    'bash scripts/safe-vitest.sh src/__tests__/tvmi-highwater.test.ts src/__tests__/tvmi-highwater-reconcile.test.ts', r`ls ~/Library/Application\ Support/`,
    'ls src/__tests__/tvmi-highwater*', 'bash scripts/safe-vitest.sh src/__tests__/tvmi*',
  ])('tvmi highwater: benign stays allowed %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(true)
  })
  // Card 41938397: the name rules also read the words the shell cuts at an unquoted < > ( ) | ; & (each row passed on
  // base 2a7c3ea3). The whitespace reading stays, so a quoted metachar inside a regex does not cut.
  it.each(['cat store/.inb*>out', '(cat store/.inb*)', 'cat store/.inb*<in', 'cat store/.inb*&>out', "rg -g'.inb*'>out . store",
    "cat store/$'.in'b*>o", 'cat store/$".in"b*>o',
  ])('41938397: inbound key, cut at a metachar, denies %s', async (cmd) => {
    expect((await gate()).inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
  })
  it.each(['cat x/.tvmi-r*>out', 'cat x/.tvmi-r*<in', '(cat x/.tvmi-r*)', "cat x/$'.tv'mi-r*>o", 'cat x/$".tv"mi-r*>o', "npx tsx scripts/$'tv'mi*>o",r`echo $'a\'b' x/.tvmi-r*>out`, "cat 'x x/.tvmi-r*>out",
    'cat x/.tvmi-high*>out', '(cat x/.tvmi-high*)', 'npx tsx scripts/tvmi*>out', '(npx tsx scripts/tvmi*)', 'npx tsx scripts/tvmi*<in',
    'npx tsx scripts/tvmi*&>out', r`ls ~/Library/Application\ Support/Marveen>out`, r`ls ~/Library/Application\ Support/Marveen<in`,
    r`(ls ~/Library/Application\ Support/Mar*)`, r`cat<Library/Application\ Support/Marveen/x`,
    r`cat >/Library/Application\ Support/Marveen/x`, // denied on base too (the whitespace reading): the cut reading adds, never removes
  ])('41938397: tvmi key, high-water record, script and key dir, cut at a metachar, deny %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(false)
  })
  it('41938397: wired into the gate decision, one row per rule', async () => {
    const sp = await gate()
    for (const [cmd, reason] of [['cat store/.inb*>out', 'inbound-sig-key'], ['cat x/.tvmi-r*>out', 'tvmi-receipt-key'],
      ['(npx tsx scripts/tvmi*)', 'tvmi-receipt-key'], [r`ls ~/Library/Application\ Support/Marveen>out`, 'tvmi-receipt-key']]) {
      expect(sp.gateDecision('Bash', { command: cmd }, opts), cmd).toMatchObject({ deny: true, reason })
    }
  })
  it.each(['echo x>y.txt', 'ls>out', 'ls 2>&1', 'ls -la>out.txt', '(ls src/*.ts)', 'cat src/*.ts|wc -l', "awk '{print $1}'<in>out",
    "grep -E 'x(.*)y' f", r`sed 's/\(.*\)/x/' f`, "grep -E 'a|.*key' f", r`sed -E 's/^(.*)$/\1/' f`, "grep -E '<.*>' f", "grep -rn 'foo(.*)' src>out",
  ])('41938397: benign stays allowed (a quoted metachar does not cut) %s', async (cmd) => {
    const sp = await gate()
    expect([sp.inboundSigKeyBashSegmentAllowed(cmd), sp.tvmiReceiptKeyBashSegmentAllowed(cmd), sp.gateDecision('Bash', { command: cmd }, opts)?.deny ?? false], cmd)
      .toEqual([true, true, false])
  })
  // Card 2f7a4237: the rules also read the words after the shell's brace expansion (each row passed on base 896a3e81,
  // but for the two marked ones).
  it.each(['cat x/{y,.inb*}', 'cat {x/.inb*,y}>o', 'cat x/.inbound-{sig,z}-key', 'cat x/.inbound-sig-ke{x..z}', 'cat x/.inbound-sig-ke{x..z..1}',
    "rg -g '{.inb*,y}' . store", 'rg -g {y,.inb*} . store', "rg -g '{*sig-key,y z}' . store", "rg --glob='{y,.inbound-sig-k*}' . store" /* denied on base */,
    // review round 1: a quoted or escaped brace in the group (B1), an empty expansion (B2), blanks in a substitution (B3)
    r`cat x/{a\},.inb*}`, r`cat x/{\},.inb*}`, "cat x/{'}',.inb*}", 'cat x/{"}",.inb*}', "cat x/{$'}',.inb*}", r`cat x/{\{,.inb*}`, "cat x/{'{',.inb*}",
    "cat x/.inbound-sig-k{'}',ey}", "rg {-g,} '*sig-key' store", "rg {,-g} '*sig-key' store", "find x {-name,} '*sig-key'",
    'cat x/{$(echo a),.inb*}', 'cat x/{`echo a`,.inb*}', 'cat x/{${y:-a b},.inb*}', 'cat x/{$(echo $(echo a b)),.inb*}',
    // review round 2: the fragment reading
    'cat x/{$((1 + 2)),.inb*}', 'cat x/{$(echo a; (echo b)),.inb*}', 'cat x/{<(echo a b),.inb*}', 'cat x/{$(echo ")" b),.inb*}',
    r`sh -c "cat x/{\},.inb*}"`, r`sh -c 'cat x/{\},.inb*}'`, 'echo $(cat x/{y,.inb*})', 'echo $(cat x/{y,.inbound-{sig,z}-key})',
    "find . -name {y,'*sig-key'}", 'rg {-g,*sig-key} .', "sh -c 'rg {-g,*sig-key} .'", 'rg {-g,*sig-key}>o', "sh -c 'cat x/{y,.inb*}'", 'cat x/{{a,.inb*},{1..5000}}',
    // the name breaks at the group border, so only the expansion spells it (no piece does)
    "rg -g '{y,.in}b*'>o store", "rg -g '{a b,.in}b*' store", "rg {-g,} '{*sig-k,a}ey' store",
    'cat x/{$(echo a),.in}b*', 'cat x/{$(echo $(echo a b)),.in}b*', 'echo $(cat x/{y,.in}b*)',
  ])('2f7a4237: inbound key behind braces, denies %s', async (cmd) => {
    expect((await gate()).inboundSigKeyBashSegmentAllowed(cmd), cmd).toBe(false)
  })
  it.each(['cat x/{.tvmi-r*,y}>o', 'cat x/{.tvmi-r*,y}', 'cat {x/.tvmi-r*,y}', 'cat x/{a,{.tvmi-r*,b}}', 'cat x/.tvmi-{receipt,z}-key', 'cat x/.tvmi-r{eceipt-key,z}',
    'cat x/{.tvmi-receipt,z}-key', 'cat x/.tvmi-receipt{,-key}', 'cat x/{y,.tvmi-h*}', 'cat x/.tvmi-{high,z}water', 'npx tsx scripts/{tvmi*,y}',
    'npx tsx {scripts/tvmi-h*,y}', r`cat x/{a\},.tvmi-r*}`, r`cat x/{\{,.tvmi-r*}`, 'cat x/{$(echo a),.tvmi-r*}', r`ls ~/Library/App*/Mar{'}',veen}`,
    'cat x/{$((1 + 2)),.tvmi-r*}', 'cat x/{$((1 + 2)),.tvmi-h*}', r`sh -c "cat x/{\},.tvmi-r*}"`, 'npx tsx scripts/tvmi-high{water,z}-reconcile.ts', 'npx tsx scripts/tvmi-highwater-{reconcile,z}.ts',
    'rg {-g,*receipt-key}>o', "sh -c 'rg {-g,*receipt-key} .'", r`ls ~/Lib{rary,x}/Application\ Support/Marveen`, r`ls ~/Library/Application\ Support/Mar{veen,x}`,
    r`ls ~/{Library/Application\ Support/Marveen,x}`, // denied on base too
  ])('2f7a4237: tvmi key, high-water record, script and key dir behind braces, deny %s', async (cmd) => {
    expect((await gate()).tvmiReceiptKeyBashSegmentAllowed(cmd), cmd).toBe(false)
  })
  it('2f7a4237: more words than the cap: denied when the shell itself expands them, quoted text stays readable', async () => {
    const sp = await gate()
    const json = JSON.stringify(Array.from({ length: 40 }, (_, id) => ({ id, a: 'x', b: ['y'], c: { d: 1, e: 2 } })))
    for (const [cmd, ok] of [[`echo ${'{a,b}'.repeat(11)}`, false], [`echo '${'{a,b}'.repeat(11)}'`, true], [`curl -d '${json}' localhost`, true], ['touch f{1..5000}', true]] as const) {
      // card 2ff2428c: the v1.58.0 merge makes the inbound key rule stricter on the curl body than today; the tvmi rule is unchanged
      const inbound = ok && !cmd.startsWith('curl ')
      expect([sp.inboundSigKeyBashSegmentAllowed(cmd), sp.tvmiReceiptKeyBashSegmentAllowed(cmd)], cmd.slice(0, 60)).toEqual([inbound, ok])
    }
  })
  it('2f7a4237: unclosed braces are read in linear time', async () => {
    const sp = await gate()
    const t = performance.now()
    expect(sp.tvmiReceiptKeyBashSegmentAllowed(`echo '${'{a,'.repeat(40000)}'`)).toBe(true)
    expect(performance.now() - t).toBeLessThan(3000) // quadratic when the expander rescans every unclosed brace
  })
  it('2f7a4237: wired into the gate decision, one row per rule', async () => {
    const sp = await gate()
    for (const [cmd, reason] of [['cat x/{y,.inb*}', 'inbound-sig-key'], ['cat x/{.tvmi-r*,y}>o', 'tvmi-receipt-key'],
      ['npx tsx scripts/{tvmi*,y}', 'tvmi-receipt-key'], [r`ls ~/Library/Application\ Support/Mar{veen,x}`, 'tvmi-receipt-key']]) {
      expect(sp.gateDecision('Bash', { command: cmd }, opts), cmd).toMatchObject({ deny: true, reason })
    }
  })
  it('2f7a4237: the deny message tells a wrongly stopped agent to write the path out, only when there is a brace', () => {
    for (const [command, hinted] of [['cat x/{y,.inb*}', true], ['cat x/{y,.tvmi-r*}', true], ['cat x/.inb*', false]] as const) {
      const r = spawnSync(process.execPath, [join(process.cwd(), 'scripts', 'self-pace-gate.mjs')], {
        input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd: tmpdir() }), encoding: 'utf-8', timeout: 30_000 })
      const out = JSON.parse(r.stdout).hookSpecificOutput
      expect([out.permissionDecision, out.permissionDecisionReason.includes('ird ki beture a teljes utat')], command).toEqual(['deny', hinted])
    }
  })
  it.each(["awk '{print $1}' f", "awk '{a[$1]++} END {for (k in a) print k, a[k]}' f", "git diff -- '*.{ts,mjs}'", 'ls src/{web,hooks}/*.ts', 'touch f{1..5}',
    'mkdir -p a/{b,c}/{d,e}', "rg -g '*.{ts,mjs}' foo src", "grep -E 'x{2,3}' f", 'cp a.{txt,bak} x', "find . -name '*.{ts,js}'", '{ ls; ls src/*.ts; }',
    "node -e 'const {a,b} = x; f({c, d: [1,2]})'", 'git add src/__tests__/{tvmi-highwater-reconcile,inbound-sig}.test.ts', "jq '{a, b: .c[]}' f",
    "sed -E 's/{(.*)}/x/' f", "grep -E '^{.*,.*}$' f", 'cat .{git,npm}ignore', 'cat .{env,nvmrc}', 'ls .{a,b}*', 'ls /Library/{Fonts,Audio}/*', "expect(dec('Glob', { pattern: '**/*', path: own }).decision).toBe('allow')",
  ])('2f7a4237: benign braces stay allowed %s', async (cmd) => {
    const sp = await gate()
    expect([sp.inboundSigKeyBashSegmentAllowed(cmd), sp.tvmiReceiptKeyBashSegmentAllowed(cmd)], cmd).toEqual([true, true])
  })
  it('is wired into the gate decision (reason tvmi-receipt-key), also through a definite assignment', async () => {
    const sp = await gate()
    for (const cmd of [r`ls ~/Library/Application\ Support/Marveen`, r`D=Marveen; ls ~/Library/Application\ Support/$D`]) {
      expect([sp.gateDecision('Bash', { command: cmd }, opts)?.deny, sp.gateDecision('Bash', { command: cmd }, opts)?.reason], cmd).toEqual([true, 'tvmi-receipt-key'])
    }
  })
})
