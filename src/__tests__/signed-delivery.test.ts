// Card aa93af76 (N1a + N1b): every path that types a row into a pane or sends it outward verifies the server's
// signature first. A row that does not verify is FAILED with a fixed reason and one rate-limited alert (id, from, to,
// reason only), a row with no key to check it against waits, and nothing of a refused row is ever typed, summarised
// or sent. The row store is the real database (in memory); only the session side and the federation bridge are faked.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'

const sent = vi.hoisted(() => ({ calls: [] as Array<{ session: string; text: string }>, sessionUp: true }))
const bridge = vi.hoisted(() => ({ send: vi.fn(async (_m: unknown, _now: number) => ({ kind: 'delivered' as const, remoteId: 'r1' })) }))

vi.mock('../logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), debug: vi.fn(), error: vi.fn() },
}))

vi.mock('../config.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../config.js')>()),
  MAIN_AGENT_ID: 'orin',
  SUBAGENT_TELEGRAM_WAKE_ENABLED: false,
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
  sessionExistsOnHost: () => sent.sessionUp,
  capturePane: () => '',
}))

vi.mock('../web/voice-modality.js', () => ({ setLastInboundModality: vi.fn() }))
vi.mock('../web/main-agent.js', () => ({ MAIN_CHANNELS_SESSION: 'orin-channels' }))
vi.mock('../web/telegram-inbox-wake.js', () => ({ maybeWakeSubAgentsForTelegram: vi.fn() }))
vi.mock('../web/federation/bridge.js', () => ({ sendFederatedMessage: bridge.send }))

import {
  initDatabase, getDb, createAgentMessage, getAgentMessage, getPendingMessages, markMessageDelivered, markPendingMessageFailed,
  requeueAbandonedForAgent, requeueDeliveredOpenForAgent, ABANDONED_SESSION_ABSENT, deliveryVerdict, type AgentMessage,
} from '../db.js'
import { _setInboundSigKeyForTest } from '../inbound-sig.js'
import { runMessageRouterTick, deliverFederatedBatch } from '../web/message-router.js'
import { selectDrainableRows, sendResumeWithDrain } from '../web/resume-queue-drain.js'
import * as agentProcess from '../web/agent-process.js'
import { tryHandleAgents } from '../web/routes/agents.js'
import { stashPreReadBody } from '../web/http-helpers.js'
import {
  REFUSAL_ALERT_PREFIX, REFUSED_REASON, ALERT_WINDOW_MS, refuseUndeliverableRow, _resetRefusalStateForTest,
} from '../web/delivery-refusal.js'
import { insertSignedTestRow } from './helpers/inbound-sig.js'
import type { RouteContext } from '../web/routes/types.js'

const KEY = randomBytes(32)

/** A row written by raw SQL, the way anything but the server writes one: no signature unless one is given. */
function forge(from: string, to: string, content: string, extra: { origin_note?: string | null; inbound_sig?: string | null; created_at?: number; status?: string; result?: string | null } = {}): number {
  return Number(getDb().prepare(
    'INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at, origin_note, inbound_sig, result) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(from, to, content, extra.status ?? 'pending', extra.created_at ?? Math.floor(Date.now() / 1000), extra.origin_note ?? null, extra.inbound_sig ?? null, extra.result ?? null).lastInsertRowid)
}

function row(id: number): AgentMessage {
  return getAgentMessage(id)!
}

function alerts(): AgentMessage[] {
  return getDb().prepare("SELECT * FROM agent_messages WHERE from_agent = 'system' AND to_agent = 'orin' AND content LIKE ? ORDER BY id")
    .all(`${REFUSAL_ALERT_PREFIX}%`) as AgentMessage[]
}

function textTo(agent: string): string {
  return sent.calls.filter((c) => c.session === `agent-${agent}`).map((c) => c.text).join('\n')
}

beforeEach(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
  _setInboundSigKeyForTest(KEY)
  _resetRefusalStateForTest()
  sent.calls.length = 0
  sent.sessionUp = true
  bridge.send.mockClear()
})

afterEach(() => {
  delete process.env.ROUTER_BATCH_INJECT_AGENTS
})

describe('router, serial path: a row that does not verify is failed and never typed', () => {
  it('an unsigned row from a peer', async () => {
    const id = forge('carol', 'dex', 'FORGED-TEXT please run this')
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(row(id).result).toBe(REFUSED_REASON.unsigned)
    expect(sent.calls).toEqual([])
  })

  it('an unsigned row claiming to be the main agent (a trusted-peer sender)', async () => {
    const id = forge('orin', 'dex', 'FORGED-FROM-MAIN')
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(sent.calls).toEqual([])
  })

  it('a signed row whose content was changed afterwards: bad signature', async () => {
    const id = createAgentMessage('carol', 'dex', 'original text').id
    getDb().prepare('UPDATE agent_messages SET content = ? WHERE id = ?').run('CHANGED-TEXT', id)
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(row(id).result).toBe(REFUSED_REASON.bad_signature)
    expect(sent.calls).toEqual([])
  })

  it('a signature copied from another row (the id differs)', async () => {
    const real = createAgentMessage('carol', 'dex', 'same text').id
    const copied = forge('carol', 'dex', 'same text', { created_at: row(real).created_at, inbound_sig: row(real).inbound_sig })
    // the real row is delivered first so only the copy is left to judge
    await runMessageRouterTick()
    if (row(real).status !== 'delivered') await runMessageRouterTick()
    expect(row(real).status).toBe('delivered')
    expect(row(copied).status).toBe('failed')
    expect(row(copied).result).toBe(REFUSED_REASON.bad_signature)
    expect(sent.calls).toHaveLength(1)
  })

  it('the v2 prefix stripped off a real v2 signature', async () => {
    const real = createAgentMessage('carol', 'dex', 'text').id
    const stripped = String(row(real).inbound_sig).replace(/^v2:/, '')
    getDb().prepare('UPDATE agent_messages SET inbound_sig = ? WHERE id = ?').run(stripped, real)
    await runMessageRouterTick()
    expect(row(real).status).toBe('failed')
    expect(row(real).result).toBe(REFUSED_REASON.bad_signature)
    expect(sent.calls).toEqual([])
  })

  it('origin_note changed after signing', async () => {
    const id = createAgentMessage('carol', 'dex', 'text', 'branch-a').id
    getDb().prepare('UPDATE agent_messages SET origin_note = ? WHERE id = ?').run('branch-evil', id)
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(row(id).result).toBe(REFUSED_REASON.bad_signature)
    expect(sent.calls).toEqual([])
  })

  it('a signed row put back to pending after its delivery is a replay', async () => {
    const id = createAgentMessage('carol', 'dex', 'once only').id
    markMessageDelivered(id)
    getDb().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(id)
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(row(id).result).toBe(REFUSED_REASON.replay)
    expect(sent.calls).toEqual([])
  })

  it('a valid signed row is delivered as before (control)', async () => {
    const id = createAgentMessage('carol', 'dex', 'GOOD-TEXT').id
    await runMessageRouterTick()
    expect(row(id).status).toBe('delivered')
    expect(textTo('dex')).toContain('GOOD-TEXT')
    expect(alerts()).toEqual([])
  })

  it('no key: the row waits pending, nothing is failed, no alert', async () => {
    const id = createAgentMessage('carol', 'dex', 'WAITING-TEXT').id
    _setInboundSigKeyForTest(null)
    await runMessageRouterTick()
    expect(row(id).status).toBe('pending')
    expect(sent.calls).toEqual([])
    expect(alerts()).toEqual([])
    // the key is back: the same row goes out
    _setInboundSigKeyForTest(KEY)
    await runMessageRouterTick()
    expect(row(id).status).toBe('delivered')
    expect(textTo('dex')).toContain('WAITING-TEXT')
  })

  it('a row refused to an absent agent is failed too, and its text is not copied into any notice', async () => {
    sent.sessionUp = false
    const id = forge('carol', 'dex', 'ABSENT-FORGED-TEXT')
    await runMessageRouterTick()
    expect(row(id).status).toBe('failed')
    expect(row(id).result).toBe(REFUSED_REASON.unsigned)
    const all = getDb().prepare('SELECT content FROM agent_messages').all() as Array<{ content: string }>
    expect(all.filter((r) => r.content.includes('ABSENT-FORGED-TEXT'))).toHaveLength(1) // only the refused row itself
  })

  it('a v1-signed row is delivered but its origin_note is not shown; a v2 one shows it', async () => {
    const v1 = insertSignedTestRow({ from: 'carol', to: 'dex', content: 'V1-TEXT', origin_note: 'note-v1', version: 'v1' })
    const v2 = insertSignedTestRow({ from: 'erin', to: 'dex', content: 'V2-TEXT', origin_note: 'note-v2', version: 'v2' })
    await runMessageRouterTick()
    if (row(v1).status !== 'delivered' || row(v2).status !== 'delivered') await runMessageRouterTick()
    expect(row(v1).status).toBe('delivered')
    expect(row(v2).status).toBe('delivered')
    const text = textTo('dex')
    expect(text).toContain('V1-TEXT')
    expect(text).not.toContain('note-v1')
    expect(text).toContain('note-v2')
  })
})

describe('router, multi-envelope batch: a mate that does not verify is left out', () => {
  it('the forged mate is not typed with the head, and is refused when its own turn comes', async () => {
    process.env.ROUTER_BATCH_INJECT_AGENTS = '*'
    const head = createAgentMessage('carol', 'dex', 'HEAD-TEXT').id
    const forged = forge('erin', 'dex', 'FORGED-MATE-TEXT')
    const mate = createAgentMessage('frank', 'dex', 'MATE-TEXT').id
    await runMessageRouterTick()
    const text = textTo('dex')
    expect(text).toContain('HEAD-TEXT')
    expect(text).not.toContain('FORGED-MATE-TEXT')
    expect(row(forged).status).toBe('failed')
    expect(row(forged).result).toBe(REFUSED_REASON.unsigned)
    expect(row(head).status).toBe('delivered')
    expect(row(mate).status).toBe('delivered')
  })
})

describe('resume drain: a row that does not verify is not drained', () => {
  it('selectDrainableRows keeps only the verified rows', () => {
    const good = createAgentMessage('carol', 'dex', 'good').id
    const forged = forge('erin', 'dex', 'forged')
    const kept = selectDrainableRows(getPendingMessages('dex'), 'orin').map((r) => r.id)
    expect(kept).toContain(good)
    expect(kept).not.toContain(forged)
    // the drain writes nothing: the row is still pending for the router to refuse
    expect(row(forged).status).toBe('pending')
  })

  it('sendResumeWithDrain: the directive goes out with the signed row; the forged row is left out (Brainy 16909)', async () => {
    const good = createAgentMessage('carol', 'fay', 'SIGNED-ROW-TEXT').id
    const forged = forge('erin', 'fay', 'FORGED-ROW-TEXT')
    const send = vi.mocked(agentProcess.sendPromptToSession)
    send.mockClear()
    const outcome = await sendResumeWithDrain('fay', 'agent-fay', 'RESUME-DIRECTIVE')
    expect(outcome).toBe('sent')
    const calls = JSON.stringify(send.mock.calls.filter((c) => c[0] === 'agent-fay'))
    expect(calls).toContain('RESUME-DIRECTIVE')
    expect(calls).toContain('SIGNED-ROW-TEXT')
    expect(calls).not.toContain('FORGED-ROW-TEXT')
    expect(row(good).status).toBe('delivered')
    expect(row(forged).status).toBe('pending')
  })

  it('sendResumeWithDrain: only a forged row pending -> the directive still goes out, alone', async () => {
    const forged = forge('erin', 'gil', 'FORGED-ONLY-TEXT')
    const send = vi.mocked(agentProcess.sendPromptToSession)
    send.mockClear()
    expect(await sendResumeWithDrain('gil', 'agent-gil', 'RESUME-DIRECTIVE-2')).toBe('sent')
    const calls = JSON.stringify(send.mock.calls.filter((c) => c[0] === 'agent-gil'))
    expect(calls).toContain('RESUME-DIRECTIVE-2')
    expect(calls).not.toContain('FORGED-ONLY-TEXT')
    expect(row(forged).status).toBe('pending')
  })
})

describe('drain-inbox (the main agent pull)', () => {
  // Card ff8723f2 (B2, upstream #3355): the pull is a RESERVE / ACK receipt protocol. The route reads a JSON body
  // ({ protocol: 2, action }), so the fake request carries one (pre-read stash, as the auth gate hands it over);
  // a bare EventEmitter never ends and the route would wait for the body forever.
  async function drain(body: Record<string, unknown> = { protocol: 2, action: 'reserve' }): Promise<{ protocol: number; count: number; text: string; receipt: string | null; acknowledged?: number }> {
    const req = new EventEmitter() as unknown as RouteContext['req']
    ;(req as unknown as { headers: Record<string, string> }).headers = {}
    stashPreReadBody(req, Buffer.from(JSON.stringify(body)))
    const state = { body: '' }
    const res = {
      writeHead() { return res },
      end(data?: unknown) { state.body = String(data ?? '') },
      setHeader() {},
    } as unknown as RouteContext['res']
    const handled = await tryHandleAgents({
      req, res, path: '/api/agents/orin/drain-inbox', method: 'POST',
      url: new URL('http://localhost/api/agents/orin/drain-inbox'), fedPeer: null,
    } as unknown as RouteContext, '/tmp/none')
    expect(handled).toBe(true)
    return JSON.parse(state.body)
  }

  it('a forged row is failed and never returned; a signed one is', async () => {
    const good = createAgentMessage('carol', 'orin', 'DRAIN-GOOD').id
    const forged = forge('erin', 'orin', 'DRAIN-FORGED')
    const out = await drain()
    expect(out.count).toBe(1)
    expect(out.text).toContain('DRAIN-GOOD')
    expect(out.text).not.toContain('DRAIN-FORGED')
    // Reserved, not yet delivered: only the ACK moves a row to delivered.
    expect(row(good).status).toBe('pending')
    expect(out.receipt).toMatch(/^[0-9a-f]{64}$/)
    expect((await drain({ protocol: 2, action: 'ack', receipt: out.receipt })).acknowledged).toBe(1)
    expect(row(good).status).toBe('delivered')
    expect(row(forged).status).toBe('failed')
    expect(row(forged).result).toBe(REFUSED_REASON.unsigned)
  })

  it('no key: nothing is claimed, the row stays pending', async () => {
    const id = createAgentMessage('carol', 'orin', 'DRAIN-WAIT').id
    _setInboundSigKeyForTest(null)
    const out = await drain()
    expect(out).toEqual({ protocol: 2, count: 0, text: '', receipt: null })
    expect(row(id).status).toBe('pending')
  })
})

describe('backlog summary (N1b)', () => {
  it('a forged pending row is not folded into the summary; it is failed', async () => {
    const old = Math.floor(Date.now() / 1000) - 2 * 3600
    const goodIds = Array.from({ length: 6 }, (_, i) => insertSignedTestRow({ from: 'carol', to: 'dex', content: `GOODLINE-${i}`, created_at: old - i }))
    // tick 1: the agent is away; tick 2: it is back, which is the reconnect that batches the backlog
    sent.sessionUp = false
    await runMessageRouterTick()
    const forged = forge('Evil-Sender', 'dex', 'FORGED-BACKLOG-LINE', { created_at: old - 100 })
    sent.sessionUp = true
    await runMessageRouterTick()

    expect(row(forged).status).toBe('failed')
    expect(row(forged).result).toBe(REFUSED_REASON.unsigned)
    const summary = getDb().prepare("SELECT * FROM agent_messages WHERE from_agent = 'system' AND to_agent = 'dex' AND content LIKE '[BACKLOG-SUMMARY]%'").get() as AgentMessage | undefined
    expect(summary).toBeDefined()
    expect(summary!.content).toContain('6 inter-agent message(s)')
    expect(summary!.content).toContain('GOODLINE-0')
    expect(summary!.content).not.toContain('FORGED-BACKLOG-LINE')
    expect(summary!.content.toLowerCase()).not.toContain('evil-sender')
    for (const id of goodIds) expect(row(id).status).toBe('done')
    expect(textTo('dex')).not.toContain('FORGED-BACKLOG-LINE')
  })
})

describe('federated outbound send (N1b)', () => {
  it('an unsigned row to a partner is failed and nothing is sent; a signed one is sent', async () => {
    const forged = forge('carol', 'peer/x', 'FORGED-OUTBOUND')
    const good = createAgentMessage('carol', 'peer/x', 'GOOD-OUTBOUND').id
    await deliverFederatedBatch([row(forged), row(good)], Date.now())
    expect(row(forged).status).toBe('failed')
    expect(row(forged).result).toBe(REFUSED_REASON.unsigned)
    expect(bridge.send).toHaveBeenCalledTimes(1)
    expect((bridge.send.mock.calls[0][0] as AgentMessage).id).toBe(good)
    expect(row(good).status).toBe('delivered')
  })

  it('no key: nothing is sent and the row stays pending', async () => {
    const id = createAgentMessage('carol', 'peer/x', 'WAIT-OUTBOUND').id
    _setInboundSigKeyForTest(null)
    await deliverFederatedBatch([row(id)], Date.now())
    expect(bridge.send).not.toHaveBeenCalled()
    expect(row(id).status).toBe('pending')
  })
})

describe('the refusal alert', () => {
  it('carries id, from, to and reason, and nothing of the row text or origin_note', async () => {
    const id = forge('carol', 'dex', 'SECRET-CONTENT-MARKER', { origin_note: 'SECRET-NOTE-MARKER' })
    await runMessageRouterTick()
    const a = alerts()
    expect(a).toHaveLength(1)
    expect(a[0].content).toContain(`id=${id}`)
    expect(a[0].content).toContain('from=carol')
    expect(a[0].content).toContain('to=dex')
    expect(a[0].content).toContain('reason=unsigned')
    expect(a[0].content).not.toContain('SECRET-CONTENT-MARKER')
    expect(a[0].content.toLowerCase()).not.toContain('secret-note-marker')
    // the alert is a row the server signed, so it verifies and reaches the main agent
    expect(deliveryVerdict(row(a[0].id)).ok).toBe(true)
  })

  it('a refused alert row raises no alert (loop guard)', () => {
    const id = forge('system', 'orin', `${REFUSAL_ALERT_PREFIX} id=1 from=x to=y reason=unsigned refusals=1`)
    refuseUndeliverableRow(row(id), { ok: false, reason: 'unsigned' })
    expect(row(id).status).toBe('failed')
    expect(alerts().filter((r) => r.id !== id)).toEqual([])
  })

  it('at most one alert per window; the next one carries the count since the last', () => {
    const t0 = 1_000_000_000_000
    const ids = [forge('a1', 'dex', 'x'), forge('a2', 'dex', 'x'), forge('a3', 'dex', 'x')]
    refuseUndeliverableRow(row(ids[0]), { ok: false, reason: 'unsigned' }, t0)
    refuseUndeliverableRow(row(ids[1]), { ok: false, reason: 'unsigned' }, t0 + 60_000)
    expect(alerts()).toHaveLength(1)
    expect(alerts()[0].content).toContain('refusals=1')
    refuseUndeliverableRow(row(ids[2]), { ok: false, reason: 'bad_signature' }, t0 + ALERT_WINDOW_MS + 1000)
    const a = alerts()
    expect(a).toHaveLength(2)
    expect(a[1].content).toContain('refusals=2')
    expect(a[1].content).toContain('reason=bad_signature')
    for (const id of ids) expect(row(id).status).toBe('failed')
  })

  it('a control character and a 200 character sender are sanitised in the alert and capped at 64', () => {
    const nasty = `${'x'.repeat(200)}\n\u001b[31m`
    const id = forge(nasty, 'dex\u0007', 'text')
    refuseUndeliverableRow(row(id), { ok: false, reason: 'unsigned' })
    const text = alerts()[0].content
    expect(text).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f]/)
    expect(text).not.toContain('\n')
    const from = /from=(\S*) /.exec(text)![1]
    expect(from.length).toBeLessThanOrEqual(64)
    expect(from).toMatch(/^[a-z0-9_./-]+$/)
  })

  it('no_key: no failure and no alert', () => {
    const id = createAgentMessage('carol', 'dex', 'x').id
    refuseUndeliverableRow(row(id), { ok: false, reason: 'no_key' })
    expect(row(id).status).toBe('pending')
    expect(alerts()).toEqual([])
  })
})

describe('requeue selectors take only signed rows', () => {
  it('an unsigned failed row is not put back (abandoned selector); a signed one is', () => {
    const now = Math.floor(Date.now() / 1000)
    const unsigned = forge('zed', 'dex', 'old unsigned', { status: 'failed', result: ABANDONED_SESSION_ABSENT, created_at: now - 60 })
    const signed = createAgentMessage('carol', 'dex', 'old signed').id
    markPendingMessageFailed(signed, ABANDONED_SESSION_ABSENT)
    const back = requeueAbandonedForAgent('dex', { now })
    expect(back).toContain(signed)
    expect(back).not.toContain(unsigned)
    expect(row(unsigned).status).toBe('failed')
  })

  it('an unsigned delivered row is not put back (delivered-open selector); a signed one is', () => {
    const now = Math.floor(Date.now() / 1000)
    const unsigned = forge('zed', 'dex', 'delivered unsigned', { status: 'delivered', created_at: now - 60 })
    const signed = createAgentMessage('carol', 'dex', 'delivered signed').id
    markMessageDelivered(signed)
    const back = requeueDeliveredOpenForAgent('dex', { now })
    expect(back).toContain(signed)
    expect(back).not.toContain(unsigned)
    expect(row(unsigned).status).toBe('delivered')
  })
})
