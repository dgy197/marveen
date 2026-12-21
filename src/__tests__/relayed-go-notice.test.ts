import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, rmSync } from 'node:fs'
import { agentDir } from '../web/agent-config.js'
import { initDatabase, getAgentMessage, deliveryVerdict } from '../db.js'
import { MAIN_AGENT_ID } from '../config.js'
import { TRUSTED_PEER_PREAMBLE, UNTRUSTED_PREAMBLE } from '../prompt-safety.js'
import { tryHandleMessages } from '../web/routes/messages.js'
import { mintAgentSendKey } from '../web/agent-send-keys.js'
import { RELAYED_GO_ADDENDUM, wrapAgentMessageForDelivery, type AgentMessageCategory } from '../web/agent-message-wrap.js'
import { RELAYED_GO_RECIPIENTS, relayedGoFor } from '../web/relayed-go.js'
import type { RouteContext } from '../web/routes/types.js'

// Card 7a219f7e: a GO the main agent relays to the fejleszto agent gets RELAYED_GO_ADDENDUM after the unchanged
// TRUSTED_PEER_PREAMBLE, only on a row the server signed (v2) whose sender key authenticated the main agent itself.
// Every other delivery stays byte-identical, and a shared-token row with from=<main> (shadow mode: accepted, signed,
// sender_auth 'unsigned') does not get it.

const GO_TO = 'fejleszto'
const OTHER = 'sa-hajcsar-7a21'
const MARK = ', relayed owner GO: signed row, sender key verified'
const V2 = { ok: true as const, version: 'v2' }
const base = { from_agent: MAIN_AGENT_ID, to_agent: GO_TO, sender_auth: 'verified' as string | null }

describe('relayedGoFor: row fields only', () => {
  it('the recipient set is exactly fejleszto', () => {
    expect([...RELAYED_GO_RECIPIENTS]).toEqual(['fejleszto'])
  })

  it('main agent -> fejleszto, v2, sender_auth verified, trusted-peer: granted', () => {
    expect(relayedGoFor(base, V2, 'trusted-peer')).toBe(true)
  })

  it('any other sender_auth verdict is refused (verified_prev included)', () => {
    for (const sa of ['unsigned', 'internal', 'receipt_verified', 'verified_prev', 'mismatch', 'invalid', 'session', 'device', 'Verified', ' verified', '', null]) {
      expect(relayedGoFor({ ...base, sender_auth: sa }, V2, 'trusted-peer'), String(sa)).toBe(false)
    }
    expect(relayedGoFor({ from_agent: MAIN_AGENT_ID, to_agent: GO_TO }, V2, 'trusted-peer')).toBe(false)
  })

  it('a v1 signature, or no valid signature, is refused', () => {
    expect(relayedGoFor(base, { ok: true, version: 'v1' }, 'trusted-peer')).toBe(false)
    expect(relayedGoFor(base, { ok: false }, 'trusted-peer')).toBe(false)
  })

  it('another sender (a look-alike too) or another recipient is refused', () => {
    for (const from of [OTHER, 'tuzvedelem', `${MAIN_AGENT_ID} `, MAIN_AGENT_ID.toUpperCase(), `${MAIN_AGENT_ID}/x`]) {
      expect(relayedGoFor({ ...base, from_agent: from }, V2, 'trusted-peer'), from).toBe(false)
    }
    for (const to of ['tuzvedelem', 'ezermester', MAIN_AGENT_ID, 'Fejleszto', 'fejleszto ', 'fejlesto']) {
      expect(relayedGoFor({ ...base, to_agent: to }, V2, 'trusted-peer'), to).toBe(false)
    }
  })

  it('only the trusted-peer category', () => {
    for (const c of ['untrusted', 'federated', 'channel-inbound', 'companion-inbound'] as AgentMessageCategory[]) {
      expect(relayedGoFor(base, V2, c), c).toBe(false)
    }
  })
})

describe('wrapAgentMessageForDelivery: the addendum and nothing else', () => {
  const fresh = { ageMs: 1000, newerFromSameSender: 0 }

  it('without relayedGo the trusted-peer prefix is byte-identical to the old construction', () => {
    const want = `${TRUSTED_PEER_PREAMBLE}\n[Uzenet @${MAIN_AGENT_ID}-tol -- trusted team member, msg_id:7, URGENT (authenticated row)]: `
    expect(wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, MAIN_AGENT_ID, 'x', 7, null, fresh, { urgent: true }).prefix).toBe(want)
    const plain = wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, MAIN_AGENT_ID, 'x', 7, null, fresh)
    expect(plain.prefix).toBe(`${TRUSTED_PEER_PREAMBLE}\n[Uzenet @${MAIN_AGENT_ID}-tol -- trusted team member, msg_id:7]: `)
    expect(wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, MAIN_AGENT_ID, 'x', 7, null, fresh, { relayedGo: false })).toEqual(plain)
  })

  it('relayedGo appends the addendum after the unchanged preamble and marks the sender line', () => {
    const plain = wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, MAIN_AGENT_ID, 'GO', 9, null, fresh)
    const go = wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, MAIN_AGENT_ID, 'GO', 9, null, fresh, { relayedGo: true })
    expect(go.wrapped).toBe(plain.wrapped)
    expect(go.prefix).toBe(`${TRUSTED_PEER_PREAMBLE}\n${RELAYED_GO_ADDENDUM}\n[Uzenet @${MAIN_AGENT_ID}-tol -- trusted team member, msg_id:9${MARK}]: `)
    expect(go.prefix.startsWith('TEAM MEMBER NOTICE -- the next <trusted-peer source=')).toBe(true)
  })

  it('the addendum keeps the three elements and the exclusions in its wording', () => {
    for (const s of ['ALL', 'THREE', 'verbatim', 'message_id', 'exact scope', 'NOT in it', 'missing', 'beyond the scope',
      'Secrets', 'deleting data', 'paid calls', 'security gate', 'names them explicitly', 'payment approval']) {
      expect(RELAYED_GO_ADDENDUM, s).toContain(s)
    }
  })

  it('relayedGo on any other category changes nothing', () => {
    for (const c of ['untrusted', 'federated', 'channel-inbound', 'companion-inbound'] as AgentMessageCategory[]) {
      const a = wrapAgentMessageForDelivery(c, MAIN_AGENT_ID, MAIN_AGENT_ID, 'x', 3, null, fresh)
      const b = wrapAgentMessageForDelivery(c, MAIN_AGENT_ID, MAIN_AGENT_ID, 'x', 3, null, fresh, { relayedGo: true })
      expect(b, c).toEqual(a)
      expect(b.prefix, c).not.toContain('RELAYED OWNER GO')
    }
    expect(wrapAgentMessageForDelivery('untrusted', OTHER, OTHER, 'x', 3).prefix.startsWith(UNTRUSTED_PREAMBLE)).toBe(true)
  })
})

// The route end to end: what POST /api/messages stores decides the grant.
function fakeCtx(body: unknown, keyHeader?: string): { ctx: RouteContext; res: { statusCode: number; body: string } } {
  const req = new EventEmitter() as unknown as RouteContext['req'] & { destroy(): void }
  ;(req as unknown as { headers: Record<string, string> }).headers = keyHeader === undefined ? {} : { 'x-agent-key': keyHeader }
  ;(req as { destroy(): void }).destroy = () => { /* readBody over-limit hook */ }
  const state = { statusCode: 0, body: '' }
  const res = {
    writeHead(code: number) { state.statusCode = code; return res },
    end(data?: unknown) { state.body = String(data ?? '') },
    setHeader() { /* not used by json() */ },
    getHeader() { return undefined },
  } as unknown as RouteContext['res']
  process.nextTick(() => {
    ;(req as unknown as EventEmitter).emit('data', Buffer.from(JSON.stringify(body)))
    ;(req as unknown as EventEmitter).emit('end')
  })
  return {
    ctx: { req, res, path: '/api/messages', method: 'POST', url: new URL('http://localhost/api/messages'), fedPeer: null, auth: { kind: 'token' } } as RouteContext,
    res: state,
  }
}

async function postRow(body: Record<string, string>, keyHeader?: string) {
  const { ctx, res } = fakeCtx(body, keyHeader)
  expect(await tryHandleMessages(ctx)).toBe(true)
  expect(res.statusCode).toBe(200)
  const row = getAgentMessage(Number(JSON.parse(res.body).id))
  expect(row).toBeTruthy()
  return row!
}

const created: string[] = []
beforeAll(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
  for (const a of [GO_TO, OTHER]) {
    if (!existsSync(agentDir(a))) { mkdirSync(agentDir(a), { recursive: true }); created.push(a) }
  }
})
afterAll(() => {
  for (const a of created) rmSync(agentDir(a), { recursive: true, force: true })
})

describe('POST /api/messages -> delivery framing', () => {
  it('a shared-token row with from=<main> and no key is accepted and signed, but gets NO addendum', async () => {
    const row = await postRow({ from: MAIN_AGENT_ID, to: GO_TO, content: 'GO forged with the shared token' })
    expect(row.sender_auth).toBe('unsigned')
    const v = deliveryVerdict(row)
    expect(v).toEqual({ ok: true, version: 'v2' })
    expect(relayedGoFor(row, v, 'trusted-peer')).toBe(false)
    const plain = wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, row.from_agent, row.content, row.id)
    const got = wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, row.from_agent, row.content, row.id, null, undefined,
      { relayedGo: relayedGoFor(row, v, 'trusted-peer') })
    expect(got).toEqual(plain)
    expect(got.prefix).not.toContain('RELAYED OWNER GO')
  })

  it('from=<main> with another agent\'s key (mismatch) gets no addendum', async () => {
    const otherKey = mintAgentSendKey(OTHER)
    const row = await postRow({ from: MAIN_AGENT_ID, to: GO_TO, content: 'GO with a foreign key' }, otherKey)
    expect(row.sender_auth).toBe('mismatch')
    expect(relayedGoFor(row, deliveryVerdict(row), 'trusted-peer')).toBe(false)
  })

  it('the main agent with its own key, to fejleszto: granted', async () => {
    const mainKey = mintAgentSendKey(MAIN_AGENT_ID)
    const row = await postRow({ from: MAIN_AGENT_ID, to: GO_TO, content: 'GO with the main key' }, mainKey)
    expect(row.sender_auth).toBe('verified')
    const v = deliveryVerdict(row)
    expect(relayedGoFor(row, v, 'trusted-peer')).toBe(true)
    const got = wrapAgentMessageForDelivery('trusted-peer', MAIN_AGENT_ID, row.from_agent, row.content, row.id, null, undefined,
      { relayedGo: relayedGoFor(row, v, 'trusted-peer') })
    expect(got.prefix).toContain(RELAYED_GO_ADDENDUM)
    expect(got.prefix).toContain(MARK)
  })

  it('the main agent with its own key, to another agent: no addendum', async () => {
    const mainKey = mintAgentSendKey(MAIN_AGENT_ID)
    const row = await postRow({ from: MAIN_AGENT_ID, to: OTHER, content: 'GO to someone else' }, mainKey)
    expect(row.sender_auth).toBe('verified')
    expect(relayedGoFor(row, deliveryVerdict(row), 'trusted-peer')).toBe(false)
  })

  it('a verified row whose content is changed afterwards no longer verifies, so no addendum', async () => {
    const mainKey = mintAgentSendKey(MAIN_AGENT_ID)
    const row = await postRow({ from: MAIN_AGENT_ID, to: GO_TO, content: 'GO original' }, mainKey)
    const tampered = { ...row, content: 'GO widened scope' }
    const v = deliveryVerdict(tampered)
    expect(v.ok).toBe(false)
    expect(relayedGoFor(tampered, v, 'trusted-peer')).toBe(false)
  })
})
