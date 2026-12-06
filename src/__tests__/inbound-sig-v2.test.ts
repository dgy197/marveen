// Card aa93af76 (N2): the v2 row signature (it also covers origin_note, remote_ref and sender_auth), dual v1 / v2
// acceptance, rows that are never written unsigned, the L1 backfill that keeps signatures valid, and the test-key seam.
// The key is the in-memory seam key (no key file, the live store is never read); the database is a temp file.
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { randomBytes } from 'node:crypto'

const TMP = mkdtempSync(join(tmpdir(), 'inbound-sig-v2-'))
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<object>()), STORE_DIR: TMP }))
vi.mock('../logger.js', () => {
  const l: any = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, trace: () => {}, fatal: () => {} }
  l.child = () => l
  return { logger: l }
})

const sig = await import('../inbound-sig.js')
const dbm = await import('../db.js')
const ingest = await import('../channel-coordinator/ingest.js')
const { tryHandleMessages, guardListedMessage, WITHHELD_UNVERIFIED_CONTENT } = await import('../web/routes/messages.js')
const { insertSignedTestRow } = await import('./helpers/inbound-sig.js')
import type { RouteContext } from '../web/routes/types.js'
import type { AgentMessage } from '../db.js'

const DB = join(TMP, 'test.db')
const KEY = randomBytes(32)
const db = () => dbm.getDb()
const row = (id: number) => db().prepare('SELECT * FROM agent_messages WHERE id = ?').get(id) as unknown as AgentMessage
const count = () => (db().prepare('SELECT count(*) AS n FROM agent_messages').get() as { n: number }).n
const rawInsert = (from: string, to: string, content: string) =>
  Number(db().prepare("INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at) VALUES (?, ?, ?, 'pending', ?)")
    .run(from, to, content, Math.floor(Date.now() / 1000)).lastInsertRowid)

const BASE: import('../inbound-sig.js').VerifiableRow = {
  id: 7, from_agent: 'alice', to_agent: 'bob', content: 'hello', created_at: 1000,
  stop_authorized: 0, urgent: 0, priority: 0, affects_current_work: null,
  origin_note: 'task-1', remote_ref: 'ref-1', sender_auth: 'internal',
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
})

describe('canonical forms', () => {
  it('v1 bytes are unchanged; v2 appends origin_note, remote_ref, sender_auth', () => {
    expect(sig.canonicalSignedRow(BASE)).toBe('v1:[7,"alice","bob","hello",1000,0,0,0,null]')
    expect(sig.canonicalSignedRowV2(BASE)).toBe('v2:[7,"alice","bob","hello",1000,0,0,0,null,"task-1","ref-1","internal"]')
    expect(sig.canonicalSignedRowV2({ id: 1, from_agent: 'a', to_agent: 'b', content: 'x', created_at: 5 }))
      .toBe('v2:[1,"a","b","x",5,0,0,0,null,null,null,null]')
  })

  it('v2 folds only the part before the first slash, ASCII letters only (the backfill\'s lower())', () => {
    const f = (from: string) => sig.canonicalSignedRowV2({ ...BASE, from_agent: from })
    expect(f('Peer/Agent')).toBe(f('peer/Agent'))
    expect(f('Peer/Agent')).not.toBe(f('Peer/agent'))
    expect(f('Alice')).not.toBe(f('alice'))
    expect(f('Ä/x')).toBe(f('Ä/x'))
    expect(f('Ä/x')).not.toBe(f('ä/x'))
  })
})

describe('verifyRowSig', () => {
  const v2 = (r: typeof BASE = BASE) => ({ ...r, inbound_sig: sig.signRowV2(r, KEY) })

  it('a v2 row is valid and says so; rowSigOk agrees', () => {
    const r = v2()
    expect(r.inbound_sig).toMatch(/^v2:[0-9a-f]{64}$/)
    expect(sig.verifyRowSig(r)).toEqual({ ok: true, version: 'v2' })
    expect(sig.rowSigOk(r)).toBe(true)
  })

  it('every v2 field is covered: changing any of them is bad_signature', () => {
    const r = v2()
    const changes: Array<Partial<typeof BASE>> = [
      { id: 8 }, { from_agent: 'mallory' }, { to_agent: 'carol' }, { content: 'hello!' }, { created_at: 1001 },
      { stop_authorized: 1 }, { urgent: 1 }, { priority: 1 }, { affects_current_work: 'unblocks' },
      { origin_note: 'task-2' }, { origin_note: null }, { remote_ref: 'ref-2' }, { remote_ref: null },
      { sender_auth: 'device-key' }, { sender_auth: null },
    ]
    for (const c of changes) expect(sig.verifyRowSig({ ...r, ...c }), JSON.stringify(c)).toEqual({ ok: false, reason: 'bad_signature' })
    expect(sig.rowSigOk({ ...r, origin_note: 'task-2' })).toBe(false)
  })

  it('a v1 row (old bytes) is still valid, as version v1; origin_note / remote_ref / sender_auth are not part of it', () => {
    const v1 = { ...BASE, inbound_sig: sig.signRow(BASE, KEY) }
    expect(v1.inbound_sig).toMatch(/^[0-9a-f]{64}$/)
    expect(sig.verifyRowSig(v1)).toEqual({ ok: true, version: 'v1' })
    expect(sig.verifyRowSig({ ...v1, origin_note: 'anything' })).toEqual({ ok: true, version: 'v1' })
    expect(sig.verifyRowSig({ ...v1, content: 'changed' })).toEqual({ ok: false, reason: 'bad_signature' })
  })

  it('no downgrade: a v2 MAC without its prefix is no v1 signature, and a v1 MAC with the prefix is no v2 one', () => {
    const r = v2()
    expect(sig.verifyRowSig({ ...r, inbound_sig: r.inbound_sig.slice(3) })).toEqual({ ok: false, reason: 'bad_signature' })
    const v1hex = sig.signRow(BASE, KEY)
    expect(sig.verifyRowSig({ ...BASE, inbound_sig: `v2:${v1hex}` })).toEqual({ ok: false, reason: 'bad_signature' })
  })

  it('malformed: v2 with non-hex, 63 or 65 digits, upper-case hex, a wrong prefix; also bad v1 shapes', () => {
    const hex = sig.signRow(BASE, KEY)
    for (const bad of [
      `v2:${'z'.repeat(64)}`, `v2:${hex.slice(0, 63)}`, `v2:${hex}a`, `v2:${hex.toUpperCase()}`, `V2:${hex}`, `v3:${hex}`, 'v2:',
      'zz', hex.slice(0, 62), `${hex}a`, hex.toUpperCase(), ` ${hex}`,
    ]) {
      expect(sig.verifyRowSig({ ...BASE, inbound_sig: bad }), bad).toEqual({ ok: false, reason: 'malformed' })
      expect(sig.rowSigOk({ ...BASE, inbound_sig: bad }), bad).toBe(false)
    }
    expect(sig.verifyRowSig({ ...BASE, inbound_sig: 5 as unknown as string })).toEqual({ ok: false, reason: 'malformed' })
  })

  it('unsigned: null, undefined or empty', () => {
    for (const none of [null, undefined, '']) expect(sig.verifyRowSig({ ...BASE, inbound_sig: none }), String(none)).toEqual({ ok: false, reason: 'unsigned' })
  })

  it('no_key: a well-formed signature cannot be judged without a key (seam null); an unsigned row is still unsigned', () => {
    const r = v2()
    sig._setInboundSigKeyForTest(null)
    expect(sig.verifyRowSig(r)).toEqual({ ok: false, reason: 'no_key' })
    expect(sig.verifyRowSig({ ...BASE, inbound_sig: sig.signRow(BASE, KEY) })).toEqual({ ok: false, reason: 'no_key' })
    expect(sig.verifyRowSig({ ...BASE, inbound_sig: null })).toEqual({ ok: false, reason: 'unsigned' })
    expect(sig.rowSigOk(r)).toBe(false)
  })

  it('a different key does not verify', () => {
    const r = v2()
    sig._setInboundSigKeyForTest(randomBytes(32))
    expect(sig.verifyRowSig(r)).toEqual({ ok: false, reason: 'bad_signature' })
  })
})

describe('the test-key seam', () => {
  afterEach(() => { vi.unstubAllEnvs() })

  it('is the key readInboundSigKey and ensureInboundSigKey return, for any store dir, and null / undefined switch it', () => {
    expect(sig.readInboundSigKey(TMP)).toBe(KEY)
    expect(sig.ensureInboundSigKey('/nonexistent-dir-for-the-seam-test')).toBe(KEY)
    sig._setInboundSigKeyForTest(null)
    expect(sig.readInboundSigKey(TMP)).toBeNull()
    expect(sig.ensureInboundSigKey(TMP)).toBeNull()
  })

  it('has no effect without VITEST: no key from the seam, and setting it does nothing', () => {
    const empty = mkdtempSync(join(tmpdir(), 'inbound-sig-v2-noseam-'))
    try {
      sig._resetInboundSigKeyCacheForTest()
      vi.stubEnv('VITEST', '')
      expect(sig.readInboundSigKey(empty)).toBeNull()
      sig._setInboundSigKeyForTest(null)
      vi.unstubAllEnvs()
      // the null above was ignored (VITEST was off): the seam still holds KEY
      expect(sig.readInboundSigKey(empty)).toBe(KEY)
    } finally {
      sig._resetInboundSigKeyCacheForTest()
      rmSync(empty, { recursive: true, force: true })
    }
  })
})

describe('rows the server writes are v2 and never unsigned', () => {
  it('a lone surrogate in content or origin_note (stored by SQLite as U+FFFD) still verifies after the read (review R1)', () => {
    const m = dbm.createAgentMessage('alice', 'bob', 'x\uD800y', 'n\uDC00', null, { senderAuth: 'internal' })
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: true, version: 'v2' })
  })

  it('createAgentMessage: a v2 signature over every field, valid on the stored row; deliveryVerdict says ok v2', () => {
    const m = dbm.createAgentMessage('alice', 'bob', 'hi', 'note-1', null, { senderAuth: 'internal', remoteRef: 'ref-9', urgent: true, priority: 1, affectsCurrentWork: 'unblocks' })
    const r = row(m.id)
    expect(r.inbound_sig).toBe(m.inbound_sig)
    expect(r.inbound_sig).toMatch(/^v2:[0-9a-f]{64}$/)
    expect(dbm.deliveryVerdict(r)).toEqual({ ok: true, version: 'v2' })
    // a rewrite of any of the three new fields breaks it
    for (const col of ['origin_note', 'remote_ref', 'sender_auth']) {
      db().prepare(`UPDATE agent_messages SET ${col} = 'tampered' WHERE id = ?`).run(m.id)
      expect(dbm.deliveryVerdict(row(m.id)), col).toEqual({ ok: false, reason: 'bad_signature' })
      db().prepare(`UPDATE agent_messages SET ${col} = ? WHERE id = ?`).run(({ origin_note: 'note-1', remote_ref: 'ref-9', sender_auth: 'internal' } as Record<string, string>)[col], m.id)
      expect(dbm.deliveryVerdict(row(m.id)), `${col} restored`).toEqual({ ok: true, version: 'v2' })
    }
  })

  it('claimPendingForAgent (the pull drain) returns the fields v2 covers, so a v2 row keeps its flags there', () => {
    const m = dbm.createAgentMessage('alice', 'puller', 'urgent with a note', 'note-2', null, { urgent: true, remoteRef: 'r2' })
    const [c] = dbm.claimPendingForAgent('puller', 5)
    expect([c.id, c.urgent, c.origin_note, c.remote_ref]).toEqual([m.id, 1, 'note-2', 'r2'])
    expect(sig.verifyRowSig(c)).toEqual({ ok: true, version: 'v2' })
  })

  it('createAgentMessage with a null sender_auth (MESSAGE_SENDER_AUTH=off) and no note: signed over the nulls', () => {
    const m = dbm.createAgentMessage('alice', 'bob', 'hi', null, null, { senderAuth: null })
    expect(row(m.id).sender_auth).toBeNull()
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: true, version: 'v2' })
  })

  it('createAgentMessage without a key throws and leaves no row', () => {
    sig._setInboundSigKeyForTest(null)
    const before = count()
    expect(() => dbm.createAgentMessage('alice', 'bob', 'no key')).toThrow(/key is missing/)
    expect(count()).toBe(before)
  })

  it('createAgentMessage: a signature that cannot be stored rolls the insert back and throws', () => {
    db().exec("CREATE TRIGGER aa93_no_sig_store BEFORE UPDATE OF inbound_sig ON agent_messages BEGIN SELECT RAISE(ABORT, 'no sig'); END")
    try {
      const before = count()
      expect(() => dbm.createAgentMessage('alice', 'bob', 'sig refused')).toThrow(/no sig/)
      expect(count()).toBe(before)
    } finally {
      db().exec('DROP TRIGGER aa93_no_sig_store')
    }
  })

  it('createHandoffMessage (the coordinator): a v2 row, valid under the key', () => {
    const id = ingest.createHandoffMessage('<channel source="telegram">hi</channel>')
    expect(row(id).inbound_sig).toMatch(/^v2:[0-9a-f]{64}$/)
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v2' })
  })

  it('createHandoffMessage without a key throws and leaves no row', () => {
    sig._setInboundSigKeyForTest(null)
    const before = count()
    expect(() => ingest.createHandoffMessage('no key')).toThrow(/key is missing/)
    expect(count()).toBe(before)
  })

  it('createHandoffMessage: a signature that cannot be stored is not swallowed, the insert is rolled back', () => {
    db().exec("CREATE TRIGGER aa93_no_sig_store2 BEFORE UPDATE OF inbound_sig ON agent_messages BEGIN SELECT RAISE(ABORT, 'no sig'); END")
    try {
      const before = count()
      expect(() => ingest.createHandoffMessage('sig refused')).toThrow(/no sig/)
      expect(count()).toBe(before)
    } finally {
      db().exec('DROP TRIGGER aa93_no_sig_store2')
    }
  })
})

describe('deliveryVerdict', () => {
  it('a raw INSERT is unsigned; a copied signature is bad_signature; a delivered row put back to pending is a replay', () => {
    expect(dbm.deliveryVerdict(row(rawInsert('alice', 'bob', 'forged')))).toEqual({ ok: false, reason: 'unsigned' })
    const m = dbm.createAgentMessage('alice', 'bob', 'real')
    const copy = rawInsert('alice', 'bob', 'real')
    db().prepare('UPDATE agent_messages SET inbound_sig = ? WHERE id = ?').run(m.inbound_sig, copy)
    expect(dbm.deliveryVerdict(row(copy))).toEqual({ ok: false, reason: 'bad_signature' })
    expect(dbm.markMessageDelivered(m.id)).toBe(true)
    db().prepare("UPDATE agent_messages SET status = 'pending' WHERE id = ?").run(m.id)
    expect(dbm.deliveryVerdict(row(m.id))).toEqual({ ok: false, reason: 'replay' })
  })

  it('no_key passes through; a v1 row is ok with version v1', () => {
    const v1 = insertSignedTestRow({ from: 'alice', to: 'bob', content: 'old', version: 'v1' })
    expect(dbm.deliveryVerdict(row(v1))).toEqual({ ok: true, version: 'v1' })
    sig._setInboundSigKeyForTest(null)
    expect(dbm.deliveryVerdict(row(v1))).toEqual({ ok: false, reason: 'no_key' })
  })

  it('insertSignedTestRow rows verify as v2 by default, over the values as stored', () => {
    const id = insertSignedTestRow({ from: 'alice', to: 'bob', content: 'x', origin_note: 'n', remote_ref: 'r', sender_auth: 'internal', urgent: 1, created_at: 5 })
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v2' })
    expect(row(id).created_at).toBe(5)
  })
})

describe('GET /api/messages/<id>: sig_ok is true for a v2 row', () => {
  async function getOne(id: number): Promise<any> {
    const req = new EventEmitter() as unknown as RouteContext['req']
    ;(req as unknown as { headers: Record<string, string> }).headers = {}
    const state = { body: '' }
    const res = { writeHead() { return res }, end(d?: unknown) { state.body = String(d ?? '') }, setHeader() {} } as unknown as RouteContext['res']
    const path = `/api/messages/${id}`
    expect(await tryHandleMessages({ req, res, path, method: 'GET', url: new URL(`http://localhost${path}`), fedPeer: null } as RouteContext)).toBe(true)
    return JSON.parse(state.body)
  }

  it('v2 (with note, ref and sender_auth) and v1 rows: true; a raw row and a rewritten note: false', async () => {
    const v2 = dbm.createAgentMessage('system', 'worker', 'directive', 'note', null, { remoteRef: 'r' })
    const v1 = insertSignedTestRow({ from: 'system', to: 'worker', content: 'old directive', version: 'v1' })
    const forged = rawInsert('system', 'worker', 'directive')
    expect((await getOne(v2.id)).sig_ok).toBe(true)
    expect((await getOne(v1)).sig_ok).toBe(true)
    expect((await getOne(forged)).sig_ok).toBe(false)
    db().prepare("UPDATE agent_messages SET origin_note = 'other' WHERE id = ?").run(v2.id)
    expect((await getOne(v2.id)).sig_ok).toBe(false)
  })
})

describe('L1 backfill keeps signatures valid', () => {
  const sigOf = (id: number) => row(id).inbound_sig

  it('a v2 row with a display-cased federated id: folded, signature untouched and valid', () => {
    const id = insertSignedTestRow({ from: 'Peer/Agent', to: 'worker', content: 'federated', origin_note: 'n' })
    const before = sigOf(id)
    dbm.initDatabase(DB)
    expect(row(id).from_agent).toBe('peer/Agent')
    expect(sigOf(id)).toBe(before)
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v2' })
  })

  it('a v2 row signed over the LOWER-case form (a pre-folded id) stays valid too, on the to side as well', () => {
    const id = insertSignedTestRow({ from: 'worker', to: 'Peer/Agent', content: 'outbound' })
    dbm.initDatabase(DB)
    expect(row(id).to_agent).toBe('peer/Agent')
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v2' })
  })

  it('a v1-valid display-cased row is signed again as v2 by the backfill, in the same step', () => {
    const id = insertSignedTestRow({ from: 'Peer/Agent', to: 'worker', content: 'old federated', version: 'v1' })
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v1' })
    dbm.initDatabase(DB)
    expect(row(id).from_agent).toBe('peer/Agent')
    expect(sigOf(id)).toMatch(/^v2:[0-9a-f]{64}$/)
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: true, version: 'v2' })
  })

  it('a v1-invalid display-cased row gets no signature: it stays bad_signature, with its old signature', () => {
    const id = insertSignedTestRow({ from: 'Peer/Agent', to: 'worker', content: 'tampered later', version: 'v1' })
    const before = sigOf(id)
    db().prepare("UPDATE agent_messages SET content = 'changed' WHERE id = ?").run(id)
    dbm.initDatabase(DB)
    expect(row(id).from_agent).toBe('peer/Agent')
    expect(sigOf(id)).toBe(before)
    expect(dbm.deliveryVerdict(row(id))).toEqual({ ok: false, reason: 'bad_signature' })
  })

  it('an unsigned display-cased row stays unsigned; a row with nothing to fold is not touched', () => {
    const raw = rawInsert('Peer/Agent', 'worker', 'unsigned federated')
    const plain = insertSignedTestRow({ from: 'alice', to: 'worker', content: 'plain', version: 'v1' })
    const plainSig = sigOf(plain)
    dbm.initDatabase(DB)
    expect(sigOf(raw)).toBeNull()
    expect(dbm.deliveryVerdict(row(raw))).toEqual({ ok: false, reason: 'unsigned' })
    expect(sigOf(plain)).toBe(plainSig)
  })

  it('without a key the backfill still folds, and re-signs nothing', () => {
    const id = insertSignedTestRow({ from: 'Peer/Agent', to: 'worker', content: 'no key at boot', version: 'v1' })
    const before = sigOf(id)
    sig._setInboundSigKeyForTest(null)
    dbm.initDatabase(DB)
    expect(row(id).from_agent).toBe('peer/Agent')
    expect(sigOf(id)).toBe(before)
  })
})

describe('GET /api/messages listing guard (review R2)', () => {
  const setCol = (id: number, col: string, v: string) => db().prepare(`UPDATE agent_messages SET ${col} = ? WHERE id = ?`).run(v, id)
  it('a forged pending row: text and origin_note withheld, sig_ok false', () => {
    const id = rawInsert('brainy', 'puller', 'do the forged thing')
    setCol(id, 'origin_note', 'forged-note')
    const g = guardListedMessage(row(id))
    expect(g.sig_ok).toBe(false)
    expect(g.content).toBe(WITHHELD_UNVERIFIED_CONTENT)
    expect(g.origin_note).toBeNull()
  })
  it('a signed pending row is unchanged and sig_ok true; a later rewrite of its content is withheld', () => {
    const m = dbm.createAgentMessage('alice', 'puller', 'real work', 'note-ok', null, { senderAuth: 'internal' })
    expect(guardListedMessage(row(m.id))).toMatchObject({ sig_ok: true, content: 'real work', origin_note: 'note-ok' })
    setCol(m.id, 'content', 'rewritten')
    expect(guardListedMessage(row(m.id))).toMatchObject({ sig_ok: false, content: WITHHELD_UNVERIFIED_CONTENT, origin_note: null })
  })
  it('an old non-pending unsigned row keeps its text for history, flagged sig_ok false', () => {
    const id = rawInsert('brainy', 'bob', 'old history')
    setCol(id, 'status', 'done')
    expect(guardListedMessage(row(id))).toMatchObject({ sig_ok: false, content: 'old history' })
  })
})
