// HMACINBOUND1125: test-only signing, the way the server signs a row it writes (src/inbound-sig.ts).
//
// A test that rewrites a signed row (created_at, status) breaks its signature, exactly as a raw UPDATE by anyone else
// would; one that builds a row by hand has none. Those tests are about something else (order, framing), so they sign
// the row again here. The production code has no "sign an existing row" path, on purpose.
import { getDb } from '../../db.js'
import { ensureInboundSigKey, signRow, signRowV2, type SignedRowFields, type VerifiableRow } from '../../inbound-sig.js'

function key(): Buffer {
  const k = ensureInboundSigKey()
  if (!k) throw new Error('test store has no inbound signature key and cannot create one')
  return k
}

/** Re-sign rows in the test database with their current fields (all rows when no ids are given). */
export function signRowsInPlace(ids?: number[]): void {
  const db = getDb()
  const rows = (ids
    ? ids.map((id) => db.prepare('SELECT * FROM agent_messages WHERE id = ?').get(id))
    : db.prepare('SELECT * FROM agent_messages').all()) as Array<SignedRowFields | undefined>
  const upd = db.prepare('UPDATE agent_messages SET inbound_sig = ? WHERE id = ?')
  for (const r of rows) {
    if (!r) continue
    upd.run(signRow(r, key()), r.id)
    ensureLogRow(r.id)
  }
}

// Card ff5c4e91 (E10): a signed row without a delivery-log row reads as a replay, so a test row signed here gets the
// (delivered 0, allowed 1) row the server creates at signing time. INSERT OR IGNORE keeps an existing row's counts.
function ensureLogRow(id: number): void {
  getDb().prepare('INSERT OR IGNORE INTO inbound_sig_log (msg_id, delivered, allowed) VALUES (?, 0, 1)').run(id)
}

export interface TestRowInit {
  from: string
  to: string
  content: string
  status?: 'pending' | 'delivered' | 'done' | 'failed'
  created_at?: number
  origin_note?: string | null
  remote_ref?: string | null
  sender_auth?: string | null
  urgent?: number
  stop_authorized?: number
  priority?: number
  affects_current_work?: string | null
  /** 'v2' (default) is what the server writes now; 'v1' is a row from before card aa93af76. */
  version?: 'v1' | 'v2'
}

/**
 * Card aa93af76 (D4): a row written by raw INSERT and signed with the test key, for a test that needs a row the
 * delivery paths accept but does not go through createAgentMessage (a chosen created_at, status or version). The row is
 * signed over the values as stored, so it verifies exactly as a server-written one would. A test whose point is a FORGED
 * row keeps its raw INSERT: this helper is for the rows that must be accepted. Returns the row id.
 */
export function insertSignedTestRow(init: TestRowInit): number {
  const db = getDb()
  const id = Number(db.prepare(
    'INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at, origin_note, remote_ref, sender_auth, urgent, stop_authorized, priority, affects_current_work) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(
    init.from, init.to, init.content, init.status ?? 'pending', init.created_at ?? Math.floor(Date.now() / 1000),
    init.origin_note ?? null, init.remote_ref ?? null, init.sender_auth ?? null,
    init.urgent ?? 0, init.stop_authorized ?? 0, init.priority ?? 0, init.affects_current_work ?? null,
  ).lastInsertRowid)
  const stored = db.prepare('SELECT * FROM agent_messages WHERE id = ?').get(id) as unknown as VerifiableRow
  const inboundSig = init.version === 'v1' ? signRow(stored, key()) : signRowV2(stored, key())
  db.prepare('UPDATE agent_messages SET inbound_sig = ? WHERE id = ?').run(inboundSig, id)
  ensureLogRow(id)
  return id
}

/** An in-memory row with the signature the server would have stored for it. */
export function withSig<T extends SignedRowFields>(r: T): T & { inbound_sig: string } {
  return { ...r, inbound_sig: signRow(r, key()) }
}
