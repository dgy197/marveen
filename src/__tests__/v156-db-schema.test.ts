// Card ff8723f2 (B1): the v1.56.0 schema additions come in through initDatabase and stay idempotent.
// initDatabase runs on every dashboard start, on every script that opens the database and, in the tests, many times
// per process; a table or column the upstream added without IF NOT EXISTS / try-ALTER would kill the second start.
// This runs it twice on an EMPTY temporary database (never a copy of store/*.db) and checks what the merge must bring.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { initDatabase, getDb, reserveInboxForAgent, acknowledgeInboxForAgent, claimPendingForAgent } from '../db.js'

// The seven tables the upstream added.
const NEW_TABLES = [
  'inbox_delivery_leases',
  'promises',
  'action_log',
  'schedule_change_specs',
  'voice_action_specs',
  'approval_telegram_posts',
  'approval_telegram_state',
]

// Our own security tables and columns: the merge must not lose any of them.
const OUR_TABLES = ['inbound_sig_log', 'approval_server_filed', 'approvals', 'approval_events', 'approval_generic_buttons', 'approval_owner_resolutions']
const OUR_COLUMNS: Array<[string, string]> = [
  ['agent_messages', 'sender_auth'],
  ['agent_messages', 'inbound_sig'],
  ['inbound_sig_log', 'abandon_credit'],
  ['inbound_sig_log', 'allowed'],
]

const NEW_COLUMNS: Array<[string, string]> = [
  ['kanban_cards', 'wait_kind'],
  ['kanban_cards', 'wait_note'],
  ['kanban_cards', 'wait_until'],
  ['vault_web_logins', 'extra_selector'],
  ['vault_web_logins', 'extra_label'],
  ['vault_web_logins', 'start_url'],
  ['vault_web_logins', 'last_reason'],
]

const NEW_INDEXES = [
  'idx_inbox_delivery_leases_recipient',
  'idx_promises_status_due',
  'idx_action_log_ts',
  'idx_action_log_dedup',
  'idx_approval_telegram_posts_message',
  'idx_approval_telegram_posts_update',
]

let dir: string
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'v156-db-schema-')) })
afterAll(() => {
  try { getDb().close() } catch { /* already closed */ }
  rmSync(dir, { recursive: true, force: true })
})

function schema(): { objects: string[]; columns: Record<string, string[]> } {
  const db = getDb()
  const rows = db.prepare("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all() as Array<{ type: string; name: string }>
  const columns: Record<string, string[]> = {}
  for (const r of rows.filter((x) => x.type === 'table')) {
    columns[r.name] = (db.prepare(`PRAGMA table_info("${r.name}")`).all() as Array<{ name: string }>).map((c) => c.name)
  }
  return { objects: rows.map((r) => `${r.type}:${r.name}`), columns }
}

describe('initDatabase with the v1.56.0 schema', () => {
  it('runs twice on an empty database without error, and the second run changes nothing', () => {
    const path = join(dir, 'empty.db')
    expect(() => initDatabase(path)).not.toThrow()
    const first = schema()
    expect(() => initDatabase(path)).not.toThrow()
    const second = schema()
    expect(second.objects).toEqual(first.objects)
    expect(second.columns).toEqual(first.columns)
  })

  it('has the seven new tables, the new columns and the new indexes', () => {
    const { objects, columns } = schema()
    for (const t of NEW_TABLES) expect(objects, `table ${t}`).toContain(`table:${t}`)
    for (const [t, c] of NEW_COLUMNS) expect(columns[t], `${t}.${c}`).toContain(c)
    for (const i of NEW_INDEXES) expect(objects, `index ${i}`).toContain(`index:${i}`)
  })

  it('keeps our own security tables and columns', () => {
    const { objects, columns } = schema()
    for (const t of OUR_TABLES) expect(objects, `table ${t}`).toContain(`table:${t}`)
    for (const [t, c] of OUR_COLUMNS) expect(columns[t], `${t}.${c}`).toContain(c)
  })

  it('seeds no row into the new tables (a new feature starts empty)', () => {
    const db = getDb()
    for (const t of NEW_TABLES) {
      const n = (db.prepare(`SELECT count(*) AS n FROM "${t}"`).get() as { n: number }).n
      expect(n, t).toBe(0)
    }
  })

  it('the new inbox reserve/ack functions answer on an empty queue', () => {
    expect(reserveInboxForAgent('nobody', 10)).toEqual({ messages: [], receipt: null })
    expect(acknowledgeInboxForAgent('nobody', 'not-a-receipt')).toBe(0)
    expect(acknowledgeInboxForAgent('nobody', 'a'.repeat(64))).toBe(0)
  })

  it('a reserved row carries the same columns as a claimed one (origin_note, remote_ref, sender_auth)', () => {
    // The drain frames each row from these columns; a reserve that dropped one would hand the agent a row without
    // its sender verdict. Compare the two paths on identical rows.
    const db = getDb()
    const ins = db.prepare(
      "INSERT INTO agent_messages (from_agent, to_agent, content, status, created_at, origin_note, remote_ref, sender_auth) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)",
    )
    const now = Math.floor(Date.now() / 1000)
    ins.run('someone', 'reserve-target', 'hello', now, 'a note', 'ref-1', 'agent-key')
    ins.run('someone', 'claim-target', 'hello', now, 'a note', 'ref-1', 'agent-key')
    const reserved = reserveInboxForAgent('reserve-target', 10)
    expect(reserved.messages).toHaveLength(1)
    expect(reserved.receipt).not.toBeNull()
    const claimed = claimPendingForAgent('claim-target', 10)
    expect(claimed).toHaveLength(1)
    for (const col of ['origin_note', 'remote_ref', 'sender_auth'] as const) {
      expect(reserved.messages[0][col], col).toBe(claimed[0][col])
      expect(reserved.messages[0][col], col).not.toBeNull()
    }
    expect(Object.keys(reserved.messages[0]).sort()).toEqual(Object.keys(claimed[0]).sort())
  })
})
