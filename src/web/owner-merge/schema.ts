import type Database from 'better-sqlite3'

// Card 4e0013c8, node N3 (spec D11): the owner-merge audit trail. The
// approval_events CHECK list is closed (consumed, consume_refused,
// consumed_backfill, decided) and widening it would mean rebuilding that live
// table, so the merge's own events get a table of their own. The consume and
// its refusals stay approval_events rows. A schema addition, not a migration:
// CREATE ... IF NOT EXISTS on every start, nothing else is touched; after a
// rollback the table stays and nobody reads it.
//
// Takes the handle so it does not import db.ts (db.ts calls it from initDatabase).

export const OWNER_MERGE_EVENTS = ['requested', 'merge_started', 'merge_done', 'merge_refused', 'merge_failed'] as const
export type OwnerMergeEventName = (typeof OWNER_MERGE_EVENTS)[number]

export function ensureOwnerMergeSchema(db: Database.Database): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS owner_merge_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      approval_id TEXT NOT NULL,
      event TEXT NOT NULL CHECK(event IN ('requested','merge_started','merge_done','merge_refused','merge_failed')),
      reason TEXT,
      actor TEXT,
      ref TEXT,
      created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER))
    )
  `)
  db.exec('CREATE INDEX IF NOT EXISTS idx_owner_merge_events_approval ON owner_merge_events(approval_id, id)')
}
