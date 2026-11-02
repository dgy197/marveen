import { createHash } from 'node:crypto'
import type Database from 'better-sqlite3'

// Card 8e800916 (N5a): fixtures for the standing-template rule on the TypeScript side.
//
// The standing route (a mail to a live standing recipient without a button) now needs two
// more things: the letter must fit a template BOUND to that address in
// store/email-standing-templates.json, and the owner must have approved the digest of that
// WHOLE file (category email_standing_templates). The Python gate decides; these helpers only
// build the same fake file and the same owner decision row the Python suites build
// (scripts/__tests__/email-send-authorize.test.py: tfile / tpl / tmpl_digest / decide_templates).
// Fake addresses and fake texts only.

export type Part = Record<string, unknown>

export interface TemplatesFile {
  version: number
  templates: Record<string, unknown>
}

/** What the owner's decision on the templates digest looks like in the approvals table. */
export type TemplatesState = 'approved' | 'rejected' | 'pending' | 'none'

export const lit = (text: string): Part => ({ lit: text })

export const tplSend = (subject: Part[], body: Part[], recipients: string[]): Record<string, unknown> => ({
  kind: 'send',
  valid_until: null,
  recipients,
  subject,
  body,
  attachments: { max: 0 },
})

export const tplForward = (body: Part[], recipients: string[], validUntil: string | null = null): Record<string, unknown> => ({
  kind: 'forward',
  valid_until: validUntil,
  recipients,
  body,
  attachments: { max: 0 },
})

export const templatesFile = (templates: Record<string, unknown>): TemplatesFile => ({ version: 1, templates })

const sortKeys = (v: unknown): unknown =>
  Array.isArray(v)
    ? v.map(sortKeys)
    : v && typeof v === 'object'
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, sortKeys((v as Record<string, unknown>)[k])]),
        )
      : v

/**
 * The digest the owner approves: sha256 of the canonical JSON of the WHOLE file (sorted keys,
 * no whitespace, non-ASCII kept), the engine's `tset.digest`.
 */
export const templatesDigest = (data: TemplatesFile): string =>
  createHash('sha256').update(JSON.stringify(sortKeys(data)), 'utf-8').digest('hex')

/** The owner's decision row on the digest of `data`. A forged status is a test input, never a real approval. */
export function decideTemplates(db: Database.Database, data: TemplatesFile, status: Exclude<TemplatesState, 'none'>): void {
  const now = "CAST(strftime('%s','now') AS INTEGER)"
  db.prepare(
    `INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at, resolved_by, content_hash)
     VALUES (hex(randomblob(6)), 'marveen', 'email_standing_templates', 'test templates file', ?, ${now}-60,
             CASE WHEN ?='pending' THEN NULL ELSE ${now} END, 'owner', ?)`,
  ).run(status, status, templatesDigest(data))
}

/** A Europe/Budapest calendar day (YYYY-MM-DD) `hours` from now; +-30 h is always a different day than today. */
export function budapestDay(hours: number): string {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Budapest' }).format(new Date(Date.now() + hours * 3_600_000))
}
