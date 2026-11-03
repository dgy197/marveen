import { readFileSync } from 'node:fs'
import { join } from 'node:path'

// card e057e7bf N1: the shared `ledger_recipients` vectors of scripts/hooks/mail-tool-action-cases.json
// (attendee and forward / redirect addresses measured against the recipient ledger). The block is read
// by email-send-gate.test.ts (JS gateDecision and collector), mail-tool-action-conformance.test.ts (the
// JS and python collector twins) and scripts/__tests__/email-approval-gate.test.py (the python hook).
// Not a test file itself: no tests run from here.

// `reader` (card e057e7bf R2): a calendar reader (list_events); the python hook never reaches it
// card cd5dfa13 R2: `invite` (draft_invite) and `meetmail` (compose_meeting_mail) are calendar-like names the classifier calls a
// draft; `insert` (insert_event) is a pure calendar fallback (the classifier says nothing). The python hook reaches none of them.
export type LedgerGroup = 'flat' | 'fallback' | 'manage' | 'reader' | 'insert' | 'invite' | 'meetmail'
type Gen =
  | { kind: 'nest'; depth: number; leaf: unknown }
  | { kind: 'wide'; key: string; count: number; item: string }
  | { kind: 'long_json'; key: string; chars: number }
type Built = { input?: unknown; gen?: Gen }

export type LedgerDecisionRow = Built & {
  label: string
  groups: LedgerGroup[]
  js: string | null
  addresses?: string[]
  py?: string | null
  py_addresses?: string[]
  note?: string
}
export type LedgerSingleRow = {
  label: string
  tool: string
  input: Record<string, unknown>
  js: string | null
  addresses?: string[]
  action?: 'send' | 'draft' | null
}
// `shown` (card e057e7bf R1): the displayed unparseable pieces, in order, when the row pins the display
// (a NaN / Infinity / number inside an object reads the same in both twins)
export type LedgerGathererRow = Built & {
  label: string
  addresses: string[]
  unparseable: boolean
  over_limit: boolean
  shown?: string[]
  // card e057e7bf R2: run the collector in calendar-like mode (the to / cc / bcc ... keys at any depth)
  calendar_like?: boolean
  // card cd5dfa13 R3: run the collector in draft-like mode (recipient keys at any depth, GraphQL strings)
  draft_like?: boolean
}
// card e057e7bf R2: a tool name and whether the calendar-like predicate (calendarLikeTool /
// calendar_like_tool, no verb exemption) says the attendee and recipient measurement runs on it
export type CalendarToolRow = { tool: string; calendar_like: boolean }
export type LedgerVectors = {
  known: string[]
  tools: Record<LedgerGroup, { name: string; base: Record<string, unknown> }>
  decisions: LedgerDecisionRow[]
  singles: LedgerSingleRow[]
  gatherer: LedgerGathererRow[]
  calendar_tools: CalendarToolRow[]
}

export const EXTRACT_DIR = join(__dirname, '..', '..', 'scripts', 'hooks')
export const LR = (JSON.parse(readFileSync(join(EXTRACT_DIR, 'mail-tool-action-cases.json'), 'utf-8')) as {
  ledger_recipients: LedgerVectors
}).ledger_recipients

// A `gen` row is built here (a 13-deep nest, 5001 items and a 100001-character string are too big for the
// fixture file): nest wraps the leaf in `depth` single-key objects, wide is one key holding `count` copies
// of `item`, long_json is one key holding a JSON-looking string of exactly `chars` characters.
export function ledgerInput(row: Built): Record<string, unknown> {
  const g = row.gen
  if (!g) return JSON.parse(JSON.stringify(row.input)) as Record<string, unknown>
  if (g.kind === 'nest') {
    let v: unknown = JSON.parse(JSON.stringify(g.leaf))
    for (let i = 0; i < g.depth; i++) v = { a: v }
    return v as Record<string, unknown>
  }
  if (g.kind === 'wide') return { [g.key]: Array.from({ length: g.count }, () => g.item) }
  return { [g.key]: '{' + ' '.repeat(g.chars - 2) + '}' }
}
