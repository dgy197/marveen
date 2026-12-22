import { describe, it, expect } from 'vitest'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
// @ts-expect-error -- plain .mjs hook script, no types
import { FILE_SHAPE, FORWARD_WALK_MAX_NODES, NAME_SHAPE, exemptionClass, gateDecision, hasForwardKey, hasForwardKeyName, isLabelFolderTool, isPlainDraft, isReadAction, MAIL_ENDPOINT_TABLE, mailEndpointWrite, mailRuleForward as mailRuleForwardJs, mailToolAction, manageEmailOpClosed, manageEmailOpKey, manageEmailOpOutbound } from '../../scripts/email-send-gate.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import * as gateNs from '../../scripts/email-send-gate.mjs'
import { LR, ledgerInput } from './ledger-recipient-vectors.js'

// graph-forward N1b (spec G1-G7): the mail tools are recognised by their
// ACTION, whatever the server name or version prefix. The gap it closes: the
// gates knew a fixed list of NAMES, so a sub-agent could send through
// mcp__gmail-v2__v2_send_draft or __v2_reply_all with no gate at all, and
// v2_draft_email skipped the ledger check.
//
// The same rules live twice: mailToolAction here (the sub-agent hard gate) and
// mail_tool_action in scripts/hooks/email_extract.py (the main agent's approval
// and copy gates). This file binds the two on the shared vectors
// (scripts/hooks/mail-tool-action-cases.json): every case and every classifier
// edge goes through BOTH and must equal the expected class; a fix applied to
// one copy only fails here. The python gates themselves run the same cases in
// scripts/__tests__/mail-tool-action.test.py.

const ROOT = join(__dirname, '..', '..')
const GATE = join(ROOT, 'scripts', 'email-send-gate.mjs')
const EXTRACT_DIR = join(ROOT, 'scripts', 'hooks')
type Expected = 'send' | 'draft' | 'nonsend'
const VECTORS = JSON.parse(readFileSync(join(EXTRACT_DIR, 'mail-tool-action-cases.json'), 'utf-8')) as {
  cases: Array<{ name: string; tool: string; input: Record<string, unknown>; expected: Expected }>
  // `input` is optional: present = the input-aware call (create_rule / create_filter), absent = name only
  classifier_edges: Array<{ tool: unknown; input?: unknown; expected: 'send' | 'draft' | null; note: string }>
}
const AS_CLASS: Record<Expected, 'send' | 'draft' | null> = { send: 'send', draft: 'draft', nonsend: null }

// One python process for every call: stdin carries [name, hasInput, input] triples, stdout the classes.
function pythonActions(calls: Array<[unknown, boolean, unknown]>): Array<string | null> {
  const out = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import mail_tool_action
print(json.dumps([mail_tool_action(n, i) if h else mail_tool_action(n) for n, h, i in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(calls) })
  return JSON.parse(out.trim())
}

// the JS side of one edge: input-aware when the edge carries an input
const jsEdgeAction = (e: { tool: unknown; input?: unknown }) =>
  'input' in e ? mailToolAction(e.tool as string, e.input) : mailToolAction(e.tool as string)

const RECIPIENT_FIELDS = ['to', 'cc', 'bcc', 'recipients', 'recipient', 'recipient_email']
const hasRecipient = (input: Record<string, unknown>) =>
  RECIPIENT_FIELDS.some((f) => input[f] !== undefined && input[f] !== null && input[f] !== '')

describe('mail-tool action: python and JS agree with the shared contract', () => {
  const caseNames = VECTORS.cases.map((c) => c.tool)
  const py = pythonActions([
    ...VECTORS.cases.map((c): [unknown, boolean, unknown] => [c.tool, false, null]),
    ...VECTORS.classifier_edges.map((e): [unknown, boolean, unknown] => [e.tool, 'input' in e, e.input ?? null]),
  ])

  VECTORS.cases.forEach((c, i) => {
    it(`${c.tool} -> ${c.expected}`, () => {
      expect(mailToolAction(c.tool), 'JS').toBe(AS_CLASS[c.expected])
      expect(py[i], 'python').toBe(AS_CLASS[c.expected])
    })
  })

  VECTORS.classifier_edges.forEach((e, i) => {
    it(`edge ${JSON.stringify(e.tool)} -> ${e.expected} (${e.note})`, () => {
      expect(jsEdgeAction(e), 'JS').toBe(e.expected)
      expect(py[caseNames.length + i], 'python').toBe(e.expected)
    })
  })

  it('the lists are non-trivial in every class', () => {
    for (const cls of ['send', 'draft', 'nonsend']) {
      expect(VECTORS.cases.some((c) => c.expected === cls), cls).toBe(true)
    }
    expect(VECTORS.classifier_edges.length).toBeGreaterThanOrEqual(20)
  })
})

// card 2f835ee4 r5 (AC1-AC7): the manage_email multiplexer is classified by its OPERATION. One
// normalisation (ASCII-whitespace strip, ASCII lower-case, "-" and "_" removed, exact match on
// send / reply / replyall / forward) lives twice: manageEmailOpOutbound here and
// manage_email_op_outbound in email_extract.py. Every row of the manage_email_ops block goes
// through BOTH, and the sub-agent gate and the python entry points must follow.
const OPS = (VECTORS as unknown as { manage_email_ops: Array<{ op: unknown; outbound: boolean; closed?: boolean; note: string }> })
  .manage_email_ops

function pythonOps(ops: unknown[]): boolean[][] {
  const out = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import manage_email_op_outbound, manage_email_op_closed
print(json.dumps([[manage_email_op_outbound(o), manage_email_op_closed(o)] for o in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(ops) })
  return JSON.parse(out.trim())
}

describe('manage_email operations: python and JS agree on the shared block', () => {
  // Rows plus non-string values: neither side may throw, neither takes them for outbound.
  const NON_STRINGS: unknown[] = [null, 123, ['send'], { op: 'send' }, true]
  const py = pythonOps([...OPS.map((r) => r.op), ...NON_STRINGS])

  it('the block is non-trivial: >= 20 rows, outbound and not', () => {
    expect(OPS.length).toBeGreaterThanOrEqual(20)
    expect(new Set(OPS.map((r) => r.outbound))).toEqual(new Set([true, false]))
  })

  OPS.forEach((r, i) => {
    it(`${JSON.stringify(r.op)} -> outbound=${r.outbound} (${r.note})`, () => {
      expect(manageEmailOpOutbound(r.op), 'JS').toBe(r.outbound)
      expect(py[i][0], 'python').toBe(r.outbound)
    })
    // card d8d3441e: the closed rule (outbound OR unreadable), same row, both twins
    const closed = r.closed ?? r.outbound
    it(`${JSON.stringify(r.op)} -> closed=${closed} (${r.note})`, () => {
      expect(manageEmailOpClosed(r.op), 'JS').toBe(closed)
      expect(py[i][1], 'python').toBe(closed)
    })
  })

  it('card d8d3441e: the block pins closed on missing-like and non-string operations', () => {
    expect(OPS.some((r) => r.op === null && r.closed === true)).toBe(true)
    expect(OPS.some((r) => Array.isArray(r.op) && r.closed === true)).toBe(true)
    expect(OPS.some((r) => typeof r.op === 'number' && r.closed === true)).toBe(true)
    expect(OPS.some((r) => r.op === 'search' && r.closed === false)).toBe(true)
    expect(manageEmailOpClosed(undefined)).toBe(true)
    expect(manageEmailOpClosed(['send'])).toBe(true)
  })

  NON_STRINGS.forEach((v, i) => {
    it(`a non-string operation ${JSON.stringify(v)} is not outbound and does not throw`, () => {
      expect(manageEmailOpOutbound(v)).toBe(false)
      expect(py[OPS.length + i][0]).toBe(false)
      expect(py[OPS.length + i][1]).toBe(true)
    })
  })

  it('the key strips ASCII whitespace only: NBSP and BOM stay (trim() would take them)', () => {
    expect(manageEmailOpKey(' Re-Ply_ALL\t')).toBe('replyall')
    expect(manageEmailOpKey(' send')).toBe(' send')
    expect(manageEmailOpKey('send\ufeff')).toBe('send\ufeff')
    expect(manageEmailOpKey('İ')).toBe('İ')
  })

  it('AC3: nothing a gate took for outbound before the change is narrower now', () => {
    // The pre-r5 JS set was lower-case only (no strip, no separator drop); the approval gate's
    // aliases add "reply_all" and "-" for "_". Spelled out, not imported.
    const PRE_R5 = ['send', 'reply', 'replyall', 'forward', 'reply_all']
    for (const base of PRE_R5) {
      for (const form of [base, base.toUpperCase(), base.replace('_', '-'), ` ${base} `]) {
        expect(manageEmailOpOutbound(form), form).toBe(true)
      }
    }
  })

  it('timing: a 50 000 character operation string is judged in well under a second', () => {
    const t0 = Date.now()
    for (const op of [' '.repeat(50_000) + 'x', 'x'.repeat(50_000), '_'.repeat(50_000), ' '.repeat(50_000)]) {
      manageEmailOpOutbound(op)
    }
    expect(Date.now() - t0).toBeLessThan(1000)
  })
})

describe('manage_email operations: the sub-agent gate follows the block', () => {
  const ME = 'mcp__google-workspace__manage_email'
  OPS.forEach((r) => {
    // card d8d3441e: the closed rule (outbound OR unreadable) decides, same row as the twins
    const closed = r.closed ?? r.outbound
    // deny kept, now refused earlier as header injection (card 4407c5bb): an operation with a line break character
    // (CR, LF, VT, FF, U+0085, U+2028, U+2029) is refused by the header check before the draft-required rule
    const lineBreak = typeof r.op === 'string' && [0x0a, 0x0d, 0x0b, 0x0c, 0x85, 0x2028, 0x2029].some((cp) => (r.op as string).includes(String.fromCharCode(cp)))
    const expectedKind = lineBreak ? 'header-injection' : 'draft-required'
    it(`${JSON.stringify(r.op)}: ${closed ? expectedKind : 'passes'}`, () => {
      const v = gateDecision(ME, { operation: r.op, to: ['a@b.hu'], body: 'Kedves Ugyfelunk!' }, () => true)
      if (lineBreak) {
        expect(closed, 'a line-break row stays a deny').toBe(true)
        expect(v).toMatchObject({ deny: true, kind: 'header-injection' })
      } else {
        expect(v).toEqual(closed ? { deny: true, kind: 'draft-required' } : { deny: false })
      }
    })
  })

  it('AC5: reply_all with draft:true passes for a sourced recipient, an unsourced one is denied', () => {
    for (const op of ['reply', 'reply_all', 'REPLY-ALL']) {
      expect(gateDecision(ME, { operation: op, draft: true, to: ['a@b.hu'] }, () => true), op).toEqual({ deny: false })
      expect(gateDecision(ME, { operation: op, draft: 'true', to: ['a@b.hu'] }, () => true), op).toEqual({ deny: false })
      expect(gateDecision(ME, { operation: op, draft: true, to: ['a@b.hu'] }, () => false).kind, op)
        .toBe('unverified-recipient')
      expect(gateDecision(ME, { operation: op, draft: 'yes', to: ['a@b.hu'] }, () => true).kind, op)
        .toBe('draft-required')
    }
  })

  it('a missing or non-string operation is closed: address check + draft rule (card d8d3441e)', () => {
    for (const v of [undefined, null, 123, {}, true, ['reply_all'], ['send']]) {
      expect(gateDecision(ME, { operation: v, to: ['a@b.hu'] }, () => true), String(v))
        .toEqual({ deny: true, kind: 'draft-required' })
      expect(gateDecision(ME, { operation: v, draft: true, to: ['a@b.hu'] }, () => false).kind, String(v))
        .toBe('unverified-recipient')
    }
  })
})

/** Vector class 'draft', but ranked as a send by the (stricter) name classifier: Brainy 4952. */
const STRICTER_THAN_VECTOR = new Set(['mcp__gmail__create_draft_reply'])

describe('sub-agent hard gate (gateDecision) on every case', () => {
  const allVerified = () => true
  const noneVerified = () => false

  VECTORS.cases.forEach((c) => {
    it(`${c.tool}: ${c.expected}`, () => {
      const ok = gateDecision(c.tool, c.input, allVerified)
      const bad = gateDecision(c.tool, c.input, noneVerified)
      if (c.expected === 'send') {
        // unconditional: the ledger does not matter, and never the draft wording
        expect(ok.deny).toBe(true)
        expect(bad.deny).toBe(true)
        expect(ok.kind).not.toBe('unverified-recipient')
        expect(ok.kind).not.toBe('draft-required')
      } else if (STRICTER_THAN_VECTOR.has(c.tool)) {
        // Brainy 4952: the name classifier merged from v1.45.0 ranks a "...reply" on a gmail server as a
        // connector send, which this gate denies unconditionally. Proof it is not looser than the vector's
        // 'draft' class: it denies in the cases where the draft class denies (a bad ledger) AND where it
        // does not (all verified); nothing the vector lets through is let through here.
        expect(ok.deny).toBe(true)
        expect(bad.deny).toBe(true)
        expect(ok.kind).toBe('connector-send')
      } else if (c.expected === 'draft') {
        expect(ok).toEqual({ deny: false })
        if (hasRecipient(c.input)) {
          expect(bad.deny).toBe(true)
          expect(bad.kind).toBe('unverified-recipient')
        } else {
          expect(bad).toEqual({ deny: false })
        }
      } else {
        expect(ok).toEqual({ deny: false })
        expect(bad).toEqual({ deny: false })
      }
    })
  })

  it('the names the old patterns knew keep their old kind (G6)', () => {
    expect(gateDecision('mcp__gmail__send_email', {}, () => true).kind).toBe('send_email')
    expect(gateDecision('mcp__claude_ai_Gmail__send_message', {}, () => true).kind).toBe('connector-send')
    // v1.45.0 names send_draft itself: the same unconditional deny as the action classifier gave
    // (Brainy 4952: the stricter-or-equal classification stays), under the kind 'send-draft'.
    expect(gateDecision('mcp__gmail-v2__v2_send_draft', { draftId: 'd' }, () => true)).toEqual({ deny: true, kind: 'send-draft' })
  })

  it('a new draft tool ledger-checks every recipient field, like the old draft tools', () => {
    const verdict = gateDecision('mcp__gmail-v2__v2_draft_email',
      { to: ['ok@x.hu'], cc: 'nincs@x.hu', body: 'b' }, (a: string) => a === 'ok@x.hu')
    expect(verdict).toEqual({ deny: true, kind: 'unverified-recipient', addresses: ['nincs@x.hu'] })
  })

  it('a label / filter creation (not a draft since card 6151bb4d) with no recipient is not blocked', () => {
    expect(gateDecision('mcp__gmail__create_label', { name: 'Ugyfel' }, () => false)).toEqual({ deny: false })
    expect(gateDecision('mcp__gmail__create_filter', { criteria: { subject: 'invoice' }, action: { addLabelIds: ['L1'] } }, () => false)).toEqual({ deny: false })
    expect(mailToolAction('mcp__gmail__create_label')).toBe(null)
    // rule / filter: name only is a draft (fail-closed), the clean input lowers it to null
    expect(mailToolAction('mcp__gmail__create_filter')).toBe('draft')
    expect(mailToolAction('mcp__gmail__create_filter', { criteria: { subject: 'invoice' } })).toBe(null)
    // forwarding anywhere (case-insensitive key, nested, any value) makes it a send (card 6151bb4d r2)
    expect(mailToolAction('mcp__gmail__create_filter', { action: { Forward: '' } })).toBe('send')
    expect(mailToolAction('mcp__ms365__create-rule', { actions: { redirectTo: [] } })).toBe('send')
    expect(gateDecision('mcp__ms365__create-rule', { to: ['nincs@x.hu'], actions: { forwardTo: ['nincs@x.hu'] } },
      () => false)).toEqual({ deny: true, kind: 'mail-rule-forward' })
    // the walk is bounded: too deep or too wide is "has a forward key" (fail-closed)
    let deep: Record<string, unknown> = { a: 1 }
    for (let i = 0; i < 40; i++) deep = { n: deep }
    expect(hasForwardKey(deep)).toBe(true)
    expect(hasForwardKey({ list: Array.from({ length: 6000 }, (_, i) => i) })).toBe(true)
    expect(hasForwardKey({ list: [1, 2, { x: 'y' }] })).toBe(false)
    expect(hasForwardKey('forward')).toBe(true)
    expect(hasForwardKey(null)).toBe(true)
    // the draft path itself stays gated
    expect(gateDecision('mcp__gmail__create_draft', { to: ['nincs@x.hu'] }, () => false).deny).toBe(true)
  })
})

describe('gate script entrypoint (spawned, no network)', () => {
  const run = (args: string[], payload: unknown) => {
    const out = execFileSync(process.execPath, [GATE, ...args], {
      input: JSON.stringify(payload),
      timeout: 15_000,
      env: { ...process.env },
    }).toString()
    return out ? JSON.parse(out) : null
  }

  it('v2_send_draft gets the governance deny', () => {
    const res = run([], { tool_name: 'mcp__gmail-v2__v2_send_draft', tool_input: { draftId: 'draft-7' } })
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny')
    expect(res.hookSpecificOutput.permissionDecisionReason).toContain('governance hard-gate')
  })

  it('the thread-reply capability never narrows an action-recognised send', () => {
    const res = run(['--allow-thread-reply'], {
      tool_name: 'mcp__gmail-v2__v2_reply_all',
      tool_input: { threadId: 't1', messageId: 'msg-42', to: ['partner@ceg.hu'], body: 'Kedves Partner!' },
    })
    expect(res.hookSpecificOutput.permissionDecision).toBe('deny')
    expect(res.hookSpecificOutput.permissionDecisionReason).toContain('governance hard-gate')
    expect(res.hookSpecificOutput.permissionDecisionReason).not.toContain('szal-kapu')
  })

  it('a read and a channel reply pass (empty stdout, exit 0)', () => {
    expect(run([], { tool_name: 'mcp__gmail__search_emails', tool_input: { query: 'x' } })).toBeNull()
    expect(run([], { tool_name: 'mcp__plugin_telegram_telegram__reply', tool_input: { chat_id: '1', text: 'Szia' } }))
      .toBeNull()
  })
})

// card 6151bb4d: the name-by-verb fallback must not close channel servers and
// non-draft "create_*" tools, and must keep closing every real mail send/draft.
describe('mail-tool fallback narrowing (card 6151bb4d)', () => {
  const verified = (a: string) => a === 'known@example.com'
  const input = { to: ['invented@example.com'], operation: 'send' }
  const channel = [
    'mcp__slack__send_message', 'mcp__slack__reply', 'mcp__Slack__forward',
    'mcp__ms365__send-chat-message', 'mcp__ms365__reply-to-chat-message',
    'mcp__ms365-v2__send-channel-message', 'mcp__ms365__send-my-activity-notification',
    'mcp__plugin_discord_discord__reply', 'mcp__plugin_discord_discord__send_message',
    'mcp__plugin_telegram_telegram__send_message', 'mcp__plugin_telegram_telegram__reply',
  ]
  const nonDraftCreate = [
    'mcp__gmail__create_label', 'mcp__gmail__create_folder',
    'mcp__gmail__create_contact', 'mcp__gmail__create_task', 'mcp__gmail__list_new_emails',
    'mcp__gmail__get_new_messages', 'mcp__google-drive__createGoogleDoc', 'mcp__gmail__v2get_draft', 'mcp__gmail__xdelete_draft',
  ]
  const stillGated: Array<[string, string]> = [
    ['mcp__gmail__create_draft', 'unverified-recipient'], ['mcp__gmail__createDraft', 'unverified-recipient'],
    ['mcp__gmail__create_message', 'unverified-recipient'], ['mcp__gmail__create_mail', 'unverified-recipient'],
    ['mcp__ms365__create-reply-all-draft', 'unverified-recipient'],
    ['mcp__harder-mail__send_mail', 'connector-send'], ['mcp__ms365__send-mail', 'mail-tool-send'],
    ['mcp__slack__send_email', 'mail-tool-send'], ['mcp__slack-mail__sendMail', 'mail-tool-send'],
    ['mcp__ms365_mail__send-chat-message', 'mail-tool-send'],
    ['mcp__gmail-v2__v2_send_draft', 'mail-tool-send'], ['mcp__gmail__v2get_send_as', 'mail-tool-send'],
  ]

  it('channel servers are not mail: the gate lets them through, even with a recipient field', () => {
    for (const t of channel) {
      expect(mailToolAction(t), t).toBe(null)
      expect(gateDecision(t, input, verified).deny, t).toBe(false)
    }
  })

  it('create / get / delete without a mail noun is no draft', () => {
    for (const t of nonDraftCreate) {
      expect(mailToolAction(t, input), t).toBe(null)
      expect(gateDecision(t, input, verified).deny, t).toBe(false)
    }
  })

  it('create is a draft by default: appointment, entry, rsvp, response, answer are ledger-checked', () => {
    for (const t of ['create_appointment', 'create_calendar_entry', 'create_rsvp', 'create_response',
      'create_answer', 'create_contact_invite', 'create_new_email'].map((n) => `mcp__google-calendar__${n}`)) {
      expect(mailToolAction(t, input), t).toBe('draft')
      expect(gateDecision(t, input, verified).deny, t).toBe(true)
      expect(gateDecision(t, { to: ['known@example.com'] }, verified).deny, t).toBe(false)
    }
  })

  it('a filter / rule write with an address in its input is a forward: denied even for a known address', () => {
    const t = 'mcp__google-calendar__create_filter_from_template'
    for (const inp of [input, { to: ['known@example.com'] }]) {
      const d = gateDecision(t, inp, verified)
      expect(d.deny, t).toBe(true)
      expect(d.kind, t).toBe('mail-rule-forward')
    }
  })

  // card 6151bb4d r2 (B2, B3): a rule / filter write whose input forwards is DENIED outright
  // (kind mail-rule-forward), the five shapes the review found plus the key / value / JSON rules.
  const forwardShapes: Array<[string, Record<string, unknown>]> = [
    ['stringified JSON with a forward key', { body: JSON.stringify({ forwardTo: 'x' }) }],
    ['stringified JSON, key hidden by a unicode escape', { body: '{"\\u0066orwardTo": 1}' }],
    ['double-encoded JSON', { body: JSON.stringify(JSON.stringify({ redirectTo: 1 })) }],
    ['Sieve redirect', { script: 'require ["copy"]; redirect :copy "x@y.hu";' }],
    ['actions list, type forward', { actions: [{ type: 'forward', address: 'x@y.hu' }] }],
    ['autoForward key', { actions: { autoForward: 'x@y.hu' } }],
    ['dotted action.forward key', { 'action.forward': 'x@y.hu' }],
    ['forwardTo', { forwardTo: ['a@b.hu'] }],
    ['redirectTo nested', { actions: { redirectTo: [{ emailAddress: { address: 'a@b.hu' } }] } }],
    ['forwardAsAttachmentTo, empty', { actions: { forwardAsAttachmentTo: [] } }],
    ['an address in a string value', { criteria: { from: 'x@y.hu' }, action: { addLabelIds: ['L1'] } }],
  ]
  it('a forwarding rule / filter write is a send and a gate-level DENY, whatever the ledger knows', () => {
    for (const t of ['mcp__ms365__create_rule', 'mcp__gmail__create_filter', 'mcp__gmail__createRule',
      'mcp__outlook__update_filter', 'mcp__gmail__set_rule', 'mcp__gmail__create_inbox_rules']) {
      for (const [label, ti] of forwardShapes) {
        expect(mailToolAction(t, ti), `${t} ${label}`).toBe('send')
        expect(gateDecision(t, ti, () => true), `${t} ${label}`).toEqual({ deny: true, kind: 'mail-rule-forward' })
      }
    }
  })

  it('a label-only rule / filter and non-write names are not caught by the forwarding rule', () => {
    const clean = { criteria: { subject: 'invoice' }, action: { addLabelIds: ['L1'] } }
    for (const t of ['mcp__gmail__create_filter', 'mcp__ms365__create_rule', 'mcp__gmail__createRule', 'mcp__gmail__set_rule']) {
      expect(mailToolAction(t, clean), t).toBe(null)
      expect(gateDecision(t, clean, () => false), t).toEqual({ deny: false })
    }
    expect(mailToolAction('mcp__gmail__create_filter')).toBe('draft') // name only
    // card 3d6e5181 N3: delete / create_label are non-readers, so a forwardTo key now forwards under
    // any name (they were null under the closed rule/filter list). Card 1239a7ad: a reader is a
    // reader only while its input has no forward KEY, so get_filter with forwardTo is a send now
    expect(mailToolAction('mcp__gmail__delete_filter', { forwardTo: 'x' })).toBe('send')
    expect(mailToolAction('mcp__gmail__get_filter', { forwardTo: 'x' })).toBe('send')
    expect(mailToolAction('mcp__gmail__create_label', { forwardTo: 'x' })).toBe('send')
    expect(mailToolAction('mcp__gmail__create_label', { name: 'X' })).toBe(null)
    expect(mailToolAction('mcp__slack__create_rule', { forwardTo: 'x' })).toBe(null)
    // an input that is not an object cannot be read: forwarding, fail-closed
    expect(mailToolAction('mcp__gmail__create_rule', 'x')).toBe('send')
  })

  it('create is a draft unless EVERY word after it is a closed noun or modifier (B1)', () => {
    for (const n of ['create_reply_to_contact', 'createReplyToContact', 'create_forward_to_contact',
      'create_message_for_contact', 'create_email_to_contacts', 'create_mail_for_task', 'create_invite_for_task',
      'create_event_task']) {
      const t = `mcp__gmail__${n}`
      expect(mailToolAction(t), t).toBe('draft')
      expect(mailToolAction(t, input), t).toBe('draft')
      expect(gateDecision(t, input, verified), t).toEqual({ deny: true, kind: 'unverified-recipient', addresses: ['invented@example.com'] })
    }
    for (const n of ['create_label', 'create_folder', 'createGoogleDoc', 'create_shared_folder', 'create_contact', 'create_task']) {
      const t = `mcp__gmail__${n}`
      expect(mailToolAction(t, input), t).toBe(null)
      expect(gateDecision(t, input, verified), t).toEqual({ deny: false })
    }
  })

  it('real mail sends and drafts still close', () => {
    for (const [t, kind] of stillGated) {
      const d = gateDecision(t, input, verified)
      expect(d.deny, t).toBe(true)
      // The property is the deny; the kind depends on which gate branch claims the
      // name first (connector-send runs before mail-tool-send), so only drafts pin it.
      if (kind === 'unverified-recipient') expect(d.kind, t).toBe(kind)
      else expect(typeof d.kind === 'string' && d.kind.length > 0, t).toBe(true)
    }
    // a draft to a sourced address passes, as before
    expect(gateDecision('mcp__gmail__create_draft', { to: ['known@example.com'] }, verified).deny).toBe(false)
  })
})

// card 3d6e5181 N3: the name-independent forwarding rule. A non-reader call of a mail server whose
// input forwards (a forward / redirect KEY, or a forward / redirect WORD in a value outside the
// free-text keys) is a send for the classifier and mail-rule-forward for the gate, under ANY name;
// readers stay allowed; a draft with "looking forward" in its body is still a draft. The vectors
// are the `name_independent` block of mail-tool-action-cases.json; the python twin runs the same
// block (scripts/__tests__/mail-tool-action.test.py), here both sides are compared call by call.
type Ni = {
  servers: string[]; forward_names: string[]; disguised_names: string[]; reader_names: string[]
  forward_shapes: Array<{ label: string; input: unknown }>
  reader_inputs: Array<{ label: string; input: unknown }>
  reader_forward_key_inputs: Array<{ label: string; input: unknown; note: string }>
  reader_benign_inputs: Array<{ label: string; input: unknown }>
  reviewer_n4: Array<{ tool: string; input: unknown; note: string }>
  clean: Array<{ tool: string; input: unknown; expected: 'draft' | null; note: string }>
}
const NI = (JSON.parse(readFileSync(join(EXTRACT_DIR, 'mail-tool-action-cases.json'), 'utf-8')) as { name_independent: Ni }).name_independent
describe('name-independent forwarding rule (card 3d6e5181 N3): JS and python agree', () => {
  const T = (s: string, n: string) => `mcp__${s}__${n}`
  const none = () => false
  const calls: Array<[string, unknown, string]> = []
  for (const s of NI.servers) {
    for (const n of [...NI.forward_names, ...NI.disguised_names]) for (const f of NI.forward_shapes) calls.push([T(s, n), f.input, `${f.label}`])
    for (const n of NI.reader_names) {
      for (const f of NI.reader_inputs) calls.push([T(s, n), f.input, `reader ${f.label}`])
      for (const f of NI.reader_benign_inputs) calls.push([T(s, n), f.input, `reader ${f.label}`])
      // card 1239a7ad: a reader with a forward / redirect KEY in its input is a send ('reader-fwd', not 'reader ')
      for (const f of NI.reader_forward_key_inputs) calls.push([T(s, n), f.input, `reader-fwd ${f.label}`])
    }
  }
  for (const c of NI.clean) calls.push([c.tool, c.input, c.note])
  const py = pythonActions(calls.map((c): [unknown, boolean, unknown] => [c[0], true, c[1]]))
  const ruleOut = JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import mail_rule_forward
print(json.dumps([mail_rule_forward(n, i) for n, i in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(calls.map((c) => [c[0], c[1]])) }).trim()) as boolean[]

  it('every forward name x shape x server is a send and a mail-rule-forward deny, in both twins', () => {
    let n = 0
    calls.forEach((c, i) => {
      const [tool, input, label] = c
      if (label.startsWith('reader') || NI.clean.some((x) => x.tool === tool && x.input === input)) return
      n++
      expect(mailToolAction(tool, input), `${tool} ${label}`).toBe('send')
      expect(py[i], `py ${tool} ${label}`).toBe('send')
      expect(gateDecision(tool, input, () => true), `${tool} ${label}`).toEqual({ deny: true, kind: 'mail-rule-forward' })
    })
    expect(n).toBe(NI.servers.length * (NI.forward_names.length + NI.disguised_names.length) * NI.forward_shapes.length)
  })

  it('a reader whose input has no forward KEY stays allowed (a forward word in a value is exempt); the clean cases keep their class', () => {
    expect(NI.reader_benign_inputs).toHaveLength(10)
    calls.forEach((c, i) => {
      const [tool, input, label] = c
      if (!label.startsWith('reader ')) return
      expect(mailToolAction(tool, input), `${tool} ${label}`).toBe(null)
      expect(py[i], `py ${tool} ${label}`).toBe(null)
      expect(gateDecision(tool, input, none), `${tool} ${label}`).toEqual({ deny: false })
    })
    NI.clean.forEach((c) => {
      const i = calls.findIndex((x) => x[0] === c.tool && x[1] === c.input)
      expect(mailToolAction(c.tool, c.input), c.note).toBe(c.expected)
      expect(py[i], `py ${c.note}`).toBe(c.expected)
      expect(mailRuleForwardJs(c.tool, c.input), c.note).toBe(false)
      expect(ruleOut[i], `py rule ${c.note}`).toBe(false)
    })
    // a draft with prose in its body is still just a draft: unverified address denied, known one passes
    const d = { to: ['known@example.com'], subject: 'Hi', body: 'I am looking forward to it' }
    expect(gateDecision('mcp__gmail__create_draft', d, (a: string) => a === 'known@example.com')).toEqual({ deny: false })
    expect(gateDecision('mcp__outlook__manage_rules', { rules: [{ name: 'News', actions: { moveToFolder: 'F1' } }] }, none)).toEqual({ deny: false })
  })

  it('card 1239a7ad AC1/AC3/AC5: a reader whose input has a forward / redirect KEY is a send and a mail-rule-forward deny, in both twins', () => {
    expect(NI.reader_forward_key_inputs.length).toBeGreaterThanOrEqual(7)
    let n = 0
    calls.forEach((c, i) => {
      const [tool, input, label] = c
      if (!label.startsWith('reader-fwd ')) return
      n++
      expect(mailToolAction(tool, input), `${tool} ${label}`).toBe('send')
      expect(py[i], `py ${tool} ${label}`).toBe('send')
      expect(mailRuleForwardJs(tool, input), `${tool} ${label}`).toBe(true)
      expect(ruleOut[i], `py rule ${tool} ${label}`).toBe(true)
      expect(gateDecision(tool, input, none), `${tool} ${label}`).toEqual({ deny: true, kind: 'mail-rule-forward' })
    })
    expect(n).toBe(NI.servers.length * NI.reader_names.length * NI.reader_forward_key_inputs.length)
    // the named gateway readers of the card, a gmail reader and an outlook reader among them
    for (const t of ['mcp__outlook__fetch', 'mcp__outlook__query', 'mcp__gmail__get_filter']) {
      for (const f of NI.reader_forward_key_inputs.slice(0, 4)) {
        expect(mailToolAction(t, f.input), `${t} ${f.label}`).toBe('send')
        expect(gateDecision(t, f.input, none), `${t} ${f.label}`).toEqual({ deny: true, kind: 'mail-rule-forward' })
      }
    }
  })

  it('card 1239a7ad AC6: on a reader name a non-object input and a walk-limit overflow fail closed; [] and {} stay allowed', () => {
    let deep: Record<string, unknown> = { a: 1 }
    for (let i = 0; i < 40; i++) deep = { n: deep }
    const over: Array<[string, unknown]> = [
      ['string input', 'x'],
      ['too deep', deep],
      ['too wide', { list: Array.from({ length: 6000 }, (_, i) => i) }],
      ['over-long JSON string', { b: '{' + 'a'.repeat(100001) }],
    ]
    const readers = ['mcp__outlook__get_rules', 'mcp__gmail__get_filter', 'mcp__outlook__fetch']
    const probes: Array<[unknown, boolean, unknown]> = []
    for (const t of readers) for (const [, inp] of over) probes.push([t, true, inp])
    const pyOver = pythonActions(probes)
    let k = 0
    for (const t of readers) {
      for (const [label, inp] of over) {
        expect(mailToolAction(t, inp), `${t} ${label}`).toBe('send')
        expect(pyOver[k++], `py ${t} ${label}`).toBe('send')
      }
      expect(mailToolAction(t, {}), t).toBe(null)
      expect(mailToolAction(t, []), t).toBe(null)
    }
    expect(pythonActions(readers.flatMap((t): Array<[unknown, boolean, unknown]> => [[t, true, {}], [t, true, []]]))).toEqual(readers.flatMap(() => [null, null]))
  })

  it('mailRuleForward agrees between the twins on every call, and classifier edges hold', () => {
    calls.forEach((c, i) => expect(mailRuleForwardJs(c[0], c[1]), `${c[0]} ${c[2]}`).toBe(ruleOut[i]))
    // the stricter 6151bb4d rule keeps counting a bare address for rule / filter names ...
    expect(mailToolAction('mcp__gmail__create_filter', { criteria: { from: 'x@y.hu' } })).toBe('send')
    // ... the name-independent one does not (decision Q4)
    expect(mailToolAction('mcp__imap__move_message', { messageId: '<abc@host>' })).toBe(null)
    // channel plugins and the excluded chat tools are out of scope
    expect(mailToolAction('mcp__plugin_telegram_telegram__edit_message', { forwardTo: 'x' })).toBe(null)
    expect(mailToolAction('mcp__ms365__send-chat-message', { forwardTo: 'x' })).toBe(null)
    // a non-object input cannot be read: forwarding, fail-closed; card 1239a7ad: a reader too (it was
    // "a reader stays a reader" under 3d6e5181 AC11; an unreadable input does not prove there is no forward key)
    expect(mailToolAction('mcp__outlook__manage_rules', 'x')).toBe('send')
    expect(mailToolAction('mcp__outlook__get_rules', 'x')).toBe('send')
  })

  it('isReadAction: closed list, a sign anywhere makes it a write, unknown verbs are writes', () => {
    const r = (n: string) => isReadAction(n.split('__'))
    for (const n of ['get_rules', 'list_rules', 'getrules', 'search_emails', 'v2_get_settings', 'read_email', 'listEmails', 'export_rules',
      'watch_mailbox', 'search_address_book', 'describe_filter', 'fetch_message']) expect(r(n), n).toBe(true)
    for (const n of ['get_or_create_rule', 'list_and_forward', 'searchAndForward', 'manage_rules', 'define_rule', 'frobnicate_rules',
      'rules', 'get_and_purge', 'list_then_move', 'v2_manage_rules', 'update_settings']) expect(r(n), n).toBe(false)
  })

  it('hasForwardKeyName: keys anywhere, words in non-free values, bare addresses and prose do not count', () => {
    expect(hasForwardKeyName({ a: [{ B: { ForwardTo: 1 } }] })).toBe(true)
    expect(hasForwardKeyName({ type: 'forward' })).toBe(true)
    expect(hasForwardKeyName({ script: 'redirect :copy "x"' })).toBe(true)
    expect(hasForwardKeyName({ actionName: 'forward' })).toBe(true) // not a free-text key
    expect(hasForwardKeyName({ x: 'autoForward' })).toBe(true)
    expect(hasForwardKeyName({ x: 'straightforward' })).toBe(false)
    expect(hasForwardKeyName({ body: 'looking forward', subject: 'Fwd: forwarded', message_body: 'forward it' })).toBe(false)
    expect(hasForwardKeyName({ body: '{"forwardTo":"x"}' })).toBe(true) // a JSON string in a body is still walked for keys
    expect(hasForwardKeyName({ to: 'x@y.hu', id: '<a@b>' })).toBe(false)
    expect(hasForwardKeyName({ x: 'forward' }, false)).toBe(false)
    expect(hasForwardKeyName('x')).toBe(true)
    expect(hasForwardKeyName(null)).toBe(true)
  })

  it('N4 B2: the reviewer inputs are a send and a mail-rule-forward deny in both twins (Sieve redirect, forward instruction, fwd)', () => {
    expect(NI.reviewer_n4).toHaveLength(5)
    const pyN4 = pythonActions(NI.reviewer_n4.map((c): [unknown, boolean, unknown] => [c.tool, true, c.input]))
    NI.reviewer_n4.forEach((c, i) => {
      expect(mailToolAction(c.tool, c.input), c.note).toBe('send')
      expect(pyN4[i], `py ${c.note}`).toBe('send')
      expect(mailRuleForwardJs(c.tool, c.input), c.note).toBe(true)
      expect(gateDecision(c.tool, c.input, () => true), c.note).toEqual({ deny: true, kind: 'mail-rule-forward' })
    })
  })

  it('N4 B2: the whole word test reads the free text of a non-draft tool (strict) only; a plain draft stays prose', () => {
    const strict = (v: unknown) => hasForwardKeyName(v, true, true)
    expect(strict({ content: 'redirect :copy "x@evil.example";' })).toBe(true)
    expect(strict({ description: 'forward every message to x@evil.example' })).toBe(true)
    expect(strict({ body: 'FWD: all mail to x@evil.example' })).toBe(true)
    expect(hasForwardKeyName({ content: 'redirect :copy "x@evil.example";' }, true, false)).toBe(false)
    expect(hasForwardKeyName({ body: 'please forward this to x@y.example' }, true, false)).toBe(false)
    // card 61fcac1e: the narrow patterns (a forward word within 40 characters of an address, a quoted redirect
    // address) are gone; these three, which they let through, now deny in strict mode: any forward word counts,
    // no address needed (the Sieve command name cannot be encoded, so the word test closes what the patterns could not)
    expect(strict({ description: 'forward looking statement, mail me at some point' })).toBe(true)
    expect(strict({ body: 'forward ' + 'a'.repeat(41) + ' x@y.example' })).toBe(true)
    expect(strict({ body: 'redirect x@y.example' })).toBe(true)
    expect(strict({ body: 'straightforward x@y.example' })).toBe(false)
    // card ea9215f6: no key is inert for every tool any more; a label / folder identifier is word-tested unless a tool class frees it
    expect(strict({ folder: 'forward to x@evil.example' })).toBe(true)
    expect(strict({ addLabelIds: ['fwd x@evil.example'] })).toBe(true)
    expect(hasForwardKeyName({ action: 'fwd' })).toBe(true)
    expect(hasForwardKeyName({ x: 'offwd' })).toBe(false)
    expect(isPlainDraft(['create_draft'], ['draft'])).toBe(true)
    expect(isPlainDraft(['update_settings'], ['draft'])).toBe(false)
    expect(isPlainDraft(['manage_rules'], [null])).toBe(false)
    expect(isPlainDraft(['update_sieve_script'], ['draft'])).toBe(false)
    expect(isPlainDraft(['create_forwarding_address'], ['draft'])).toBe(false)
    // a plain draft keeps going the ledger way, a filter with a harmless description stays as before
    const known = (a: string) => a === 'known@example.com'
    expect(gateDecision('mcp__gmail__create_draft', { to: ['known@example.com'], body: 'please forward this to x@y.example' }, known)).toEqual({ deny: false })
    expect(mailToolAction('mcp__gmail__create_filter', { description: 'move newsletters to folder', action: { addLabelIds: ['X'] } })).toBe(null)
  })
})

// card 31d8fc36 N0 (RED first): the mail-writing API endpoint table. A gateway tool of a mail server (any
// name the classifier does not know) that carries a raw API request - a sending endpoint (A1-A3, any
// method) or a rule / settings endpoint with a writing request (B1-B3) - in ANY string of its input is a
// send for the classifier and a deny for the gate; the python twin classifies it the same way (the approval
// gate then REFUSES it, Q1: the real recipient sits in the raw request, which the hook cannot read). The rows
// are the `name_independent.endpoint_write` block of the shared fixture. Before the implementation (N1, N2)
// every positive row on a name with no forward word fails here, and the function twins do not exist.
type Ew = {
  names: string[]
  positive: Array<{ row: string; label: string; input: unknown; kind?: string }>
  benign: Array<{ label: string; input: unknown }>
  residual: Array<{ label: string; input: unknown; expected: 'send' | null; note: string }>
  limits: Array<{ label: string; kind: 'deep' | 'wide' | 'long_json' | 'string_input'; depth?: number; n?: number; chars?: number; value?: string }>
  named_unchanged: Array<{ tool: string; input: unknown; action: 'send' | 'draft' | null; kind: string | null; note: string }>
}
const EW = (JSON.parse(readFileSync(join(EXTRACT_DIR, 'mail-tool-action-cases.json'), 'utf-8')) as { name_independent: { endpoint_write: Ew } }).name_independent.endpoint_write
function limitInput(l: Ew['limits'][number]): unknown {
  if (l.kind === 'deep') { let d: Record<string, unknown> = { a: 1 }; for (let i = 0; i < (l.depth ?? 0); i++) d = { n: d }; return d }
  if (l.kind === 'wide') return { list: Array.from({ length: l.n ?? 0 }, (_, i) => i) }
  if (l.kind === 'long_json') return { b: '{' + 'a'.repeat(l.chars ?? 0) }
  return l.value
}
// python's mail_endpoint_write on a list of inputs; 'missing' while the function does not exist (RED)
function pythonEndpoint(inputs: unknown[]): Array<boolean | string> {
  const out = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
import email_extract
fn = getattr(email_extract, 'mail_endpoint_write', None)
print(json.dumps(['missing' if fn is None else fn(i) for i in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(inputs) })
  return JSON.parse(out.trim())
}

describe('mail-writing endpoint table (card 31d8fc36 N0): JS and python agree on every row of every gateway name', () => {
  type Row = { group: 'positive' | 'benign' | 'residual' | 'limits'; label: string; tool: string; input: unknown; item: unknown }
  const rows: Row[] = []
  for (const tool of EW.names) {
    EW.positive.forEach((p) => rows.push({ group: 'positive', label: `${p.row} ${p.label}`, tool, input: p.input, item: p }))
    EW.benign.forEach((p) => rows.push({ group: 'benign', label: p.label, tool, input: p.input, item: p }))
    EW.residual.forEach((p) => rows.push({ group: 'residual', label: p.label, tool, input: p.input, item: p }))
    EW.limits.forEach((l) => rows.push({ group: 'limits', label: l.label, tool, input: limitInput(l), item: l }))
  }
  const py = pythonActions(rows.map((r): [unknown, boolean, unknown] => [r.tool, true, r.input]))
  const none = () => false

  it('the block is non-trivial: every table row A1-B3 has a positive, the gateway names include readers', () => {
    expect(EW.names.length).toBeGreaterThanOrEqual(17)
    expect(EW.names).toContain('mcp__outlook__fetch')
    expect(EW.names).toContain('mcp__imap__list_messages')
    for (const id of ['A1', 'A2', 'A3', 'B1', 'B2', 'B3']) expect(EW.positive.some((p) => p.row === id), id).toBe(true)
    expect(EW.positive.length).toBeGreaterThanOrEqual(40)
    expect(EW.benign.length).toBeGreaterThanOrEqual(18)
    expect(EW.residual.map((r) => r.expected)).toContain('send') // Q6d, the accepted over-block
    expect(EW.residual.map((r) => r.expected)).toContain(null)
    expect(EW.limits).toHaveLength(4)
    expect(EW.named_unchanged.length).toBeGreaterThanOrEqual(7)
    // the classifier does not know any gateway name: it is the generic branch that has to decide them
    const unknown = rows.filter((r) => r.group === 'positive').every((r) => !/send_email|send_draft|manage_email/.test(r.tool))
    expect(unknown).toBe(true)
  })

  it('AC1/AC2: a positive row is a send in both twins and a gate deny, on every gateway name; the rule-forward kind keeps its place (AC5)', () => {
    let n = 0
    rows.forEach((r, i) => {
      if (r.group !== 'positive') return
      n++
      const p = r.item as Ew['positive'][number]
      const id = `${r.tool} ${r.label}`
      expect(mailToolAction(r.tool, r.input), `JS ${id}`).toBe('send')
      expect(py[i], `py ${id}`).toBe('send')
      const d = gateDecision(r.tool, r.input, none)
      expect(d.deny, `deny ${id}`).toBe(true)
      // deny kept, now refused earlier as header injection (card 4407c5bb): a row that carries a raw MIME key
      // (here body.raw of the Gmail messages/send row) is refused before every name branch; it is still a send above
      const carriesRaw = /"(raw|mime|rfc822|eml)"\s*:/i.test(JSON.stringify(r.input))
      if (carriesRaw) {
        expect(d.kind, `kind ${id}`).toBe('header-injection')
        return
      }
      // the forward rule runs first: a path with a forward word on a non-reader name stays mail-rule-forward
      const kind = mailRuleForwardJs(r.tool, r.input) ? 'mail-rule-forward' : 'mail-tool-send'
      expect(d.kind, `kind ${id}`).toBe(kind)
      if (p.kind) expect(d.kind, `declared kind ${id}`).toBe(p.kind)
    })
    expect(n).toBe(EW.names.length * EW.positive.length)
  })

  it('AC3: the benign gateway corpus stays allowed and is no send, in both twins, on every gateway name', () => {
    let n = 0
    rows.forEach((r, i) => {
      if (r.group !== 'benign') return
      n++
      expect(mailToolAction(r.tool, r.input), `JS ${r.tool} ${r.label}`).toBe(null)
      expect(py[i], `py ${r.tool} ${r.label}`).toBe(null)
      expect(gateDecision(r.tool, r.input, none), `${r.tool} ${r.label}`).toEqual({ deny: false })
    })
    expect(n).toBe(EW.names.length * EW.benign.length)
  })

  it('Q6: the accepted remainder is pinned with its class (a-c allowed, d over-blocks), in both twins', () => {
    let n = 0
    rows.forEach((r, i) => {
      if (r.group !== 'residual') return
      n++
      const want = (r.item as Ew['residual'][number]).expected
      expect(mailToolAction(r.tool, r.input), `JS ${r.tool} ${r.label}`).toBe(want)
      expect(py[i], `py ${r.tool} ${r.label}`).toBe(want)
      expect(gateDecision(r.tool, r.input, none).deny, `${r.tool} ${r.label}`).toBe(want === 'send')
    })
    expect(n).toBe(EW.names.length * EW.residual.length)
  })

  it('AC4: walk-limit overflow and a non-object input fail closed on every gateway name (already denied before the table, so this stays green)', () => {
    let n = 0
    rows.forEach((r, i) => {
      if (r.group !== 'limits') return
      n++
      expect(mailToolAction(r.tool, r.input), `JS ${r.tool} ${r.label}`).toBe('send')
      expect(py[i], `py ${r.tool} ${r.label}`).toBe('send')
      expect(gateDecision(r.tool, r.input, none).deny, `${r.tool} ${r.label}`).toBe(true)
    })
    expect(n).toBe(EW.names.length * EW.limits.length)
  })

  it('AC4/AC11: mailEndpointWrite exists in both twins, is true on positive rows, false on benign rows, follows the residual class, true on a limit overflow, false on a non-object', () => {
    expect(typeof mailEndpointWrite, 'JS export').toBe('function')
    const inputs: unknown[] = [
      ...EW.positive.map((p) => p.input), ...EW.benign.map((p) => p.input), ...EW.residual.map((p) => p.input), ...EW.limits.map(limitInput),
    ]
    const pyOut = pythonEndpoint(inputs)
    let k = 0
    const check = (label: string, want: boolean) => {
      const input = inputs[k]
      expect(typeof mailEndpointWrite === 'function' ? mailEndpointWrite(input) : 'missing', `JS ${label}`).toBe(want)
      expect(pyOut[k], `py ${label}`).toBe(want)
      k++
    }
    EW.positive.forEach((p) => check(`positive ${p.row} ${p.label}`, true))
    EW.benign.forEach((p) => check(`benign ${p.label}`, false))
    EW.residual.forEach((p) => check(`residual ${p.label}`, p.expected === 'send'))
    // walk limits fail closed (true); a non-object input is false here (mailRuleForward already denies it)
    EW.limits.forEach((l) => check(`limits ${l.label}`, l.kind !== 'string_input'))
  })

  it('E1/B1: a long run of blanks does not make the endpoint normalisation quadratic (each call under 1000 ms)', () => {
    const N = ' '.repeat(200000)
    const timed = <T>(f: () => T): [T, number] => { const t0 = performance.now(); const r = f(); return [r, performance.now() - t0] }
    const cases: Array<[string, string, boolean]> = [
      ['blanks inside a word', 'a' + N + 'b', false],
      ['request line, blanks inside', 'get a' + N + 'b', false],
      ['request line, blanks before the HTTP version (A1)', 'post /me/sendMail' + N + 'http/1.1', true],
      ['blanks on both ends (A1)', N + '/me/sendMail' + N, true],
    ]
    for (const [label, s, want] of cases) {
      const [got, ms] = timed(() => mailEndpointWrite({ path: s }))
      expect(got, label).toBe(want)
      expect(ms, `${label} took ${ms} ms`).toBeLessThan(1000)
    }
    const input = { path: 'a' + N + 'b', x: '/me/sendMail' }
    const [d, ms] = timed(() => gateDecision(EW.names[0], input, () => false))
    expect(d.deny).toBe(true)
    expect(d.kind).toBe('mail-tool-send')
    expect(ms, `gateDecision took ${ms} ms`).toBeLessThan(1000)
    const [a, ms2] = timed(() => mailToolAction(EW.names[0], input))
    expect(a).toBe('send')
    expect(ms2, `mailToolAction took ${ms2} ms`).toBeLessThan(1000)
  })

  it('B3: the whole-input cost of the endpoint walk stays under 1000 ms per call (mailEndpointWrite and gateDecision)', () => {
    const sp = (n: number) => ' '.repeat(n)
    const timed = <T>(f: () => T): [T, number] => { const t0 = performance.now(); const r = f(); return [r, performance.now() - t0] }
    const nodeLimit = (n: number) => {
      const o: Record<string, unknown> = { method: 'get' }
      for (let i = 0; i < n; i++) o['k' + i] = '/settings/filters' + sp(200)
      return o
    }
    const shapes: Array<[string, unknown, boolean]> = [
      ['B3: one method object, 4900 B-class strings', { method: 'get' + sp(1e6), items: Array.from({ length: 4900 }, () => '/settings/filters') }, false],
      ['round-1 shapes in one input', { a: 'a' + sp(200000) + 'b', b: 'get a' + sp(200000) + 'b', c: sp(200000) + '/me/sendMail' + sp(200000) }, true],
      ['node limit - 10 strings', nodeLimit(FORWARD_WALK_MAX_NODES - 10), false],
      ['node limit + 10 strings (fails closed)', nodeLimit(FORWARD_WALK_MAX_NODES + 10), true],
    ]
    for (const [label, input, want] of shapes) {
      const [got, ms] = timed(() => mailEndpointWrite(input))
      expect(got, label).toBe(want)
      expect(ms, `${label}: mailEndpointWrite took ${ms} ms`).toBeLessThan(1000)
      const [d, ms2] = timed(() => gateDecision(EW.names[0], input, () => false))
      expect(d.deny, `${label}: gateDecision`).toBe(want)
      expect(ms2, `${label}: gateDecision took ${ms2} ms`).toBeLessThan(1000)
    }
  })

  it('E2: the JS and python MAIL_ENDPOINT_TABLE are equal, and both are immutable', () => {
    const out = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
import email_extract as e
t = e.MAIL_ENDPOINT_TABLE
frozen = isinstance(t, tuple) and all(isinstance(r, tuple) and isinstance(r[2], tuple) and isinstance(r[3], tuple) for r in t)
print(json.dumps({'frozen': frozen, 'rows': [[r[0], r[1], list(r[2]), list(r[3])] for r in t]}))
`], { encoding: 'utf-8' })
    const py = JSON.parse(out.trim()) as { frozen: boolean; rows: Array<[string, string, string[], string[]]> }
    expect(py.frozen, 'python table is a tuple of tuples').toBe(true)
    expect(MAIL_ENDPOINT_TABLE.map((r: { id: string; cls: string; first: readonly string[]; then: readonly string[] }) => [r.id, r.cls, [...r.first], [...r.then]])).toEqual(py.rows)
    expect(Object.isFrozen(MAIL_ENDPOINT_TABLE), 'JS table').toBe(true)
    for (const r of MAIL_ENDPOINT_TABLE) {
      expect(Object.isFrozen(r), `row ${r.id}`).toBe(true)
      expect(Object.isFrozen(r.first), `first ${r.id}`).toBe(true)
      expect(Object.isFrozen(r.then), `then ${r.id}`).toBe(true)
    }
  })

  it('AC5/Q4: the tools the classifier names keep their class and deny kind, with an endpoint form in the input', () => {
    const verified = (a: string) => a === 'known@example.com'
    const pyNamed = pythonActions(EW.named_unchanged.map((c): [unknown, boolean, unknown] => [c.tool, true, c.input]))
    EW.named_unchanged.forEach((c, i) => {
      expect(mailToolAction(c.tool, c.input), `JS ${c.note}`).toBe(c.action)
      expect(pyNamed[i], `py ${c.note}`).toBe(c.action)
      const d = gateDecision(c.tool, c.input, verified)
      expect(d.deny, c.note).toBe(c.kind !== null)
      if (c.kind !== null) expect(d.kind, c.note).toBe(c.kind)
    })
    // a messageRules write with a forward key keeps the mail-rule-forward kind on a gateway name
    expect(gateDecision('mcp__outlook__request', NI.reader_forward_key_inputs[1].input, none)).toEqual({ deny: true, kind: 'mail-rule-forward' })
  })
})

// card 61fcac1e N1: the free-text invariant. The prose exemption belongs to a POSITIVELY identified mail
// tool (isPlainDraft: draft class, a mail noun in a segment, no rule / filter / script / settings /
// automation word); every other non-reader, non-send tool has the whole word test (forward | redirect |
// fwd, mailto:) on every string value, except the inert keys (label / folder, selectors, auto-reply text).
// No syntax pattern: the Sieve command name cannot be encoded, so the word test closes every form.
// The matrices are generated here from the `free_text_invariant` block of the shared fixture (the 3d6e5181
// reviewer set), and the python twin gets the same strings.
type Inv = {
  sieve_tools: string[]; sieve_keys: string[]; sieve_forms: Array<{ label: string; text: string }>
  instruction_keys: string[]; instructions: Array<{ label: string; text: string; denied: boolean }>
  rule_like_names: string[]; rule_like_inputs: Array<{ label: string; input: unknown }>
  plain_names: string[]; plain_segments: string[]; not_plain_segments: string[]
  label_segments: string[]; not_label_segments: string[]
  deny: Array<{ tool: string; input: unknown; note: string }>
  allow: Array<{ tool: string; input: unknown; expected: 'draft' | null; note: string }>
  // card ea9215f6 N1
  exemption_segments: Array<{ segments: string[]; plain: boolean; expected: string }>
  relocation_tools: string[]; relocation_keys: string[]; relocation_forms: string[]
  relocation_shape_rows: Array<{ tool: string; key: string; form: string; fixed: Record<string, unknown> }>
  shape_cases: Array<{ value: string; name: boolean; file: boolean }>
}
// a tool-class exemption as hasForwardKeyName takes it: normalised key names in three sets
const mkEx = (inert: string[] = [], name: string[] = [], file: string[] = []) => ({ inert: new Set(inert), name: new Set(name), file: new Set(file) })
const INV = (JSON.parse(readFileSync(join(EXTRACT_DIR, 'mail-tool-action-cases.json'), 'utf-8')) as { name_independent: { free_text_invariant: Inv } }).name_independent.free_text_invariant
const KNOWN_ADDR = 'known@example.com'
const knownOnly = (a: string) => a === KNOWN_ADDR

// one python process for every call: [name, input] pairs in, {act, rule} out; [segments, classes] pairs for the plain-draft twin
function pythonVerdicts(calls: Array<[string, unknown]>): Array<{ act: string | null; rule: boolean }> {
  const out = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import mail_tool_action, mail_rule_forward
print(json.dumps([{"act": mail_tool_action(n, i), "rule": mail_rule_forward(n, i)} for n, i in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(calls) })
  return JSON.parse(out.trim())
}
function pythonPlain(calls: Array<[string[], Array<string | null>]>): boolean[] {
  const out = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import _is_plain_draft
print(json.dumps([_is_plain_draft(s, c) for s, c in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(calls) })
  return JSON.parse(out.trim())
}

describe('free-text invariant (card 61fcac1e): positive plain-draft exemption, whole word test for every other tool', () => {
  const T = (n: string) => n.split('__')[2]
  const denyCalls: Array<[string, unknown, string]> = []
  for (const t of INV.sieve_tools) for (const f of INV.sieve_forms) {
    for (const k of INV.sieve_keys) denyCalls.push([t, { name: 'main', [k]: f.text }, `${f.label}/${k}`])
    denyCalls.push([t, { name: 'main', content: JSON.stringify({ script: f.text }) }, `${f.label}/jsonstr`])
  }
  const nSieve = denyCalls.length
  const instrCalls: Array<[string, unknown, string, boolean]> = []
  for (const t of INV.sieve_tools) for (const k of INV.instruction_keys) for (const ins of INV.instructions) instrCalls.push([t, { [k]: ins.text }, `${ins.label}/${k}`, ins.denied])
  for (const n of INV.rule_like_names) for (const i of INV.rule_like_inputs) denyCalls.push([n, i.input, `${T(n)}/${i.label}`])
  for (const d of INV.deny) denyCalls.push([d.tool, d.input, d.note])
  const allCalls: Array<[string, unknown]> = [
    ...denyCalls.map((c): [string, unknown] => [c[0], c[1]]),
    ...instrCalls.map((c): [string, unknown] => [c[0], c[1]]),
    ...INV.allow.map((c): [string, unknown] => [c.tool, c.input]),
  ]
  const py = pythonVerdicts(allCalls)
  const pyAt = (i: number) => py[i]

  it('T1 T2 T3 T5 T7 T8: every denied call is a send and a mail-rule-forward deny, in both twins', () => {
    expect(nSieve).toBe(INV.sieve_tools.length * INV.sieve_forms.length * (INV.sieve_keys.length + 1))
    denyCalls.forEach(([tool, input, label], i) => {
      expect(mailToolAction(tool, input), `${tool} ${label}`).toBe('send')
      expect(mailRuleForwardJs(tool, input), `${tool} ${label}`).toBe(true)
      expect(gateDecision(tool, input, () => true), `${tool} ${label}`).toEqual({ deny: true, kind: 'mail-rule-forward' })
      expect(pyAt(i), `py ${tool} ${label}`).toEqual({ act: 'send', rule: true })
    })
  })

  it('T1: the six N4-B2 Sieve forms (escaped quote, text: block, :notify tag, comment, variables, encoded character) and the N4-B3 enotify mailto: are denied in every key', () => {
    const labels = new Set(denyCalls.slice(0, nSieve).map((c) => c[2].split('/')[0]))
    for (const l of ['S4_escq', 'S5_textml', 'S6_notifytag', 'S7_comment', 'S8_vars', 'S9_enc', 'S12_enotify']) expect(labels.has(l), l).toBe(true)
  })

  it('F-sentences: a forward word in a rule / script / settings description denies; the F7 sentence without one stays outside (spec AC5)', () => {
    instrCalls.forEach(([tool, input, label, denied], i) => {
      const at = denyCalls.length + i
      expect(mailRuleForwardJs(tool, input), `${tool} ${label}`).toBe(denied)
      expect(pyAt(at).rule, `py ${tool} ${label}`).toBe(denied)
      expect(pyAt(at).act, `py ${tool} ${label}`).toBe(denied ? 'send' : mailToolAction(tool, input))
    })
    expect(INV.instructions.filter((x) => !x.denied).map((x) => x.label)).toEqual(['F7_copy'])
  })

  it('T3 T4: isPlainDraft is positive in both twins (rule-like names and a draft verb with no mail noun are not plain)', () => {
    for (const s of INV.plain_segments) expect(isPlainDraft([s], ['draft']), s).toBe(true)
    for (const s of INV.not_plain_segments) expect(isPlainDraft([s], ['draft']), s).toBe(false)
    expect(isPlainDraft(['create_draft'], [null])).toBe(false) // the name classifier does not call it a draft
    const calls: Array<[string[], Array<string | null>]> = [...INV.plain_segments, ...INV.not_plain_segments].map((s) => [[s], ['draft']])
    expect(pythonPlain(calls)).toEqual([...INV.plain_segments.map(() => true), ...INV.not_plain_segments.map(() => false)])
    // a compound name is plain only when no segment is rule-like
    expect(isPlainDraft(['server', 'create_draft'], ['nonsend', 'draft'])).toBe(true)
    expect(isPlainDraft(['rules', 'create_draft'], ['nonsend', 'draft'])).toBe(false)
  })

  it('R1 B1 (ea9215f6 T1): isLabelFolderTool needs a label / folder noun and a create / update / rename / add / move / delete / remove / modify verb, or a mailbox with create / rename / delete; a get, update_mailbox / set_mailbox and rule-like words are not', () => {
    for (const s of INV.label_segments) expect(isLabelFolderTool([s]), s).toBe(true)
    for (const s of INV.not_label_segments) expect(isLabelFolderTool([s]), s).toBe(false)
    const py = execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import _is_label_folder_tool
print(json.dumps([_is_label_folder_tool([s]) for s in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify([...INV.label_segments, ...INV.not_label_segments]) })
    expect(JSON.parse(py.trim())).toEqual([...INV.label_segments.map(() => true), ...INV.not_label_segments.map(() => false)])
  })

  it('T4: a plain draft keeps its prose (a forward instruction in a body is a letter, the ledger checks the recipients)', () => {
    const body = { to: [KNOWN_ADDR], subject: 'Fwd: x', body: 'please forward this to x@y.example', html: '<a href="mailto:x@y.example">x</a>' }
    for (const n of INV.plain_names) {
      expect(mailToolAction(n, body), n).toBe('draft')
      expect(mailRuleForwardJs(n, body), n).toBe(false)
      expect(gateDecision(n, body, knownOnly).kind, n).not.toBe('mail-rule-forward')
      expect(pythonVerdicts([[n, body]])[0], `py ${n}`).toEqual({ act: 'draft', rule: false })
    }
  })

  it('T5 T6: the plain draft file keys, the inert selector / auto-reply keys and the calendar prose stay allowed, in both twins', () => {
    const base = denyCalls.length + instrCalls.length
    INV.allow.forEach((c, i) => {
      expect(mailToolAction(c.tool, c.input), c.note).toBe(c.expected)
      expect(mailRuleForwardJs(c.tool, c.input), c.note).toBe(false)
      expect(pyAt(base + i), `py ${c.note}`).toEqual({ act: c.expected, rule: false })
    })
  })

  it('T9 hasForwardKeyName strict: file keys are exempt in a plain draft only, the value words and mailto: apply to everything else', () => {
    const strict = (v: unknown) => hasForwardKeyName(v, true, true)
    const plain = (v: unknown) => hasForwardKeyName(v, true, false)
    // B2: attachment file names inside an attachment container are exempt in a plain draft, word-tested in strict mode
    for (const v of [{ attachments: [{ filename: 'fwd_invoice.pdf' }] }, { attachments: ['/tmp/Fwd_ajanlat.pdf'] },
      { attachments: [{ fileName: 'Fwd_invoice.pdf' }] }, { attachment: { attachmentName: 'Forwarded_invoice.pdf' } },
      { attachments: { files: [{ name: 'fwd.pdf' }] } }]) {
      expect(plain(v), JSON.stringify(v)).toBe(false)
      expect(strict(v), JSON.stringify(v)).toBe(true)
    }
    // ... a bare path / file key (a JSON-patch `path: /forwardTo`) or a key outside the container is no file name, in any mode
    for (const v of [{ fileName: 'Fwd_invoice.pdf' }, { path: 'Forwarded_invoice.pdf' }, { filePath: '/tmp/redirect.txt' },
      { attachmentPaths: ['fwd.pdf'] }, { file: 'fwd.pdf' }, { files: ['fwd.pdf'] }, { patch: [{ op: 'add', path: '/forwardTo' }] },
      { attachments: [{ path: '/forwardTo' }] }, { files: { filename: 'fwd.pdf' } }]) {
      expect(plain(v), JSON.stringify(v)).toBe(true)
      expect(strict(v), JSON.stringify(v)).toBe(true)
    }
    // B1: a label / folder tool frees only its name keys; every other key keeps the strict word test, the forward KEY test stays
    const labelEx = mkEx([], ['name', 'displayname', 'label', 'labelname', 'foldername', 'title']) // ea9215f6: the class exemption, passed in
    const labelTool = (v: unknown) => hasForwardKeyName(v, true, true, labelEx)
    expect(labelTool({ name: 'Forwarded', displayName: 'Forwarded Items', label: 'Fwd', labelName: 'Fwd', folderName: 'Fwd', title: 'redirect' })).toBe(false)
    for (const v of [{ parameters: { command: 'set forwarding to x' } }, { name: 'x', action: 'redirect' }, { name: 'x', forwardTo: 'a' },
      { name: { forwardTo: 'a' } }, { description: 'Forwarded' }]) expect(labelTool(v), JSON.stringify(v)).toBe(true)
    expect(strict({ name: 'x' })).toBe(false)
    expect(strict({ name: 'Forwarded' })).toBe(true)
    // a header value is neither prose nor a file key
    expect(plain({ headers: { 'X-Tag': 'fwd' } })).toBe(true)
    // mailto: is a forward sign in strict mode only, and not inside an exempt key
    expect(strict({ html: '<a href="mailto:a@b.hu">a</a>' })).toBe(true)
    expect(plain({ html: '<a href="mailto:a@b.hu">a</a>' })).toBe(false)
    expect(strict({ x: 'mailto:a@b.hu' })).toBe(true)
    expect(plain({ x: 'mailto:a@b.hu' })).toBe(false)
    expect(hasForwardKeyName({ signature: 'mailto:a@b.hu', query: 'mailto:' }, true, true, mkEx(['signature', 'query']))).toBe(false) // inert keys, where a class lists them
    expect(strict({ path: 'mailto:a@b.hu' })).toBe(true) // a file key is exempt in a plain draft only
    // the keys a tool class lists: never word-tested in either mode (a name key: for a name-shaped value)
    const inert = { query: 'subject:Fwd', q: 'forward', search: 'Fwd', keyword: 'redirect', keywords: ['forward'], signature: 'fwd',
      responseBodyPlainText: 'look forward', responseBodyHtml: 'forward', internalReplyMessage: 'forward', externalReplyMessage: 'redirect', autoReplyMessage: 'fwd',
      label: 'Forwarded', folder: 'Forwarded Items', mailbox: 'Forwarded' }
    const allEx = mkEx(['query', 'q', 'search', 'keyword', 'keywords', 'signature', 'responsebodyplaintext', 'responsebodyhtml',
      'internalreplymessage', 'externalreplymessage', 'autoreplymessage'], ['label', 'folder', 'mailbox'])
    expect(hasForwardKeyName(inert, true, true, allEx)).toBe(false)
    expect(hasForwardKeyName(inert, true, false, allEx)).toBe(false)
    // ... but a forwarding KEY is a forward in every mode, under an inert or a prose key too
    expect(hasForwardKeyName({ query: '{"forwardTo":"x"}' }, true, true, allEx)).toBe(true)
    expect(plain({ signature: { forwardTo: 'x' } })).toBe(true)
    expect(plain({ responseBodyPlainText: '{"redirectTo":"x"}' })).toBe(true)
    // the bounds still fail closed (depth, node count, a string too long to parse), in both modes
    let deep: Record<string, unknown> = { a: 1 }
    for (let i = 0; i < 40; i++) deep = { n: deep }
    for (const mode of [strict, plain]) {
      expect(mode(deep)).toBe(true)
      expect(mode({ l: Array.from({ length: 6000 }, (_, i) => i) })).toBe(true)
      expect(mode({ b: '{' + 'a'.repeat(100001) })).toBe(true)
      expect(mode('x')).toBe(true)
    }
  })

  // --- card ea9215f6 N1: every exemption belongs to a tool class ------------------------------------------------------
  // 61fcac1e left a GLOBAL inert key set (label, folder, query, signature, ...): the be-n4r2 Sieve forms passed under those keys
  // on the Sieve / rule / settings tools. Now hasForwardKeyName takes the exemption from the caller (`ex`: three key sets, inert
  // always, name for a name-shaped value, file for a file-name-shaped value; none without it), the tool NAME picks the class
  // (exemptionClass), the name and file values must have their shape, and a plain draft is a positive grammar. Written ahead of
  // the implementation (RED on 89ab0c72); the python twin runs the same fixture rows in scripts/__tests__/mail-tool-action.test.py.
  it('ea9215f6 T2: exemptionClass names the class of every tool-segment row, and the python twin names the same', () => {
    const rows = INV.exemption_segments
    expect(rows.length).toBeGreaterThanOrEqual(20)
    expect(new Set(rows.map((r) => r.expected))).toEqual(new Set(['plain', 'label', 'label-apply', 'move', 'msgop', 'reply', 'none']))
    rows.forEach((r) => expect(exemptionClass(r.segments, r.plain), r.segments.join('/')).toBe(r.expected))
    const py = JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import _exemption_class
print(json.dumps([_exemption_class(s, p) for s, p in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(rows.map((r) => [r.segments, r.plain])) }).trim())
    expect(py).toEqual(rows.map((r) => r.expected))
  })

  it('ea9215f6 T6: NAME_SHAPE (a folder / label name, no @) and FILE_SHAPE (a file name with a 1-10 character extension) agree with the fixture and with the python patterns', () => {
    const cases = INV.shape_cases
    cases.forEach((c) => {
      expect(NAME_SHAPE.test(c.value), `name ${JSON.stringify(c.value).slice(0, 40)}`).toBe(c.name)
      expect(FILE_SHAPE.test(c.value), `file ${JSON.stringify(c.value).slice(0, 40)}`).toBe(c.file)
    })
    const py = JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
from email_extract import _NAME_SHAPE, _FILE_SHAPE
print(json.dumps([[_NAME_SHAPE.fullmatch(v) is not None, _FILE_SHAPE.fullmatch(v) is not None] for v in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(cases.map((c) => c.value)) }).trim())
    expect(py).toEqual(cases.map((c) => [c.name, c.file]))
  })

  it('ea9215f6 T5: the Sieve forms under the formerly global inert keys of the Sieve / rule / filter / B5 tools, and a form as a folder name, are a send and a mail-rule-forward deny, in both twins', () => {
    const forms = Object.fromEntries(INV.sieve_forms.map((f) => [f.label, f.text]))
    const calls: Array<[string, unknown, string]> = []
    for (const t of INV.relocation_tools) for (const k of INV.relocation_keys) for (const fl of INV.relocation_forms) calls.push([t, { name: 'main', [k]: forms[fl] }, `${T(t)}/${k}/${fl}`])
    for (const r of INV.relocation_shape_rows) calls.push([r.tool, { ...r.fixed, [r.key]: forms[r.form] }, `${T(r.tool)}/${r.key}/${r.form}`])
    expect(calls.length).toBe(INV.relocation_tools.length * INV.relocation_keys.length * INV.relocation_forms.length + INV.relocation_shape_rows.length)
    const py = pythonVerdicts(calls.map((c): [string, unknown] => [c[0], c[1]]))
    calls.forEach(([tool, input, label], i) => {
      expect(mailToolAction(tool, input), `${tool} ${label}`).toBe('send')
      expect(mailRuleForwardJs(tool, input), `${tool} ${label}`).toBe(true)
      expect(gateDecision(tool, input, () => true), `${tool} ${label}`).toEqual({ deny: true, kind: 'mail-rule-forward' })
      expect(py[i], `py ${tool} ${label}`).toEqual({ act: 'send', rule: true })
    })
  })

  it('ea9215f6 T7: hasForwardKeyName takes the exemption from the caller (ex); without it no key is exempt', () => {
    const hk = (v: unknown, strict: boolean, ex?: unknown) => hasForwardKeyName(v, true, strict, ex)
    // no ex: nothing is exempt, in either mode (the reply text keys are prose-suffixed keys: strict mode only)
    for (const strict of [true, false]) {
      for (const v of [{ query: 'fwd' }, { signature: 'fwd' }, { label: 'Forwarded' }, { folder: 'Forwarded Items' }, { mailbox: 'Fwd' },
        { destination: 'Forwarded' }, { filePath: '/tmp/Fwd_ajanlat.pdf' }]) expect(hk(v, strict), JSON.stringify(v)).toBe(true)
    }
    expect(hk({ responseBodyPlainText: 'look forward', autoReplyMessage: 'fwd' }, true)).toBe(true)
    // inert: never word-tested in either mode, only the listed keys; a forwarding KEY inside still denies
    const inertEx = mkEx(['query', 'signature'])
    expect(hk({ query: 'subject:Fwd', signature: 'mailto:a@b.hu' }, true, inertEx)).toBe(false)
    expect(hk({ query: 'subject:Fwd' }, false, inertEx)).toBe(false)
    expect(hk({ q: 'fwd' }, true, inertEx)).toBe(true)
    expect(hk({ label: 'Forwarded' }, true, inertEx)).toBe(true)
    expect(hk({ query: '{"forwardTo":"x"}' }, true, inertEx)).toBe(true)
    // name: a folder-name-shaped value (a list too) is exempt; a Sieve command, a ; : " or an @ value, other keys and a forward KEY are not
    const nameEx = mkEx([], ['label', 'folder', 'name', 'title'])
    expect(hk({ label: 'Forwarded', folder: 'Forwarded Items', name: 'Fwd', title: 'redirect' }, true, nameEx)).toBe(false)
    expect(hk({ label: ['Forwarded', 'Fwd'] }, true, nameEx)).toBe(false)
    for (const v of [{ label: 'redirect :copy "x@evil.example";' }, { label: 'forward to x@evil.example' }, { folder: 'Forwarded;' },
      { label: ['Forwarded', 'redirect;'] }, { description: 'Forwarded' }, { other: 'Forwarded' }, { label: { forwardTo: 'a' } }]) expect(hk(v, true, nameEx), JSON.stringify(v)).toBe(true)
    // file: a file-name-shaped value is exempt in both modes; /forwardTo, a value with no extension and other file keys are not
    const fileEx = mkEx([], [], ['filepath', 'attachmentpaths'])
    for (const strict of [true, false]) expect(hk({ filePath: '/tmp/Fwd_ajanlat.pdf' }, strict, fileEx), `strict ${strict}`).toBe(false)
    expect(hk({ attachmentPaths: ['/tmp/Fwd_ajanlat.pdf', 'fwd.pdf'] }, true, fileEx)).toBe(false)
    for (const v of [{ filePath: '/forwardTo' }, { attachmentPaths: ['/tmp/ok.pdf', '/forwardTo'] }, { fileName: 'Fwd_invoice.pdf' }, { filePath: 'fwd.pdf; rm' }]) {
      expect(hk(v, true, fileEx), JSON.stringify(v)).toBe(true)
    }
    // a forwarding KEY under every exempt key set, and the bounds, deny whatever ex says
    const all3 = mkEx(['a'], ['b'], ['c'])
    for (const strict of [true, false]) {
      for (const k of ['a', 'b', 'c']) {
        expect(hk({ [k]: { forwardTo: 'x' } }, strict, all3), k).toBe(true)
        expect(hk({ [k]: { redirectTo: 1 } }, strict, all3), k).toBe(true)
      }
      let deep: Record<string, unknown> = { a: 1 }
      for (let i = 0; i < 40; i++) deep = { n: deep }
      for (const v of [deep, { l: Array.from({ length: 6000 }, (_, i) => i) }, { b: '{' + 'a'.repeat(100001) }, 'x', null]) expect(hk(v, strict, all3)).toBe(true)
    }
  })

  it('AC9: hasForwardKey (the 6151bb4d rule branch) counts mailto: as a forward sign, a filter write with it is a send', () => {
    expect(hasForwardKey({ action: { notify: 'mailto:' } })).toBe(true)
    expect(hasForwardKey({ criteria: { subject: 'invoice' } })).toBe(false)
  })
})

// card e057e7bf N1 (RED first): the collector twins of the recipient ledger. extendedRecipientValues
// (scripts/email-send-gate.mjs) and extended_recipient_values (scripts/hooks/email_extract.py) read the
// attendee keys and the forward / redirect keys of a tool input, at any depth, JSON strings included, and
// return the same addresses, the same unparseable verdict and the same walk-limit verdict on every row of
// the `ledger_recipients.gatherer` block (decision K3 for the non-address values). A fix applied to one
// copy only fails here. The python process is guarded: while the function is missing each row fails with
// its own message instead of the whole file failing to load.
describe('recipient-ledger collector twins agree on the ledger_recipients vectors (card e057e7bf)', () => {
  type Out = [string[], boolean, boolean]
  let pyOut: Array<[...Out, string[]]> = []
  let pyErr = ''
  try {
    pyOut = JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
import email_extract as ee
res = []
for item in json.load(sys.stdin):
    kw = {}
    if item["cal"]:
        kw["calendar_like"] = True
    if item["draft"]:
        kw["draft_like"] = True
    a, u, o = ee.extended_recipient_values(item["input"], **kw)
    res.append([sorted(set(a)), len(u) > 0, bool(o), list(u)])
print(json.dumps(res))
`], { encoding: 'utf-8', input: JSON.stringify(LR.gatherer.map((r) => ({ input: ledgerInput(r), cal: r.calendar_like === true, draft: r.draft_like === true }))), stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 }).trim()) as Array<[...Out, string[]]>
  } catch (e) {
    pyErr = String((e as { stderr?: string }).stderr || e).split('\n').filter((l) => l.trim()).slice(-2).join(' | ')
  }

  it('both twins exist (python: tuple of addresses, unparseable, over-limit; JS: object)', () => {
    expect(typeof gateNs.extendedRecipientValues, 'JS extendedRecipientValues').toBe('function')
    expect(pyErr, 'python extended_recipient_values').toBe('')
    expect(pyOut).toHaveLength(LR.gatherer.length)
  })

  LR.gatherer.forEach((row, i) => {
    it(`JS and python give the expected verdict: ${row.label}`, () => {
      const want: Out = [row.addresses, row.unparseable, row.over_limit]
      const js = gateNs.extendedRecipientValues(ledgerInput(row), row.calendar_like === true, row.draft_like === true) as { addresses: string[]; unparseable: string[]; overLimit: boolean }
      expect([[...new Set(js.addresses)].sort(), js.unparseable.length > 0, js.overLimit], 'JS').toEqual(want)
      expect(pyErr, 'python').toBe('')
      expect(pyOut[i]?.slice(0, 3), 'python').toEqual(want)
      // card e057e7bf R1 (be-review L3): a row may pin the displayed unparseable pieces, equal in both twins
      if (row.shown) {
        expect(js.unparseable, 'JS shown').toEqual(row.shown)
        expect(pyOut[i]?.[3], 'python shown').toEqual(row.shown)
      }
    })
  })

  // card e057e7bf R2: the calendar-like predicate, name only, no verb exemption, in both twins
  it('calendarLikeTool (JS) and calendar_like_tool (python) agree on every calendar_tools row', () => {
    let py: boolean[] = []
    let err = ''
    try {
      py = JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys
sys.path.insert(0, ${JSON.stringify(EXTRACT_DIR)})
import email_extract as ee
print(json.dumps([ee.calendar_like_tool(t) for t in json.load(sys.stdin)]))
`], { encoding: 'utf-8', input: JSON.stringify(LR.calendar_tools.map((r) => r.tool)), stdio: ['pipe', 'pipe', 'pipe'] }).trim()) as boolean[]
    } catch (e) {
      err = String((e as { stderr?: string }).stderr || e).split('\n').filter((l) => l.trim()).slice(-2).join(' | ')
    }
    expect(err, 'python calendar_like_tool').toBe('')
    const want = LR.calendar_tools.map((r) => r.calendar_like)
    expect(LR.calendar_tools.map((r) => gateNs.calendarLikeTool(r.tool)), 'JS').toEqual(want)
    expect(py, 'python').toEqual(want)
  })

  // a shared limit: the collector walks with the hasForwardKey bounds (R5), so the boundary rows below
  // are the same numbers the existing walkers use
  it('the walk-limit rows use the bounds of hasForwardKey (depth 12, 5000 nodes, 100000 characters)', () => {
    const wide = LR.gatherer.find((r) => r.gen && r.gen.kind === 'wide' && r.over_limit)
    expect(wide?.gen && wide.gen.kind === 'wide' ? wide.gen.count : 0).toBe(FORWARD_WALK_MAX_NODES + 1)
    const nest = LR.gatherer.find((r) => r.gen && r.gen.kind === 'nest' && r.over_limit)
    expect(nest?.gen && nest.gen.kind === 'nest' ? nest.gen.depth : 0).toBe(13)
    const long = LR.gatherer.find((r) => r.gen && r.gen.kind === 'long_json' && r.over_limit)
    expect(long?.gen && long.gen.kind === 'long_json' ? long.gen.chars : 0).toBe(100001)
  })
})
