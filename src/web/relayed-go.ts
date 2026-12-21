// Card 7a219f7e: which delivered row earns RELAYED_GO_ADDENDUM (src/web/agent-message-wrap.ts). A module of its own,
// so the delivery call sites import it from here: the many tests that mock agent-message-wrap.js with an explicit
// export list keep working unchanged.
import { MAIN_AGENT_ID } from '../config.js'
import { getDb } from '../db.js'
import { resolveOwnerIdentity } from '../owner-identity.js'
import type { AgentMessageCategory } from './agent-message-wrap.js'

// Card 7a219f7e: the recipients for which a relayed owner GO from the main agent is framed as the owner's
// authorization within its scope (the owner's decision, tg 12017, 2026-12-21). A code constant on purpose: no .env
// line, no agent-config field, nothing the recipient or any other agent can switch on for itself.
export const RELAYED_GO_RECIPIENTS: ReadonlySet<string> = new Set(['fejleszto'])

// Card 7a219f7e M2: the GO names the owner's Telegram message on its FIRST line, in exactly this form. The content is
// covered by the v2 signature, so the id cannot be changed after the server signed the row.
export const RELAYED_GO_TG_MARKER_RX = /^\[GO tg:(\d{1,15})\]/

/**
 * Card 7a219f7e M2: is `tgMsgId` an inbound message of the owner's chat to the main agent's bot (conversation_log,
 * written by the ledger-capture hook)? Only the id is read, never the text. Fails closed: no owner chat, or any error,
 * is "not found".
 */
export function ownerInboundMessageExists(tgMsgId: string, ownerChat: () => string | null = () => resolveOwnerIdentity().chatId): boolean {
  try {
    const chat = ownerChat()
    if (!chat) return false
    return getDb()
      .prepare(`SELECT 1 FROM conversation_log WHERE direction = 'in' AND agent_id = ? AND chat_id = ? AND message_id = ? LIMIT 1`)
      .get(MAIN_AGENT_ID, chat, tgMsgId) !== undefined
  } catch {
    return false
  }
}

/**
 * Card 7a219f7e: true when this row earns RELAYED_GO_ADDENDUM. Row fields first, never the content's wording: a
 * trusted-peer row from the main agent (exact raw from_agent) to a RELAYED_GO_RECIPIENTS agent, whose v2 signature
 * checks out (v1 does not cover sender_auth) and whose sender was authenticated by the main agent's own current send
 * key. sig_ok alone is not enough: MESSAGE_SENDER_AUTH is shadow, so a POST with the shared dashboard token and
 * from=<main> is accepted and signed too, with sender_auth 'unsigned'. 'internal', 'receipt_verified', 'verified_prev'
 * and every other verdict keep the ordinary notice.
 * L1: a redelivered row, or one with a newer row from the same sender, is not granted (a stale GO is re-checked).
 * M2: the signed content's first line names the owner's Telegram message ([GO tg:<id>]), and that id must be an
 * inbound message of the owner's chat. The lookup runs last, only when every row-field condition already holds.
 */
export function relayedGoFor(
  row: { from_agent: string; to_agent: string; sender_auth?: string | null; content: string },
  verdict: { ok: true; version: string } | { ok: false },
  category: AgentMessageCategory,
  freshness: { newerFromSameSender?: number; redelivered?: boolean } | undefined,
  ownerMessageFound: (tgMsgId: string) => boolean = ownerInboundMessageExists,
): boolean {
  if (!(category === 'trusted-peer'
    && verdict.ok === true && verdict.version === 'v2'
    && row.from_agent === MAIN_AGENT_ID
    && RELAYED_GO_RECIPIENTS.has(row.to_agent)
    && row.sender_auth === 'verified')) return false
  if (!freshness || freshness.redelivered !== false || (freshness.newerFromSameSender ?? 1) !== 0) return false
  const m = RELAYED_GO_TG_MARKER_RX.exec(row.content)
  return m !== null && ownerMessageFound(m[1]) === true
}
