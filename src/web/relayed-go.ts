// Card 7a219f7e: which delivered row earns RELAYED_GO_ADDENDUM (src/web/agent-message-wrap.ts). A module of its own,
// so the delivery call sites import it from here: the many tests that mock agent-message-wrap.js with an explicit
// export list keep working unchanged.
import { MAIN_AGENT_ID } from '../config.js'
import type { AgentMessageCategory } from './agent-message-wrap.js'

// Card 7a219f7e: the recipients for which a relayed owner GO from the main agent is framed as the owner's
// authorization within its scope (the owner's decision, tg 12017, 2026-12-21). A code constant on purpose: no .env
// line, no agent-config field, nothing the recipient or any other agent can switch on for itself.
export const RELAYED_GO_RECIPIENTS: ReadonlySet<string> = new Set(['fejleszto'])

/**
 * Card 7a219f7e: true when this row earns RELAYED_GO_ADDENDUM. Row fields only, never the content: a trusted-peer row
 * from the main agent (exact raw from_agent) to a RELAYED_GO_RECIPIENTS agent, whose v2 signature checks out (v1 does
 * not cover sender_auth) and whose sender was authenticated by the main agent's own current send key. sig_ok alone is
 * not enough: MESSAGE_SENDER_AUTH is shadow, so a POST with the shared dashboard token and from=<main> is accepted and
 * signed too, with sender_auth 'unsigned'. 'internal', 'receipt_verified', 'verified_prev' and every other verdict
 * keep the ordinary notice.
 */
export function relayedGoFor(
  row: { from_agent: string; to_agent: string; sender_auth?: string | null },
  verdict: { ok: true; version: string } | { ok: false },
  category: AgentMessageCategory,
): boolean {
  return category === 'trusted-peer'
    && verdict.ok === true && verdict.version === 'v2'
    && row.from_agent === MAIN_AGENT_ID
    && RELAYED_GO_RECIPIENTS.has(row.to_agent)
    && row.sender_auth === 'verified'
}
