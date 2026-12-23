// Card 9f6ad95a (owner-button GO), node N2a: the creation of a relayed_go
// approval, called by POST /api/approvals for that one category (the route only
// wires it in). Modelled on web/owner-merge/create.ts, without git. Every refusal
// names a field or a reason, never a payload value.

import { randomUUID } from 'node:crypto'
import type { Approval } from '../../db.js'
import { MAIN_AGENT_ID } from '../../config.js'
import type { RouteContext } from '../routes/types.js'
import { parseRelayedGoPayload } from './payload.js'
import { createRelayedGoApproval } from './store.js'

export const RELAYED_GO_DEFAULT_TIMEOUT_S = 3600
export const RELAYED_GO_MIN_TIMEOUT_S = 300
export const RELAYED_GO_MAX_TIMEOUT_S = 14400

export type RelayedGoCreateOutcome =
  | { ok: true; approval: Approval }
  | { ok: false; status: 400 | 403 | 409 | 429; body: Record<string, unknown> }

function bad(field: string, error: string): RelayedGoCreateOutcome {
  return { ok: false, status: 400, body: { error, field } }
}

export function createRelayedGoRequest(input: {
  /** trimmed by the route */
  agentId: string
  /** trimmed by the route */
  actionDescription: string
  actionPayload: unknown
  /** format already checked by the route when present */
  contentHash: unknown
  timeoutSeconds: unknown
  forAgent: unknown
  ownerApprovedMessageId: unknown
  auth: RouteContext['auth']
}): RelayedGoCreateOutcome {
  // Only the main agent asks for an owner GO: an agent's own token is refused, whatever it names.
  const tokenAgent = input.auth?.kind === 'token' ? input.auth.tokenAgent : undefined
  if (tokenAgent || input.agentId !== MAIN_AGENT_ID) {
    return { ok: false, status: 403, body: { error: 'relayed_go is filed by the main agent only', reason: 'requester_mismatch' } }
  }
  if (input.forAgent !== undefined && input.forAgent !== null) return bad('for_agent', 'for_agent is not accepted for relayed_go')
  if (input.ownerApprovedMessageId !== undefined && input.ownerApprovedMessageId !== null) {
    return bad('owner_approved_message_id', 'owner_approved_message_id is not accepted for relayed_go: only the owner\'s button decides it')
  }
  if (typeof input.contentHash !== 'string') return bad('content_hash', 'content_hash is required for relayed_go: the sha256 of the canonical action_payload')
  const parsed = parseRelayedGoPayload(input.actionPayload)
  if (!parsed.ok) return bad(parsed.field, 'action_payload is not a valid canonical relayed_go payload')
  if (parsed.contentHash !== input.contentHash) return bad('content_hash', 'content_hash is not the sha256 of the canonical action_payload')

  const t = input.timeoutSeconds ?? RELAYED_GO_DEFAULT_TIMEOUT_S
  if (typeof t !== 'number' || !Number.isFinite(t) || t < RELAYED_GO_MIN_TIMEOUT_S) {
    return bad('timeout_seconds', `timeout_seconds must be at least ${RELAYED_GO_MIN_TIMEOUT_S} for relayed_go`)
  }

  const made = createRelayedGoApproval({
    id: randomUUID(),
    agentId: input.agentId,
    actionDescription: input.actionDescription,
    actionPayload: parsed.canonical,
    contentHash: parsed.contentHash,
    timeoutAt: Math.floor(Date.now() / 1000) + Math.min(Math.floor(t), RELAYED_GO_MAX_TIMEOUT_S),
  })
  if (made.ok) return { ok: true, approval: made.approval }
  if (made.reason === 'relayed_go_rate_limited') {
    return { ok: false, status: 429, body: { error: 'relayed_go_rate_limited', reason: 'relayed_go_rate_limited' } }
  }
  return {
    ok: false, status: 409,
    body: { error: 'another relayed_go request is pending', reason: 'relayed_go_pending', blocking_id: made.blockingId },
  }
}
