import { randomUUID } from 'node:crypto'
import type { Approval } from '../../db.js'
import type { RouteContext } from '../routes/types.js'
import { CREDIT_GATE_REQUESTER_RE } from '../credit-gate/approval-payload.js'
import { parseProdMergePayload, type ProdMergePayload } from './approval-payload.js'
import { checkRepoConfig } from './git.js'
import { commitExists, currentBranch, head, isAncestor, type RepoFailure } from './repo-state.js'
import { createProdMergeApproval, prodMergeSlotRefusal, prodMergeTimeoutAt, PROD_MERGE_MIN_TIMEOUT_S, type ProdMergeSlotRefusal } from './store.js'

// Card 4e0013c8 (owner-button prod merge), node N3: the creation of a prod_merge
// approval, called by POST /api/approvals for that one category (the route only
// wires it in). Order (spec 4, E1-E3, E16-E18, B6):
//   requester (E17: a sub-agent's own token must name itself) -> owner-lane
//   fields refused -> bare agent id and content_hash (E3) -> canonical payload
//   (E1) -> hash -> repo: config allowlist FIRST, no other git call when it
//   fails (E16) -> branch, base == HEAD, tip != base (B6), tip exists, tip
//   descends from base (E2) -> capped insert with its `requested` event (E18).
// Every refusal names a field or a reason, never a payload value.

export type ProdMergeCreateOutcome =
  | { ok: true; approval: Approval }
  | { ok: false; status: 400 | 403 | 409 | 429; body: Record<string, unknown> }

function bad(field: string, error: string, reason?: string): ProdMergeCreateOutcome {
  return { ok: false, status: 400, body: { error, field, ...(reason ? { reason } : {}) } }
}

/** The 1-pending slot and the rolling rate limit as an HTTP refusal (409 / 429). */
function slotRefusal(r: ProdMergeSlotRefusal): ProdMergeCreateOutcome {
  if (r.reason === 'prod_merge_rate_limited') {
    return { ok: false, status: 429, body: { error: 'prod_merge_rate_limited', reason: 'prod_merge_rate_limited' } }
  }
  return {
    ok: false, status: 409,
    body: { error: 'another prod_merge request is pending', reason: 'prod_merge_pending', blocking_id: r.blockingId },
  }
}

function repoFailure(f: RepoFailure): ProdMergeCreateOutcome {
  if (f.reason === 'repo_config') {
    return { ok: false, status: 400, body: { error: `the repository's local config has a key outside the allowlist: ${f.key}`, reason: 'repo_config', key: f.key } }
  }
  return { ok: false, status: 400, body: { error: `the repository could not be read (${f.detail})`, reason: 'git_failed' } }
}

/** The repo checks of spec 4 / E2 / E16 on the server's own checkout (PROJECT_ROOT, never a request value). */
export async function checkProdMergeRepo(payload: ProdMergePayload): Promise<{ ok: true } | ProdMergeCreateOutcome> {
  const config = await checkRepoConfig()
  if (!config.ok) return repoFailure(config)
  const branch = await currentBranch()
  if (!branch.ok) return repoFailure(branch)
  if (branch.value !== payload.branch) return bad('branch', 'branch is not the checked-out branch of the live repository', 'branch_mismatch')
  const h = await head()
  if (!h.ok) return repoFailure(h)
  if (h.value !== payload.base_sha) return bad('base_sha', 'base_sha is not the HEAD of the live repository', 'base_not_head')
  if (payload.tip_sha === payload.base_sha) return bad('tip_sha', 'tip_sha equals base_sha: nothing to merge', 'tip_is_base')
  const exists = await commitExists(payload.tip_sha)
  if (!exists.ok) return repoFailure(exists)
  if (!exists.value) return bad('tip_sha', 'tip_sha names no commit of the repository', 'tip_unknown')
  const anc = await isAncestor(payload.base_sha, payload.tip_sha)
  if (!anc.ok) return repoFailure(anc)
  if (!anc.value) return bad('tip_sha', 'tip_sha does not descend from base_sha: not a fast-forward', 'not_descendant')
  return { ok: true }
}

export async function createProdMergeRequest(input: {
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
}): Promise<ProdMergeCreateOutcome> {
  const { agentId } = input
  // E17 (B2): a sub-agent's own token is authenticated; it may only request as itself. The shared
  // token has no tokenAgent, so its agent_id is self-declared (and recorded as such below).
  const tokenAgent = input.auth?.kind === 'token' ? input.auth.tokenAgent : undefined
  if (tokenAgent && agentId !== tokenAgent) {
    return { ok: false, status: 403, body: { error: 'agent_id must be the requesting agent itself for prod_merge', reason: 'requester_mismatch' } }
  }
  // A prod_merge row is decided only by the owner's button and consumed only by the server: a grant
  // to a sub-agent or a born-approved row has no meaning here, so neither is silently ignored.
  if (input.forAgent !== undefined && input.forAgent !== null) return bad('for_agent', 'for_agent is not accepted for prod_merge')
  if (input.ownerApprovedMessageId !== undefined && input.ownerApprovedMessageId !== null) {
    return bad('owner_approved_message_id', 'owner_approved_message_id is not accepted for prod_merge: only the owner\'s button decides it')
  }
  if (!CREDIT_GATE_REQUESTER_RE.test(agentId)) return bad('agent_id', 'agent_id must be a bare agent id for prod_merge')
  if (typeof input.contentHash !== 'string') return bad('content_hash', 'content_hash is required for prod_merge: the sha256 of the canonical action_payload')
  const parsed = parseProdMergePayload(input.actionPayload)
  if (!parsed.ok) return bad(parsed.field, 'action_payload is not a valid canonical prod_merge payload')
  if (parsed.contentHash !== input.contentHash) return bad('content_hash', 'content_hash is not the sha256 of the canonical action_payload')

  // F1 (S2a): a deadline under PROD_MERGE_MIN_TIMEOUT_S is refused; absent keeps the default.
  if (input.timeoutSeconds !== undefined && input.timeoutSeconds !== null
    && !(typeof input.timeoutSeconds === 'number' && Number.isFinite(input.timeoutSeconds) && input.timeoutSeconds >= PROD_MERGE_MIN_TIMEOUT_S)) {
    return bad('timeout_seconds', `timeout_seconds must be at least ${PROD_MERGE_MIN_TIMEOUT_S} for prod_merge`)
  }

  // F1 (S4a): the slot and the rate limit first, read-only, so a refused request spawns no git process.
  // createProdMergeApproval repeats it in its transaction (the pre-check can be stale by then).
  const early = prodMergeSlotRefusal()
  if (early) return slotRefusal(early)

  const repo = await checkProdMergeRepo(parsed.payload)
  if (!repo.ok) return repo

  const made = createProdMergeApproval({
    id: randomUUID(),
    agentId,
    actionDescription: input.actionDescription,
    actionPayload: parsed.canonical,
    contentHash: parsed.contentHash,
    timeoutAt: prodMergeTimeoutAt(input.timeoutSeconds),
    actor: tokenAgent ? `token:${tokenAgent}` : `declared:${agentId}`,
    tipSha: parsed.payload.tip_sha,
  })
  if (!made.ok) return slotRefusal(made)
  return { ok: true, approval: made.approval }
}
