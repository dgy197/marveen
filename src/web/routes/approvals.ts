import { GROMZO_KINDS, gromzoSourceOnDisk, plainCardRefusal, postAgentCreateToGromzo, postApprovalToGromzo } from '../agent-create-gromzo.js'
import { openPlainCards, plainCapNote, plainCardNote, trackPlainPost } from '../plain-approval-spec.js'
import { PERMISSION_CHANGE_CATEGORY, CALENDAR_INVITE_CATEGORY, SUPERSEDED_GATE_BLOCK, verifyGateFiling, type GateFilingResult, type VerifiedPermissionChange } from '../permission-change-spec.js'
import { DATA_DELETE_CATEGORY } from '../memory-delete-spec.js'
import { SLACK_APP_SCOPES_OP } from '../slack-app-scopes.js'
import { postAgentCreateToTelegramBot, startTelegramApprovalPoller, telegramApprovalsOn, telegramBotApi, APPROVAL_TELEGRAM_BOT_VAULT_KEY, type TelegramApprovalDeps } from '../approval-telegram-bot.js'
import { getSecret } from '../vault.js'
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync, existsSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { PROJECT_ROOT, MAIN_AGENT_ID, TELEGRAM_BOT_TOKEN, CHANNEL_PROVIDER, CHANNEL_TOKEN, DASHBOARD_PUBLIC_URL, WEB_PORT } from '../../config.js'
import {
  consumeApproval, consumeCategoryApproval,
  CATEGORY_CONSUME_DEFAULT_WINDOW_S, CATEGORY_CONSUME_MAX_WINDOW_S,
  createApproval, getApproval, resolveApproval, listApprovals, expireTimedOutApprovals, clearSpentEmailPayloads,
  createAgentMessage, pushApprovalDecision, setApprovalTelegramMessageId, resolveApprovalFromTelegram,
  setApprovalCallbackNonceHashes, getDb, isOwnerVerified, PAYLOAD_MISMATCH_RESOLVER,
  getMemoryById, setGenericButtonBinds, resolveGenericApprovalFromTelegram, isGenericButtonIssued,
  decideApproval, markApprovalNotified, createServerFiledApproval, isServerFiledApproval, tvmiConsumedState,
  type Approval, type ApprovalTelegramRefusal, type TvmiAdvance,
  getApprovalGromzoPost, GROMZO_ONLY_APPROVAL_CATEGORIES, isPlainCardCategory,
} from '../../db.js'
import { logger } from '../../logger.js'
import { findDuplicateKey, hasFormatChars } from '../strict-json.js'
import { readBody, readBodyOrRefuse, json } from '../http-helpers.js'
import { approvalGranteeOf, approvalNotGrantedReason, identityDenialBody } from '../auth-gate.js'
import { ownerAlertChatOverride, resolveOwnerChatId, resolveAlertOwnerChat } from '../../owner-chat.js'
import { sendOwnerMessage, sendOwnerSlackDm, slackTargetFor, noticeTargetDrift, notifyOwner as notifyOwnerText } from '../../notify.js'
import { getEffectiveSettingValue } from '../../settings-store.js'
import { mainBotToken, ownerDmVerdict, SLACK_CHUNK } from '../../slack-notify.js'
import { reactionRoute, reactionsOn, repliesOn, dashboardOnlyLine, postReactionPrompt, startApprovalSlackSweeper, type RouteDeps } from '../approval-slack-route.js'
import { OWNER_TEXT, formatExpiry, type ApprovalLang } from '../approval-texts.js'
import { approvalTextLang } from '../agent-text-lang.js'
import { channelStateDir, readChannelToken, readTeamsCreds } from '../../channel-provider.js'
import { listAllAgentNames, isKnownAgent } from '../agent-config.js'
import { teamsCardRoute, teamsCardsOn, postApprovalCard, handleTeamsCardAction, type TeamsCardDeps } from '../approval-teams-card.js'
import { sendTeamsMessage } from '../../teams-send.js'
import { TEST_RUN_PREFIX } from '../../test-run-marker.js'
import { sendTelegramMessage, parseTelegramToken, type TelegramInlineKeyboard } from '../telegram.js'
import { envelopeBinding, type EnvelopeUnboundReason, type EnvelopeV1 } from '../../approval-envelope.js'
import { boundSmsEnvelope, parseSmsPayload, smsTextBlock, EXTERNAL_MESSAGE_CATEGORY } from '../external-message-payload.js'
import { buildCallbackData, isCallbackNonce, newCallbackNonce, nonceHash } from '../approval-callback-data.js'
import {
  isGenericButtonCategory, genericBinding, buildGenericApprovalText, fitsGenericButtonMessage,
  formatGenericOutcomeText, GENERIC_TOO_LONG_LINE,
} from '../approval-generic-buttons.js'
import {
  buildBoundApprovalMessages, formatOutcomeText,
  buildCreditGateApprovalText, buildCreditGatePlainText, formatCreditGateOutcomeText,
  CREDIT_GATE_CHANGED_OUTCOME,
  buildProdMergeApprovalText, buildProdMergePlainText, formatProdMergeOutcomeText, formatProdMergeAlreadyResolvedText,
  buildArticlePublishApprovalText, buildArticlePublishPlainText, formatArticlePublishOutcomeText, formatArticlePublishAlreadyResolvedText,
  type CreditGateIncidentView, type EnforceConfigView, type EnvelopeView, type ReservationVoidView,
  type SourceRevalidateView,
} from '../approval-telegram-text.js'
import { CONFIG_FILE, CREDIT_GATE_DIR, loadCreditGateConfigFile, PRICING_FILE } from '../credit-gate/config.js'
import { checkReservationVoidable, type ReservationVoidCheck } from '../credit-gate/gate.js'
import { enforceConfigView } from '../credit-gate/grant-status.js'
import { getCreditGateRuntime, loadPricingFile } from '../credit-gate/runtime.js'
import {
  CREDIT_GATE_REQUESTER_RE, claimsCreditGatePrefix, creditGateBinding, isCreditGateCategory, parseCreditGatePayload,
  type CreditGateUnboundReason, type ReservationVoidPayload, type SourceRevalidatePayload,
} from '../credit-gate/approval-payload.js'
import { mayActAsOwner, OWNER_SESSION_REQUIRED, refuseOwner } from './auth.js'
import { PROD_MERGE_CATEGORY, prodMergeBinding, type ProdMergeUnboundReason } from '../owner-merge/approval-payload.js'
import { createProdMergeRequest } from '../owner-merge/create.js'
import { consumeProdMergeApproval, listOwnerMergeEvents, type ProdMergeConsumeResult } from '../owner-merge/store.js'
import { runProdMerge, type ProdMergeOutcome } from '../owner-merge/executor.js'
import { currentBranch, diffSummary, head, revCount } from '../owner-merge/repo-state.js'
import { isStrictOwnerCategory } from '../owner-merge/strict-owner.js'
import { RELAYED_GO_CATEGORY, relayedGoBinding, type RelayedGoUnboundReason } from '../owner-go/payload.js'
import { createRelayedGoRequest } from '../owner-go/create.js'
import { consumeRelayedGoApproval } from '../owner-go/store.js'
import {
  buildRelayedGoApprovalText, buildRelayedGoPlainText, formatRelayedGoOutcomeText, formatRelayedGoAlreadyResolvedText,
} from '../owner-go/telegram-text.js'
import {
  ARTICLE_PUBLISH_CATEGORY, articlePublishBinding, articlePublishDescriptionTail, type ArticlePublishUnboundReason,
} from '../articles/publish-payload.js'
import { approverScopeFor, mayApprove } from '../approver-access.js'
import { formatInstallTime, installZoneLabel } from '../install-time.js'
import type { RouteContext } from './types.js'
import { fileAgentSpecRequest, AGENT_CREATE_CATEGORY, openCapRefusal } from '../agent-create-approval.js'
import { calledFromMainSession } from '../main-session-caller.js'
import { applyWithoutOwnerButton, fileScheduleChange, scheduleChangeOutcome, SCHEDULE_CHANGE_CATEGORY } from '../schedule-change-approval.js'
import { fileVoiceAction, consumeVoiceAction, voiceActionOutcome, VOICE_ACTION_CATEGORY } from '../voice-action-approval.js'
import { fileSettingChange, SETTING_CHANGE_CATEGORY } from '../setting-change-approval.js'
import { fileDriveFolderAllow, DRIVE_FOLDER_ALLOW_CATEGORY } from '../drive-folder-allow-approval.js'
import { fileSkillApprove, SKILL_APPROVE_CATEGORY } from '../skill-approve-approval.js'
import { approvePending, getPending, holdReason } from '../skill-quarantine.js'
import { serializeSkillsDir } from '../skills-dir-queue.js'
import { internalApprovalsLogOnly, mainSessionInLogMode } from '../internal-approvals.js'
import { recordAction } from '../../action-log.js'
import { readVaultAcl, isAgentReadableDecodedVaultId, claimedAgentOf } from '../vault-acl.js'
import {
  TVMI_CANDIDATE_CATEGORY, TVMI_CANDIDATE_GRANTEE, TVMI_MAX_EXPIRY_S, TVMI_OWNER_DECIDED_ACTOR, TVMI_OWNER_RESOLVED_BY,
  TVMI_RUN_REF_RE, tvmiConsumeReply,
} from '../tvmi-candidate/approval.js'
import { loadTvmiReceiptKey, signTvmiReceipt, tvmiReceiptPublicJwk, TVMI_RECEIPT_ID_RE } from '../tvmi-candidate/receipt-key.js'
import { advanceTvmiHighwater, classifyTvmiHighwater, readTvmiHighwater, TvmiHighwaterError } from '../tvmi-candidate/highwater.js'

// Kanban 80d0e3c6: APPROVING is the owner's decision, so the two routes that make a row approved
// (the born-approved POST and PATCH status=approved) take an owner credential. Measured before:
// a caller with the shared token (every agent holds it) got an approved row on both routes, and
// the real email-approval-gate then let its letter through; through STANDING_CATEGORY the same
// row made every later letter to an address approval-free. The self-declared agent_id and
// resolved_by checks below stay, but they were never what stopped this.
// Who counts as the owner is the owner gate (mayActAsOwner, #2163): the owner's session, also when
// the browser sends the stored token alongside it; the bare token never, not even before the first
// dashboard login exists (OWNERGATE4-1104: every agent holds it, and could approve its own request).
// With no login yet, refuseOwner answers setup_required and says to create one.
const OWNER_ONLY = {
  ...OWNER_SESSION_REQUIRED,
  error: 'Approving needs the dashboard login (an owner session); the shared dashboard token can file, reject or time out a request, not approve one.',
}

/** The categories POST /api/approvals refuses, each with the path that files it. */
const OWN_FILING_PATH: ReadonlyMap<string, string> = new Map([
  ['second_review', 'POST /api/review-action'],
  [AGENT_CREATE_CATEGORY, 'POST /api/agent-specs'],
  [SCHEDULE_CHANGE_CATEGORY, 'POST /api/schedule-proposals'],
  [VOICE_ACTION_CATEGORY, 'POST /api/voice-actions'],
  [SETTING_CHANGE_CATEGORY, 'POST /api/setting-proposals'],
  [SKILL_APPROVE_CATEGORY, 'POST /api/skills/pending/<id>/request-approval'],
  [DRIVE_FOLDER_ALLOW_CATEGORY, 'POST /api/drive-folder-allow'],
])

/** GROMZOPERMCHG1217: what the requester reads when its category has no Gromzo card (Hungarian: the agents read it). */
export const NO_GROMZO_CARD_NOTE = 'A kérés beérkezett, de a gazda Gromzo-appjában NEM jelenik meg: ennek a kategóriának nincs Gromzo-kártyája. Ne várj Gromzo-döntésre; ha sürgős, szólj a fő ügynöknek.'
/** The same for a data_delete filed here (slice 2): only a memory delete, filed by its own route, has a card. */
export const DATA_DELETE_NO_CARD_NOTE = 'A kérés beérkezett, de a gazda Gromzo-appjában NEM jelenik meg: az itt beadott törlési kérésnek nincs Gromzo-kártyája. Ne várj Gromzo-döntésre: a fő ügynök kérdezze meg a gazdát. Emlék törlését ne itt kérd, hanem így: DELETE /api/memories/<id>.'

const AUTONOMY_CONFIG_PATH = join(PROJECT_ROOT, 'store', 'autonomy-config.json')

// APPROVALVAK821: a pending approval with timeout_at NULL can never reach the
// 'timeout' status -- the sweeper's WHERE clause skips it forever, so an
// unanswered request leaves the asking agent polling into eternity. No
// category carried timeout_minutes in any real install, which made the state
// STRUCTURALLY unreachable. Every request therefore gets a timeout: the
// caller's explicit timeout_seconds wins, then the category's
// timeout_minutes, then this default.
export const DEFAULT_TIMEOUT_MINUTES = 1440
// Cap: a timeout past a week is indistinguishable from the old "never".
export const MAX_TIMEOUT_SECONDS = 7 * 24 * 3600

function readCategoryTimeoutMinutes(category: string): number | null {
  try {
    if (!existsSync(AUTONOMY_CONFIG_PATH)) return null
    const config = JSON.parse(readFileSync(AUTONOMY_CONFIG_PATH, 'utf-8')) as {
      categories: { key: string; timeout_minutes?: number | null }[]
    }
    const cat = config.categories.find(c => c.key === category)
    if (!cat || cat.timeout_minutes == null) return null
    return cat.timeout_minutes
  } catch {
    return null
  }
}

/** Fork decision (card 2ff2428c): upstream's fixed 24 hours (GDECSTALECORE1218) is not taken. A permission_change
 *  request lives as every other one does (computeTimeoutAt); this is only the default when nothing names a lifetime. */
export const PERMISSION_CHANGE_TIMEOUT_S = DEFAULT_TIMEOUT_MINUTES * 60
/** GDECSTALECORE1218 (Samu 45733 5): the open permission_change requests, per requester and in all (agent_create's). */
export const PERMISSION_CHANGE_MAX_OPEN_PER_REQUESTER = 3
export const PERMISSION_CHANGE_MAX_OPEN = 20

/** GSHAREDFOLDERGATE1219 (Samu 105586 S3): the largest POST /api/approvals body of a gate-shaped request (the 32 KiB
 *  payload, \uXXXX-escaped, with its description). Only for those: any other request keeps readBody's limit. */
export const GATE_REQUEST_MAX_BODY = 256 * 1024
export { SUPERSEDED_GATE_BLOCK }

/** GSHAREDFOLDERGATE1219: a request the sharing gate's renderer checks at filing: permission_change or calendar_invite,
 *  with a non-empty payload that is not the Slack app scopes form (slack-app-scopes.ts, also permission_change, its own
 *  anchor). A request without a payload keeps today's path (Marveen 105560 D1(a), GPERMNOPAYLOAD1220). Anything else with
 *  a payload (not JSON, not an object) is gate-shaped too: the gate then refuses it with its own code. */
export function isGateShapedRequest(category: string, payload: unknown): payload is string {
  const c = category.trim()
  if ((c !== PERMISSION_CHANGE_CATEGORY && c !== CALENDAR_INVITE_CATEGORY) || typeof payload !== 'string' || payload === '') return false
  try {
    const p: unknown = JSON.parse(payload)
    return !(c === PERMISSION_CHANGE_CATEGORY && p !== null && typeof p === 'object' && !Array.isArray(p) && (p as Record<string, unknown>).op === SLACK_APP_SCOPES_OP)
  } catch {
    return true
  }
}

/** GDECSTALECORE1218: the requester's open permission_change request for the same call (reused), or the cap's
 *  refusal. One read; the filing runs it before the gate render (Samu 105586: a capped requester spends no python start)
 *  and again inside its transaction. [except]: a request this filing closes (superseded), not counted. */
function permissionChangeOpen(agent: string, contentHash: unknown, except?: string): { reused?: Approval; capped?: ReturnType<typeof openCapRefusal> } {
  const open = (getDb().prepare(`
    SELECT id, agent_id, content_hash, timeout_at FROM approvals WHERE category = ? AND status = 'pending' AND (timeout_at IS NULL OR timeout_at > ?)
  `).all(PERMISSION_CHANGE_CATEGORY, Math.floor(Date.now() / 1000)) as Array<{ id: string; agent_id: string; content_hash: string | null; timeout_at: number | null }>)
    .filter((o) => o.id !== except)
  const same = except === undefined && typeof contentHash === 'string' ? open.find((o) => o.agent_id === agent && o.content_hash === contentHash) : undefined
  const reused = same ? getApproval(same.id) : undefined
  if (reused) return { reused }
  if (open.length >= PERMISSION_CHANGE_MAX_OPEN || open.filter((o) => o.agent_id === agent).length >= PERMISSION_CHANGE_MAX_OPEN_PER_REQUESTER) {
    return { capped: openCapRefusal(PERMISSION_CHANGE_CATEGORY, open, agent, PERMISSION_CHANGE_MAX_OPEN_PER_REQUESTER) }
  }
  return {}
}

// Pure + exported for tests. `timeoutSeconds` is the request-body value as
// received (unknown): the scaffolded agent instructions have always told
// agents to send timeout_seconds, but the old handler never read it.
export function computeTimeoutAt(category: string, timeoutSeconds: unknown, nowMs: number = Date.now()): number {
  const now = Math.floor(nowMs / 1000)
  if (typeof timeoutSeconds === 'number' && Number.isFinite(timeoutSeconds) && timeoutSeconds > 0) {
    return now + Math.min(Math.floor(timeoutSeconds), MAX_TIMEOUT_SECONDS)
  }
  const catMinutes = readCategoryTimeoutMinutes(category)
  if (catMinutes != null && catMinutes > 0) return now + catMinutes * 60
  return now + DEFAULT_TIMEOUT_MINUTES * 60
}

// f2c5edb0: the window inside which an approved letter may still be consumed,
// counted from resolved_at. The SAME fixed value as the gate (APPROVAL_WINDOW_S
// in scripts/hooks/email-approval-gate.py; a test pins the two), so the two
// consume paths agree on when an approval has gone stale. No environment
// override on either side (ENVRELAXGATE1104): the hook cannot see the
// dashboard's launch environment, so an override here would split the two.
export const APPROVAL_WINDOW_S = 1800
export function approvalWindowSeconds(): number {
  return APPROVAL_WINDOW_S
}

// The consumer names the sending tool in the audit trail. Printable only (no
// control characters, checked by code point so the source carries no escape),
// 1-120 characters after trimming.
export function isConsumerName(v: unknown): v is string {
  if (typeof v !== 'string') return false
  const t = v.trim()
  if (t.length < 1 || t.length > 120) return false
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i)
    if (c < 32 || c === 127) return false
  }
  return true
}

// One RFC 5322 msg-id, angle brackets included: the sender generates it BEFORE
// the send and hands the same value to its mailer, so the approval row names the
// letter that used it.
export function isMessageId(v: unknown): v is string {
  return typeof v === 'string' && v.length <= 250 && /^<[^<>\s@]+@[^<>\s@]+>$/.test(v)
}

// A category key as the autonomy config spells them (email_send, data_delete,
// external_message): lower-case ASCII letter first, then letters, digits, underscore.
export function isCategoryKey(v: unknown): v is string {
  return typeof v === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(v)
}

// What the acting tool names as the thing that used the approval (a plan id,
// a change-list id). Printable, 1-250 characters after trimming.
export function isConsumeRef(v: unknown): v is string {
  if (typeof v !== 'string') return false
  const t = v.trim()
  if (t.length < 1 || t.length > 250) return false
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i)
    if (c < 32 || c === 127) return false
  }
  return true
}

// for_agent names one fleet agent. Same alphabet as sanitizeAgentIdent
// (prompt-safety.ts) and the 64-char cap of the X-Agent-Id claim, so the stored
// value is exactly what an agent token resolves to.
export function isForAgentName(v: unknown): v is string {
  return typeof v === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(v)
}

// The window the acting tool asks for, in seconds. Absent = the default;
// anything else must be a whole number inside 1..cap, or the call is refused
// (400) rather than silently clamped, so a tool learns its policy is not what
// it thinks.
export function categoryWindowSeconds(v: unknown): number | null {
  if (v === undefined || v === null) return CATEGORY_CONSUME_DEFAULT_WINDOW_S
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 1 || v > CATEGORY_CONSUME_MAX_WINDOW_S) return null
  return v
}

// The dashboard's Approvals page as the BROWSER reaches it (DASHBOARD_PUBLIC_URL, else this host's port), for the
// owner's message (APPROVALSLACK1030: the decision is one tap away). Exported for tests.
export function approvalsPageUrl(publicUrl: string = DASHBOARD_PUBLIC_URL, port: number = WEB_PORT): string {
  return `${publicUrl.trim().replace(/\/+$/, '') || `http://localhost:${port}`}/#approvals`
}

// Owner-facing text (Slack DM or the channel provider). Pure + exported for
// tests. Plain text (no markdown escaping concerns), proper accents: this is
// outgoing copy.
const DESCRIPTION_LINE_PREFIX = '┊ '
// Every character a client may render as a line break (CR, LF, VT, FF, NEL, LS, PS) splits the
// description, so no forged line escapes the frame (e487f46c ellenor E1).
const DESCRIPTION_LINE_BREAK = /\r\n|[\n\r\u000b\u000c\u0085\u2028\u2029]/

// APPROVALTAGEN1108: the frame (tag, expiry, decide line) is in [lang] (approval-texts.ts), the install's explicit
// AGENT_TEXT_LANG by default; the fork's bound-SMS and credit-gate blocks keep their own wording.
// GROMZOPERMCHG1217: with [gromzoPosted] (the request's card went out to the owner's Gromzo app) the decision line
// names the app, and the dashboard is the fallback line below it.
export function buildOwnerApprovalText(approval: Approval, lang: ApprovalLang = approvalTextLang(), gromzoPosted = false): string {
  const t = OWNER_TEXT[lang]
  // fec6335f N2b: a credit-gate request without its button message shows no
  // payload and no free text, and says that it cannot be decided this way.
  // Card 4e0013c8 (N5, spec D12): a prod_merge request the same, in its own words.
  if (isStrictOwnerCategory(approval.category)) {
    if (approval.category === PROD_MERGE_CATEGORY) {
      return buildProdMergePlainText({ agentId: approval.agent_id, id: approval.id, timeoutAt: approval.timeout_at })
    }
    if (approval.category === ARTICLE_PUBLISH_CATEGORY) {
      return buildArticlePublishPlainText({ agentId: approval.agent_id, id: approval.id, timeoutAt: approval.timeout_at })
    }
    if (approval.category === RELAYED_GO_CATEGORY) {
      return buildRelayedGoPlainText({ agentId: approval.agent_id, id: approval.id, timeoutAt: approval.timeout_at })
    }
    return buildCreditGatePlainText({
      agentId: approval.agent_id, category: approval.category, id: approval.id, timeoutAt: approval.timeout_at,
    })
  }
  // e487f46c B1: an external_message whose payload is the very SMS its content_hash
  // approves shows THAT number and text; the requester's free description follows,
  // marked as unverified, so it cannot pass for what will be sent.
  const sms = boundSmsEnvelope(approval)
  const body = sms
    ? [
        `SMS-szám: ${sms.number}`,
        ...smsTextBlock(sms.text),
        // The description is requester text too: framed per line, so a newline in it cannot
        // forge an SMS-szám, Lejárat or Döntés line either.
        'A kérő leírása (nem hitelesített):',
        ...approval.action_description.split(DESCRIPTION_LINE_BREAK).map(l => DESCRIPTION_LINE_PREFIX + l),
      ]
    : [approval.action_description]
  return [
    `${t.requestTag} ${approval.agent_id} | ${approval.category}`,
    ...body,
    `${t.expires}: ${formatExpiry(approval.timeout_at, lang)}`,
    ...(gromzoPosted
      ? [t.decideOnGromzo, t.orOnDashboard(approvalsPageUrl(), approval.id)]
      : [t.decideOnDashboard(approval.id), approvalsPageUrl()]),
  ].join('\n')
}

// The informative variant, for a row the owner already approved in the chat
// before it was filed. Pure + exported for tests. It must NOT read as a
// question -- the owner answering "mehet" a second time to a done deal is
// exactly the noise this replaces -- but it keeps the action visible in the
// owner's chat.
export function buildOwnerChatApprovedText(approval: Approval, ownerMessageId: number | string, lang: ApprovalLang = approvalTextLang()): string {
  const t = OWNER_TEXT[lang]
  return [
    `${t.chatApprovedTag} ${approval.agent_id} | ${approval.category}`,
    approval.action_description,
    t.chatApprovedBy(String(ownerMessageId)),
    t.nothingToDo,
    t.logOnDashboard(approval.id),
  ].join('\n')
}

// When the owner send is suppressed or fails AND the requester is the main
// agent, there is no in-band signal left at all: the leg-2 short-circuit
// below skips the main-agent message unconditionally. The old self-notify was
// useless but VISIBLE -- losing even that would rebuild the closed loop this
// card documents, one layer deeper (Marveen's review finding on #1026).
// Everyone else already got the normal main-agent notify, so the fallback is
// main-requester-only. The marker names the reason so the reader knows this
// is a degraded delivery, not the normal path.
// APPRREQSYSTXT1217: the fields of a from='system' approval notice. Such a row is signed and passes the agents'
// directive check, so it carries only what the server checked (system-directive.ts): the id, the agent and the
// category when they have the name and key form, the deadline. The requester's own text (action_description, and a
// category or agent of another form) stays in the approval row: the main agent reads it there, as data.
export function approvalNoticeFields(approval: Approval): string[] {
  return [
    `id=${approval.id}`,
    `agent=${isForAgentName(approval.agent_id) ? approval.agent_id : '<not an agent name>'}`,
    `category=${isCategoryKey(approval.category) ? approval.category : '<not a category key>'}`,
    `timeout_at=${approval.timeout_at ?? 'null'}`,
    `details=GET /api/approvals/${approval.id}`,
  ]
}

function fallbackInBand(approval: Approval, reason: string): void {
  if (approval.agent_id !== MAIN_AGENT_ID) return
  try {
    const content = [`[APPROVAL_REQUEST][OWNER_UNREACHED ${reason}]`, ...approvalNoticeFields(approval)].join(' ')
    createAgentMessage('system', MAIN_AGENT_ID, content)
  } catch (err) {
    logger.warn({ err, approvalId: approval.id }, 'approval in-band fallback failed too -- the request is only visible on the dashboard')
  }
}

// APPROVALVAK821 (a) -- the request must reach the OWNER, not only the main
// agent's inter-agent queue. Fire-and-forget on purpose: the POST response
// must not wait on the Telegram round-trip, and a failed send must not fail
// the request -- but it must be LOUD in the logs, because a silently
// undelivered approval is exactly the closed loop this fixes.
//
// 345f34e2 (N3b): on a Telegram install a bound email_send approval goes out as
// the full letter with approve/reject buttons (sendOwnerNotification below);
// everything else as the plain text above. The sends are queued, one
// notification at a time, in the background: the POST never waits for the queue.
//
// With `chatApprovedMessageId` set (upstream b1c76aae), the row is already
// approved (the owner said yes in that chat message) and the owner gets the
// informative note instead of the question. Things that differ on that path:
// there are NO buttons and no nonce (nothing is left to decide), the note's own
// message id is NOT stamped (telegram_message_id already names the owner's
// approving message), and a failed note does NOT fall back in-band -- the only
// requester allowed on this path is the main agent, which already knows the
// action is approved; an [APPROVAL_REQUEST] marker would mislead it.
// APPROVALSLACK1030 (2): what the reaction path reads, in one place (tests replace it).
export const reactionDeps: RouteDeps = {
  setting: (key) => String(getEffectiveSettingValue(key) ?? ''),
  token: () => mainBotToken(),
  ownerTarget: async () => (await slackTargetFor('owner')) || '',
  verdict: (channel, owner) => ownerDmVerdict(channel, owner),
  drift: (current) => noticeTargetDrift(current),
  chunk: SLACK_CHUNK,
  lang: () => approvalTextLang(),
}

// APPROVALTGBOT1128: what the Telegram approval bot reads, in one place (tests replace it). The token comes from the
// vault; the main bot's token is read only to refuse it as the approval bot.
export const telegramApprovalDeps: TelegramApprovalDeps = {
  setting: (key) => String(getEffectiveSettingValue(key) ?? ''),
  token: () => getSecret(APPROVAL_TELEGRAM_BOT_VAULT_KEY),
  mainToken: () => TELEGRAM_BOT_TOKEN || (CHANNEL_PROVIDER === 'telegram' ? CHANNEL_TOKEN : '') || null,
  // Marveen 6117: every agent's own Telegram bot, the hidden workers too
  agentTokens: () => listAllAgentNames().flatMap((agent) => { const token = parseTelegramToken(agent); return token ? [{ agent, token }] : [] }),
  alert: (text) => { try { createAgentMessage('system', MAIN_AGENT_ID, text) } catch (err) { logger.error({ err }, 'approval bot setup alert failed') } },
  api: telegramBotApi,
}

/** APPROVALTGBOT1128: the owner's clicks on the Telegram approval bot's posts, read by the server.
 *  Card ff8723f2 (A7): with APPROVAL_TELEGRAM_BOT off (the default) the poller is not even started: no timer, no vault
 *  read, no Telegram call. Switching it on takes effect at the next server start (fail-closed: until then a post, if
 *  one is made, is decided on the dashboard). Anything but an exact "on" (junk, empty, a throwing setting) stays off. */
export function startApprovalTelegramPoller(): void {
  let on = false
  try { on = telegramApprovalsOn(telegramApprovalDeps.setting) } catch { on = false }
  if (!on) return
  startTelegramApprovalPoller(telegramApprovalDeps)
}

// TEAMSAPPROVECARD1118: what the Teams approval card reads, in one place (tests replace it).
export const teamsCardDeps: TeamsCardDeps = {
  setting: (key) => String(getEffectiveSettingValue(key) ?? ''),
  creds: () => (CHANNEL_PROVIDER === 'teams' && CHANNEL_TOKEN ? readTeamsCreds(CHANNEL_TOKEN) : null),
  stateDir: () => channelStateDir('teams'),
  send: sendTeamsMessage,
  alert: (text) => { void sendOwnerMessage(text) },
}

/** AGENTCREATEPR3-1119: the owner's channel ask of a filed agent_create request (a server-filed request: the text is the
 *  server's). A seam for the test that a failing delivery leaves the request pending. */
const notifyAgentCreateDefault = (approval: Approval, lang: ApprovalLang): void => {
  // AGENTCREATEPR3-1119: also on the owner's Gromzo app when mxd can take decisions (never blocks; logged when not).
  // GROMZOPERMCHG1217: the owner's notice waits for its outcome (bounded) to say where to decide.
  notifyOwner(approval, null, true, lang, startGromzoPost((a, l) => postAgentCreateToGromzo(a, l), approval, lang))
  // APPROVALTGBOT1128: also with the separate Telegram approval bot when it is switched on (never blocks; logged when not)
  void postAgentCreateToTelegramBot(approval, lang, telegramApprovalDeps)
}
let agentCreateNotifier = notifyAgentCreateDefault
/** GROMZOPERMCHG1217: the Gromzo post of an agent-filed permission_change request (a seam for the tests). The post is its
 *  own filter: only a stored call the sharing gate would accept goes out (permission-change-spec.ts). */
type GateRequestPoster = (approval: Approval, lang: ApprovalLang, filed?: VerifiedPermissionChange) => Promise<unknown>
let permissionChangeGromzoPoster: GateRequestPoster = (approval, lang, filed) => postApprovalToGromzo(approval, lang, undefined, filed)
export function _setPermissionChangeGromzoPosterForTest(fn: GateRequestPoster | null): void {
  permissionChangeGromzoPoster = fn ?? ((approval, lang, filed) => postApprovalToGromzo(approval, lang, undefined, filed))
}

/** GROMZOPERMCHG1217 (Samu 102413): the longest the owner's channel notice waits for the Gromzo post's outcome. One post
 *  is two mxd calls of MXD_DASH_TIMEOUT_MS (5 s) per exchange, and a call can retry its exchange once (a re-issued
 *  token), so the calls alone do not bound it tightly; past this the notice goes with today's text. */
export const GROMZO_NOTICE_WAIT_MS = 10_000
let gromzoNoticeWaitMs = GROMZO_NOTICE_WAIT_MS
export function _setGromzoNoticeWaitMsForTest(ms: number | null): void { gromzoNoticeWaitMs = ms ?? GROMZO_NOTICE_WAIT_MS }

/** Starts a Gromzo post; a poster that throws (at once or later) only means "not posted", never a lost notice. */
function startGromzoPost(post: GateRequestPoster, approval: Approval, lang: ApprovalLang, filed?: VerifiedPermissionChange): Promise<unknown> {
  try { return post(approval, lang, filed).catch(() => 'error') } catch { return Promise.resolve('error') }
}

/** GROMZOPERMCHG1217 (slice 3): the plain card of a request just filed: its post, or why it gets none. The cap's count
 *  and the new card's own place are taken with nothing awaited in between, so parallel filings cannot pass it together. */
function startPlainCard(approval: Approval, lang: ApprovalLang): { post: Promise<unknown> } | { note: string } {
  const refusal = plainCardRefusal(approval, lang)
  const note = refusal ? plainCardNote(refusal) : plainCapNote(openPlainCards(approval.agent_id))
  return note !== null ? { note } : { post: trackPlainPost(approval, startGromzoPost(permissionChangeGromzoPoster, approval, lang)) }
}

/** GDECSTALECORE1218 (Samu PRR_kwDOR8_v088AAAABfsgYOA): an open request handed back to its requester again whose Gromzo
 *  row never landed (the post at filing said unavailable, refused or old_mxd) is posted again, the post only: no second
 *  owner or main-agent notice. A request that has its row is returned as it is. Dani 6422180728: at most one repost per
 *  request in REPOST_WINDOW_MS, so a requester re-filing in a loop neither wakes the main agent with the post's own
 *  alert (old_mxd, refused, not verifiable) nor probes mxd once per call. */
export const REPOST_WINDOW_MS = 10 * 60_000
const lastRepostAt = new Map<string, number>()
function repostIfNeverPosted(post: (approval: Approval, lang: ApprovalLang) => Promise<unknown>, approval: Approval, lang: ApprovalLang): void {
  if (getApprovalGromzoPost(approval.id)) return
  const now = Date.now()
  for (const [id, at] of lastRepostAt) if (now - at >= REPOST_WINDOW_MS) lastRepostAt.delete(id)
  if (lastRepostAt.has(approval.id)) return
  lastRepostAt.set(approval.id, now)
  void startGromzoPost(post, approval, lang)
}

/** The post's outcome within the wait: 'posted' only when the post said so; 'timeout' when the wait ran out; 'error'
 *  for a post that failed; any other answer as a plain outcome word, else 'unknown'. */
async function gromzoOutcomeWithin(post: Promise<unknown>, ms: number): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const word = (o: unknown): string => (typeof o === 'string' && /^[a-z_]{1,32}$/.test(o) ? o : 'unknown')
  try {
    return await Promise.race([
      post.then(word, () => 'error'),
      new Promise<string>((resolve) => { timer = setTimeout(() => resolve('timeout'), ms) }),
    ])
  } finally { if (timer) clearTimeout(timer) }
}

/** GCALGROMZOKIND1219 (Samu 104778, measured 47153): whether this install HAS Gromzo, from durable state only, never
 *  from the post's outcome (mxd removes dash.sock on a clean stop, so a stopped mxd looks like none at all). An agent's
 *  Gromzo switch (the main agent's .env gromzo-channel id, a sub-agent's agent-config "gromzo": true: the readFlag of
 *  routes/gromzo.ts) is written only after mxd says "added", i.e. the owner approved it in the app; or the channel
 *  provider is Gromzo itself. Unreadable: no Gromzo (today's notice). A seam for the tests. */
export const gromzoInstallDeps = {
  /** Which switch says the install has Gromzo (Dani 104859: named in the main agent's row, so a stale switch shows),
   *  or null for none. */
  gromzoSource: (): string | null => {
    try { return gromzoSourceOnDisk() } catch { return null }
  },
}

/** GCALGROMZOKIND1219 (the owner's rule, 2026-12-17 and 12-19: an owner approval goes to the Gromzo app only, never to
 *  Slack): a request whose Gromzo card did not go out is not sent to the owner's Slack either; the main agent gets it,
 *  to have the requester file it again once Gromzo is back (a request filed again gets its card; the owner approves in
 *  Gromzo only, never on the dashboard, Iris 47198). A decision card of the agent's own does not approve the request
 *  (no path ties one to an approval row). Every requester, the main agent too: no other notice reaches
 *  the owner. Only plain values go into the row (approvalNoticeFields, the outcome word). */
function gromzoMissedToMain(approval: Approval, outcome: string, source: string): void {
  try {
    // Samu 104872: on 'timeout' the card may still go out, so that row does not say it did not.
    const what = outcome === 'timeout'
      ? 'A kérés Gromzo-kártyájáról a várakozási időn belül nem jött visszaigazolás, ezért Slackre sem megy; a kártya még kimehet. A gazdát ne küldd a dashboardra: ha a gazda nem látja a kártyát, szólj a kérő ügynöknek, hogy adja be újra a kérést, mert az újra beadott kérés Gromzo-kártyát kap.'
      : 'A kérés Gromzo-kártyája nem ment ki, és Slackre sem megy. A gazdát ne küldd a dashboardra: szólj a kérő ügynöknek, hogy amikor a Gromzo újra elérhető, adja be újra a kérést, mert az újra beadott kérés Gromzo-kártyát kap.'
    const content = [`[APPROVAL_REQUEST][OWNER_UNREACHED gromzo_${outcome}]`, ...approvalNoticeFields(approval), `gromzo_by=${source}`,
      what, 'Egy saját Gromzo-döntéskártya nem hagyja jóvá a kérést.'].join(' ')
    createAgentMessage('system', MAIN_AGENT_ID, content)
  } catch (err) {
    logger.warn({ err, approvalId: approval.id }, 'approval Gromzo-miss notice to the main agent failed -- the request is only visible on the dashboard')
  }
}
function notifyAgentCreateOwner(approval: Approval, lang: ApprovalLang): void { agentCreateNotifier(approval, lang) }
/** Test seam: the owner's channel ask of one request, as a server-filed one. */
export function _notifyOwnerForTest(approval: Approval, lang: ApprovalLang): void { notifyOwner(approval, null, true, lang) }
/** Test seam: the agent_create notifier in force (the default asks the channels and the Gromzo app). */
export function _runAgentCreateNotifierForTest(approval: Approval, lang: ApprovalLang): void { agentCreateNotifier(approval, lang) }
export function _setAgentCreateNotifierForTest(fn: ((approval: Approval, lang: ApprovalLang) => void) | null): void {
  agentCreateNotifier = fn ?? notifyAgentCreateDefault
}

function notifyOwner(approval: Approval, chatApprovedMessageId: number | string | null = null, serverFiled = false, filedLang?: ApprovalLang, gromzoPost?: Promise<unknown>): void {
  const informative = chatApprovedMessageId != null
  // the delivery leaves a mark ON THE ROW, not only in the log. A log
  // line is not queryable state -- the row is what every later reader
  // (dashboard, sub-agent, audit) actually sees. Only the request itself counts:
  // an informative after-the-fact notice is not the request reaching the owner.
  const delivered = (): void => {
    if (informative) return
    try { markApprovalNotified(approval.id) } catch (err) { logger.warn({ err, approvalId: approval.id }, 'approval notified_at stamp failed') }
  }
  // APPROVALTAGEN1108: the language is read ONCE per request: the text, the Slack DM, its expiry and the language
  // stored with the post (the words its replies are checked with) are the same one. A server-filed request passes the
  // language its description was worded in (Samu 73350), so the description and the post never differ.
  const lang = filedLang ?? (reactionDeps.lang ?? approvalTextLang)()
  // Card ff8723f2 (A7), upstream EMAILTGBOT1201 NOT taken: an email_send request has exactly ONE button message, the
  // fork's own bound one (sendOwnerNotification below, 345f34e2, with the nonce binding and the envelope checks). The
  // upstream post of the same letter with the separate approval bot would be a second button message for one request
  // (and a second, looser way to approve it), so it stays unwired here even with APPROVAL_TELEGRAM_BOT on. Of the
  // approval bot only the agent_create post (notifyAgentCreateDefault) is wired: the fork gives agent_create no button.
  // SCHEDBOT1220 (schedule_change through the same bot) is not taken, for the same reason.
  let text = informative
    ? buildOwnerChatApprovedText(approval, chatApprovedMessageId, lang)
    : buildOwnerApprovalText(approval, lang)
  // One queued task for the whole body, enqueued synchronously: ownerNotificationsSettled() then covers every
  // branch (an enqueue made after an await would escape the promise the tests wait on).
  const task = async (): Promise<void> => {
    // GROMZOPERMCHG1217 (Samu 102413): when the request's card went out to the owner's Gromzo app (bounded wait), the
    // decision line names the app; any other outcome, an error or the wait running out: today's text, letter for letter.
    const gromzo = !informative && gromzoPost ? await gromzoOutcomeWithin(gromzoPost, gromzoNoticeWaitMs) : null
    if (gromzo === 'posted') text = buildOwnerApprovalText(approval, lang, true)
    // GSETTINGGROMZO1220 (D2): a Gromzo-only request is never sent on any other channel: posted, the card is the
    // owner's notice; otherwise the main agent gets it (no reaction prompt, no DM, no in-band fallback).
    if (!informative && GROMZO_ONLY_APPROVAL_CATEGORIES.has(approval.category)) {
      if (gromzo === 'posted') {
        delivered()
        logger.info({ approvalId: approval.id, provider: 'gromzo' }, 'approval owner notification: the Gromzo card went out (a Gromzo-only request)')
        return
      }
      logger.warn({ approvalId: approval.id, outcome: gromzo }, 'approval owner notification: the Gromzo card of a Gromzo-only request did not go out; the main agent is told')
      gromzoMissedToMain(approval, gromzo ?? 'none', gromzoInstallDeps.gromzoSource() ?? 'none')
      return
    }
    // APPROVALSLACK1030 (2): the owner decides with a Slack reaction the server itself checks, when this request may
    // (approval-slack-route.ts); otherwise the normal DM below, saying the decision is on the dashboard.
    // APPROVALSLACK1030 B: with APPROVAL_SLACK_REPLIES on, the same one-message path, and the owner's typed reply decides.
    // TEAMSAPPROVECARD1118: on a Teams install with the card switch on, an email_send request whose envelope the server
    // can verify goes out as the server-rendered card; anything else gets the normal message saying where to decide.
    if (!informative && CHANNEL_PROVIDER === 'teams' && teamsCardsOn(teamsCardDeps.setting)) {
      const route = teamsCardRoute(approval, teamsCardDeps)
      if (route.ok && await postApprovalCard(approval, route, formatExpiry(approval.timeout_at, lang), lang, teamsCardDeps)) { delivered(); return }
      text += '\n' + OWNER_TEXT[lang].teamsCardOnly(route.ok ? 'teams_post_failed' : route.reason)
    }
    // GCALGROMZOKIND1219 (Samu 47141, 104778): a request with a Gromzo kind never goes to the owner's Slack (neither
    // the reaction prompt nor the DM) on an install that has Gromzo. Posted: the card is the owner's notice. Any other
    // outcome (unavailable and the wait running out included): the main agent gets it instead. An install without
    // Gromzo keeps today's notice; a Telegram, Teams or other provider notice is not Slack: unchanged.
    const gromzoBy = gromzo === null || gromzo === 'posted' ? null : gromzoInstallDeps.gromzoSource()
    if (gromzo !== null && (gromzo === 'posted' || gromzoBy !== null) && await reactionDeps.ownerTarget()) {
      if (gromzo === 'posted') {
        delivered()
        logger.info({ approvalId: approval.id, provider: 'gromzo' }, 'approval owner notification: the Gromzo card went out; no Slack notice')
        return
      }
      logger.warn({ approvalId: approval.id, outcome: gromzo }, 'approval owner notification: the Gromzo card did not go out; not sent to Slack, the main agent is told')
      gromzoMissedToMain(approval, gromzo, gromzoBy as string)
      return
    }
    if (!informative && (reactionsOn(reactionDeps.setting) || repliesOn(reactionDeps.setting))) {
      const expires = formatExpiry(approval.timeout_at, lang)
      const route = await reactionRoute(approval, serverFiled, reactionDeps, expires, approvalsPageUrl(), lang)
      if (route.ok && await postReactionPrompt(approval, route)) { delivered(); return }
      text += '\n' + dashboardOnlyLine(route.ok ? 'slack_post_failed' : route.reason, lang)
    }
    // APPROVALSLACK1030: an owner who moved to Slack (NOTIFY_SLACK_TARGET set) while the channel provider stays
    // Telegram got the request on Telegram (measured 2026-10-30: both of the day's requests logged this function's
    // Telegram branch, its messageId and no provider). The owner asked for Slack only: the request goes to the owner's
    // Slack DM, and a miss falls back in-band, never to Telegram.
    // AGENTCREATEPR3-1119 (Samu 81756, 2): an agent_create text longer than one Slack message is never split; the DM is a
    // short pointer to the dashboard (no post row: no reply to it approves anything).
    if (approval.category === 'agent_create' && text.length > reactionDeps.chunk) text = OWNER_TEXT[lang].agentCreateTooLong(approval.id, approvalsPageUrl())
    if (approval.category === SCHEDULE_CHANGE_CATEGORY && text.length > reactionDeps.chunk) text = OWNER_TEXT[lang].scheduleChangeTooLong(approval.id, approvalsPageUrl())
    const slack = await sendOwnerSlackDm(text)
    if (slack.attempted) {
      if (slack.sent) {
        delivered()
        logger.info({ approvalId: approval.id, provider: 'slack', informative }, 'approval owner notification sent')
        return
      }
      if (slack.error === 'no_slack_token') {
        logger.warn({ approvalId: approval.id, provider: 'slack', informative }, 'approval owner notification suppressed: no channel token')
        if (!informative) fallbackInBand(approval, 'no-token')
        return
      }
      if (slack.error?.startsWith('unresolved_target')) {
        logger.warn({ approvalId: approval.id, provider: 'slack', informative }, 'approval owner notification suppressed: no owner chat')
        if (!informative) fallbackInBand(approval, 'no-owner-chat')
        return
      }
      logger.warn({ approvalId: approval.id, provider: 'slack', error: slack.error, informative },
        'approval owner notification FAILED -- the request is only visible on the dashboard')
      if (!informative) fallbackInBand(approval, 'send-failed')
      return
    }

    // APPROVALVAK821 fixed this path so the request reaches the OWNER and not only
    // the main agent's queue -- but the fix went out Telegram-only, so on any
    // install that speaks another provider the old silence came straight back
    // (measured on a Discord install 2026-09-26: the owner was told nothing).
    // The Telegram branch below stays for Telegram installs ONLY (it records the
    // message id and carries the buttons); every other provider goes through
    // sendOwnerMessage, which resolves provider, token and owner chat the same way
    // every other owner message does.
    if (CHANNEL_PROVIDER === 'telegram' && TELEGRAM_BOT_TOKEN) {
      const ownerChat = ownerAlertChatOverride('telegram') ?? resolveOwnerChatId()
      if (!ownerChat) {
        logger.warn({ approvalId: approval.id, informative }, 'approval owner notification suppressed: no owner chat')
        if (!informative) fallbackInBand(approval, 'no-owner-chat')
        return
      }
      const token = TELEGRAM_BOT_TOKEN
      // Inline: this already runs inside the queued task (a nested enqueue would escape the settled promise).
      {
        try {
          if (informative) {
            // Already approved in the chat: a plain informative note, no buttons,
            // no nonce, no message-id stamp, no in-band fallback on failure.
            const noteId = await sendTelegramMessage(token, ownerChat, buildOwnerChatApprovedText(approval, chatApprovedMessageId, lang))
            delivered()
            logger.info({ approvalId: approval.id, messageId: noteId, informative }, 'approval owner notification sent')
            return
          }
          // The queue may have held this notification for a while: send from the
          // row as it is NOW. A request that was decided, swept or ran past its
          // deadline meanwhile is not announced any more.
          const current = getApproval(approval.id)
          const nowS = Math.floor(Date.now() / 1000)
          if (!current || current.status !== 'pending' || (current.timeout_at != null && current.timeout_at <= nowS)) {
            logger.info({
              approvalId: approval.id,
              status: current?.status ?? null,
              expired: current?.timeout_at != null && current.timeout_at <= nowS,
            }, 'approval owner notification skipped: decided, expired or gone while it waited in the queue')
            return
          }
          const sent = isGenericButtonCategory(current.category) ? await sendGenericOwnerNotification(token, ownerChat, current, lang, serverFiled) : await sendOwnerNotification(token, ownerChat, current)
          const messageId = sent.messageId
          if (messageId != null && !setApprovalTelegramMessageId(approval.id, messageId)) {
            // First stamp wins (N2): the row is gone, or something stamped it first.
            logger.warn({ approvalId: approval.id }, 'approval owner notification sent, but its message id was NOT stamped onto the row')
          }
          if (sent.buttons && messageId == null) {
            logger.warn({ approvalId: approval.id }, 'approval button message sent without a message_id: NOT bound, every press will be refused (not_bound) -- decide on the dashboard')
          }
          delivered()
          logger.info({
            approvalId: approval.id,
            messageId,
            buttons: sent.buttons,
            ...(sent.withheld ? { buttons_withheld: sent.withheld } : {}),
          }, 'approval owner notification sent')
        } catch (err) {
          // A bound send rethrows a scrubbed error (no nonce); see sendOwnerNotification.
          logger.warn({ err, approvalId: approval.id, informative }, 'approval owner notification FAILED -- the request is only visible on the dashboard')
          if (!informative) fallbackInBand(approval, 'send-failed')
        }
      }
      return
    }

    // sendOwnerMessage REPORTS whether it went out (PR1655 review, ask 2). The
    // funnel it wraps swallows every provider exception, so a `catch` here
    // would be unreachable and a failed Discord send would be recorded as a
    // delivered notification. The result is read instead.
    // The literals below are deliberate, not a computed reason string: the
    // delivery contract test (approvals-delivery.test.ts) reads this function's
    // SOURCE and requires every failure path to name its fallback explicitly.
    // That test exists so a refactor cannot quietly drop a fallback -- and it
    // caught exactly that when this branch first used a template string.
    const r = await sendOwnerMessage(text)
    if (r.sent) {
      delivered()
      logger.info({ approvalId: approval.id, provider: CHANNEL_PROVIDER, informative }, 'approval owner notification sent')
      return
    }
    if (r.reason === 'no-token') {
      logger.warn({ approvalId: approval.id, provider: CHANNEL_PROVIDER, informative },
        'approval owner notification suppressed: no channel token')
      if (!informative) fallbackInBand(approval, 'no-token')
      return
    }
    if (r.reason === 'no-owner-chat') {
      logger.warn({ approvalId: approval.id, provider: CHANNEL_PROVIDER, informative },
        'approval owner notification suppressed: no owner chat')
      if (!informative) fallbackInBand(approval, 'no-owner-chat')
      return
    }
    logger.warn({ approvalId: approval.id, provider: CHANNEL_PROVIDER, reason: r.reason, informative },
      'approval owner notification FAILED -- the request is only visible on the dashboard')
    if (!informative) fallbackInBand(approval, 'send-failed')
  }
  // card bb81ffdf (BE): a throw outside the branch-level catches (loadSetting, slackTargetFor, ownerDmVerdict, the
  // reaction route) must not leave the owner unnotified: the queue backstop only logs, so fall back in-band here.
  enqueueOwnerNotification(approval.id, async () => {
    try {
      await task()
    } catch (err) {
      logger.warn({ err, approvalId: approval.id, informative }, 'approval owner notification FAILED (threw) -- in-band fallback')
      if (!informative) fallbackInBand(approval, 'send-failed')
    }
  })
}

// Approval notifications go out one at a time, in arrival order (an
// in-process promise chain), so the messages of two notifications (a failed
// button message and its plain notice, say) never interleave in the owner's
// chat. A failed notification never breaks the chain. Other messages of the
// same bot are not ordered against these (decision 1409, accepted).
let ownerNotificationQueue: Promise<void> = Promise.resolve()

function enqueueOwnerNotification(approvalId: string, task: () => Promise<void>): void {
  // Each task starts on its own macrotask, after the POST's response is out:
  // even its synchronous part (hashing, file reads) never delays the reply.
  ownerNotificationQueue = ownerNotificationQueue
    .then(() => new Promise<void>(r => setImmediate(r)))
    .then(task)
    .catch(() => {
    // The task catches its own failures; this is only the backstop that keeps
    // the chain alive. The error is not logged: it could carry the nonce.
      logger.warn({ approvalId }, 'approval owner notification aborted unexpectedly -- the request is only visible on the dashboard')
    })
}

/** Test seam: settles once every owner notification queued so far is done. */
export function ownerNotificationsSettled(): Promise<void> {
  return ownerNotificationQueue
}

// --- Owner notification with approve/reject buttons (card 345f34e2, N3b) ---
//
// The buttons go out only when ALL of these hold; otherwise the plain
// notification goes out (buildOwnerApprovalText, "Döntés: Dashboard") and the
// reason is logged:
//   - the envelope is bound: the action_payload is the very letter its
//     content_hash approves (approval-envelope.ts);
//   - the strict owner (resolveAlertOwnerChat, a positive user id) is the chat
//     this notification goes to -- the Telegram decision endpoint accepts a
//     press from that user only, in that private chat;
//   - the main channel state dir is the install-scoped one: the plugin derives
//     this install's dashboard from it;
//   - the bot that sends is the bot the main channel plugin polls (equal bot
//     ids, the part of the token before the colon) -- otherwise the press
//     would reach another process. Neither token is logged or returned;
//   - the WHOLE letter (every identifying line and the full body) fits the ONE
//     message that carries the buttons (BE-3, fail-closed). Every bot message
//     in the owner's chat can be rewritten by the main agent's edit_message
//     tool. A letter split over several messages would leave its body in
//     messages without buttons, which an injected agent could rewrite before
//     the owner decides. Kept in the button message, the body cannot change
//     without the buttons going with it: the plugin's edit_message sends no
//     reply_markup, and an edit without one takes the inline keyboard off.
//     A longer letter gets the plain notification with TOO_LONG_FOR_BUTTONS;
//   - both button nonces bind to the row (setApprovalCallbackNonceHashes).
// Order: two nonces (one per button) -> their hashes onto the row -> the one
// message with the buttons -> the message id stamp (by the caller). A 429 is
// retried once, after its retry_after (capped). Any other failure, or a second
// 429, gives up on the buttons: one best-effort plain notification follows,
// APPROVAL_PART_PAUSE_MS later and NOT stamped -- the row stays not_bound, so
// the owner learns to decide on the dashboard and no press can bind. The
// nonces exist only inside sendOwnerNotification and in the buttons'
// callback_data: never in a log line, an error, or a message text.

const TELEGRAM_TEXT_LIMIT = 4096
// Room the plugin needs to append the outcome line under the button message.
const APPROVAL_OUTCOME_RESERVE = 300

// The line under the plain notification of a bound letter too long for the
// one button message.
export const TOO_LONG_FOR_BUTTONS =
  'A levél túl hosszú a gombos jóváhagyáshoz (nem fér egy üzenetbe), a dashboardon dönts.'

// Pause before the plain notice that follows a failed button message, and the
// cap on a 429 wait.
export const APPROVAL_PART_PAUSE_MS = 1000
export const APPROVAL_RETRY_AFTER_CAP_S = 30
// A 429 without a readable retry_after (Telegram always sends one).
const APPROVAL_RETRY_AFTER_DEFAULT_S = 3

type Sleep = (ms: number) => Promise<void>
let ownerNotificationSleep: Sleep = ms => new Promise(r => setTimeout(r, ms))

/** Test seam: replace the pause/429 sleep; returns the previous one. */
export function setOwnerNotificationSleep(sleep: Sleep): Sleep {
  const prev = ownerNotificationSleep
  ownerNotificationSleep = sleep
  return prev
}

const APPROVE_BUTTON_TEXT = '✅ Jóváhagyom'
const REJECT_BUTTON_TEXT = '❌ Elutasítom'

// Why a notification went out without buttons. Safe to log: no hash, no
// letter content, no token.
export type ApprovalButtonsWithheld =
  | EnvelopeUnboundReason
  | CreditGateUnboundReason
  | 'bad_id' | 'bad_agent_id' | 'incident_unknown' | 'reservation_unknown_row' | 'reservation_mismatch' | 'reservation_not_voidable' | 'source_unknown_row' | 'source_mismatch' | 'owner_unresolved' | 'owner_chat_mismatch' | 'state_dir_not_install_scoped'
  | 'bot_mismatch' | 'too_long' | 'nonce_not_bound' | 'envelope_fields_unshown'
  // card 4e0013c8 (N5): a prod_merge request whose payload no longer describes the live repo, or a repo not readable
  | ProdMergeUnboundReason | 'repo_unreadable' | 'branch_moved' | 'head_moved'
  // card fe3ed181 (B2): an article_publish request whose payload does not bind, or whose server-worded headline does not name it
  | ArticlePublishUnboundReason | 'headline_unbound'
  | RelayedGoUnboundReason

// The everyday reasons (not an email, or a requester that sent no envelope)
// ride on the "sent" line; everything else is a misconfiguration, a payload
// that does not match its hash, or a letter too long for the buttons, and gets
// its own warning. A credit-gate request without buttons always warns: it
// cannot be decided validly at all (fec6335f N2b).
const QUIET_WITHHELD = new Set<ApprovalButtonsWithheld>(['not_email_send', 'no_content_hash', 'no_payload'])

/**
 * The bot id of a Bot API token: the decimal part before the colon, or null.
 * Only the id leaves this function; the secret part is never returned.
 */
export function telegramBotId(token: string | null | undefined): string | null {
  if (typeof token !== 'string') return null
  const t = token.trim()
  const colon = t.indexOf(':')
  if (colon <= 0 || colon === t.length - 1) return null
  const id = t.slice(0, colon)
  return /^[1-9][0-9]{0,19}$/.test(id) ? id : null
}

/** True when both tokens belong to the same bot (equal bot ids, both well-formed). */
export function sameTelegramBot(a: string | null | undefined, b: string | null | undefined): boolean {
  const ia = telegramBotId(a)
  return ia != null && ia === telegramBotId(b)
}

// The install's own channel state dir, the one the plugin is started with.
function installTelegramStateDir(): string {
  return join(PROJECT_ROOT, '.claude', 'channels', 'telegram')
}

// The owner/bot/state-dir preconditions, or null when they all hold.
function buttonPreconditionRefusal(sendToken: string, ownerChat: string): ApprovalButtonsWithheld | null {
  const ownerId = telegramOwnerUserId()
  if (ownerId == null) return 'owner_unresolved'
  if (ownerId !== ownerChat) return 'owner_chat_mismatch'
  const stateDir = channelStateDir('telegram')
  if (resolve(stateDir) !== resolve(installTelegramStateDir())) return 'state_dir_not_install_scoped'
  if (!sameTelegramBot(sendToken, readChannelToken('telegram', join(stateDir, '.env')))) return 'bot_mismatch'
  return null
}

function envelopeView(env: EnvelopeV1): EnvelopeView {
  const view: EnvelopeView = { to: env.to, cc: env.cc, bcc: env.bcc, text: env.text }
  if (env.subject !== undefined) view.subjectHint = env.subject
  if (env.html_sha256 !== undefined) view.htmlSha256 = env.html_sha256
  if (env.attachments !== undefined) view.attachments = env.attachments
  return view
}

type ButtonPlan =
  | { ok: true; message: string }
  | { ok: false; reason: ApprovalButtonsWithheld }

// fec6335f N2b: a credit-gate request gets its buttons under the same rules,
// bound by its canonical payload instead of an envelope, and only from a
// requester that is a bare agent id. Its message is ONE message (it always
// fits; anything that would not is withheld as too_long).
// fec6335f N2b (BE-3b LOW-3): the INCIDENT an incident-clear request names,
// from the gate's own event table: the transition that ENTERED INCIDENT, or
// (N2c MED-1) an `incident_cause` event -- a further cause found while in
// INCIDENT, which has its own clear -- with a reason in the gate's identifier
// alphabet. Anything else (no such event, no table because the gate never ran,
// another kind of event) is null.
const GATE_REASON_RE = /^[a-z0-9_.:-]{1,64}$/

export function creditGateIncidentEvent(eventId: number): CreditGateIncidentView | null {
  if (!Number.isSafeInteger(eventId) || eventId <= 0) return null
  let r: { at: unknown; kind: unknown; from_state: unknown; to_state: unknown; reason: unknown } | undefined
  try {
    r = getDb().prepare('SELECT at, kind, from_state, to_state, reason FROM credit_gate_events WHERE id = ?').get(eventId) as typeof r
  } catch {
    return null
  }
  if (!r || r.to_state !== 'INCIDENT') return null
  const entry = r.kind === 'transition' && r.from_state !== 'INCIDENT'
  const cause = r.kind === 'incident_cause' && r.from_state === 'INCIDENT'
  if (!entry && !cause) return null
  if (typeof r.reason !== 'string' || !GATE_REASON_RE.test(r.reason)) return null
  if (typeof r.at !== 'number' || !Number.isSafeInteger(r.at) || r.at <= 0) return null
  return { reason: r.reason, atMs: r.at }
}

// Card 77853600: the gate's own credit_reservations row a reservation-void request
// names, as the button text shows it. null = no such row (or no table because the
// gate never ran, or a row whose columns are not of the expected types).
export function creditGateReservationRow(reservationId: string): ReservationVoidView | null {
  if (typeof reservationId !== 'string' || reservationId === '') return null
  let r: { kind: unknown; ref: unknown; status: unknown; amount_micro: unknown; caller: unknown; created_at: unknown; reason: unknown } | undefined
  try {
    r = getDb().prepare('SELECT kind, ref, status, amount_micro, caller, created_at, reason FROM credit_reservations WHERE id = ?').get(reservationId) as typeof r
  } catch {
    return null
  }
  if (!r) return null
  if (typeof r.kind !== 'string' || typeof r.status !== 'string') return null
  if (r.ref !== null && typeof r.ref !== 'string') return null
  if (typeof r.amount_micro !== 'number' || !Number.isSafeInteger(r.amount_micro)) return null
  if (typeof r.created_at !== 'number' || !Number.isSafeInteger(r.created_at)) return null
  return {
    status: r.status, kind: r.kind, ref: r.ref, amount_micro: r.amount_micro,
    caller: typeof r.caller === 'string' ? r.caller : '', created_at_ms: r.created_at,
    reason: typeof r.reason === 'string' ? r.reason : null,
  }
}

// Card 77853600 (BE1-1, BE1-4): the age and neighbour rules of a void, from the ONE
// gate function, with the batch horizon of the config as it is now. An unreadable
// config refuses (config_unavailable): no void is asked on a guess.
export function creditGateVoidCheck(reservationId: string, nowMs: number = Date.now()): ReservationVoidCheck {
  try {
    const cfg = loadCreditGateConfigFile(join(getCreditGateRuntime().storeDir, CREDIT_GATE_DIR, CONFIG_FILE))
    if (!cfg.ok) return { ok: false, reason: 'config_unavailable' }
    return checkReservationVoidable(getDb(), reservationId, nowMs, cfg.config)
  } catch {
    return { ok: false, reason: 'config_unavailable' }
  }
}

// The first field in which the gate's row differs from what the void payload
// claims (or from what a void may touch at all); null when it is exactly the row.
export function reservationVoidMismatch(view: ReservationVoidView, p: ReservationVoidPayload): 'status' | 'ref' | 'kind' | 'amount_micro' | 'caller' | 'created_at_ms' | null {
  if (view.status !== 'unknown') return 'status'
  if (view.ref !== null) return 'ref'
  if (view.kind !== 'batch' || view.kind !== p.reservation.kind) return 'kind'
  if (String(view.amount_micro) !== p.reservation.amount_micro) return 'amount_micro'
  if (view.caller !== p.reservation.caller) return 'caller'
  if (String(view.created_at_ms) !== p.reservation.created_at_ms) return 'created_at_ms'
  return null
}

// Card 0d86326c: the ledger's own cursor row of the source a revalidate request names,
// as the button text shows it. null = no such row (or no table because the gate never
// ran, or a row whose columns are not of the expected types).
export function creditGateSourceCursorRow(source: string): SourceRevalidateView | null {
  if (typeof source !== 'string' || source === '') return null
  let r: { status: unknown; reason: unknown; dev: unknown; ino: unknown; offset: unknown; tail_sha256: unknown } | undefined
  try {
    r = getDb().prepare('SELECT status, reason, dev, ino, offset, tail_sha256 FROM credit_ledger_cursors WHERE source = ?').get(source) as typeof r
  } catch {
    return null
  }
  if (!r) return null
  if (typeof r.status !== 'string') return null
  if (r.reason !== null && typeof r.reason !== 'string') return null
  if (r.dev !== null && typeof r.dev !== 'string') return null
  if (r.ino !== null && typeof r.ino !== 'string') return null
  if (typeof r.offset !== 'number' || !Number.isSafeInteger(r.offset)) return null
  if (r.tail_sha256 !== null && typeof r.tail_sha256 !== 'string') return null
  return { status: r.status, reason: r.reason, dev: r.dev, ino: r.ino, offset: r.offset, tail_sha256: r.tail_sha256 }
}

// The first field in which the ledger's cursor row differs from what the revalidate
// payload claims (or from what a revalidation may touch at all); null when it is exactly the row.
export function sourceRevalidateMismatch(view: SourceRevalidateView, p: SourceRevalidatePayload): 'status' | 'reason' | 'dev' | 'ino' | 'offset' | 'tail_sha256' | null {
  if (view.status !== 'broken') return 'status'
  if (view.reason !== 'replaced') return 'reason'
  if (view.dev !== p.cursor.dev) return 'dev'
  if (view.ino !== p.cursor.ino) return 'ino'
  if (String(view.offset) !== p.cursor.offset) return 'offset'
  if (view.tail_sha256 !== p.cursor.tail_sha256) return 'tail_sha256'
  return null
}

// Card 40e03382 (R2 MED-1): the grant-model config as it is now, for the enforce
// button's text; an unreadable config (or any throw) is `unreadable`, never a guess.
export function creditGateEnforceView(grantModelHash: string, nowMs: number = Date.now()): EnforceConfigView {
  try {
    const dir = join(getCreditGateRuntime().storeDir, CREDIT_GATE_DIR)
    return enforceConfigView(
      loadCreditGateConfigFile(join(dir, CONFIG_FILE)),
      grantModelHash,
      (t) => loadPricingFile(join(dir, PRICING_FILE), t),
      nowMs,
    )
  } catch {
    return { state: 'unreadable' }
  }
}

function planCreditGateButtons(approval: Approval, sendToken: string, ownerChat: string): ButtonPlan {
  const binding = creditGateBinding(approval)
  if (!binding.bound) return { ok: false, reason: binding.reason }
  if (!APPROVAL_ID_RE.test(approval.id)) return { ok: false, reason: 'bad_id' }
  if (!CREDIT_GATE_REQUESTER_RE.test(approval.agent_id)) return { ok: false, reason: 'bad_agent_id' }
  let incident: CreditGateIncidentView | null = null
  if (binding.payload.kind === 'credit_gate_incident_clear') {
    incident = creditGateIncidentEvent(binding.payload.incident_event_id)
    if (!incident) return { ok: false, reason: 'incident_unknown' }
  }
  // Card 77853600: no buttons unless the gate's own row is exactly the one the payload claims.
  let reservationVoid: ReservationVoidView | null = null
  if (binding.payload.kind === 'credit_gate_reservation_void') {
    reservationVoid = creditGateReservationRow(binding.payload.reservation_id)
    if (!reservationVoid) return { ok: false, reason: 'reservation_unknown_row' }
    if (reservationVoidMismatch(reservationVoid, binding.payload) !== null) return { ok: false, reason: 'reservation_mismatch' }
    // The age and neighbour rules hold now too: a row that turned voidable-no gets no button.
    if (!creditGateVoidCheck(binding.payload.reservation_id).ok) return { ok: false, reason: 'reservation_not_voidable' }
  }
  // Card 0d86326c: no buttons unless the ledger's own cursor row is exactly the one the payload claims.
  let sourceRevalidate: SourceRevalidateView | null = null
  if (binding.payload.kind === 'credit_gate_source_revalidate') {
    sourceRevalidate = creditGateSourceCursorRow(binding.payload.source)
    if (!sourceRevalidate) return { ok: false, reason: 'source_unknown_row' }
    if (sourceRevalidateMismatch(sourceRevalidate, binding.payload) !== null) return { ok: false, reason: 'source_mismatch' }
  }
  const refusal = buttonPreconditionRefusal(sendToken, ownerChat)
  if (refusal) return { ok: false, reason: refusal }
  const grantModel = binding.payload.kind === 'credit_gate_enforce' ? creditGateEnforceView(binding.payload.grant_model_hash) : null
  const message = buildCreditGateApprovalText(binding.payload, {
    agentId: approval.agent_id,
    category: approval.category,
    shortId: approval.id.slice(0, 8),
    hash16: (approval.content_hash ?? '').slice(0, 16),
    timeoutAt: approval.timeout_at,
    incident,
    grantModel,
    reservationVoid,
    sourceRevalidate,
  })
  if (message.length + APPROVAL_OUTCOME_RESERVE > TELEGRAM_TEXT_LIMIT - TEST_RUN_PREFIX.length) return { ok: false, reason: 'too_long' }
  return { ok: true, message }
}

// Card 4e0013c8 (N5, spec D6/D12): a prod_merge request gets its buttons under the
// credit-gate rules (the canonical payload its content_hash approves, a bare
// requester id, the owner/bot/state-dir preconditions), and only while the payload
// still describes the live repo: the checked-out branch is the payload's and its
// HEAD is still base_sha. The text is the server's own reading of base..tip
// (repo-state.ts on the hardened runner; every call runs the config allowlist
// first). A git failure, a refused repo config or a moved HEAD: no button, and the
// plain text (no payload, no free text) goes out instead.
async function planProdMergeButtons(approval: Approval, sendToken: string, ownerChat: string): Promise<ButtonPlan> {
  const binding = prodMergeBinding(approval)
  if (!binding.bound) return { ok: false, reason: binding.reason }
  if (!APPROVAL_ID_RE.test(approval.id)) return { ok: false, reason: 'bad_id' }
  if (!CREDIT_GATE_REQUESTER_RE.test(approval.agent_id)) return { ok: false, reason: 'bad_agent_id' }
  const refusal = buttonPreconditionRefusal(sendToken, ownerChat)
  if (refusal) return { ok: false, reason: refusal }
  const p = binding.payload
  const branch = await currentBranch()
  if (!branch.ok) return { ok: false, reason: 'repo_unreadable' }
  if (branch.value !== p.branch) return { ok: false, reason: 'branch_moved' }
  const h = await head()
  if (!h.ok) return { ok: false, reason: 'repo_unreadable' }
  if (h.value !== p.base_sha) return { ok: false, reason: 'head_moved' }
  const commits = await revCount(p.base_sha, p.tip_sha)
  if (!commits.ok) return { ok: false, reason: 'repo_unreadable' }
  const diff = await diffSummary(p.base_sha, p.tip_sha)
  if (!diff.ok) return { ok: false, reason: 'repo_unreadable' }
  let repo: string
  try { repo = realpathSync(PROJECT_ROOT) } catch { return { ok: false, reason: 'repo_unreadable' } }
  // "(önbevallott)" unless the request event names this very agent's own token (D8).
  const requested = listOwnerMergeEvents(approval.id).find((e) => e.event === 'requested')
  const message = buildProdMergeApprovalText(
    p,
    { repo, commits: commits.value, diff: diff.value },
    { agentId: approval.agent_id, selfDeclared: requested?.actor !== `token:${approval.agent_id}` },
    { shortId: approval.id.slice(0, 8), hash16: (approval.content_hash ?? '').slice(0, 16), timeoutAt: approval.timeout_at },
  )
  if (message.length + APPROVAL_OUTCOME_RESERVE > TELEGRAM_TEXT_LIMIT - TEST_RUN_PREFIX.length) return { ok: false, reason: 'too_long' }
  return { ok: true, message }
}

// Card fe3ed181 (B2): an article_publish request gets its buttons under the same rules (the canonical payload its
// content_hash approves, a bare requester id, the owner/bot/state-dir preconditions). The text is the headline the
// SERVER filed it with (the title is read from the article, never from the requester); it is shown only for a
// server-filed row whose headline ends with the payload's own key, branch and short commit.
function planArticlePublishButtons(approval: Approval, sendToken: string, ownerChat: string): ButtonPlan {
  const binding = articlePublishBinding(approval)
  if (!binding.bound) return { ok: false, reason: binding.reason }
  if (!APPROVAL_ID_RE.test(approval.id)) return { ok: false, reason: 'bad_id' }
  if (!CREDIT_GATE_REQUESTER_RE.test(approval.agent_id)) return { ok: false, reason: 'bad_agent_id' }
  if (!isServerFiledApproval(approval.id) || !approval.action_description.endsWith(articlePublishDescriptionTail(binding.payload))) {
    return { ok: false, reason: 'headline_unbound' }
  }
  const refusal = buttonPreconditionRefusal(sendToken, ownerChat)
  if (refusal) return { ok: false, reason: refusal }
  const message = buildArticlePublishApprovalText(approval.action_description, {
    shortId: approval.id.slice(0, 8), hash16: (approval.content_hash ?? '').slice(0, 16), timeoutAt: approval.timeout_at,
  })
  if (message.length + APPROVAL_OUTCOME_RESERVE > TELEGRAM_TEXT_LIMIT - TEST_RUN_PREFIX.length) return { ok: false, reason: 'too_long' }
  return { ok: true, message }
}

// Card 9f6ad95a (N2a): a relayed_go request shows the owner the whole scope and out_of_scope of the payload its
// content_hash approves, never the requester's free text; a message that would not fit is withheld, never cut.
function planRelayedGoButtons(approval: Approval, sendToken: string, ownerChat: string): ButtonPlan {
  const binding = relayedGoBinding(approval)
  if (!binding.bound) return { ok: false, reason: binding.reason }
  if (!APPROVAL_ID_RE.test(approval.id)) return { ok: false, reason: 'bad_id' }
  if (approval.agent_id !== MAIN_AGENT_ID) return { ok: false, reason: 'bad_agent_id' }
  const refusal = buttonPreconditionRefusal(sendToken, ownerChat)
  if (refusal) return { ok: false, reason: refusal }
  const message = buildRelayedGoApprovalText(binding.payload, {
    agentId: approval.agent_id, shortId: approval.id.slice(0, 8), hash16: (approval.content_hash ?? '').slice(0, 16), timeoutAt: approval.timeout_at,
  })
  if (message.length + APPROVAL_OUTCOME_RESERVE > TELEGRAM_TEXT_LIMIT - TEST_RUN_PREFIX.length) return { ok: false, reason: 'too_long' }
  return { ok: true, message }
}

async function planButtonNotification(approval: Approval, sendToken: string, ownerChat: string): Promise<ButtonPlan> {
  if (approval.category === RELAYED_GO_CATEGORY) return planRelayedGoButtons(approval, sendToken, ownerChat)
  if (approval.category === PROD_MERGE_CATEGORY) return planProdMergeButtons(approval, sendToken, ownerChat)
  if (approval.category === ARTICLE_PUBLISH_CATEGORY) return planArticlePublishButtons(approval, sendToken, ownerChat)
  if (isCreditGateCategory(approval.category)) return planCreditGateButtons(approval, sendToken, ownerChat)
  const binding = envelopeBinding(approval)
  if (!binding.bound) return { ok: false, reason: binding.reason }
  // The anchor covers account / reply_to / render / body_format too (v1.54.0 envelope), but this message's
  // text view does not show them: a button must never decide a letter the owner was not shown in full.
  const e = binding.envelope
  if (e.account || e.render || e.body_format || (e.reply_to && e.reply_to.length > 0)) return { ok: false, reason: 'envelope_fields_unshown' }
  if (!APPROVAL_ID_RE.test(approval.id)) return { ok: false, reason: 'bad_id' }
  const refusal = buttonPreconditionRefusal(sendToken, ownerChat)
  if (refusal) return { ok: false, reason: refusal }
  // The budget: Telegram's 4096, minus the test-run prefix sendTelegramMessage
  // may put in front, minus APPROVAL_OUTCOME_RESERVE for the outcome line the
  // plugin appends on a decision. N1b answers with zero chunks exactly when
  // the single message fits that budget; anything else is too long here.
  const messages = buildBoundApprovalMessages(envelopeView(binding.envelope), {
    agentId: approval.agent_id,
    shortId: approval.id.slice(0, 8),
    hash8: (approval.content_hash ?? '').slice(0, 8),
    timeoutAt: approval.timeout_at,
    windowMinutes: Math.floor(approvalWindowSeconds() / 60),
  }, { limit: TELEGRAM_TEXT_LIMIT - TEST_RUN_PREFIX.length, reserve: APPROVAL_OUTCOME_RESERVE })
  if ('unfit' in messages || messages.chunks.length > 0) return { ok: false, reason: 'too_long' }
  return { ok: true, message: messages.final }
}

function approvalButtons(approvalId: string, approveNonce: string, rejectNonce: string): TelegramInlineKeyboard {
  return {
    inline_keyboard: [[
      { text: APPROVE_BUTTON_TEXT, callback_data: buildCallbackData('approved', approvalId, approveNonce) },
      { text: REJECT_BUTTON_TEXT, callback_data: buildCallbackData('rejected', approvalId, rejectNonce) },
    ]],
  }
}

// The message of an error, with every occurrence of each secret cut out.
function scrubbedErrorText(err: unknown, secrets: string[]): string {
  let text = err instanceof Error ? err.message : String(err)
  for (const secret of secrets) text = text.split(secret).join('<redacted>')
  return text
}

type OwnerSendResult = {
  // The id to stamp onto the row: the plain message's, or the button message's.
  messageId: number | null
  buttons: boolean
  withheld?: ApprovalButtonsWithheld
}

async function sendOwnerNotification(token: string, ownerChat: string, approval: Approval): Promise<OwnerSendResult> {
  const plan = await planButtonNotification(approval, token, ownerChat)
  let withheld: ApprovalButtonsWithheld | undefined = plan.ok ? undefined : plan.reason

  let nonces: string[] = []
  let keyboard: TelegramInlineKeyboard | null = null
  if (plan.ok) {
    const approveNonce = newCallbackNonce()
    const rejectNonce = newCallbackNonce()
    nonces = [approveNonce, rejectNonce]
    keyboard = approvalButtons(approval.id, approveNonce, rejectNonce)
    if (!setApprovalCallbackNonceHashes(approval.id, { approved: nonceHash(approveNonce), rejected: nonceHash(rejectNonce) })) {
      // Decided, swept or already bound in the meantime: no button can win.
      withheld = 'nonce_not_bound'
      nonces = []
      keyboard = null
    }
  }

  if (!plan.ok || keyboard == null) {
    if (withheld && isStrictOwnerCategory(approval.category)) {
      // No valid decision exists without the button (the gate accepts only the
      // owner's button press): nobody is sent to the dashboard for it. Card
      // 4e0013c8 (N5): the same for prod_merge, whose merge only the button starts.
      logger.warn({ approvalId: approval.id, reason: withheld }, approval.category === PROD_MERGE_CATEGORY
        ? 'prod_merge approval notification goes out WITHOUT buttons -- the merge cannot be started from it; request it again once the cause is fixed'
        : 'credit-gate approval notification goes out WITHOUT buttons -- it cannot be decided validly; request it again once the cause is fixed')
    } else if (withheld && !QUIET_WITHHELD.has(withheld)) {
      logger.warn({ approvalId: approval.id, reason: withheld }, 'approval owner notification goes out WITHOUT buttons -- decide on the dashboard')
    }
    const plain = buildOwnerApprovalText(approval)
    const text = withheld === 'too_long' && approval.category === 'email_send' ? `${plain}\n${TOO_LONG_FOR_BUTTONS}` : plain
    const messageId = await sendTelegramMessage(token, ownerChat, text)
    return { messageId, buttons: false, ...(withheld ? { withheld } : {}) }
  }

  let messageId: number | null
  try {
    // Card 9f6ad95a: no link preview next to a GO: its title and picture would come from the requester's page.
    messageId = await sendButtonMessage(token, ownerChat, plan.message, approval.id, keyboard, approval.category === RELAYED_GO_CATEGORY)
  } catch (err) {
    await sendPlainAfterFailure(token, ownerChat, approval)
    // The request carried the nonces: only a scrubbed message travels on.
    throw new Error(`approval button message failed: ${scrubbedErrorText(err, nonces)}`)
  }
  return { messageId, buttons: true }
}

/**
 * Seconds to wait before the one retry of a send Telegram refused with 429
 * (an HTTP 429, or ok:false with error_code 429), capped at
 * APPROVAL_RETRY_AFTER_CAP_S; null for any other error.
 */
export function telegramRetryAfterSeconds(err: unknown): number | null {
  const text = err instanceof Error ? err.message : ''
  if (!/^Telegram API 429\b/.test(text)) return null
  const m = /"retry_after"\s*:\s*(\d{1,6})/.exec(text) ?? /retry after (\d{1,6})/i.exec(text)
  const s = m ? Number(m[1]) : APPROVAL_RETRY_AFTER_DEFAULT_S
  return Math.min(Math.max(s, 1), APPROVAL_RETRY_AFTER_CAP_S)
}

// The button message: one retry after a 429, none otherwise (a timed-out send
// may have landed; repeating it would duplicate the message). The error travels
// on unchanged; the caller scrubs it. Nothing here logs it.
async function sendButtonMessage(
  token: string, chatId: string, text: string, approvalId: string, keyboard: TelegramInlineKeyboard, noLinkPreview = false,
): Promise<number | null> {
  const send = () => noLinkPreview ? sendTelegramMessage(token, chatId, text, keyboard, { noLinkPreview }) : sendTelegramMessage(token, chatId, text, keyboard)
  try {
    return await send()
  } catch (err) {
    const waitS = telegramRetryAfterSeconds(err)
    if (waitS == null) throw err
    logger.warn({ approvalId, waitS }, 'approval notification hit the Telegram rate limit (429): one retry after the wait')
    await ownerNotificationSleep(waitS * 1000)
    return await send()
  }
}

// After a failed button message the owner holds no decision message. One
// attempt at the plain notification tells them to decide on the dashboard. Its
// message id is deliberately NOT stamped: the row stays not_bound, so no press
// can decide it.
async function sendPlainAfterFailure(token: string, ownerChat: string, approval: Approval): Promise<void> {
  try {
    await ownerNotificationSleep(APPROVAL_PART_PAUSE_MS)
    await sendTelegramMessage(token, ownerChat, buildOwnerApprovalText(approval))
    logger.info({ approvalId: approval.id }, 'approval plain notification sent after the failed button notification (not stamped, not bound)')
  } catch (err) {
    logger.warn({ err, approvalId: approval.id }, 'approval plain notification after the failed button notification failed too')
  }
}

function notifyMainAgent(approval: Approval): void {
  // APPROVALVAK821 (b): when the requester IS the main agent, this used to
  // deliver the notification back to the requester itself -- which counted as
  // "notified" while no human ever saw it. The owner Telegram above is the
  // real notification; a self-addressed message is noise that hides the gap.
  if (approval.agent_id === MAIN_AGENT_ID) {
    logger.info({ approvalId: approval.id }, 'approval main-agent notify skipped: requester is the main agent (owner is notified on Telegram)')
    return
  }
  try {
    const content = [`[APPROVAL_REQUEST]`, ...approvalNoticeFields(approval)].join(' ')
    createAgentMessage('system', MAIN_AGENT_ID, content)
  } catch (err) {
    // Non-fatal: the approval is created regardless; main-agent notification is best-effort
    logger.warn({ err, approvalId: approval.id }, 'Failed to notify main agent of approval request')
  }
}

// MARVEENGAPS1020 (a): a route that needs an approval files it itself, with a
// description it built from the real object, on the same path as POST
// /api/approvals: same row, same timeout rule, same owner and main-agent
// notification. The requester cannot word the request the owner reads.
export function fileServerApproval(params: {
  agent_id: string
  category: string
  /** APPROVALTAGEN1108 (Samu 73350): a function words it in the language the owner's post goes out in, read once here. */
  action_description: string | ((lang: ApprovalLang) => string)
  action_payload?: string | null
  content_hash: string
  /** Card fe3ed181: a request that must not live 24 hours (article_publish); absent keeps the category's own timeout. */
  timeout_seconds?: number
}): Approval {
  const lang = (reactionDeps.lang ?? approvalTextLang)()
  const description = typeof params.action_description === 'function' ? params.action_description(lang) : params.action_description
  // Card ba394c0b: the row and its durable server-filed mark go in together (one transaction).
  const approval = createServerFiledApproval({
    id: randomUUID(),
    agent_id: params.agent_id,
    category: params.category,
    action_description: description,
    action_payload: params.action_payload ?? null,
    timeout_at: computeTimeoutAt(params.category, params.timeout_seconds),
    content_hash: params.content_hash,
  })
  // GROMZOPERMCHG1217 (slice 2): a kind with a Gromzo card also goes to the owner's app, as an agent-filed one does.
  const gromzoPost = Object.hasOwn(GROMZO_KINDS, approval.category) ? startGromzoPost(permissionChangeGromzoPoster, approval, lang) : undefined
  // serverFiled: the description is the server's own words, so the reaction path may show it (APPROVALSLACK1030 (2)).
  notifyOwner(approval, null, true, lang, gromzoPost)
  notifyMainAgent(approval)
  logger.info({ id: approval.id, agent_id: approval.agent_id, category: approval.category }, 'Approval request filed by the server')
  return approval
}

/** An open server-filed request handed back to its requester: its Gromzo card is posted again when it never went out. */
export function repostServerApproval(approval: Approval): void {
  if (approval.status !== 'pending' || !Object.hasOwn(GROMZO_KINDS, approval.category)) return
  repostIfNeverPosted(permissionChangeGromzoPoster, approval, (reactionDeps.lang ?? approvalTextLang)())
}

/** APPROVALSLACK1030 (2) and B: the owner's Slack reactions and typed replies, read by the server (idle while both switches are off). */
export function startApprovalReactionSweeper(): NodeJS.Timeout {
  return startApprovalSlackSweeper({
    setting: reactionDeps.setting,
    token: reactionDeps.token,
    pageUrl: approvalsPageUrl(),
    alert: (t) => { void sendOwnerSlackDm(t).catch(() => {}) },
  })
}

export function startApprovalTimeoutSweeper(): NodeJS.Timeout {
  return setInterval(() => {
    try {
      const expired = expireTimedOutApprovals()
      if (expired > 0) logger.info({ expired }, 'Approval timeout sweep: expired pending approvals')
      const cleared = clearSpentEmailPayloads(approvalWindowSeconds())
      if (cleared > 0) logger.info({ cleared }, 'Approval timeout sweep: cleared spent email_send payloads')
    } catch (err) {
      logger.warn({ err }, 'Approval timeout sweep failed')
    }
  }, 60_000)
}

// POST /api/approvals/:id/consume with a category other than email_send. The
// acting tool calls it right BEFORE its first irreversible write and acts only
// on 200; 409 means do NOT act (used, unapproved, another plan, another
// category, stale). Same answer shapes as the letter path. email_send and
// data_delete rows are refused here (wrong_category): the server consumes
// those on their own paths.
function handleCategoryConsume(ctx: RouteContext, id: string, body: Record<string, unknown>): void {
  const { res } = ctx
  const { category, content_hash, consumer, ref, max_age_seconds } = body
  // Card 06497daa: a tvmi_candidate_build row is spent only by the fejleszto's OWN token, as itself. Checked before any
  // row lookup, so the shared bearer, an owner session and every other token get the same 403, even naming fejleszto.
  const tvmi = category === TVMI_CANDIDATE_CATEGORY
  const tokenAgent = ctx.auth?.kind === 'token' ? ctx.auth.tokenAgent : undefined
  const identityDenied = (): void => json(res, identityDenialBody(tokenAgent ?? ctx.auth?.agent ?? '', MAIN_AGENT_ID, approvalNotGrantedReason(tokenAgent ?? ctx.auth?.agent ?? '')), 403)
  if (tvmi && tokenAgent !== TVMI_CANDIDATE_GRANTEE) return identityDenied()
  // Card a7369207: a payment row is spent only by a per-agent token (agent-tokens.ts), as itself: consumer must equal
  // tokenAgent. Otherwise the shared bearer or an owner session could spend it under any consumer name, and consumed_by
  // would only echo the body. Checked before any row lookup, like tvmi, so every caller without a per-agent token gets
  // the same 403. Which row the token may spend is the auth gate's rowGrantee binding (its own request or a for_agent
  // grant). A payment row named with another category is refused wrong_category by the consume itself.
  const payment = category === 'payment'
  if (payment && !tokenAgent) return identityDenied()
  if (!isCategoryKey(category)) {
    json(res, { error: 'category must be a category key (lower-case letters, digits, underscore; max 64)' }, 400)
    return
  }
  if (content_hash !== undefined && content_hash !== null && (typeof content_hash !== 'string' || !/^[0-9a-f]{64}$/.test(content_hash))) {
    json(res, { error: 'content_hash, if given, must be the 64-char lowercase sha256 hex anchor the approval was requested with' }, 400)
    return
  }
  if (!isConsumerName(consumer)) {
    json(res, { error: 'consumer is required: 1-120 printable characters naming the acting tool' }, 400)
    return
  }
  if (ref !== undefined && ref !== null && !isConsumeRef(ref)) {
    json(res, { error: 'ref, if given, must be 1-250 printable characters' }, 400)
    return
  }
  if ((tvmi || payment) && consumer.trim() !== tokenAgent) return identityDenied()
  // The tvmi window is fixed; max_age_seconds cannot widen it (and is not even validated).
  const windowSeconds = tvmi ? TVMI_MAX_EXPIRY_S : categoryWindowSeconds(max_age_seconds)
  if (windowSeconds === null) {
    json(res, { error: `max_age_seconds, if given, must be a whole number of seconds between 1 and ${CATEGORY_CONSUME_MAX_WINDOW_S}` }, 400)
    return
  }
  let advance: TvmiAdvance | undefined
  if (tvmi) {
    // Before the transaction: a row is never spent without a receipt key, and the id is one the signer accepts (so the
    // post-commit signer cannot throw on it).
    if (!TVMI_RECEIPT_ID_RE.test(id)) {
      json(res, { ok: false, reason: 'not_found' }, 404)
      return
    }
    if (!loadTvmiReceiptKey()) {
      logger.warn({ id, category }, 'tvmi consume refused: the receipt key does not load')
      json(res, { ok: false, reason: 'receipt_key_unavailable' }, 409)
      return
    }
    // Card 06497daa (2b): DB and the out-of-DB high-water record must agree, else 409 and nothing is consumed.
    const hw = readTvmiHighwater()
    const state = hw.ok ? classifyTvmiHighwater(hw.rec, tvmiConsumedState(hw.rec.head)) : hw.state
    if (!hw.ok || state !== 'ok') {
      logger.warn({ id, category, state }, 'tvmi consume refused: the high-water record is frozen')
      json(res, { ok: false, reason: 'highwater_frozen' }, 409)
      return
    }
    const run = getApproval(id)?.run_ref
    if (run && hw.rec.runs.includes(run)) {
      json(res, { ok: false, reason: 'already_consumed' }, 409)
      return
    }
    const rec = hw.rec
    advance = (row, n) => {
      if (n !== rec.consumed + 1 || !row.run_ref) throw new TvmiHighwaterError('db and record disagree inside the transaction')
      advanceTvmiHighwater(rec, {
        v: 1, generation: rec.generation + 1, consumed: n, head: { id: row.id, binding: row.content_hash ?? '', run_ref: row.run_ref },
        runs: [...rec.runs, row.run_ref], reconciled_at: rec.reconciled_at,
      })
    }
  }
  let result: ReturnType<typeof consumeCategoryApproval>
  try {
    result = consumeCategoryApproval({
      id,
      category,
      contentHash: typeof content_hash === 'string' ? content_hash : null,
      consumer: consumer.trim(),
      ref: typeof ref === 'string' ? ref.trim() : null,
      windowSeconds,
      tvmiAdvance: advance,
    })
  } catch (err) {
    if (!(err instanceof TvmiHighwaterError)) throw err
    logger.error({ id, category, error: err.message }, 'tvmi consume rolled back: the high-water record was not written')
    json(res, { ok: false, reason: 'highwater_write_failed' }, 500)
    return
  }
  if (result.ok) {
    logger.info({ id, category, consumer: consumer.trim(), ref: ref ?? null }, 'Approval consumed by the acting tool')
    if (!tvmi) {
      json(res, { ok: true, approval: result.approval })
      return
    }
    // The row is spent now (contract). The receipt is signed from the row, not the request body; a failure here is a 500
    // and the caller must not act, but the approval stays spent.
    try {
      const row = result.approval!
      const receipt = signTvmiReceipt(row.id, row.content_hash ?? '')
      json(res, { ok: true, approval: tvmiConsumeReply(row), receipt })
    } catch (err) {
      logger.error({ id, category, error: err instanceof Error ? err.name : 'unknown' }, 'tvmi receipt signing failed after the consume committed')
      json(res, { ok: false, reason: 'receipt_failed' }, 500)
    }
    return
  }
  if (result.reason === 'not_found') {
    json(res, { ok: false, reason: 'not_found' }, 404)
    return
  }
  const a = result.approval
  logger.warn({ id, category, consumer: consumer.trim(), reason: result.reason }, 'Approval consume refused')
  json(res, {
    ok: false,
    reason: result.reason,
    approval: a ? { id: a.id, status: a.status, consumed_at: a.consumed_at, consumed_by: a.consumed_by, consumed_ref: a.consumed_ref } : null,
  }, 409)
}

// --- The owner's Telegram button: POST /api/approvals/:id/telegram (card 345f34e2, N3a) ---
//
// The channel plugin turns an approve/reject press on an email_send
// notification into a POST to this endpoint, resolved_by
// `owner:telegram:<from.id>`. The endpoint is separate from the legacy PATCH
// on purpose (BE-3, fail-closed across versions): a plugin newer than the
// dashboard gets a 404 from an old server, which decides nothing, and the
// plugin leaves the buttons in place. Through the PATCH, an old dashboard
// would have taken the press down its legacy branch and decided it without
// any nonce. The `owner:telegram:` prefix is RESERVED and valid only here: the
// legacy PATCH refuses it with a 400, and so does the POST for agent_id.
// Here a missing or malformed field is a 400 as well.
//
// Look-alikes are kept out by an ALLOWLIST, not by folding: a free-text
// attribution (resolved_by on the legacy PATCH, agent_id on the POST) may hold
// printable ASCII and the Hungarian accented letters, nothing else, so no
// Cyrillic/Greek letter, combining or invisible mark, filler or colon
// look-alike can dress up as the prefix. Inside that alphabet the claim is
// recognised regardless of case and whitespace (claimsTelegramOwner) and
// refused; on this endpoint only the exact form passes.
//
// Order is fixed: shape -> owner -> chat -> the one conditional UPDATE. Nothing
// before the UPDATE reads the approval, so a caller that is not the owner, or
// not in the owner's private chat, gets the same answer for a pending, a
// decided and a nonexistent id. The owner id, the chat and the message id are
// readable by any holder of the shared dashboard token; the callback nonce is
// what proves the press (decision A3), and each button has its own, so the
// nonce of one decision never takes the other. Neither a nonce nor its hash
// appears in a response or a log line.
const TELEGRAM_OWNER_PREFIX = 'owner:telegram:'
const TELEGRAM_RESOLVED_BY_RE = /^owner:telegram:([1-9][0-9]{0,15})$/
// A Telegram user id: a positive decimal integer, no sign, no leading zero.
const TELEGRAM_USER_ID_RE = /^[1-9][0-9]{0,15}$/
// A chat id as the plugin sends it (String(chat.id)); groups are negative.
const TELEGRAM_CHAT_ID_RE = /^-?[1-9][0-9]{0,15}$/
const TELEGRAM_CHAT_TYPE_RE = /^[a-z]{1,32}$/
const APPROVAL_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const TELEGRAM_CALLBACK_PROTOCOL = 1

const TELEGRAM_REFUSAL_HTTP: Record<ApprovalTelegramRefusal, number> = {
  bad_request: 400,
  not_found: 404,
  wrong_category: 409,
  already_resolved: 409,
  expired: 409,
  not_bound: 409,
  message_mismatch: 403,
  bad_nonce: 403,
  payload_mismatch: 409,
}

// Printable ASCII (0x20-0x7E) plus the Hungarian accented letters (á é í ó ö
// ő ú ü ű and their capitals): enough for every attribution actually written
// ("dashboard", "telegram_text", "Tulajdonos (Telegram <id>, Marveen rögzítette)").
// The regex uses escapes so it carries no NFC-vs-NFD ambiguity, and it checks
// the raw string, not a normalised one: a decomposed accent is refused too.
const ATTRIBUTION_TEXT_RE = /^[\x20-\x7E\u00E1\u00E9\u00ED\u00F3\u00F6\u0151\u00FA\u00FC\u0171\u00C1\u00C9\u00CD\u00D3\u00D6\u0150\u00DA\u00DC\u0170]*$/

export function isAttributionText(v: string): boolean {
  return ATTRIBUTION_TEXT_RE.test(v)
}

// True when the value claims the reserved owner:telegram: attribution: case
// and whitespace do not matter. Anything outside the allowlist is refused on
// its own (isAttributionText), so it need not be recognised here.
export function claimsTelegramOwner(resolvedBy: unknown): boolean {
  if (typeof resolvedBy !== 'string') return false
  return resolvedBy.replace(/\s/g, '').toLowerCase().startsWith(TELEGRAM_OWNER_PREFIX)
}

// The owner's Telegram user id, by the strict alert rule (the .env value, or
// the one and only DM entry of access.json), or null. A group or channel id
// (negative) or anything else that is not a user id is no owner. Fail-closed.
export function telegramOwnerUserId(): string | null {
  try {
    const owner = resolveAlertOwnerChat()
    return owner.chatId != null && TELEGRAM_USER_ID_RE.test(owner.chatId) ? owner.chatId : null
  } catch {
    return null
  }
}

type TelegramDecisionBody = {
  status?: unknown
  resolved_by?: unknown
  telegram_message_id?: unknown
  telegram_chat_id?: unknown
  telegram_chat_type?: unknown
  callback_nonce?: unknown
  callback_protocol?: unknown
}

type TelegramDecisionRequest = {
  id: string
  status: 'approved' | 'rejected'
  fromId: string
  messageId: number
  chatId: string
  chatType: string
  nonce: string
}

// Shape only: no approval is read here. On failure, the NAME of the first bad
// field (for the log), never its value.
function parseTelegramDecision(id: string, raw: unknown): TelegramDecisionRequest | { badField: string } {
  if (!APPROVAL_ID_RE.test(id)) return { badField: 'id' }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return { badField: 'body' }
  const body = raw as TelegramDecisionBody
  const { status, resolved_by, telegram_message_id, telegram_chat_id, telegram_chat_type, callback_nonce, callback_protocol } = body
  if (status !== 'approved' && status !== 'rejected') return { badField: 'status' }
  const owner = typeof resolved_by === 'string' ? TELEGRAM_RESOLVED_BY_RE.exec(resolved_by) : null
  if (!owner) return { badField: 'resolved_by' }
  if (typeof telegram_message_id !== 'number' || !Number.isSafeInteger(telegram_message_id) || telegram_message_id <= 0) {
    return { badField: 'telegram_message_id' }
  }
  if (typeof telegram_chat_id !== 'string' || !TELEGRAM_CHAT_ID_RE.test(telegram_chat_id)) return { badField: 'telegram_chat_id' }
  if (typeof telegram_chat_type !== 'string' || !TELEGRAM_CHAT_TYPE_RE.test(telegram_chat_type)) return { badField: 'telegram_chat_type' }
  if (!isCallbackNonce(callback_nonce)) return { badField: 'callback_nonce' }
  if (callback_protocol !== TELEGRAM_CALLBACK_PROTOCOL) return { badField: 'callback_protocol' }
  return {
    id,
    status,
    fromId: owner[1] as string,
    messageId: telegram_message_id,
    chatId: telegram_chat_id,
    chatType: telegram_chat_type,
    nonce: callback_nonce,
  }
}

// The outcome line for a press on an approval that was ALREADY decided. Unlike
// a fresh decision, the "send within 30 minutes" sentence would be stale here:
// the window runs from resolved_at, so the line states where it actually is
// (open until when, closed, or used). A decision that is not this owner's
// button press (dashboard, telegram_text, ...) says so.
function alreadyResolvedOutcomeText(a: Approval, ownerId: string, nowS: number): string | undefined {
  if ((a.status !== 'approved' && a.status !== 'rejected') || a.resolved_at == null) return undefined
  const byButton = a.resolved_by === `${TELEGRAM_OWNER_PREFIX}${ownerId}`
  const lead = byButton ? '' : 'Már eldöntve, nem gombbal: '
  // Card 4e0013c8 (N5, spec D12): prod_merge has its own line; the credit-gate wording does not fit it.
  if (a.category === PROD_MERGE_CATEGORY) {
    return formatProdMergeAlreadyResolvedText({
      status: a.status,
      resolvedAt: a.resolved_at,
      // As on the credit-gate line: the owner-verified trace, not the resolved_by string.
      byButton: a.status === 'approved' ? isOwnerVerified(a.id, ownerId) : byButton,
      consumed: a.consumed_at != null,
      changed: a.status === 'rejected' && a.resolved_by === PAYLOAD_MISMATCH_RESOLVER,
    })
  }
  // Card 9f6ad95a (N2a): a second press never consumes again; it only says what happened.
  if (a.category === RELAYED_GO_CATEGORY) {
    return formatRelayedGoAlreadyResolvedText({
      status: a.status,
      resolvedAt: a.resolved_at,
      byButton: a.status === 'approved' ? isOwnerVerified(a.id, ownerId) : byButton,
      consumed: a.consumed_at != null,
      changed: a.status === 'rejected' && a.resolved_by === PAYLOAD_MISMATCH_RESOLVER,
    })
  }
  // Card fe3ed181 (B2): article_publish, the same shape as the prod_merge line.
  if (a.category === ARTICLE_PUBLISH_CATEGORY) {
    return formatArticlePublishAlreadyResolvedText({
      status: a.status,
      resolvedAt: a.resolved_at,
      byButton: a.status === 'approved' ? isOwnerVerified(a.id, ownerId) : byButton,
      consumed: a.consumed_at != null,
      changed: a.status === 'rejected' && a.resolved_by === PAYLOAD_MISMATCH_RESOLVER,
    })
  }
  if (isCreditGateCategory(a.category)) return creditGateAlreadyResolvedText(a, ownerId)
  if (a.status === 'rejected') return `${lead}${formatOutcomeText('rejected', a.resolved_at)}`
  const until = a.resolved_at + approvalWindowSeconds()
  const windowLine = a.consumed_at != null
    ? 'A jóváhagyást egy küldés már felhasználta.'
    : nowS >= until
      ? `A küldési ablak lejárt (${formatInstallTime(until)}).`
      : `A levél ${formatInstallTime(until)}-ig, egyszer küldhető el.`
  return `${lead}✅ Jóváhagyva: ${formatInstallTime(a.resolved_at)} (${installZoneLabel()}). ${windowLine}`
}

// fec6335f N2b: the credit gate has no send window. An approval that is not the
// owner's button press is never accepted by the gate (N2c), and the line says so.
// "By button" is the gate's own test (isOwnerVerified, the trace), not the
// resolved_by string (BE-3b MED-1). A row the press closed because its content
// changed says that (LOW-2).
function creditGateAlreadyResolvedText(a: Approval, ownerId: string): string {
  if (a.status === 'rejected' && a.resolved_by === PAYLOAD_MISMATCH_RESOLVER) return CREDIT_GATE_CHANGED_OUTCOME
  const when = formatInstallTime(a.resolved_at as number)
  const byButton = a.status === 'approved'
    ? isOwnerVerified(a.id, ownerId)
    : a.resolved_by === `${TELEGRAM_OWNER_PREFIX}${ownerId}`
  const lead = byButton ? '' : 'Már eldöntve, nem gombbal: '
  if (a.status === 'rejected') return `${lead}❌ Elutasítva: ${when} (${installZoneLabel()}).`
  if (!byButton) return `${lead}✅ Jóváhagyva: ${when} (${installZoneLabel()}). A kredit-kapu a nem gombos jóváhagyást nem fogadja el.`
  return a.consumed_at != null
    ? `✅ Jóváhagyva: ${when} (${installZoneLabel()}). A kredit-kapu már feldolgozta.`
    : formatCreditGateOutcomeText('approved', a.resolved_at as number)
}

function handleTelegramDecision(res: RouteContext['res'], rawId: string, body: unknown): void {
  const logId = APPROVAL_ID_RE.test(rawId) ? rawId : null
  const parsed = parseTelegramDecision(rawId, body)
  if ('badField' in parsed) {
    logger.warn({ id: logId, reason: 'bad_request', field: parsed.badField }, 'Approval Telegram decision refused')
    json(res, { ok: false, reason: 'bad_request' }, 400)
    return
  }
  const { id, status, fromId } = parsed

  const ownerId = telegramOwnerUserId()
  if (ownerId == null || fromId !== ownerId) {
    logger.warn({ id, reason: 'not_owner', owner_resolved: ownerId != null }, 'Approval Telegram decision refused')
    json(res, { ok: false, reason: 'not_owner' }, 403)
    return
  }
  if (parsed.chatType !== 'private' || parsed.chatId !== fromId) {
    logger.warn({ id, reason: 'chat_mismatch' }, 'Approval Telegram decision refused')
    json(res, { ok: false, reason: 'chat_mismatch' }, 403)
    return
  }

  const result = resolveApprovalFromTelegram({
    id,
    status,
    ownerId: fromId,
    messageId: parsed.messageId,
    nonceHash: nonceHash(parsed.nonce),
  })
  if (result.ok) {
    const approval = result.approval ?? getApproval(id)
    const resolvedAt = approval?.resolved_at ?? Math.floor(Date.now() / 1000)
    logger.info({ id, status }, 'Approval resolved from the owner\'s Telegram button')
    // Card 9f6ad95a (N2a): the ONE place where a relayed_go is consumed, on the owner's own press and before
    // the answer, so the outcome line says what really happened.
    let goOutcome: string | undefined
    if (approval?.category === RELAYED_GO_CATEGORY) {
      let sent = false
      let reason: string | undefined
      if (status === 'approved') {
        const go = consumeRelayedGoApproval({ id, ownerId: fromId, consumer: 'owner-go' })
        sent = go.ok
        if (!go.ok) {
          reason = go.reason
          logger.warn({ id, reason }, 'relayed_go approved but not consumed: no GO sent')
        }
      }
      goOutcome = formatRelayedGoOutcomeText({ status, resolvedAt, sent, reason })
    }
    json(res, {
      ok: true,
      approval: goOutcome === undefined ? approval : getApproval(id),
      outcome_text: goOutcome !== undefined
        ? goOutcome
        : approval?.category === PROD_MERGE_CATEGORY
        ? formatProdMergeOutcomeText(status, resolvedAt)
        : approval?.category === ARTICLE_PUBLISH_CATEGORY
          ? formatArticlePublishOutcomeText(status, resolvedAt)
        : approval && isCreditGateCategory(approval.category)
          ? formatCreditGateOutcomeText(status, resolvedAt)
          : formatOutcomeText(status, resolvedAt, Math.floor(approvalWindowSeconds() / 60)),
    })
    // Card 4e0013c8 (N5, spec D3, E5): the plugin has its answer; the owner merge starts after it.
    if (status === 'approved' && approval?.category === PROD_MERGE_CATEGORY) startProdMerge(id, fromId)
    return
  }

  const reason: ApprovalTelegramRefusal = result.reason ?? 'bad_request'
  // fec6335f N2b (BE-3b LOW-2): the press closed a credit-gate row whose
  // content changed after the message went out. The answer is the one every
  // plugin version already settles a message with: already_resolved, the final
  // status, and the outcome line (the buttons come off).
  if (reason === 'payload_mismatch' && result.approval?.status === 'rejected') {
    logger.warn({ id, reason }, 'Approval Telegram decision refused: the content changed after the button message, the request is closed as rejected')
    json(res, { ok: false, reason: 'already_resolved', status: 'rejected', outcome_text: CREDIT_GATE_CHANGED_OUTCOME }, 409)
    return
  }
  const httpStatus = TELEGRAM_REFUSAL_HTTP[reason] ?? 400
  const out: Record<string, unknown> = { ok: false, reason }
  if (reason === 'already_resolved' && result.approval) {
    out.status = result.approval.status
    const outcome = alreadyResolvedOutcomeText(result.approval, ownerId, Math.floor(Date.now() / 1000))
    if (outcome) out.outcome_text = outcome
  }
  logger.warn({ id, reason }, 'Approval Telegram decision refused')
  json(res, out, httpStatus)
}

// --- The owner merge trigger (card 4e0013c8, N5; spec D3, E5, E6, E19) -----------------------
//
// The owner's approve button on a prod_merge row is the ONE way a merge starts: this function is
// called only from handleTelegramDecision's success branch, after the plugin has its answer. On its
// own macrotask the single-use consume names the pressing owner (isOwnerVerified: a PATCH decision
// or another Telegram user never passes), and only a won consume runs the executor, which never
// rejects and sends the owner the result itself. A refused consume runs nothing and only logs. A
// stop between the answer and the consume leaves an approved, unconsumed row: no merge, now or
// after the restart (E19). Triggered runs go one at a time, in press order.

const OWNER_MERGE_CONSUMER = 'owner-merge'

/** Test seam only: production passes nothing. */
export interface ProdMergeTriggerDeps {
  consume: (p: { id: string; ownerId: string; consumer: string }) => ProdMergeConsumeResult
  run: (approval: Pick<Approval, 'id'>) => Promise<ProdMergeOutcome>
  notify: (text: string) => Promise<unknown>
}

let prodMergeTriggerOverride: Partial<ProdMergeTriggerDeps> | null = null
let prodMergeRuns: Promise<void> = Promise.resolve()

/** Test seam: replace the consume and/or the executor of the trigger; null restores both. */
export function setProdMergeTriggerDeps(deps: Partial<ProdMergeTriggerDeps> | null): void {
  prodMergeTriggerOverride = deps
}

/** Test seam: settles once every owner merge triggered so far is done. */
export function prodMergeRunsSettled(): Promise<void> {
  return prodMergeRuns
}

/** RB-1: a press whose merge never started tells the owner, in one line and by reason code only. */
function notifyProdMergeNotStarted(id: string, reason: string): void {
  const notify = prodMergeTriggerOverride?.notify ?? ((text: string) => notifyOwnerText(text))
  Promise.resolve()
    .then(() => notify(`A prod merge nem indult: ${reason}`))
    .catch((err) => { logger.error({ id, err: err instanceof Error ? err.message : String(err) }, 'prod_merge: the not-started notice could not be sent') })
}

function startProdMerge(id: string, ownerId: string): void {
  const consume = prodMergeTriggerOverride?.consume ?? consumeProdMergeApproval
  const run = prodMergeTriggerOverride?.run ?? runProdMerge
  // Once the consume is won the executor owns the owner message; before that this trigger sends it (RB-1).
  let consumedOk = false
  prodMergeRuns = prodMergeRuns
    .then(() => new Promise<void>((r) => setImmediate(r)))
    .then(async () => {
      const consumed = consume({ id, ownerId, consumer: OWNER_MERGE_CONSUMER })
      if (!consumed.ok) {
        logger.warn({ id, reason: consumed.reason }, 'prod_merge: the button approval was not consumed, no merge')
        notifyProdMergeNotStarted(id, consumed.reason)
        return
      }
      consumedOk = true
      const outcome = await run(consumed.approval)
      logger.info({ id, status: outcome.status, reason: outcome.status === 'merge_done' ? null : outcome.reason }, 'prod_merge: the owner merge finished')
    })
    .catch((err) => {
      // The consume is a DB transaction and may throw; the chain (and the process) survives it.
      logger.error({ id, err: err instanceof Error ? err.message : String(err) }, 'prod_merge: the owner merge trigger failed')
      if (!consumedOk) notifyProdMergeNotStarted(id, 'trigger_failed')
    })
}

// --- Generic approval buttons (card 5f6677b1, N2) ---------------------------------
//
// The owner's buttons on a GENERIC_BUTTON_CATEGORIES approval
// (approval-generic-buttons.ts), next to the email_send / credit-gate path above
// and apart from it: their own binds (approval_generic_buttons, db.ts), the same
// callback_data, button labels and endpoint. notifyOwner hands a listed category
// to sendGenericOwnerNotification; the press endpoint asks
// handleGenericTelegramDecision first. Whatever is not a bound generic request
// goes back to the unchanged path above, so its message and withheld reason
// stay what they were:
//   - a data_delete the server did not file itself (Brainy S1-A: any token
//     holder may POST a memory-shaped data_delete with a live anchor and word
//     it as it likes; only fileServerApproval's own rows get buttons);
//   - a row without a content_hash (Brainy S2-b), or one genericBinding does not
//     bind (not the memory-delete shape, the memory changed or is gone);
//   - a malformed id.
// A bound row gets the plain notification (in the request's language) when the
// owner/bot/state-dir preconditions fail, or with GENERIC_TOO_LONG_LINE when its
// whole bound content does not fit one button message; no nonce is made for
// either. Otherwise, as on the letter path: two nonces -> setGenericButtonBinds
// (bound to the very content shown) -> the one button message -> the message id
// stamp (by the caller). The nonces exist only here and in the buttons'
// callback_data: never in a log line, an error, or a message text.
async function sendGenericOwnerNotification(
  token: string, ownerChat: string, approval: Approval, lang: ApprovalLang, serverFiled: boolean,
): Promise<OwnerSendResult> {
  // Card ba394c0b: the durable mark counts as well as the in-memory parameter, so a later resend is judged the same way.
  if (approval.category === 'data_delete' && !(serverFiled || isServerFiledApproval(approval.id))) return sendOwnerNotification(token, ownerChat, approval)
  const binding = genericBinding(approval, getMemoryById)
  if (!binding.bound || !APPROVAL_ID_RE.test(approval.id)) return sendOwnerNotification(token, ownerChat, approval)
  const text = buildGenericApprovalText(approval, binding, lang)
  if (text == null) return sendOwnerNotification(token, ownerChat, approval)

  const plain = async (withheld: ApprovalButtonsWithheld, tail = ''): Promise<OwnerSendResult> => {
    logger.warn({ approvalId: approval.id, reason: withheld }, 'approval owner notification goes out WITHOUT buttons -- decide on the dashboard')
    const messageId = await sendTelegramMessage(token, ownerChat, buildOwnerApprovalText(approval, lang) + tail)
    return { messageId, buttons: false, withheld }
  }
  const refusal = buttonPreconditionRefusal(token, ownerChat)
  if (refusal) return plain(refusal)
  if (!fitsGenericButtonMessage(text)) return plain('too_long', `\n${GENERIC_TOO_LONG_LINE[lang]}`)

  const approveNonce = newCallbackNonce()
  const rejectNonce = newCallbackNonce()
  if (!setGenericButtonBinds(approval.id, {
    approved: nonceHash(approveNonce), rejected: nonceHash(rejectNonce), bindHash: binding.bindHash,
  })) {
    // Decided, swept, changed or already issued in the meantime: no button can win.
    return plain('nonce_not_bound')
  }
  const keyboard = approvalButtons(approval.id, approveNonce, rejectNonce)
  let messageId: number | null
  try {
    messageId = await sendButtonMessage(token, ownerChat, text, approval.id, keyboard)
  } catch (err) {
    await sendPlainAfterFailure(token, ownerChat, approval)
    // The request carried the nonces: only a scrubbed message travels on.
    throw new Error(`approval button message failed: ${scrubbedErrorText(err, [approveNonce, rejectNonce])}`)
  }
  return { messageId, buttons: true }
}

// The outcome line for a press on a generic approval that was ALREADY decided:
// the generic wording (no letter, no send window), led by "not by button" when
// the decision was not this owner's press.
function genericAlreadyResolvedText(a: Approval, ownerId: string, nowS: number): string | undefined {
  if ((a.status !== 'approved' && a.status !== 'rejected') || a.resolved_at == null) return undefined
  const lead = a.resolved_by === `${TELEGRAM_OWNER_PREFIX}${ownerId}` ? '' : 'Már eldöntve, nem gombbal: '
  if (a.status === 'approved' && a.consumed_at != null) {
    return `${lead}✅ Jóváhagyva: ${formatInstallTime(a.resolved_at)} (${installZoneLabel()}). A jóváhagyást már felhasználták.`
  }
  if (a.status === 'approved' && a.category === 'data_delete' && nowS >= a.resolved_at + approvalWindowSeconds()) {
    return `${lead}✅ Jóváhagyva: ${formatInstallTime(a.resolved_at)} (${installZoneLabel()}). A törlési ablak lejárt.`
  }
  return `${lead}${formatGenericOutcomeText(a.category, a.status, a.resolved_at, Math.floor(approvalWindowSeconds() / 60))}`
}

// The press on a generic button. Shape, owner and chat are checked in the order
// and by the rules of handleTelegramDecision, but a failure here answers
// NOTHING: it returns false, and handleTelegramDecision gives its own refusal,
// byte for byte, without anything having read the approval. Only a press that
// passes all three, on a row whose generic buttons were issued, is taken over;
// every other row (email_send, credit-gate, a generic row that went out plain)
// goes to handleTelegramDecision unchanged. A generic decision writes no
// owner-verified trace (db.ts).
function handleGenericTelegramDecision(res: RouteContext['res'], rawId: string, body: unknown): boolean {
  const parsed = parseTelegramDecision(rawId, body)
  if ('badField' in parsed) return false
  const ownerId = telegramOwnerUserId()
  if (ownerId == null || parsed.fromId !== ownerId) return false
  if (parsed.chatType !== 'private' || parsed.chatId !== parsed.fromId) return false
  if (!isGenericButtonIssued(parsed.id)) return false

  const { id, status } = parsed
  const result = resolveGenericApprovalFromTelegram({
    id,
    status,
    ownerId: parsed.fromId,
    messageId: parsed.messageId,
    nonceHash: nonceHash(parsed.nonce),
  })
  const nowS = Math.floor(Date.now() / 1000)
  if (result.ok) {
    const approval = result.approval ?? getApproval(id)
    const resolvedAt = approval?.resolved_at ?? nowS
    logger.info({ id, status }, 'Generic approval resolved from the owner\'s Telegram button')
    json(res, {
      ok: true,
      approval,
      outcome_text: formatGenericOutcomeText(approval?.category ?? '', status, resolvedAt, Math.floor(approvalWindowSeconds() / 60)),
    })
    return true
  }

  const reason: ApprovalTelegramRefusal = result.reason ?? 'bad_request'
  const out: Record<string, unknown> = { ok: false, reason }
  if (reason === 'already_resolved' && result.approval) {
    out.status = result.approval.status
    const outcome = genericAlreadyResolvedText(result.approval, ownerId, nowS)
    if (outcome) out.outcome_text = outcome
  }
  logger.warn({ id, reason }, 'Generic approval Telegram decision refused')
  json(res, out, TELEGRAM_REFUSAL_HTTP[reason] ?? 400)
  return true
}

export async function tryHandleApprovals(ctx: RouteContext): Promise<boolean> {
  const { req, res, path, method, url } = ctx

  // POST /api/approvals/teams-card-action -- TEAMSAPPROVECARD1118: an approval-card click forwarded by the Teams
  // plugin. No dashboard token is taken here (auth-gate requiresAuth): the handler checks the Bot Framework channel
  // token itself, and only a click on the server-posted card by the owner decides (web/approval-teams-card.ts).
  if (path === '/api/approvals/teams-card-action' && method === 'POST') {
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 64 * 1024 })
    if (!raw) return true
    let activity: unknown
    try { activity = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const auth = req.headers.authorization
    const answer = await handleTeamsCardAction(typeof auth === 'string' ? auth : undefined, activity, teamsCardDeps)
    json(res, answer.body, answer.status)
    return true
  }

  // POST /api/agent-specs -- AGENTCREATEPR2-1119: an agent files an agent_create REQUEST (the shared token too: nothing
  // is created here). The server validates and stores the spec, and opens an approval bound to its hash. Off unless
  // AGENT_CREATE_VIA_APPROVAL=on. Who asked is informational (a per-agent token's name, else the self-declared header).
  if (path === '/api/agent-specs' && method === 'POST') {
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 64 * 1024 })
    if (!raw) return true
    let body: unknown
    try { body = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const header = req.headers['x-agent-id']
    const declared = typeof header === 'string' && /^[a-z0-9_-]{1,64}$/i.test(header) ? header : 'unknown'
    const requestedBy = ctx.auth?.kind === 'token' ? (ctx.auth.tokenAgent ?? claimedAgentOf(ctx.auth) ?? declared) : declared
    // Dani #2922 B1: the requester may name only a vault entry it may read (the floor and the allowlist, strictly)
    const auth = ctx.auth
    const reader = auth?.kind === 'token' ? (auth.tokenAgent ?? claimedAgentOf(auth)) : null
    const acl = readVaultAcl()
    const vaultReadable = (id: string): boolean => {
      // the floor holds for the owner's session too: SSH material or a vault sub-resource is never a bot token (Dani 81221)
      if (!isAgentReadableDecodedVaultId(id)) return false
      if (auth?.kind === 'session') return true
      if (!reader) return false
      const listed = Object.prototype.hasOwnProperty.call(acl, id) && Array.isArray(acl[id]) ? acl[id] : []
      return listed.includes(reader)
    }
    const lang = approvalTextLang()
    const r = await fileAgentSpecRequest(body, requestedBy, { setting: (k) => String(getEffectiveSettingValue(k) ?? ''), lang, vaultReadable })
    // AGENTCREATEPR3-1119 (Samu 81756, 1): the owner is asked on the channels, as for any server-filed request (the text
    // is the server's rendering of the stored spec). A delivery that fails does not undo the filing: the request stays
    // pending and can be decided on the dashboard; the failure is logged loudly.
    if (r.status === 201 && typeof r.body.approvalId === 'string') {
      try {
        const approval = getApproval(r.body.approvalId)
        if (approval) notifyAgentCreateOwner(approval, lang)
      } catch (err) {
        logger.error({ approvalId: r.body.approvalId, err: err instanceof Error ? err.message : String(err) }, 'agent_create request filed, but the owner could NOT be notified on a channel: it is on the dashboard only')
      }
    } else if (r.status === 200 && typeof r.body.approvalId === 'string') {
      const approval = getApproval(r.body.approvalId)
      if (approval) repostIfNeverPosted(postAgentCreateToGromzo, approval, lang)
    }
    json(res, r.body, r.status)
    return true
  }

  // POST /api/schedule-proposals -- SCHEDPROPOSAL1126: an agent (a sub-agent's own token too: nothing is written to the
  // task here) proposes a change to an existing scheduled task, owner fields included. The server validates and stores
  // it and opens a schedule_change approval bound to its hash; the owner's approval applies it, or his INTERNAL_APPROVALS=log
  // setting for the fields that covers.
  if (path === '/api/schedule-proposals' && method === 'POST') {
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 256 * 1024 })
    if (!raw) return true
    let body: unknown
    try { body = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const header = req.headers['x-agent-id']
    const declared = typeof header === 'string' && /^[a-z0-9_-]{1,64}$/i.test(header) ? header : 'unknown'
    const requestedBy = ctx.auth?.kind === 'token' ? (ctx.auth.tokenAgent ?? claimedAgentOf(ctx.auth) ?? declared) : declared
    const lang = approvalTextLang()
    // INTERNALAPPROVALS1222: on 'log' the main agent's request may apply without a button, and the name above is
    // self-declared on the shared token: the process decides.
    const mainSession = requestedBy === MAIN_AGENT_ID && internalApprovalsLogOnly() && calledFromMainSession(req)
    const r = fileScheduleChange(body, requestedBy, lang, gromzoInstallDeps.gromzoSource(), undefined, mainSession)
    if (r.status === 201 && typeof r.body.approvalId === 'string') {
      try {
        const approval = getApproval(r.body.approvalId)
        // Applied now, on the owner's standing setting, or his button as before
        let outcome: string | null = null
        try {
          if (approval) outcome = applyWithoutOwnerButton(approval, mainSession)
        } catch (err) {
          logger.error({ err, approvalId: r.body.approvalId }, 'INTERNAL_APPROVALS could not apply the change: the owner is asked')
        }
        if (approval && outcome === null) {
          // GSCHEDCHGKIND1223: the notice waits for the card's outcome, as voice_action's does
          if (getApproval(approval.id)?.status === 'pending') notifyOwner(approval, null, true, lang, r.gromzoPost)
          else outcome = scheduleChangeOutcome(approval.id) ?? 'unknown' // decided, then the path threw
        }
        if (outcome === 'applied') r.body.outcome = outcome
        else if (outcome !== null) {
          // Nobody is asked any more and nothing changed: no success, the same codes as the owner's PATCH below
          json(res, { error: `Approved by INTERNAL_APPROVALS, but the change was NOT applied: ${outcome}`, outcome, approvalId: r.body.approvalId }, outcome.startsWith('refused:') ? 409 : 500)
          return true
        }
      } catch (err) {
        logger.error({ approvalId: r.body.approvalId, err: err instanceof Error ? err.message : String(err) }, 'schedule_change proposal filed, but the owner could NOT be notified on a channel: it is on the dashboard only')
      }
    }
    json(res, r.body, r.status)
    return true
  }

  // POST /api/voice-actions -- VOICEACTION1204: an agent (a sub-agent's own token too: nothing is executed here) files a
  // short text from a conversation for the owner to approve word for word. The server validates and stores it and opens
  // a voice_action approval bound to its hash; only the owner's approval delivers it, once, to the main agent as data.
  // requested_by is self-declared on the shared token (a sub-agent's own token names it instead): the card says so.
  if (path === '/api/voice-actions' && method === 'POST') {
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 16 * 1024 })
    if (!raw) return true
    let body: unknown
    try { body = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const field = body !== null && typeof body === 'object' ? (body as Record<string, unknown>).requested_by : undefined
    // Only a registered agent's name is shown as the requester (Dani 37767): any other self-declared name, the owner's
    // included, is shown as unknown.
    const declared = typeof field === 'string' && /^[a-z0-9_-]{1,64}$/i.test(field) && isKnownAgent(field) ? field : 'unknown'
    const requestedBy = ctx.auth?.kind === 'token' ? (ctx.auth.tokenAgent ?? declared) : declared
    const lang = approvalTextLang()
    const r = fileVoiceAction(requestedBy, body, lang)
    if (r.status === 201 && typeof r.body.approvalId === 'string') {
      try {
        const approval = getApproval(r.body.approvalId)
        // GCALGROMZOKIND1219 (Samu 47141 ii): the notice waits for the card's outcome, as agent_create's does
        if (approval) notifyOwner(approval, null, true, lang, r.gromzoPost)
      } catch (err) {
        logger.error({ approvalId: r.body.approvalId, err: err instanceof Error ? err.message : String(err) }, 'voice_action proposal filed, but the owner could NOT be notified on a channel: it is on the dashboard only')
      }
    }
    json(res, r.body, r.status)
    return true
  }

  // POST /api/setting-proposals -- GSETTINGGROMZO1220: the main agent proposes the owner's work folder
  // (OWNER_DRIVE_FOLDER) set or cleared, or one agent put on AGENT_TOKENS_FOR or taken off it (AGENTTOKENS1104), or NOTIFY_GROMZO
  // moved between off, fallback and on (NOTIFYGROMZOPROPOSE1224, SLACKNOTIFYON1228), or SCHEDULED_DELIVERY_CHANNEL moved to the owner's Gromzo
  // DM or back (SCHEDGROMZO1224), or one web login's program or lock (web-login-change.ts), or the secrets one agent
  // may read (vault-readers-change.ts). The server validates and stores it and opens a setting_change approval bound
  // to its hash, approved only on the owner's Gromzo app; only that approval writes the setting.
  // D4: a sub-agent's own token is refused; on the shared token requested_by is self-declared (a registered agent's
  // name), and the card says it is not verified. This is not a security boundary: the owner's decision is.
  if (path === '/api/setting-proposals' && method === 'POST') {
    if (ctx.auth?.kind === 'token' && ctx.auth.tokenAgent) {
      json(res, { error: 'A setting_change is proposed by the main agent only; a sub-agent token cannot file one' }, 403)
      return true
    }
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 4 * 1024 })
    if (!raw) return true
    let body: unknown
    try { body = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const field = body !== null && typeof body === 'object' ? (body as Record<string, unknown>).requested_by : undefined
    if (typeof field !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(field) || !isKnownAgent(field)) {
      json(res, { error: 'requested_by must be a registered agent name' }, 400)
      return true
    }
    const lang = approvalTextLang()
    const r = fileSettingChange(field, body, gromzoInstallDeps.gromzoSource(), lang)
    if (r.status === 201 && typeof r.body.approvalId === 'string') {
      try {
        const approval = getApproval(r.body.approvalId)
        if (approval) notifyOwner(approval, null, true, lang, r.gromzoPost)
      } catch (err) {
        logger.error({ approvalId: r.body.approvalId, err: err instanceof Error ? err.message : String(err) }, 'setting_change proposal filed, but the owner could NOT be notified')
      }
    } else if (r.status === 409 && r.body.error === 'open_proposal_exists' && typeof r.body.approvalId === 'string') {
      // Samu 6430191578 (2): the open request is the only one that can be approved; a card that never went out is
      // posted again, as for agent_create and permission_change (a Gromzo-only request has no other place to be decided)
      const open = getApproval(r.body.approvalId)
      if (open?.status === 'pending') repostIfNeverPosted((a, l) => postApprovalToGromzo(a, l), open, lang)
    }
    json(res, r.body, r.status)
    return true
  }

  // POST /api/drive-folder-allow -- DRIVELISTGZ1221: the main agent asks the owner to add Drive folders (target, 1..12
  // IDs) or one local source folder to the Drive gate's lists, or secret folders (1..12) to the upload gate's
  // (GSECRETLOCALLIST1220), or to take target or source rows off ("op": "remove", DRIVELISTLEVETEL1224). The server validates and stores it and opens a drive_folder_allow approval bound to its
  // hash, approved only on the owner's Gromzo app; only that approval writes the list
  // (drive-folder-allow-approval.ts). As setting_change: a sub-agent's own token is refused (that token exists
  // only with AGENT_TOKENS); on the shared token requested_by is self-declared (a registered agent's name) and the card
  // says it is not verified. Not a security boundary: the owner's decision is.
  if (path === '/api/drive-folder-allow' && method === 'POST') {
    if (ctx.auth?.kind === 'token' && ctx.auth.tokenAgent) {
      json(res, { error: 'A drive_folder_allow request is filed by the main agent only; a sub-agent token cannot file one' }, 403)
      return true
    }
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 8 * 1024 })
    if (!raw) return true
    let body: unknown
    try { body = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const field = body !== null && typeof body === 'object' ? (body as Record<string, unknown>).requested_by : undefined
    if (typeof field !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(field) || !isKnownAgent(field)) {
      json(res, { error: 'requested_by must be a registered agent name' }, 400)
      return true
    }
    const lang = approvalTextLang()
    const r = fileDriveFolderAllow(field, body, gromzoInstallDeps.gromzoSource(), lang)
    if (r.status === 201 && typeof r.body.approvalId === 'string') {
      try {
        const approval = getApproval(r.body.approvalId)
        if (approval) notifyOwner(approval, null, true, lang, r.gromzoPost)
      } catch (err) {
        logger.error({ approvalId: r.body.approvalId, err: err instanceof Error ? err.message : String(err) }, 'drive_folder_allow request filed, but the owner could NOT be notified')
      }
    } else if (r.status === 409 && r.body.error === 'open_request_exists' && typeof r.body.approvalId === 'string') {
      const open = getApproval(r.body.approvalId)
      if (open?.status === 'pending') repostIfNeverPosted((a, l) => postApprovalToGromzo(a, l), open, lang)
    }
    json(res, r.body, r.status)
    return true
  }

  // POST /api/skills/pending/<id>/request-approval -- SKILLAPPROVEGZ1221: the main agent asks the owner to approve a
  // quarantined skill on a Gromzo card (the owner's rule: approvals only in Gromzo). The request approves nothing: the
  // server reads the quarantined skill itself (the body names only the requester) and opens a skill_approve approval
  // bound to its hash, approved only on the owner's Gromzo app; only that approval puts the skill live
  // (skill-approve-approval.ts). One skill, one card, one hash; an open request for the same id and hash is handed back.
  // A sub-agent's own token is refused, and that exists only with AGENT_TOKENS: on the fleet's shared token this is not
  // a boundary (any agent can file, requested_by is self-declared and the card says it is not verified); the boundary
  // is the owner's decision (Dani 48956, Samu 48960).
  const skillApproveMatch = path.match(/^\/api\/skills\/pending\/([^/]+)\/request-approval$/)
  if (skillApproveMatch && method === 'POST') {
    if (ctx.auth?.kind === 'token' && ctx.auth.tokenAgent) {
      json(res, { error: 'A skill_approve request is filed by the main agent only; a sub-agent token cannot file one' }, 403)
      return true
    }
    let pendingId: string
    try { pendingId = decodeURIComponent(skillApproveMatch[1]) } catch { json(res, { error: 'Pending skill not found' }, 404); return true }
    const raw = await readBodyOrRefuse(req, res, { maxBytes: 4 * 1024 })
    if (!raw) return true
    let body: unknown
    try { body = JSON.parse(raw.toString()) } catch { json(res, { error: 'Invalid JSON' }, 400); return true }
    const requestedBy = body !== null && typeof body === 'object' ? (body as Record<string, unknown>).requested_by : undefined
    if (typeof requestedBy !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(requestedBy) || !isKnownAgent(requestedBy)) {
      json(res, { error: 'requested_by must be a registered agent name' }, 400)
      return true
    }
    // INTERNALAPPROVALS1222: the main agent's own session puts it live itself on 'log'; what holdReason names, and what
    // cannot be shown in full, still goes to the owner's card below.
    if (mainSessionInLogMode(ctx.auth, req)) {
      let p: ReturnType<typeof getPending>
      try { p = getPending(pendingId) } catch { p = null }
      if (p?.approvable && !holdReason(p.report)) {
        const { hash } = p
        if (!recordAction('skill_approve', `quarantined skill ${pendingId}: approve without the owner's button (INTERNAL_APPROVALS)`, { pending_id: pendingId }, MAIN_AGENT_ID)) {
          json(res, { error: 'action_log_not_written' }, 500)
          return true
        }
        const live = await serializeSkillsDir(() => approvePending(pendingId, hash, { holdStrong: true }))
        if (!live.ok) { json(res, { error: live.error }, live.status); return true }
        json(res, { ok: true, live: true, name: live.name })
        return true
      }
    }
    const lang = approvalTextLang()
    const r = fileSkillApprove(pendingId, requestedBy, gromzoInstallDeps.gromzoSource(), lang)
    if (r.status === 201 && typeof r.body.approvalId === 'string') {
      try {
        const approval = getApproval(r.body.approvalId)
        if (approval) notifyOwner(approval, null, true, lang, r.gromzoPost)
      } catch (err) {
        logger.error({ approvalId: r.body.approvalId, err: err instanceof Error ? err.message : String(err) }, 'skill_approve request filed, but the owner could NOT be notified')
      }
    } else if (r.status === 200 && r.body.existing === true && typeof r.body.approvalId === 'string') {
      // the open request is the one to approve; a card that never went out is posted again, as for setting_change
      const open = getApproval(r.body.approvalId)
      if (open?.status === 'pending') repostIfNeverPosted((a, l) => postApprovalToGromzo(a, l), open, lang)
    }
    json(res, r.body, r.status)
    return true
  }

  // POST /api/approvals -- create new approval request
  if (path === '/api/approvals' && method === 'POST') {
    let body: { agent_id?: unknown; category?: unknown; action_description?: unknown; action_payload?: unknown; timeout_seconds?: unknown; content_hash?: unknown; owner_approved_message_id?: unknown; for_agent?: unknown }
    let rawLength = 0
    try {
      const raw = await readBody(req)
      rawLength = raw.length
      body = JSON.parse(raw.toString())
    } catch {
      json(res, { error: 'Invalid JSON' }, 400)
      return true
    }

    const { agent_id, category, action_description, action_payload, timeout_seconds, content_hash, owner_approved_message_id, for_agent } = body
    if (typeof agent_id !== 'string' || !agent_id.trim()) {
      json(res, { error: 'agent_id is required' }, 400)
      return true
    }
    // 345f34e2: the same alphabet as resolved_by, and the reserved Telegram
    // owner attribution is not a requester name.
    if (!isAttributionText(agent_id.trim())) {
      json(res, { error: 'agent_id may only contain printable ASCII and Hungarian letters' }, 400)
      return true
    }
    if (claimsTelegramOwner(agent_id)) {
      json(res, { error: 'agent_id may not use the reserved owner:telegram: prefix' }, 400)
      return true
    }
    // APPROVALAGENTID1218: the requester goes out as-is on the owner's channels (the Telegram title, the Slack header,
    // the Teams facts), so it must be an agent name, the for_agent alphabet. Checked trimmed, as it is stored trimmed.
    if (!isForAgentName(agent_id.trim())) {
      json(res, { error: 'agent_id must be an agent name (letters, digits, _ and -, at most 64)' }, 400)
      return true
    }
    if (typeof category !== 'string' || !category.trim()) {
      json(res, { error: 'category is required' }, 400)
      return true
    }
    // D3(b): second_review rows are filed by the server only (routes/review-action.ts), with the
    // exact call as payload. A caller-filed row could carry a call's hash under a harmless text.
    // SCHEDPROPOSAL1126: likewise schedule_change (filed by POST /api/schedule-proposals with its stored spec).
    // VOICEACTION1204: likewise voice_action (filed by POST /api/voice-actions with its stored text).
    // GSETTINGGROMZO1220: likewise setting_change (filed by POST /api/setting-proposals with its stored spec).
    // SKILLAPPROVEGZ1221: likewise skill_approve (filed by POST /api/skills/pending/<id>/request-approval).
    // DRIVELISTGZ1221: likewise drive_folder_allow (filed by POST /api/drive-folder-allow).
    // GROMZOPERMCHG1217 (marveen#3575): likewise agent_create: a row filed here has no stored spec, so it never got a
    // Gromzo card and approving it created nothing. The refusal names the category's own path.
    const ownPath = OWN_FILING_PATH.get(category.trim())
    if (ownPath) {
      json(res, { error: `category ${category.trim()} is reserved for the server; it is filed by ${ownPath}` }, 403)
      return true
    }
    // Slice 2 (Samu 54965): a data_delete with a hash can delete a memory, so the server files it and words it. One
    // without a hash deletes nothing by itself (another kind of data, the owner's answer kept as a row): filed as before.
    if (category.trim() === DATA_DELETE_CATEGORY && typeof content_hash === 'string') {
      json(res, { error: 'category data_delete with a content_hash is reserved for the server; it is filed by DELETE /api/memories/<id>' }, 403)
      return true
    }
    // Card ba394c0b: data_delete rows are filed by the server only (the memory DELETE route, fileServerApproval),
    // in its own words and with the durable server-filed mark. A caller-filed row could carry a live memory's
    // anchor under a harmless text. Refused before any born-approved or owner_approved_message_id branch; no row.
    if (category.trim() === 'data_delete') {
      json(res, { error: 'category data_delete is filed by the server only (DELETE /api/memories/:id)' }, 403)
      return true
    }
    // Card e3099456: update_rebase rows are filed by the server only (POST /api/updates/rebase-request, or the
    // owner's one-step update dialog), bound to the plan hash the server computed, in the server's own words and
    // with the durable server-filed mark. A caller-filed row could carry a live plan hash under a harmless text.
    // Refused before any born-approved or owner_approved_message_id branch; no row.
    if (category.trim() === 'update_rebase') {
      json(res, { error: 'category update_rebase is filed by the server only (POST /api/updates/rebase-request, or approve in the dashboard update dialog)' }, 403)
      return true
    }
    // Card fe3ed181 (B2): article_publish rows are filed by the server only (POST /api/articles/:key/approve), from the
    // article's own branch tip and version hash, with the title read from the article and the durable server-filed mark.
    if (category.trim() === ARTICLE_PUBLISH_CATEGORY) {
      json(res, { error: 'category article_publish is filed by the server only (POST /api/articles/:key/approve)' }, 403)
      return true
    }
    // Card 9f6ad95a (N2a): relayed_go is accepted only in its exact spelling; a look-alike never reaches another branch.
    if (category !== RELAYED_GO_CATEGORY && category.trim().toLowerCase() === RELAYED_GO_CATEGORY) {
      json(res, { error: 'category must be exactly relayed_go', field: 'category' }, 400)
      return true
    }
    if (typeof action_description !== 'string' || !action_description.trim()) {
      json(res, { error: 'action_description is required' }, 400)
      return true
    }
    if (action_payload !== undefined && typeof action_payload !== 'string') {
      json(res, { error: 'action_payload must be a string (JSON) if provided' }, 400)
      return true
    }
    // EMAILKAPU901 PR2: the email-approval-gate hook hands the requesting
    // agent this exact sha256 anchor (to+cc+subject+body); a malformed value
    // could never match the gate's recomputation, so reject it loudly here
    // instead of storing a row that silently authorizes nothing.
    if (content_hash !== undefined && (typeof content_hash !== 'string' || !/^[0-9a-f]{64}$/.test(content_hash))) {
      json(res, { error: 'content_hash must be a 64-char lowercase sha256 hex string if provided' }, 400)
      return true
    }
    // fec6335f N2b: the credit-gate requests (blueprint 3.7). The credit_gate_
    // prefix is reserved for the three of them; each one carries its canonical
    // payload and the sha256 of it, from a requester that is a bare agent id,
    // or no row is made (and so no button ever offered). The answer names the
    // first bad field, never the payload.
    const cat = category.trim()
    // Card 06497daa (slice 1): a tvmi_candidate_build request is filed only by the fejleszto's OWN token, for itself.
    // The shared bearer, an owner session, the main agent's for_agent lane and a born-approved row are all refused (403,
    // no row); the lifetime comes from the request (timeout_at = now + timeout_seconds), never from the autonomy config.
    if (cat === TVMI_CANDIDATE_CATEGORY) {
      const refuse = (status: number, error: string, field?: string): true => { json(res, { error, ...(field ? { field } : {}) }, status); return true }
      if (ctx.auth?.kind !== 'token' || ctx.auth.tokenAgent !== TVMI_CANDIDATE_GRANTEE || agent_id.trim() !== TVMI_CANDIDATE_GRANTEE) {
        return refuse(403, `${cat} is filed only by the ${TVMI_CANDIDATE_GRANTEE} agent token, as itself`)
      }
      if (owner_approved_message_id !== undefined && owner_approved_message_id !== null) return refuse(403, `${cat} cannot be born approved`)
      if (for_agent !== undefined && for_agent !== null && for_agent !== TVMI_CANDIDATE_GRANTEE) return refuse(403, `for_agent is not accepted for ${cat}`)
      if (action_payload !== undefined) return refuse(400, `action_payload is not accepted for ${cat}`, 'action_payload')
      if (typeof content_hash !== 'string') return refuse(400, `content_hash is required for ${cat}`, 'content_hash')
      const runRef = (body as { run_ref?: unknown }).run_ref
      if (typeof runRef !== 'string' || !TVMI_RUN_REF_RE.test(runRef)) return refuse(400, 'run_ref is required: 1-128 characters of [A-Za-z0-9._:-]', 'run_ref')
      if (typeof timeout_seconds !== 'number' || !Number.isInteger(timeout_seconds) || timeout_seconds < 1 || timeout_seconds > TVMI_MAX_EXPIRY_S) {
        return refuse(400, `timeout_seconds is required: a whole number of seconds from 1 to ${TVMI_MAX_EXPIRY_S}`, 'timeout_seconds')
      }
      const tvmi = createApproval({
        id: randomUUID(), agent_id: TVMI_CANDIDATE_GRANTEE, category: cat, action_description: action_description.trim(),
        timeout_at: Math.floor(Date.now() / 1000) + timeout_seconds, content_hash, run_ref: runRef,
      })
      notifyOwner(tvmi)
      notifyMainAgent(tvmi)
      logger.info({ id: tvmi.id, category: cat, run_ref: runRef }, 'Approval request created')
      json(res, tvmi, 201)
      return true
    }
    if (claimsCreditGatePrefix(cat) && !isCreditGateCategory(cat)) {
      json(res, { error: 'category: the credit_gate_ prefix is reserved for credit_gate_calibration, credit_gate_canary, credit_gate_incident_clear, credit_gate_enforce, credit_gate_reservation_void and credit_gate_source_revalidate' }, 400)
      return true
    }
    // e487f46c B1: an external_message (SMS) request that names a content_hash must carry
    // the canonical {kind, number, text} envelope that hash is the sha256 of, so the owner
    // is shown the text the sender will be allowed to send. Without a content_hash the
    // request is unchanged (nothing binds it to a text, and the sender refuses it).
    if (cat === EXTERNAL_MESSAGE_CATEGORY && typeof content_hash === 'string') {
      if (typeof action_payload !== 'string' || action_payload === '') {
        json(res, { error: `action_payload is required for ${cat} with a content_hash: the canonical {kind,number,text} envelope`, field: 'action_payload' }, 400)
        return true
      }
      const sms = parseSmsPayload(action_payload)
      if (!sms.ok) {
        json(res, { error: `action_payload is not a valid canonical ${cat} envelope`, field: sms.field }, 400)
        return true
      }
      if (sms.contentHash !== content_hash) {
        json(res, { error: 'content_hash is not the sha256 of the canonical action_payload' }, 400)
        return true
      }
    }
    if (isCreditGateCategory(cat)) {
      if (!CREDIT_GATE_REQUESTER_RE.test(agent_id.trim())) {
        json(res, { error: `agent_id must be a bare agent id for ${cat}` }, 400)
        return true
      }
      if (typeof content_hash !== 'string') {
        json(res, { error: `content_hash is required for ${cat}: the sha256 of the canonical action_payload` }, 400)
        return true
      }
      const parsed = parseCreditGatePayload(cat, action_payload)
      if (!parsed.ok) {
        json(res, { error: `action_payload is not a valid canonical ${cat} payload`, field: parsed.field }, 400)
        return true
      }
      if (parsed.contentHash !== content_hash) {
        json(res, { error: 'content_hash is not the sha256 of the canonical action_payload' }, 400)
        return true
      }
      // BE-3b LOW-3: the owner is shown the INCIDENT's reason and time from the
      // gate's own event row, so the row must exist and be an INCIDENT.
      if (parsed.payload.kind === 'credit_gate_incident_clear' && !creditGateIncidentEvent(parsed.payload.incident_event_id)) {
        json(res, { error: 'incident_event_id names no INCIDENT event of the credit gate', field: 'incident_event_id' }, 400)
        return true
      }
      // Card 0d86326c: a revalidation is asked only for the cursor row the ledger holds right now, exactly as the payload says.
      if (parsed.payload.kind === 'credit_gate_source_revalidate') {
        const row = creditGateSourceCursorRow(parsed.payload.source)
        if (!row) {
          json(res, { error: 'source names no cursor row of the credit ledger', field: 'source' }, 400)
          return true
        }
        const diff = sourceRevalidateMismatch(row, parsed.payload)
        if (diff !== null) {
          json(res, { error: `the ledger's cursor row does not match the payload (${diff})`, field: diff === 'status' || diff === 'reason' ? 'source' : `cursor.${diff}` }, 400)
          return true
        }
      }
      // Card 77853600: a void is asked only for the row the gate holds right now, exactly as the payload says.
      if (parsed.payload.kind === 'credit_gate_reservation_void') {
        const row = creditGateReservationRow(parsed.payload.reservation_id)
        if (!row) {
          json(res, { error: 'reservation_id names no reservation of the credit gate', field: 'reservation_id' }, 400)
          return true
        }
        const diff = reservationVoidMismatch(row, parsed.payload)
        if (diff !== null) {
          json(res, { error: `the gate's reservation row does not match the payload (${diff})`, field: diff === 'status' || diff === 'ref' ? 'reservation_id' : `reservation.${diff}` }, 400)
          return true
        }
        // Card 77853600 (BE1-1, BE1-4): too young, a neighbouring batch of the same caller, or another open/unknown batch: no approval, no button.
        const voidable = creditGateVoidCheck(parsed.payload.reservation_id)
        if (!voidable.ok) {
          json(res, {
            error: `the reservation cannot be voided now (${voidable.reason})`,
            reason: voidable.reason,
            ...(voidable.reason === 'too_young' && voidable.detail !== undefined ? { earliest: voidable.detail } : {}),
            field: 'reservation_id',
          }, 400)
          return true
        }
      }
    }
    // Card a6eafcad: a payment request is bound to its payload. The owner is shown the
    // action_payload and the Telegram button is offered only when sha256(payload) == content_hash,
    // so a request that cannot satisfy that is refused here instead of being stored as a row
    // whose description and hash are unrelated. The hash is taken over the payload bytes as sent
    // (no server-side re-serialization: the requester's serializer and ours could differ).
    // The answer names the field, never the payload.
    if (cat === 'payment') {
      if (typeof content_hash !== 'string') {
        json(res, { error: 'content_hash is required for payment: the sha256 of the action_payload', field: 'content_hash' }, 400)
        return true
      }
      if (typeof action_payload !== 'string' || action_payload.trim() === '') {
        json(res, { error: 'action_payload is required for payment: the JSON object the owner approves', field: 'action_payload' }, 400)
        return true
      }
      let parsedPayload: unknown
      try {
        parsedPayload = JSON.parse(action_payload)
      } catch {
        json(res, { error: 'action_payload must be valid JSON for payment', field: 'action_payload' }, 400)
        return true
      }
      if (typeof parsedPayload !== 'object' || parsedPayload === null || Array.isArray(parsedPayload) || Object.keys(parsedPayload).length === 0) {
        json(res, { error: 'action_payload must be a non-empty JSON object for payment', field: 'action_payload' }, 400)
        return true
      }
      // Card 909093ea: what the owner reads must be what is approved. A duplicate key (JSON.parse keeps the
      // last, the dashboard shows both) and a format/bidi/zero-width character (Unicode Cf, raw or escaped) are refused.
      // BE B2: a payload nested past the call stack throws in the scanner; that is a refusal (400), not a 500.
      let strictDup: string | null
      try {
        strictDup = findDuplicateKey(action_payload)
      } catch {
        json(res, { error: 'action_payload is nested too deeply for payment', field: 'action_payload' }, 400)
        return true
      }
      if (strictDup !== null) {
        json(res, { error: 'action_payload must not repeat a key within one object for payment', field: 'action_payload' }, 400)
        return true
      }
      let invisible: boolean
      try {
        invisible = hasFormatChars(action_payload, parsedPayload)
      } catch {
        invisible = true
      }
      if (invisible) {
        json(res, { error: 'action_payload must not contain invisible or bidi format characters for payment', field: 'action_payload' }, 400)
        return true
      }
      if (createHash('sha256').update(action_payload, 'utf8').digest('hex') !== content_hash) {
        json(res, { error: 'content_hash is not the sha256 of the action_payload', field: 'content_hash' }, 400)
        return true
      }
    } else if (isGenericButtonCategory(cat) && cat !== 'data_delete'
      && typeof action_payload === 'string' && action_payload !== '' && typeof content_hash === 'string') {
      // Same card, the cheap extension: the other generic button categories keep their hash-only
      // requests, but a request that carries both must carry a matching pair (email_send keeps its
      // envelope hash and data_delete its own anchor; neither is in this branch).
      if (createHash('sha256').update(action_payload, 'utf8').digest('hex') !== content_hash) {
        json(res, { error: `content_hash is not the sha256 of the action_payload for ${cat}`, field: 'content_hash' }, 400)
        return true
      }
    }
    // Card 9f6ad95a (N2a): a relayed_go request has its own capped creation (web/owner-go/create.ts).
    if (cat === RELAYED_GO_CATEGORY) {
      const made = createRelayedGoRequest({
        agentId: agent_id.trim(), actionDescription: action_description.trim(), actionPayload: action_payload,
        contentHash: content_hash, timeoutSeconds: timeout_seconds, forAgent: for_agent,
        ownerApprovedMessageId: owner_approved_message_id, auth: ctx.auth,
      })
      if (!made.ok) {
        logger.warn({ agent_id, category: cat, status: made.status, reason: made.body.reason ?? null, field: made.body.field ?? null }, 'relayed_go request refused')
        json(res, made.body, made.status)
        return true
      }
      notifyOwner(made.approval)
      notifyMainAgent(made.approval)
      logger.info({ id: made.approval.id, agent_id, category: cat }, 'Approval request created')
      json(res, made.approval, 201)
      return true
    }
    // Card 4e0013c8 (N3): a prod_merge request has its own capped, repo-checked creation (web/owner-merge/create.ts).
    if (cat === PROD_MERGE_CATEGORY) {
      const made = await createProdMergeRequest({
        agentId: agent_id.trim(), actionDescription: action_description.trim(), actionPayload: action_payload,
        contentHash: content_hash, timeoutSeconds: timeout_seconds, forAgent: for_agent,
        ownerApprovedMessageId: owner_approved_message_id, auth: ctx.auth,
      })
      if (!made.ok) {
        logger.warn({ agent_id, category: cat, status: made.status, reason: made.body.reason ?? null, field: made.body.field ?? null }, 'prod_merge request refused')
        json(res, made.body, made.status)
        return true
      }
      notifyOwner(made.approval)
      notifyMainAgent(made.approval)
      logger.info({ id: made.approval.id, agent_id, category: cat }, 'Approval request created')
      json(res, made.approval, 201)
      return true
    }

    // for_agent grants the row to ONE sub-agent, whose own token (AGENT_TOKENS)
    // may then consume it (auth-gate.ts binding on POST /api/approvals/:id/consume).
    // Granting is the main agent's lane: the gate already refuses the field from
    // a sub-agent token (owner-lane field, 403); this repeats it at the route so
    // the grant never rests on the gate table alone.
    let forAgent: string | null = null
    if (for_agent !== undefined && for_agent !== null) {
      if (ctx.auth?.kind === 'token' && ctx.auth.tokenAgent) {
        json(res, { error: 'for_agent is set only by the main agent; a sub-agent token cannot grant an approval' }, 403)
        return true
      }
      if (!isForAgentName(for_agent)) {
        json(res, { error: 'for_agent, if given, must be one agent name (1-64 chars: letters, digits, _ or -)' }, 400)
        return true
      }
      forAgent = for_agent
    }

    // The main agent may file an approval for an action the
    // owner ALREADY approved in the chat, naming the owner's approving
    // message. Such a row is born approved and the owner is told, not asked.
    // Only the main agent: it is the one reading the owner's chat. Any other
    // requester sending the field is refused outright (not silently ignored),
    // so a caller relying on the field learns at once that it does not apply.
    // A sub-agent that declares its own name is refused; the check rests on
    // the self-declared agent_id, and any holder of the shared dashboard token
    // can send the main agent's name and get a row born approved.
    //
    // The server does not verify the id: it does not check that the message
    // exists, came from the owner, is recent, or refers to this action. Any
    // value of the right shape passes. Whether the owner approved this action
    // in the chat is the main agent's judgement, not a server check.
    //
    // The id is the owner's approving chat message: a positive integer
    // (Telegram), or a short id string for providers whose message ids are not
    // safe integers (a Slack ts, a Discord snowflake). Only an integer id is
    // stored in the row's telegram_message_id column (INTEGER, the same column
    // PATCH writes); a string id is kept in the owner note and the log line.
    let chatApprovedMessageId: number | string | null = null
    if (owner_approved_message_id !== undefined && owner_approved_message_id !== null) {
      if (!mayActAsOwner(ctx.auth, req)) {
        logger.warn({ agent_id, category, auth: ctx.auth?.kind, agent: ctx.auth?.agent }, 'born-approved approval refused: no owner session')
        refuseOwner(res, OWNER_ONLY.error)
        return true
      }
      if (agent_id.trim() !== MAIN_AGENT_ID) {
        json(res, { error: 'owner_approved_message_id is only accepted from the main agent; a requesting agent cannot pre-approve its own request' }, 400)
        return true
      }
      const okInt = typeof owner_approved_message_id === 'number' && Number.isSafeInteger(owner_approved_message_id) && owner_approved_message_id > 0
      const okStr = typeof owner_approved_message_id === 'string' && /^[A-Za-z0-9._:-]{1,64}$/.test(owner_approved_message_id)
      if (!okInt && !okStr) {
        json(res, { error: 'owner_approved_message_id must be the owner\'s approving chat message id (a positive integer, or an id string of 1-64 [A-Za-z0-9._:-] characters) if provided' }, 400)
        return true
      }
      chatApprovedMessageId = owner_approved_message_id as number | string
    }

    const id = randomUUID()
    const timeout_at = computeTimeoutAt(category, timeout_seconds)
    // GDECSTALECORE1218 (Samu 45733 4-5): a permission_change request can stay open long, so a retrying agent must not fill
    // the owner's Decisions tab. The same requester asking for the same call (content_hash) while it is open gets the
    // open request back (200, no second card, no second notice); the open ones are capped per requester and in all. The
    // count and the insert in ONE synchronous transaction (as agent_create's), nothing awaited in between.
    const capped = chatApprovedMessageId == null && category.trim() === PERMISSION_CHANGE_CATEGORY

    // GSHAREDFOLDERGATE1219 (F2): on an install that has Gromzo (Marveen 105560 D3: the owner's notice's own signal), a
    // gate-shaped request that is not chat-approved is checked against the gate's own render BEFORE anything is stored.
    // A refusal answers the agent with the failed check, the fix and the gate's recipe, and files no row: a request that
    // could not reach the owner's Gromzo app is never left for a dashboard decision. Without Gromzo: today's path.
    let gate: Extract<GateFilingResult, { ok: true }> | null = null
    if (chatApprovedMessageId == null && isGateShapedRequest(category, action_payload) && gromzoInstallDeps.gromzoSource() !== null) {
      if (rawLength > GATE_REQUEST_MAX_BODY) {
        json(res, { error: `Request body too large for a gate-shaped request (max ${GATE_REQUEST_MAX_BODY} bytes)`, code: 'too_large', message: 'A kérés túl nagy: a kapu-alakú kérés törzse legfeljebb 256 KiB. Egy hívás, egy kérés.', retry: false }, 422)
        return true
      }
      // a requester at its cap gets today's 429 without a python start (read-only; the transaction repeats it)
      if (capped) {
        const pre = permissionChangeOpen(agent_id.trim(), content_hash)
        if (pre.capped) { json(res, pre.capped, 429); return true }
      }
      const v = await verifyGateFiling({
        category, agentId: agent_id.trim(), description: action_description.trim(), payload: action_payload,
        contentHash: typeof content_hash === 'string' ? content_hash : null, checkMimics: true,
      })
      if (!v.ok) {
        logger.warn({ agent_id, category, code: v.code }, 'gate-shaped approval request refused: it does not verify against the gate\'s own block; nothing filed')
        json(res, { error: `The request does not verify against the sharing gate (${v.code}); nothing was filed`, code: v.code, message: v.message, retry: v.retry, ...(v.recipe ? { recipe: v.recipe } : {}) }, v.status)
        return true
      }
      gate = v
    }
    let superseded: string | null = null
    const filed = getDb().transaction((): Approval | { capped: ReturnType<typeof openCapRefusal> } | { reused: Approval } => {
      superseded = null
      if (capped) {
        const found = permissionChangeOpen(agent_id.trim(), content_hash)
        const reused = found.reused
        // GSHAREDFOLDERGATE1219 (the B1 BLOCKER, Dani 47607 K4, Samu 105586 S6): an open request of the same call is
        // returned only when it is the one this verified filing would make: the same stored payload and the gate's
        // current block in its description, decided on the very render whose recipe a refusal would carry. Otherwise
        // (an older block, a row filed before this check, without its payload) it is closed here, in this synchronous
        // transaction, as the system's close (resolveApproval: no owner decision, no notice, no decision push), and the
        // new request replaces it. Only after a verified filing: a refused one returned above and closed nothing.
        if (reused && gate && !(reused.action_payload === action_payload && reused.action_description.includes(gate.render.block))) {
          // the cap without the row it replaces (one for one, so it does not bind): checked first, so a capped filing
          // never closes the old row
          const after = permissionChangeOpen(agent_id.trim(), content_hash, reused.id)
          if (after.capped) return { capped: after.capped }
          resolveApproval(reused.id, 'timeout', SUPERSEDED_GATE_BLOCK)
          superseded = reused.id
        } else {
          if (reused) return { reused }
          if (found.capped) return { capped: found.capped }
        }
      }
      return createApproval({
        id,
        agent_id: agent_id.trim(),
        category: category.trim(),
        action_description: action_description.trim(),
        action_payload: typeof action_payload === 'string' ? action_payload : null,
        timeout_at,
        content_hash: typeof content_hash === 'string' ? content_hash : null,
        for_agent: forAgent,
      })
    })()
    if ('capped' in filed) {
      json(res, filed.capped, 429)
      return true
    }
    if ('reused' in filed) {
      logger.info({ id: filed.reused.id, agent_id }, 'permission_change request already open for this call; the open one is returned')
      repostIfNeverPosted(permissionChangeGromzoPoster, filed.reused, (reactionDeps.lang ?? approvalTextLang)())
      json(res, filed.reused, 200)
      return true
    }
    if (superseded !== null) {
      // GROMZOWITHDRAW1220: a card of the closed request already on the owner's Gromzo app is not withdrawn yet, so the
      // owner sees two cards until then; the watcher reads the closed one as expired (agent-create-gromzo.ts
      // gromzoDecisionTick): an approval on it is not spent, nothing runs, the main agent is told once
      logger.info({ superseded, id: filed.id, agent_id }, 'permission_change request filed again with the gate\'s current block; the open one is closed as superseded')
    }
    let approval = filed
    if (chatApprovedMessageId != null) {
      // Same resolve path as PATCH, so the row is indistinguishable from a
      // PATCH-approved one for every reader (e.g. the email-approval-gate).
      resolveApproval(id, 'approved', `${CHANNEL_PROVIDER}_text`,
        typeof chatApprovedMessageId === 'number' ? chatApprovedMessageId : null)
      approval = getApproval(id) ?? approval
    }

    // GROMZOPERMCHG1217 (Samu 45420): a permission_change request also goes to the owner's Gromzo app (never blocks the
    // notice: it waits for the outcome, bounded; a row born approved in the chat is not asked again). Narrow on purpose:
    // no other category is posted from here. MCPSENDGRANT3581: email_send too (issue #3581); the post is its own filter
    // (only an envelope that re-hashes to content_hash, from an agent-name requester, goes out).
    // GCALGROMZOKIND1219: calendar_invite too, on permission_change's filter (verifyGateRow).
    // Slice 3: a category without a card or a path of its own goes out as the plain card, on an install that has Gromzo.
    const lang = (reactionDeps.lang ?? approvalTextLang)()
    const plain = chatApprovedMessageId == null && isPlainCardCategory(approval.category) && gromzoInstallDeps.gromzoSource() !== null ? startPlainCard(approval, lang) : null
    if (plain && 'post' in plain) {
      notifyOwner(approval, null, false, lang, plain.post)
    } else if (chatApprovedMessageId == null && (approval.category === PERMISSION_CHANGE_CATEGORY || approval.category === CALENDAR_INVITE_CATEGORY || approval.category === 'email_send')) {
      // GGATEPOSTRETRY1220 (Samu 105620): the post builds on this filing's own check (no second render, so a renderer
      // that is busy a moment later cannot keep the verified request's card off Gromzo)
      notifyOwner(approval, null, false, lang, startGromzoPost(permissionChangeGromzoPoster, approval, lang, gate?.verified))
    } else {
      notifyOwner(approval, chatApprovedMessageId, false, lang)
    }
    notifyMainAgent(approval)
    logger.info({ id, agent_id, category, chatApprovedMessageId, forAgent }, chatApprovedMessageId != null ? 'Approval created as already approved in chat' : 'Approval request created')
    // GROMZOPERMCHG1217: an open request of a category without a Gromzo card says so to its requester, on an install
    // that has Gromzo. Only added fields: the status and the row's own fields stay as they were. A plain card that did
    // not go out names its reason.
    const dataDelete = approval.category === DATA_DELETE_CATEGORY
    const noCard = chatApprovedMessageId == null && (dataDelete || !Object.hasOwn(GROMZO_KINDS, approval.category)) && !(plain && 'post' in plain) && gromzoInstallDeps.gromzoSource() !== null
    json(res, noCard ? { ...approval, gromzo_card: 'not_supported', gromzo_note: dataDelete ? DATA_DELETE_NO_CARD_NOTE : plain && 'note' in plain ? plain.note : NO_GROMZO_CARD_NOTE } : approval, 201)
    return true
  }

  // GET /api/approvals/tvmi-receipt-key -- the public half of the receipt key (card 06497daa 2a). Placed before the
  // /api/approvals/:id matcher below, which would take it for an approval id. Public JWK only, never a `d`.
  if (path === '/api/approvals/tvmi-receipt-key' && method === 'GET') {
    const jwk = tvmiReceiptPublicJwk()
    if (!jwk) json(res, { ok: false, reason: 'receipt_key_unavailable' }, 409)
    else json(res, jwk)
    return true
  }

  // GET /api/approvals -- list with filters
  if (path === '/api/approvals' && method === 'GET') {
    const agent_id = url.searchParams.get('agent') ?? undefined
    const category = url.searchParams.get('category') ?? undefined
    const status = url.searchParams.get('status') ?? undefined
    const limitRaw = url.searchParams.get('limit')
    const limit = limitRaw ? Math.min(parseInt(limitRaw, 10) || 100, 500) : 100

    // A sub-agent's own token (AGENT_TOKENS) lists only the rows it filed or was
    // granted (for_agent); ?agent= naming another agent narrows that set, it never
    // widens it. The shared token, the owner session and the approver are unchanged.
    const caller = ctx.auth?.kind === 'token' ? ctx.auth.tokenAgent : undefined
    const items = listApprovals({ agent_id, category, status, limit, visible_to: caller })
    // GSETTINGFOLLOW1220: the dashboard offers no Approve on a request only the Gromzo app can approve
    json(res, items.map((a) => (GROMZO_ONLY_APPROVAL_CATEGORIES.has(a.category) ? { ...a, gromzo_only: true } : a)))
    return true
  }

  // POST /api/approvals/:id/consume -- f2c5edb0: one-shot consumption on the
  // SEND path. A sender the gate cannot see (a script that mails from another
  // host) calls this right BEFORE the letter goes out and sends only on 200.
  // 409 means do NOT send: the approval is used, unapproved, for another letter,
  // or stale -- and a second attempt on a used approval is the double send this
  // exists to stop.
  // With "category": "<key>" (anything but email_send) the same route consumes
  // an approval of that category once, for the tool about to act on it
  // (handleCategoryConsume above).
  const consumeMatch = path.match(/^\/api\/approvals\/([^/]+)\/consume$/)
  if (consumeMatch && method === 'POST') {
    // A sub-agent's own token (AGENT_TOKENS) reaches this route only for its
    // own request or a row the main agent granted to it with for_agent (the
    // gate's identity binding). The route repeats the check so the rule never
    // rests on the gate table alone; agent_id and for_agent are written once at
    // creation and never updated. Same uniform 403 as the gate: no consume,
    // and nothing said about whether the id exists.
    const caller = ctx.auth?.kind === 'token' ? ctx.auth.tokenAgent : undefined
    if (caller && approvalGranteeOf(getApproval(consumeMatch[1])) !== caller) {
      json(res, identityDenialBody(caller, MAIN_AGENT_ID, approvalNotGrantedReason(caller)), 403)
      return true
    }
    let body: { content_hash?: unknown; consumer?: unknown; message_id?: unknown; category?: unknown }
    try {
      body = JSON.parse((await readBody(req)).toString())
    } catch {
      json(res, { error: 'Invalid JSON' }, 400)
      return true
    }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      json(res, { error: 'body must be a JSON object' }, 400)
      return true
    }
    // A body naming any category other than email_send is the generic one-shot
    // path. No category (or email_send, or null) is the letter path below,
    // exactly as before.
    if (body.category !== undefined && body.category !== null && body.category !== 'email_send') {
      handleCategoryConsume(ctx, consumeMatch[1], body as Record<string, unknown>)
      return true
    }
    const { content_hash, consumer, message_id } = body
    if (typeof content_hash !== 'string' || !/^[0-9a-f]{64}$/.test(content_hash)) {
      json(res, { error: 'content_hash must be the 64-char lowercase sha256 hex anchor of the letter being sent' }, 400)
      return true
    }
    if (!isConsumerName(consumer)) {
      json(res, { error: 'consumer is required: 1-120 printable characters naming the sending tool' }, 400)
      return true
    }
    if (message_id !== undefined && message_id !== null && !isMessageId(message_id)) {
      json(res, { error: 'message_id, if given, must be one RFC 5322 id like <local@domain> (max 250 chars)' }, 400)
      return true
    }
    const result = consumeApproval({
      id: consumeMatch[1],
      contentHash: content_hash,
      consumer: consumer.trim(),
      messageId: typeof message_id === 'string' ? message_id : null,
      windowSeconds: approvalWindowSeconds(),
    })
    if (result.ok) {
      logger.info({ id: consumeMatch[1], consumer: consumer.trim(), ref: message_id ?? null }, 'Approval consumed by the send path')
      json(res, { ok: true, approval: result.approval })
      return true
    }
    if (result.reason === 'not_found') {
      json(res, { ok: false, reason: 'not_found' }, 404)
      return true
    }
    const a = result.approval
    logger.warn({ id: consumeMatch[1], consumer: consumer.trim(), reason: result.reason }, 'Approval consume refused')
    json(res, {
      ok: false,
      reason: result.reason,
      approval: a ? { id: a.id, status: a.status, consumed_at: a.consumed_at, consumed_by: a.consumed_by, consumed_ref: a.consumed_ref } : null,
    }, 409)
    return true
  }

  // POST /api/approvals/:id/telegram -- 345f34e2: the owner's approve/reject
  // button, sent by the channel plugin (see handleTelegramDecision). Every
  // refusal has the {ok:false, reason} shape, an unreadable body included.
  const telegramMatch = path.match(/^\/api\/approvals\/([^/]+)\/telegram$/)
  if (telegramMatch && method === 'POST') {
    let body: unknown
    try {
      body = JSON.parse((await readBody(req)).toString())
    } catch {
      logger.warn({ id: APPROVAL_ID_RE.test(telegramMatch[1]) ? telegramMatch[1] : null, reason: 'bad_request', field: 'body' }, 'Approval Telegram decision refused')
      json(res, { ok: false, reason: 'bad_request' }, 400)
      return true
    }
    if (handleGenericTelegramDecision(res, telegramMatch[1], body)) return true
    handleTelegramDecision(res, telegramMatch[1], body)
    return true
  }

  // GET /api/approvals/:id -- status poll
  const idMatch = path.match(/^\/api\/approvals\/([^/]+)$/)
  if (idMatch && method === 'GET') {
    const approval = getApproval(idMatch[1])
    // A sub-agent's own token reads only a row it filed or was granted; a foreign
    // and an unknown id get the same 403 as consume, so nothing says the row exists.
    const caller = ctx.auth?.kind === 'token' ? ctx.auth.tokenAgent : undefined
    if (caller && approval?.agent_id !== caller && approval?.for_agent !== caller) {
      json(res, identityDenialBody(caller, MAIN_AGENT_ID, approvalNotGrantedReason(caller)), 403)
      return true
    }
    // DELEGAPPROVER1123: an approver reads only a request it may decide; anything else is not found for it.
    if (ctx.auth?.kind === 'approver' && !mayApprove(ctx.auth, approval, req)) {
      json(res, { error: 'Not found' }, 404)
      return true
    }
    if (!approval) {
      json(res, { error: 'Not found' }, 404)
      return true
    }
    json(res, approval)
    return true
  }

  // PATCH /api/approvals/:id -- resolve (approve/reject/timeout)
  if (idMatch && method === 'PATCH') {
    let body: { status?: unknown; resolved_by?: unknown; telegram_message_id?: unknown; content_hash?: unknown }
    try {
      body = JSON.parse((await readBody(req)).toString())
    } catch {
      json(res, { error: 'Invalid JSON' }, 400)
      return true
    }

    // 345f34e2: the reserved owner:telegram: attribution is valid only on
    // POST /api/approvals/:id/telegram (see handleTelegramDecision). Here it
    // is refused, in any case and with any whitespace, before anything is
    // read or written: a press sent here (by an older plugin, or by anyone
    // else) is never a decision.
    if (claimsTelegramOwner(body?.resolved_by)) {
      logger.warn({ id: APPROVAL_ID_RE.test(idMatch[1]) ? idMatch[1] : null, reason: 'reserved_attribution' }, 'Approval PATCH refused: owner:telegram: is valid only on the Telegram decision endpoint')
      json(res, { error: 'resolved_by may not use the reserved owner:telegram: prefix' }, 400)
      return true
    }

    const { status, resolved_by, telegram_message_id } = body
    if (status !== 'approved' && status !== 'rejected' && status !== 'timeout') {
      json(res, { error: 'status must be approved, rejected, or timeout' }, 400)
      return true
    }
    if (typeof resolved_by !== 'string' || !resolved_by.trim()) {
      json(res, { error: 'resolved_by is required' }, 400)
      return true
    }
    // 345f34e2: see ATTRIBUTION_TEXT_RE -- no look-alike of the reserved
    // owner:telegram: attribution can be stored through this branch.
    if (!isAttributionText(resolved_by.trim())) {
      json(res, { error: 'resolved_by may only contain printable ASCII and Hungarian letters' }, 400)
      return true
    }
    const msgId = typeof telegram_message_id === 'number' ? telegram_message_id : null
    // GSETTINGGROMZO1220 (D1): a Gromzo-only request is approved in the Gromzo app only, never here (the decision core
    // and resolveApproval refuse it too; this is the clear answer). Rejecting it here stays possible.
    if (status === 'approved' && GROMZO_ONLY_APPROVAL_CATEGORIES.has(getApproval(idMatch[1])?.category ?? '')) {
      json(res, { error: 'gromzo_only', message: 'This request can only be approved in the Gromzo app.' }, 409)
      return true
    }

    // F1 (S2a): a prod_merge request is decided only by the owner's Telegram button (any approver, session or
    // token included); the PATCH may still time it out, which only closes it.
    if (status !== 'timeout' && getApproval(idMatch[1])?.category === ARTICLE_PUBLISH_CATEGORY) {
      logger.warn({ id: APPROVAL_ID_RE.test(idMatch[1]) ? idMatch[1] : null, status, reason: 'article_publish_owner_button_only' }, 'Approval PATCH refused: an article_publish is decided only by the owner button')
      json(res, { error: 'article_publish_owner_button_only' }, 403)
      return true
    }
    if (status !== 'timeout' && getApproval(idMatch[1])?.category === PROD_MERGE_CATEGORY) {
      logger.warn({ id: APPROVAL_ID_RE.test(idMatch[1]) ? idMatch[1] : null, status, reason: 'prod_merge_owner_button_only' }, 'Approval PATCH refused: a prod_merge is decided only by the owner button')
      json(res, { error: 'prod_merge_owner_button_only' }, 403)
      return true
    }

    // Card 9f6ad95a: a relayed_go is decided only by the owner's Telegram button, like a prod_merge.
    if (status !== 'timeout' && getApproval(idMatch[1])?.category === RELAYED_GO_CATEGORY) {
      logger.warn({ id: APPROVAL_ID_RE.test(idMatch[1]) ? idMatch[1] : null, status, reason: 'relayed_go_owner_button_only' }, 'Approval PATCH refused: a relayed_go is decided only by the owner button')
      json(res, { error: 'relayed_go_owner_button_only' }, 403)
      return true
    }

    // DELEGAPPROVER1123: a delegated approver decides (approve or reject) through the decision core only, within a
    // live, non-owner-only scope (mayApprove), never as the owner: the evidence names the mode 'approver' and the login,
    // and the same transaction writes an approval_events 'decided' row (who, which scope, which content hash).
    if (ctx.auth?.kind === 'approver') {
      const approverName = ctx.auth.user ?? ''
      const target = getApproval(idMatch[1])
      if (status === 'timeout') {
        json(res, { error: 'An approver approves or rejects; it does not time a request out' }, 400)
        return true
      }
      if (!mayApprove(ctx.auth, target, req)) {
        logger.warn({ id: idMatch[1], approver: approverName, category: target?.category, agent: target?.agent_id }, 'approval decision refused: outside the approver scope')
        json(res, { error: 'This request is outside your approver scope', code: 'approver_scope' }, 403)
        return true
      }
      const scope = approverScopeFor(ctx.auth, target)
      if (!target || !scope) {
        json(res, { error: 'This request is outside your approver scope', code: 'approver_scope' }, 403)
        return true
      }
      // A request bound to content is decided on the hash the approver was shown, never without it.
      const shown = body.content_hash
      if (target.content_hash && (typeof shown !== 'string' || !/^[0-9a-f]{64}$/.test(shown))) {
        json(res, { error: 'content_hash (the hash you were shown) is required to decide this request' }, 400)
        return true
      }
      const d = decideApproval({
        approvalId: target.id,
        status,
        evidence: { channel: 'dashboard', mode: 'approver', trail: [approverName] },
        expectedContentHash: target.content_hash ? (shown as string) : undefined,
        decidedEvent: { actor: approverName, reason: `${status} scope=${scope.category}:${scope.agent}`, ref: target.content_hash ? (shown as string) : null },
      })
      if (d.outcome !== 'decided') { json(res, { error: `Not decided: ${d.outcome}` }, 409); return true }
      logger.info({ id: target.id, status, approver: approverName, scope: `${scope.category}:${scope.agent}` }, 'approval decided by a delegated approver')
      json(res, d.approval)
      return true
    }

    // Approving takes the owner (see OWNER_ONLY); rejecting or timing out does not, since
    // an agent that cancels a request gains nothing by it.
    if (status === 'approved' && !mayActAsOwner(ctx.auth, req)) {
      logger.warn({ id: idMatch[1], resolved_by, auth: ctx.auth?.kind, agent: ctx.auth?.agent }, 'approval approve refused: no owner session')
      refuseOwner(res, OWNER_ONLY.error)
      return true
    }

    // Self-approval guard: the requesting agent cannot approve its own request.
    // This is a best-effort check on the self-declared resolved_by value (all fleet
    // agents share the same bearer token, so server-side identity is not enforceable).
    // It catches naive/accidental self-approvals; the real control lives on the
    // main-agent side (approval-request-handling skill).
    const target = getApproval(idMatch[1])
    // AGENTCREATEPR2-1119 (Samu 81167): an agent_create request is approved here only by the owner's session (the owner
    // gate above), and only through the decision core with the hash the dashboard showed the owner: never by a plain
    // status write. Rejecting it stays a status write.
    // SCHEDPROPOSAL1126: a schedule_change proposal the same way. VOICEACTION1204: a voice_action proposal too.
    if ((target?.category === AGENT_CREATE_CATEGORY || target?.category === SCHEDULE_CHANGE_CATEGORY || target?.category === VOICE_ACTION_CATEGORY) && status === 'approved') {
      const shown = body.content_hash
      if (typeof shown !== 'string' || !/^[0-9a-f]{64}$/.test(shown)) {
        json(res, { error: `content_hash (the hash the owner was shown) is required to approve this ${target.category} request` }, 400)
        return true
      }
      const d = decideApproval({ approvalId: target.id, status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: shown })
      if (d.outcome !== 'decided') { json(res, { error: `Not approved: ${d.outcome}` }, 409); return true }
      logger.info({ id: target.id }, `${target.category} approved by the owner on the dashboard`)
      // The consumer ran inside decideApproval: an approved change that was not applied is no success (Marveen 19025).
      if (target.category === SCHEDULE_CHANGE_CATEGORY) {
        const outcome = scheduleChangeOutcome(target.id)
        if (outcome !== 'applied') {
          json(res, { error: `Approved, but the change was NOT applied: ${outcome ?? 'no outcome'}`, outcome, approval: d.approval }, outcome?.startsWith('refused:') ? 409 : 500)
          return true
        }
      }
      // VOICEACTION1204 (Geri's review of #3322): likewise an approved text the main agent was not told about. The
      // approval is spent once and nothing delivers it again, so a 200 here would be a false success.
      if (target.category === VOICE_ACTION_CATEGORY) {
        const outcome = voiceActionOutcome(target.id)
        if (outcome !== 'delivered') {
          json(res, { error: `Approved, but the main agent was NOT told: ${outcome ?? 'no outcome'}`, outcome, approval: d.approval }, outcome?.startsWith('refused:') ? 409 : 500)
          return true
        }
      }
      json(res, d.approval)
      return true
    }
    if (target && resolved_by.trim() === target.agent_id) {
      json(res, { error: 'The requesting agent cannot approve its own request' }, 403)
      return true
    }
    // Card a6eafcad: a payment is approved on the dashboard only with the hash the owner was shown
    // (the dialog shows the full action_payload), through the decision core, never by a plain status
    // write. Rejecting it stays a status write.
    if (target?.category === 'payment' && status === 'approved') {
      const shown = body.content_hash
      if (typeof shown !== 'string' || !/^[0-9a-f]{64}$/.test(shown)) {
        json(res, { error: 'content_hash (the hash the owner was shown) is required to approve a payment request', field: 'content_hash' }, 400)
        return true
      }
      const d = decideApproval({ approvalId: target.id, status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: shown })
      if (d.outcome !== 'decided') { json(res, { error: `Not approved: ${d.outcome}` }, 409); return true }
      logger.info({ id: target.id }, 'payment approved by the owner on the dashboard')
      json(res, d.approval)
      return true
    }

    // Card 06497daa: a tvmi_candidate_build is approved only here, by the owner's session, with the hash the dashboard
    // showed, and the same transaction records the owner's 'decided' event: the consume accepts no other approval.
    if (target?.category === TVMI_CANDIDATE_CATEGORY && status === 'approved') {
      const shown = body.content_hash
      if (typeof shown !== 'string' || !/^[0-9a-f]{64}$/.test(shown)) {
        json(res, { error: 'content_hash (the hash the owner was shown) is required to approve a tvmi_candidate_build request', field: 'content_hash' }, 400)
        return true
      }
      const d = decideApproval({
        approvalId: target.id, status: 'approved', evidence: { channel: 'dashboard', mode: 'owner' }, expectedContentHash: shown,
        decidedEvent: { actor: TVMI_OWNER_DECIDED_ACTOR, reason: `approved ${TVMI_OWNER_RESOLVED_BY}`, ref: shown },
      })
      if (d.outcome !== 'decided') { json(res, { error: `Not approved: ${d.outcome}` }, 409); return true }
      logger.info({ id: target.id }, 'tvmi_candidate_build approved by the owner on the dashboard')
      json(res, d.approval)
      return true
    }

    const updated = resolveApproval(idMatch[1], status, resolved_by.trim(), msgId)
    if (!updated) {
      // Either not found or already resolved
      const existing = getApproval(idMatch[1])
      if (!existing) {
        json(res, { error: 'Not found' }, 404)
      } else {
        json(res, { error: `Already resolved as ${existing.status}` }, 409)
      }
      return true
    }

    const approval = getApproval(idMatch[1])
    pushApprovalDecision(approval)
    // VOICEACTION1204: a rejection here is a plain status write (no decision core), so the main agent's short notice
    // is sent from here; it is sent once (the spec row's outcome).
    if (approval?.category === VOICE_ACTION_CATEGORY && approval.status === 'rejected') {
      try { consumeVoiceAction(approval) } catch (err) { logger.error({ id: approval.id, err: err instanceof Error ? err.message : String(err) }, 'voice_action rejection notice failed') }
    }
    logger.info({ id: idMatch[1], status, resolved_by }, 'Approval resolved')
    json(res, approval)
    return true
  }

  return false
}
