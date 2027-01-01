import { readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { logger } from './logger.js'
import { isForwardRecipient, isGraphMessageId } from './graph-forward-validate.js'

// Microsoft Graph mail for a single M365 mailbox (mailbox@example.com), via the
// app-only client-credentials flow. The app registration holds NO tenant-wide
// Mail.* Graph permission; access is scoped to one mailbox by an Exchange
// Online RBAC ManagementScope, so this module can only ever touch that box.
// See the m365-graph-mailbox-scoping skill for the full provisioning story.
//
// No @azure/msal-node dependency: the client-credentials flow is a single
// form-POST to the token endpoint, and Graph calls are plain fetch with a
// Bearer header. Adding an SDK for that would be more moving parts, not fewer.

const __dirname = dirname(fileURLToPath(import.meta.url))
const PROJECT_ROOT = join(__dirname, '..')

// Gitignored KEY=value credentials file at the repo root. Path is overridable
// so an operator can relocate it (e.g. outside the repo) without code changes.
const CREDS_PATH = process.env.MARVEEN_MAIL_CREDS || join(PROJECT_ROOT, 'marveen-mail-ugyfelkod')

const GRAPH_BASE = 'https://graph.microsoft.com/v1.0'
const REQUEST_TIMEOUT_MS = 20_000
/**
 * Timeout of the /sendMail POST when the message carries attachments: the body
 * is up to ~4 MB of base64 and Graph needs longer than 20 s to answer. Every
 * other request, the token request inside a send included, keeps
 * REQUEST_TIMEOUT_MS. Sized with the 120 s default Bash timeout in mind:
 * this + the token request (20 s) + margin stays below it.
 */
export const SEND_WITH_ATTACHMENTS_TIMEOUT_MS = 75_000

export interface MailCredentials {
  tenantId: string
  clientId: string
  clientSecret: string
  mailbox: string
}

export interface GraphMessage {
  id: string
  subject?: string
  from?: { emailAddress?: { name?: string; address?: string } }
  toRecipients?: Array<{ emailAddress?: { name?: string; address?: string } }>
  receivedDateTime?: string
  bodyPreview?: string
  isRead?: boolean
  webLink?: string
}

export interface SendMailOptions {
  to: string | string[]
  subject: string
  body: string
  cc?: string | string[]
  /** 'Text' (default) or 'HTML' for the Graph message body contentType. */
  contentType?: 'Text' | 'HTML'
  /** Persist the sent message to the mailbox Sent Items. Default true. */
  saveToSentItems?: boolean
  /**
   * File attachments. `contentBytes` is base64, as Graph expects it.
   * The combined base64 size is capped at MAX_TOTAL_ATTACHMENT_BASE64_BYTES
   * and rejected here, before the request is built -- Graph's own limit on a
   * simple /sendMail would otherwise surface as an opaque request failure.
   */
  attachments?: { name: string; contentBytes: string; contentType?: string }[]
}

/**
 * Ceiling for the combined base64 payload of all attachments on one message.
 * Graph caps a simple /sendMail request at a few MB total; this sits under it
 * so the failure is ours, named and local, rather than a Graph-side reject.
 */
export const MAX_TOTAL_ATTACHMENT_BASE64_BYTES = 3 * 1024 * 1024

export interface ListMessagesOptions {
  /** Max messages returned in total. Default 10 (MAX_LIST_TOTAL with `since`), clamped to [1, MAX_LIST_TOTAL]. */
  top?: number
  /** Only messages received at or after this UTC ISO instant (see parseSince). */
  since?: string
  /** Well-known folder id, e.g. 'inbox' (default) or 'sentitems'. */
  folder?: string
  /** Only unread messages (Graph $filter isRead eq false). */
  unreadOnly?: boolean
}

// Credentials cache with mtime invalidation -- same reasoning as google-api.ts:
// the file is edited out-of-process (operator rotates the secret), and a stale
// in-memory copy would keep authenticating with a revoked secret until a
// restart. Re-read whenever the file's mtime advances.
let cachedCreds: { value: MailCredentials; mtimeMs: number } | null = null

// Parse the gitignored KEY=value credentials file. Exported so the pure
// parsing logic is unit-testable without touching the filesystem.
export function parseCredentials(content: string): MailCredentials {
  const map: Record<string, string> = {}
  for (const line of content.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const eqIdx = trimmed.indexOf('=')
    if (eqIdx === -1) continue
    const key = trimmed.slice(0, eqIdx).trim()
    let value = trimmed.slice(eqIdx + 1).trim()
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1)
    }
    map[key] = value
  }
  const creds: MailCredentials = {
    tenantId: map.TENANT_ID ?? '',
    clientId: map.CLIENT_ID ?? '',
    clientSecret: map.CLIENT_SECRET ?? '',
    mailbox: map.MAILBOX ?? '',
  }
  const missing = (Object.keys(creds) as Array<keyof MailCredentials>).filter((k) => !creds[k])
  if (missing.length > 0) {
    throw new Error(
      `graph-mail: incomplete credentials, missing ${missing.join(', ')} ` +
        `(expected TENANT_ID / CLIENT_ID / CLIENT_SECRET / MAILBOX in ${CREDS_PATH})`,
    )
  }
  return creds
}

function loadCredentials(): MailCredentials {
  let currentMtime = 0
  try {
    currentMtime = statSync(CREDS_PATH).mtimeMs
  } catch {
    throw new Error(
      `graph-mail: credentials file not found at ${CREDS_PATH}. ` +
        `Set MARVEEN_MAIL_CREDS or create the file with TENANT_ID / CLIENT_ID / CLIENT_SECRET / MAILBOX.`,
    )
  }
  if (!cachedCreds || cachedCreds.mtimeMs !== currentMtime) {
    cachedCreds = { value: parseCredentials(readFileSync(CREDS_PATH, 'utf-8')), mtimeMs: currentMtime }
  }
  return cachedCreds.value
}

// Access-token cache. The client-credentials token lasts ~1h; we refresh once
// it is within 60s of expiry so an in-flight request never races the cutover.
let cachedToken: { value: string; expiresAt: number; clientId: string } | null = null

async function withTimeout<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  ms: number = REQUEST_TIMEOUT_MS,
): Promise<T> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), ms)
  try {
    return await fn(controller.signal)
  } finally {
    clearTimeout(timer)
  }
}

async function getToken(): Promise<string> {
  const creds = loadCredentials()
  // Bind the cache to the clientId so a rotated app registration doesn't reuse
  // a token minted for the old client.
  if (cachedToken && cachedToken.clientId === creds.clientId && cachedToken.expiresAt > Date.now() + 60_000) {
    return cachedToken.value
  }
  const url = `https://login.microsoftonline.com/${creds.tenantId}/oauth2/v2.0/token`
  const body = new URLSearchParams({
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
    scope: 'https://graph.microsoft.com/.default',
    grant_type: 'client_credentials',
  })
  const res = await withTimeout((signal) =>
    fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal,
    }),
  )
  const text = await res.text()
  if (!res.ok) {
    // Do not log the response body verbatim -- AADSTS errors sometimes echo
    // request parameters. Log status + the short error code only.
    let code = 'unknown'
    try {
      code = JSON.parse(text).error ?? 'unknown'
    } catch {
      /* non-JSON body */
    }
    throw new Error(`graph-mail: token request failed (${res.status} ${code})`)
  }
  const json = JSON.parse(text) as { access_token: string; expires_in: number }
  cachedToken = {
    value: json.access_token,
    expiresAt: Date.now() + json.expires_in * 1000,
    clientId: creds.clientId,
  }
  return json.access_token
}

/**
 * Mint (or reuse) the access token without calling Graph. The send and forward
 * CLI paths call this BEFORE the send authorizer: a credential or token failure
 * must surface while the approval is still unspent. The later POST reuses the
 * cached token (no second token request).
 */
export async function ensureToken(): Promise<void> {
  await getToken()
}

async function graphFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = await getToken()
  return withTimeout((signal) =>
    fetch(`${GRAPH_BASE}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
      signal,
    }),
  )
}

function mailboxPath(): string {
  return `/users/${encodeURIComponent(loadCredentials().mailbox)}`
}

function toRecipientList(addrs: string | string[]): Array<{ emailAddress: { address: string } }> {
  return (Array.isArray(addrs) ? addrs : [addrs])
    .map((a) => a.trim())
    .filter(Boolean)
    .map((address) => ({ emailAddress: { address } }))
}

/** Hard cap on the total number of messages one `list` call returns. */
export const MAX_LIST_TOTAL = 500
/** Largest Graph $top per page. */
const LIST_PAGE_SIZE = 50

const SINCE_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/
const SINCE_TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:\d{2})$/

/** Offset of the zone `tz` from UTC, in minutes, at the given instant. */
function zoneOffsetMinutes(at: Date, tz: string): number {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    hourCycle: 'h23',
    year: 'numeric',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
    second: 'numeric',
  }).formatToParts(at)
  const n = (t: string): number => Number(parts.find((p) => p.type === t)?.value)
  const asUtc = Date.UTC(n('year'), n('month') - 1, n('day'), n('hour'), n('minute'), n('second'))
  return Math.round((asUtc - Math.floor(at.getTime() / 1000) * 1000) / 60000)
}

/**
 * The read-only command an operator runs to see whether a send whose outcome is
 * unknown actually left: Sent Items since two minutes before the POST started.
 * Only the folder and a time, never a subject or an address. The time is
 * whole-second UTC (`...Z`), the shape parseSince accepts.
 */
export function sentItemsCheckCommand(sendStartedAt: Date): string {
  const since = new Date(sendStartedAt.getTime() - 2 * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z')
  return `npx tsx scripts/graph-mail.ts list --folder sentitems --since ${since}`
}

/**
 * Parse the `--since` value into a UTC ISO string. Accepts ONLY `YYYY-MM-DD`
 * or `YYYY-MM-DDTHH:MM[:SS]` followed by `Z`, `+HH:MM` or `-HH:MM`; anything
 * else (and impossible dates such as 2026-02-30, checked by round-trip) throws.
 * A bare date means 00:00 of that day in `tz` (DST-aware, computed via Intl,
 * independent of the process time zone). The caller passes the install zone
 * (APP_TZ): this module does not import config.ts, so a send or a forward never
 * depends on it.
 */
export function parseSince(raw: string, tz: string): string {
  const bad = (): Error => new Error(`graph-mail: invalid --since (want YYYY-MM-DD or ISO time with Z/+HH:MM): ${JSON.stringify(String(raw).slice(0, 60))}`)
  const d = SINCE_DATE_RE.exec(raw)
  if (d) {
    const [y, mo, da] = [Number(d[1]), Number(d[2]), Number(d[3])]
    const probe = new Date(Date.UTC(y, mo - 1, da))
    if (probe.getUTCFullYear() !== y || probe.getUTCMonth() !== mo - 1 || probe.getUTCDate() !== da) throw bad()
    // Offset at local midnight: guess with the offset at UTC midnight, then re-measure once.
    const guess = new Date(probe.getTime() - zoneOffsetMinutes(probe, tz) * 60000)
    const off = zoneOffsetMinutes(guess, tz)
    return new Date(probe.getTime() - off * 60000).toISOString()
  }
  const t = SINCE_TIME_RE.exec(raw)
  if (!t) throw bad()
  const [y, mo, da, h, mi] = [Number(t[1]), Number(t[2]), Number(t[3]), Number(t[4]), Number(t[5])]
  const s = t[6] === undefined ? 0 : Number(t[6])
  const probe = new Date(Date.UTC(y, mo - 1, da, h, mi, s))
  if (
    probe.getUTCFullYear() !== y || probe.getUTCMonth() !== mo - 1 || probe.getUTCDate() !== da ||
    probe.getUTCHours() !== h || probe.getUTCMinutes() !== mi || probe.getUTCSeconds() !== s
  ) throw bad()
  let offMin = 0
  if (t[7] !== 'Z') {
    const oh = Number(t[7].slice(1, 3))
    const om = Number(t[7].slice(4, 6))
    if (oh > 23 || om > 59) throw bad()
    offMin = (t[7][0] === '-' ? -1 : 1) * (oh * 60 + om)
  }
  return new Date(probe.getTime() - offMin * 60000).toISOString()
}

/** The query string of one list page. The $orderby property leads the $filter, as Graph requires. */
export function buildListQuery(opts: { pageSize: number; unreadOnly?: boolean; sinceIso?: string }): string {
  const params = new URLSearchParams({
    $top: String(opts.pageSize),
    $orderby: 'receivedDateTime desc',
    $select: 'id,subject,from,toRecipients,receivedDateTime,bodyPreview,isRead,webLink',
  })
  const filters: string[] = []
  if (opts.sinceIso) filters.push(`receivedDateTime ge ${opts.sinceIso}`)
  if (opts.unreadOnly) filters.push('isRead eq false')
  if (filters.length) params.set('$filter', filters.join(' and '))
  return params.toString()
}

interface ListPage {
  value?: GraphMessage[]
  '@odata.nextLink'?: string
}

/**
 * Follow `@odata.nextLink` until `max` messages are collected or the pages run
 * out. A nextLink is followed ONLY when, once parsed, it is https on the Graph
 * origin (no port, no userinfo) under `/v1.0/` and its normalised href starts
 * with `${GRAPH_BASE}/`; the bearer token must never go to another host or path.
 * The next fetch gets the normalised href. The walk always ends: at most
 * ceil(max / LIST_PAGE_SIZE) + 2 fetches, an empty page with a nextLink and a
 * repeated nextLink both throw.
 */
export async function collectPages(
  fetchPage: (url: string | null) => Promise<ListPage>,
  max: number,
): Promise<GraphMessage[]> {
  const out: GraphMessage[] = []
  const maxFetches = Math.ceil(max / LIST_PAGE_SIZE) + 2
  const followed = new Set<string>()
  const graphOrigin = new URL(GRAPH_BASE).origin
  let url: string | null = null
  for (let fetches = 0; ; fetches++) {
    const page: ListPage = await fetchPage(url)
    const before = out.length
    out.push(...(page.value ?? []))
    if (out.length >= max) return out.slice(0, max)
    const next = page['@odata.nextLink']
    if (!next) return out
    let u: URL
    try {
      u = new URL(next)
    } catch {
      throw new Error('graph-mail: refusing nextLink outside the Graph base URL')
    }
    if (
      u.protocol !== 'https:' ||
      u.origin !== graphOrigin ||
      u.username !== '' ||
      u.password !== '' ||
      u.port !== '' ||
      !u.pathname.startsWith('/v1.0/') ||
      !u.href.startsWith(`${GRAPH_BASE}/`)
    ) {
      throw new Error('graph-mail: refusing nextLink outside the Graph base URL')
    }
    if (out.length === before) throw new Error('graph-mail: empty page with a nextLink')
    if (followed.has(u.href)) throw new Error('graph-mail: repeated nextLink')
    if (fetches + 1 >= maxFetches) throw new Error('graph-mail: nextLink page cap exceeded')
    followed.add(u.href)
    url = u.href
  }
}

/**
 * The total a list call returns: `top` (default 10, or MAX_LIST_TOTAL with
 * `since`), clamped to [1, MAX_LIST_TOTAL].
 */
export function listTotal(top: number | undefined, since: string | undefined): number {
  // A non-numeric --top (NaN) falls back to the default: NaN would disable every bound below.
  const want = top !== undefined && Number.isFinite(top) ? top : since ? MAX_LIST_TOTAL : 10
  return Math.min(Math.max(Math.floor(want), 1), MAX_LIST_TOTAL)
}

/** List messages from the scoped mailbox, at most listTotal(top, since) of them. */
export async function listMessages(options: ListMessagesOptions = {}): Promise<GraphMessage[]> {
  const top = listTotal(options.top, options.since)
  const folder = options.folder ?? 'inbox'
  const first = `${mailboxPath()}/mailFolders/${encodeURIComponent(folder)}/messages`
  let fetched = 0
  return collectPages(async (url) => {
    const pageSize = Math.min(top - fetched, LIST_PAGE_SIZE)
    const path = url === null
      ? `${first}?${buildListQuery({ pageSize, unreadOnly: options.unreadOnly, sinceIso: options.since })}`
      : url.slice(GRAPH_BASE.length)
    const res = await graphFetch(path)
    if (!res.ok) {
      throw new Error(`graph-mail: listMessages failed (${res.status} ${await res.text()})`)
    }
    const json = (await res.json()) as ListPage
    fetched += json.value?.length ?? 0
    return json
  }, top)
}

/**
 * The combined base64 size check, a pure local precondition. The CLI runs it
 * BEFORE the send authorization (card efa58ad2, S1), so an oversized attachment
 * is refused without spending an approval; sendMail keeps it as its own guard.
 */
export function assertAttachmentsWithinLimit(attachments: ReadonlyArray<{ contentBytes: string }>): void {
  const total = attachments.reduce((n, a) => n + a.contentBytes.length, 0)
  if (total > MAX_TOTAL_ATTACHMENT_BASE64_BYTES) {
    throw new Error(
      `graph-mail: attachments too large (${total} base64 bytes across ` +
        `${attachments.length} file(s); limit ${MAX_TOTAL_ATTACHMENT_BASE64_BYTES}). ` +
        'Send fewer or smaller files, or share a link instead.',
    )
  }
}

/** Send mail from the scoped mailbox via Graph /sendMail. */
export async function sendMail(options: SendMailOptions): Promise<void> {
  const message: Record<string, unknown> = {
    subject: options.subject,
    body: { contentType: options.contentType ?? 'Text', content: options.body },
    toRecipients: toRecipientList(options.to),
  }
  if (options.cc) message.ccRecipients = toRecipientList(options.cc)
  if (options.attachments?.length) {
    assertAttachmentsWithinLimit(options.attachments)
    message.attachments = options.attachments.map((a) => ({
      '@odata.type': '#microsoft.graph.fileAttachment',
      name: a.name,
      contentType: a.contentType ?? 'application/octet-stream',
      contentBytes: a.contentBytes,
    }))
  }
  // Token first (its own 20 s timeout, plain error: nothing was sent yet), then
  // the POST alone under the send timeout. No retry: a POST that got no answer
  // may still have reached Graph, so it ends in SendOutcomeUnknownError.
  const token = await getToken()
  const url = `${GRAPH_BASE}${mailboxPath()}/sendMail`
  const body = JSON.stringify({ message, saveToSentItems: options.saveToSentItems ?? true })
  const timeoutMs = options.attachments?.length ? SEND_WITH_ATTACHMENTS_TIMEOUT_MS : REQUEST_TIMEOUT_MS
  let res: Response
  try {
    res = await withTimeout(
      (signal) =>
        fetch(url, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body,
          signal,
        }),
      timeoutMs,
    )
  } catch (err) {
    throw new SendOutcomeUnknownError(err)
  }
  if (!res.ok) throw new GraphRequestError('sendMail', res.status, await graphErrorCode(res))
  logger.info({ to: options.to, subject: options.subject }, 'graph-mail: sent')
}

/**
 * Connectivity + scope smoke check: confirms the token mints and the scoped
 * mailbox is reachable. Returns the mailbox address on success, throws on any
 * auth/permission failure. Does not prove the RBAC *restriction* (that another
 * mailbox is denied) -- that is verified once, out of band, at provisioning.
 */
export async function verifyAccess(): Promise<{ mailbox: string; messageCount: number }> {
  const creds = loadCredentials()
  const res = await graphFetch(`${mailboxPath()}/messages?$top=1&$select=id`)
  if (!res.ok) {
    throw new Error(`graph-mail: verifyAccess failed for ${creds.mailbox} (${res.status} ${await res.text()})`)
  }
  const json = (await res.json()) as { value?: unknown[] }
  return { mailbox: creds.mailbox, messageCount: json.value?.length ?? 0 }
}

// --- forward (card graph-forward, Brainy 2958) -------------------------------

/** A Graph call answered with a non-2xx status. Carries the status and Graph's short error code, never the body. */
export class GraphRequestError extends Error {
  constructor(
    readonly operation: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(`graph-mail: ${operation} failed (${status} ${code})`)
    this.name = 'GraphRequestError'
  }
}

/**
 * The forward POST got no response (network error, timeout, abort). The
 * request may or may not have reached Graph, so the letter may or may not be
 * on its way. The caller must NOT retry: the operator checks Sent Items.
 */
export class ForwardOutcomeUnknownError extends Error {
  constructor(cause: unknown) {
    const name = cause instanceof Error ? cause.name : typeof cause
    const code = (cause as { cause?: { code?: unknown } } | null)?.cause?.code
    super(`graph-mail: forward request got no response (${name}${typeof code === 'string' ? ` ${code}` : ''})`)
    this.name = 'ForwardOutcomeUnknownError'
  }
}

/**
 * The sendMail POST got no response (network error, timeout, abort). The
 * request may or may not have reached Graph, so the letter may or may not be
 * on its way. The caller must NOT retry: the operator checks Sent Items.
 */
export class SendOutcomeUnknownError extends Error {
  constructor(cause: unknown) {
    const name = cause instanceof Error ? cause.name : typeof cause
    const code = (cause as { cause?: { code?: unknown } } | null)?.cause?.code
    super(`graph-mail: sendMail request got no response (${name}${typeof code === 'string' ? ` ${code}` : ''})`)
    this.name = 'SendOutcomeUnknownError'
  }
}

/**
 * Graph's short error code from a non-2xx response (`{"error":{"code":...}}`).
 * Only a plain identifier is passed on: the body itself can carry request
 * details, and an error line ends up in terminals, logs and agent transcripts.
 */
async function graphErrorCode(res: Response): Promise<string> {
  const text = await readErrorBody(res)
  if (text === null) return 'unknown'
  try {
    const code = (JSON.parse(text) as { error?: { code?: unknown } })?.error?.code
    return typeof code === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(code) ? code : 'unknown'
  } catch {
    return 'unknown'
  }
}

/**
 * Time and size limit on reading an error answer's body (card 4f77e698, follow-up B1 of 4b18e4b4).
 * withTimeout's timer stops once the headers are in, so a 5xx whose body stalls used to hang the CLI
 * after the approval was already spent, with nothing printed. Sized with the 120 s Bash budget in mind:
 * SEND_WITH_ATTACHMENTS_TIMEOUT_MS + this + the token request (20 s) + margin stays below it.
 */
export const ERROR_BODY_TIMEOUT_MS = 5_000
const ERROR_BODY_MAX_BYTES = 64 * 1024

/** The body as text, or null when it did not arrive within ERROR_BODY_TIMEOUT_MS (the read is then cancelled). */
async function readErrorBody(res: Response): Promise<string | null> {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
  try {
    reader = res.body?.getReader() // a locked or used body throws here: still a GraphRequestError, code unknown
  } catch {
    return null
  }
  if (!reader) return ''
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<'timeout'>((resolve) => {
    timer = setTimeout(() => resolve('timeout'), ERROR_BODY_TIMEOUT_MS)
  })
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const next = reader.read()
      next.catch(() => undefined) // a read that loses the race must not become an unhandled rejection
      const step = await Promise.race([next, deadline])
      if (step === 'timeout') {
        reader.cancel().catch(() => undefined)
        return null
      }
      if (step.done) break
      chunks.push(step.value)
      total += step.value.byteLength
      if (total >= ERROR_BODY_MAX_BYTES) {
        reader.cancel().catch(() => undefined) // an error code sits in the first bytes; more is not read
        break
      }
    }
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
  return Buffer.concat(chunks).toString('utf-8')
}

/** Fields getMessage may $select: a fixed set, so the query string is never built from caller text. */
export type MessageField = 'id' | 'subject' | 'from' | 'receivedDateTime' | 'hasAttachments'
const MESSAGE_FIELDS: ReadonlySet<string> = new Set<MessageField>([
  'id',
  'subject',
  'from',
  'receivedDateTime',
  'hasAttachments',
])

export interface GraphMessageDetail extends GraphMessage {
  hasAttachments?: boolean
}

/**
 * Read one message of the scoped mailbox by id (`GET .../messages/{id}?$select=...`).
 * Read-only. The default selection (id, subject) is what the forward subject
 * check needs; `show` asks for the sender, the time and the attachment flag too.
 */
export async function getMessage(
  id: string,
  fields: readonly MessageField[] = ['id', 'subject'],
): Promise<GraphMessageDetail> {
  if (!isGraphMessageId(id)) throw new Error('graph-mail: getMessage refused: not a Graph message id')
  if (fields.length === 0 || !fields.every((f) => MESSAGE_FIELDS.has(f))) {
    throw new Error('graph-mail: getMessage refused: unknown $select field')
  }
  const res = await graphFetch(`${mailboxPath()}/messages/${encodeURIComponent(id)}?$select=${fields.join(',')}`)
  if (!res.ok) throw new GraphRequestError('getMessage', res.status, await graphErrorCode(res))
  const json = (await res.json()) as unknown
  if (!json || typeof json !== 'object') throw new Error('graph-mail: getMessage: unexpected response')
  return json as GraphMessageDetail
}

/** One attachment of a message as Graph lists it (no bytes): what the forward envelope declares. */
export interface GraphAttachmentInfo {
  name: string
  size: number
  contentType: string
  isInline: boolean
}

/** FWDATT1107: at most this many pages of 50 attachments; a longer walk is a read error. */
const ATTACHMENT_PAGE_SIZE = 50
const ATTACHMENT_MAX_PAGES = 20

/**
 * FWDATT1107: the attachments of one message of the scoped mailbox, inline images included
 * (`GET .../messages/{id}/attachments?$select=name,size,contentType,isInline`), following
 * `@odata.nextLink`. Read-only, no bytes. Graph's /forward sends the original's attachments, so
 * the forward envelope must declare this list; ANY failure (non-2xx, malformed JSON, a malformed
 * entry, a nextLink outside the Graph base URL, a failing later page, a repeated or endless
 * walk) throws, and the caller must then treat the attachments as UNKNOWN (never as none).
 */
export async function listMessageAttachments(id: string): Promise<GraphAttachmentInfo[]> {
  if (!isGraphMessageId(id)) throw new Error('graph-mail: listMessageAttachments refused: not a Graph message id')
  const first =
    `${mailboxPath()}/messages/${encodeURIComponent(id)}/attachments` +
    `?$select=name,size,contentType,isInline&$top=${ATTACHMENT_PAGE_SIZE}`
  const graphOrigin = new URL(GRAPH_BASE).origin
  const followed = new Set<string>()
  const out: GraphAttachmentInfo[] = []
  let path = first
  for (let page = 0; ; page++) {
    const res = await graphFetch(path)
    if (!res.ok) throw new GraphRequestError('listMessageAttachments', res.status, await graphErrorCode(res))
    let json: unknown
    try {
      json = await res.json()
    } catch {
      throw new Error('graph-mail: listMessageAttachments: response is not JSON')
    }
    const body = json as { value?: unknown; '@odata.nextLink'?: unknown } | null
    if (!body || typeof body !== 'object' || !Array.isArray(body.value)) {
      throw new Error('graph-mail: listMessageAttachments: unexpected response')
    }
    const before = out.length
    for (const raw of body.value as unknown[]) {
      const a = raw as Record<string, unknown> | null
      if (
        !a ||
        typeof a !== 'object' ||
        typeof a.name !== 'string' ||
        typeof a.size !== 'number' ||
        !Number.isInteger(a.size) ||
        a.size < 0 ||
        typeof a.isInline !== 'boolean' ||
        !(a.contentType === undefined || a.contentType === null || typeof a.contentType === 'string')
      ) {
        throw new Error('graph-mail: listMessageAttachments: malformed attachment entry')
      }
      out.push({ name: a.name, size: a.size, contentType: typeof a.contentType === 'string' ? a.contentType : '', isInline: a.isInline })
    }
    const next = body['@odata.nextLink']
    if (next === undefined || next === null) return out
    // The bearer token must never go to another host or path: same rule as collectPages.
    let u: URL
    try {
      u = new URL(String(next))
    } catch {
      throw new Error('graph-mail: refusing nextLink outside the Graph base URL')
    }
    if (
      typeof next !== 'string' ||
      u.protocol !== 'https:' ||
      u.origin !== graphOrigin ||
      u.username !== '' ||
      u.password !== '' ||
      u.port !== '' ||
      !u.pathname.startsWith('/v1.0/') ||
      !u.href.startsWith(`${GRAPH_BASE}/`)
    ) {
      throw new Error('graph-mail: refusing nextLink outside the Graph base URL')
    }
    if (out.length === before) throw new Error('graph-mail: empty page with a nextLink')
    if (followed.has(u.href)) throw new Error('graph-mail: repeated nextLink')
    if (page + 1 >= ATTACHMENT_MAX_PAGES) throw new Error('graph-mail: nextLink page cap exceeded')
    followed.add(u.href)
    path = u.href.slice(GRAPH_BASE.length)
  }
}

export interface ForwardMailOptions {
  /** Graph message id of the letter to forward (spec E2). */
  id: string
  /** Exactly one plain @fireeng.hu address (spec D1), passed to Graph unchanged. */
  to: string
  /** The text Graph puts above the quoted original. */
  comment: string
}

/**
 * Forward one message of the scoped mailbox via Graph
 * `POST /users/{mailbox}/messages/{id}/forward`. Graph quotes the original and
 * carries its attachments; the request body is exactly
 * `{"comment":...,"toRecipients":[{"emailAddress":{"address":...}}]}`.
 *
 * The inputs are re-validated here (one @fireeng.hu recipient, id shape,
 * non-blank comment), so a programmatic caller gets the same limits as the
 * CLI. No retry anywhere: a non-2xx answer throws GraphRequestError, and a
 * POST that got no answer at all throws ForwardOutcomeUnknownError. The token
 * is minted BEFORE the POST, so a token failure is a plain error (nothing was
 * sent) and only the forward request itself can end in "unknown".
 */
export async function forwardMail(options: ForwardMailOptions): Promise<void> {
  const { id, to, comment } = options
  if (!isGraphMessageId(id)) throw new Error('graph-mail: forwardMail refused: not a Graph message id')
  if (!isForwardRecipient(to)) {
    throw new Error('graph-mail: forwardMail refused: the recipient must be exactly one plain @fireeng.hu address')
  }
  if (typeof comment !== 'string' || comment.trim() === '') {
    throw new Error('graph-mail: forwardMail refused: empty comment')
  }
  const url = `${GRAPH_BASE}${mailboxPath()}/messages/${encodeURIComponent(id)}/forward`
  const body = JSON.stringify({ comment, toRecipients: [{ emailAddress: { address: to } }] })
  const token = await getToken()
  let res: Response
  try {
    res = await withTimeout((signal) =>
      fetch(url, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body,
        signal,
      }),
    )
  } catch (err) {
    throw new ForwardOutcomeUnknownError(err)
  }
  if (!res.ok) throw new GraphRequestError('forward', res.status, await graphErrorCode(res))
  logger.info({ to, messageId: `${id.slice(0, 16)}...` }, 'graph-mail: forwarded')
}
