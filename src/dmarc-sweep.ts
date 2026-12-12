import { createHash, randomBytes } from 'node:crypto'
import { closeSync, constants, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { GRAPH_BASE, graphFetch, userPath } from './graph-client.js'
import { collectPages } from './graph-mail.js'
import { isGraphMessageId } from './graph-forward-validate.js'

// DMARC aggregate-report sweep (card 8ae9de1f): saves the report attachments of the
// known reporters' mails under store/dmarc-reports and moves those mails from the inbox
// into the "DMARC" folder. It never sends, forwards, deletes or writes a rule. A dry run
// makes GET requests only (no folder, no file, no move). Everything that decides what is
// touched is a closed constant below; the saved name is the content hash, never a mail name.

export const MAX_SCAN = 200
export const MAX_ACTED = 50
export const MAX_ATTACHMENTS = 3
export const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
export const DMARC_FOLDER_NAME = 'DMARC'
export const SENDER_ALLOWLIST: ReadonlySet<string> = new Set([
  'dmarcreport@microsoft.com',
  'noreply@dmarc.yahoo.com',
  'noreply-dmarc-support@google.com',
])
const SUBJECT_RE = /^Report Domain: fireeng\.hu Submitter: \S+ Report-ID: \S+/i
const ATTACHMENT_NAME_RE = /^[A-Za-z0-9._-]+![Ff]ireeng\.hu![0-9]+![0-9]+(![A-Za-z0-9._-]+)?\.(xml|xml\.gz|gz|zip)$/
const FILE_ATTACHMENT = '#microsoft.graph.fileAttachment'
const DEFAULT_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'store', 'dmarc-reports')

export interface SweepLine {
  kind: 'SAVED' | 'MOVED' | 'SKIP' | 'WOULD-MOVE' | 'FAIL'
  id: string
  received: string
  from: string
  subject: string
  detail: string
}
export interface SweepResult {
  lines: SweepLine[]
  scanned: number
  qualifying: number
  envelopeMatched: number // mails whose subject and sender matched and whose attachments were looked at
  kindSkipped: number // of those, skipped only for attachment-kind
  saved: number
  moved: number
  skipped: number
  failed: number
  dry: boolean
}
interface InboxMessage {
  id: string
  subject?: string
  from?: { emailAddress?: { address?: string } }
  receivedDateTime?: string
}
interface AttachmentInfo {
  id: string
  name: string
  size: number
  '@odata.type'?: string
}

/** One-line, printable text of an untrusted mail field (no control or line-break characters). */
function clean(text: string | undefined, max = 120): string {
  return (text ?? '').replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, '?').slice(0, max)
}

async function getJson(path: string): Promise<Record<string, unknown>> {
  const res = await graphFetch(path)
  if (!res.ok) throw new Error(`dmarc-sweep: GET failed (${res.status})`)
  const json = (await res.json()) as unknown
  if (!json || typeof json !== 'object') throw new Error('dmarc-sweep: unexpected response')
  return json as Record<string, unknown>
}

/** The id of the root-level folder "DMARC" (read only), or null when it does not exist. */
export async function resolveDmarcFolderId(): Promise<string | null> {
  const q = new URLSearchParams({ $filter: `displayName eq '${DMARC_FOLDER_NAME}'`, $select: 'id,displayName', $top: '10' })
  const json = await getJson(`${userPath()}/mailFolders?${q.toString()}`)
  const hit = (Array.isArray(json.value) ? json.value : []).find(
    (f: { id?: unknown; displayName?: unknown }) =>
      typeof f.id === 'string' && typeof f.displayName === 'string' && f.displayName.toLowerCase() === 'dmarc',
  )
  return hit ? (hit as { id: string }).id : null
}

async function createDmarcFolder(): Promise<string> {
  const res = await graphFetch(`${userPath()}/mailFolders`, {
    method: 'POST',
    body: JSON.stringify({ displayName: DMARC_FOLDER_NAME }),
  })
  const json = res.ok ? ((await res.json()) as { id?: unknown }) : null
  if (!json || typeof json.id !== 'string') throw new Error(`dmarc-sweep: creating the folder failed (${res.status})`)
  return json.id
}

/** Why a mail does not qualify from its envelope alone, or null. */
export function envelopeSkipReason(m: InboxMessage): string | null {
  if (!SUBJECT_RE.test(m.subject ?? '')) return 'subject'
  if (!SENDER_ALLOWLIST.has((m.from?.emailAddress?.address ?? '').toLowerCase())) return 'sender'
  return null
}

/** Why the attachment list does not qualify, or null. Names and kinds only, nothing is downloaded. */
export function attachmentSkipReason(list: readonly AttachmentInfo[], more: boolean): string | null {
  if (list.length === 0) return 'no-attachments'
  if (list.length > MAX_ATTACHMENTS || more) return 'too-many-attachments'
  for (const a of list) {
    if (a['@odata.type'] !== FILE_ATTACHMENT) return 'attachment-kind'
    if (typeof a.name !== 'string' || !ATTACHMENT_NAME_RE.test(a.name)) return 'attachment-name'
    if (!Number.isInteger(a.size) || a.size < 0 || a.size > MAX_ATTACHMENT_BYTES) return 'attachment-size'
    if (typeof a.id !== 'string' || a.id === '') return 'attachment-kind'
  }
  return null
}

function extensionOf(name: string): string {
  if (name.endsWith('.xml.gz')) return 'xml.gz'
  return name.endsWith('.zip') ? 'zip' : name.endsWith('.gz') ? 'gz' : 'xml'
}

const sha256 = (b: Buffer): string => createHash('sha256').update(b).digest('hex')

/** Write `bytes` as <dir>/<sha256>.<ext> (0600, temp + rename, no symlink follow) and verify it by re-reading. */
export function saveReport(dir: string, bytes: Buffer, ext: string): string {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const d = lstatSync(dir)
  if (!d.isDirectory() || d.isSymbolicLink() || (d.mode & 0o077) !== 0 || d.uid !== process.getuid?.()) {
    throw new Error('dmarc-sweep: the report directory must be a real 0700 directory of this user')
  }
  const hash = sha256(bytes)
  const final = join(dir, `${hash}.${ext}`)
  let exists = true
  try {
    if (!lstatSync(final).isFile()) throw new Error('dmarc-sweep: the target is not a regular file')
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e
    exists = false
  }
  if (!exists) {
    const tmp = join(dir, `.${hash}.${randomBytes(6).toString('hex')}.tmp`)
    const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
    try {
      writeSync(fd, bytes)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, final)
  }
  if (sha256(readFileSync(final)) !== hash) throw new Error('dmarc-sweep: the saved file does not match its hash')
  return `${hash}.${ext}`
}

async function download(messageId: string, a: AttachmentInfo): Promise<Buffer> {
  const json = await getJson(`${userPath()}/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(a.id)}`)
  const b64 = json.contentBytes
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length > Math.ceil((MAX_ATTACHMENT_BYTES * 4) / 3) + 8) {
    throw new Error('dmarc-sweep: attachment content missing or too large')
  }
  const bytes = Buffer.from(b64, 'base64')
  if (bytes.length === 0 || bytes.length > MAX_ATTACHMENT_BYTES) throw new Error('dmarc-sweep: attachment size out of range')
  return bytes
}

async function listAttachments(id: string): Promise<{ list: AttachmentInfo[]; more: boolean }> {
  const q = new URLSearchParams({ $select: 'id,name,size', $top: '10' })
  const json = await getJson(`${userPath()}/messages/${encodeURIComponent(id)}/attachments?${q.toString()}`)
  if (!Array.isArray(json.value)) throw new Error('dmarc-sweep: unexpected attachment list')
  return { list: json.value as AttachmentInfo[], more: json['@odata.nextLink'] !== undefined }
}

export async function dmarcSweep(opts: { dry: boolean; reportsDir?: string }): Promise<SweepResult> {
  const dir = opts.reportsDir ?? DEFAULT_DIR
  const res: SweepResult = { lines: [], scanned: 0, qualifying: 0, envelopeMatched: 0, kindSkipped: 0, saved: 0, moved: 0, skipped: 0, failed: 0, dry: opts.dry }
  const msgs = (await collectPages(async (url) => {
    const q = new URLSearchParams({
      $top: '50',
      $orderby: 'receivedDateTime desc',
      $select: 'id,subject,from,receivedDateTime',
    })
    const path = url === null ? `${userPath()}/mailFolders/inbox/messages?${q.toString()}` : url.slice(GRAPH_BASE.length)
    return (await getJson(path)) as { value?: InboxMessage[]; '@odata.nextLink'?: string }
  }, MAX_SCAN)) as InboxMessage[]
  res.scanned = msgs.length
  let folderId: string | null | undefined // undefined = not looked up yet
  let acted = 0
  for (const m of msgs) {
    const line = (kind: SweepLine['kind'], detail: string): void => {
      res.lines.push({ kind, id: m.id, received: m.receivedDateTime ?? '', from: clean(m.from?.emailAddress?.address, 80), subject: clean(m.subject), detail })
      if (kind === 'SKIP') res.skipped++
      if (kind === 'FAIL') res.failed++
    }
    let reason = isGraphMessageId(m.id) ? envelopeSkipReason(m) : 'message-id'
    if (reason) {
      line('SKIP', reason)
      continue
    }
    if (acted >= MAX_ACTED) {
      line('SKIP', 'run-cap')
      continue
    }
    try {
      const { list, more } = await listAttachments(m.id)
      res.envelopeMatched++
      reason = attachmentSkipReason(list, more)
      if (reason) {
        if (reason === 'attachment-kind') res.kindSkipped++
        line('SKIP', reason)
        continue
      }
      res.qualifying++
      acted++
      if (opts.dry) {
        if (folderId === undefined) folderId = await resolveDmarcFolderId()
        line('WOULD-MOVE', `files=${list.length} folder=${folderId ? 'exists' : 'would-be-created'}`)
        continue
      }
      const saved: string[] = []
      for (const a of list) saved.push(saveReport(dir, await download(m.id, a), extensionOf(a.name)))
      res.saved += saved.length
      line('SAVED', saved.join(','))
      folderId ??= (await resolveDmarcFolderId()) ?? (await createDmarcFolder())
      const mv = await graphFetch(`${userPath()}/messages/${encodeURIComponent(m.id)}/move`, {
        method: 'POST',
        body: JSON.stringify({ destinationId: folderId }),
      })
      if (!mv.ok) throw new Error(`dmarc-sweep: move failed (${mv.status})`)
      res.moved++
      line('MOVED', DMARC_FOLDER_NAME)
    } catch (err) {
      line('FAIL', clean(err instanceof Error ? err.message : String(err), 200))
    }
  }
  return res
}

/** True when every envelope-matching mail was skipped only for attachment-kind (Graph may not return @odata.type). */
export function allKindSkipped(r: SweepResult): boolean {
  return r.envelopeMatched > 0 && r.kindSkipped === r.envelopeMatched
}

export function formatSweep(r: SweepResult): string[] {
  const rows = r.lines.map((l) => `${l.kind} ${l.id} ${l.received} ${l.from} ${l.subject} ${l.detail}`.trimEnd())
  if (allKindSkipped(r)) {
    rows.push(
      `WARNING all ${r.envelopeMatched} envelope-matching mails were skipped for attachment-kind (possible missing @odata.type in the Graph attachment list)`,
    )
  }
  rows.push(
    `SUMMARY dry=${r.dry} scanned=${r.scanned} qualifying=${r.qualifying} saved=${r.saved} moved=${r.moved} skipped=${r.skipped} failed=${r.failed}`,
  )
  return rows
}
