import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { STORE_DIR } from '../../config.js'
import { atomicWriteFileSync } from '../atomic-write.js'
import { imageRefs, splitBlocks, blockId } from './blocks.js'
import { fmString, parseFrontmatter } from './frontmatter.js'
import type { ArticleVersion, FmField, FmRange, LangVersion } from './version.js'

// Change requests of the article review (card 7b674eec, node S4): the owner's notes
// ("megjegyzes"), whole-paragraph replacements ("csere") and image notes
// ("kep_megjegyzes"), stored per article under STORE_DIR/article-changes/<key>.json
// (dir 0700, files 0600, atomic writes). Pure logic, no HTTP: the route validates the
// caller, this module validates the content and judges the status of every item
// against the CURRENT version of the article.

export type Lang = 'hu' | 'en'
export type ItemKind = 'megjegyzes' | 'csere' | 'kep_megjegyzes'
export type ItemStatus = 'nyitott' | 'bekerult' | 'hianyzik' | 'modositva' | 'arva' | 'lezarva'

export const MAX_ITEMS = 50
export const TEXT_MAX_BYTES = 8 * 1024
export const BODY_MAX_BYTES = 64 * 1024
export const MAX_BATCHES_PER_ARTICLE = 200
const SNAPSHOT_MAX = 8 * 1024
const SNIPPET_MAX = 120

const KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/
export const BATCH_ID_RE = /^[0-9a-f]{16}$/
export const ITEM_ID_RE = /^[0-9a-f]{8}$/
const BLOCK_ANCHOR_RE = /^b-[0-9a-f]{12}(?:-\d+)?$/
const IMAGE_ANCHOR_RE = /^img-(?:cover|[0-9a-f]{12})$/
// Frontmatter title and subtitle (description): a note or a replacement of one single-line scalar.
const FM_ANCHOR_RE = /^fm-(title|description)$/
const HASH_RE = /^[0-9a-f]{64}$/
const COMMIT_RE = /^[0-9a-f]{40}$/
const BASE_ID_RE = /^(b-[0-9a-f]{12})(?:-\d+)?$/
// NUL and the other control characters, except \n and \t.
const CONTROL_RE = /[\x00-\x08\x0b-\x1f\x7f]/
/** A replacement frontmatter value is one plain line: no C0 (tab and line breaks included), DEL, C1, Unicode line separator or the non-printable U+FFFE/U+FFFF (YAML c-printable). */
const FM_BAD_CHARS_RE = new RegExp(`[\\x00-\\x1f\\x7f-\\x9f${String.fromCharCode(0x2028, 0x2029, 0xfffe, 0xffff)}]`)
export const FM_TEXT_MAX = 300
/** An unpaired UTF-16 surrogate cannot be written as UTF-8 (S6 B3). */
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/

export interface ChangeItem {
  id: string
  lang: Lang
  anchor: string
  kind: ItemKind
  text: string
  /** Frontmatter anchors only (fm-title, fm-description): the key the server derived from the anchor. */
  field?: FmField
  /** csere on a frontmatter anchor only: `text` as a YAML double-quoted scalar, the exact bytes to splice at start..end. */
  yaml_value?: string
  /** csere only: the block id the replacement text will have once it is in the article. */
  text_norm_id?: string
  /**
   * With offsets (block anchor, or an inline image: the block that contains it; a frontmatter anchor: the raw
   * scalar text, quotes included): the exact raw text of that range, untruncated and unnormalized. Without (cover image, or a batch from before the offsets
   * existed): the image src, or the older, possibly truncated block source.
   */
  snapshot: string
  /** Repo path of the file the offsets belong to. Present together with start and end. */
  path?: string
  /** UTF-8 byte range of the snapshot over the whole file (frontmatter included), end exclusive. */
  start?: number
  end?: number
  index: number
  closed?: { at: string; by: string }
}

export interface BlockIndexEntry { id: string; snip: string }

export interface ChangeBatch {
  id: string
  key: string
  version_hash: string
  commit: string
  created_at: string
  /** A principal kind ('owner', 'owner-bridge', 'owner-token'), never a credential. */
  created_by: string
  status: 'open' | 'closed'
  items: ChangeItem[]
  /** Every block id (with a short snippet) per language at submit time, for the scope check. */
  block_index: { hu: BlockIndexEntry[]; en?: BlockIndexEntry[] }
}

export type SubmitResult =
  | { ok: true; batch: ChangeBatch }
  | { ok: false; status: number; error: string }

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

// --- storage ----------------------------------------------------------------------

function changesDir(): string {
  return join(STORE_DIR, 'article-changes')
}

function fileFor(key: string): string {
  return join(changesDir(), `${key}.json`)
}

function ensureDir(): void {
  const dir = changesDir()
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 })
  try { chmodSync(dir, 0o700) } catch { /* best effort */ }
}

/** The batches of one article, oldest first. A missing, unreadable or malformed file reads as empty. */
export function loadBatches(key: string): ChangeBatch[] {
  if (!KEY_RE.test(key)) return []
  try {
    const parsed = JSON.parse(readFileSync(fileFor(key), 'utf8')) as unknown
    const list = isPlainObject(parsed) && Array.isArray(parsed['batches']) ? (parsed['batches'] as unknown[]) : []
    return list.filter(isBatchShape)
  } catch {
    return []
  }
}

function isBatchShape(b: unknown): b is ChangeBatch {
  return isPlainObject(b) && typeof b['id'] === 'string' && BATCH_ID_RE.test(b['id'])
    && typeof b['key'] === 'string' && Array.isArray(b['items']) && isPlainObject(b['block_index'])
}

function writeBatches(key: string, batches: ChangeBatch[]): void {
  ensureDir()
  atomicWriteFileSync(fileFor(key), JSON.stringify({ key, batches }, null, 2), { mode: 0o600 })
}

/** Finds a batch by id across all articles (one file per article, so this is a small directory scan). */
export function findBatch(id: string): ChangeBatch | null {
  if (!BATCH_ID_RE.test(id)) return null
  let files: string[]
  try { files = readdirSync(changesDir()) } catch { return null }
  for (const f of files) {
    const m = /^([a-z0-9][a-z0-9-]{0,79})\.json$/.exec(f)
    if (!m) continue
    const hit = loadBatches(m[1]!).find((b) => b.id === id)
    if (hit) return hit
  }
  return null
}

// --- validation -------------------------------------------------------------------

function snippet(md: string): string {
  const one = md.replace(/\s+/g, ' ').trim()
  return one.length > SNIPPET_MAX ? one.slice(0, SNIPPET_MAX) : one
}

function baseOf(id: string): string {
  return BASE_ID_RE.exec(id)?.[1] ?? id
}

/** The anchors a language offers: its block ids and its image ids (cover included). */
function anchorsOf(lang: LangVersion): { blocks: Set<string>; images: Set<string> } {
  const images = new Set(imageRefs(lang.blocks).map((i) => i.id))
  if (lang.cover) images.add(lang.cover.id)
  return { blocks: new Set(lang.blocks.map((b) => b.id)), images }
}

interface Located {
  snapshot: string
  /** The byte range of the block range (block anchor, or the block containing an inline image); absent for the cover. */
  block?: { hasOffsets: boolean }
  /** Only when the offsets exist and the range fits SNAPSHOT_MAX. */
  range?: { path: string; start: number; end: number }
}

function locate(lang: LangVersion, anchor: string): Located {
  const holder = anchor.startsWith('b-')
    ? lang.blocks.find((b) => b.id === anchor)
    : lang.blocks.find((b) => b.id === imageRefs(lang.blocks).find((i) => i.id === anchor)?.blockId)
  if (!holder) return { snapshot: (lang.cover?.src ?? '').slice(0, SNAPSHOT_MAX) }
  const off = lang.offsets?.[holder.index]
  const block = { hasOffsets: off !== undefined }
  if (!off || off.byteEnd - off.byteStart > SNAPSHOT_MAX) {
    // No exact range to give: an inline image falls back to its src, never to a cut-off block.
    const ref = anchor.startsWith('b-') ? undefined : imageRefs(lang.blocks).find((i) => i.id === anchor)
    return { snapshot: ref?.src ?? '', block }
  }
  return { snapshot: holder.md, block, range: { path: lang.path, start: off.byteStart, end: off.byteEnd } }
}

// A verbatim replace of a block range must not glue the block to its neighbours or split it: no edge line breaks.
const EDGE_NEWLINE_RE = /^[ \t]*[\r\n]|[\r\n][ \t]*$/

function fmRangeOf(lang: LangVersion | undefined, field: FmField): FmRange | undefined {
  const r = lang?.fm?.[field]
  return r && r.end - r.start <= SNAPSHOT_MAX ? r : undefined
}

/** A YAML double-quoted scalar for a plain one-line text: backslash and double quote escaped, everything else as is. */
export function yamlDoubleQuoted(text: string): string {
  return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

/**
 * Splices `yamlValue` into the frontmatter head at start..end and parses it back: it must parse, the field must
 * read as exactly `text`, and every other key must be unchanged.
 */
export function fmRoundtrips(head: Buffer, range: { start: number; end: number }, field: FmField, text: string, yamlValue: string): boolean {
  const before = parseFrontmatter(head.toString('utf8'))
  const spliced = Buffer.concat([head.subarray(0, range.start), Buffer.from(yamlValue, 'utf8'), head.subarray(range.end)])
  const after = parseFrontmatter(spliced.toString('utf8'))
  if (!before.ok || !after.ok || fmString(after.data, field) !== text) return false
  const rest = (d: Record<string, unknown>): string => JSON.stringify(Object.entries(d).filter(([k]) => k !== field))
  return rest(before.data) === rest(after.data)
}

const bad = (error: string, status = 400): SubmitResult => ({ ok: false, status, error })

/**
 * Validates a submission against the version it names and, when valid, stores it as one open batch.
 * The caller awaits the version first; from the read below to the write nothing is asynchronous, so two
 * submissions cannot interleave their read-modify-write of the file.
 */
export function submitChanges(key: string, body: unknown, version: ArticleVersion, createdBy: string): SubmitResult {
  if (!KEY_RE.test(key)) return bad('bad_key')
  if (!isPlainObject(body)) return bad('body_not_object')
  for (const k of Object.keys(body)) if (k !== 'version_hash' && k !== 'items') return bad(`unknown_field: ${k}`)
  const vh = body['version_hash']
  if (typeof vh !== 'string' || !HASH_RE.test(vh)) return bad('bad_version_hash')
  if (vh !== version.hash) return bad('version_changed', 409)
  const rawItems = body['items']
  if (!Array.isArray(rawItems) || rawItems.length < 1 || rawItems.length > MAX_ITEMS) return bad('bad_items')

  const anchors = { hu: anchorsOf(version.hu), en: version.en ? anchorsOf(version.en) : null }
  const items: ChangeItem[] = []
  // Two replacements of one anchor in one language cannot both be applied: refused up front (card fe3ed181, nit B4).
  const csereTargets = new Set<string>()
  for (let i = 0; i < rawItems.length; i++) {
    const it = rawItems[i]
    if (!isPlainObject(it)) return bad(`bad_item: ${i}`)
    for (const k of Object.keys(it)) if (k !== 'lang' && k !== 'anchor' && k !== 'kind' && k !== 'text') return bad(`unknown_item_field: ${k}`)
    const lang = it['lang']
    if (lang !== 'hu' && lang !== 'en') return bad(`bad_lang: ${i}`)
    const langAnchors = anchors[lang]
    const langVersion = lang === 'hu' ? version.hu : version.en
    if (!langAnchors || !langVersion) return bad(`bad_lang: ${i}`)
    const kind = it['kind']
    if (kind !== 'megjegyzes' && kind !== 'csere' && kind !== 'kep_megjegyzes') return bad(`bad_kind: ${i}`)
    const anchor = it['anchor']
    if (typeof anchor !== 'string') return bad(`bad_anchor: ${i}`)
    const onBlock = BLOCK_ANCHOR_RE.test(anchor)
    const onImage = IMAGE_ANCHOR_RE.test(anchor)
    const fmField = FM_ANCHOR_RE.exec(anchor)?.[1] as FmField | undefined
    if (!onBlock && !onImage && !fmField) return bad(`bad_anchor: ${i}`)
    if (kind === 'kep_megjegyzes' ? !onImage : !(onBlock || fmField)) return bad(`kind_anchor_mismatch: ${i}`)
    const fmRange = fmField ? fmRangeOf(langVersion, fmField) : undefined
    if (fmField ? !fmRange : !(onBlock ? langAnchors.blocks : langAnchors.images).has(anchor)) return bad(`anchor_not_found: ${i}`)
    if (kind === 'csere') {
      const target = `${lang}|${anchor}`
      if (csereTargets.has(target)) return bad(`duplicate_csere: ${i}`)
      csereTargets.add(target)
    }
    const text = it['text']
    if (typeof text !== 'string' || text.length === 0 || Buffer.byteLength(text, 'utf8') > TEXT_MAX_BYTES) return bad(`bad_text: ${i}`)
    if (CONTROL_RE.test(text) || LONE_SURROGATE_RE.test(text)) return bad(`bad_text_chars: ${i}`)
    if (text.trim().length === 0) return bad(`bad_text: ${i}`)

    if (fmField && fmRange && langVersion.fm) {
      let yamlValue: string | undefined
      if (kind === 'csere') {
        if (FM_BAD_CHARS_RE.test(text)) return bad(`bad_text_chars: ${i}`)
        if (Array.from(text).length > FM_TEXT_MAX) return bad(`fm_too_long: ${i}`)
        yamlValue = yamlDoubleQuoted(text)
        if (!fmRoundtrips(langVersion.fm.head, fmRange, fmField, text, yamlValue)) return bad(`fm_roundtrip: ${i}`)
      }
      items.push({
        id: randomBytes(4).toString('hex'),
        lang,
        anchor,
        kind,
        text,
        field: fmField,
        ...(yamlValue === undefined ? {} : { yaml_value: yamlValue }),
        snapshot: fmRange.raw,
        path: langVersion.path,
        start: fmRange.start,
        end: fmRange.end,
        index: i,
      })
      continue
    }
    let textNormId: string | undefined
    if (kind === 'csere') {
      if (EDGE_NEWLINE_RE.test(text)) return bad(`edge_newline: ${i}`)
      if (splitBlocks(text).length !== 1) return bad(`egy_bekezdes: ${i}`)
      textNormId = blockId(text)
    }
    const where = locate(langVersion, anchor)
    if (kind !== 'kep_megjegyzes') {
      // A note or replacement on a block needs its exact range; a truncated snapshot is never stored.
      if (where.block && !where.block.hasOffsets) return bad(`offsets_unavailable: ${i}`)
      if (where.block && !where.range) return bad(`block_too_long: ${i}`)
    }
    items.push({
      id: randomBytes(4).toString('hex'),
      lang,
      anchor,
      kind,
      text,
      ...(textNormId ? { text_norm_id: textNormId } : {}),
      snapshot: where.snapshot,
      ...(where.range ? { path: where.range.path, start: where.range.start, end: where.range.end } : {}),
      index: i,
    })
  }

  const index = (l: LangVersion): BlockIndexEntry[] => l.blocks.map((b) => ({ id: b.id, snip: snippet(b.md) }))
  const batch: ChangeBatch = {
    id: randomBytes(8).toString('hex'),
    key,
    version_hash: version.hash,
    commit: COMMIT_RE.test(version.commit) ? version.commit : '',
    created_at: new Date().toISOString(),
    created_by: createdBy,
    status: 'open',
    items,
    block_index: { hu: index(version.hu), ...(version.en ? { en: index(version.en) } : {}) },
  }
  const batches = loadBatches(key)
  if (batches.length >= MAX_BATCHES_PER_ARTICLE) return bad('too_many_batches', 409)
  batches.push(batch)
  writeBatches(key, batches)
  return { ok: true, batch }
}

/** One-line summary for the agent message and the kanban comment. Never contains item text. */
export function batchSummary(batch: ChangeBatch): string {
  const count = (lang: Lang): string => {
    const own = batch.items.filter((i) => i.lang === lang)
    const notes = own.filter((i) => i.kind === 'megjegyzes').length
    const swaps = own.filter((i) => i.kind === 'csere').length
    return `${lang.toUpperCase()} ${notes} megjegyzés, ${swaps} csere`
  }
  const images = batch.items.filter((i) => i.kind === 'kep_megjegyzes').length
  const langs = batch.block_index.en ? [count('hu'), count('en')] : [count('hu')]
  return `[CIKK-MÓDOSÍTÁS] ${batch.key} köteg ${batch.id} (verzió ${batch.version_hash.slice(0, 12)}): ${langs.join('; ')}; kép ${images}. Lekérés: GET /api/articles/changes/${batch.id}`
}

// --- close ------------------------------------------------------------------------

export type CloseResult =
  | { ok: true; batch: ChangeBatch; item: ChangeItem }
  | { ok: false; status: number; error: string }

/** The owner closes one item (e.g. an orphan). A second close of the same item is a 409. */
export function closeItem(batchId: string, itemId: string, by: string): CloseResult {
  if (!BATCH_ID_RE.test(batchId) || !ITEM_ID_RE.test(itemId)) return { ok: false, status: 404, error: 'not_found' }
  const found = findBatch(batchId)
  if (!found) return { ok: false, status: 404, error: 'not_found' }
  // Re-read the one file right before the write; nothing asynchronous in between.
  const batches = loadBatches(found.key)
  const batch = batches.find((b) => b.id === batchId)
  const item = batch?.items.find((i) => i.id === itemId)
  if (!batch || !item) return { ok: false, status: 404, error: 'not_found' }
  if (item.closed) return { ok: false, status: 409, error: 'already_closed' }
  item.closed = { at: new Date().toISOString(), by }
  if (batch.items.every((i) => i.closed)) batch.status = 'closed'
  writeBatches(found.key, batches)
  return { ok: true, batch, item }
}

// --- status against the current version ---------------------------------------------

export interface ItemView extends ChangeItem {
  status: ItemStatus
  /**
   * csere that is in the article (status 'bekerult') only: true when a matching block's raw range text equals
   * the item text byte for byte, false when it matches only after normalization. Absent otherwise.
   */
  exact?: boolean
}

export interface ScopeIssue {
  lang: Lang
  /** 'removed': the block was in the version the batch was made on and is gone now; 'added': new in the current version. */
  side: 'removed' | 'added'
  id: string
  snippet: string
}

export interface BatchView {
  id: string
  created_at: string
  created_by: string
  version_hash: string
  commit: string
  current: boolean
  status: 'open' | 'closed'
  items: ItemView[]
  nem_kert: ScopeIssue[]
}

function itemStatus(item: ChangeItem, current: ArticleVersion, unchanged: boolean): ItemStatus {
  if (item.closed) return 'lezarva'
  const lang = item.lang === 'hu' ? current.hu : current.en
  if (!lang) return 'arva'
  if (item.field) {
    // A frontmatter anchor never disappears: its value changing is what makes a note stale or a replacement land.
    if (item.kind === 'csere') {
      if (fmString(lang.data, item.field) === item.text) return 'bekerult'
      return unchanged ? 'nyitott' : 'hianyzik'
    }
    return unchanged || lang.fm?.[item.field]?.raw === item.snapshot ? 'nyitott' : 'modositva'
  }
  const { blocks, images } = anchorsOf(lang)
  if (item.kind === 'csere') {
    const want = item.text_norm_id ?? ''
    if (lang.blocks.some((b) => baseOf(b.id) === want)) return 'bekerult'
    return unchanged ? 'nyitott' : 'hianyzik'
  }
  const present = (item.kind === 'kep_megjegyzes' ? images : blocks).has(item.anchor)
  if (present) return 'nyitott'
  return unchanged ? 'nyitott' : 'modositva'
}

/** Blocks that changed beyond what the batch asked for: (old ids XOR new ids) minus its anchors and replacement ids. */
function scopeIssues(batch: ChangeBatch, current: ArticleVersion): ScopeIssue[] {
  if (batch.version_hash === current.hash) return []
  const out: ScopeIssue[] = []
  for (const lang of ['hu', 'en'] as const) {
    const old = batch.block_index[lang]
    const now = lang === 'hu' ? current.hu : current.en
    if (!old && !now) continue
    const requested = new Set<string>()
    for (const it of batch.items) {
      if (it.lang !== lang) continue
      if (it.kind !== 'kep_megjegyzes') requested.add(it.anchor)
      if (it.text_norm_id) requested.add(it.text_norm_id)
    }
    const oldIds = new Map((old ?? []).map((e) => [e.id, e.snip]))
    const newBlocks = new Map((now?.blocks ?? []).map((b) => [b.id, snippet(b.md)]))
    const asked = (id: string): boolean => requested.has(id) || requested.has(baseOf(id))
    for (const [id, snip] of oldIds) {
      if (!newBlocks.has(id) && !asked(id)) out.push({ lang, side: 'removed', id, snippet: snip })
    }
    for (const [id, snip] of newBlocks) {
      if (!oldIds.has(id) && !asked(id)) out.push({ lang, side: 'added', id, snippet: snip })
    }
  }
  return out
}

/**
 * Whether an open batch still holds the article back, judged against the CURRENT version (card d8e32f83). A csere that
 * is in the article now ('bekerult') does not hold it: the page offered no close button for it, so such a batch never
 * closed and the publish request stayed off. Every other unclosed item holds it, as does a batch without items. If the
 * replacement leaves the article again, the item is no longer 'bekerult' and the batch holds it again. The stored
 * batch status is not changed here.
 */
export function batchHoldsOpen(batch: ChangeBatch, current: ArticleVersion): boolean {
  if (batch.status !== 'open') return false
  if (batch.items.length === 0) return true
  const unchanged = batch.version_hash === current.hash
  return batch.items.some((it) => !it.closed && !landed(it, current, unchanged))
}

/**
 * A csere counts as landed when it is 'bekerult' AND, for a block anchor, the anchored block is gone: 'bekerult' alone
 * only says the replacement text is in the article somewhere, which an untouched anchor next to a copy of the text
 * would also give (review of d8e32f83). A frontmatter csere has no second place: its field value is the text.
 */
function landed(item: ChangeItem, current: ArticleVersion, unchanged: boolean): boolean {
  if (itemStatus(item, current, unchanged) !== 'bekerult') return false
  if (item.field) return true
  const lang = item.lang === 'hu' ? current.hu : current.en
  return !!lang && !anchorsOf(lang).blocks.has(item.anchor)
}

export function viewBatches(key: string, current: ArticleVersion): BatchView[] {
  return loadBatches(key).map((b) => {
    const unchanged = b.version_hash === current.hash
    return {
      id: b.id,
      created_at: b.created_at,
      created_by: b.created_by,
      version_hash: b.version_hash,
      commit: b.commit,
      current: unchanged,
      status: b.status,
      items: b.items.map((it) => {
        const status = itemStatus(it, current, unchanged)
        const lang = it.lang === 'hu' ? current.hu : current.en
        const exact = status === 'bekerult' && lang
          ? it.field
            ? lang.fm?.[it.field]?.raw === it.yaml_value
            : lang.blocks.some((blk) => baseOf(blk.id) === it.text_norm_id && blk.md === it.text)
          : undefined
        return { ...it, status, ...(exact === undefined ? {} : { exact }) }
      }),
      nem_kert: scopeIssues(b, current),
    }
  })
}
