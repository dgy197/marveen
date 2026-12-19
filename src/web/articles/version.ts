import { createHash } from 'node:crypto'
import { extname, posix } from 'node:path'
import { type Block, imageId, imageRefs, splitBlocks } from './blocks.js'
import type { ArticlesConfig } from './config.js'
import { fmScalarRanges, fmString, parseFrontmatter, type FmData, type FmScalarRange } from './frontmatter.js'
import { ArticleReadError, IMAGE_MAX_BYTES, isSafeRepoPath, MD_MAX_BYTES, resolveCommit, showFile } from './git-reader.js'
import type { ArticleEntry } from './registry.js'
import { isCmsBranch } from './branches.js'

// One article "version": the HU file, the optional EN file, the cover and every
// inline image, all read from ONE commit. The hash over their bytes is what a
// review is bound to: when any byte of any part changes, the hash changes.

export const COVER_IMAGE_ID = 'img-cover'
export const FM_FIELDS = ['title', 'description'] as const
export type FmField = (typeof FM_FIELDS)[number]
/** UTF-8 byte range of a raw frontmatter scalar over the whole file, end exclusive. */
export type FmRange = Pick<FmScalarRange, 'raw'> & { start: number; end: number }
const MAX_IMAGES = 100

export interface VersionInput {
  hu: Buffer
  /** Empty or missing when the article has no EN file. */
  en?: Buffer
  /** Empty or missing when there is no cover. */
  cover?: Buffer
  /** Inline images; the order given does not matter (sorted by src). */
  images: Array<{ src: string; bytes: Buffer }>
}

function addPart(h: ReturnType<typeof createHash>, tag: string, bytes: Buffer): void {
  if (tag.includes('\0')) throw new Error('tag_contains_nul')
  const len = Buffer.alloc(8)
  len.writeBigUInt64BE(BigInt(bytes.length))
  h.update(Buffer.from(tag, 'utf8'))
  h.update(Buffer.from([0]))
  h.update(len)
  h.update(bytes)
}

/** sha256 over (tag, 0x00, 8-byte big-endian length, bytes) for hu, en, cover, then img:<src> sorted by src. */
export function versionHash(input: VersionInput): string {
  const h = createHash('sha256')
  addPart(h, 'hu', input.hu)
  addPart(h, 'en', input.en ?? Buffer.alloc(0))
  addPart(h, 'cover', input.cover ?? Buffer.alloc(0))
  const sorted = [...input.images].sort((a, b) => (a.src < b.src ? -1 : a.src > b.src ? 1 : 0))
  for (const img of sorted) addPart(h, 'img:' + img.src, img.bytes)
  return h.digest('hex')
}

/** The image types the article editor serves and a version may reference (lowercase extension -> content type). */
export const IMAGE_TYPES: Record<string, string> = {
  '.webp': 'image/webp',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
}
/** A resolved image must live under one of these repo roots; anything else (src/middleware.ts, config/...) is not an image. */
export const IMAGE_ROOTS = ['public/', 'src/content/', 'src/assets/'] as const

export type ResolvedSrc =
  | { kind: 'repo'; repoPath: string }
  | { kind: 'external' }
  | { kind: 'invalid'; reason: string }

/** Maps an image src found in the article at `mdPath` to a repo path. Nothing is ever fetched from the network. */
export function resolveImageSrc(src: string, mdPath: string): ResolvedSrc {
  if (src.includes('\0') || src.includes('\\')) return { kind: 'invalid', reason: 'bad_chars' }
  if (/^https?:\/\//i.test(src) || src.startsWith('//')) return { kind: 'external' }
  if (/^[a-z][a-z0-9+.-]*:/i.test(src)) return { kind: 'invalid', reason: 'unsupported_scheme' }
  const clean = src.split(/[?#]/, 1)[0]!
  let joined: string
  if (clean.startsWith('/')) joined = posix.normalize('public' + clean)
  else joined = posix.normalize(posix.join(posix.dirname(mdPath), clean))
  if (joined === '..' || joined.startsWith('../')) return { kind: 'invalid', reason: 'escapes_repo' }
  if (!isSafeRepoPath(joined)) return { kind: 'invalid', reason: 'bad_path' }
  // An absolute src is a URL under public/: a `/../` hop must not climb out of it.
  if (clean.startsWith('/') && !joined.startsWith('public/')) return { kind: 'invalid', reason: 'outside_image_roots' }
  if (joined.split('/').includes('..') || !IMAGE_ROOTS.some((r) => joined.startsWith(r))) return { kind: 'invalid', reason: 'outside_image_roots' }
  if (!Object.prototype.hasOwnProperty.call(IMAGE_TYPES, extname(joined).toLowerCase())) return { kind: 'invalid', reason: 'not_an_image' }
  return { kind: 'repo', repoPath: joined }
}

export interface LangVersion {
  path: string
  data: FmData
  blocks: Block[]
  /**
   * Per block (same index as `blocks`): the UTF-8 byte range of the block over the WHOLE file, frontmatter
   * included, `byteEnd` exclusive. Rule: `file.subarray(byteStart, byteEnd)` equals the block's `md` as UTF-8.
   * Absent when the file does not round-trip losslessly through a string (invalid UTF-8) or a range check failed.
   */
  offsets?: Array<{ byteStart: number; byteEnd: number }>
  /**
   * The raw frontmatter scalars of `title` and `description` that can take a change (see fmScalarRanges), as UTF-8
   * byte ranges over the whole file like the blocks; `head` is the file up to the end of the frontmatter.
   * Absent together with `offsets` (file not lossless) and when neither key qualifies.
   */
  fm?: { head: Buffer; title?: FmRange; description?: FmRange }
  /** The frontmatter cover, if any ('img-cover' when it is the same file as the HU cover). */
  cover?: { id: string; src: string }
}

export interface ArticleImage {
  id: string
  src: string
  /** null for an external (http/https) image: those are never fetched. */
  repoPath: string | null
  external: boolean
}

export interface ArticleVersion {
  commit: string
  hash: string
  hu: LangVersion
  en?: LangVersion
  images: ArticleImage[]
  /** Soft problems (external or missing images, unreadable EN file). Fatal ones throw ArticleReadError. */
  errors: string[]
  /**
   * The src of every image reference whose bytes are NOT part of `hash`: unresolved (bad src), unreadable,
   * deleted, over the size cap, or past the image limit. Publishing is refused while any is left (image_unbound).
   * Also holds the EN markdown path when that file exists but could not be read (publishing is then refused as en_unbound).
   */
  unbound: string[]
  /** Set when the entry names an EN markdown that git reported as not found at this commit (its bytes are not hashed). */
  enMissing?: true
}

/** Byte ranges of the blocks over the raw file bytes, or undefined if any of them cannot be proven exact. */
function blockByteOffsets(
  bytes: Buffer, text: string, bodyOffset: number, blocks: Block[],
): Array<{ byteStart: number; byteEnd: number }> | undefined {
  // Lossless only: invalid UTF-8 becomes U+FFFD in the string and no offset over the string means anything for the bytes.
  if (!Buffer.from(text, 'utf8').equals(bytes)) return undefined
  const out: Array<{ byteStart: number; byteEnd: number }> = []
  let charPos = 0
  let bytePos = 0
  for (const b of blocks) {
    const from = bodyOffset + b.start
    if (from < charPos) return undefined
    bytePos += Buffer.byteLength(text.slice(charPos, from), 'utf8')
    charPos = from
    const byteStart = bytePos
    const byteEnd = byteStart + Buffer.byteLength(b.md, 'utf8')
    if (!bytes.subarray(byteStart, byteEnd).equals(Buffer.from(b.md, 'utf8'))) return undefined
    out.push({ byteStart, byteEnd })
  }
  return out
}

/** Byte ranges of the title and description scalars; a range is kept only when the file bytes at it equal the raw text. */
function fmByteRanges(bytes: Buffer, text: string, bodyOffset: number): LangVersion['fm'] {
  const found = fmScalarRanges(text, FM_FIELDS)
  const out: NonNullable<LangVersion['fm']> = { head: bytes.subarray(0, Buffer.byteLength(text.slice(0, bodyOffset), 'utf8')) }
  for (const f of FM_FIELDS) {
    const r = found[f]
    if (!r || r.end > bodyOffset) continue
    const start = Buffer.byteLength(text.slice(0, r.start), 'utf8')
    const end = start + Buffer.byteLength(r.raw, 'utf8')
    if (bytes.subarray(start, end).toString('utf8') === r.raw) out[f] = { start, end, raw: r.raw }
  }
  return out.title || out.description ? out : undefined
}

function parseLang(path: string, bytes: Buffer): LangVersion | { error: string } {
  const text = bytes.toString('utf8')
  const fm = parseFrontmatter(text)
  if (!fm.ok) return { error: `${fm.error} (line ${fm.line})` }
  const cover = fmString(fm.data, 'cover')
  const blocks = splitBlocks(fm.body)
  const offsets = blockByteOffsets(bytes, text, fm.bodyOffset, blocks)
  const fmRanges = offsets ? fmByteRanges(bytes, text, fm.bodyOffset) : undefined
  return {
    path,
    data: fm.data,
    blocks,
    ...(offsets ? { offsets } : {}),
    ...(fmRanges ? { fm: fmRanges } : {}),
    ...(cover ? { cover: { id: imageId(cover), src: cover } } : {}),
  }
}

/** `tip` comes from the caller (resolveArticleTip: local for a content branch, origin for a cms one); omitted = the local ref,
 *  which a cms branch never has a trustworthy one of: without a tip it is refused, never read from refs/heads. */
export async function loadArticleVersion(cfg: ArticlesConfig, entry: ArticleEntry, tip?: string): Promise<ArticleVersion> {
  if (tip === undefined && isCmsBranch(entry.branch)) throw new ArticleReadError('branch_not_found', `branch_not_found: ${entry.branch}`)
  const commit = tip ?? await resolveCommit(cfg.repo, entry.branch)
  if (!commit) throw new ArticleReadError('branch_not_found', `branch_not_found: ${entry.branch}`)
  const errors: string[] = []

  const huBytes = await showFile(cfg.repo, commit, entry.hu_path, MD_MAX_BYTES)
  const huParsed = parseLang(entry.hu_path, huBytes)
  if ('error' in huParsed) throw new ArticleReadError('frontmatter_invalid', `frontmatter_invalid: ${entry.hu_path}: ${huParsed.error}`)
  const hu = huParsed

  const unbound = new Set<string>()
  let en: LangVersion | undefined
  let enBytes: Buffer = Buffer.alloc(0)
  let enMissing = false
  if (entry.en_path) {
    try {
      enBytes = await showFile(cfg.repo, commit, entry.en_path, MD_MAX_BYTES)
      const p = parseLang(entry.en_path, enBytes)
      if ('error' in p) errors.push(`en_frontmatter_invalid: ${p.error}`)
      else en = p
    } catch (e) {
      if (!(e instanceof ArticleReadError)) throw e
      errors.push(`en_${e.code}: ${entry.en_path}`)
      // An EN file that exists but cannot be read (too large, not a blob, git failed) is NOT under the hash, yet its path
      // is allowed to change: it must block publishing (en_unbound). A missing one is simply absent.
      if (e.code !== 'not_found') unbound.add(entry.en_path)
      else enMissing = true
    }
  }

  // Candidate images: HU cover, EN cover, then inline images of each language in document order.
  const huCoverRepo = hu.cover ? resolveImageSrc(hu.cover.src, hu.path) : null
  if (hu.cover) hu.cover = { id: COVER_IMAGE_ID, src: hu.cover.src }
  if (en?.cover) {
    const enCoverRepo = resolveImageSrc(en.cover.src, en.path)
    if (huCoverRepo?.kind === 'repo' && enCoverRepo.kind === 'repo' && huCoverRepo.repoPath === enCoverRepo.repoPath) {
      en.cover = { id: COVER_IMAGE_ID, src: en.cover.src }
    }
  }
  const candidates: Array<{ id: string; src: string; mdPath: string }> = []
  if (hu.cover) candidates.push({ id: hu.cover.id, src: hu.cover.src, mdPath: hu.path })
  if (en?.cover) candidates.push({ id: en.cover.id, src: en.cover.src, mdPath: en.path })
  for (const lang of [hu, en]) {
    if (!lang) continue
    for (const ref of imageRefs(lang.blocks)) candidates.push({ id: ref.id, src: ref.src, mdPath: lang.path })
  }

  const images: ArticleImage[] = []
  const byId = new Set<string>()
  const bytesByPath = new Map<string, Buffer | null>()
  const hashImages = new Map<string, Buffer>() // src -> bytes, inline images only
  const repoPathBySrc = new Map<string, string>()
  let coverBytes: Buffer | undefined
  for (const c of candidates) {
    if (byId.has(c.id)) continue
    if (images.length >= MAX_IMAGES) { errors.push('too_many_images'); unbound.add(c.src); break }
    const r = resolveImageSrc(c.src, c.mdPath)
    if (r.kind === 'external') {
      byId.add(c.id)
      images.push({ id: c.id, src: c.src, repoPath: null, external: true })
      errors.push(`external_image: ${c.src}`)
      continue
    }
    if (r.kind === 'invalid') {
      errors.push(`bad_image_src: ${c.src} (${r.reason})`)
      unbound.add(c.src)
      continue
    }
    const known = repoPathBySrc.get(c.src)
    if (known !== undefined && known !== r.repoPath) {
      errors.push(`image_src_conflict: ${c.src}`)
      unbound.add(c.src)
      continue
    }
    repoPathBySrc.set(c.src, r.repoPath)
    byId.add(c.id)
    images.push({ id: c.id, src: c.src, repoPath: r.repoPath, external: false })
    let bytes = bytesByPath.get(r.repoPath)
    if (bytes === undefined) {
      try {
        bytes = await showFile(cfg.repo, commit, r.repoPath, IMAGE_MAX_BYTES)
      } catch (e) {
        if (!(e instanceof ArticleReadError)) throw e
        errors.push(`image_${e.code}: ${r.repoPath}`)
        bytes = null
      }
      bytesByPath.set(r.repoPath, bytes)
    }
    if (!bytes) { unbound.add(c.src); continue }
    if (c.id === COVER_IMAGE_ID) coverBytes ??= bytes
    else hashImages.set(c.src, bytes)
  }

  const hash = versionHash({
    hu: huBytes,
    en: enBytes,
    ...(coverBytes ? { cover: coverBytes } : {}),
    images: [...hashImages].map(([src, bytes]) => ({ src, bytes })),
  })
  return { commit, hash, hu, ...(en ? { en } : {}), images, errors, unbound: [...unbound], ...(enMissing ? { enMissing: true as const } : {}) }
}
