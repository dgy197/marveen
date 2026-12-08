import { createHash } from 'node:crypto'

// Splits a markdown body into top-level blocks with stable ids, so a review note
// can point at "this paragraph" and survive harmless whitespace edits. CommonMark-
// like rules, sufficient for the blog corpus (no setext headings, no indented
// code, no link reference definitions).

export type BlockKind = 'heading' | 'paragraph' | 'list' | 'table' | 'html' | 'code' | 'quote' | 'hr'

export interface Block {
  /** 'b-' + 12 hex of the normalized text; a repeated text gets '-2', '-3' in order. */
  id: string
  kind: BlockKind
  /**
   * The exact source text of the block (original line endings kept inside it). It is always
   * `body.slice(start, end)`, see the range rule below.
   */
  md: string
  /** Position in the body, from 0. */
  index: number
  /**
   * Character offsets into the body string given to splitBlocks (UTF-16 code units, `end` exclusive).
   * Range rule: the range starts at the block's first character (indentation included) and ends at the
   * end of its last line, EXCLUDING that line's terminator (\n or \r\n) and any blank lines that follow.
   * Terminators between the lines of the block stay inside the range.
   */
  start: number
  end: number
}

export interface ImageRef {
  /** 'img-' + 12 hex of the src ('img-cover' is assigned to the frontmatter cover elsewhere). */
  id: string
  src: string
  alt: string
  /** The block the image sits in. */
  blockId: string
}

interface Line { text: string; start: number; end: number }

const FENCE_RE = /^ {0,3}(`{3,}|~{3,})/
const HEADING_RE = /^ {0,3}#{1,6}(?:[ \t]|$)/
const HR_RE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/
const TABLE_RE = /^ {0,3}\|/
const HTML_RE = /^ {0,3}<[A-Za-z\/!?]/
const QUOTE_RE = /^ {0,3}>/
const LIST_RE = /^ {0,3}(?:[-*+]|\d{1,9}[.)])(?:[ \t]+\S|[ \t]*$)/
const INDENTED_RE = /^(?: {2,}|\t)/

const sha256Hex = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

/** CRLF -> LF, trailing blanks stripped per line, leading/trailing blank lines dropped. */
export function normalizeBlock(md: string): string {
  return md
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+$/gm, '')
    .replace(/^\n+/, '')
    .replace(/\n+$/, '')
}

export function blockId(md: string): string {
  return 'b-' + sha256Hex(normalizeBlock(md)).slice(0, 12)
}

function toLines(body: string): Line[] {
  const lines: Line[] = []
  let pos = 0
  while (pos <= body.length) {
    const nl = body.indexOf('\n', pos)
    const rawEnd = nl === -1 ? body.length : nl
    const end = rawEnd > pos && body[rawEnd - 1] === '\r' ? rawEnd - 1 : rawEnd
    lines.push({ text: body.slice(pos, end), start: pos, end })
    if (nl === -1) break
    pos = nl + 1
  }
  return lines
}

const isBlank = (l: Line): boolean => l.text.trim() === ''

/** Block starts that may end a list or a paragraph that has no blank line before them. */
function startsOtherBlock(text: string): boolean {
  return FENCE_RE.test(text) || HEADING_RE.test(text) || HR_RE.test(text) || TABLE_RE.test(text) || HTML_RE.test(text) || QUOTE_RE.test(text)
}

/** Returns the index (exclusive) of the first line after the block that starts at `i`. */
function consume(lines: Line[], i: number): { kind: BlockKind; next: number } {
  const first = lines[i]!.text
  let m = FENCE_RE.exec(first)
  if (m) {
    const fence = m[1]!
    let j = i + 1
    while (j < lines.length) {
      const t = lines[j]!.text.trim()
      if (t.length >= fence.length && t[0] === fence[0] && /^(`+|~+)$/.test(t)) return { kind: 'code', next: j + 1 }
      j++
    }
    return { kind: 'code', next: j }
  }
  if (HEADING_RE.test(first)) return { kind: 'heading', next: i + 1 }
  if (HR_RE.test(first)) return { kind: 'hr', next: i + 1 }
  if (TABLE_RE.test(first)) {
    let j = i + 1
    while (j < lines.length && TABLE_RE.test(lines[j]!.text)) j++
    return { kind: 'table', next: j }
  }
  if (HTML_RE.test(first)) {
    let j = i + 1
    while (j < lines.length && !isBlank(lines[j]!)) j++
    return { kind: 'html', next: j }
  }
  if (QUOTE_RE.test(first)) {
    let j = i + 1
    while (j < lines.length && !isBlank(lines[j]!)) j++
    return { kind: 'quote', next: j }
  }
  if (LIST_RE.test(first)) {
    let j = i + 1
    let last = i // last line that belongs to the list
    while (j < lines.length) {
      const l = lines[j]!
      if (isBlank(l)) { j++; continue }
      const afterBlank = j > last + 1
      if (LIST_RE.test(l.text) || INDENTED_RE.test(l.text)) { last = j; j++; continue }
      // An unindented line right after a list line is a lazy continuation, unless it opens another block.
      if (!afterBlank && !startsOtherBlock(l.text)) { last = j; j++; continue }
      break
    }
    return { kind: 'list', next: last + 1 }
  }
  let j = i + 1
  while (j < lines.length) {
    const t = lines[j]!.text
    if (isBlank(lines[j]!)) break
    if (FENCE_RE.test(t) || HEADING_RE.test(t)) break
    m = /^ {0,3}(?:[-*+]|1[.)])[ \t]+\S/.exec(t)
    if (m) break
    j++
  }
  return { kind: 'paragraph', next: j }
}

export function splitBlocks(body: string): Block[] {
  const lines = toLines(body)
  const blocks: Block[] = []
  const seen = new Map<string, number>()
  let i = 0
  while (i < lines.length) {
    if (isBlank(lines[i]!)) { i++; continue }
    const { kind, next: consumed } = consume(lines, i)
    // An unclosed code fence runs to the end of the body and would swallow the trailing blank lines: the range rule excludes them.
    let next = consumed
    while (next - 1 > i && isBlank(lines[next - 1]!)) next--
    const start = lines[i]!.start
    const end = lines[next - 1]!.end
    const md = body.slice(start, end)
    const base = blockId(md)
    const n = (seen.get(base) ?? 0) + 1
    seen.set(base, n)
    blocks.push({ id: n === 1 ? base : `${base}-${n}`, kind, md, index: blocks.length, start, end })
    i = consumed
  }
  return blocks
}

export function imageId(src: string): string {
  return 'img-' + sha256Hex(src).slice(0, 12)
}

const MD_IMAGE_RE = /!\[([^\]\n]*)\]\(\s*(<[^>\n]*>|[^\s)]+)(?:\s+(?:"[^"\n]*"|'[^'\n]*'))?\s*\)/g
const HTML_IMG_RE = /<img\b[^>]*>/gi
const ATTR_RE = (name: string): RegExp => new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i')

/** Every image reference in the blocks, in document order (code blocks are skipped). */
export function imageRefs(blocks: Block[]): ImageRef[] {
  const out: ImageRef[] = []
  for (const b of blocks) {
    if (b.kind === 'code') continue
    const found: Array<{ pos: number; src: string; alt: string }> = []
    for (const m of b.md.matchAll(MD_IMAGE_RE)) {
      let src = m[2]!
      if (src.startsWith('<') && src.endsWith('>')) src = src.slice(1, -1)
      found.push({ pos: m.index ?? 0, src, alt: m[1] ?? '' })
    }
    for (const m of b.md.matchAll(HTML_IMG_RE)) {
      const tag = m[0]
      const s = ATTR_RE('src').exec(tag)
      if (!s) continue
      const a = ATTR_RE('alt').exec(tag)
      found.push({ pos: m.index ?? 0, src: s[1] ?? s[2] ?? '', alt: a ? (a[1] ?? a[2] ?? '') : '' })
    }
    found.sort((x, y) => x.pos - y.pos)
    for (const f of found) {
      if (f.src === '') continue
      out.push({ id: imageId(f.src), src: f.src, alt: f.alt, blockId: b.id })
    }
  }
  return out
}
