import { imageId, type Block } from './blocks.js'

// Block -> HTML for the article review page. Escape-first: every piece of text is
// entity-decoded once and then escaped, and the only markup in the output is
// markup this file writes itself. The markdown inline grammar is fixed (**b**,
// *i*, `code`, [text](href), ![alt](src)); raw HTML blocks go through a tag
// tokenizer with an allowlist of tags and attributes. Anything else is shown as
// escaped text or dropped. Image srcs are NEVER passed through: an image is
// looked up by its id (the same id blocks.ts gives it) and rendered with the
// asset endpoint URL, or as a placeholder.

export interface RenderImage {
  /** An http(s) image: never fetched, shown as a placeholder. */
  external: boolean
  /** The file could not be read from the commit. */
  missing: boolean
}

export interface RenderContext {
  images: ReadonlyMap<string, RenderImage>
  /** URL of the asset endpoint for an image id (server generated). */
  assetUrl: (imageId: string) => string
}

const INLINE_MAX = 20_000
const INLINE_DEPTH_MAX = 4
const LIST_DEPTH_MAX = 6
const TABLE_ROWS_MAX = 500
const TABLE_COLS_MAX = 30
const TAG_STACK_MAX = 50
const TAG_LENGTH_MAX = 4000
const ATTRS_MAX = 20
const BLOCK_MAX = 200_000

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
}

const NAMED_ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }

/** A fixed set of entities (named amp/lt/gt/quot/apos/nbsp and numeric ones, each ended by `;`). Result is plain text, to be escaped. */
export function decodeEntities(s: string): string {
  return s.replace(/&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z]{2,6}));/g, (m, dec: string | undefined, hex: string | undefined, name: string | undefined) => {
    if (name !== undefined) return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, name) ? NAMED_ENTITIES[name]! : m
    const cp = dec !== undefined ? Number(dec) : parseInt(hex!, 16)
    if (!Number.isInteger(cp) || cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return '�'
    return String.fromCodePoint(cp)
  })
}

/**
 * The href/link rule, applied AFTER entity decoding: a strict prefix allowlist
 * (https:, http:, mailto:, a root-relative path, a fragment). Whitespace, control
 * characters and backslashes anywhere reject the value, which also closes the
 * tab/newline-split scheme tricks. Returns the decoded value, or null.
 */
export function safeHref(raw: string): string | null {
  const v = decodeEntities(raw).trim()
  if (v.length === 0 || v.length > 2000) return null
  // eslint-disable-next-line no-control-regex
  if (/[\u0000- \u007f-\u009f\\]/.test(v)) return null
  if (!/^(?:https?:\/\/|mailto:|#|\/(?!\/))/i.test(v)) return null
  return v
}

const textOut = (s: string): string => escapeHtml(decodeEntities(s)).replace(/ {2,}\n/g, '<br>\n')

function imagePlaceholder(alt: string, info: RenderImage | undefined): string {
  const label = alt ? `: ${escapeHtml(decodeEntities(alt))}` : ''
  if (info?.external) return `<span class="ab-img-external">[külső kép${label}]</span>`
  return `<span class="ab-img-missing">[kép${label}]</span>`
}

function renderImage(rawSrc: string, alt: string, ctx: RenderContext, extra: { width?: string; height?: string } = {}): string {
  const id = imageId(rawSrc)
  const info = ctx.images.get(id)
  if (!info || info.external || info.missing) return imagePlaceholder(alt, info)
  const dims = (extra.width ? ` width="${extra.width}"` : '') + (extra.height ? ` height="${extra.height}"` : '')
  return `<img src="${escapeHtml(ctx.assetUrl(id))}" alt="${escapeHtml(decodeEntities(alt))}"${dims} loading="lazy" data-image="${escapeHtml(id)}">`
}

// Same shape as blocks.ts MD_IMAGE_RE, so an image gets the id imageRefs gave it.
const MD_IMAGE_Y = /!\[([^\]\n]*)\]\(\s*(<[^>\n]*>|[^\s)]+)(?:\s+(?:"[^"\n]*"|'[^'\n]*'))?\s*\)/y
const MD_LINK_Y = /\[((?:[^\[\]\\\n]|\\.){0,500})\]\(\s*(<[^>\n]*>|[^\s)]+)(?:\s+(?:"[^"\n]*"|'[^'\n]*'))?\s*\)/y

function unangle(dest: string): string {
  return dest.startsWith('<') && dest.endsWith('>') ? dest.slice(1, -1) : dest
}

function emphasisEnd(src: string, from: number, marker: '*' | '**'): number {
  let j = from
  for (;;) {
    j = src.indexOf(marker, j)
    if (j === -1) return -1
    const before = src[j - 1]
    const after = src[j + marker.length]
    const spaced = before === undefined || /\s/.test(before)
    if (marker === '**') {
      if (j > from && !spaced) return j
    } else if (j > from && !spaced && before !== '*' && after !== '*') {
      return j
    }
    j += 1
  }
}

/** The fixed inline grammar. `inLink`: a link text may not contain another link. */
function renderInline(src: string, ctx: RenderContext, depth = 0, inLink = false): string {
  if (src.length > INLINE_MAX || depth > INLINE_DEPTH_MAX) return textOut(src)
  let out = ''
  let text = ''
  const flush = (): void => { if (text) { out += textOut(text); text = '' } }
  let i = 0
  while (i < src.length) {
    const c = src[i]!
    if (c === '\\' && i + 1 < src.length && /[!-/:-@[-`{-~]/.test(src[i + 1]!)) {
      text += src[i + 1]!
      i += 2
      continue
    }
    if (c === '`') {
      let n = 1
      while (src[i + n] === '`') n++
      const fence = '`'.repeat(n)
      const j = src.indexOf(fence, i + n)
      if (j !== -1) {
        let inner = src.slice(i + n, j)
        if (inner.length > 2 && inner.startsWith(' ') && inner.endsWith(' ')) inner = inner.slice(1, -1)
        flush()
        out += `<code>${escapeHtml(inner)}</code>`
        i = j + n
        continue
      }
      text += fence
      i += n
      continue
    }
    if (c === '!' && src[i + 1] === '[') {
      MD_IMAGE_Y.lastIndex = i
      const m = MD_IMAGE_Y.exec(src)
      if (m) {
        flush()
        out += renderImage(unangle(m[2]!), m[1] ?? '', ctx)
        i += m[0].length
        continue
      }
    }
    if (c === '[' && !inLink) {
      MD_LINK_Y.lastIndex = i
      const m = MD_LINK_Y.exec(src)
      if (m) {
        flush()
        const href = safeHref(unangle(m[2]!))
        const inner = renderInline(m[1] ?? '', ctx, depth + 1, true)
        out += href ? `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${inner}</a>` : inner
        i += m[0].length
        continue
      }
    }
    if (c === '*') {
      if (src[i + 1] === '*' && src[i + 2] !== undefined && !/\s/.test(src[i + 2]!)) {
        const j = emphasisEnd(src, i + 2, '**')
        if (j !== -1) {
          flush()
          out += `<strong>${renderInline(src.slice(i + 2, j), ctx, depth + 1, inLink)}</strong>`
          i = j + 2
          continue
        }
      } else if (src[i + 1] !== undefined && src[i + 1] !== '*' && !/\s/.test(src[i + 1]!)) {
        const j = emphasisEnd(src, i + 1, '*')
        if (j !== -1) {
          flush()
          out += `<em>${renderInline(src.slice(i + 1, j), ctx, depth + 1, inLink)}</em>`
          i = j + 1
          continue
        }
      }
    }
    text += c
    i++
  }
  flush()
  return out
}

// --- markdown blocks ------------------------------------------------------

const LIST_ITEM_RE = /^( *)([-*+]|\d{1,9}[.)])(?:[ \t]+(.*))?$/
const TABLE_SEP_CELL_RE = /^:?-+:?$/

function renderList(lines: string[], ctx: RenderContext, depth: number): string {
  const first = LIST_ITEM_RE.exec(lines[0] ?? '')
  if (!first || depth > LIST_DEPTH_MAX) return `<p>${renderInline(lines.map((l) => l.trim()).join('\n'), ctx)}</p>`
  const base = first[1]!.length
  const ordered = /\d/.test(first[2]![0]!)
  const start = ordered ? parseInt(first[2]!, 10) : 1
  const items: Array<{ text: string[]; sub: string[] }> = []
  for (const line of lines) {
    if (line.trim() === '') continue
    const m = LIST_ITEM_RE.exec(line)
    const cur = items[items.length - 1]
    if (m && m[1]!.length < base + 2) {
      items.push({ text: [m[3] ?? ''], sub: [] })
    } else if (!cur) {
      items.push({ text: [line.trim()], sub: [] })
    } else if (m || (cur.sub.length > 0 && /^ {2,}/.test(line))) {
      cur.sub.push(line)
    } else {
      cur.text.push(line.trim())
    }
  }
  const tag = ordered ? 'ol' : 'ul'
  const startAttr = ordered && Number.isSafeInteger(start) && start !== 1 ? ` start="${start}"` : ''
  const body = items
    .map((it) => `<li>${renderInline(it.text.join('\n'), ctx)}${it.sub.length ? renderList(it.sub, ctx, depth + 1) : ''}</li>`)
    .join('')
  return `<${tag}${startAttr}>${body}</${tag}>`
}

function splitRow(line: string): string[] {
  let s = line.trim()
  if (s.startsWith('|')) s = s.slice(1)
  const cells: string[] = []
  let cur = ''
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!
    if (c === '\\' && s[i + 1] === '|') { cur += '|'; i++; continue }
    if (c === '|') { cells.push(cur.trim()); cur = ''; continue }
    cur += c
  }
  if (cur.trim() !== '' || cells.length === 0) cells.push(cur.trim())
  return cells.slice(0, TABLE_COLS_MAX)
}

function renderTable(lines: string[], ctx: RenderContext): string {
  const rows = lines.slice(0, TABLE_ROWS_MAX).map(splitRow)
  let header: string[] | null = null
  let aligns: Array<'left' | 'center' | 'right' | null> = []
  let body = rows
  if (rows.length >= 2 && rows[1]!.length > 0 && rows[1]!.every((c) => TABLE_SEP_CELL_RE.test(c))) {
    header = rows[0]!
    aligns = rows[1]!.map((c) => (c.startsWith(':') && c.endsWith(':') ? 'center' : c.endsWith(':') ? 'right' : c.startsWith(':') ? 'left' : null))
    body = rows.slice(2)
  }
  const cell = (tag: 'th' | 'td', text: string, idx: number): string => {
    const a = aligns[idx]
    return `<${tag}${a ? ` style="text-align:${a}"` : ''}>${renderInline(text, ctx)}</${tag}>`
  }
  const head = header ? `<thead><tr>${header.map((t, i) => cell('th', t, i)).join('')}</tr></thead>` : ''
  const rowsHtml = body.map((r) => `<tr>${r.map((t, i) => cell('td', t, i)).join('')}</tr>`).join('')
  return `<table>${head}<tbody>${rowsHtml}</tbody></table>`
}

function renderCode(lines: string[]): string {
  const open = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(lines[0] ?? '')
  const fence = open?.[1] ?? '```'
  const info = (open?.[2] ?? '').trim().split(/\s+/)[0] ?? ''
  const content: string[] = []
  for (let j = 1; j < lines.length; j++) {
    const t = lines[j]!.trim()
    if (t.length >= fence.length && t[0] === fence[0] && /^(`+|~+)$/.test(t)) break
    content.push(lines[j]!)
  }
  const cls = /^[A-Za-z0-9_+-]{1,20}$/.test(info) ? ` class="language-${info}"` : ''
  return `<pre><code${cls}>${escapeHtml(content.join('\n'))}</code></pre>`
}

// --- raw HTML blocks ------------------------------------------------------

const ALLOWED_TAGS = new Set(['figure', 'figcaption', 'img', 'a', 'div', 'p', 'br', 'em', 'strong'])
const VOID_TAGS = new Set(['img', 'br'])

interface ParsedTag {
  name: string
  closing: boolean
  selfClose: boolean
  attrs: Array<[string, string]>
  end: number
}

const TAG_NAME_Y = /<(\/?)([A-Za-z][A-Za-z0-9]{0,15})(?![A-Za-z0-9])/y
const ATTR_NAME_Y = /[^\s"'<>\/=]+/y
const ATTR_VALUE_Y = /[^\s"'=<>`]+/y
const WS_Y = /[ \t\r\n]*/y

/** The tag at src[lt], or null when it is malformed (no `>`, a stray quote or `<` inside, too long). */
function parseTag(src: string, lt: number): ParsedTag | null {
  TAG_NAME_Y.lastIndex = lt
  const nm = TAG_NAME_Y.exec(src)
  if (!nm) return null
  const closing = nm[1] === '/'
  const name = nm[2]!.toLowerCase()
  let pos = lt + nm[0].length
  const attrs: Array<[string, string]> = []
  const skipWs = (): void => { WS_Y.lastIndex = pos; pos += WS_Y.exec(src)![0].length }
  for (;;) {
    if (pos - lt > TAG_LENGTH_MAX) return null
    skipWs()
    const ch = src[pos]
    if (ch === undefined) return null
    if (ch === '>') return { name, closing, selfClose: false, attrs, end: pos + 1 }
    if (ch === '/') {
      if (src[pos + 1] === '>') return { name, closing, selfClose: true, attrs, end: pos + 2 }
      pos++
      continue
    }
    ATTR_NAME_Y.lastIndex = pos
    const an = ATTR_NAME_Y.exec(src)
    if (!an) return null
    pos += an[0].length
    let value = ''
    skipWs()
    if (src[pos] === '=') {
      pos++
      skipWs()
      const q = src[pos]
      if (q === '"' || q === "'") {
        const close = src.indexOf(q, pos + 1)
        if (close === -1) return null
        value = src.slice(pos + 1, close)
        pos = close + 1
      } else {
        ATTR_VALUE_Y.lastIndex = pos
        const av = ATTR_VALUE_Y.exec(src)
        if (!av) return null
        value = av[0]
        pos += av[0].length
      }
    }
    if (attrs.length >= ATTRS_MAX) return null
    attrs.push([an[0].toLowerCase(), value])
  }
}

function attrOf(attrs: Array<[string, string]>, name: string): string | undefined {
  return attrs.find(([n]) => n === name)?.[1]
}

function openTagHtml(tag: ParsedTag, ctx: RenderContext): string {
  const { name, attrs } = tag
  if (name === 'img') {
    const src = attrOf(attrs, 'src')
    const alt = attrOf(attrs, 'alt') ?? ''
    if (src === undefined) return imagePlaceholder(alt, undefined)
    const dim = (n: string): string | undefined => {
      const v = attrOf(attrs, n)
      return v !== undefined && /^\d{1,4}$/.test(v.trim()) ? v.trim() : undefined
    }
    const w = dim('width')
    const h = dim('height')
    return renderImage(src, alt, ctx, { ...(w ? { width: w } : {}), ...(h ? { height: h } : {}) })
  }
  if (name === 'a') {
    const href = safeHref(attrOf(attrs, 'href') ?? '')
    const titleRaw = attrOf(attrs, 'title')
    const title = titleRaw !== undefined ? decodeEntities(titleRaw).slice(0, 300) : undefined
    return `<a${href ? ` href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer"` : ''}${title ? ` title="${escapeHtml(title)}"` : ''}>`
  }
  if (name === 'div') {
    const cls = decodeEntities(attrOf(attrs, 'class') ?? '').trim()
    return /^[A-Za-z0-9_ -]{1,100}$/.test(cls) ? `<div class="${escapeHtml(cls)}">` : '<div>'
  }
  return `<${name}>`
}

function renderHtml(src: string, ctx: RenderContext): string {
  let out = ''
  const stack: string[] = []
  const closeDownTo = (idx: number): void => { while (stack.length > idx) out += `</${stack.pop()!}>` }
  let i = 0
  while (i < src.length) {
    const lt = src.indexOf('<', i)
    if (lt === -1) { out += textOut(src.slice(i)); break }
    if (lt > i) out += textOut(src.slice(i, lt))
    if (src.startsWith('<!--', lt)) {
      const e = src.indexOf('-->', lt + 4)
      const end = e === -1 ? src.length : e + 3
      out += escapeHtml(src.slice(lt, end))
      i = end
      continue
    }
    const tag = parseTag(src, lt)
    if (!tag) { out += '&lt;'; i = lt + 1; continue }
    i = tag.end
    if (!ALLOWED_TAGS.has(tag.name)) { out += escapeHtml(src.slice(lt, tag.end)); continue }
    if (tag.closing) {
      const idx = stack.lastIndexOf(tag.name)
      if (idx !== -1) closeDownTo(idx)
      continue
    }
    if (VOID_TAGS.has(tag.name)) { out += tag.name === 'br' ? '<br>' : openTagHtml(tag, ctx); continue }
    if (stack.length >= TAG_STACK_MAX) { out += escapeHtml(src.slice(lt, tag.end)); continue }
    if (tag.name === 'a') { const a = stack.lastIndexOf('a'); if (a !== -1) closeDownTo(a) }
    out += openTagHtml(tag, ctx)
    if (tag.selfClose) out += `</${tag.name}>`
    else stack.push(tag.name)
  }
  closeDownTo(0)
  return out
}

// --- entry points ---------------------------------------------------------

function renderInner(block: Block, ctx: RenderContext): string {
  const md = block.md.replace(/\r\n?/g, '\n')
  if (md.length > BLOCK_MAX) return `<pre class="ab-raw">${escapeHtml(md.slice(0, BLOCK_MAX))}</pre>`
  const lines = md.split('\n')
  switch (block.kind) {
    case 'hr':
      return '<hr>'
    case 'heading': {
      const m = /^ {0,3}(#{1,6})(.*)$/.exec(lines[0] ?? '')
      const level = m ? m[1]!.length : 2
      let rest = (m?.[2] ?? '').replace(/^[ \t]+/, '').replace(/[ \t]+#+[ \t]*$/, '').replace(/[ \t]+$/, '')
      if (/^#+$/.test(rest)) rest = ''
      return `<h${level}>${renderInline(rest, ctx)}</h${level}>`
    }
    case 'list':
      return renderList(lines.map((l) => l.replace(/^\t+/, (t) => '    '.repeat(t.length))), ctx, 0)
    case 'table':
      return renderTable(lines, ctx)
    case 'html':
      return renderHtml(md, ctx)
    case 'code':
      return renderCode(lines)
    case 'quote':
      return `<blockquote><p>${renderInline(lines.map((l) => l.replace(/^ {0,3}> ?/, '')).join('\n').trim(), ctx)}</p></blockquote>`
    default:
      return `<p>${renderInline(lines.map((l) => l.replace(/^[ \t]+/, '')).join('\n').trim(), ctx)}</p>`
  }
}

/** One block as `<section class="ab" data-block="<id>">...</section>`. */
export function renderBlock(block: Block, ctx: RenderContext): string {
  return `<section class="ab" data-block="${escapeHtml(block.id)}">${renderInner(block, ctx)}</section>`
}
