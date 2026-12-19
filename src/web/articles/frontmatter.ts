// The blog frontmatter subset, parsed by hand (no YAML package, nothing evaluated):
//   key: plain scalar | "double quoted" | 'single quoted'
//   key: [a, b, "c"]                 inline array of scalars
//   tags:                            block list of scalars (only this key), "  - a"
//   A plain or quoted scalar may go on over lines indented more than its key (folded to one space).
//   forrasok:                        list of small mappings
//     - cim: "..."
//       url: https://...
// Everything is kept as a string (a boolean or a date stays its raw text). YAML
// anchors, aliases, tags, block scalars, flow mappings and merge keys are NOT
// supported: such a line makes the whole parse fail instead of being guessed at.

export type FmItem = Record<string, string>
export type FmValue = string | string[] | FmItem[]
export type FmData = Record<string, FmValue>

export type FrontmatterResult =
  | { ok: true; data: FmData; body: string; bodyOffset: number }
  | { ok: false; error: string; line: number }

const KEY_RE = /^([A-Za-z][A-Za-z0-9_]*):(?:[ \t]+(.*))?$/
const ITEM_START_RE = /^[ \t]+-[ \t]+([A-Za-z][A-Za-z0-9_]*):(?:[ \t]+(.*))?$/
const ITEM_KEY_RE = /^[ \t]+([A-Za-z][A-Za-z0-9_]*):(?:[ \t]+(.*))?$/
const LIST_KEYS = new Set(['forrasok'])
const MAX_LINES = 200

class FmError extends Error {
  constructor(message: string, public readonly line: number) { super(message) }
}

/** Value text -> scalar (plain, double quoted or single quoted). */
function parseScalar(raw: string, line: number): string {
  const v = raw.trim()
  if (v === '') return ''
  const first = v[0]!
  if (first === '"') return parseDoubleQuoted(v, line)
  if (first === "'") return parseSingleQuoted(v, line)
  if ('&*!|>{%@`'.includes(first)) throw new FmError('unsupported_yaml_construct', line)
  // A plain scalar ends at a ` #` comment, like in YAML.
  const cut = v.search(/[ \t]#/)
  const plain = (cut === -1 ? v : v.slice(0, cut)).trim()
  if (plain.startsWith('- ') || plain === '-' || plain.startsWith('? ')) throw new FmError('unsupported_yaml_construct', line)
  return plain
}

function parseDoubleQuoted(v: string, line: number): string {
  let out = ''
  let i = 1
  for (; i < v.length; i++) {
    const c = v[i]!
    if (c === '"') break
    if (c !== '\\') { out += c; continue }
    const n = v[++i]
    if (n === undefined) throw new FmError('bad_escape', line)
    if (n === '"' || n === '\\' || n === '/') out += n
    else if (n === 'n') out += '\n'
    else if (n === 't') out += '\t'
    else throw new FmError('bad_escape', line)
  }
  if (i >= v.length) throw new FmError('unterminated_quote', line)
  assertOnlyComment(v.slice(i + 1), line)
  return out
}

function parseSingleQuoted(v: string, line: number): string {
  let out = ''
  let i = 1
  for (; i < v.length; i++) {
    const c = v[i]!
    if (c === "'") {
      if (v[i + 1] === "'") { out += "'"; i++; continue }
      break
    }
    out += c
  }
  if (i >= v.length) throw new FmError('unterminated_quote', line)
  assertOnlyComment(v.slice(i + 1), line)
  return out
}

function assertOnlyComment(rest: string, line: number): void {
  const t = rest.trim()
  if (t !== '' && !t.startsWith('#')) throw new FmError('trailing_text_after_quote', line)
}

const indentOf = (t: string): number => t.length - t.trimStart().length

/** Index of the quote closing the quoted scalar `v` (opening quote at 0), or -1. */
function closingQuote(v: string): number {
  for (let i = 1; i < v.length; i++) {
    if (v[0] === '"' && v[i] === '\\') i++
    else if (v[i] === v[0]) {
      if (v[0] === "'" && v[i + 1] === "'") i++
      else return i
    }
  }
  return -1
}

/**
 * A scalar on line `i` (its key at column `col`) goes on over the following lines indented MORE than the key: a quoted
 * one until its closing quote, a plain one while such lines follow. Every line break with its blanks becomes ONE space.
 * A blank line inside the value is an error, never guessed at. Returns the value as one line and its last line index.
 */
function fold(lines: { text: string }[], i: number, col: number, first: string): { raw: string; last: number } {
  const quoted = first[0] === '"' || first[0] === "'"
  const plain = !quoted && first !== '' && first[0] !== '[' && !/[ \t]#/.test(first)
  let raw = first
  let last = i
  for (let j = i + 1; j < lines.length && (quoted ? closingQuote(raw) === -1 : plain); j++) {
    const t = lines[j]!.text
    const s = t.trim()
    if (s === '') {
      const nx = lines.slice(j).find((l) => l.text.trim() !== '')
      if (nx && indentOf(nx.text) > col) throw new FmError('empty_continuation_line', j + 1)
      break
    }
    if (indentOf(t) <= col || (!quoted && s.startsWith('#'))) break
    if (!quoted && /[ \t]#/.test(s)) throw new FmError('unsupported_yaml_construct', j + 1)
    raw += ' ' + s
    last = j
  }
  return { raw, last }
}

function parseInlineArray(raw: string, line: number): string[] {
  const v = raw.trim()
  // Drop a trailing ` # comment` after the closing bracket, never inside quotes.
  let end = -1
  let quote: string | null = null
  for (let i = 1; i < v.length; i++) {
    const c = v[i]!
    if (quote) {
      if (c === '\\' && quote === '"') i++
      else if (c === quote) quote = null
    } else if (c === '"' || c === "'") quote = c
    else if (c === '[' || c === '{') throw new FmError('nested_flow_collection', line)
    else if (c === ']') { end = i; break }
  }
  if (end === -1) throw new FmError('unterminated_array', line)
  assertOnlyComment(v.slice(end + 1), line)
  const inner = v.slice(1, end)
  const items: string[] = []
  let cur = ''
  quote = null
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i]!
    if (quote) {
      cur += c
      if (c === '\\' && quote === '"' && i + 1 < inner.length) cur += inner[++i]!
      else if (c === quote) quote = null
    } else if (c === '"' || c === "'") { quote = c; cur += c }
    else if (c === ',') { items.push(cur); cur = '' }
    else cur += c
  }
  if (quote) throw new FmError('unterminated_quote', line)
  if (cur.trim() !== '' || items.length > 0) items.push(cur)
  return items.map((it) => parseItem(it, line))
}

function parseItem(raw: string, line: number): string {
  const t = raw.trim()
  if (t === '') throw new FmError('empty_array_item', line)
  return parseScalar(t, line)
}

function parseValue(raw: string, line: number): string | string[] {
  const v = raw.trim()
  if (v.startsWith('[')) return parseInlineArray(v, line)
  return parseScalar(v, line)
}

export function parseFrontmatter(md: string): FrontmatterResult {
  try {
    return parse(md)
  } catch (e) {
    if (e instanceof FmError) return { ok: false, error: e.message, line: e.line }
    throw e
  }
}

function parse(md: string): FrontmatterResult {
  let pos = md.charCodeAt(0) === 0xfeff ? 1 : 0
  const lines: { text: string; end: number }[] = []
  // Walk the lines with their offsets: bodyOffset must index the ORIGINAL string (CRLF included).
  while (pos <= md.length && lines.length <= MAX_LINES) {
    const nl = md.indexOf('\n', pos)
    const lineEnd = nl === -1 ? md.length : nl
    let text = md.slice(pos, lineEnd)
    if (text.endsWith('\r')) text = text.slice(0, -1)
    lines.push({ text, end: nl === -1 ? md.length : nl + 1 })
    if (nl === -1) break
    pos = nl + 1
    if (lines.length > 1 && text.trimEnd() === '---') break
  }
  if (lines.length === 0 || lines[0]!.text.trimEnd() !== '---') throw new FmError('no_frontmatter', 1)

  const data: FmData = {}
  let closed = -1
  let listKey: string | null = null
  let item: FmItem | null = null
  let i = 1
  const take = (rest: string, col: number): string => { const f = fold(lines, i, col, rest.trim()); i = f.last; return f.raw }
  for (; i < lines.length; i++) {
    const text = lines[i]!.text
    const lineNo = i + 1
    if (text.trimEnd() === '---') { closed = i; break }
    if (text.trim() === '' || text.trimStart().startsWith('#')) continue
    if (/^[ \t]/.test(text)) {
      if (!listKey) throw new FmError('unexpected_indent', lineNo)
      if (listKey === 'tags') {
        const t = /^[ \t]+-[ \t]+(.*)$/.exec(text)
        if (!t) throw new FmError('unexpected_indent', lineNo)
        const v = take(t[1]!, text.indexOf('-'))
        // A plain item that reads as a mapping or a flow list is not a scalar.
        if (!/^["']/.test(v) && /^\[|:([ \t]|$)/.test(v)) throw new FmError('unsupported_list_syntax', lineNo)
        if (data['tags'] === '') data['tags'] = []
        ;(data['tags'] as string[]).push(parseItem(v, lineNo))
        continue
      }
      const start = ITEM_START_RE.exec(text)
      const cont = start ? null : ITEM_KEY_RE.exec(text)
      if (start) {
        item = {}
        ;(data[listKey] as FmItem[]).push(item)
        setItemField(item, start[1]!, take(start[2] ?? '', text.indexOf(start[1]! + ':')), lineNo)
      } else if (cont && item) {
        setItemField(item, cont[1]!, take(cont[2] ?? '', text.indexOf(cont[1]! + ':')), lineNo)
      } else {
        throw new FmError('unsupported_list_syntax', lineNo)
      }
      continue
    }
    const m = KEY_RE.exec(text)
    if (!m) throw new FmError('bad_line', lineNo)
    const key = m[1]!
    if (Object.prototype.hasOwnProperty.call(data, key)) throw new FmError('duplicate_key', lineNo)
    listKey = null
    item = null
    const rest = (m[2] ?? '').trim()
    if (rest === '' && LIST_KEYS.has(key)) {
      data[key] = []
      listKey = key
      continue
    }
    data[key] = parseValue(take(rest, 0), lineNo)
    if (rest === '' && key === 'tags') listKey = key
  }
  if (closed === -1) throw new FmError('unterminated_frontmatter', lines.length)
  const bodyOffset = lines[closed]!.end
  return { ok: true, data, body: md.slice(bodyOffset), bodyOffset }
}

function setItemField(item: FmItem, key: string, raw: string, line: number): void {
  if (Object.prototype.hasOwnProperty.call(item, key)) throw new FmError('duplicate_key', line)
  const v = parseValue(raw, line)
  if (Array.isArray(v)) throw new FmError('unsupported_list_syntax', line)
  item[key] = v
}

export interface FmScalarRange {
  /** Character offsets of the RAW value text in the markdown string (quotes included), end exclusive. */
  start: number
  end: number
  raw: string
}

/** True when `raw` (trimmed) is one complete single-line scalar with nothing, not even a comment, after it. */
function isBareScalar(raw: string): boolean {
  const first = raw[0]
  if (first === '"' || first === "'") {
    for (let i = 1; i < raw.length; i++) {
      const c = raw[i]!
      if (first === '"' && c === '\\') { i++; continue }
      if (c !== first) continue
      if (first === "'" && raw[i + 1] === "'") { i++; continue }
      return i === raw.length - 1
    }
    return false
  }
  if (first === undefined || '&*!|>{%@`['.includes(first)) return false
  return !/[ \t]#/.test(raw) && !/^(?:-(?:[ \t]|$)|\?[ \t])/.test(raw)
}

/**
 * Where the value of each wanted top-level key sits, for the keys that occur exactly once and hold one
 * non-empty scalar (plain, "double" or 'single' quoted, on one or more lines: the range spans all of them) with no trailing comment. Any other key
 * is simply absent from the result: the caller must never guess a range for it.
 */
export function fmScalarRanges(md: string, keys: readonly string[]): Record<string, FmScalarRange> {
  const out: Record<string, FmScalarRange> = {}
  const seen = new Map<string, number>()
  let pos = md.charCodeAt(0) === 0xfeff ? 1 : 0
  let first = true
  let n = 0
  const lines = md.split('\n').map((t) => ({ text: t.replace(/\r$/, '') }))
  while (pos <= md.length) {
    const nl = md.indexOf('\n', pos)
    const lineEnd = nl === -1 ? md.length : nl
    const text = md.slice(pos, lineEnd).replace(/\r$/, '')
    if (first) {
      if (text.trimEnd() !== '---') return {}
      first = false
    } else {
      if (text.trimEnd() === '---') break
      const m = /^([A-Za-z][A-Za-z0-9_]*):(?:([ \t]+)(.*))?$/.exec(text)
      if (m && keys.includes(m[1]!)) {
        seen.set(m[1]!, (seen.get(m[1]!) ?? 0) + 1)
        let f: { raw: string; last: number } | null = null
        try { f = fold(lines, n, 0, (m[3] ?? '').trim()) } catch (e) { if (!(e instanceof FmError)) throw e }
        if (f && isBareScalar(f.raw)) {
          const start = pos + m[1]!.length + 1 + m[2]!.length
          let at = pos
          for (let k = n; k < f.last; k++) at = md.indexOf('\n', at) + 1
          const end = at + lines[f.last]!.text.trimEnd().length
          out[m[1]!] = { start, end, raw: md.slice(start, end) }
        }
      }
    }
    if (nl === -1) break
    pos = nl + 1
    n++
  }
  for (const [k, c] of seen) if (c > 1) delete out[k]
  return out
}

/** A frontmatter value as a string, or undefined when it is missing or not a scalar. */
export function fmString(data: FmData, key: string): string | undefined {
  const v = data[key]
  return typeof v === 'string' ? v : undefined
}
