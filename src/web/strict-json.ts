// Strict checks for a payment action_payload (card 909093ea, a6eafcad BE nit B2).
// JSON.parse keeps the last of two equal keys and says nothing about invisible characters, so the
// text the owner reads can differ from the value that is approved. Both helpers expect text that
// JSON.parse has already accepted.

/** Dotted path of the first object holding a duplicate key (decoded keys compared), or null. */
export function findDuplicateKey(text: string): string | null {
  let i = 0
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++ }
  const str = (): string => {
    const start = i
    i++ // opening quote
    while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1
    i++
    return JSON.parse(text.slice(start, i)) as string
  }
  const value = (path: string): string | null => {
    ws()
    const c = text[i]
    if (c === '{') {
      i++
      const seen = new Set<string>()
      ws()
      if (text[i] === '}') { i++; return null }
      for (;;) {
        ws()
        const key = str()
        if (seen.has(key)) return path === '' ? key : `${path}.${key}`
        seen.add(key)
        ws(); i++ // colon
        const dup = value(path === '' ? key : `${path}.${key}`)
        if (dup !== null) return dup
        ws()
        if (text[i++] === '}') return null
      }
    }
    if (c === '[') {
      i++
      ws()
      if (text[i] === ']') { i++; return null }
      for (let n = 0; ; n++) {
        const dup = value(`${path}[${n}]`)
        if (dup !== null) return dup
        ws()
        if (text[i++] === ']') return null
      }
    }
    if (c === '"') { str(); return null }
    while (i < text.length && !',]} \t\n\r'.includes(text[i])) i++ // number, true, false, null
    return null
  }
  return value('')
}

const CF = /\p{Cf}/u

function decodedHasCf(v: unknown): boolean {
  if (typeof v === 'string') return CF.test(v)
  if (Array.isArray(v)) return v.some(decodedHasCf)
  if (typeof v === 'object' && v !== null) {
    return Object.entries(v).some(([k, x]) => CF.test(k) || decodedHasCf(x))
  }
  return false
}

/** True when the raw text, or any decoded key or string in it, holds a Unicode Cf (format/bidi/zero-width) character. */
export function hasFormatChars(rawText: string, parsed: unknown): boolean {
  return CF.test(rawText) || decodedHasCf(parsed)
}
