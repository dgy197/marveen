// Deterministic plain text -> HTML for a mail body (card ff0a0d2a). Pure string
// in, string out: no Graph, no clock, no locale, no environment, no I/O, so
// the same text always gives the same bytes and another script can import it.
//
// `lines-v1` (the only mode today), applied to the body the CLI would send as
// it stands (already hash-checked for a --body-file; the subject is not
// rendered):
//   L1  a CR anywhere is refused.
//   L2  the body splits on LF only.
//   L3  a blank line (only U+0020 / U+0009, or empty) emits nothing; it only
//       closes a block (an open list). Leading, trailing and repeated blank
//       lines, and the final LF, add no output.
//   L4  a list line starts with exactly "- " (hyphen, space); its content is
//       line.slice(2), untrimmed, escaped. Consecutive list lines make ONE
//       <ul>; any other line or a blank line closes it. "-", "-x", " - x" and
//       "\t- x" are NOT list lines.
//   L5  every other non-blank line is one <p>; no trim (leading spaces are
//       collapsed by HTML itself, accepted and documented).
//   L6  escape exactly & < > " ' (the & first); everything else stays UTF-8.
//   L7  top-level elements joined by LF, no trailing LF, no html/body/div
//       wrapper, no <br>.
//   L8  an output with no element at all is refused.

export const RENDER_MODES = ['lines-v1'] as const

export type RenderMode = (typeof RENDER_MODES)[number]

export type RenderResult = { ok: true; html: string } | { ok: false; error: string }

const P_OPEN = '<p style="margin:0 0 12pt 0">'
const LI_OPEN = '<li style="margin:0 0 6pt 0">'

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

export function renderLinesV1(body: string): RenderResult {
  if (body.includes('\r')) {
    return { ok: false, error: 'the body contains a carriage return (CR), which the lines-v1 renderer refuses' }
  }
  const out: string[] = []
  let items: string[] | null = null
  const closeList = (): void => {
    if (items === null) return
    out.push(`<ul>\n${items.join('\n')}\n</ul>`)
    items = null
  }
  for (const line of body.split('\n')) {
    if (/^[ \t]*$/.test(line)) {
      closeList()
      continue
    }
    if (line.startsWith('- ')) {
      if (items === null) items = []
      items.push(`${LI_OPEN}${escapeHtml(line.slice(2))}</li>`)
      continue
    }
    closeList()
    out.push(`${P_OPEN}${escapeHtml(line)}</p>`)
  }
  closeList()
  if (out.length === 0) {
    return { ok: false, error: 'the body has no non-blank line, so the lines-v1 renderer has nothing to render' }
  }
  return { ok: true, html: out.join('\n') }
}
