// Worst-case inputs for the mail-gate decision-time inventory and the ceiling tests (card 1af04dde / 08c4ad47, N1).
// The table is mail-gate-inputs.json; the python twin builder is mail_gate_inputs.py. Both must give the same text:
// `node tests/perf/mail-gate-inventory.mjs --check-builders` compares them. Text only: the gates read it, nothing runs it.
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
export const TABLE = JSON.parse(readFileSync(join(HERE, 'mail-gate-inputs.json'), 'utf-8'))
export const SIZES = TABLE.sizes
export const INPUT_IDS = TABLE.inputs.map((i) => i.id)

const nest = (open, close, depth, core) => open.repeat(depth) + core + close.repeat(depth)

function mcpJson(shape, n) {
  const head = '{"to":["a@fireeng.hu"],"subject":"Hi","body":"Hi"'
  if (shape === 'bigbody') return '{"to":["a@fireeng.hu"],"subject":"Hi","body":"' + 'a'.repeat(n) + '"}'
  if (shape === 'manage-bigbody') {
    return '{"operation":"send","draft":true,"to":"a@fireeng.hu","subject":"Hi","body":"' + 'a'.repeat(n) + '"}'
  }
  if (shape === 'bigbody-prose') {
    return '{"to":["a@fireeng.hu"],"subject":"Hi","body":"' + 'Szia, ez egy rendes mondat. '.repeat(Math.ceil(n / 28)) + '"}'
  }
  if (shape === 'manage-bigbody-prose') {
    return '{"operation":"send","draft":true,"to":"a@fireeng.hu","subject":"Hi","body":"' + 'Szia, ez egy rendes mondat. '.repeat(Math.ceil(n / 28)) + '"}'
  }
  if (shape === 'recipients') {
    const k = Math.ceil(n / 20)
    const to = Array.from({ length: k }, (_, i) => `"r${i}@fireeng.hu"`).join(',')
    return `{"to":[${to}],"subject":"Hi","body":"Hi"}`
  }
  if (shape === 'deepobj') return head + ',"extra":' + nest('{"a":', '}', Math.ceil(n / 6), '"x"') + '}'
  if (shape === 'deeparr') return head + ',"extra":' + nest('[', ']', Math.ceil(n / 2), '"x"') + '}'
  if (shape === 'manykeys') {
    const k = Math.ceil(n / 14)
    return head + ',"extra":{' + Array.from({ length: k }, (_, i) => `"k${i}":"v"`).join(',') + '}}'
  }
  throw new Error(`unknown mcp shape ${shape}`)
}

/** { id, kind: 'bash', command } or { id, kind: 'mcp', tool, json } for the table row `id` at about `size` characters. */
export function buildInput(id, size) {
  const row = TABLE.inputs.find((i) => i.id === id)
  if (!row) throw new Error(`unknown input id ${id}`)
  if (row.kind === 'mcp') return { id, kind: 'mcp', tool: row.tool, json: mcpJson(row.shape, size) }
  const body = size - row.p.length - row.s.length
  const k = Math.max(1, Math.ceil(body / (row.u.length + row.c.length)))
  return { id, kind: 'bash', command: row.p + row.u.repeat(k) + row.c.repeat(k) + row.s }
}

/** The text a twin is given: the command, or the tool input JSON text. */
export function inputText(input) {
  return input.kind === 'bash' ? input.command : input.json
}
