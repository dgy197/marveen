// One timing of the JS mail gate (scripts/email-send-gate.mjs) on one worst-case input. Text only: the gate reads the text.
// usage: node mail-gate-worker-js.mjs <input-id> <size> <function>     env MAIL_GATE_ROOT = a tree other than this checkout
// function: gateDecision | isSendInvocation | flattenSubstitutions | segmentsTokens | maskSubshellMarkers | wrapperDepthHit | scriptRunSends
// Prints one JSON line {id,size,fn,len,ms,verdict}; a throw is recorded as verdict {threw:<name>}.
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildInput } from './mail-gate-inputs.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(process.env.MAIL_GATE_ROOT || join(HERE, '..', '..'))
const [id, sizeArg, fn] = process.argv.slice(2)
const size = Number(sizeArg)
const gate = await import(pathToFileURL(join(ROOT, 'scripts', 'email-send-gate.mjs')).href)
const cwd = mkdtempSync(join(tmpdir(), 'mailgate-perf-'))
const input = buildInput(id, size)

function run() {
  if (input.kind === 'mcp') {
    if (fn !== 'gateDecision') return { skipped: true }
    return gate.gateDecision(input.tool, JSON.parse(input.json), () => true, cwd)
  }
  const cmd = input.command
  switch (fn) {
    case 'gateDecision': return gate.gateDecision('Bash', { command: cmd }, () => true, cwd)
    case 'isSendInvocation': return gate.isSendInvocation(cmd)
    case 'flattenSubstitutions': return gate.flattenSubstitutions(cmd).length
    case 'segmentsTokens': return gate.segmentsTokens(cmd).length
    case 'maskSubshellMarkers': return gate.maskSubshellMarkers(cmd).length
    case 'wrapperDepthHit': return gate.wrapperDepthHit(cmd)
    case 'scriptRunSends': return gate.scriptRunSends(cmd, cwd)
    default: throw new Error(`unknown function ${fn}`)
  }
}

const len = input.kind === 'bash' ? input.command.length : input.json.length
const t = performance.now()
let verdict
try { verdict = run() } catch (e) { verdict = { threw: (e && e.name) || 'Error' } }
const ms = Math.round(performance.now() - t)
console.log(JSON.stringify({ id, size, fn, len, ms, verdict }))
