// Card 1af04dde (JS twin): gate decision time on one unit repeated to a size, the shape of the 11-08 / 11-15 H1-H4
// measurements ("(" 50 KB took 16.6 s, "$((" 15.2 s). Text only: the gate reads the text, nothing runs it.
// usage: node mail-gate-repeat-js.mjs <unit as a JSON string> <size>     env MAIL_GATE_ROOT = a tree other than this checkout
// Prints one JSON line {unit,size,len,ms,verdict}.
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(process.env.MAIL_GATE_ROOT || join(HERE, '..', '..'))
const unit = JSON.parse(process.argv[2])
const size = Number(process.argv[3])
const gate = await import(pathToFileURL(join(ROOT, 'scripts', 'email-send-gate.mjs')).href)
const cwd = mkdtempSync(join(tmpdir(), 'mailgate-rep-'))
const cmd = unit.repeat(Math.max(1, Math.ceil(size / unit.length)))
const t = performance.now()
let verdict
try { verdict = gate.gateDecision('Bash', { command: cmd }, () => true, cwd) } catch (e) { verdict = { threw: (e && e.name) || 'Error' } }
const ms = Math.round(performance.now() - t)
console.log(JSON.stringify({ unit, size, len: cmd.length, ms, verdict }))
