#!/usr/bin/env node
// Card 8bf2b58e (S2a): the measuring tool of the signed-reads shadow period (VAULT_SIGNED_READS, card 646f3f37).
// Reads the dashboard log, takes the `vault-read` audit lines (src/web/vault-acl.ts logVaultRead) and prints a table of
// them grouped by sig, signed agent, principal, caller label, claimed agent, channel and secret id, with counts and the
// first and last time, then one final line: "unsigned callers: N" (distinct principal/caller/claimed triples among the
// reads whose sig is bare, claimed_unsigned, invalid or mismatch). Enforce is switched on only when that number is 0 over
// the whole measuring window.
//
// Usage: node scripts/vault-sig-report.mjs [log-file] [--since 7d|36h]
//   log-file  default: <install root>/store/dashboard.log (the file the LaunchAgent's stdout goes to). The logger writes
//             to stdout only; the file is whatever the service manager redirects it to, so pass the path if yours differs.
//   --since   only lines newer than N days (Nd) or hours (Nh).
//
// Two line shapes are read: pino JSON (NODE_ENV=production) and the pino-pretty block of the default setup (a header line
// "[time] INFO (pid): vault: secret value read" followed by indented `key: value` lines; ANSI colours are stripped).
// Only the grouped fields are ever printed, each cut to a safe charset and length: never the rest of the line, never a
// value, a token or a key (the audit line holds none, and this reader would not print them if it did).
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SIG_ORDER = ['bare', 'claimed_unsigned', 'invalid', 'mismatch', 'signed', 'agent_token', 'session', 'device', 'federation']
const UNSIGNED = new Set(['bare', 'claimed_unsigned', 'invalid', 'mismatch'])
const ANSI_RE = /\u001b\[[0-9;]*[A-Za-z]/g
const HEADER_RE = /^\[([^\]]+)\]\s+\w+\s+\([^)]*\):\s+vault: secret value read\s*$/
const FIELD_RE = /^\s+([A-Za-z_][A-Za-z0-9_]*):\s?(.*)$/

function clean(value, max = 64) {
  if (value === null || value === undefined) return '-'
  const s = String(value)
  if (s === '') return '-'
  return s.slice(0, max).replace(/[^A-Za-z0-9._:@/+=-]/g, '?')
}

// "2026-11-17 18:22:55.123 +0100" -> "2026-11-17T18:22:55.123+01:00" (unparseable text is kept as is, cut and cleaned).
function prettyTime(raw) {
  const m = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?: ([+-]\d{2})(\d{2}))?$/.exec(raw.trim())
  if (!m) return raw.trim().slice(0, 40)
  return `${m[1]}T${m[2]}${m[3] ? `${m[3]}:${m[4]}` : ''}`
}

function jsonTime(t) {
  if (typeof t === 'number' && Number.isFinite(t)) return new Date(t).toISOString()
  if (typeof t === 'string') return t.slice(0, 40)
  return '-'
}

function parseValue(raw) {
  const t = raw.trim()
  try { return JSON.parse(t) } catch { return t }
}

function timeMs(iso) {
  const ms = Date.parse(iso)
  return Number.isFinite(ms) ? ms : null
}

// Every vault-read record of the log text, in order: { time, fields }.
export function parseVaultReads(text) {
  const out = []
  let block = null
  const flush = () => { if (block) { out.push(block); block = null } }
  for (const rawLine of text.split('\n')) {
    const line = rawLine.replace(ANSI_RE, '').replace(/\r$/, '')
    if (line.startsWith('{')) {
      flush()
      let o
      try { o = JSON.parse(line) } catch { continue }
      if (o && typeof o === 'object' && o.event === 'vault-read') out.push({ time: jsonTime(o.time), fields: o })
      continue
    }
    const h = HEADER_RE.exec(line)
    if (h) { flush(); block = { time: prettyTime(h[1]), fields: {} }; continue }
    if (block) {
      const f = FIELD_RE.exec(line)
      if (f) { block.fields[f[1]] = parseValue(f[2]); continue }
      flush()
    }
  }
  flush()
  return out.filter((r) => r.fields.event === 'vault-read')
}

export function buildReport(reads, { sinceMs = null } = {}) {
  const groups = new Map()
  const unsignedCallers = new Set()
  let total = 0
  let unsignedReads = 0
  for (const { time, fields: f } of reads) {
    if (sinceMs !== null) {
      const t = timeMs(time)
      if (t !== null && t < sinceMs) continue
    }
    total++
    const sig = clean(f.sig, 24)
    const row = {
      sig,
      signed: clean(f.signed_agent),
      principal: clean(f.principal),
      caller: clean(f.caller),
      claimed: clean(f.claimed),
      channel: clean(f.channel, 16),
      id: clean(f.id, 200),
    }
    if (UNSIGNED.has(sig)) {
      unsignedReads++
      unsignedCallers.add(`${row.principal}|${row.caller}|${row.claimed}`)
    }
    const key = [row.sig, row.signed, row.principal, row.caller, row.claimed, row.channel, row.id].join('\u0000')
    const g = groups.get(key)
    if (g) { g.count++; g.last = time } else groups.set(key, { ...row, count: 1, first: time, last: time })
  }
  const rank = (s) => { const i = SIG_ORDER.indexOf(s); return i === -1 ? SIG_ORDER.length : i }
  const rows = [...groups.values()].sort((a, b) => rank(a.sig) - rank(b.sig) || b.count - a.count || a.id.localeCompare(b.id))
  return { rows, total, unsignedReads, unsignedCallers: unsignedCallers.size }
}

export function formatReport(report) {
  const head = ['sig', 'signed_as', 'principal', 'caller', 'claimed', 'channel', 'secret_id', 'count', 'first', 'last']
  const body = report.rows.map((r) => [r.sig, r.signed, r.principal, r.caller, r.claimed, r.channel, r.id, String(r.count), r.first, r.last])
  const widths = head.map((h, i) => Math.max(h.length, ...body.map((r) => r[i].length)))
  const fmt = (cells) => cells.map((c, i) => c.padEnd(widths[i])).join('  ').trimEnd()
  const lines = [fmt(head), ...body.map(fmt)]
  lines.push(`reads: ${report.total} (unsigned: ${report.unsignedReads})`)
  lines.push(`unsigned callers: ${report.unsignedCallers}`)
  return lines.join('\n')
}

function parseSince(raw) {
  const m = /^(\d{1,4})([dh])$/.exec(raw ?? '')
  if (!m) return null
  return Date.now() - Number(m[1]) * (m[2] === 'd' ? 86_400_000 : 3_600_000)
}

function main(argv) {
  let file = join(dirname(fileURLToPath(import.meta.url)), '..', 'store', 'dashboard.log')
  let sinceMs = null
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--since') {
      sinceMs = parseSince(argv[++i])
      if (sinceMs === null) { process.stderr.write('usage: --since <N>d or <N>h\n'); return 2 }
    } else if (argv[i].startsWith('--')) {
      process.stderr.write('usage: vault-sig-report.mjs [log-file] [--since 7d]\n')
      return 2
    } else {
      file = argv[i]
    }
  }
  let text
  try { text = readFileSync(file, 'utf-8') } catch {
    process.stderr.write('cannot read the log file\n')
    return 2
  }
  process.stdout.write(`${formatReport(buildReport(parseVaultReads(text), { sinceMs }))}\n`)
  return 0
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) process.exitCode = main(process.argv.slice(2))
