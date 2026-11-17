// Card 8bf2b58e (S2a): scripts/vault-sig-report.mjs, the measuring tool of the signed-reads shadow period. A fake log
// file only (pino JSON and pino-pretty blocks); the real dashboard log is never read.
import { describe, it, expect, afterAll } from 'vitest'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

const DIR = mkdtempSync(join(tmpdir(), 'vault-sig-report-test-'))
const SCRIPT = join(process.cwd(), 'scripts', 'vault-sig-report.mjs')
const mod = await import(SCRIPT)
afterAll(() => rmSync(DIR, { recursive: true, force: true }))

const FAKE_VALUE = 'SECRET-VALUE-do-not-print-91ab'
const FAKE_KEY = 'mvak_FAKEkey0123456789abcdefghijklmnopqrstuvwx'

function jsonLine(over: Record<string, unknown>, time = Date.UTC(2026, 10, 17, 10, 0, 0)): string {
  return JSON.stringify({
    level: 30, time, event: 'vault-read', id: 'SUPABASE_KEY', kind: 'token', principal: 'token', caller: 'unknown',
    acl: 'owner-lane', mode: 'audit', claimed: null, channel: 'value', refused: false, found: true, sig: 'bare', msg: 'vault: secret value read',
    ...over,
  })
}

function prettyBlock(time: string, fields: Record<string, unknown>): string {
  const rows = Object.entries({ event: 'vault-read', id: 'SUPABASE_KEY', kind: 'token', principal: 'token', caller: 'unknown', claimed: null, channel: 'value', refused: false, found: true, sig: 'bare', ...fields })
  const e = '\u001b'
  return [
    `${e}[32m[${time}]${e}[39m ${e}[32mINFO${e}[39m (4321): ${e}[36mvault: secret value read${e}[39m`,
    ...rows.map(([k, v]) => `    ${e}[35m${k}${e}[39m: ${JSON.stringify(v)}`),
  ].join('\n')
}

const FAKE_LOG = [
  'plain unrelated line',
  jsonLine({ sig: 'bare' }),
  jsonLine({ sig: 'bare' }, Date.UTC(2026, 10, 17, 11, 0, 0)),
  jsonLine({ sig: 'claimed_unsigned', claimed: 'iroda', caller: 'iroda' }),
  jsonLine({ sig: 'signed', signed_agent: 'svc-hangkapu', claimed: null, caller: 'unknown', channel: 'resolve', id: 'ELEVEN_KEY' }),
  jsonLine({ sig: 'session', principal: 'owner', kind: 'session' }),
  // a line carrying things that must never reach the output
  jsonLine({ sig: 'invalid', value: FAKE_VALUE, token: 'tok-abc', 'x-agent-key': FAKE_KEY, caller: 'evil\u001b[31m name\nwith break' }),
  JSON.stringify({ level: 30, time: 1, event: 'something-else', sig: 'bare', id: 'NOT_A_VAULT_READ' }),
  prettyBlock('2026-11-17 12:00:00.123 +0100', { sig: 'signed', signed_agent: 'feszek', claimed: 'feszek', caller: 'feszek', id: 'MAIL_PW' }),
  prettyBlock('2026-11-17 12:05:00.000 +0100', { sig: 'bare' }),
  '[2026-11-17 12:06:00.000 +0100] INFO (4321): some other message',
  '    sig: "bare"', // an indented line outside a vault-read block is not a record
].join('\n')

const FILE = join(DIR, 'dashboard.log')
writeFileSync(FILE, `${FAKE_LOG}\n`)

const run = (...args: string[]) => execFileSync('node', [SCRIPT, ...args], { encoding: 'utf-8' })

describe('parseVaultReads', () => {
  it('R1 reads JSON lines and pretty blocks, skips everything else', () => {
    const reads = mod.parseVaultReads(FAKE_LOG)
    // 6 JSON vault-reads (the other event and the plain lines are skipped) + 2 pretty blocks
    expect(reads.map((r: { fields: { sig: string } }) => r.fields.sig)).toEqual(['bare', 'bare', 'claimed_unsigned', 'signed', 'session', 'invalid', 'signed', 'bare'])
  })
})

describe('the report', () => {
  const out = run(FILE)
  const lines = out.trimEnd().split('\n')

  it('T1 groups by sig, signed agent, principal, caller, claimed, channel and secret id, with counts and first/last time', () => {
    const bare = lines.find((l) => l.startsWith('bare') && l.includes('SUPABASE_KEY') && l.includes('unknown'))!
    expect(bare).toBeDefined()
    expect(bare).toMatch(/\b3\b/) // two JSON + one pretty line of the same group
    expect(bare).toContain('2026-11-17T10:00:00.000Z')
    expect(bare).toContain('2026-11-17T12:05:00.000+01:00')
    const svc = lines.find((l) => l.startsWith('signed') && l.includes('svc-hangkapu'))!
    expect(svc).toContain('resolve')
    expect(svc).toContain('ELEVEN_KEY')
    expect(lines.find((l) => l.startsWith('signed') && l.includes('feszek') && l.includes('MAIL_PW'))).toBeDefined()
    expect(lines.find((l) => l.startsWith('claimed_unsigned') && l.includes('iroda'))).toBeDefined()
    expect(lines.find((l) => l.startsWith('session') && l.includes('owner'))).toBeDefined()
  })
  it('T2 the unsigned verdicts sort first, the signed ones after', () => {
    const sigs = lines.slice(1, -2).map((l) => l.split(/\s+/)[0])
    expect(sigs.indexOf('session')).toBeGreaterThan(sigs.indexOf('signed'))
    expect(sigs.indexOf('signed')).toBeGreaterThan(sigs.lastIndexOf('invalid'))
    expect(sigs.indexOf('bare')).toBe(0)
  })
  it('T3 ends with the "unsigned callers: N" line; N counts distinct principal/caller/claimed triples of unsigned verdicts', () => {
    expect(lines[lines.length - 1]).toBe('unsigned callers: 3')
    // bare (token, unknown, -) ; claimed_unsigned (token, iroda, iroda) ; invalid (token, evil..., -) = 3; the other bare lines share the first triple
    expect(lines[lines.length - 2]).toBe('reads: 8 (unsigned: 5)')
  })
  it('T4 never prints a value, token, key or anything else from the line; hostile labels are neutralised', () => {
    expect(out).not.toContain(FAKE_VALUE)
    expect(out).not.toContain('tok-abc')
    expect(out).not.toContain(FAKE_KEY)
    expect(out).not.toContain('NOT_A_VAULT_READ')
    expect(out).not.toContain('\u001b')
    expect(out).not.toContain('evil name') // the space and the escape became '?'
    expect(out).toContain('evil??31m?name?with?break')
    expect(lines.every((l) => !l.includes('\r'))).toBe(true)
  })
  it('T5 a log with no vault-read line still ends with unsigned callers: 0', () => {
    const empty = join(DIR, 'empty.log')
    writeFileSync(empty, 'nothing here\n')
    const lines2 = run(empty).trimEnd().split('\n')
    expect(lines2[lines2.length - 1]).toBe('unsigned callers: 0')
  })
  it('T6 --since drops older lines; a bad --since or an unreadable file exits 2 and prints nothing from the file', () => {
    const old = join(DIR, 'old.log')
    writeFileSync(old, `${jsonLine({}, Date.UTC(2020, 0, 1))}\n${jsonLine({ sig: 'signed', signed_agent: 'feszek' }, Date.now())}\n`)
    const lines3 = run(old, '--since', '7d').trimEnd().split('\n')
    expect(lines3[lines3.length - 1]).toBe('unsigned callers: 0')
    expect(lines3[lines3.length - 2]).toBe('reads: 1 (unsigned: 0)')
    const bad = spawnSync('node', [SCRIPT, old, '--since', 'soon'], { encoding: 'utf-8' })
    expect(bad.status).toBe(2)
    const missing = spawnSync('node', [SCRIPT, join(DIR, 'nope.log')], { encoding: 'utf-8' })
    expect(missing.status).toBe(2)
    expect(missing.stdout).toBe('')
    expect(missing.stderr).not.toContain(DIR)
  })
})
