import { describe, it, expect, afterAll } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
// @ts-expect-error -- plain .mjs hook script, no types
import { isSendInvocation } from '../../scripts/email-send-gate.mjs'

// CURLRCDEFAULT1116 (card c1a86f44): curl's default rc file ($CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc,
// $HOME/.curlrc) applies unless -q / --disable is the first option, so the sub-agent gate classifies its options like
// command-line options. The case list is shared with the main agent's python twin
// (scripts/__tests__/curlrc-default.test.py). Text only: nothing in a case is executed or called, every host is a
// placeholder of the reserved .invalid TLD except in the MAILAPICURL1116 cases (card 6618665d), which carry real
// mail-API host names as classifier text only, and the hook environment points at temp dirs only (HOME is an empty temp dir).

type Case = { name: string; rc: string | null; rc_name?: string; rc_kind?: 'fifo' | 'symlink_fifo' | 'symlink_devzero' | 'big' | 'directory' | 'symlink_devfd0'; extra_rcs?: { rc: string; rc_name: string }[]; env?: Record<string, string>; command: string; expected: boolean }
const data = JSON.parse(
  readFileSync(join(__dirname, '..', '..', 'scripts', 'hooks', 'curlrc-default-cases.json'), 'utf-8'),
) as { rcs: Record<string, string>; cases: Case[] }

const root = mkdtempSync(join(tmpdir(), 'curlrc-default-'))
afterAll(() => rmSync(root, { recursive: true, force: true }))

describe('curl default rc (CURLRCDEFAULT1116)', () => {
  it('the shared list has send and no-send cases', () => {
    expect(data.cases.some((c) => c.expected)).toBe(true)
    expect(data.cases.some((c) => !c.expected)).toBe(true)
  })

  it.each(data.cases.map((c, i) => [c.name, c, i] as const))('%s', (_name, c, i) => {
    const d = join(root, `d${i}`)
    const e = join(root, `e${i}`)
    mkdirSync(d)
    mkdirSync(e)
    if (c.rc) writeFileSync(join(d, c.rc_name ?? '.curlrc'), data.rcs[c.rc])
    // BE-B1 (r2): a non-regular rc path must not hang the hook and counts as a send.
    const rcp = join(d, c.rc_name ?? '.curlrc')
    if (c.rc_kind === 'fifo') execFileSync('mkfifo', [rcp])
    if (c.rc_kind === 'symlink_fifo') { execFileSync('mkfifo', [join(d, 'rc.pipe')]); symlinkSync(join(d, 'rc.pipe'), rcp) }
    if (c.rc_kind === 'symlink_devzero') symlinkSync('/dev/zero', rcp)
    if (c.rc_kind === 'big') writeFileSync(rcp, '# pad\n'.repeat(Math.floor((72 * 1024) / 6))) // CURLRCEXPLICIT1116: over the 64 KiB read limit
    if (c.rc_kind === 'directory') mkdirSync(rcp)
    if (c.rc_kind === 'symlink_devfd0') symlinkSync('/dev/fd/0', rcp) // r2 BE-B3: a symlink to one of the gate's own fds
    for (const extra of c.extra_rcs ?? []) {
      const xp = join(d, extra.rc_name)
      mkdirSync(dirname(xp), { recursive: true }) // r2 BE-B1: names such as smtp:/mail.example.invalid
      writeFileSync(xp, data.rcs[extra.rc])
    }
    const sub = (s: string) => s.replaceAll('{D}', d).replaceAll('{E}', e)
    const savedEnv = { ...process.env }
    try {
      delete process.env.CURL_HOME
      delete process.env.XDG_CONFIG_HOME
      process.env.HOME = e
      for (const [k, v] of Object.entries(c.env ?? {})) process.env[k] = sub(v)
      expect(isSendInvocation(sub(c.command))).toBe(c.expected)
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in savedEnv)) delete process.env[k]
      Object.assign(process.env, savedEnv)
    }
  })
})
