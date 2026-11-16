import { describe, it, expect, afterAll } from 'vitest'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
// @ts-expect-error -- plain .mjs hook script, no types
import { isSendInvocation } from '../../scripts/email-send-gate.mjs'

// CURLRCDEFAULT1116 (card c1a86f44): curl's default rc file ($CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc,
// $HOME/.curlrc) applies unless -q / --disable is the first option, so the sub-agent gate classifies its options like
// command-line options. The case list is shared with the main agent's python twin
// (scripts/__tests__/curlrc-default.test.py). Text only: nothing in a case is executed, every host is a placeholder
// of the reserved .invalid TLD, and the hook environment points at temp dirs only (HOME is an empty temp dir).

type Case = { name: string; rc: string | null; rc_name?: string; env?: Record<string, string>; command: string; expected: boolean }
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
