// A deny that carries no host used to read "(hoszt: )" and gave the agent no reason (card 39a64ca5).
// denyReasonText() names the construction instead. Message-only: the decision itself is unchanged.
import { describe, it, expect } from 'vitest'
import { execFileSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

const HOOK_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'hooks', 'bash-egress-parser.mjs')
const { denyReasonText } = await import(pathToFileURL(HOOK_PATH).href)

function runHook(command: string): { permissionDecision?: string; permissionDecisionReason?: string } | null {
  const input = JSON.stringify({ tool_name: 'Bash', tool_input: { command } })
  // The hook appends every deny to its block log: keep that out of the tree's store/.
  const env = { ...process.env, BASH_EGRESS_BLOCK_LOG: join(mkdtempSync(join(tmpdir(), 'egress-deny-reason-')), 'blocks.jsonl') }
  const stdout = execFileSync(process.execPath, [HOOK_PATH], { input, encoding: 'utf8', env })
  if (stdout.trim() === '') return null
  return JSON.parse(stdout).hookSpecificOutput
}

describe('denyReasonText (card 39a64ca5)', () => {
  it('keeps the host text when hosts exist', () => {
    expect(denyReasonText({ reason: 'x', hosts: ['a.example'] })).toBe('hoszt: a.example')
  })
  it('names the ANSI-C construction when hosts are empty', () => {
    const t = denyReasonText({ reason: 'raw-ansi-execution-context', hosts: [] })
    expect(t.startsWith('ok: ')).toBe(true)
    expect(t).toContain('ANSI-C')
  })
  it('treats blank host entries as empty', () => {
    const t = denyReasonText({ reason: 'raw-ansi-execution-context', hosts: [''] })
    expect(t.startsWith('ok: ')).toBe(true)
  })
  it('names a heredoc unbounded loop', () => {
    const t = denyReasonText({ reason: 'heredoc-loop-unbounded', hosts: [] })
    expect(t).toContain('heredoc')
    expect(t).toContain('korlatlan')
  })
  it('passes an unknown reason through', () => {
    expect(denyReasonText({ reason: 'some-new-reason', hosts: [] })).toBe('ok: some-new-reason')
  })
  it('handles a missing reason', () => {
    expect(denyReasonText({ hosts: [] })).toBe('ok: ismeretlen')
    expect(denyReasonText({})).toBe('ok: ismeretlen')
  })
  it('never emits a newline', () => {
    for (const reason of ['raw-ansi-execution-context', 'heredoc-loop-unbounded', 'a\nb', undefined]) {
      expect(denyReasonText({ reason, hosts: [] })).not.toContain('\n')
    }
  })
})

describe('bash-egress hook end to end (card 39a64ca5)', () => {
  it('a python stdin heredoc with dollar + single quote is denied with a named reason', () => {
    const D = String.fromCharCode(36)
    const command = ["python3 - <<'PY'", 'import re', "print(re.match(r'^LOCKED" + D + "', 'x'))", 'PY'].join('\n')
    const out = runHook(command)
    expect(out?.permissionDecision).toBe('deny')
    expect(out?.permissionDecisionReason).toContain('ok: ')
    expect(out?.permissionDecisionReason).toContain('ANSI-C')
    expect(out?.permissionDecisionReason).not.toContain('(hoszt: )')
  })
})
