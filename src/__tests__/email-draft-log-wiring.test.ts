import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ensureAgentHooks, upgradeLegacyHookCommands } from '../web/agent-scaffold.js'
import { KNOWN_HOOK_SCRIPTS } from '../web/hook-registration-guard.js'
import { PROJECT_ROOT } from '../config.js'

// Card 5d3f32dc (follow-up of f90928e3): the e-mail draft daily-log hook is
// wired for every sub-agent through templates/settings.json.template, which
// ensureAgentHooks merges into new AND existing agents. On 2026-10-23 the live
// agents were wired by hand; those entries are upgraded in place (same script
// basename), never duplicated, because a duplicate would write every draft
// line into the daily log twice.

const SCRIPT = 'email-draft-log.py'
const MATCHER = '.*draft_email.*|.*create_draft.*|.*draft_gmail_message.*|.*manage_email.*'

interface Hook { type?: string; command?: string; timeout?: number }
interface Group { matcher?: string; hooks?: Hook[] }
type Hooks = Record<string, Group[]>

function entries(hooks: Hooks): Array<{ event: string; matcher: string | undefined; command: string; timeout: number | undefined }> {
  const out: Array<{ event: string; matcher: string | undefined; command: string; timeout: number | undefined }> = []
  for (const [event, groups] of Object.entries(hooks ?? {})) {
    for (const g of groups) {
      for (const h of g.hooks ?? []) {
        if ((h.command ?? '').includes(SCRIPT)) out.push({ event, matcher: g.matcher, command: h.command ?? '', timeout: h.timeout })
      }
    }
  }
  return out
}

function templateHooks(): Hooks {
  const raw = readFileSync(join(PROJECT_ROOT, 'templates', 'settings.json.template'), 'utf-8')
    .replace(/\{\{PROJECT_ROOT\}\}/g, PROJECT_ROOT).replace(/\{\{BOT_NAME\}\}/g, 'B').replace(/\{\{WEB_PORT\}\}/g, '3420')
  return (JSON.parse(raw) as { hooks: Hooks }).hooks
}

describe('card 5d3f32dc: email-draft-log.py is wired in the sub-agent template', () => {
  it('registers exactly one entry, under PostToolUse only, with the draft-tool matcher', () => {
    const e = entries(templateHooks())
    expect(e.map((x) => `${x.event} @ ${x.matcher}`)).toEqual([`PostToolUse @ ${MATCHER}`])
  })

  it('uses the fail-open python3 -I -S wrapper form and a 5 s timeout (a missing script cannot break a tool call)', () => {
    const [e] = entries(templateHooks())
    expect(e.command).toMatch(/^bash -c '\[ -f \S+\/scripts\/hooks\/email-draft-log\.py \] && exec python3 -I -S \S+\/scripts\/hooks\/email-draft-log\.py; exit 0'$/)
    expect(e.timeout).toBe(5)
  })

  it('the matcher catches the draft tools and the manage_email tool, and not the send tools', () => {
    const rx = new RegExp(MATCHER)
    for (const t of ['mcp__gmail__create_draft', 'mcp__ms365__draft_email', 'mcp__x__draft_gmail_message', 'mcp__y__manage_email']) {
      expect(rx.test(t), t).toBe(true)
    }
    for (const t of ['mcp__gmail__send_email', 'Bash', 'Read', 'WebSearch']) {
      expect(rx.test(t), t).toBe(false)
    }
  })

  it('is a known hook script, so the stale-entry pruner treats the entry as ours', () => {
    expect(KNOWN_HOOK_SCRIPTS).toContain(SCRIPT)
  })

  it('the registered command runs the hook under -I -S: a non-draft call exits 0 with no output (imports resolve)', () => {
    const [e] = entries(templateHooks())
    const out = execFileSync('bash', ['-c', e.command], {
      input: JSON.stringify({ hook_event_name: 'PostToolUse', tool_name: 'Read', tool_input: { file_path: '/x' } }),
      encoding: 'utf-8',
      env: { PATH: process.env.PATH ?? '', HOME: tmpdir() },
    })
    expect(out).toBe('')
  })
})

describe('card 5d3f32dc: an agent wired by hand on 2026-10-23 is upgraded in place, not duplicated', () => {
  const script = join(PROJECT_ROOT, 'scripts', 'hooks', SCRIPT)
  // the exact form the live agents carry: no -I -S
  const handWired = `bash -c '[ -f ${script} ] && exec python3 ${script}; exit 0'`
  const templated = `bash -c '[ -f ${script} ] && exec python3 -I -S ${script}; exit 0'`

  it('upgradeLegacyHookCommands rewrites the hand-wired command and keeps one entry', () => {
    const existing: Record<string, unknown> = { PostToolUse: [{ matcher: MATCHER, hooks: [{ type: 'command', command: handWired, timeout: 5 }] }] }
    const template: Record<string, unknown> = { PostToolUse: [{ matcher: MATCHER, hooks: [{ type: 'command', command: templated, timeout: 5 }] }] }
    expect(upgradeLegacyHookCommands(existing, template)).toBe(true)
    const commands = (existing.PostToolUse as Group[]).flatMap((g) => (g.hooks ?? []).map((h) => h.command))
    expect(commands).toEqual([templated])
    expect(upgradeLegacyHookCommands(existing, template)).toBe(false)
  })
})

describe('card 5d3f32dc: ensureAgentHooks wires a new agent and migrates an existing one, once', () => {
  const PROBE = 'draftlog5d3f32dc-probe'
  const probeDir = join(PROJECT_ROOT, 'agents', PROBE)
  const settingsPath = join(probeDir, '.claude', 'settings.json')
  let fakeHome: string
  let realHome: string | undefined

  beforeEach(() => {
    realHome = process.env.HOME
    fakeHome = mkdtempSync(join(tmpdir(), 'draftlog5d3f32dc-'))
    process.env.HOME = fakeHome
    mkdirSync(join(fakeHome, '.claude'), { recursive: true })
    writeFileSync(join(fakeHome, '.claude', 'settings.json'), '{}')
    if (existsSync(join(probeDir, 'HANDOFF.md'))) throw new Error(`refusing: agents/${PROBE} looks live`)
    rmSync(probeDir, { recursive: true, force: true })
    mkdirSync(probeDir, { recursive: true })
  })
  afterEach(() => {
    process.env.HOME = realHome
    rmSync(fakeHome, { recursive: true, force: true })
    rmSync(probeDir, { recursive: true, force: true })
  })

  const read = (): { hooks: Hooks } => JSON.parse(readFileSync(settingsPath, 'utf-8')) as { hooks: Hooks }

  it('a fresh agent gets the entry', () => {
    ensureAgentHooks(PROBE)
    expect(entries(read().hooks).map((x) => x.event)).toEqual(['PostToolUse'])
  })

  it('an agent with the hand-wired entry ends with exactly one entry, in the template form', () => {
    ensureAgentHooks(PROBE)
    const seeded = read()
    const script = join(PROJECT_ROOT, 'scripts', 'hooks', SCRIPT)
    // replace the template command by the hand-wired one
    for (const g of seeded.hooks.PostToolUse) {
      for (const h of g.hooks ?? []) {
        if ((h.command ?? '').includes(SCRIPT)) h.command = `bash -c '[ -f ${script} ] && exec python3 ${script}; exit 0'`
      }
    }
    writeFileSync(settingsPath, JSON.stringify(seeded, null, 2))

    ensureAgentHooks(PROBE)
    const after = entries(read().hooks)
    expect(after).toHaveLength(1)
    expect(after[0].command).toContain('python3 -I -S ')

    ensureAgentHooks(PROBE)
    expect(entries(read().hooks)).toHaveLength(1)
  })
})
