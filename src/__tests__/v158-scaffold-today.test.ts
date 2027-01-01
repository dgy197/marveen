/**
 * Card 2ff2428c S4: what the v1.58.0 merge must not change for the agents that exist today. The start-time writers keep
 * hand-written text, the channel copy gates leave a Telegram agent's settings alone, the shared-rules switch is off by
 * default, and an agent with a long name stays manageable. Every agent here is a made-up probe.
 */
import { describe, it, expect, afterEach } from 'vitest'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  agentSettingsPath,
  ensureApiHelperSection,
  ensureAutonomySection,
  ensureDiscordCopyGate,
  ensureEvidenceSection,
  ensureFleetAuthSection,
  ensureGromzoCopyGate,
  ensureMemoryFactChangeSection,
  ensureMessageCloseSection,
  ensureSkillsPathTrapSection,
  ensureTeamsCopyGate,
  writeAgentSettingsFromProfile,
} from '../web/agent-scaffold.js'
import { ensureSharedRulesSection } from '../web/shared-rules-section.js'
import { SHARED_RULES_BLOCK } from '../web/generated-block-preserve.js'
import { loadProfileTemplate } from '../web/profiles.js'
import { NEW_AGENT_ID_MAX, newAgentId, sanitizeAgentName } from '../web/sanitize.js'
import { AGENTS_BASE_DIR } from '../web/agent-config.js'
import { PROJECT_ROOT } from '../config.js'

const PROBE = 'v158-today-probe'
const LONG_PROBE = 'v158-today-probe-with-a-forty-char-name0'
const OWNED = '.v158-probe'
const made: string[] = []

function makeAgent(name: string, config: Record<string, unknown> = {}): string {
  const root = join(AGENTS_BASE_DIR, name)
  if (existsSync(root) && !existsSync(join(root, OWNED))) throw new Error(`refusing: ${root} is not a test probe`)
  rmSync(root, { recursive: true, force: true })
  mkdirSync(join(root, '.claude'), { recursive: true })
  writeFileSync(join(root, OWNED), '')
  writeFileSync(join(root, 'agent-config.json'), JSON.stringify(config))
  made.push(root)
  return root
}

const sharedRulesPath = join(PROJECT_ROOT, 'SHARED_RULES.md')
let wroteSharedRules = false

afterEach(() => {
  for (const root of made.splice(0)) rmSync(root, { recursive: true, force: true })
  if (wroteSharedRules) rmSync(sharedRulesPath, { force: true })
  wroteSharedRules = false
})

const HAND_HEAD = '# Probe agent\n\n## Hand-written rules\n\n- Never delete this hand-written line.\n'
const HAND_TAIL = '\n## Notes of the owner\n\n- Nor this one, at the end of the file.\n'

function runWriters(name: string): void {
  ensureAutonomySection(name)
  ensureSkillsPathTrapSection(name)
  ensureFleetAuthSection(name)
  ensureEvidenceSection(name)
  ensureMessageCloseSection(name)
  ensureApiHelperSection(name)
  ensureMemoryFactChangeSection(name)
}

describe('today\'s agents after the v1.58.0 merge', () => {
  it('the start-time writers keep the hand-written text and settle after one run', () => {
    const path = join(makeAgent(PROBE), 'CLAUDE.md')
    writeFileSync(path, HAND_HEAD + HAND_TAIL)
    runWriters(PROBE)
    const first = readFileSync(path, 'utf-8')
    expect(first).toContain('BEGIN GENERATED:')
    expect(first).toContain(HAND_HEAD.trimEnd())
    expect(first).toContain(HAND_TAIL.trim())
    runWriters(PROBE)
    expect(readFileSync(path, 'utf-8')).toBe(first)
  })

  it('the channel copy gates leave a Telegram agent\'s settings.json byte for byte', () => {
    makeAgent(PROBE, { channelProvider: 'telegram' })
    const before = '{"hooks":{"PreToolUse":[]},"model":"probe"}'
    writeFileSync(agentSettingsPath(PROBE), before)
    expect(ensureDiscordCopyGate(PROBE)).toBe(false)
    expect(ensureTeamsCopyGate(PROBE)).toBe(false)
    expect(ensureGromzoCopyGate(PROBE)).toBe(false)
    expect(readFileSync(agentSettingsPath(PROBE), 'utf-8')).toBe(before)
    writeAgentSettingsFromProfile(PROBE, loadProfileTemplate('default'))
    const rendered = JSON.parse(readFileSync(agentSettingsPath(PROBE), 'utf-8')) as { hooks: { PreToolUse: { matcher?: string }[] } }
    const copyMatchers = rendered.hooks.PreToolUse.filter((e) => JSON.stringify(e).includes('outgoing-copy-gate.py'))
      .map((e) => e.matcher).join(' ')
    expect(copyMatchers).toContain('plugin_telegram_')
    expect(copyMatchers).not.toMatch(/plugin_(discord|teams|gromzo-channel)_/)
  })

  it.each([
    ['a Discord primary channel', { channelProvider: 'discord' }, ensureDiscordCopyGate],
    ['Teams as an extra channel', { extraChannels: ['teams'] }, ensureTeamsCopyGate],
    ['Gromzo switched on', { gromzo: true }, ensureGromzoCopyGate],
  ] as const)('an agent with %s does get that gate', (_label, config, ensure) => {
    makeAgent(PROBE, { ...config })
    writeFileSync(agentSettingsPath(PROBE), '{}')
    expect(ensure(PROBE)).toBe(true)
    expect(readFileSync(agentSettingsPath(PROBE), 'utf-8')).toContain('outgoing-copy-gate.py')
  })

  it('CLAUDEMD_SHARED_RULES is off by default: an agent with the markers gets nothing written', () => {
    const path = join(makeAgent(PROBE), 'CLAUDE.md')
    const text = `${HAND_HEAD}\n<!-- BEGIN GENERATED: ${SHARED_RULES_BLOCK} (auto-generated, do not edit by hand) -->\n`
      + `<!-- END GENERATED: ${SHARED_RULES_BLOCK} -->\n`
    writeFileSync(path, text)
    // A rules file has to stand there, or a switch that is on would keep the empty block too.
    if (!existsSync(sharedRulesPath)) {
      writeFileSync(sharedRulesPath, 'Probe shared rule.\n')
      wroteSharedRules = true
    }
    ensureSharedRulesSection(PROBE)
    ensureSharedRulesSection(PROBE, 'after-writers')
    expect(readFileSync(path, 'utf-8')).toBe(text)
  })

  it('an existing 40 character agent stays manageable, only a new id is cut to 32', () => {
    expect(LONG_PROBE).toHaveLength(40)
    expect(sanitizeAgentName(LONG_PROBE)).toBe(LONG_PROBE)
    expect(newAgentId(LONG_PROBE).length).toBeLessThanOrEqual(NEW_AGENT_ID_MAX)
    const path = join(makeAgent(LONG_PROBE), 'CLAUDE.md')
    writeFileSync(path, HAND_HEAD)
    ensureAutonomySection(LONG_PROBE)
    expect(readFileSync(path, 'utf-8')).toContain(LONG_PROBE)
    writeAgentSettingsFromProfile(LONG_PROBE, loadProfileTemplate('default'))
    expect(existsSync(agentSettingsPath(LONG_PROBE))).toBe(true)
  })
})
