// Card 17dc01f6: the named-script send exception (upstream a9f28a83, 2c92b013, b8198449; see card ff8723f2) is
// deliberately not wired into this fork's email-send gate. This file pins the absence: a grant that upstream would
// honour changes nothing here. The two upstream test files are excluded in vitest.config.ts.
// The name is deliberately not email-send-gate-*: the differential test reads the texts of those files.
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
// after node:os / node:path / node:url on purpose: importing node:fs runs the vi.mock factory below
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import corpus from './fixtures/agent-send-exception-cases.json' with { type: 'json' }

// Same fs mock shape as the two upstream files: nothing counts as writable, and the files a grant depends on
// (exceptions, autonomy level, the agent's hook settings, the install .env) are served from memory.
const served = vi.hoisted(() => ({ exceptions: '{}', settings: '{}' }))
vi.mock('node:fs', async original => {
  const fs = await original<typeof import('node:fs')>()
  const root = join(fileURLToPath(import.meta.url), '..', '..', '..')
  return { ...fs, accessSync: () => {
    throw Object.assign(new Error('permission probe'), { code: 'EACCES' })
  }, readFileSync: (...args: Parameters<typeof fs.readFileSync>) => {
    const path = String(args[0])
    if (path.endsWith('/store/agent-send-exceptions.json')) return served.exceptions
    if (path.endsWith('/store/autonomy-config.json')) return '{}'
    if (path.endsWith('/.claude/settings.json') && path.includes('/agents/')) return served.settings
    if (path === join(root, '.env')) return ''
    return fs.readFileSync(...args)
  } }
})
// @ts-expect-error -- plain .mjs hook script, no types
import * as gate from '../../scripts/email-send-gate.mjs'

const dir = realpathSync(mkdtempSync(join(tmpdir(), 'send-exception-not-in-fork-')))
afterAll(() => { rmSync(dir, { recursive: true, force: true }) })
const pinned = (name: string, body: string) => {
  const path = join(dir, name)
  writeFileSync(path, body)
  return { path, sha256: createHash('sha256').update(body).digest('hex') }
}

// The `agents` grant: the corpus entry bound to a real script, with the approval hook bound for its send mode.
const runner = pinned('runner.ext', '#!/usr/bin/env node\nconsole.log("sanctioned runner")\n')
const bind = (command: string) => command.replaceAll('/absolute/path/to/runner.ext', runner.path)
const agentsConfig = { agents: { [corpus.agentName]: {
  ...corpus.entry, readFiles: ['/absolute/path/to/extra.json'], scripts: [runner],
} } }
const agentsCommand = (name: string) => bind(corpus.cases.find(c => c.name === name)!.command)

// The `selfGated` grant. Its validator refuses the recipient flags of the corpus command, so it has a shape of
// its own: a sending script that is its own approval gate.
const selfAgent = 'selfgated-agent'
const sender = pinned('sender.mjs', "#!/usr/bin/env node\nawait fetch('https://graph.microsoft.com/v1.0/me/sendMail', { method: 'POST' })\n")
const readDir = join(dir, 'channels')
const writeDir = join(dir, 'state')
const readFile = join(dir, 'config.json')
mkdirSync(readDir)
mkdirSync(writeDir)
writeFileSync(readFile, '{}')
const selfConfig = { selfGated: { [selfAgent]: {
  scripts: [sender], modes: ['send', 'draft'], valueArgs: ['--draft-id', '--code'], repeatableArgs: [],
  booleanArgs: [], readFiles: [readFile], readDir, writeDir,
} } }
const grants = [sender.path, readFile, readDir, writeDir].map(p => `--allow-fs-read=${p}`).join(' ')
const selfCommand = (mode: string) =>
  `node --permission ${grants} --allow-fs-write=${writeDir} ${sender.path} ${mode} --draft-id abc123 --code 654321`

// Text-only probes: the commands are judged, never launched. Every recipient counts as verified.
const decide = (command: string, agent: string, ...reader: Array<() => unknown>) =>
  gate.gateDecision('Bash', { command }, () => true, process.cwd(), agent, ...reader)

beforeAll(() => {
  served.settings = JSON.stringify({ hooks: { PreToolUse: [
    { matcher: '.*send_email.*', hooks: [{ type: 'command', command: gate.EMAIL_APPROVAL_GATE_COMMAND, timeout: 10 }] },
  ] } })
  // Absent here; if the feature arrives, the grant must not depend on the node of the test machine.
  ;(gate as Record<string, any>).setNodeVersionProbeOverride?.(() => 'v22.22.2')
})
afterAll(() => { ;(gate as Record<string, any>).setNodeVersionProbeOverride?.(null) })

const shapes = [
  { shape: 'agents', agent: corpus.agentName, config: agentsConfig, commands: [agentsCommand('sanctioned'), agentsCommand('draft')] },
  { shape: 'selfGated', agent: selfAgent, config: selfConfig, commands: [selfCommand('send'), selfCommand('draft')] },
]

describe('a valid send-exception grant opens nothing in this fork', () => {
  it.each(shapes)('$shape grant from the store file (default reader)', ({ agent, config, commands }) => {
    served.exceptions = JSON.stringify(config)
    for (const command of commands) expect(decide(command, agent)).toEqual({ deny: true, kind: 'script-send' })
  })

  it.each(shapes)('$shape grant from the config reader argument', ({ agent, config, commands }) => {
    served.exceptions = '{}'
    for (const command of commands) expect(decide(command, agent, () => config)).toEqual({ deny: true, kind: 'script-send' })
  })

  // Also the not-vacuous control: the three rows that are not a send go through.
  it('denies every corpus case except the three that are not a send', () => {
    served.exceptions = JSON.stringify(agentsConfig)
    const allowed = corpus.cases
      .filter(c => !decide(bind(c.command), corpus.agentName, () => agentsConfig).deny)
      .map(c => c.name)
    expect(allowed).toEqual(['innocent', 'innocent read', 'shape-negative missing interpreter'])
  })
})

const ARRIVED = 'The send-exception feature arrived in scripts/email-send-gate.mjs. It needs the owner\'s decision; '
  + 'then take the two files off the exclude list in vitest.config.ts and drop this pin.'
const FEATURE_EXPORTS = [
  'setNodeVersionProbeOverride', 'scriptSourceLoadsOnlyBuiltins', 'scriptPathWritable', 'agentScriptException',
  'agentSelfGatedException', 'readAgentSendExceptions', 'validAgentSendException', 'validSelfGatedException',
  'readEmailSendLevel', 'nodePermissionVersionOk', 'probeNodeVersion', 'resolveNodeInterpreter',
]
const EXCLUDED = [
  'src/__tests__/email-send-gate-script-exception.test.ts',
  'src/__tests__/email-send-gate-self-gated.test.ts',
]

describe('the absence stays visible', () => {
  it('the gate exports none of the feature functions', () => {
    expect(FEATURE_EXPORTS.filter(name => name in gate), ARRIVED).toEqual([])
  })

  // The real config object and the runner's own matcher, over the test files on disk: a wider pattern, a third
  // entry and a renamed file all show here. Computed specifier and createRequire: see vitest-excludes-build-output.test.ts.
  it('vitest.config.ts takes exactly the two upstream files out of src/__tests__', async () => {
    const { default: config } = await import(new URL('../../vitest.config.ts', import.meta.url).href) as {
      default: { test: { exclude: string[] } }
    }
    const picomatch = createRequire(import.meta.url)('picomatch') as (globs: string[]) => (path: string) => boolean
    const isExcluded = picomatch(config.test.exclude)
    const files = readdirSync(join(fileURLToPath(import.meta.url), '..'))
      .filter(f => f.endsWith('.test.ts')).map(f => `src/__tests__/${f}`)
    expect(files.filter(f => isExcluded(f)).sort()).toEqual(EXCLUDED)
  })
})
