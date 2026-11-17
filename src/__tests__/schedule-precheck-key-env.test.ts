// Card 8bf2b58e (S2a): the scheduler hands a preCheck child the PATH of its agent's send key file
// (MARVEEN_AGENT_KEY_FILE), so a preCheck that reads the Vault can sign. A task without a key file spawns exactly as
// before: no env option at all. Fake key content only, in a temp store.
import { describe, it, expect, beforeEach, afterAll, vi } from 'vitest'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type { ScheduledTask } from '../web/scheduled-tasks-io.js'

const STORE = mkdtempSync(join(tmpdir(), 'precheck-key-env-store-'))
const KEYS = join(STORE, '.agent-keys')
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), STORE_DIR: STORE }))

const spawned: unknown[][] = []
vi.mock('node:child_process', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:child_process')>()
  return {
    ...real,
    spawn: (...args: unknown[]) => {
      spawned.push(args)
      return (real.spawn as (...a: unknown[]) => unknown)(...args)
    },
  }
})

const { runPreCheckAsync, preCheckKeyEnv } = await import('../web/schedule-runner.js')
const { AGENT_KEYS_DIR, AGENT_KEY_FILE_ENV } = await import('../web/agent-process.js')

const FAKE_KEY_LINE = 'X-Agent-Key: mvak_FAKEkey0123456789abcdefghijklmnopqrstuvwx\n'
const SCRIPT_DIR = mkdtempSync(join(tmpdir(), 'precheck-key-env-script-'))
const SCRIPT = join(SCRIPT_DIR, 'pre-check.sh')
// Prints the path the child was given, or "unset": the answer comes back as the preCheck prefix.
writeFileSync(SCRIPT, '#!/usr/bin/env bash\nprintf "%s" "${MARVEEN_AGENT_KEY_FILE:-unset}"\n', { mode: 0o755 })

function makeTask(overrides: Partial<ScheduledTask> = {}): ScheduledTask {
  return {
    name: 'test-task', description: 'test', prompt: 'Do something.', schedule: '0 * * * *',
    agent: 'zz-keyagent', enabled: true, createdAt: 0, type: 'heartbeat', preCheck: SCRIPT,
    ...overrides,
  }
}

// The suite may itself run inside an agent session that carries MARVEEN_AGENT_KEY_FILE: the "no key" cases must
// not see the runner's own variable through process.env.
const INHERITED_KEY_FILE = process.env.MARVEEN_AGENT_KEY_FILE
delete process.env.MARVEEN_AGENT_KEY_FILE
beforeEach(() => {
  spawned.length = 0
  rmSync(KEYS, { recursive: true, force: true })
})
afterAll(() => {
  if (INHERITED_KEY_FILE !== undefined) process.env.MARVEEN_AGENT_KEY_FILE = INHERITED_KEY_FILE
  rmSync(STORE, { recursive: true, force: true })
  rmSync(SCRIPT_DIR, { recursive: true, force: true })
})

const optionsOfBash = (): Record<string, unknown> => {
  const call = spawned.find((a) => a[0] === 'bash')
  expect(call, 'a bash spawn happened').toBeDefined()
  return call![2] as Record<string, unknown>
}

describe('the keys dir under the mocked store', () => {
  it('P0 the module resolves the key dir from the temp store, not the live one', () => {
    expect(AGENT_KEYS_DIR).toBe(KEYS)
    expect(AGENT_KEY_FILE_ENV).toBe('MARVEEN_AGENT_KEY_FILE')
  })
})

describe('preCheckKeyEnv', () => {
  it('P1 a task whose agent has no key file gets undefined', () => {
    expect(preCheckKeyEnv(makeTask())).toBeUndefined()
  })
  it('P2 a regular key file gives the process env plus the PATH variable, never the content', () => {
    mkdirSync(KEYS, { recursive: true })
    const path = join(KEYS, 'zz-keyagent')
    writeFileSync(path, FAKE_KEY_LINE, { mode: 0o600 })
    const env = preCheckKeyEnv(makeTask())!
    expect(env.MARVEEN_AGENT_KEY_FILE).toBe(path)
    expect(env.PATH).toBe(process.env.PATH)
    expect(JSON.stringify(env)).not.toContain('FAKEkey')
  })
  it('P3 not a valid agent id, a directory or a dangling link: undefined, no throw', () => {
    mkdirSync(KEYS, { recursive: true })
    mkdirSync(join(KEYS, 'zz-dir'))
    symlinkSync(join(KEYS, 'no-such-target'), join(KEYS, 'zz-link'))
    for (const agent of ['', '..', '../x', 'a/b', '.hidden', 'x'.repeat(65), 'zz-dir', 'zz-link', 'all']) {
      expect(preCheckKeyEnv(makeTask({ agent })), JSON.stringify(agent)).toBeUndefined()
    }
  })
  it('P4 an explicit dir is honoured', () => {
    const other = mkdtempSync(join(tmpdir(), 'precheck-key-env-other-'))
    try {
      writeFileSync(join(other, 'zz-keyagent'), FAKE_KEY_LINE, { mode: 0o600 })
      chmodSync(join(other, 'zz-keyagent'), 0o600)
      expect(preCheckKeyEnv(makeTask(), other)?.MARVEEN_AGENT_KEY_FILE).toBe(join(other, 'zz-keyagent'))
    } finally {
      rmSync(other, { recursive: true, force: true })
    }
  })
})

describe('runPreCheckAsync spawn options', () => {
  it('P5 without a key file the spawn options are exactly today\'s: no env key at all, and the child sees no variable', async () => {
    const r = await runPreCheckAsync(makeTask())
    const opts = optionsOfBash()
    expect(Object.keys(opts).sort()).toEqual(['cwd', 'detached', 'stdio'])
    expect('env' in opts).toBe(false)
    expect(r).toEqual({ skip: false, prefix: 'unset' })
  })
  it('P6 with a key file the child gets MARVEEN_AGENT_KEY_FILE = the path, and the options differ only by env', async () => {
    mkdirSync(KEYS, { recursive: true })
    const path = join(KEYS, 'zz-keyagent')
    writeFileSync(path, FAKE_KEY_LINE, { mode: 0o600 })
    const r = await runPreCheckAsync(makeTask())
    const opts = optionsOfBash()
    expect(Object.keys(opts).sort()).toEqual(['cwd', 'detached', 'env', 'stdio'])
    const env = opts.env as Record<string, string>
    expect(env.MARVEEN_AGENT_KEY_FILE).toBe(path)
    expect(env.MARVEEN_AGENT_KEY_FILE).not.toContain('mvak_')
    expect(Object.values(env)).not.toContain(FAKE_KEY_LINE.trim())
    expect(r).toEqual({ skip: false, prefix: path })
  })
  it('P7 another agent\'s key file is not handed to this task', async () => {
    mkdirSync(KEYS, { recursive: true })
    writeFileSync(join(KEYS, 'zz-other'), FAKE_KEY_LINE, { mode: 0o600 })
    const r = await runPreCheckAsync(makeTask())
    expect('env' in optionsOfBash()).toBe(false)
    expect(r).toEqual({ skip: false, prefix: 'unset' })
  })
})
