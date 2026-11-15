// SSHKEYCONN1115 (card f37b1f81): vaultAndBindEnvSecrets must not write into the SSH key pool namespace.
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest'
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

const ROOT = mkdtempSync(join(tmpdir(), 'connector-ssh-key-'))
const STORE = join(ROOT, 'store')
mkdirSync(STORE, { recursive: true })
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), PROJECT_ROOT: ROOT, STORE_DIR: STORE }))
const keychainCalls = vi.hoisted(() => ({ store: 0, retrieve: 0 }))
vi.mock('../web/keychain.js', () => ({
  isKeychainAvailable: () => false,
  keychainRetrieveStatus: () => { keychainCalls.retrieve++; return { status: 'empty', value: null } },
  keychainRetrieve: () => { keychainCalls.retrieve++; return null },
  keychainStore: () => { keychainCalls.store++ },
  keychainDelete: () => true,
}))
vi.mock('../logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn(), child: () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() }) },
  PRETTY_OPTIONS: {},
}))
const bindingMocks = vi.hoisted(() => ({
  addBinding: vi.fn(),
  syncSecret: vi.fn(() => ({ errors: [] as string[] })),
}))
vi.mock('../web/vault-bindings.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../web/vault-bindings.js')>()),
  addBinding: bindingMocks.addBinding,
  syncSecret: bindingMocks.syncSecret,
}))

const savedEnvDir = process.env.CLAUDECLAW_ENV_DIR
process.env.CLAUDECLAW_ENV_DIR = STORE
const { vaultAndBindEnvSecrets } = await import('../web/routes/connectors.js')
const { listSecrets, setSecret, getSecret } = await import('../web/vault.js')

const FILE = join(ROOT, 'x.json')

afterAll(() => {
  expect(keychainCalls.store).toBe(0)
  if (savedEnvDir === undefined) delete process.env.CLAUDECLAW_ENV_DIR
  else process.env.CLAUDECLAW_ENV_DIR = savedEnvDir
  rmSync(ROOT, { recursive: true, force: true })
})

describe('SSHKEYCONN1115 vaultAndBindEnvSecrets vs the SSH key pool namespace', () => {
  beforeEach(() => {
    bindingMocks.addBinding.mockClear()
    bindingMocks.syncSecret.mockClear()
    setSecret('ssh-key-abc', 'pool', 'ORIGINAL-PRIV')
  })

  it('refuses serverName "ssh-key" and leaves the pool key intact', () => {
    expect(() => vaultAndBindEnvSecrets('ssh-key', FILE, { ABC: 'NEW' })).toThrow()
    expect(getSecret('ssh-key-abc')).toBe('ORIGINAL-PRIV')
    expect(bindingMocks.addBinding).not.toHaveBeenCalled()
    expect(bindingMocks.syncSecret).not.toHaveBeenCalled()
  })

  it('refuses serverName "ssh" with env key "KEY-ABC"', () => {
    expect(() => vaultAndBindEnvSecrets('ssh', FILE, { 'KEY-ABC': 'NEW' })).toThrow()
    expect(getSecret('ssh-key-abc')).toBe('ORIGINAL-PRIV')
    expect(bindingMocks.addBinding).not.toHaveBeenCalled()
    expect(bindingMocks.syncSecret).not.toHaveBeenCalled()
  })

  it('writes nothing when a later entry collides (mixed request)', () => {
    expect(() => vaultAndBindEnvSecrets('ssh', FILE, { TOKEN: 'a', 'KEY-ABC': 'NEW' })).toThrow()
    expect(listSecrets().some((s) => s.id === 'ssh-token')).toBe(false)
    expect(getSecret('ssh-key-abc')).toBe('ORIGINAL-PRIV')
    expect(bindingMocks.addBinding).not.toHaveBeenCalled()
  })

  it('positive control: a normal server is stored and bound', () => {
    expect(() => vaultAndBindEnvSecrets('myserver', FILE, { API_KEY: 'v' })).not.toThrow()
    expect(getSecret('myserver-api_key')).toBe('v')
    expect(bindingMocks.addBinding).toHaveBeenCalledTimes(1)
  })

  it('the thrown message does not contain the secret value', () => {
    let msg = ''
    try { vaultAndBindEnvSecrets('ssh-key', FILE, { ABC: 'NEW' }) } catch (e) { msg = (e as Error).message }
    expect(msg.length).toBeGreaterThan(0)
    expect(msg).not.toContain('NEW')
  })
})
