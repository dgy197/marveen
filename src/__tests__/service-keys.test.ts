// Card 8bf2b58e (S2a): service identities for non-agent callers (VAULT_SERVICE_KEYS -> svc-<name>). Fake dirs only,
// every key is minted into a temp dir; nothing here touches a real store.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { chmodSync, existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { initDatabase, getDb } from '../db.js'
import { logger } from '../logger.js'
import { resolveAgentSendKey, mintAgentSendKey } from '../web/agent-send-keys.js'
import { ensureServiceKeys, servicePrincipal } from '../web/service-keys.js'
import { getSettingDefinition, parseServiceKeyNames, validateSettingValue } from '../config-registry.js'

let dir: string
let keysDir: string
const NO_AGENTS = () => [] as string[]

const infoSpy = vi.spyOn(logger, 'info').mockImplementation(() => undefined)
const warnSpy = vi.spyOn(logger, 'warn').mockImplementation(() => undefined)

beforeEach(() => {
  initDatabase(':memory:')
  dir = mkdtempSync(join(tmpdir(), 'service-keys-'))
  keysDir = join(dir, '.agent-keys')
  infoSpy.mockClear()
  warnSpy.mockClear()
})
afterEach(() => {
  rmSync(dir, { recursive: true, force: true })
})

const ensure = (names: string[] | null, extra: Partial<Parameters<typeof ensureServiceKeys>[0]> = {}) =>
  ensureServiceKeys({ names, dir: keysDir, mode: 'shadow', agentIds: NO_AGENTS, ...extra })
const keyOf = (principal: string): string => {
  const m = /^X-Agent-Key: (mvak_[A-Za-z0-9_-]+)\n$/.exec(readFileSync(join(keysDir, principal), 'utf-8'))
  expect(m, 'the file is exactly one ready header line').not.toBeNull()
  return m![1]
}
const rowIds = () => (getDb().prepare('SELECT agent_id FROM agent_send_keys ORDER BY agent_id').all() as Array<{ agent_id: string }>).map((r) => r.agent_id)
const logged = () => JSON.stringify([infoSpy.mock.calls, warnSpy.mock.calls])

describe('the VAULT_SERVICE_KEYS setting', () => {
  const def = getSettingDefinition('VAULT_SERVICE_KEYS')!

  it('R1 exists, default empty, string type, owner-only on loosening', () => {
    expect(def).toBeDefined()
    expect(def.type).toBe('string')
    expect(def.default).toBe('')
    expect(typeof def.loosens).toBe('function')
  })
  it('R2 parseServiceKeyNames: empty is an empty list; each name must match ^[a-z0-9][a-z0-9-]{0,39}$; any bad entry makes the list null', () => {
    expect(parseServiceKeyNames('')).toEqual([])
    expect(parseServiceKeyNames('  ')).toEqual([])
    expect(parseServiceKeyNames('hangkapu, szamlamento')).toEqual(['hangkapu', 'szamlamento'])
    expect(parseServiceKeyNames('a,a,b')).toEqual(['a', 'b'])
    expect(parseServiceKeyNames('a'.repeat(40))).toEqual(['a'.repeat(40)])
    for (const bad of ['a'.repeat(41), 'Hangkapu', '-x', 'a_b', 'a b', 'a,,b', 'a,', ',a', 'svc/x', '../x', 'x.y']) {
      expect(parseServiceKeyNames(bad), bad).toBeNull()
    }
  })
  it('R3 validateSettingValue refuses a bad list and accepts a good one', () => {
    expect(validateSettingValue(def, 'hangkapu,szamlamento').ok).toBe(true)
    expect(validateSettingValue(def, '').ok).toBe(true)
    expect(validateSettingValue(def, 'Bad Name').ok).toBe(false)
  })
  it('R4 loosens: a name the old list did not hold is a loosening; removing, keeping or reordering is not', () => {
    const l = def.loosens!
    expect(l('', 'a')).toBe(true)
    expect(l('a', 'a,b')).toBe(true)
    expect(l('a', 'b')).toBe(true)
    expect(l('a,b', 'b,a')).toBe(false)
    expect(l('a,b', 'a')).toBe(false)
    expect(l('a', '')).toBe(false)
    expect(l('a', 'a')).toBe(false)
    expect(l(' a ', 'a')).toBe(false)
  })
})

describe('ensureServiceKeys', () => {
  it('K1 mints svc-<name> into a 0600 file in a 0700 dir; the key resolves to the principal; the only log is the ready line', () => {
    const r = ensure(['hangkapu'])
    expect(r).toEqual({ ready: ['svc-hangkapu'], minted: ['svc-hangkapu'], refused: [], revoked: [], failed: [] })
    expect(servicePrincipal('hangkapu')).toBe('svc-hangkapu')
    expect(statSync(join(keysDir, 'svc-hangkapu')).mode & 0o777).toBe(0o600)
    expect(statSync(keysDir).mode & 0o777).toBe(0o700)
    const key = keyOf('svc-hangkapu')
    expect(resolveAgentSendKey(key)).toEqual({ agentId: 'svc-hangkapu', which: 'current' })
    expect(infoSpy.mock.calls.map((c) => c[0])).toEqual(['service key ready: svc-hangkapu'])
    expect(warnSpy).not.toHaveBeenCalled()
    expect(logged()).not.toContain(key)
  })

  it('K2 a second call keeps a valid key: same key, nothing minted, no prev hash appears', () => {
    ensure(['hangkapu', 'szamlamento'])
    const first = keyOf('svc-hangkapu')
    const r = ensure(['hangkapu', 'szamlamento'])
    expect(r.minted).toEqual([])
    expect(r.ready).toEqual(['svc-hangkapu', 'svc-szamlamento'])
    expect(keyOf('svc-hangkapu')).toBe(first)
    const row = getDb().prepare("SELECT prev_hash FROM agent_send_keys WHERE agent_id = 'svc-hangkapu'").get() as { prev_hash: string | null }
    expect(row.prev_hash).toBeNull()
    expect(readdirSync(keysDir).sort()).toEqual(['svc-hangkapu', 'svc-szamlamento'])
  })

  it('K3 a missing key file is re-minted; a file whose hash is not in the table is re-minted', () => {
    ensure(['hangkapu'])
    rmSync(join(keysDir, 'svc-hangkapu'))
    expect(ensure(['hangkapu']).minted).toEqual(['svc-hangkapu'])
    const key = keyOf('svc-hangkapu')
    expect(resolveAgentSendKey(key)?.agentId).toBe('svc-hangkapu')
    // the row is gone while the file stays: the file no longer holds a live key
    getDb().prepare("DELETE FROM agent_send_keys WHERE agent_id = 'svc-hangkapu'").run()
    expect(ensure(['hangkapu']).minted).toEqual(['svc-hangkapu'])
    expect(keyOf('svc-hangkapu')).not.toBe(key)
    expect(resolveAgentSendKey(key)).toBeNull()
  })

  it('K4 a file holding the key of ANOTHER principal is not accepted as the service key', () => {
    ensure(['hangkapu'])
    const other = mintAgentSendKey('feszek')
    writeFileSync(join(keysDir, 'svc-hangkapu'), `X-Agent-Key: ${other}\n`, { mode: 0o600 })
    expect(ensure(['hangkapu']).minted).toEqual(['svc-hangkapu'])
    expect(resolveAgentSendKey(keyOf('svc-hangkapu'))?.agentId).toBe('svc-hangkapu')
  })

  it('K5 a loose-mode, oversized or garbage file is replaced by a fresh key', () => {
    ensure(['hangkapu'])
    const path = join(keysDir, 'svc-hangkapu')
    const good = keyOf('svc-hangkapu')
    chmodSync(path, 0o644)
    expect(ensure(['hangkapu']).minted).toEqual(['svc-hangkapu'])
    expect(statSync(path).mode & 0o777).toBe(0o600)
    expect(keyOf('svc-hangkapu')).not.toBe(good)
    writeFileSync(path, 'x'.repeat(400), { mode: 0o600 })
    expect(ensure(['hangkapu']).minted).toEqual(['svc-hangkapu'])
    writeFileSync(path, 'not a key line\n', { mode: 0o600 })
    expect(ensure(['hangkapu']).minted).toEqual(['svc-hangkapu'])
    expect(resolveAgentSendKey(keyOf('svc-hangkapu'))?.which).toBe('current')
  })

  it('K6 a name removed from the list: its keys are revoked, the file stays, the others are untouched', () => {
    ensure(['hangkapu', 'szamlamento'])
    const keep = keyOf('svc-szamlamento')
    const gone = keyOf('svc-hangkapu')
    const r = ensure(['szamlamento'])
    expect(r.revoked).toEqual(['svc-hangkapu'])
    expect(resolveAgentSendKey(gone)).toBeNull()
    expect(existsSync(join(keysDir, 'svc-hangkapu'))).toBe(true)
    expect(resolveAgentSendKey(keep)?.agentId).toBe('svc-szamlamento')
    expect(rowIds()).toEqual(['svc-szamlamento'])
    expect(infoSpy.mock.calls.map((c) => c[0])).toContain('service key revoked: svc-hangkapu')
    expect(logged()).not.toContain(gone)
    // an empty list revokes the rest
    expect(ensure([]).revoked).toEqual(['svc-szamlamento'])
    expect(rowIds()).toEqual([])
  })

  it('K7 a malformed list (null) changes nothing: no mint, no revoke', () => {
    ensure(['hangkapu'])
    const key = keyOf('svc-hangkapu')
    const r = ensure(null)
    expect(r).toEqual({ ready: [], minted: [], refused: [], revoked: [], failed: [] })
    expect(resolveAgentSendKey(key)?.agentId).toBe('svc-hangkapu')
  })

  it('K8 a real agent with the id svc-<name> is refused: no mint, no file, and its own key row is never revoked', () => {
    const own = mintAgentSendKey('svc-hangkapu') // the agent svc-hangkapu holds a key of its own
    const r = ensure(['hangkapu', 'szamlamento'], { agentIds: () => ['svc-hangkapu', 'feszek'] })
    expect(r.refused).toEqual(['svc-hangkapu'])
    expect(r.ready).toEqual(['svc-szamlamento'])
    expect(existsSync(join(keysDir, 'svc-hangkapu'))).toBe(false)
    expect(resolveAgentSendKey(own)?.agentId).toBe('svc-hangkapu') // not rotated, not revoked
    // and when it leaves the list the agent's row survives the revoke pass
    expect(ensure([], { agentIds: () => ['svc-hangkapu'] }).revoked).toEqual(['svc-szamlamento'])
    expect(resolveAgentSendKey(own)?.agentId).toBe('svc-hangkapu')
  })

  it('K9 MESSAGE_SENDER_AUTH=off: inert, nothing minted or revoked', () => {
    ensure(['hangkapu'])
    const key = keyOf('svc-hangkapu')
    const r = ensure([], { mode: 'off' })
    expect(r).toEqual({ ready: [], minted: [], refused: [], revoked: [], failed: [] })
    expect(resolveAgentSendKey(key)?.agentId).toBe('svc-hangkapu')
    expect(ensureServiceKeys({ names: ['x'], dir: join(dir, 'other'), mode: 'off', agentIds: NO_AGENTS }).ready).toEqual([])
    expect(existsSync(join(dir, 'other'))).toBe(false)
  })

  it('K10 a symlinked keys dir: nothing is written through it, the service is reported failed, never a throw', () => {
    const linked = join(dir, 'link')
    symlinkSync(dir, linked)
    const r = ensureServiceKeys({ names: ['hangkapu'], dir: linked, mode: 'shadow', agentIds: NO_AGENTS })
    expect(r.failed).toEqual(['svc-hangkapu'])
    expect(r.ready).toEqual([])
    expect(lstatSync(linked).isSymbolicLink()).toBe(true)
    expect(existsSync(join(dir, 'svc-hangkapu'))).toBe(false)
    expect(rowIds()).toEqual([]) // no hash is left behind
  })

  it('K11 a key-store failure never throws out of ensureServiceKeys', () => {
    getDb().close()
    expect(() => ensure(['hangkapu'])).not.toThrow()
    expect(ensure(['hangkapu']).ready).toEqual([])
  })

  it('K12 the names come from the registry setting when none are passed', () => {
    const r = ensureServiceKeys({ dir: keysDir, mode: 'shadow', agentIds: NO_AGENTS })
    expect(r.ready).toEqual([]) // the code default is the empty list: nothing to do
    expect(existsSync(keysDir)).toBe(false)
  })
})
