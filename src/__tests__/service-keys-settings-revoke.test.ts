// Card 8bf2b58e BE-1: VAULT_SERVICE_KEYS changes take effect at once. A service name taken off the list (write or
// reset) loses its key immediately, without a dashboard restart. Fake key dir and in-memory DB only.
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const h = vi.hoisted(() => ({ settings: new Map<string, string>(), keysDir: '' }))
vi.mock('../settings-store.js', () => ({
  getEffectiveSettingValue: (k: string) => h.settings.get(k) ?? '',
  getEffectiveSettingSource: (k: string) => ({ value: h.settings.get(k) ?? '', source: h.settings.has(k) ? 'override' : 'default' }),
  getSettingFallback: () => ({ value: '', source: 'default' }),
  setOverride: (k: string, v: unknown) => { h.settings.set(k, String(v)); return { ok: true } },
  clearOverride: (k: string) => { const had = h.settings.delete(k); return { ok: true, removed: had } },
}))
vi.mock('../db.js', async (orig) => ({ ...(await orig<typeof import('../db.js')>()), logConfigChange: () => {} }))
vi.mock('../store-watcher.js', () => ({ setStoreWriteActor: () => {} }))
vi.mock('../web/claude-rotation-heartbeat.js', () => ({ syncRotationHeartbeatTask: () => {} }))
// The route calls ensureServiceKeys() with no options; here that call lands in the temp key dir.
vi.mock('../web/service-keys.js', async (orig) => {
  const m = await orig<typeof import('../web/service-keys.js')>()
  return { ...m, ensureServiceKeys: (o: Parameters<typeof m.ensureServiceKeys>[0] = {}) => m.ensureServiceKeys({ dir: h.keysDir, mode: 'shadow', agentIds: () => [], ...o }) }
})

const { tryHandleSettings } = await import('../web/routes/settings.js')
const { ensureServiceKeys } = await import('../web/service-keys.js')
const { resolveAgentSendKey } = await import('../web/agent-send-keys.js')
const { initDatabase } = await import('../db.js')

async function call(method: 'POST' | 'DELETE', path: string, body?: unknown) {
  const out: { status: number; body: any } = { status: 200, body: null }
  const res: any = { writeHead(s: number) { out.status = s; return res }, setHeader() {}, end(c?: string) { if (c) out.body = JSON.parse(c) } }
  const str = body === undefined ? '' : JSON.stringify(body)
  const req: any = { headers: {}, on(ev: string, cb: (c?: Buffer) => void) { if (ev === 'data' && str) cb(Buffer.from(str)); if (ev === 'end') cb() } }
  const url = new URL(`http://localhost${path}`)
  expect(await tryHandleSettings({ req, res, path: url.pathname, method, url, auth: { kind: 'token' } } as any)).toBe(true)
  return out
}
const keyOf = (name: string): string => {
  const m = /^X-Agent-Key: (mvak_[A-Za-z0-9_-]+)\n$/.exec(readFileSync(join(h.keysDir, `svc-${name}`), 'utf-8'))
  expect(m).not.toBeNull()
  return m![1]
}

let base = ''
beforeEach(() => {
  initDatabase(':memory:')
  base = mkdtempSync(join(tmpdir(), 'svc-revoke-'))
  h.keysDir = join(base, '.agent-keys')
  h.settings.clear()
  h.settings.set('VAULT_SERVICE_KEYS', 'hangkapu,szamlamento')
  ensureServiceKeys()
})
afterAll(() => { if (base) rmSync(base, { recursive: true, force: true }) })

describe('BE-1: a service taken off VAULT_SERVICE_KEYS loses its key at once', () => {
  it('V1 write: the removed name is revoked right after the POST, the kept one still resolves', async () => {
    const gone = keyOf('hangkapu'); const kept = keyOf('szamlamento')
    expect(resolveAgentSendKey(gone)?.agentId).toBe('svc-hangkapu')
    const r = await call('POST', '/api/settings', { key: 'VAULT_SERVICE_KEYS', value: 'szamlamento' })
    expect(r.status).toBe(200)
    expect(resolveAgentSendKey(gone)).toBeNull()
    expect(resolveAgentSendKey(kept)?.agentId).toBe('svc-szamlamento')
  })
  it('V2 reset: DELETE of the override revokes every service key at once', async () => {
    const a = keyOf('hangkapu'); const b = keyOf('szamlamento')
    const r = await call('DELETE', '/api/settings/VAULT_SERVICE_KEYS')
    expect(r.status).toBe(200)
    expect(resolveAgentSendKey(a)).toBeNull()
    expect(resolveAgentSendKey(b)).toBeNull()
  })
  it('V3 another setting does not touch the service keys', async () => {
    const a = keyOf('hangkapu')
    await call('POST', '/api/settings', { key: 'VAULT_ACL_MODE', value: 'enforce' })
    expect(resolveAgentSendKey(a)?.agentId).toBe('svc-hangkapu')
  })
})
