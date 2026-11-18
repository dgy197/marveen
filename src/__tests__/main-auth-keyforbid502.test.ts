import { describe, it, expect } from 'vitest'
import { decideMainAuth, type MainAuthInputs } from '../web/main-auth.js'

// KEYFORBID502 (card 502aae6b U1c, BE-B2 / U1a N3): under INTERACTIVE_ANTHROPIC_KEY_POLICY=forbid no key may reach the
// main pane's auth file and nothing may be stamped approved; db495a22 did not read the .env key then and unset an
// inherited one. Pure decision only: nothing is written.

const base: MainAuthInputs = {
  authMode: 'shared', installMode: 'subscription', vaultKey: '', envKey: '', oauthToken: 'tok',
  cfgKind: 'shared', cfgDir: null, customProvider: false, home: '/h',
}

describe('KEYFORBID502: forbid keeps every key out of the main pane', () => {
  it('api mode with a vault key: no key, no stamp, the reason is key-forbidden, the key is unset after', () => {
    const d = decideMainAuth({ ...base, authMode: 'api', vaultKey: 'vk-1', keyPolicy: 'forbid' })
    expect(d.effective).not.toBe('api')
    expect(d.key).toBe('')
    expect(d.stampTarget).toBeNull()
    expect(d.conflict).toBe('key-forbidden')
    expect(d.postUnset).toContain('ANTHROPIC_API_KEY')
  })
  it('api mode with only the .env key: the same', () => {
    const d = decideMainAuth({ ...base, authMode: 'api', envKey: 'ek-1', keyPolicy: 'forbid' })
    expect(d.key).toBe('')
    expect(d.keySource).toBeNull()
    expect(d.stampTarget).toBeNull()
  })
  it('a key-only install: no key in the pane, nothing stamped', () => {
    const d = decideMainAuth({ ...base, installMode: 'keyonly', envKey: 'ek-1', oauthToken: '', keyPolicy: 'forbid' })
    expect(d.effective).toBe('none')
    expect(d.key).toBe('')
    expect(d.stampTarget).toBeNull()
    expect(d.postUnset).toContain('ANTHROPIC_API_KEY')
  })
  it('control: allow keeps the api mode on the key', () => {
    const d = decideMainAuth({ ...base, authMode: 'api', vaultKey: 'vk-1', keyPolicy: 'allow' })
    expect(d.effective).toBe('api')
    expect(d.key).toBe('vk-1')
  })
  it('control: no policy given (older callers) behaves as allow', () => {
    const d = decideMainAuth({ ...base, installMode: 'keyonly', envKey: 'ek-1', oauthToken: '' })
    expect(d.effective).toBe('keyonly')
    expect(d.key).toBe('ek-1')
  })
})
