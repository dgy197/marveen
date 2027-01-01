import { describe, it, expect } from 'vitest'
import { getSettingDefinition } from '../config-registry.js'

// Card 2ff2428c: the v1.58.0 merge switches nothing on. The values are literals on purpose, so that a later upstream
// merge that moves one of them turns this red.
describe('v1.58.0 merge defaults on this fork', () => {
  it.each([
    ['INTERNAL_APPROVALS', 'ask'],
    ['VAULT_PROGRAM_LOGIN', 'off'],
    ['NOTIFY_GROMZO', 'off'],
    ['CLAUDEMD_SHARED_RULES', '0'],
    ['AGENT_TOKENS_FOR', ''],
    ['MODEL_UPGRADE_NOTIFY', '0'],
    ['PLAN_GROUP_ROTATION', 'off'],
    ['AGENT_CREATE_AUTOSTART', 'off'],
    ['WORKER_CRED_PROMOTE', 'off'],
  ])('%s defaults to %j', (key, value) => {
    expect(getSettingDefinition(key)?.default).toBe(value)
  })

  it('the default agent model stays on Opus 5.5', () => {
    expect(getSettingDefinition('DEFAULT_AGENT_MODEL')?.default).toBe('claude-opus-5-5[1m]')
  })

  it('PLAN_GROUP_ROTATION takes on or off, and only switching it on loosens', () => {
    const def = getSettingDefinition('PLAN_GROUP_ROTATION')!
    expect(def.validate!('on')).toBeNull()
    expect(def.validate!('off')).toBeNull()
    expect(def.validate!('yes')).not.toBeNull()
    expect(def.loosens!('off', 'on')).toBe(true)
    expect(def.loosens!('on', 'off')).toBe(false)
  })
})
