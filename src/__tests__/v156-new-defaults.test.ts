// Card ff8723f2 (B1, E4): every setting the v1.56.0 upstream added is OFF by default, so until the owner switches a
// feature on the system behaves as before the merge. The key names are read from the registry, not typed here: a key
// of one of these families that is new to the registry and not pinned below fails the test, so a later merge cannot
// slip an "on" default in unnoticed.
import { describe, it, expect } from 'vitest'
import { SETTINGS_REGISTRY } from '../config-registry.js'

const FAMILIES: Array<[string, RegExp]> = [
  ['APPROVAL_TELEGRAM_*', /^APPROVAL_TELEGRAM_/],
  ['DISCORD_VOICE*', /^DISCORD_VOICE/],
  ['VOICE_LIVE_*', /^VOICE_LIVE_/],
  ['WORKER_OAUTH_TOKEN_FILE*', /^WORKER_OAUTH_TOKEN_FILE/],
  ['MARVEEN_WHISPER_*', /^MARVEEN_WHISPER_/],
]

// The pinned default of every key. Switches and targets are off or empty. The tuning values only act once their
// master switch (DISCORD_VOICE) is on; MARVEEN_WHISPER_* defaults are today's behavior (cpu, int8).
const PINNED: Record<string, string | number> = {
  APPROVAL_TELEGRAM_BOT: 'off',
  APPROVAL_TELEGRAM_OWNER_ID: '',
  DISCORD_VOICE: '0',
  DISCORD_VOICE_CHANNELS: '',
  DISCORD_VOICE_WAKE_WORD: '',
  DISCORD_VOICE_TTS_VOICE: 'hu_HU-anna-medium',
  DISCORD_VOICE_END_SILENCE_MS: 800,
  DISCORD_VOICE_MERGE_MS: 2200,
  DISCORD_VOICE_BARGE_IN: '1',
  DISCORD_VOICE_BARGE_DUCK_PCT: 25,
  DISCORD_VOICE_JOIN_NOTICE: '',
  DISCORD_VOICE_CONVERSATION_IDLE_S: 120,
  WORKER_OAUTH_TOKEN_FILE: '',
  WORKER_OAUTH_TOKEN_FILE_FAST: '',
  MARVEEN_WHISPER_DEVICE: 'cpu',
  MARVEEN_WHISPER_COMPUTE_TYPE: 'int8',
}

const byKey = new Map(SETTINGS_REGISTRY.map((d) => [d.key, d]))
const familyKeys = (rx: RegExp) => SETTINGS_REGISTRY.map((d) => d.key).filter((k) => rx.test(k))

describe('v1.56.0 settings: the default is off', () => {
  for (const [label, rx] of FAMILIES) {
    it(`${label}: the family exists and every key is accounted for`, () => {
      const keys = familyKeys(rx)
      expect(keys.length, `${label} must have registry keys`).toBeGreaterThan(0)
      const unpinned = keys.filter((k) => !(k in PINNED) && !k.startsWith('VOICE_LIVE_'))
      expect(unpinned, 'new keys: decide and pin their off default here').toEqual([])
    })
  }

  it('each pinned key is in the registry with exactly the pinned default', () => {
    for (const [key, want] of Object.entries(PINNED)) {
      const def = byKey.get(key)
      expect(def, key).toBeDefined()
      expect(def!.default, key).toBe(want)
    }
  })

  it('the master switches are off, and switching them on counts as loosening (owner session only)', () => {
    const tg = byKey.get('APPROVAL_TELEGRAM_BOT')!
    expect(String(tg.default).toLowerCase()).toBe('off')
    expect(tg.loosens?.('off', 'on')).toBe(true)
    expect(tg.loosens?.('on', 'off')).toBe(false)
    const voice = byKey.get('DISCORD_VOICE')!
    expect(voice.default).toBe('0')
    expect(voice.loosens?.('0', '1')).toBe(true)
    expect(voice.loosens?.('1', '0')).toBe(false)
  })

  it('VOICE_LIVE_*: every key is empty by default, owner-gated and overrides-only', () => {
    const keys = familyKeys(/^VOICE_LIVE_/)
    expect(keys.length).toBeGreaterThan(0)
    for (const k of keys) {
      const def = byKey.get(k)!
      expect(def.default, k).toBe('')
      expect(def.ownerGated, `${k} ownerGated`).toBe(true)
      expect(def.overridesOnly, `${k} overridesOnly`).toBe(true)
    }
  })

  it('WORKER_OAUTH_TOKEN_FILE*: empty (the fleet token stays), owner-gated, never secret-valued in the registry', () => {
    for (const k of familyKeys(/^WORKER_OAUTH_TOKEN_FILE/)) {
      const def = byKey.get(k)!
      expect(def.default, k).toBe('')
      expect(def.ownerGated, `${k} ownerGated`).toBe(true)
    }
  })

  it('MARVEEN_WHISPER_*: the defaults are cpu and int8, both inside their allowed sets', () => {
    const dev = byKey.get('MARVEEN_WHISPER_DEVICE')!
    const ct = byKey.get('MARVEEN_WHISPER_COMPUTE_TYPE')!
    expect(dev.valueSet).toContain(dev.default)
    expect(ct.valueSet).toContain(ct.default)
  })
})
