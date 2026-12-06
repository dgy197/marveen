// Card 95042da9 tripwire: the email_send ceiling is pinned at 2 on this install (owner decision: level 3 lets
// the mail approval gate wave every send through). Upstream commit 6eed23bf (EMAILMAX3-1115) raised it to 3 in
// the seed and in MAX_LEVEL_RAISES; the next upstream merge that brings that back fails here, loudly.
import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { AUTONOMY_CEILING_PINS } from '../web/autonomy-ceiling-pins.js'

const ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const mod = (await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'autonomy-config-merge.mjs')).href)) as {
  CEILING_PINS: Record<string, number>
  MAX_LEVEL_RAISES: ReadonlyArray<{ key: string; from: number; to: number }>
}
const SEED = JSON.parse(readFileSync(join(ROOT, 'seed-config', 'autonomy-config.json'), 'utf8')) as {
  categories: Array<{ key: string; maxLevel: unknown }>
}

describe('email_send ceiling pin (card 95042da9)', () => {
  it('the route pin equals the merge pin, and email_send is pinned at 2', () => {
    expect({ ...AUTONOMY_CEILING_PINS }).toEqual({ ...mod.CEILING_PINS })
    expect(AUTONOMY_CEILING_PINS.email_send).toBe(2)
  })

  it('the seed ships every pinned category at or below its pin', () => {
    for (const [key, pin] of Object.entries(AUTONOMY_CEILING_PINS)) {
      const c = SEED.categories.find((x) => x.key === key)
      expect(c, key).toBeDefined()
      expect(Number.isInteger(c!.maxLevel), key).toBe(true)
      expect(c!.maxLevel as number, key).toBeLessThanOrEqual(pin)
    }
  })

  it('no MAX_LEVEL_RAISES entry raises a pinned key above its pin', () => {
    for (const r of mod.MAX_LEVEL_RAISES) {
      const pin = AUTONOMY_CEILING_PINS[r.key as keyof typeof AUTONOMY_CEILING_PINS]
      if (pin !== undefined) expect(r.to, r.key).toBeLessThanOrEqual(pin)
    }
  })
})
