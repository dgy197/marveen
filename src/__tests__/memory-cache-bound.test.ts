import { describe, it, expect, beforeAll, beforeEach } from 'vitest'
import {
  initDatabase,
  saveAgentMemory,
  getAgentMemories,
  clearMemoryCache,
  getMemoryCacheSize,
  MEMORY_CACHE_MAX_ENTRIES,
} from '../db.js'

// Card 5d3f32dc (review M1 of f90928e3): the listing cache key carries the date window and the
// stale cut-off. Those values are effectively unbounded (any from/to pair; "now minus N days" in
// whole seconds), and an entry only left the Map when the same key was read again after the TTL,
// so a stream of distinct windows grew the Map without limit.

beforeAll(() => {
  process.env.NODE_ENV = 'test'
  initDatabase(':memory:')
})

beforeEach(() => {
  clearMemoryCache()
})

const AGENT = 'cache-bound-agent'
const window = (i: number) => ({ fromTs: 1_000_000 + i, toTs: 2_000_000 + i })

describe('memory listing cache is bounded (M1)', () => {
  it('a stream of distinct date windows never takes the cache past its cap', () => {
    saveAgentMemory(AGENT, 'a row so the query has something to return', 'warm')
    for (let i = 0; i < MEMORY_CACHE_MAX_ENTRIES + 120; i++) {
      getAgentMemories(AGENT, 5, undefined, 0, window(i))
      expect(getMemoryCacheSize()).toBeLessThanOrEqual(MEMORY_CACHE_MAX_ENTRIES)
    }
    expect(getMemoryCacheSize()).toBe(MEMORY_CACHE_MAX_ENTRIES)
  })

  it('a stream of distinct stale cut-offs (a new value every second) is bounded the same way', () => {
    for (let i = 0; i < MEMORY_CACHE_MAX_ENTRIES + 50; i++) {
      getAgentMemories(AGENT, 5, undefined, 0, undefined, 1_700_000_000 + i)
    }
    expect(getMemoryCacheSize()).toBe(MEMORY_CACHE_MAX_ENTRIES)
  })

  it('the oldest entry goes first: the newest window is still served from the cache, the first one is not', () => {
    const first = getAgentMemories(AGENT, 5, undefined, 0, window(0))
    let last = first
    for (let i = 1; i < MEMORY_CACHE_MAX_ENTRIES + 10; i++) last = getAgentMemories(AGENT, 5, undefined, 0, window(i))
    expect(getAgentMemories(AGENT, 5, undefined, 0, window(MEMORY_CACHE_MAX_ENTRIES + 9))).toBe(last)
    expect(getAgentMemories(AGENT, 5, undefined, 0, window(0))).not.toBe(first)
  })

  it('below the cap nothing is evicted: a cached listing is still the same object', () => {
    const a = getAgentMemories(AGENT, 5, undefined, 0, window(1))
    getAgentMemories(AGENT, 5, undefined, 0, window(2))
    expect(getAgentMemories(AGENT, 5, undefined, 0, window(1))).toBe(a)
    expect(getMemoryCacheSize()).toBe(2)
  })
})
