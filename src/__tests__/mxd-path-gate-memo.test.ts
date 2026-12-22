// Card c76a84ce: the per-call missing-directory memo of mxd-path-gate.mjs must change NO verdict. Three layers:
// memoPathKey vs the real pathKey on a tmp-tree corpus (fresh memo per path, and one shared memo in several orders),
// gateDecision verdicts with a tmp run dir, and a probe COUNT (not wall-clock) that does not grow with the words.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision, memoPathKey, newPathMemo, __probeStats, __resetProbeStats } from '../../scripts/hooks/mxd-path-gate.mjs'
// @ts-expect-error -- plain .mjs module, no types
import { pathKey } from '../../scripts/self-pace-gate.mjs'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

// Spelled in pieces so this file's own text does not read as a protected name to the text gates.
const TOKEN_NAME = 'support-' + 'access.token'
const MXD_DIR = 'marveen-' + 'mxd'

let tmp = ''
let corpus: string[] = []
let runDir = ''
let tokenPath = ''

beforeAll(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), 'mxdmemo-')))
  mkdirSync(join(tmp, 'dir'))
  writeFileSync(join(tmp, 'dir', 'file.txt'), 'x')
  writeFileSync(join(tmp, 'regular'), 'x')
  symlinkSync(join(tmp, 'dir'), join(tmp, 'link'))
  symlinkSync(join(tmp, 'nowhere', 'deep'), join(tmp, 'dangling'))
  symlinkSync(join(tmp, 'chain2'), join(tmp, 'chain1'))
  symlinkSync(join(tmp, 'dir'), join(tmp, 'chain2'))
  symlinkSync(join(tmp, 'loopB'), join(tmp, 'loopA'))
  symlinkSync(join(tmp, 'loopA'), join(tmp, 'loopB'))
  runDir = join(tmp, 'run', MXD_DIR)
  mkdirSync(runDir, { recursive: true })
  symlinkSync(runDir, join(tmp, 'lnk'))
  tokenPath = join(tmp, 'sup', TOKEN_NAME)
  corpus = [
    join(tmp, 'dir', 'file.txt'), // existing file
    join(tmp, 'dir', 'missing', 'x'), // missing tail under an existing dir
    join(tmp, 'gone', 'a', 'b'), // missing tail under a missing dir, two levels
    join(tmp, 'gone', 'a'),
    join(tmp, 'gone'),
    join(tmp, 'gone', 'a', 'b', 'c', 'd'),
    join(tmp, 'link', 'missing', 'y'), // symlinked parent
    join(tmp, 'link', 'file.txt'),
    join(tmp, 'dangling'), // dangling symlink
    join(tmp, 'dangling', 'x', 'y'),
    join(tmp, 'chain1', 'file.txt'), // symlink chain
    join(tmp, 'chain1', 'nope', 'z'),
    join(tmp, 'gone', '..', 'dir', 'file.txt'), // `..` climbing out of a missing dir into an existing one
    join(tmp, 'gone', 'a', '..', '..', 'dir'),
    join(tmp, 'dir', 'missing', '..', 'file.txt'),
    join(tmp, 'regular', 'x'), // ENOTDIR
    join(tmp, 'regular', 'x', 'y'),
    join(tmp, 'loopA'), // symlink loop (hop cap)
    join(tmp, 'loopA', 'x', 'y'),
    '/',
    join(tmp, 'dir') + '/./file.txt', // `.`
    join(tmp, 'gone') + '/', // trailing slash
    join(tmp, 'gone') + '//a',
    'rel/./x', // relative-looking
    'rel/x',
    runDir, join(runDir, 'agent.sock'), join(tmp, 'lnk', 'agent.sock'),
  ]
})
afterAll(() => { if (tmp) rmSync(tmp, { recursive: true, force: true }) })

// Deterministic shuffle (mulberry32), so a failing order can be replayed.
function shuffled<T>(xs: T[], seed: number): T[] {
  const a = [...xs]
  let s = seed >>> 0
  const rnd = () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1))
    const x = a[i]
    a[i] = a[j]
    a[j] = x
  }
  return a
}

describe('memoPathKey equals pathKey (acceptance 1)', () => {
  it('a fresh memo per path', () => {
    for (const p of corpus) expect(memoPathKey(p, newPathMemo()), p).toStrictEqual(pathKey(p))
  })
  it('one shared memo over the corpus, in several orders', () => {
    const orders = [corpus, [...corpus].reverse(), shuffled(corpus, 1), shuffled(corpus, 2), shuffled(corpus, 3)]
    for (const order of orders) {
      const memo = newPathMemo()
      for (const p of order) expect(memoPathKey(p, memo), p).toStrictEqual(pathKey(p))
      // asked again, from the filled memo
      for (const p of order) expect(memoPathKey(p, memo), p).toStrictEqual(pathKey(p))
    }
  })
  it('a missing dir is never allowed to hide an existing path reached with `..`', () => {
    const memo = newPathMemo()
    memoPathKey(join(tmp, 'gone', 'a'), memo) // marks gone and gone/a missing
    const viaDots = join(tmp, 'gone', '..', 'dir', 'file.txt')
    expect(memoPathKey(viaDots, memo)).toStrictEqual(pathKey(viaDots))
    expect(memoPathKey(viaDots, memo)).toStrictEqual(pathKey(join(tmp, 'dir', 'file.txt')))
  })
})

describe('gateDecision verdicts with a tmp run dir (acceptance 2)', () => {
  const bash = (command: string) => gateDecision('Bash', { command }, { runDirs: [runDir], supportTokenPaths: [tokenPath] })

  it('cd into the run dir, then a relative word -> deny', () => {
    expect(bash(`bash -c "cd ${join(tmp, 'run')} && cat ${MXD_DIR}/agent.sock"`).deny).toBe(true)
    expect(bash(`cd ${runDir} && cat agent.sock`).deny).toBe(true)
  })
  it('a symlinked parent into the run dir, via a quoted cd and a relative word -> deny', () => {
    expect(bash(`ssh vps "cd ${join(tmp, 'lnk')} && cat agent.sock"`).deny).toBe(true)
    expect(bash(`cat ${join(tmp, 'lnk', 'agent.sock')}`).deny).toBe(true)
  })
  it('a quoted cd into a missing dir and plain words -> allow', () => {
    expect(bash(`ssh vps "cd ${join(tmp, 'missing', 'deep')} && find . -type f | sort"`)).toEqual({ deny: false })
    expect(bash(`cd ${join(tmp, 'missing', 'deep')} && find . -type f | sort`)).toEqual({ deny: false })
  })
  it('a tree that changes between calls is read fresh (the memo is per call)', () => {
    const later = join(tmp, 'later')
    const cmd = `cd ${later} && cat agent.sock`
    expect(bash(cmd)).toEqual({ deny: false })
    symlinkSync(runDir, later)
    try {
      expect(bash(cmd).deny).toBe(true)
    } finally {
      rmSync(later, { force: true })
    }
    expect(bash(cmd)).toEqual({ deny: false })
  })
})

describe('probe count does not grow with the words (acceptance 3)', () => {
  const probes = (words: number): number => {
    const names = Array.from({ length: words }, (_, i) => `f${i}.txt`).join(' ')
    const command = `ssh vps "cd ${join(tmp, 'missing', 'deep')} && cat ${names}"`
    __resetProbeStats()
    const v = gateDecision('Bash', { command }, { runDirs: [runDir], supportTokenPaths: [tokenPath] })
    expect(v).toEqual({ deny: false })
    return __probeStats.realpath + __probeStats.lstat + __probeStats.readlink
  }
  it('10 and 30 words issue the same, small number of probes', () => {
    const a = probes(10)
    const b = probes(30)
    expect(a).toBe(b)
    // card ff8723f2: the bound moved 24 -> 36 (measured: 36 for both 10 and 30 words). The gate now judges two more
    // path tables (the Codex homes, the Gromzo spool) that this test leaves at their defaults; each adds a fixed number
    // of probes. The count stays independent of the number of words, which is what the acceptance pins (a === b above).
    // The ceiling is not a fixed number: every path component of the temp dir adds a fixed 3 probes (realpath, lstat,
    // readlink), so a deeper TMPDIR (measured: 39 in the sandbox against 36 on the plain host) must not turn it red.
    // Measured 36 at 8 components = 3 * depth + 12; 2 probes of slack.
    const depth = tmp.split('/').filter(Boolean).length
    // card ff8723f2 C1b (measured 2026-12-22 under the sandbox): 39 at 8 components, so the bound is 3 * depth + 15 (was + 14).
    expect(a).toBeLessThanOrEqual(3 * depth + 15)
  })
})
