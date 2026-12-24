// Card 7a5f3ca7: the self-pace and db-write gates decide inside withPathMemo (self-pace-gate.mjs), so a missing directory
// is asked from the disk once per decision, not once per word x cwd. On macOS a missing name under /home costs ~10 ms a
// probe (the automounter), and a text with a few dozen of them ran past the deadline and was denied. The memo must change
// no path key, must not outlive its decision, and the probe COUNT (not wall-clock) must not grow with the words.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision as selfPace, pathKey, withPathMemo, __probeStats, __resetProbeStats } from '../../scripts/self-pace-gate.mjs'
// @ts-expect-error -- plain .mjs module, no types
import { gateDecision as dbWrite } from '../../scripts/hooks/db-write-gate.mjs'
import { lstatSync, mkdtempSync, mkdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

const GATE_FILE = 'tool-path-gate.json' // one of PROTECTED_STORE_FILES

let tmp = ''
let store = ''
let self = ''
let corpus: string[] = []

beforeAll(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), 'pathmemo-')))
  store = join(tmp, 'store')
  self = join(tmp, 'agents', 'samu')
  for (const d of [store, self, join(tmp, 'dir'), join(tmp, '.claude', 'skills', 'x')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(store, GATE_FILE), '{}')
  writeFileSync(join(tmp, 'dir', 'file.txt'), 'x')
  symlinkSync(join(tmp, 'dir'), join(tmp, 'link'))
  symlinkSync(join(tmp, 'nowhere', 'deep'), join(tmp, 'dangling'))
  symlinkSync(join(tmp, 'loopB'), join(tmp, 'loopA'))
  symlinkSync(join(tmp, 'loopA'), join(tmp, 'loopB'))
  corpus = [
    join(tmp, 'dir', 'file.txt'), join(tmp, 'dir', 'missing', 'x'), join(tmp, 'DIR', 'File.txt'),
    join(tmp, 'gone', 'a', 'b'), join(tmp, 'gone'), join(tmp, 'gone', 'a', 'b', 'c'),
    join(tmp, 'gone') + '/../dir/file.txt', join(tmp, 'gone') + '/a/../../dir', join(tmp, 'gone') + '//a/',
    join(tmp, 'link', 'file.txt'), join(tmp, 'link', 'missing', 'y'),
    join(tmp, 'dangling'), join(tmp, 'dangling', 'x'), join(tmp, 'dir', 'file.txt', 'x'),
    join(tmp, 'loopA'), join(tmp, 'loopA', 'x'), '/', 'rel/x',
  ]
})
afterAll(() => { if (tmp) rmSync(tmp, { recursive: true, force: true }) })

const total = () => __probeStats.realpath + __probeStats.lstat + __probeStats.readlink
type Run = (command: string, tool?: string, input?: Record<string, unknown>) => { deny: boolean }
const gates: Array<[string, Run]> = [
  ['self-pace', (command, tool = 'Bash', input = { command }) => selfPace(tool, input, { storeDir: store, allowlistPath: join(store, 'egress-allowlist.json'), cwd: self })],
  ['db-write', (command, tool = 'Bash', input = { command }) => dbWrite(tool, input, { root: tmp, cwd: self, subAgent: true, projectDir: self, configDir: null })],
]
// what each gate protects in the temp tree: a directory, and a file name in it
const target: Record<string, () => [string, string]> = {
  'self-pace': () => [store, GATE_FILE],
  'db-write': () => [join(tmp, '.claude', 'skills', 'x'), 'SKILL.md'],
}

describe('withPathMemo changes no path key', () => {
  it('one shared memo over the corpus, forwards, backwards and asked twice, equals the keys without a memo', () => {
    const plain = new Map(corpus.map((p) => [p, pathKey(p)]))
    for (const order of [corpus, [...corpus].reverse()]) {
      withPathMemo(() => {
        for (const p of [...order, ...order]) expect(pathKey(p), p).toStrictEqual(plain.get(p))
      })
    }
  })
})

describe.runIf(process.platform === 'darwin')('a macOS magic root: the memo changes nothing under it', () => {
  const rows: Array<[string, () => string]> = [
    ['/.vol/<dev>/<ino>', () => { const st = statSync(tmp); return `/.vol/${st.dev}/${st.ino}` }],
    ['/.resolve/1', () => `/.resolve/1${tmp}`],
    ['a link to /.vol/<dev>', () => { const st = statSync(tmp), l = join(tmp, 'vol'); symlinkSync(`/.vol/${st.dev}`, l); return `${l}/${st.ino}` }],
  ]
  it.each(rows)('%s', (_name, at) => {
    const root = at()
    const deep = `${root}/link`
    let up = root
    const ups = [root]
    while (up.lastIndexOf('/') > 0) ups.push(up = up.slice(0, up.lastIndexOf('/')))
    // card 6a315ce5: a /.vol path throws (a file named by number), a /.resolve one has the key of the ordinary name
    const read = (p: string) => { try { return pathKey(p) } catch (e) { return (e as Error).message } }
    const plain = read(deep)
    withPathMemo(() => {
      for (const p of ups.reverse()) read(p) // the missing parents are asked first
      expect(read(deep)).toStrictEqual(plain)
    })
    if (root.startsWith('/.')) { // the row is live: the link is seen and followed
      expect(lstatSync(deep).isSymbolicLink()).toBe(true)
      if (root.startsWith('/.vol')) expect(plain).toContain('MACALIAS1225')
      else expect(plain).toStrictEqual(pathKey(join(tmp, 'dir')))
    }
  })
})

describe('the memo lives for one outermost call', () => {
  it('a second key inside the call asks nothing, a key after the call uses no memo', () => {
    __resetProbeStats()
    withPathMemo(() => {
      pathKey(corpus[3])
      const first = total()
      expect(first).toBeGreaterThan(0)
      pathKey(corpus[3])
      withPathMemo(() => pathKey(corpus[3])) // nested: the outer memo is kept
      pathKey(corpus[3])
      expect(total()).toBe(first)
    })
    const after = total()
    pathKey(corpus[3]) // the plain walk, which counts no probe
    expect(total()).toBe(after)
  })
  it('a throw inside the call drops the memo too', () => {
    expect(() => withPathMemo(() => { pathKey(corpus[3]); throw new Error('x') })).toThrow('x')
    const later = join(tmp, 'gone', 'a', 'b')
    mkdirSync(later, { recursive: true })
    try {
      symlinkSync(join(tmp, 'dir'), join(later, 'l'))
      expect(pathKey(join(later, 'l', 'file.txt'))).toStrictEqual(pathKey(join(tmp, 'dir', 'file.txt')))
      __resetProbeStats()
      pathKey(corpus[3])
      expect(total()).toBe(0)
    } finally {
      rmSync(join(tmp, 'gone'), { recursive: true, force: true })
    }
  })
})

describe.each(gates)('%s gate', (name, run) => {
  it('a link into the protected directory is denied, a missing directory before it hides nothing', () => {
    const [dir, file] = target[name]()
    const link = join(tmp, `into-${name}`)
    symlinkSync(dir, link)
    try {
      const gone = join(tmp, 'gone', 'deep')
      expect(run(`echo x > ${link}/${file}`).deny).toBe(true)
      expect(run(`cd ${gone}; cat a/b.txt; cd ${link} && echo x > ${file}`).deny).toBe(true)
      expect(run(`cat ${gone}/a; echo x > ${tmp}/agents/../into-${name}/${file}`).deny).toBe(true)
    } finally {
      rmSync(link, { force: true })
    }
  })

  it('a tree that changes between two decisions is read fresh', () => {
    const [dir, file] = target[name]()
    const later = join(tmp, `later-${name}`)
    const write = () => run('', 'Write', { file_path: later, content: 'x' }).deny // the link is to the file itself
    expect(write()).toBe(false)
    symlinkSync(join(dir, file), later)
    try {
      expect(write()).toBe(true)
    } finally {
      rmSync(later, { force: true })
    }
    expect(write()).toBe(false)
  })

  it('the probe count does not grow with the cds and the relative words under a missing directory', () => {
    const probes = (n: number) => {
      const command = Array.from({ length: n }, (_, i) => `cd ${tmp}/missing/d${i} && cat a${i}/b.txt`).join('\n')
      __resetProbeStats()
      expect(run(command)).toEqual({ deny: false })
      return total()
    }
    probes(2) // the first decision of a process also builds the gate's own tables
    const few = probes(4)
    expect(few).toBeGreaterThan(0) // the decision does run inside the memo
    expect(probes(12)).toBe(few)
  })
})
