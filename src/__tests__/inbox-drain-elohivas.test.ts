// scripts/hooks/inbox-drain.py calls the elohivas mod AFTER the drained text is
// out (card 7a9e6c75, hook half). The claimed messages are gone from the queue
// once the drain returns, so on ANY mod failure the stdout must stay
// byte-identical to the no-mod output (text + "\n") and the exit code 0.
// Spawned for real against a stub dashboard on 127.0.0.1, from a scratch install
// dir; the mod stubs are tiny python scripts under store/mods/elohivas/<12 hex>.
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest'
import { spawn } from 'node:child_process'
import http from 'node:http'
import { mkdtempSync, mkdirSync, copyFileSync, writeFileSync, rmSync, symlinkSync, existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type { AddressInfo } from 'node:net'

const HOOKS = join(__dirname, '..', '..', 'scripts', 'hooks')
const DRAIN_TEXT = '<channel source="agent-message">a beküldött üzenet</channel>'
const BASELINE = DRAIN_TEXT + '\n'
let server: http.Server
let port = 0
let install = ''
let outside = ''
let drainText = DRAIN_TEXT
let drains = 0
let acks = 0
let n = 0

beforeAll(async () => {
  // Stub dashboard speaking the reserve + acknowledge protocol (protocol 2, card ff8723f2 B2): `drains` counts the
  // reserves, `acks` the acknowledgements (which must come after the text AND the mod blocks).
  const RECEIPT = 'fedcba9876543210'.repeat(4)
  server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    if (req.method === 'GET') { res.end(JSON.stringify({ protocol: 2 })); return }
    let body = ''
    req.on('data', d => { body += d })
    req.on('end', () => {
      const action = JSON.parse(body || '{}').action
      if (action === 'reserve') {
        drains++
        res.end(JSON.stringify(drainText
          ? { protocol: 2, count: 1, text: drainText, receipt: RECEIPT }
          : { protocol: 2, count: 0, text: '', receipt: null }))
      } else if (action === 'ack' && JSON.parse(body).receipt === RECEIPT) {
        acks++
        res.end(JSON.stringify({ protocol: 2, acknowledged: 1 }))
      } else { res.writeHead(400); res.end('{}') }
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  port = (server.address() as AddressInfo).port
  install = mkdtempSync(join(tmpdir(), 'drain-elo-install-'))
  outside = mkdtempSync(join(tmpdir(), 'drain-elo-outside-'))
  mkdirSync(join(install, 'scripts', 'hooks'), { recursive: true })
  mkdirSync(join(install, 'store', 'mods', 'elohivas'), { recursive: true })
  for (const f of ['inbox-drain.py', 'ledger_lib.py', 'command_prompt.py']) copyFileSync(join(HOOKS, f), join(install, 'scripts', 'hooks', f))
  writeFileSync(join(install, 'store', '.dashboard-token'), 'tok\n')
})
afterAll(() => {
  server.close()
  rmSync(install, { recursive: true, force: true })
  rmSync(outside, { recursive: true, force: true })
})
beforeEach(() => { drains = 0; acks = 0; drainText = DRAIN_TEXT })

// A fresh 12-hex mod dir name per case (12 lowercase hex chars).
function modName(): string { return (0xabc000000000 + ++n).toString(16) }

// Writes <base>/<name>/hooks/elohivas.py with the given python body; returns the mod dir.
function makeMod(base: string, body: string): string {
  const dir = join(base, modName())
  mkdirSync(join(dir, 'hooks'), { recursive: true })
  writeFileSync(join(dir, 'hooks', 'elohivas.py'), body)
  return dir
}
const inStore = (body: string) => makeMod(join(install, 'store', 'mods', 'elohivas'), body)

// Stub that records that it ran (marker) and what it got on stdin.
const recording = (marker: string, tail: string) => `import sys
open(${JSON.stringify(marker)}, 'a').write(' '.join(sys.argv[1:]) + '\\n' + sys.stdin.read())
${tail}
`

function run(pluginDirs: string | undefined): Promise<{ code: number | null; stdout: string; ms: number }> {
  return new Promise(resolve => {
    const env: NodeJS.ProcessEnv = { ...process.env, WEB_PORT: String(port), MAIN_AGENT_ID: 'marveen', MARVEEN_AGENT_ID: 'marveen' }
    delete env.CLAUDE_CODE_PLUGIN_DIRS
    if (pluginDirs !== undefined) env.CLAUDE_CODE_PLUGIN_DIRS = pluginDirs
    const t0 = Date.now()
    const p = spawn('python3', [join(install, 'scripts', 'hooks', 'inbox-drain.py')], { env })
    let stdout = ''
    p.stdout.on('data', d => { stdout += d })
    p.on('close', code => resolve({ code, stdout, ms: Date.now() - t0 }))
    p.stdin.end(JSON.stringify({ prompt: 'szia', session_id: 'sess-1', cwd: install }))
  })
}

describe('inbox-drain.py and the elohivas mod', () => {
  it('(a) no CLAUDE_CODE_PLUGIN_DIRS: byte-identical to the no-mod output', async () => {
    const r = await run(undefined)
    expect(r.code).toBe(0)
    expect(drains).toBe(1)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(b) a mod that ignores stdin and exits 0 with no output (old 6c63-like): identical', async () => {
    const marker = join(outside, 'b.marker')
    const dir = inStore(`import sys, os\nopen(${JSON.stringify(marker)}, 'w').write('ran')\nos.close(0)\nsys.exit(0)\n`)
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(existsSync(marker)).toBe(true)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(c) a mod that sleeps 10 s is killed at ~4 s: identical output, total < 13 s', async () => {
    const dir = inStore('import time\ntime.sleep(10)\nprint("late")\n')
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(r.stdout).toBe(BASELINE)
    expect(r.ms).toBeGreaterThanOrEqual(3500)
    expect(r.ms).toBeLessThan(13000)
    // the hung mod does not cost the acknowledgement: it comes after the kill, inside the 8 s HTTP budget
    expect(acks).toBe(1)
  }, 20000)

  it('(d) a mod that exits 1 with output: identical', async () => {
    const dir = inStore('import sys\nsys.stdin.read()\nprint("<channel>blocks</channel>")\nsys.exit(1)\n')
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(d2) a mod that crashes with a traceback: identical', async () => {
    const dir = inStore('raise RuntimeError("boom")\n')
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(e1) a symlinked hooks/elohivas.py is not called', async () => {
    const marker = join(outside, 'e1.marker')
    const real = join(outside, 'real-elohivas.py')
    writeFileSync(real, recording(marker, 'print("x")'))
    const dir = join(install, 'store', 'mods', 'elohivas', modName())
    mkdirSync(join(dir, 'hooks'), { recursive: true })
    symlinkSync(real, join(dir, 'hooks', 'elohivas.py'))
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(existsSync(marker)).toBe(false)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(e2) a mod dir outside <install>/store/mods/elohivas is not called', async () => {
    const marker = join(outside, 'e2.marker')
    const dir = makeMod(outside, recording(marker, 'print("x")'))
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(existsSync(marker)).toBe(false)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(e3) a mod dir whose name is not 12 lowercase hex, or sits under another store/mods subdir, is not called', async () => {
    const marker = join(outside, 'e3.marker')
    const body = recording(marker, 'print("x")')
    const upper = join(install, 'store', 'mods', 'elohivas', 'ABCDEF012345')
    mkdirSync(join(upper, 'hooks'), { recursive: true })
    writeFileSync(join(upper, 'hooks', 'elohivas.py'), body)
    const short = join(install, 'store', 'mods', 'elohivas', 'abc123')
    mkdirSync(join(short, 'hooks'), { recursive: true })
    writeFileSync(join(short, 'hooks', 'elohivas.py'), body)
    const other = makeMod(join(install, 'store', 'mods', 'szabalyok'), body)
    const r = await run([upper, short, other].join(':'))
    expect(r.code).toBe(0)
    expect(existsSync(marker)).toBe(false)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(e4) a symlinked mod dir pointing outside the install is not called (realpath decides)', async () => {
    const marker = join(outside, 'e4.marker')
    const target = makeMod(outside, recording(marker, 'print("x")'))
    const link = join(install, 'store', 'mods', 'elohivas', modName())
    symlinkSync(target, link)
    const r = await run(link)
    expect(r.code).toBe(0)
    expect(existsSync(marker)).toBe(false)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(f) a good mod: text + "\\n" + the mod blocks; called once with the event and the JSON stdin', async () => {
    const marker = join(outside, 'f.marker')
    const blocks = '<channel source="recall">emlék 1</channel>\n'
    const dir = inStore(recording(marker, `sys.stdout.write(${JSON.stringify(blocks)})`))
    // the other element of the real value (szabalyok) must not confuse the pick
    const other = makeMod(join(install, 'store', 'mods', 'szabalyok'), 'print("no")')
    const r = await run(other + ':' + dir)
    expect(r.code).toBe(0)
    expect(drains).toBe(1)
    expect(r.stdout).toBe(BASELINE + blocks)
    expect(acks).toBe(1)
    const rec = readFileSync(marker, 'utf8')
    const nl = rec.indexOf('\n')
    expect(rec.slice(0, nl)).toBe('--event drained-blocks')
    expect(JSON.parse(rec.slice(nl + 1))).toEqual({ session_id: 'sess-1', text: DRAIN_TEXT })
  })

  it('(f2) a good mod with empty output: identical', async () => {
    const dir = inStore('import sys\nsys.stdin.read()\n')
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(r.stdout).toBe(BASELINE)
  })

  it('(g) an empty drain: the mod is not called, nothing printed', async () => {
    drainText = ''
    const marker = join(outside, 'g.marker')
    const dir = inStore(recording(marker, 'print("x")'))
    const r = await run(dir)
    expect(r.code).toBe(0)
    expect(drains).toBe(1)
    expect(acks).toBe(0)
    expect(existsSync(marker)).toBe(false)
    expect(r.stdout).toBe('')
  })
})
