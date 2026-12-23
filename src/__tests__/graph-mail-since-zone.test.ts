import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { makeCliRoot } from './graph-cli-root.js'

// Card d2fed3b3: `graph-mail.ts list --since <day>` counts the day in the install zone (APP_TZ), and only that
// branch loads config.ts. The shipped CLI runs in a throwaway root whose src/ is the real tree with two files
// swapped: graph-mail.ts for a stub transport (no Graph, no credential) and config.ts for a stub that either
// names a zone or throws on load.
const ROOT = join(__dirname, '..', '..')
const TSX = join(ROOT, 'node_modules', '.bin', 'tsx')
const BASE = realpathSync(mkdtempSync(join(tmpdir(), 'graph-since-zone-')))

const STUB_GRAPH_MAIL = [
  'export class GraphRequestError extends Error { status = 0 }',
  'export class ForwardOutcomeUnknownError extends Error {}',
  'export class SendOutcomeUnknownError extends Error {}',
  "export function sentItemsCheckCommand() { return '' }",
  'export function assertAttachmentsWithinLimit() {}',
  'export async function ensureToken() {}',
  'export async function listMessageAttachments() { return [] }',
  "export async function verifyAccess() { return { mailbox: 'stub', messageCount: 0 } }",
  "export async function getMessage() { return { id: 'x', subject: 'T' } }",
  "export function parseSince(raw, tz) { return raw + ' in ' + tz }",
  "export async function listMessages(o) { console.log('LISTED ' + String(o.since)); return [] }",
  "export async function sendMail() { console.log('STUB-SENT') }",
  "export async function forwardMail() { console.log('STUB-FORWARDED') }",
  '',
].join('\n')

function makeRoot(config: string): string {
  const root = makeCliRoot(ROOT, BASE, 'stub')
  unlinkSync(join(root, 'src')) // makeCliRoot symlinked the whole real src
  mkdirSync(join(root, 'src'))
  for (const f of readdirSync(join(ROOT, 'src'))) {
    if (f !== 'graph-mail.ts' && f !== 'config.ts') symlinkSync(join(ROOT, 'src', f), join(root, 'src', f))
  }
  writeFileSync(join(root, 'src', 'graph-mail.ts'), STUB_GRAPH_MAIL)
  writeFileSync(join(root, 'src', 'config.ts'), config)
  return root
}

function cli(root: string, args: string[]) {
  return spawnSync(TSX, [join(root, 'scripts', 'graph-mail.ts'), ...args], {
    encoding: 'utf-8', timeout: 60_000, env: { ...process.env, WEB_PORT: '' },
  })
}

/** The repo files `entry` loads at start: static imports and re-exports, followed; type-only and dynamic ones not. */
function staticImports(entry: string): Set<string> {
  const seen = new Set<string>()
  const queue = [join(ROOT, entry)]
  while (queue.length > 0) {
    const file = queue.pop()!
    if (seen.has(file)) continue
    seen.add(file)
    const re = /^(?:import|export)\s+(?!type\b)(?:[^'";]*?\bfrom\s+)?['"](\.[^'"]+)['"]/gm
    for (const m of readFileSync(file, 'utf-8').matchAll(re)) {
      const target = join(dirname(file), m[1]).replace(/\.js$/, '.ts')
      if (!existsSync(target)) throw new Error(`${relative(ROOT, file)}: cannot follow ${m[1]}`)
      queue.push(target)
    }
  }
  return new Set([...seen].map((f) => relative(ROOT, f)))
}

let zoned = ''
let broken = ''
beforeAll(() => {
  zoned = makeRoot("export const APP_TZ = 'America/New_York'\n")
  broken = makeRoot("throw new Error('config stub: loaded')\nexport const APP_TZ = ''\n")
}, 60_000)
afterAll(() => { rmSync(BASE, { recursive: true, force: true }) })

describe('graph-mail.ts list --since: the install zone', () => {
  it('hands APP_TZ to parseSince and the result to the list call', () => {
    const r = cli(zoned, ['list', '--since', '2026-07-15'])
    expect(r.stdout).toContain('LISTED 2026-07-15 in America/New_York')
    expect(r.status).toBe(0)
  }, 60_000)

  it('the broken config really breaks the branch that loads it', () => {
    const r = cli(broken, ['list', '--since', '2026-07-15'])
    expect(r.status).not.toBe(0)
    expect(r.stdout).not.toContain('LISTED')
    expect(r.stderr).toContain('config stub: loaded')
  }, 60_000)

  it('list without --since, send and forward run without loading config.ts', () => {
    const list = cli(broken, ['list'])
    expect(list.stdout).toContain('LISTED undefined')
    expect(list.status).toBe(0)
    const send = cli(broken, ['send', '--to', 'a@example.com', '--subject', 'T', '--body', 'Szia'])
    expect(send.stdout, send.stderr).toContain('STUB-SENT')
    expect(send.status).toBe(0)
    const fwd = cli(broken, ['forward', '--id', 'AAMkAGFmZXN0MDEyMzQ1Njc4OQ==', '--to', 'kovacs@fireeng.hu', '--comment', 'Szia', '--orig-subject', 'T'])
    expect(fwd.stdout, fwd.stderr).toContain('STUB-FORWARDED')
    expect(fwd.status).toBe(0)
  }, 120_000)

  // The stub root above sees the CLI's own import only; this one follows the real modules.
  it('no static import of the CLI reaches config.ts', () => {
    const files = staticImports('scripts/graph-mail.ts')
    expect([...files]).toEqual(expect.arrayContaining(['src/graph-mail.ts', 'src/graph-send-authorize.ts', 'src/logger.ts']))
    expect([...files]).not.toContain('src/config.ts')
  })
})
