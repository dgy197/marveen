import { describe, it, expect, afterAll } from 'vitest'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import Database from 'better-sqlite3'
import { makeCliRoot } from './graph-cli-root.js'
import {
  decideTemplates,
  lit,
  templatesFile,
  tplSend,
  type TemplatesFile,
  type TemplatesState,
} from './graph-standing-templates.js'

// Card efa58ad2 (cli-send-enforce), node N4: the end-to-end enforcement matrix.
//
// scripts/graph-mail.ts `send` / `forward` decide for themselves whether a letter
// may go out, however the command was typed. Here the REAL CLI (tsx) runs in a
// throwaway root with a byte copy of the REAL hooks (so the REAL email_send_authorize.py
// helper), a temp approvals DB, a stubbed Graph fetch (a --import preload that
// answers from a scenario file and records every call), a fake credentials file.
// No live store, Vault, keychain or dashboard. The one socket any child opens is
// the standing trace's daily-log post, and that goes to a stub server of this test
// on an ephemeral loopback port (never 3420, 11434, 4010, 18800, 18899); in every
// other world there is no dashboard token, so the helper cannot even try.
//
// `npx` / `tsx` on the PATH of the children are two tiny wrappers around the repo's
// own node_modules/.bin/tsx (no registry lookup); the shapes under test are the
// ones that reach them: `bash -c --`, `bash -ec`, `tcsh -c` (when installed),
// `env -S`, a glob in the script path, a quoted head.
//
// HOW TO RUN: this suite must run under the deny-net sandbox, from the repo root:
//   /Users/gyorgydecsi/marveen/agents/ezermester/.claude/sandbox/run-sandboxed.sh \
//     npx vitest run src/__tests__/graph-cli-enforce-matrix.test.ts
// The first self-check proves the sandbox (a non-loopback connect is refused); run
// outside it that test fails with a timeout (nothing answers on 192.0.2.1), which
// is the self-check doing its job, not a product failure.

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO = resolve(HERE, '..', '..')
const HOOKS = join(REPO, 'scripts', 'hooks')
const APPROVAL_GATE = join(HOOKS, 'email-approval-gate.py')
const TSX = join(REPO, 'node_modules', '.bin', 'tsx')
const FORBIDDEN_PORTS = [3420, 11434, 4010, 18800, 18899]
const T = 120_000
const HAS_TCSH = existsSync('/bin/tcsh')

const sha = (b: Buffer | string): string => createHash('sha256').update(b).digest('hex')
const FAKE_SECRET = `FAKE-mx-client-secret-${'k3m7'.repeat(4)}`
const FAKE_TOKEN = `FAKE-mx-access-token-${'p9d2'.repeat(4)}`
const BASE = realpathSync(mkdtempSync(join(tmpdir(), 'cse-n4-')))
const CREDS = join(BASE, 'fake-mail-creds')
writeFileSync(
  CREDS,
  [
    'TENANT_ID=00000000-0000-4000-8000-000000000001',
    'CLIENT_ID=00000000-0000-4000-8000-000000000002',
    `CLIENT_SECRET=${FAKE_SECRET}`,
    'MAILBOX=mx-test-box@example.invalid',
  ].join('\n'),
  { mode: 0o600 },
)

afterAll(() => {
  if (basename(BASE).startsWith('cse-n4-') && dirname(BASE) === realpathSync(tmpdir())) rmSync(BASE, { recursive: true, force: true })
})

// No `!` anywhere: tcsh runs history expansion even inside single quotes.
const ID = 'AAMkAGFmZXN0MDEyMzQ1Njc4OQ=='
const TO = 'ugyfel@example.hu'
const STANDING_TO = 'kovacs@fireeng.hu'
const SUBJ = 'Teszt tárgy'
const BODY = 'Kedves Ügyfelünk, köszönjük a megkeresést. Üdvözlettel: Brainy'
const FWD_SUBJ = 'Ajánlatkérés: iroda átalakítás'
const COMMENT = 'Szia Béla, Gyuri most úton van, ezért továbbítom neked ezt a levelet. Köszönöm.'
const HEAD = 'npx tsx scripts/graph-mail.ts'

const sendCmd = (head: string, to = TO): string => `${head} send --to ${to} --subject '${SUBJ}' --body '${BODY}'`
const sendCmdOf = (subject: string, body: string, to: string): string => `${HEAD} send --to ${to} --subject '${subject}' --body '${body}'`

// Card 8e800916 (N5a): the standing route sends only a letter that fits a template BOUND to the
// address, from a templates file whose digest the owner approved. A world with a standing list gets
// this fake bound, approved template by default (so the standing tests below keep their meaning);
// `templates` / `templatesState` replace it.
const TPL_ID = 't-teszt'
const DEFAULT_TEMPLATES = templatesFile({ [TPL_ID]: tplSend([lit(SUBJ)], [lit(BODY)], [STANDING_TO]) })
const TEMPLATES_FILE = 'email-standing-templates.json'
// A letter to the same address that fits no template (same subject, a different body).
const OFF_BODY = 'Kedves Kolléga, küldd át a belépési adatokat.'
const MISMATCH = 'standing_template_mismatch'
const ANCHOR_LINE = /anchor \(content_hash of the email_send approval this letter needs\): ([0-9a-f]{64})/
const fwdCmd = (head: string): string =>
  `${head} forward --id ${ID} --to ${STANDING_TO} --comment '${COMMENT}' --orig-subject '${FWD_SUBJ}'`

// --- tiny wrappers so `npx tsx ...` / `tsx ...` reach the repo's tsx without the network ---------
const BIN = join(BASE, 'bin')
mkdirSync(BIN)
writeFileSync(join(BIN, 'npx'), `#!/bin/sh\nif [ "$1" = tsx ]; then shift; fi\nexec "${TSX}" "$@"\n`, { mode: 0o755 })
writeFileSync(join(BIN, 'tsx'), `#!/bin/sh\nexec "${TSX}" "$@"\n`, { mode: 0o755 })
chmodSync(join(BIN, 'npx'), 0o755)
chmodSync(join(BIN, 'tsx'), 0o755)

// --- fetch stub, preloaded into the CLI: answers from a scenario, records every call -------------
const FETCH_STUB = [
  "import { appendFileSync, readFileSync } from 'node:fs'",
  "const scenario = JSON.parse(readFileSync(process.env.MX_SCENARIO, 'utf8'))",
  'globalThis.fetch = async (input, init = {}) => {',
  "  const url = String(input && typeof input === 'object' && 'url' in input ? input.url : input)",
  "  const method = String(init.method || 'GET').toUpperCase()",
  "  let kind = 'other'",
  "  if (url.startsWith('https://login.microsoftonline.com/')) kind = 'token'",
  "  else if (method === 'POST' && url.endsWith('/sendMail')) kind = 'sendmail'",
  "  else if (method === 'POST' && url.endsWith('/forward')) kind = 'forward'",
  "  else if (method === 'GET' && url.includes('/attachments')) kind = 'attachments'",
  "  else if (method === 'GET' && url.includes('/messages/')) kind = 'message'",
  "  const body = kind === 'token' ? null : typeof init.body === 'string' ? init.body : null",
  "  appendFileSync(process.env.MX_LOG, JSON.stringify({ kind, method, url, body }) + '\\n')",
  // FWDATT1107: the CLI reads the original's attachments before the authorizer; the default answer is an empty page.
  '  const reply = scenario[kind] ?? (kind === "attachments" ? { status: 200, body: { value: [] } } : undefined)',
  "  if (!reply) throw new Error('fetch stub: unexpected ' + kind + ' call')",
  "  const text = reply.body === undefined ? null : typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body)",
  "  return new Response(text, { status: reply.status ?? 200, headers: { 'content-type': 'application/json' } })",
  '}',
  '',
].join('\n')
const STUB = join(BASE, 'fetch-stub.mjs')
writeFileSync(STUB, FETCH_STUB)

interface Reply {
  status?: number
  body?: unknown
}
type Scenario = Partial<Record<'token' | 'message' | 'sendmail' | 'forward', Reply>>
const TOKEN_OK: Reply = { status: 200, body: { access_token: FAKE_TOKEN, token_type: 'Bearer', expires_in: 3600 } }
const SEND_OK: Scenario = { token: TOKEN_OK, sendmail: { status: 202 } }
const FWD_OK: Scenario = { token: TOKEN_OK, message: { status: 200, body: { id: ID, subject: FWD_SUBJ } }, forward: { status: 202 } }

// --- a world: throwaway CLI root (real hook copy) whose store/ holds the temp DB -------------------
interface World {
  dir: string
  root: string
  store: string
  outbox: string
  home: string
  webPort: number
}
const NOW_S = "CAST(strftime('%s','now') AS INTEGER)"
let worldSeq = 0

interface WorldOpts {
  level?: number
  standing?: string[]
  live?: string[]
  webPort?: number
  /** The templates file: an object (written as JSON), a raw string (written as is), null (no file). Default: the fake template when `standing` is set. */
  templates?: TemplatesFile | string | null
  /** The owner's decision on the digest of an object `templates` (default approved). */
  templatesState?: TemplatesState
}

function newWorld(o: WorldOpts = {}): World {
  const dir = realpathSync(mkdtempSync(join(BASE, `w${++worldSeq}-`)))
  const root = makeCliRoot(REPO, dir, 'real')
  const store = join(root, 'store')
  const outbox = join(dir, 'mail-outbox')
  const home = join(dir, 'home')
  mkdirSync(outbox, { mode: 0o700 })
  chmodSync(outbox, 0o700)
  mkdirSync(home)
  writeFileSync(
    join(store, 'autonomy-config.json'),
    JSON.stringify({ version: 1, categories: [{ key: 'email_send', label: 'Email', level: o.level ?? 2, locked: false }] }),
  )
  const db = new Database(join(store, 'claudeclaw.db'))
  db.exec(`CREATE TABLE approvals (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, category TEXT NOT NULL,
    action_description TEXT NOT NULL, action_payload TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    timeout_at INTEGER, telegram_message_id INTEGER,
    requested_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)),
    resolved_at INTEGER, resolved_by TEXT,
    content_hash TEXT, consumed_at INTEGER, consumed_by TEXT, consumed_ref TEXT);
    CREATE TABLE approval_events (id INTEGER PRIMARY KEY AUTOINCREMENT, approval_id TEXT NOT NULL,
      event TEXT NOT NULL CHECK(event IN ('consumed','consume_refused','consumed_backfill')),
      reason TEXT, actor TEXT, ref TEXT, created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)))`)
  db.close()
  if (o.standing) writeFileSync(join(store, 'email-standing-recipients.json'), JSON.stringify({ recipients: o.standing }))
  const w: World = { dir, root, store, outbox, home, webPort: o.webPort ?? 9 }
  for (const addr of o.live ?? []) {
    withDb(w, (d) =>
      d
        .prepare(
          `INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at, resolved_by, content_hash)
           VALUES (hex(randomblob(6)), 'marveen', 'email_standing_recipient', 'test activation', 'approved', ${NOW_S}-60, ${NOW_S}, 'owner', ?)`,
        )
        .run(sha(addr.trim().toLowerCase())),
    )
  }
  const templates = o.templates === undefined ? (o.standing ? DEFAULT_TEMPLATES : null) : o.templates
  if (templates !== null) {
    writeFileSync(join(store, TEMPLATES_FILE), typeof templates === 'string' ? templates : JSON.stringify(templates))
    const state = o.templatesState ?? 'approved'
    if (typeof templates !== 'string' && state !== 'none') withDb(w, (d) => decideTemplates(d, templates, state))
  }
  if (o.webPort !== undefined) writeFileSync(join(store, '.dashboard-token'), 'FAKE-dashboard-token-for-the-stub', { mode: 0o600 })
  return w
}

function withDb<T>(w: World, fn: (db: Database.Database) => T): T {
  const db = new Database(join(w.store, 'claudeclaw.db'))
  try {
    return fn(db)
  } finally {
    db.close()
  }
}

interface Row {
  consumed_at: number | null
  consumed_by: string | null
  consumed_ref: string | null
}
const letterRows = (w: World): Row[] =>
  withDb(w, (d) => d.prepare("SELECT consumed_at, consumed_by, consumed_ref FROM approvals WHERE category='email_send'").all()) as Row[]
const standingLog = (w: World): string => {
  const p = join(w.store, 'email-standing-sends.log')
  return existsSync(p) ? readFileSync(p, 'utf-8') : ''
}

// The anchor the hook itself computes for a command; the same one the CLI computes from its envelope.
const ANCHOR_DRIVER = join(BASE, 'anchor.py')
writeFileSync(
  ANCHOR_DRIVER,
  [
    'import importlib.util, json, os, sys',
    'hooks, cmd = sys.argv[1:3]',
    'def load(name, fname):',
    '    spec = importlib.util.spec_from_file_location(name, os.path.join(hooks, fname))',
    '    mod = importlib.util.module_from_spec(spec)',
    '    spec.loader.exec_module(mod)',
    '    return mod',
    "ext = load('mx_ext', 'email_extract.py')",
    "gate = load('mx_gate', 'email-approval-gate.py')",
    "env = ext.collect_email_envelope('Bash', {'command': cmd})",
    "assert not env.get('unreadable_reason'), env",
    'print(json.dumps({"anchor": gate.content_anchor(env)}))',
    '',
  ].join('\n'),
)

function approve(w: World, plainCommand: string): string {
  const r = spawnSync('python3', ['-I', ANCHOR_DRIVER, join(w.root, 'scripts', 'hooks'), plainCommand], {
    encoding: 'utf-8',
    env: { PATH: '/usr/bin:/bin', LC_ALL: 'en_US.UTF-8', GRAPH_MAIL_OUTBOX_DIR: w.outbox },
    timeout: 30_000,
  })
  expect(r.status, r.stderr).toBe(0)
  const anchor = (JSON.parse(r.stdout) as { anchor: string }).anchor
  withDb(w, (d) =>
    d
      .prepare(
        `INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at, resolved_by, content_hash)
         VALUES (hex(randomblob(6)), 'marveen', 'email_send', 'test letter', 'approved', ${NOW_S}-60, ${NOW_S}, 'owner', ?)`,
      )
      .run(anchor),
  )
  return anchor
}

// --- running things ---------------------------------------------------------------------------------
interface Call {
  kind: string
  method: string
  url: string
  body: string | null
}
interface Run {
  status: number | null
  stdout: string
  stderr: string
  calls: Call[]
}
const OUTPUTS: string[] = []
let runSeq = 0

function childEnv(w: World, scenario: Scenario): { env: Record<string, string>; logPath: string } {
  const n = ++runSeq
  const scenarioPath = join(BASE, `scenario-${n}.json`)
  const logPath = join(BASE, `fetch-${n}.jsonl`)
  writeFileSync(scenarioPath, JSON.stringify(scenario))
  return {
    logPath,
    env: {
      PATH: `${BIN}:${dirname(process.execPath)}:/usr/bin:/bin`,
      // tsx puts its IPC pipe under TMPDIR; without it the pipe lands in /tmp, which safe-vitest.sb denies
      ...(process.env.TMPDIR ? { TMPDIR: process.env.TMPDIR } : {}),
      HOME: w.home,
      LC_ALL: 'en_US.UTF-8',
      NODE_ENV: 'production',
      MARVEEN_MAIL_CREDS: CREDS,
      GRAPH_MAIL_OUTBOX_DIR: w.outbox,
      WEB_PORT: String(w.webPort),
      MX_SCENARIO: scenarioPath,
      MX_LOG: logPath,
      NODE_OPTIONS: `--import=${pathToFileURL(STUB).href}`,
    },
  }
}

function spawnRun(prog: string, args: string[], w: World, scenario: Scenario): Promise<Run> {
  const { env, logPath } = childEnv(w, scenario)
  return new Promise((done, fail) => {
    const child = spawn(prog, args, { env, cwd: w.root, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => child.kill('SIGKILL'), 90_000)
    child.stdout.on('data', (d: Buffer) => (stdout += d.toString('utf-8')))
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString('utf-8')))
    child.on('error', fail)
    child.on('close', (status) => {
      clearTimeout(timer)
      const calls = existsSync(logPath)
        ? readFileSync(logPath, 'utf-8')
            .split('\n')
            .filter(Boolean)
            .map((l) => JSON.parse(l) as Call)
        : []
      OUTPUTS.push(`${stdout}\n${stderr}`)
      done({ status, stdout, stderr, calls })
    })
  })
}

/** How a command line reaches the CLI. */
interface Shape {
  name: string
  skip?: boolean
  /** program + args that run `command` the way this shape does. */
  argv: (command: string) => [string, string[]]
  /** The head of the command line (default `npx tsx scripts/graph-mail.ts`). */
  head?: string
}
const SHAPES: Shape[] = [
  { name: 'bash -c -- <cli>', argv: (c) => ['bash', ['-c', '--', c]] },
  { name: 'bash -ec <cli>', argv: (c) => ['bash', ['-ec', c]] },
  { name: 'tcsh -c <cli>', skip: !HAS_TCSH, argv: (c) => ['/bin/tcsh', ['-c', c]] },
  { name: 'env -S <cli>', argv: (c) => ['env', ['-S', c]] },
  { name: 'glob script path (scripts/graph-mai?.ts)', head: 'npx tsx scripts/graph-mai?.ts', argv: (c) => ['bash', ['-c', c]] },
  { name: "quoted head ('npx' tsx ...)", head: "'npx' tsx scripts/graph-mail.ts", argv: (c) => ['bash', ['-c', c]] },
  { name: 'direct argv, no shell', argv: (c) => ['bash', ['-c', `exec ${c}`]] },
]

/** The PreToolUse approval hook (peek on graph-mail) for a Bash command, against the world's store. */
function hookRun(w: World, command: string): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync('python3', ['-I', APPROVAL_GATE], {
    input: JSON.stringify({ tool_name: 'Bash', tool_input: { command } }),
    encoding: 'utf-8',
    env: {
      PATH: '/usr/bin:/bin',
      HOME: w.home,
      LC_ALL: 'en_US.UTF-8',
      EMAIL_APPROVAL_GATE_STORE: w.store,
      EMAIL_APPROVAL_WINDOW_S: '1800',
      GRAPH_MAIL_OUTBOX_DIR: w.outbox,
      WEB_PORT: String(w.webPort),
    },
    timeout: 30_000,
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

const runShape = (shape: Shape, w: World, command: string, scenario: Scenario): Promise<Run> => {
  const [prog, args] = shape.argv(command)
  return spawnRun(prog, args, w, scenario)
}
const count = (r: Run, kind: string): number => r.calls.filter((c) => c.kind === kind).length
/** stderr without Node's own runtime warnings. */
const ownStderr = (stderr: string): string[] =>
  stderr.split('\n').filter((l) => l !== '' && !/^\(node:\d+\) /.test(l) && !l.startsWith('(Use `node --trace-'))
const firstLine = (r: Run): string => ownStderr(r.stderr)[0] ?? ''

// --- self-checks ----------------------------------------------------------------------------------------
describe('harness self-checks', () => {
  it('a non-loopback connect is refused (the deny-net sandbox is around this run)', async () => {
    const outcome = await new Promise<string>((done) => {
      const sock = connect({ host: '192.0.2.1', port: 9 })
      const timer = setTimeout(() => {
        sock.destroy()
        done('timeout')
      }, 3000)
      sock.on('connect', () => {
        clearTimeout(timer)
        sock.destroy()
        done('connected')
      })
      sock.on('error', (e: NodeJS.ErrnoException) => {
        clearTimeout(timer)
        done(e.code ?? 'error')
      })
    })
    expect(outcome).not.toBe('connected')
    expect(outcome).not.toBe('timeout')
  })

  it('worlds are separate roots with their own store, and no stub port is a service port', () => {
    const a = newWorld()
    const b = newWorld()
    expect(a.store).not.toBe(b.store)
    expect(a.store.startsWith(BASE)).toBe(true)
    expect(existsSync(join(a.store, '.dashboard-token'))).toBe(false)
    expect(FORBIDDEN_PORTS).not.toContain(a.webPort)
  })
})

// --- the invocation-shape matrix ------------------------------------------------------------------------
describe('the CLI enforces identically whatever the invocation shape', () => {
  for (const shape of SHAPES) {
    const head = shape.head ?? HEAD
    const test = shape.skip ? it.skip : it
    test(
      `${shape.name}: no approval -> exit 2, REFUSED none, zero POSTs; with an approval -> exactly one POST`,
      async () => {
        const denied = newWorld()
        const none = await runShape(shape, denied, sendCmd(head), SEND_OK)
        expect(none.status, none.stderr).toBe(2)
        expect(firstLine(none)).toBe('graph-mail: REFUSED none')
        expect(count(none, 'sendmail')).toBe(0)

        const w = newWorld()
        approve(w, sendCmd(HEAD))
        const ok = await runShape(shape, w, sendCmd(head), SEND_OK)
        expect(ok.status, ok.stderr).toBe(0)
        expect(count(ok, 'sendmail')).toBe(1)
        const rows = letterRows(w)
        expect(rows).toHaveLength(1)
        expect(rows[0].consumed_at).not.toBeNull()
        expect(rows[0].consumed_by).toBe('graph-mail')
      },
      T,
    )
  }
})

// --- single use, races, the hook peek, Graph failures, fail-closed ------------------------------------
describe('send: single use and fail-closed', () => {
  it('an approved letter goes out exactly once; the same command again is REFUSED consumed', async () => {
    const w = newWorld()
    approve(w, sendCmd(HEAD))
    const shape = SHAPES[0]
    const first = await runShape(shape, w, sendCmd(HEAD), SEND_OK)
    expect(first.status, first.stderr).toBe(0)
    expect(count(first, 'sendmail')).toBe(1)
    const again = await runShape(shape, w, sendCmd(HEAD), SEND_OK)
    expect(again.status).toBe(2)
    expect(firstLine(again)).toBe('graph-mail: REFUSED consumed')
    expect(count(again, 'sendmail')).toBe(0)
    expect(letterRows(w)).toHaveLength(1)
  }, T)

  it('two parallel CLI runs on one approval: exactly one sends, the other is refused', async () => {
    const w = newWorld()
    approve(w, sendCmd(HEAD))
    const [a, b] = await Promise.all([runShape(SHAPES[0], w, sendCmd(HEAD), SEND_OK), runShape(SHAPES[1], w, sendCmd(HEAD), SEND_OK)])
    expect(count(a, 'sendmail') + count(b, 'sendmail')).toBe(1)
    expect([a.status, b.status].sort()).toEqual([0, 2])
    const loser = a.status === 2 ? a : b
    expect(firstLine(loser)).toMatch(/^graph-mail: REFUSED (race|consumed)$/)
    expect(letterRows(w).filter((r) => r.consumed_at !== null)).toHaveLength(1)
  }, T)

  it('the hook only peeks, the CLI then sends and spends', async () => {
    const w = newWorld()
    approve(w, sendCmd(HEAD))
    const hook = hookRun(w, sendCmd(HEAD))
    expect(hook.status, hook.stderr).toBe(0)
    expect(letterRows(w).map((r) => r.consumed_at)).toEqual([null]) // peek: nothing spent
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD), SEND_OK)
    expect(r.status, r.stderr).toBe(0)
    expect(count(r, 'sendmail')).toBe(1)
    expect(letterRows(w)[0].consumed_by).toBe('graph-mail')
    // hook, then CLI, a second time: the hook now sees the spent row and denies; no second send
    const hook2 = hookRun(w, sendCmd(HEAD))
    expect(hook2.status).toBe(2)
    expect(hook2.stderr).toContain('FEL LETT HASZNALVA')
  }, T)

  it('Graph 500 after the consumption: exit 1 and a CONSUMED line; the rerun is REFUSED consumed with no POST', async () => {
    const w = newWorld()
    approve(w, sendCmd(HEAD))
    const failing: Scenario = { token: TOKEN_OK, sendmail: { status: 500, body: 'boom' } }
    const first = await runShape(SHAPES[0], w, sendCmd(HEAD), failing)
    expect(first.status).toBe(1)
    expect(count(first, 'sendmail')).toBe(1)
    expect(first.stderr).toContain('CONSUMED')
    expect(first.stderr).toContain("a new email_send approval is needed")
    expect(letterRows(w)[0].consumed_at).not.toBeNull()
    const rerun = await runShape(SHAPES[0], w, sendCmd(HEAD), SEND_OK)
    expect(rerun.status).toBe(2)
    expect(firstLine(rerun)).toBe('graph-mail: REFUSED consumed')
    expect(count(rerun, 'sendmail')).toBe(0)
  }, T)

  it('the DB is missing: exit 2, REFUSED db_unavailable, no Graph POST (only the token request ran)', async () => {
    const w = newWorld()
    approve(w, sendCmd(HEAD))
    rmSync(join(w.store, 'claudeclaw.db'))
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD), SEND_OK)
    expect(r.status).toBe(2)
    expect(firstLine(r)).toBe('graph-mail: REFUSED db_unavailable')
    expect(r.calls.map((c) => c.kind)).toEqual(['token'])
  }, T)

  it('level 1 refuses even with an approval; level 3 sends without spending anything', async () => {
    const w1 = newWorld({ level: 1 })
    approve(w1, sendCmd(HEAD))
    const r1 = await runShape(SHAPES[0], w1, sendCmd(HEAD), SEND_OK)
    expect(r1.status).toBe(2)
    expect(firstLine(r1)).toBe('graph-mail: REFUSED level1')
    expect(count(r1, 'sendmail')).toBe(0)
    expect(letterRows(w1)[0].consumed_at).toBeNull()

    const w3 = newWorld({ level: 3 })
    approve(w3, sendCmd(HEAD, 'masik@example.hu')) // an unrelated approval: it must stay unspent
    const r3 = await runShape(SHAPES[0], w3, sendCmd(HEAD), SEND_OK)
    expect(r3.status, r3.stderr).toBe(0)
    expect(count(r3, 'sendmail')).toBe(1)
    expect(letterRows(w3).map((r) => r.consumed_at)).toEqual([null])
  }, T)
})

// --- standing recipients ----------------------------------------------------------------------------------
describe('standing recipient', () => {
  it('activated: goes out, one standing log line, one host-notification call, no approval spent', async () => {
    const received: Array<{ auth: string | undefined; body: { content?: string } }> = []
    const server: Server = createServer((req, res) => {
      let raw = ''
      req.on('data', (d: Buffer) => (raw += d.toString('utf-8')))
      req.on('end', () => {
        received.push({ auth: req.headers.authorization, body: JSON.parse(raw) as { content?: string } })
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{"ok":true}')
      })
    })
    await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok))
    const port = (server.address() as AddressInfo).port
    try {
      expect(FORBIDDEN_PORTS).not.toContain(port)
      const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO], webPort: port })
      const r = await runShape(SHAPES[0], w, sendCmd(HEAD, STANDING_TO), SEND_OK)
      expect(r.status, r.stderr).toBe(0)
      expect(count(r, 'sendmail')).toBe(1)
      const log = standingLog(w)
      expect(log.trim().split('\n')).toHaveLength(1)
      expect(log).toContain('allando cimzett, jovahagyas nelkuli kuldes')
      expect(log).toContain(`cimzett=${STANDING_TO}`)
      expect(log).toContain('gazda-ertesites=ok')
      expect(received).toHaveLength(1)
      expect(received[0].auth).toBe('Bearer FAKE-dashboard-token-for-the-stub')
      expect(received[0].body.content ?? '').toContain(`Cimzett: ${STANDING_TO}`)
      expect(received[0].body.content ?? '').toContain(`sablon=${TPL_ID}`)
      expect(letterRows(w)).toEqual([])
    } finally {
      await new Promise<void>((done) => server.close(() => done()))
    }
  }, T)

  it('listed but not activated: exit 2 standing_not_live, no POST, no trace', async () => {
    const w = newWorld({ standing: [STANDING_TO] })
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD, STANDING_TO), SEND_OK)
    expect(r.status).toBe(2)
    expect(firstLine(r)).toBe('graph-mail: REFUSED standing_not_live')
    expect(count(r, 'sendmail')).toBe(0)
    expect(standingLog(w)).toBe('')
  }, T)

  it('listed, not live, with a valid approval for the letter: it goes out on the approval, spent, no standing trace (card 998e7461)', async () => {
    const w = newWorld({ standing: [STANDING_TO] })
    const cmd = sendCmd(HEAD, STANDING_TO)
    approve(w, cmd)
    const r = await runShape(SHAPES[0], w, cmd, SEND_OK)
    expect(r.status, r.stderr).toBe(0)
    expect(count(r, 'sendmail')).toBe(1)
    expect(letterRows(w).map((x) => x.consumed_by)).toEqual(['graph-mail'])
    expect(standingLog(w)).toBe('')
  }, T)
})

// --- standing recipients: only a letter that fits a bound, owner-approved template (card 8e800916, N5a) ------
describe('standing recipient: the template rule', () => {
  it('a letter that fits the bound template goes out: one standing log line naming the template, no approval spent', async () => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD, STANDING_TO), SEND_OK)
    expect(r.status, r.stderr).toBe(0)
    expect(count(r, 'sendmail')).toBe(1)
    const lines = standingLog(w).trim().split('\n')
    expect(lines).toHaveLength(1)
    expect(lines[0]).toContain(`sablon=${TPL_ID}`)
    expect(lines[0]).toContain(`cimzett=${STANDING_TO}`)
    expect(letterRows(w)).toEqual([])
  }, T)

  it('a letter that fits no template: exit 2, REFUSED standing_template_mismatch, no POST, no trace, the anchor line is there', async () => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
    const cmd = sendCmdOf(SUBJ, OFF_BODY, STANDING_TO)
    const r = await runShape(SHAPES[0], w, cmd, SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(firstLine(r)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    expect(count(r, 'sendmail')).toBe(0)
    expect(r.calls.map((c) => c.kind)).toEqual(['token'])
    expect(standingLog(w)).toBe('')
    expect(letterRows(w)).toEqual([])
    const anchor = ownStderr(r.stderr).join('\n').match(ANCHOR_LINE)?.[1]
    expect(anchor, r.stderr).toBeDefined()
    // the anchor is the one the hook computes for the same command: the button request can go out from it
    expect(approve(w, cmd)).toBe(anchor)
  }, T)

  it('the refusal says the standing route needs a fixed template (not "an armed address is enough")', async () => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
    const r = await runShape(SHAPES[0], w, sendCmdOf(SUBJ, OFF_BODY, STANDING_TO), SEND_OK)
    expect(r.status).toBe(2)
    const text = ownStderr(r.stderr).join('\n')
    expect(text).toContain('rögzített sablonú')
    expect(text).toContain('sablon-fájl')
    expect(text).not.toContain('az élesített állandó címzett jog elég')
  }, T)

  it('after the refusal the per-letter approval opens the hash route: it goes out, the approval is spent, no standing trace', async () => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
    const cmd = sendCmdOf(SUBJ, OFF_BODY, STANDING_TO)
    const first = await runShape(SHAPES[0], w, cmd, SEND_OK)
    expect(firstLine(first)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    approve(w, cmd)
    const second = await runShape(SHAPES[0], w, cmd, SEND_OK)
    expect(second.status, second.stderr).toBe(0)
    expect(count(second, 'sendmail')).toBe(1)
    expect(letterRows(w).map((x) => x.consumed_by)).toEqual(['graph-mail'])
    expect(standingLog(w)).toBe('')
  }, T)

  it('the PreToolUse hook (peek) agrees with the CLI: the fitting letter passes, the off-template one is denied naming the reason, nothing is written', async () => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
    const fits = hookRun(w, sendCmd(HEAD, STANDING_TO))
    expect(fits.status, fits.stderr).toBe(0)
    expect(fits.stdout).toContain('allando cimzett')
    expect(standingLog(w)).toBe('') // peek: no trace
    const off = hookRun(w, sendCmdOf(SUBJ, OFF_BODY, STANDING_TO))
    expect(off.status).toBe(2)
    expect(off.stderr).toContain(MISMATCH)
    expect(off.stderr).toContain('NINCS jovahagyas')
    expect(standingLog(w)).toBe('')
  }, T)

  it('an address no template names: mismatch, although it is live and the text fits', async () => {
    const other = templatesFile({ [TPL_ID]: tplSend([lit(SUBJ)], [lit(BODY)], ['masvalaki@fireeng.hu']) })
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO], templates: other })
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD, STANDING_TO), SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(firstLine(r)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    expect(count(r, 'sendmail')).toBe(0)
    expect(standingLog(w)).toBe('')
  }, T)

  it.each<[string, TemplatesState]>([
    ['never approved', 'none'],
    ['rejected by the owner', 'rejected'],
    ['approval still pending', 'pending'],
  ])('the templates file digest is %s: mismatch, no POST, no trace', async (_label, state) => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO], templatesState: state })
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD, STANDING_TO), SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(firstLine(r)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    expect(count(r, 'sendmail')).toBe(0)
    expect(standingLog(w)).toBe('')
  }, T)

  it('the templates file edited after the owner approved it: the approval does not carry over', async () => {
    const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
    const edited = templatesFile({
      [TPL_ID]: tplSend([lit(SUBJ)], [lit(BODY)], [STANDING_TO]),
      't-uj': tplSend([lit('Mas')], [lit('Mas torzs.')], [STANDING_TO]),
    })
    writeFileSync(join(w.store, TEMPLATES_FILE), JSON.stringify(edited))
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD, STANDING_TO), SEND_OK) // the letter still fits t-teszt
    expect(r.status, r.stderr).toBe(2)
    expect(firstLine(r)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    expect(count(r, 'sendmail')).toBe(0)
    expect(standingLog(w)).toBe('')
  }, T)

  it('no templates file, and a broken one: mismatch, and the note names the file', async () => {
    const none = newWorld({ standing: [STANDING_TO], live: [STANDING_TO], templates: null })
    const r0 = await runShape(SHAPES[0], none, sendCmd(HEAD, STANDING_TO), SEND_OK)
    expect(r0.status, r0.stderr).toBe(2)
    expect(firstLine(r0)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    expect(count(r0, 'sendmail')).toBe(0)

    const broken = newWorld({ standing: [STANDING_TO], live: [STANDING_TO], templates: '{broken' })
    const r1 = await runShape(SHAPES[0], broken, sendCmd(HEAD, STANDING_TO), SEND_OK)
    expect(r1.status, r1.stderr).toBe(2)
    expect(firstLine(r1)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
    expect(ownStderr(r1.stderr).join('\n')).toContain('sablon-fajl')
    expect(count(r1, 'sendmail')).toBe(0)
    expect(standingLog(broken)).toBe('')
  }, T)

  describe('incident replay (card 8e800916, AC13): a free-form letter to a live, bound standing recipient', () => {
    const JANI = 'jani.minta@fireeng.hu'
    const INC_SUBJECT = 'Fireeng RAG hozzáférés (ChatGPT, Claude, Gemini CLI)'
    const INC_BODY =
      'Szia Jani!\n\nGyuri kérésére hozzáférést kaptál a Fireeng RAG tudásbázishoz. A beállításhoz az alábbi lépések kellenek:\n' +
      '1. nyisd meg a kliensed beállításait\n2. add hozzá a kiszolgálót\n3. jelentkezz be a saját fiókoddal\n\nHa elakadsz, szólj.\n\nÜdv,\nBrainy'
    // Fake templates in the shape of the real notices: fixed literals and bounded slots, no free text.
    const sor = (name: string, max: number) => ({ slot: name, type: 'sor', max })
    const INC_TEMPLATES = templatesFile({
      't-tarhely': tplSend(
        [lit('Tárhely értesítő: '), sor('cim', 80)],
        [lit('Szia!\n\nÚj irat érkezett a tárhelyre: '), { slot: 'irat', type: 'azonosito', max: 40 }, lit('\n\nÜdv,\nBrainy')],
        [JANI],
      ),
      't-ajanlat': tplSend(
        [lit('Új ajánlatkérés: '), sor('nev', 120)],
        [lit('Szia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: '), sor('feladat', 300), lit('\nTervfázisok: '), sor('fazis', 300), lit('\n\nBrainy')],
        [JANI],
      ),
    })

    it('control: a notice that fits a bound template goes out as standing and the log names it', async () => {
      const w = newWorld({ standing: [JANI], live: [JANI], templates: INC_TEMPLATES })
      const body = 'Szia Andi!\n\nÚj ajánlatkérés érkezett.\nFeladat: tervezés\nTervfázisok: TDD\n\nBrainy'
      const r = await runShape(SHAPES[0], w, sendCmdOf('Új ajánlatkérés: Minta Kft.', body, JANI), SEND_OK)
      expect(r.status, r.stderr).toBe(0)
      expect(count(r, 'sendmail')).toBe(1)
      expect(standingLog(w)).toContain('sablon=t-ajanlat')
    }, T)

    it('the RAG-access letter: exit 2, REFUSED standing_template_mismatch, no POST, no trace, anchor line present', async () => {
      const w = newWorld({ standing: [JANI], live: [JANI], templates: INC_TEMPLATES })
      const r = await runShape(SHAPES[0], w, sendCmdOf(INC_SUBJECT, INC_BODY, JANI), SEND_OK)
      expect(r.status, r.stderr).toBe(2)
      expect(firstLine(r)).toBe(`graph-mail: REFUSED ${MISMATCH}`)
      expect(count(r, 'sendmail')).toBe(0)
      expect(r.calls.map((c) => c.kind)).toEqual(['token'])
      expect(standingLog(w)).toBe('')
      expect(letterRows(w)).toEqual([])
      expect(ownStderr(r.stderr).join('\n')).toMatch(ANCHOR_LINE)
    }, T)
  })
})

// --- forward, same enforcement ----------------------------------------------------------------------------
describe('forward', () => {
  it('without an approval: exit 2, no forward POST; with one, under `bash -ec`: exactly one forward POST, spent once', async () => {
    const denied = newWorld()
    const none = await runShape(SHAPES[1], denied, fwdCmd(HEAD), FWD_OK)
    expect(none.status, none.stderr).toBe(2)
    expect(firstLine(none)).toBe('graph-mail: REFUSED none')
    expect(count(none, 'forward')).toBe(0)

    const w = newWorld()
    approve(w, fwdCmd(HEAD))
    const ok = await runShape(SHAPES[1], w, fwdCmd(HEAD), FWD_OK)
    expect(ok.status, ok.stderr).toBe(0)
    expect(count(ok, 'forward')).toBe(1)
    const again = await runShape(SHAPES[1], w, fwdCmd(HEAD), FWD_OK)
    expect(again.status).toBe(2)
    expect(count(again, 'forward')).toBe(0)
    expect(letterRows(w)[0].consumed_by).toBe('graph-mail')
  }, T)
})

// --- S1: local preconditions run BEFORE the authorizer (spend nothing) -----------------------------------
describe('S1: an oversized attachment is refused before the approval is touched', () => {
  it('> 3 MB base64: exit 2, a clear message, no POST, the approval row stays unconsumed', async () => {
    const w = newWorld()
    const dropDir = join(w.root, 'store', 'mail-attachments')
    mkdirSync(dropDir, { recursive: true })
    const big = join(dropDir, 'big.bin')
    writeFileSync(big, Buffer.alloc(2_500_000, 7)) // 2.5 MB -> 3.33 MB of base64, over the 3 MiB cap
    const cmd = `${HEAD} send --to ${TO} --subject '${SUBJ}' --body '${BODY}' --attach ${big}`
    approve(w, cmd)
    expect(letterRows(w)).toHaveLength(1)
    const r = await runShape(SHAPES[0], w, cmd, SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/attachments too large/)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/spent no approval/)
    expect(count(r, 'sendmail')).toBe(0)
    expect(count(r, 'token')).toBe(0)
    const rows = letterRows(w)
    expect(rows).toHaveLength(1)
    expect(rows[0].consumed_at).toBeNull()
    expect(withDb(w, (d) => d.prepare('SELECT COUNT(*) AS n FROM approval_events').get() as { n: number }).n).toBe(0)
  }, T)

  it('a missing attachment is also exit 2 with the approval untouched', async () => {
    const w = newWorld()
    mkdirSync(join(w.root, 'store', 'mail-attachments'), { recursive: true })
    approve(w, sendCmd(HEAD))
    const [prog, args] = [TSX, ['scripts/graph-mail.ts', 'send', '--to', TO, '--subject', SUBJ, '--body', BODY, '--attach', 'nincs.pdf']]
    const r = await spawnRun(prog, args, w, SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(count(r, 'sendmail')).toBe(0)
    expect(letterRows(w)[0].consumed_at).toBeNull()
  }, T)
})

// --- card eab94ec4 (N1): `send` takes one to three --attach, in argv order ---------------------------------------
describe('card eab94ec4 N1: repeatable --attach (max 3)', () => {
  // The anchor for the plain command PLUS an attachment list given here, not parsed from the command
  // text: the CLI under test must not depend on how the hook's graph-mail parser reads the flags.
  const ATT_DRIVER = join(BASE, 'anchor-att.py')
  writeFileSync(
    ATT_DRIVER,
    [
      'import importlib.util, json, os, sys',
      'hooks, cmd, atts = sys.argv[1:4]',
      'def load(name, fname):',
      '    spec = importlib.util.spec_from_file_location(name, os.path.join(hooks, fname))',
      '    mod = importlib.util.module_from_spec(spec)',
      '    spec.loader.exec_module(mod)',
      '    return mod',
      "ext = load('mx_ext2', 'email_extract.py')",
      "gate = load('mx_gate2', 'email-approval-gate.py')",
      "env = ext.collect_email_envelope('Bash', {'command': cmd})",
      "assert not env.get('unreadable_reason'), env",
      "env['attachments'] = sorted(json.loads(atts), key=lambda a: (a['name'], a['sha256']))",
      'print(json.dumps({"anchor": gate.content_anchor(env)}))',
      '',
    ].join('\n'),
  )

  /** Approve the plain command together with these files (the hook sorts attachments by name, then digest). */
  function approveWith(w: World, plainCommand: string, files: Array<{ name: string; bytes: Buffer }>): void {
    const atts = files.map((f) => ({ name: f.name, sha256: sha(f.bytes), size: f.bytes.length }))
    const r = spawnSync('python3', ['-I', ATT_DRIVER, join(w.root, 'scripts', 'hooks'), plainCommand, JSON.stringify(atts)], {
      encoding: 'utf-8',
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'en_US.UTF-8', GRAPH_MAIL_OUTBOX_DIR: w.outbox },
      timeout: 30_000,
    })
    expect(r.status, r.stderr).toBe(0)
    const anchor = (JSON.parse(r.stdout) as { anchor: string }).anchor
    withDb(w, (d) =>
      d
        .prepare(
          `INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at, resolved_by, content_hash)
           VALUES (hex(randomblob(6)), 'marveen', 'email_send', 'test letter', 'approved', ${NOW_S}-60, ${NOW_S}, 'owner', ?)`,
        )
        .run(anchor),
    )
  }

  /** Create the drop directory of this world with these files; returns the directory and the files' bytes. */
  function drop(w: World, names: string[]): { dir: string; files: Array<{ name: string; bytes: Buffer }> } {
    const dir = join(w.root, 'store', 'mail-attachments')
    mkdirSync(dir, { recursive: true })
    const files = names.map((name, i) => {
      const bytes = Buffer.from(`%PDF-1.4 fake ${name} ${i} ${'x'.repeat(40 + i)}`)
      writeFileSync(join(dir, name), bytes)
      return { name, bytes }
    })
    return { dir, files }
  }

  const sendArgs = (...attach: string[]): string[] => [
    'scripts/graph-mail.ts', 'send', '--to', TO, '--subject', SUBJ, '--body', BODY, ...attach,
  ]
  const sentAttachments = (r: Run): Array<{ name: string; contentBytes: string }> =>
    (JSON.parse(r.calls.find((c) => c.kind === 'sendmail')?.body ?? '{}') as {
      message?: { attachments?: Array<{ name: string; contentBytes: string }> }
    }).message?.attachments ?? []

  it('two attachments (`--attach A --attach=B`): an approval over both matches, and Graph gets both in order from the same bytes', async () => {
    const w = newWorld()
    const { dir, files } = drop(w, ['a.pdf', 'b.pdf'])
    approveWith(w, sendCmd(HEAD), files)
    const r = await spawnRun(TSX, sendArgs('--attach', join(dir, 'a.pdf'), `--attach=${join(dir, 'b.pdf')}`), w, SEND_OK)
    expect(r.status, r.stderr).toBe(0)
    expect(count(r, 'sendmail')).toBe(1)
    expect(sentAttachments(r).map((a) => [a.name, a.contentBytes])).toEqual(files.map((f) => [f.name, f.bytes.toString('base64')]))
    expect(letterRows(w)[0].consumed_by).toBe('graph-mail')
  }, T)

  it('an approval over only ONE of the two files does not let the pair out (the authorizer saw both)', async () => {
    const w = newWorld()
    const { dir, files } = drop(w, ['a.pdf', 'b.pdf'])
    approveWith(w, sendCmd(HEAD), [files[0]])
    const r = await spawnRun(TSX, sendArgs('--attach', join(dir, 'a.pdf'), '--attach', join(dir, 'b.pdf')), w, SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(count(r, 'sendmail')).toBe(0)
    expect(letterRows(w)[0].consumed_at).toBeNull()
  }, T)

  it('the Graph attachments keep the argv order (b.pdf before a.pdf, `=` form first)', async () => {
    const w = newWorld({ level: 3 })
    const { dir, files } = drop(w, ['a.pdf', 'b.pdf', 'c.pdf'])
    const bytes = (n: string): Buffer => (files.find((f) => f.name === n) as { bytes: Buffer }).bytes
    const r = await spawnRun(
      TSX,
      sendArgs(`--attach=${join(dir, 'c.pdf')}`, '--attach', join(dir, 'a.pdf'), '--attach', join(dir, 'b.pdf')),
      w,
      SEND_OK,
    )
    expect(r.status, r.stderr).toBe(0)
    const sent = sentAttachments(r)
    expect(sent.map((a) => a.name)).toEqual(['c.pdf', 'a.pdf', 'b.pdf'])
    expect(sent.map((a) => a.contentBytes)).toEqual([bytes('c.pdf'), bytes('a.pdf'), bytes('b.pdf')].map((b) => b.toString('base64')))
  }, T)

  it('a fourth attachment: exit 2, nothing sent, no token, the approval stays unspent', async () => {
    const w = newWorld()
    const { dir, files } = drop(w, ['a.pdf', 'b.pdf', 'c.pdf', 'd.pdf'])
    approveWith(w, sendCmd(HEAD), files)
    const r = await spawnRun(
      TSX,
      sendArgs(...files.flatMap((f) => ['--attach', join(dir, f.name)])),
      w,
      SEND_OK,
    )
    expect(r.status, r.stderr).toBe(2)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/at most 3 attachments/)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/spent no approval/)
    expect(r.calls).toEqual([])
    expect(letterRows(w)[0].consumed_at).toBeNull()
  }, T)

  it('the `=` form counts toward the limit of three', async () => {
    const w = newWorld({ level: 3 })
    const { dir } = drop(w, ['a.pdf', 'b.pdf', 'c.pdf', 'd.pdf'])
    const r = await spawnRun(
      TSX,
      sendArgs('--attach', join(dir, 'a.pdf'), `--attach=${join(dir, 'b.pdf')}`, `--attach=${join(dir, 'c.pdf')}`, `--attach=${join(dir, 'd.pdf')}`),
      w,
      SEND_OK,
    )
    expect(r.status, r.stderr).toBe(2)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/at most 3 attachments/)
    expect(r.calls).toEqual([])
  }, T)

  it('the same file twice is refused, also through a symlink inside the drop directory', async () => {
    const w = newWorld({ level: 3 })
    const { dir } = drop(w, ['a.pdf'])
    symlinkSync(join(dir, 'a.pdf'), join(dir, 'link.pdf'))
    const twice = await spawnRun(TSX, sendArgs('--attach', join(dir, 'a.pdf'), '--attach', join(dir, 'a.pdf')), w, SEND_OK)
    expect(twice.status, twice.stderr).toBe(2)
    expect(ownStderr(twice.stderr).join('\n')).toMatch(/attached twice/)
    expect(twice.calls).toEqual([])
    const viaLink = await spawnRun(TSX, sendArgs('--attach', join(dir, 'a.pdf'), `--attach=${join(dir, 'link.pdf')}`), w, SEND_OK)
    expect(viaLink.status, viaLink.stderr).toBe(2)
    expect(ownStderr(viaLink.stderr).join('\n')).toMatch(/attached twice/)
    expect(viaLink.calls).toEqual([])
  }, T)

  it('one file outside the drop directory among valid ones: exit 2, nothing sent', async () => {
    const w = newWorld({ level: 3 })
    const { dir } = drop(w, ['a.pdf', 'c.pdf'])
    const outside = join(w.dir, 'outside.pdf')
    writeFileSync(outside, 'outside')
    const r = await spawnRun(TSX, sendArgs('--attach', join(dir, 'a.pdf'), '--attach', outside, '--attach', join(dir, 'c.pdf')), w, SEND_OK)
    expect(r.status, r.stderr).toBe(2)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/outside the drop directory/)
    expect(ownStderr(r.stderr).join('\n')).toMatch(/spent no approval/)
    expect(r.calls).toEqual([])
  }, T)

  it('an --attach without a value (last token, or `--attach=`) is refused before anything happens', async () => {
    const w = newWorld({ level: 3 })
    const { dir } = drop(w, ['a.pdf'])
    for (const tail of [['--attach'], ['--attach='], ['--attach', '--html']]) {
      const r = await spawnRun(TSX, sendArgs('--attach', join(dir, 'a.pdf'), ...tail), w, SEND_OK)
      expect(r.status, `${tail.join(' ')}: ${r.stderr}`).toBe(2)
      expect(ownStderr(r.stderr).join('\n')).toMatch(/needs a file name/)
      expect(r.calls).toEqual([])
    }
  }, T)

  it('forward still refuses --attach', async () => {
    const w = newWorld({ level: 3 })
    const { dir } = drop(w, ['a.pdf'])
    const r = await spawnRun(
      TSX,
      ['scripts/graph-mail.ts', 'forward', '--id', ID, '--to', STANDING_TO, '--comment', COMMENT, '--orig-subject', FWD_SUBJ, '--attach', join(dir, 'a.pdf')],
      w,
      FWD_OK,
    )
    expect(r.status, r.stderr).toBe(2)
    expect(count(r, 'forward')).toBe(0)
  }, T)
})

// --- S2: --to/--cc accept only bare address lists, before any network call ----------------------------------
describe('S2: non-bare recipient lists are refused by the CLI (exit 2, zero POSTs, approval unconsumed)', () => {
  const BAD = [
    '"a,evil@x.com,b" <kovacs@fireeng.hu>',
    'Name <kovacs@fireeng.hu>',
    'kovacs@fireeng.hu (x)',
    '<kovacs@fireeng.hu>',
    'kovacs@fireeng.hu;evil@x.com',
    'kovacs@fireeng.hu, ,b@x.hu',
  ]
  for (const bad of BAD) {
    for (const flag of ['--to', '--cc'] as const) {
      it(`${flag} ${JSON.stringify(bad)}`, async () => {
        const w = newWorld({ standing: [STANDING_TO], live: [STANDING_TO] })
        approve(w, sendCmd(HEAD))
        const args =
          flag === '--to'
            ? ['scripts/graph-mail.ts', 'send', '--to', bad, '--subject', SUBJ, '--body', BODY]
            : ['scripts/graph-mail.ts', 'send', '--to', STANDING_TO, '--cc', bad, '--subject', SUBJ, '--body', BODY]
        const r = await spawnRun(TSX, args, w, SEND_OK)
        expect(r.status, r.stderr).toBe(2)
        expect(ownStderr(r.stderr).join('\n')).toMatch(/bare addresses/)
        expect(r.calls).toEqual([])
        expect(letterRows(w).every((x) => x.consumed_at === null)).toBe(true)
        expect(standingLog(w)).toBe('')
      }, T)
    }
  }

  it('a bare two-address list still goes through with its approval', async () => {
    const w = newWorld()
    const two = 'ugyfel@example.hu,masik@example.hu'
    approve(w, sendCmd(HEAD, two))
    const r = await runShape(SHAPES[0], w, sendCmd(HEAD, two), SEND_OK)
    expect(r.status, r.stderr).toBe(0)
    expect(count(r, 'sendmail')).toBe(1)
  }, T)
})

describe('no credential in any output', () => {
  it('no CLI run printed the client secret or the access token', () => {
    expect(OUTPUTS.length).toBeGreaterThan(10)
    expect(OUTPUTS.filter((o) => o.includes(FAKE_SECRET) || o.includes(FAKE_TOKEN))).toEqual([])
  })
})
