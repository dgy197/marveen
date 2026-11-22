import { describe, it, expect, afterAll } from 'vitest'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import Database from 'better-sqlite3'
import { decideTemplates, lit, templatesFile, tplSend } from './graph-standing-templates.js'

// Card f2d5627b (N2): the gog branch of the main agent's email approval gate.
//
// A gog send in the ONE strict form (one simple command, `gog gmail|mail|email send` or `gog send`, --to --subject
// --body, optional --cc --bcc, each once, literal values, only the harmless global options) takes the normal level-2
// path: no approval -> exit 2 with the content anchor; a matching, unconsumed approval -> exit 0 and consumed; a
// second run -> denied. Every other gog send is denied with Brainy's fixed text (msg 13048) and consumes nothing; a
// strict reading that differs from the general extractor is denied; a standing recipient never carries a gog letter;
// a gog command that does not send passes untouched.
//
// The hook runs from a throwaway install (<tmp>/scripts linked to this repo's scripts/, so its store is <tmp>/store)
// with a temp approvals DB: no live store, DB, dashboard or network. No gog binary is run; only the hook reads the
// command text.

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO = resolve(HERE, '..', '..')
const HOOKS = join(REPO, 'scripts', 'hooks')
const BASE = realpathSync(mkdtempSync(join(tmpdir(), 'gog-n2-')))
afterAll(() => rmSync(BASE, { recursive: true, force: true }))

const DENY_TEXT =
  'szigorú alak: gog gmail send --to --subject --body (literál); minden más alak Gyuri kifejezett jóváhagyásával, a jóváhagyási kapun át nem megy. Céges levél a graph-mail úton.'
const TO = 'a@example.invalid'
const SUBJ = 'Teszt targy'
const BODY = 'Szia, ez egy teszt.'
const STRICT = `gog gmail send --to ${TO} --subject '${SUBJ}' --body '${BODY}'`
const NOW_S = "CAST(strftime('%s','now') AS INTEGER)"
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')

interface World {
  root: string
  store: string
  home: string
}
let seq = 0

function newWorld(o: { level?: number; standing?: string[]; live?: string[]; template?: boolean } = {}): World {
  const root = join(BASE, `w${++seq}`)
  const store = join(root, 'store')
  const home = join(root, 'home')
  mkdirSync(store, { recursive: true })
  mkdirSync(home)
  symlinkSync(join(REPO, 'scripts'), join(root, 'scripts'))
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
  for (const addr of o.live ?? []) {
    db.prepare(
      `INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at, resolved_by, content_hash)
       VALUES (hex(randomblob(6)), 'marveen', 'email_standing_recipient', 'test activation', 'approved', ${NOW_S}-60, ${NOW_S}, 'owner', ?)`,
    ).run(sha(addr.trim().toLowerCase()))
  }
  if (o.template && o.standing) {
    const tf = templatesFile({ 't-gog': tplSend([lit(SUBJ)], [lit(BODY)], o.standing) })
    writeFileSync(join(store, 'email-standing-templates.json'), JSON.stringify(tf))
    decideTemplates(db, tf, 'approved')
  }
  db.close()
  if (o.standing) writeFileSync(join(store, 'email-standing-recipients.json'), JSON.stringify({ recipients: o.standing }))
  return { root, store, home }
}

const PY_ENV = (w: World): NodeJS.ProcessEnv => ({
  PATH: '/usr/bin:/bin',
  HOME: w.home,
  LC_ALL: 'en_US.UTF-8',
  EMAIL_APPROVAL_WINDOW_S: '1800',
  WEB_PORT: '9',
  PYTHONDONTWRITEBYTECODE: '1',
})

/** The PreToolUse approval hook for a Bash command, against the world's store. */
function hookRun(w: World, command: string): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync('python3', ['-I', join(w.root, 'scripts', 'hooks', 'email-approval-gate.py')], {
    input: JSON.stringify({ tool_name: 'Bash', tool_input: { command } }),
    encoding: 'utf-8',
    env: PY_ENV(w),
    timeout: 60_000,
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

// One driver for the Python side: the anchor the hook computes, the strict reader's verdict, and the standing
// decision the gate would take WITHOUT the gog rule (the S1 control).
const DRIVER = join(BASE, 'driver.py')
writeFileSync(
  DRIVER,
  [
    'import importlib.util, json, os, sys',
    'hooks, mode, cmd = sys.argv[1:4]',
    'sys.path.insert(0, hooks)',
    'def load(name, fname):',
    '    spec = importlib.util.spec_from_file_location(name, os.path.join(hooks, fname))',
    '    mod = importlib.util.module_from_spec(spec)',
    '    spec.loader.exec_module(mod)',
    '    return mod',
    "ext = load('n2_ext', 'email_extract.py')",
    "if mode == 'classify':",
    '    print(json.dumps(list(ext.classify_gog_mail(cmd))))',
    '    sys.exit(0)',
    "gate = load('n2_gate', 'email-approval-gate.py')",
    "env = ext.collect_email_envelope('Bash', {'command': cmd})",
    "assert not env.get('unreadable_reason'), env",
    "if mode == 'anchor':",
    '    print(json.dumps({"anchor": gate.content_anchor(env)}))',
    'else:',
    "    res = gate.authorize(env, 'peek', level_info=(2, None), no_standing=False)",
    '    print(json.dumps({"standing": res["standing"], "reason": res["reason"]}))',
    '',
  ].join('\n'),
)

function driver(w: World | null, mode: 'anchor' | 'classify' | 'standing', command: string): any {
  const hooks = w ? join(w.root, 'scripts', 'hooks') : HOOKS
  const r = spawnSync('python3', ['-I', DRIVER, hooks, mode, command], {
    encoding: 'utf-8',
    env: w ? PY_ENV(w) : { PATH: '/usr/bin:/bin', LC_ALL: 'en_US.UTF-8', PYTHONDONTWRITEBYTECODE: '1' },
    timeout: 60_000,
  })
  expect(r.status, r.stderr).toBe(0)
  return JSON.parse(r.stdout)
}

function approve(w: World, command: string, id = 'ap1'): string {
  const anchor = (driver(w, 'anchor', command) as { anchor: string }).anchor
  const db = new Database(join(w.store, 'claudeclaw.db'))
  try {
    db.prepare(
      `INSERT INTO approvals (id, agent_id, category, action_description, status, requested_at, resolved_at, resolved_by, content_hash)
       VALUES (?, 'brainy', 'email_send', 'test letter', 'approved', ${NOW_S}-60, ${NOW_S}, 'owner', ?)`,
    ).run(id, anchor)
  } finally {
    db.close()
  }
  return anchor
}

interface Rows {
  consumed: Array<string | null>
  events: string[]
}
function rows(w: World): Rows {
  const db = new Database(join(w.store, 'claudeclaw.db'))
  try {
    const consumed = (db.prepare("SELECT id, consumed_at FROM approvals WHERE category='email_send' ORDER BY id").all() as Array<{
      id: string
      consumed_at: number | null
    }>).map((r) => (r.consumed_at === null ? null : r.id))
    const events = (db.prepare('SELECT approval_id, event FROM approval_events ORDER BY id').all() as Array<{
      approval_id: string
      event: string
    }>).map((e) => `${e.approval_id}:${e.event}`)
    return { consumed, events }
  } finally {
    db.close()
  }
}

describe('E7: the strict gog form takes the level-2 path', () => {
  it('A1-A3: no approval -> exit 2 with the anchor; a matching approval -> 0 and consumed; a second run -> denied', () => {
    const w = newWorld()
    const first = hookRun(w, STRICT)
    expect(first.status).toBe(2)
    expect(first.stderr).toContain('Tartalom-horgony')
    const anchor = approve(w, STRICT)
    expect(anchor).toMatch(/^[0-9a-f]{64}$/)
    expect(first.stderr).toContain(anchor)

    const ok = hookRun(w, STRICT)
    expect(ok.status, ok.stderr).toBe(0)
    expect(rows(w)).toEqual({ consumed: ['ap1'], events: ['ap1:consumed'] })

    const again = hookRun(w, STRICT)
    expect(again.status).toBe(2)
    expect(rows(w).events).toEqual(['ap1:consumed'])
  })

  it('A1b: a real multi-line Hungarian body (accents, comma, semicolon, parentheses, !) is anchored and passes on its approval', () => {
    const body = 'Kedves Péter!\n\nKöszönöm a levelet; a tervet (B változat) holnap küldöm, rendben?\nÜdv!'
    const cmd = `gog gmail send --to ${TO} --subject 'Árajánlat' --body '${body}'`
    const w = newWorld()
    const r = hookRun(w, cmd)
    expect(r.status).toBe(2)
    expect(r.stderr).toContain(approve(w, cmd))
    expect(hookRun(w, cmd).status).toBe(0)
    expect(rows(w).consumed).toEqual(['ap1'])
  })

  it('A4/A5: an approval answers only its own letter (another body, an added --bcc), and stays unspent', () => {
    const w = newWorld()
    approve(w, STRICT)
    expect(hookRun(w, STRICT.replace('ez egy teszt', 'mas szoveg')).status).toBe(2)
    expect(hookRun(w, `${STRICT} --bcc b@example.invalid`).status).toBe(2)
    expect(rows(w)).toEqual({ consumed: [null], events: [] })
  })

  it('the top-level alias and the allowed global options read the same strict way', () => {
    for (const cmd of [
      `gog send --to ${TO} --subject s --body b`,
      `gog --no-input gmail send -j --to=${TO} --subject s --body b --cc c@example.invalid`,
      `/opt/tools/bin/gog email send --to ${TO} --subject s --body b -p -v`,
    ]) {
      const w = newWorld()
      const r = hookRun(w, cmd)
      expect(r.status, cmd).toBe(2)
      expect(r.stderr, cmd).toContain(approve(w, cmd))
      expect(hookRun(w, cmd).status, cmd).toBe(0)
    }
  })

  it('level 1 denies the strict form too', () => {
    expect(hookRun(newWorld({ level: 1 }), STRICT).status).toBe(2)
  })
})

// E8: every other gog send. Each one runs in a world where the strict letter's approval is waiting: the deny must
// carry the decided text and leave that row (and the event log) untouched.
const NON_STRICT: Array<[string, string]> = [
  ['--body-file', `${STRICT} --body-file f.txt`],
  ['--body-file -', `gog gmail send --to ${TO} --subject s --body-file -`],
  ['--body-html', `${STRICT} --body-html '<b>x</b>'`],
  ['--attach', `${STRICT} --attach /etc/hosts`],
  ['--reply-to-message-id', `${STRICT} --reply-to-message-id m1`],
  ['--thread-id', `${STRICT} --thread-id t1`],
  ['--reply-all without --to', 'gog gmail send --reply-all --subject s --body b'],
  ['--quote', `${STRICT} --quote`],
  ['--from', `${STRICT} --from x@example.invalid`],
  ['--reply-to', `${STRICT} --reply-to x@example.invalid`],
  ['--track', `${STRICT} --track`],
  ['--track-split', `${STRICT} --track-split`],
  ['--dry-run', `${STRICT} --dry-run`],
  ['-y', `${STRICT} -y`],
  ['--help', `${STRICT} --help`],
  ['a second --to', `${STRICT} --to c@example.invalid`],
  ['an empty --cc', `${STRICT} --cc ''`],
  ['a positional word', `${STRICT} extra`],
  ['-a ACCOUNT (default account only, Brainy 13105)', `gog -a me@example.invalid gmail send --to ${TO} --subject s --body b`],
  ['--account=ACCOUNT after send', `${STRICT} --account=me@example.invalid`],
  ['--client NAME', `gog --client work gmail send --to ${TO} --subject s --body b`],
  ['B1: a decoy sender before the gog head', `false && sendmail decoy@example.invalid ; ${STRICT} --body-html x`],
  ['B1: a decoy sender, then gog with another account', `true || msmtp d@example.invalid ; gog -a o@example.invalid gmail send --to ${TO} --subject s --body b`],
  ['B1: a decoy sender, then a quote-split gog head', `false && sendmail d@example.invalid ; g''og gmail send --to ${TO} --subject s --body b --from x@example.invalid`],
  ['B3: LF in --subject', `gog gmail send --to ${TO} --subject 'A\nB' --body C`],
  ['B3: CR in --to', `gog gmail send --to '${TO}\r' --subject s --body b`],
  ['B3: LF in --cc', `${STRICT} --cc 'c@example.invalid\nBcc: e@example.invalid'`],
  ['B3: U+2028 in --subject', `gog gmail send --to ${TO} --subject 'A\u2028B' --body C`],
  ['B3: NEL in --bcc', `${STRICT} --bcc 'b@example.invalid\u0085'`],
  ['a glued -aVALUE', `gog -aacc@example.invalid gmail send --to ${TO} --subject s --body b`],
  ['--enable-commands', `gog --enable-commands send gmail send --to ${TO} --subject s --body b`],
  ['$V in single quotes', `gog gmail send --to ${TO} --subject s --body '$V'`],
  ['"$HOME" in double quotes', `gog gmail send --to ${TO} --subject s --body "a $HOME b"`],
  ['a backtick', `gog gmail send --to ${TO} --subject s --body '\`id\`'`],
  ['; true', `${STRICT}; true`],
  ['| cat', `${STRICT} | cat`],
  ['a redirection', `${STRICT} 2>/dev/null`],
  ['env A=1 prefix', `env A=1 ${STRICT}`],
  ['timeout prefix', `timeout 5 ${STRICT}`],
  ['upper-case GMAIL', STRICT.replace('gmail', 'GMAIL')],
  ['upper-case SEND', STRICT.replace(' send ', ' SEND ')],
  ['drafts send', 'gog gmail drafts send r1'],
  ['draft post', 'gog gmail draft post r1'],
  ["g''og head", `g''og gmail send --to ${TO} --subject s --body-file f`],
  ['"g"og head', `"g"og gmail send --to ${TO} --subject s --body b`],
  ['a glob', `gog gmail send --to ${TO} --subject s --body hello*`],
  ['a brace', `gog gmail send --to ${TO} --subject s --body {a,b}`],
  ['a tilde', 'gog gmail send --to ~/x --subject s --body b'],
  ['a word starting with =', `gog gmail send --to ${TO} --subject s --body =ls`],
  ['backslash-newline in double quotes', `gog gmail send --to ${TO} --subject s --body "a\\\nb"`],
  ['an unquoted line break', `gog gmail send --to ${TO} --subject s\n--body b`],
  ['a missing --body', `gog gmail send --to ${TO} --subject s`],
  ['the 2026-11-20 shape (--body-file)', `gog gmail send --to ${TO} --subject 'Ajanlat' --body-file /tmp/level.txt`],
]

describe('E8: any other gog send is denied, consumes nothing, and prints the decided text', () => {
  it.each(NON_STRICT)('%s', (_name, cmd) => {
    const w = newWorld()
    approve(w, STRICT)
    const r = hookRun(w, cmd)
    expect(r.status, r.stderr).toBe(2)
    expect(r.stderr).toContain(DENY_TEXT)
    expect(r.stderr).toContain("Engedett alak: gog gmail send --to '<cim>' --subject '<targy>' --body '<szoveg>'")
    expect(rows(w)).toEqual({ consumed: [null], events: [] })
  })

  it('a gog send whose body names graph-mail is denied by the graph-mail grammar and consumes nothing', () => {
    const w = newWorld()
    approve(w, STRICT)
    const r = hookRun(w, `gog gmail send --to ${TO} --subject s --body 'see graph-mail'`)
    expect(r.status).toBe(2)
    expect(rows(w)).toEqual({ consumed: [null], events: [] })
  })
})

describe('E9: the strict reading and the general extractor must agree', () => {
  it.each([
    ['--to inside the body', `gog gmail send --to ${TO} --subject s --body 'lasd --to x@example.invalid'`],
    ['--bcc inside the body', `gog gmail send --to ${TO} --subject s --body 'see --bcc x@example.invalid'`],
    ['a concatenated quote in the body', `gog gmail send --to ${TO} --subject s --body 'a'"b"`],
    ['a quote-glued option name', `gog gmail send --to'' ${TO} --subject s --body b`],
  ])('%s -> denied, "a ketfele olvasat elter"', (_name, cmd) => {
    const w = newWorld()
    approve(w, STRICT)
    const r = hookRun(w, cmd)
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('a ketfele olvasat elter')
    expect(r.stderr).toContain(DENY_TEXT)
    expect(rows(w)).toEqual({ consumed: [null], events: [] })
  })
})

describe('E10: a standing recipient never carries a gog letter', () => {
  it('a live standing recipient with a fitting, owner-approved template: the gate still asks for a per-letter approval', () => {
    const w = newWorld({ standing: [TO], live: [TO], template: true })
    // Control: without the gog rule this very letter WOULD go the standing route.
    expect(driver(w, 'standing', STRICT)).toMatchObject({ standing: TO })
    const r = hookRun(w, STRICT)
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('Tartalom-horgony')
    expect(r.stdout).not.toContain('allando cimzett')
    expect(hookRun(w, STRICT).status).toBe(2)
    approve(w, STRICT)
    expect(hookRun(w, STRICT).status).toBe(0)
    expect(rows(w).consumed).toEqual(['ap1'])
  })
})

describe('E11: a gog command that does not send passes untouched', () => {
  it.each([
    'gog calendar list',
    'gog drive ls',
    "gog gmail search 'is:unread'",
    'gog search send',
    `gog gmail drafts create --to ${TO} --subject s --body b`,
    'gog -a send@example.invalid calendar list',
  ])('%s', (cmd) => {
    const r = hookRun(newWorld(), cmd)
    expect([r.status, r.stdout, r.stderr]).toEqual([0, '', ''])
  })
})

describe('classify_gog_mail (the strict reader on its own)', () => {
  it('reads the strict form into fields, in command order', () => {
    expect(driver(null, 'classify', `gog gmail send --subject s --to ${TO} --body 'b c' --bcc d@example.invalid`)).toEqual([
      'send',
      { to: TO, cc: null, bcc: 'd@example.invalid', subject: 's', body: 'b c', order: ['--subject', '--to', '--body', '--bcc'] },
      null,
    ])
  })

  it('B3: the old colliding pair no longer shares an anchor (a line break only in --body)', () => {
    expect(driver(null, 'classify', `gog gmail send --to ${TO} --subject 'A\nB' --body C`)[0]).toBe('deny')
    expect(driver(null, 'classify', `gog gmail send --to ${TO} --subject A --body 'B\nC'`)[0]).toBe('send')
  })

  it.each([
    ['', 'not a command'],
    ['gog calendar list', 'a read'],
    ['echo gog gmail send', 'another head'],
    ['gog gmail send --to a --subject s', 'no body'],
  ])('%j (%s) is never "none"', (cmd) => {
    const [kind, fields, reason] = driver(null, 'classify', cmd) as [string, unknown, string]
    expect(kind).toBe('deny')
    expect(fields).toBeNull()
    expect(reason).toBeTruthy()
  })
})
