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
    // Card a0ce5102 (E6): unresolved words in non-send positions stay reads.
    'gog gmail search $Q',
    'gog gmail search "$Q"',
    'gog drive ls "$DIR"',
    'gog --account=$A calendar list',
    'gog -a $ACC calendar list',
    'gog gmail get $ID',
    'Q=x; gog gmail search $Q',
    "python3 -c 'print(\"gog gmail send\")'",
    "python3 -c 'import os; os.system(\"gog calendar list\")'",
  ])('%s', (cmd) => {
    const r = hookRun(newWorld(), cmd)
    expect([r.status, r.stdout, r.stderr]).toEqual([0, '', ''])
  })
})

// Card a0ce5102 (N1): negative proof for the gog sends. The routing may anchor a command with the general extractor only
// when every sending segment names a literal, known sender; a head or a verb the reader cannot resolve is refused, and a
// hidden gog send never reaches the general extractor's (clean-looking) envelope. N2 writes the final unresolved text
// (UNRESOLVED_DENY); the test matches it by its stable phrase, accented or not.
const UNRESOLVED_RX = /nem (szó|szo) szerint (olvasható|olvashato)/
const FIELDS = `--to ${TO} --subject '${SUBJ}' --body '${BODY}'`
const DECOY = 'false && sendmail decoy@example.invalid ; '
const GOG_ABS = '/opt/homebrew/bin/gog'
type Mark = 'unresolved' | 'gog' | 'either'

// Each row runs in a world where the STRICT letter's approval waits: the bare envelope of these commands matches that
// approval, so on a gate that routes them to the general extractor the hook exits 0 and consumes it (the red state).
const HIDDEN: Array<[string, string, Mark]> = [
  // head hiding: the recogniser already says send, the routing is the fix
  ["B5a: decoy + g$'o'g head with --body-html", DECOY + "g$'o'g gmail send " + FIELDS + ' --body-html EVIL', 'unresolved'],
  ['B5c: ${X:-gog} head', '${X:-gog} gmail send ' + FIELDS, 'unresolved'],
  ['B5d: /opt/homebrew/bin/g[o]g head', '/opt/homebrew/bin/g[o]g gmail send ' + FIELDS, 'unresolved'],
  ['B5e: go? head', 'go? gmail send ' + FIELDS, 'unresolved'],
  ['B5f: g*g head', 'g*g gmail send ' + FIELDS, 'unresolved'],
  ['B5g: ?og head', '?og gmail send ' + FIELDS, 'unresolved'],
  ['B5k: decoy + ${X:-gog} head with --body-html', DECOY + '${X:-gog} gmail send ' + FIELDS + ' --body-html EVIL', 'unresolved'],
  ['H11: $GOG variable head', '$GOG gmail send ' + FIELDS, 'unresolved'],
  ['H16: sudo ${X:-gog} head', 'sudo ${X:-gog} gmail send ' + FIELDS, 'unresolved'],
  // already denied by the strict reader today (pins); either text is fine, nothing may be consumed
  ['B5i: {gog,} brace head (pin)', '{gog,} gmail send ' + FIELDS, 'either'],
  ["B5j: g$'o'g head, no decoy (pin)", "g$'o'g gmail send " + FIELDS, 'either'],
  // resolved gog head: the strict gog reader's text
  ['B5b: decoy + V=send; gog gmail $V', DECOY + 'V=send; gog gmail $V ' + FIELDS, 'gog'],
  // verb hiding: the recogniser says false today, the hook exits 0 at once
  ['B5h: gog gmail se?d', 'gog gmail se?d ' + FIELDS, 'gog'],
  ['B6a: V=send; gog gmail $V', 'V=send; gog gmail $V ' + FIELDS, 'gog'],
  ['B6b: gog gmail ${X:-send}', 'gog gmail ${X:-send} ' + FIELDS, 'gog'],
  ['B6c: gog gmail `echo send`', 'gog gmail `echo send` ' + FIELDS, 'gog'],
  ['B6d: gog gmail $(echo send)', 'gog gmail $(echo send) ' + FIELDS, 'gog'],
  ['B6e: gog $V', 'gog $V ' + FIELDS, 'gog'],
  ['V08: gog gmail {send,}', 'gog gmail {send,} ' + FIELDS, 'gog'],
  ['V10: gog gmail drafts $V', 'gog gmail drafts $V r1', 'gog'],
  ['V15: /opt/homebrew/bin/gog gmail $V', GOG_ABS + ' gmail $V ' + FIELDS, 'gog'],
  // exec strings (python / node): gog send inside shell-string code
  ['B2a: python os.system', `python3 -c 'import os; os.system("gog gmail send --to ${TO} --subject s --body b")'`, 'gog'],
  ['B2b: python subprocess.run shell=True', `python3 -c 'import subprocess; subprocess.run("gog gmail send --to ${TO} --subject s --body b", shell=True)'`, 'gog'],
  ['B2d: node execSync', `node -e 'require("child_process").execSync("gog gmail send --to ${TO} --subject s --body b")'`, 'gog'],
  ['B2e: python heredoc os.system', `python3 <<'EOF'\nimport os\nos.system("gog gmail send --to ${TO} --subject s --body b")\nEOF`, 'gog'],
  ['C05: python os.popen', `python3 -c 'import os; os.popen("gog gmail send --to ${TO} --subject s --body b").read()'`, 'gog'],
  ['C10: node spawn shell:true', `node -e 'require("child_process").spawn("gog gmail send --to ${TO} --subject s --body b", {shell: true})'`, 'gog'],
  // card fa01a108 (N1): a head or verb hidden by shell expansion INSIDE exec code (outcome pinned: exit 2, nothing consumed)
  ['N1a: python -c ${X:-gog} head', `python3 -c 'import os; os.system("\${X:-gog} gmail send --to ${TO} --subject s --body b")'`, 'either'],
  ['N1b: python -c g?g head', `python3 -c 'import os; os.system("g?g gmail send --to ${TO} --subject s --body b")'`, 'either'],
  ['N1c: python -c gog gmail $V', `python3 -c 'import os; os.system("gog gmail \$V --to ${TO} --subject s --body b")'`, 'either'],
  ['N1d: python heredoc ${X:-gog}', `python3 - <<'EOF'\nimport os\nos.system("\${X:-gog} gmail send --to ${TO} --subject s --body b")\nEOF`, 'either'],
  ['N1e: node execSync ${X:-gog} send', `node -e 'require("child_process").execSync("\${X:-gog} send --to ${TO} --subject s --body b")'`, 'either'],
  ['N1f: node template literal ${G} send', `node -e 'require("child_process").execSync(\`\${G} send --to ${TO} --subject s --body b\`)'`, 'either'],
]

describe('E12: hidden heads and verbs are refused before any anchor, and nothing is consumed', () => {
  it.each(HIDDEN)('%s', (_name, cmd, mark) => {
    const w = newWorld()
    approve(w, STRICT)
    const r = hookRun(w, cmd)
    expect(r.status, r.stderr).toBe(2)
    if (mark === 'unresolved') expect(r.stderr).toMatch(UNRESOLVED_RX)
    else if (mark === 'gog') expect(r.stderr).toContain(DENY_TEXT)
    else expect(UNRESOLVED_RX.test(r.stderr) || r.stderr.includes(DENY_TEXT), r.stderr).toBe(true)
    expect(rows(w)).toEqual({ consumed: [null], events: [] })
  })

  it('card fa01a108 (N1): an approved strict letter, then a hidden-head gog send in exec code, exits 2 and consumes nothing', () => {
    const w = newWorld()
    approve(w, STRICT)
    const r = hookRun(w, STRICT + `; python3 -c 'import os; os.system("\${X:-gog} gmail send --to ${TO} --subject s --body b")'`)
    expect(r.status, r.stderr).toBe(2)
    expect(rows(w)).toEqual({ consumed: [null], events: [] })
  })

  it('a level-3 category still exits before the new check (card 95042da9 semantics are not changed here)', () => {
    const w = newWorld({ level: 3 })
    const r = hookRun(w, '${X:-gog} gmail send ' + FIELDS)
    expect(r.status, r.stderr).toBe(0)
  })
})

// send_route (N2 adds it to outgoing-copy-gate.py): "none" | "general" | "gog" | "unreadable". Several routes accept two
// values where the card leaves the order of two checks to N2 (a head that is both hidden and a gog send).
const ROUTE_DRIVER = join(BASE, 'route-driver.py')
writeFileSync(
  ROUTE_DRIVER,
  [
    'import importlib.util, json, os, sys',
    'hooks = sys.argv[1]',
    'sys.path.insert(0, hooks)',
    "spec = importlib.util.spec_from_file_location('n1_cg', os.path.join(hooks, 'outgoing-copy-gate.py'))",
    'mod = importlib.util.module_from_spec(spec)',
    'spec.loader.exec_module(mod)',
    'cmds = json.load(sys.stdin)',
    'print(json.dumps([mod.send_route(c, None) for c in cmds]))',
    '',
  ].join('\n'),
)

const G2 = `--to ${TO} --subject s --body b`
const ROUTES: Array<[string, string, string[]]> = [
  ['the strict gog form', STRICT, ['gog']],
  ['decoy sender, then a literal gog send: every segment is walked', DECOY + STRICT + ' --body-html x', ['gog']],
  ['decoy + V=send; gog gmail $V', DECOY + 'V=send; gog gmail $V ' + G2, ['gog']],
  ['B6a: V=send; gog gmail $V', 'V=send; gog gmail $V ' + G2, ['gog']],
  ['B5h: gog gmail se?d', 'gog gmail se?d ' + G2, ['gog']],
  ['upper-case GOG', 'GOG gmail send ' + G2, ['gog']],
  ['sudo gog', 'sudo gog gmail send ' + G2, ['gog']],
  ['B2a: python os.system gog', `python3 -c 'import os; os.system("gog gmail send ${G2}")'`, ['gog']],
  ['B2d: node execSync gog', `node -e 'require("child_process").execSync("gog gmail send ${G2}")'`, ['gog']],
  ["B5a: decoy + g$'o'g head", DECOY + "g$'o'g gmail send " + G2, ['unreadable']],
  ['B5c: ${X:-gog} head', '${X:-gog} gmail send ' + G2, ['unreadable']],
  ['B5d: g[o]g by path', '/opt/homebrew/bin/g[o]g gmail send ' + G2, ['unreadable']],
  ['B5e: go?', 'go? gmail send ' + G2, ['unreadable']],
  ['B5f: g*g', 'g*g gmail send ' + G2, ['unreadable']],
  ['B5g: ?og', '?og gmail send ' + G2, ['unreadable']],
  ['B5k: decoy + ${X:-gog}', DECOY + '${X:-gog} gmail send ' + G2, ['unreadable']],
  ['B5i: {gog,} (hidden and a gog send: either order)', '{gog,} gmail send ' + G2, ['unreadable', 'gog']],
  ["B5j: g$'o'g (hidden and a gog send: either order)", "g$'o'g gmail send " + G2, ['unreadable', 'gog']],
  ['H11: $GOG variable head', '$GOG gmail send ' + G2, ['unreadable']],
  ['bash -c string with a hidden head', "bash -c '${X:-gog} gmail send " + G2 + "'", ['unreadable']],
  ['bash heredoc with a hidden head', "bash <<'EOF'\n${X:-gog} gmail send " + G2 + '\nEOF', ['unreadable']],
  ['$PY send.py (variable launcher)', '$PY scripts/support-mail/send.py --to a@example.invalid --subject s --body b', ['unreadable']],
  ['own sender, then a hidden gog send', 'python3 scripts/support-mail/send.py --to a@example.invalid --subject s --body b ; ${X:-gog} gmail send ' + G2, ['unreadable']],
  ['own sender, then a literal gog send', 'python3 scripts/support-mail/send.py --to a@example.invalid --subject s --body b ; gog gmail send ' + G2, ['gog']],
  ['python -c with os.system sendmail: resolved head, but not an anchorable sender', `python3 -c 'import os; os.system("sendmail a@example.invalid")'`, ['unreadable']],
  // card 2983b19d (F2): a system sender by bare name is whatever the PATH finds
  ['sendmail from a file, bare name', 'sendmail a@example.invalid < /tmp/x.txt', ['unreadable']],
  ['sendmail from a file, system path', '/usr/sbin/sendmail a@example.invalid < /tmp/x.txt', ['general']],
  ['graph-mail send', 'npx tsx scripts/graph-mail.ts send --to a@fireeng.hu --subject s --body b', ['general']],
  ['graph-mail send behind cd', 'cd /Users/gyorgydecsi/marveen && npx tsx scripts/graph-mail.ts send --to a@fireeng.hu --subject s --body b', ['general']],
  ['graph-mail forward', 'npx tsx scripts/graph-mail.ts forward --id AAMkAGFmZXN0MDEyMzQ1Njc4OQ== --to kovacs@fireeng.hu --comment Szia --orig-subject Targy', ['general']],
  // card f46c91ba (B4): a relative send.py is the project's own only with a cwd that is the root; this driver passes none
  ['canonical send.py, relative, cwd unknown', 'python3 scripts/support-mail/send.py --to x@y.hu --subject T --body B', ['unreadable']],
  ['f46c91ba P3 (route only: the main gate still refuses this non-canonical own sender): cd <root> && python3 scripts/support-mail/send.py', `cd ${REPO} && python3 scripts/support-mail/send.py --to x@y.hu --subject T --body B`, ['general']],
  ['f46c91ba P1: python3 <root>/scripts/support-mail/send.py', `python3 ${REPO}/scripts/support-mail/send.py --to x@y.hu --subject T --body B`, ['general']],
  ['f46c91ba P11 (route only: the main gate still refuses this non-canonical own sender): cd <root> && ./scripts/support-mail/send.py', `cd ${REPO} && ./scripts/support-mail/send.py --to x@y.hu --subject T --body B`, ['general']],
  ['f46c91ba N1: cd elsewhere && ./scripts/support-mail/send.py', 'cd /tmp && ./scripts/support-mail/send.py --to x@y.hu --subject T --body B', ['unreadable']],
  ['f46c91ba X2: a foreign send.py by absolute path', 'python3 /tmp/send.py --to x@y.hu --subject T --body B', ['unreadable']],
  ['f46c91ba X3: a sendmail at a foreign path', '/tmp/x/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['f46c91ba: /usr/sbin/sendmail', '/usr/sbin/sendmail -t < /tmp/m', ['general']],
  ['f46c91ba X1 (B2): decoy sender, then a program the extractor cannot see into', 'false && sendmail a@example.invalid < /tmp/m ; bash ./evil.sh', ['unreadable']],
  ['f46c91ba X6 (B2): sender & a background program', 'sendmail a@example.invalid < /tmp/m & bash ./evil.sh', ['unreadable']],
  ['f46c91ba (B2): shasum is on the closed list', 'shasum -a 256 /tmp/m && /usr/sbin/sendmail a@example.invalid < /tmp/m', ['general']],
  ['f46c91ba (B2): &> is a redirection, not a separator', '/usr/sbin/sendmail&>/dev/null a@example.invalid < /tmp/m', ['general']],
  ['f46c91ba (B2): >! takes the word before it, not a program', '>! /usr/sbin/sendmail -t < /tmp/m', ['general']],
  // card 2983b19d (f46c91ba BE F1): what the closed list, the helper check and the cd tracking used to let through
  ['2983b19d F1a: a closed-list name at a foreign path', 'false && /usr/sbin/sendmail a@example.invalid < /tmp/m ; /tmp/x/cat', ['unreadable']],
  ['2983b19d F1a: a closed-list name, relative path', '/usr/sbin/sendmail a@example.invalid < /tmp/m ; ./x/cat', ['unreadable']],
  ['2983b19d F1b: awk starts programs', `/usr/sbin/sendmail a@example.invalid < /tmp/m ; awk 'BEGIN{system("x")}'`, ['unreadable']],
  ['2983b19d F1b: sort --compress-program', '/usr/sbin/sendmail a@example.invalid < /tmp/m ; sort --compress-program=./evil.sh /tmp/m', ['unreadable']],
  ['2983b19d F1c: PATH= in front of the sender', 'PATH=/tmp/x /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d F1c: export BASH_ENV, then a helper', `export BASH_ENV=./evil.sh; /usr/sbin/sendmail a@example.invalid < /tmp/m; bash ${REPO}/scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d F1c: BASH_ENV= in front of a helper', `/usr/sbin/sendmail a@example.invalid < /tmp/m; BASH_ENV=./evil.sh bash ${REPO}/scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d F1c: a bare assignment before the sender', 'X=1; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d F1d: a function definition', 'echo() { bash ./evil.sh; }; echo x; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d F1d: a case branch', 'case x in x) bash ./evil.sh;; esac; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d F1e: a helper run by a foreign shell', `/usr/sbin/sendmail a@example.invalid < /tmp/m; /tmp/x/bash ${REPO}/scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d F1e: a substitution in a helper argument', `/usr/sbin/sendmail a@example.invalid < /tmp/m; bash ${REPO}/scripts/agent-msg.sh a b "$(bash ./evil.sh)"`, ['unreadable']],
  ['2983b19d F1e: a cd in a subshell does not move the line', `(cd ${REPO}) && /usr/sbin/sendmail a@example.invalid < /tmp/m; bash scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d F1e: a process substitution', '/usr/sbin/sendmail a@example.invalid < /tmp/m > >(bash ./evil.sh)', ['unreadable']],
  ['2983b19d F1e: a substitution in an unquoted heredoc body', '/usr/sbin/sendmail -t <<EOF\n$(bash ./evil.sh)\nEOF', ['unreadable']],
  ['2983b19d F1c: an assignment behind env', `/usr/sbin/sendmail a@example.invalid < /tmp/m; env BASH_ENV=./evil.sh bash ${REPO}/scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d F1c: an assignment behind sudo', `/usr/sbin/sendmail a@example.invalid < /tmp/m; sudo PATH=/tmp/x bash ${REPO}/scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d F1e: the own sender with a substitution in its body argument (pinned: unreadable)', `python3 ${REPO}/scripts/support-mail/send.py --to x@y.hu --subject T --body "$(cat /tmp/b.txt)"`, ['unreadable']],
  ['2983b19d R1: a backslash-newline inside $(', 'echo $\\\n(bash ./e.sh); /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d R1: a backslash-newline inside <(', 'cat <\\\n(bash ./e.sh); /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d R1: a backslash-newline inside $( in an unquoted heredoc body', '/usr/sbin/sendmail -t <<EOF\n$\\\n(bash ./e.sh)\nEOF', ['unreadable']],
  ['2983b19d R2: printf -v sets a variable', `set -a; printf -v BASH_ENV ./e.sh; /usr/sbin/sendmail a@example.invalid < /tmp/m; bash ${REPO}/scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d R2: set -k takes assignments after the command word', `set -k; /usr/sbin/sendmail a@example.invalid < /tmp/m; bash ${REPO}/scripts/agent-msg.sh a b c BASH_ENV=./e.sh`, ['unreadable']],
  ['2983b19d R2: set -o allexport', `set -o allexport; /usr/sbin/sendmail a@example.invalid < /tmp/m`, ['unreadable']],
  ['2983b19d R2: a substitution inside single quotes that [[ evaluates', `[[ 'x[$(bash ./e.sh)]' -eq 0 ]]; /usr/sbin/sendmail a@example.invalid < /tmp/m`, ['unreadable']],
  ['2983b19d R3: zsh =( process substitution', 'echo =(bash ./e.sh); /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d R3: zsh glob qualifier', `ls ./x(e:'bash ./e.sh':); /usr/sbin/sendmail a@example.invalid < /tmp/m`, ['unreadable']],
  ['2983b19d R5: an assignment inside braces', '{ PATH=/tmp/x; }; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d R5: an assignment after then', 'if true; then PATH=/tmp/x; fi; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['2983b19d R5: an assignment after if', 'if X=1; then /usr/sbin/sendmail a@example.invalid < /tmp/m; fi', ['unreadable']],
  ['2983b19d R5: a cd that is not the first command does not move the line', `true; cd ${REPO}; /usr/sbin/sendmail a@example.invalid < /tmp/m; bash scripts/agent-msg.sh a b c`, ['unreadable']],
  ['2983b19d (keep): set -euo pipefail', `set -euo pipefail; /usr/sbin/sendmail a@example.invalid < /tmp/m`, ['general']],
  ['2983b19d (keep): a quoted heredoc body is data', "/usr/sbin/sendmail -t <<'EOF'\nrun `make` and $(x)\nEOF", ['general']],
  ['2983b19d (keep): a leading literal cd, then a relative helper', `cd ${REPO} && /usr/sbin/sendmail a@example.invalid < /tmp/m; bash scripts/agent-msg.sh a b c`, ['general']],
  ['2983b19d (keep): a send.py argument with = is no assignment', `python3 ${REPO}/scripts/support-mail/send.py --to x@y.hu --subject a=b --body B`, ['general']],
  // card 9c19cb70 (2983b19d delta-BE M-1..M-5, R4)
  ['9c19cb70 M-1: printf with $1 as its first word', 'set -- -v; printf $1 PATH %s x; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-1: printf with a brace first word', 'printf {-v,PATH,%s} x; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-2: zsh set -o ALL_EXPORT', 'set -o ALL_EXPORT; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-2: zsh set +o noallexport', 'set +o noallexport; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-2: zsh set -A path', 'set -A path /tmp/x /usr/bin; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-3: a for loop variable', 'for PATH in /tmp/x; do :; done; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-3: a select loop variable', 'select PATH in /tmp/x; do break; done; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-4: [[ arithmetic on a split substitution', '[[ "a[$"\'(bash ./e.sh)]\' -lt 1 ]]; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-4: $[ ] arithmetic', 'set -- x; echo $[ $1 ]; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-4: (( )) arithmetic', 'set -- x; (( $1 )); /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-4: an array subscript in an unquoted heredoc body', '/usr/sbin/sendmail -t <<EOF\n${a[$1]}\nEOF', ['unreadable']],
  ['9c19cb70 M-5: zsh $~1', 'set -- x; ls $~1; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-5: zsh ${~1}', 'set -- x; ls ${~1}; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 M-5: glob qualifier after )', "ls (x)(e:'bash ./e.sh':); /usr/sbin/sendmail a@example.invalid < /tmp/m", ['unreadable']],
  ['9c19cb70 M-5: glob qualifier after an escaped character', "ls ./x.s\\h(e:'bash ./e.sh':); /usr/sbin/sendmail a@example.invalid < /tmp/m", ['unreadable']],
  ['9c19cb70: zsh ${NAME::=} assigns', ': ${PATH::=/tmp/x}; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 R4: bash 4.4 ${1@P}', 'set -- x; echo ${1@P}; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 R4: sed is off the closed list', 'sed -n p /tmp/m; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 R4: unset is off the closed list', 'unset X; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 R4: bash 5 test -v','test -v x; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 A2: zsh - modifier before the system sender', '- /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 A2: zsh - modifier before printf -v', '- printf -v PATH %s /tmp/x; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 A2: zsh $^~ glob form', 'ls $^~PWD; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['unreadable']],
  ['9c19cb70 A4: repeat inside an always block', '{ true; } always { repeat 3 /usr/sbin/send' + 'mail a@example.invalid < /tmp/m; }', ['unreadable']],
  ['9c19cb70 (keep): printf with a plain format', "printf '%s\\n' x; /usr/sbin/sendmail a@example.invalid < /tmp/m", ['general']],
  ['9c19cb70 (keep): set -x', 'set -x; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['general']],
  ['9c19cb70 (keep): a plain ${NAME}', 'echo ${HOME}; /usr/sbin/sendmail a@example.invalid < /tmp/m', ['general']],
  ['N1a: python -c ${X:-gog} head in exec code', `python3 -c 'import os; os.system("\${X:-gog} gmail send ${G2}")'`, ['gog', 'unreadable']],
  ['N1b: python -c g?g head in exec code', `python3 -c 'import os; os.system("g?g gmail send ${G2}")'`, ['gog', 'unreadable']],
  ['N1c: node execSync ${X:-gog} send in exec code', `node -e 'require("child_process").execSync("\${X:-gog} send ${G2}")'`, ['gog', 'unreadable']],
  // card 95f8cf68 (M2): an own sender beside code that starts processes under a new name is not anchorable
  ['M2: own sender + create_subprocess_exec(*argv)', "python3 scripts/support-mail/send.py --to x@y.hu --subject T --body B ; " + "python3 -c 'import asyncio, sys; asyncio.run(asyncio.create_subprocess_exec(*sys.argv[1:]))' x", ['unreadable']],
  ['M2: own sender + heredoc loop.subprocess_shell', "python3 scripts/support-mail/send.py --to x@y.hu --subject T --body B ; " + "python3 <<'EOF'\nimport asyncio, os\nl = asyncio.new_event_loop(); l.run_until_complete(l.subprocess_shell(asyncio.SubprocessProtocol, os.environ['C']))\nEOF", ['unreadable']],
  ['M2: own sender + node Deno?.Command', "python3 scripts/support-mail/send.py --to x@y.hu --subject T --body B ; " + "node -e 'new Deno?.Command(process.argv[1]).outputSync()' x", ['unreadable']],
  ['gog calendar list', 'gog calendar list', ['none']],
  ['gog gmail search $Q', 'gog gmail search $Q', ['none']],
  ['gog drive ls "$DIR"', 'gog drive ls "$DIR"', ['none']],
  ['ls', 'ls -l', ['none']],
]

let routeCache: string[] | null = null
function routes(): string[] {
  if (routeCache) return routeCache
  const r = spawnSync('python3', ['-I', ROUTE_DRIVER, HOOKS], {
    input: JSON.stringify(ROUTES.map((x) => x[1])),
    encoding: 'utf-8',
    env: { PATH: '/usr/bin:/bin', LC_ALL: 'en_US.UTF-8', PYTHONDONTWRITEBYTECODE: '1' },
    timeout: 60_000,
  })
  expect(r.status, r.stderr).toBe(0)
  routeCache = JSON.parse(r.stdout) as string[]
  return routeCache
}

describe('send_route: the routing verdict of the copy gate, family by family', () => {
  it.each(ROUTES.map((x, i) => [x[0], i] as [string, number]))('%s', (_name, i) => {
    expect(ROUTES[i][2], `command: ${ROUTES[i][1]}`).toContain(routes()[i])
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
