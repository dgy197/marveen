// Card 8ab3829f, phase A fix round (B1-B3): the agent_messages forge check must not be read around.
// B1: SQL comments and odd column-name quoting shift what the gate reads against what SQLite runs.
// B2: the `from_agent = '<self>'` pin of a content/to_agent UPDATE must be a whole top-level AND conjunct.
// B3: a table name split by backslash-newline in a quoted heredoc, or by literal concatenation, must reach the variant check.
// Same harness as agent-messages-forge.test.ts (not edited): the db-write-gate decision on a temp install root.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/hooks/db-write-gate.mjs'

// Spelled in two pieces so this file's own text is not a database reference.
const DB = 'store/claude' + 'claw.db'
const C = '(from_agent,to_agent,content,status,created_at)'
let root: string

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'chanforge-bypass-'))
  mkdirSync(join(root, 'agents', 'dani'), { recursive: true })
  mkdirSync(join(root, 'agents', 'samu'), { recursive: true })
  writeFileSync(join(root, '.env'), 'MAIN_AGENT_ID=marveen\nVOICE_CHANNEL_ID=zsofi\n')
})
afterAll(() => { rmSync(root, { recursive: true, force: true }) })

const bash = (command: string) => gateDecision('Bash', { command }, { cwd: root, root })
const sql = (s: string) => bash(`sqlite3 ${DB} "${s}"`)
const DENY_DB = { deny: true, reason: 'db' }
const ALLOW = { deny: false }

describe('B1: SQL comments and column-name quoting in an INSERT', () => {
  it.each([
    ['a block comment before the flag column', `INSERT INTO agent_messages (from_agent,to_agent,content,/**/urgent) VALUES ('dani','samu','x',1)`],
    ['a block comment hiding a column and its value', `INSERT INTO agent_messages (from_agent,/*to_agent,*/content) VALUES ('dani',/*'samu',*/'x')`],
    ['a block comment hiding the sender column', `INSERT INTO agent_messages (/*from_agent,*/to_agent,content,from_agent) VALUES ('samu','x','system')`],
    ['a line comment in the statement', `INSERT INTO agent_messages ${C} -- note\n VALUES ('dani','samu','x','pending',1)`],
    ['a comment between the keywords', `INSERT /* a */ INTO agent_messages ${C} VALUES ('dani','samu','x','pending',1)`],
    ['a comment after the values', `INSERT INTO agent_messages ${C} VALUES ('dani','samu','x','pending',1) /* tail */`],
    ["a string as a column name ('urgent')", `INSERT INTO agent_messages (from_agent,to_agent,content,'urgent') VALUES ('dani','samu','x',1)`],
    ['a bracket-quoted flag column', `INSERT INTO agent_messages (from_agent,to_agent,content,[urgent]) VALUES ('dani','samu','x',1)`],
    ['a backtick-quoted flag column', `INSERT INTO agent_messages (from_agent,to_agent,content,\`stop_authorized\`) VALUES ('dani','samu','x',1)`],
    ['a column name that is not a plain identifier', `INSERT INTO agent_messages (from_agent,to_agent,content,ur gent) VALUES ('dani','samu','x',1)`],
    ['a duplicated sender column', `INSERT INTO agent_messages (from_agent,to_agent,content,from_agent) VALUES ('dani','samu','x','system')`],
    ['a bracket identifier carrying a quote', `INSERT INTO agent_messages (from_agent,to_agent,content,[a'b]) VALUES ('dani','samu','x','y')`],
  ])('%s', (_name, s) => {
    expect(sql(s)).toEqual(DENY_DB)
  })
})

describe('B2: the content UPDATE pin must be a whole AND conjunct', () => {
  it.each([
    ['the pin only inside a block comment', `UPDATE agent_messages SET content='z' WHERE id=42 /* from_agent='dani' */`],
    ['the pin only inside a line comment', `UPDATE agent_messages SET content='z' WHERE id=42 -- from_agent='dani'\n`],
    ["a pin compared again (= is left-associative)", `UPDATE agent_messages SET content='z' WHERE id=42 AND from_agent='dani'=0`],
    ['a pin with a trailing operator', `UPDATE agent_messages SET content='z' WHERE from_agent='dani' IS NULL`],
    ['a pin inside parentheses with an OR-free tail', `UPDATE agent_messages SET content='z' WHERE id=42 AND (from_agent='dani' AND id>0) AND id<>0`],
    ['no pin at all', `UPDATE agent_messages SET content='z' WHERE id=42`],
    ['two pins', `UPDATE agent_messages SET content='z' WHERE from_agent='dani' AND from_agent='dani'`],
    ['a pin to a reserved sender', `UPDATE agent_messages SET content='z' WHERE id=42 AND from_agent='system'`],
    ['a top-level OR', `UPDATE agent_messages SET content='z' WHERE from_agent='dani' OR id=42`],
    ['a BETWEEN that swallows the pin', `UPDATE agent_messages SET to_agent='samu' WHERE id BETWEEN 0 AND from_agent='dani'`],
    ['a bracket identifier holding the pin', `UPDATE agent_messages SET content='z' WHERE id=42 AND [x AND from_agent='dani']=1`],
  ])('%s', (_name, s) => {
    expect(sql(s)).toEqual(DENY_DB)
  })
})

describe('B3/E1: a table name split where the decoded text does not show it', () => {
  it('a backslash-newline inside a quoted heredoc (python joins agent_\\<LF>messages)', () => {
    const cmd = `python3 - <<'EOF'\nimport sqlite3\nsqlite3.connect('${DB}').execute("INSERT INTO agent_\\\nmessages ${C} VALUES ('system','samu','x','pending',1)")\nEOF`
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it('implicit literal concatenation of the table name', () => {
    const cmd = `python3 -c "import sqlite3; sqlite3.connect('${DB}').execute('INSERT INTO agent_mes' 'sages ${C} VALUES (\\'system\\',\\'samu\\',\\'x\\',\\'pending\\',1)')"`
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it('explicit + concatenation of the table name', () => {
    const cmd = `python3 -c "import sqlite3; sqlite3.connect('${DB}').execute('INSERT INTO agent_mes' + 'sages ${C} VALUES (\\'system\\',\\'samu\\',\\'x\\',\\'pending\\',1)')"`
    expect(bash(cmd)).toEqual(DENY_DB)
  })
})

describe('B5: SQL text after a double-quoted identifier is read, not cut off', () => {
  it('a quoted heredoc: the pin, then AND "id">0 OR 1', () => {
    const cmd = `python3 - <<'EOF'\nimport sqlite3\nsqlite3.connect('${DB}').execute('''UPDATE agent_messages SET content='p' WHERE from_agent='dani' AND "id">0 OR 1''')\nEOF`
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it('sqlite3 with an escaped double quote inside the shell string', () => {
    expect(bash(`sqlite3 ${DB} "UPDATE agent_messages SET content='p' WHERE from_agent='dani' AND \\"id\\">0 OR 1"`)).toEqual(DENY_DB)
  })
  it('a double-quoted flag column in an INSERT', () => {
    const cmd = `python3 - <<'EOF'\nimport sqlite3\nsqlite3.connect('${DB}').execute('''INSERT INTO agent_messages (from_agent,to_agent,content,status,created_at,"urgent") VALUES ('dani','samu','x','pending',1,1)''')\nEOF`
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it('python -c with an escaped-quote literal is not an allowed shape', () => {
    // ours stricter (f652e1b0): this was an allow control; the shell-escaped quote is not a plain `"` literal in the decoded text
    const cmd = `python3 -c "import sqlite3; sqlite3.connect('${DB}').execute(\\"UPDATE agent_messages SET status='done' WHERE id=?\\", (4,))"`
    expect(bash(cmd)).toEqual(DENY_DB)
  })
})

describe('the ordinary writes (negative control)', () => {
  it.each([
    ['a status UPDATE', `UPDATE agent_messages SET status='done', result='ok' WHERE id=3 AND status='pending'`],
    ['a comment in a write to ANOTHER table', `INSERT INTO daily_logs (agent_id, content) VALUES ('dani','x') /* note */ -- tail`],
  ])('%s stays open', (_name, s) => {
    expect(sql(s)).toEqual(ALLOW)
  })
  // ours stricter (f652e1b0): agent_messages direct SQL writes are default-deny, only a status/result/delivered_at UPDATE is open
  it.each([
    ['an own message INSERT', `INSERT INTO agent_messages ${C} VALUES ('dani','samu','hello','pending',1)`],
    ['an own pending content UPDATE with the exact pin', `UPDATE agent_messages SET content='new' WHERE id=5 AND status='pending' AND from_agent='dani'`],
    ['the pin written the other way round, lower-case and', `UPDATE agent_messages SET content='new' WHERE 'dani'=from_agent and id=5`],
  ])('%s is denied now', (_name, s) => {
    expect(sql(s)).toEqual(DENY_DB)
  })
})
