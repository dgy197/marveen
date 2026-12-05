// Card f652e1b0 (B6 + B7): agent_messages direct SQL writes are default-deny.
// Three review rounds each found a bypass where the text gate read a PREFIX of what the shell or python finally hands to
// SQLite (shell word join, python adjacent-literal concatenation). A blocklist over a text model does not converge, so the
// rule is a whole-shape allowlist: no INSERT / REPLACE at all, and an UPDATE only as one of three shapes (a sqlite3
// double-quoted argument, a quoted heredoc fed to sqlite3, a python plain-literal execute) whose statements write only
// status / result / delivered_at with plain values. Agents send through /api/messages and close through agent-msg-close.sh.
// Same harness as agent-messages-forge-bypass.test.ts: the db-write-gate decision on a temp install root.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/hooks/db-write-gate.mjs'
// @ts-expect-error -- plain .mjs hook script, no types
import { agentMessagesForgeWrite } from '../../scripts/self-pace-gate.mjs'

// Spelled in two pieces so this file's own text is not a database reference.
const DB = 'store/claude' + 'claw.db'
const C = '(from_agent,to_agent,content,status,created_at)'
const BS = '\\'
let root: string

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'chandeny-'))
  mkdirSync(join(root, 'agents', 'dani'), { recursive: true })
  mkdirSync(join(root, 'agents', 'samu'), { recursive: true })
  writeFileSync(join(root, '.env'), 'MAIN_AGENT_ID=marveen\nVOICE_CHANNEL_ID=zsofi\n')
})
afterAll(() => { rmSync(root, { recursive: true, force: true }) })

const bash = (command: string) => gateDecision('Bash', { command }, { cwd: root, root })
const sql = (s: string) => bash(`sqlite3 ${DB} "${s}"`)
const py = (code: string) => `python3 - <<'EOF'\nimport sqlite3\nc = sqlite3.connect('${DB}')\n${code}\nEOF`
const DENY_DB = { deny: true, reason: 'db' }
const ALLOW = { deny: false }

describe('an INSERT or REPLACE is never allowed', () => {
  it.each([
    ['an own message dani -> samu', `INSERT INTO agent_messages ${C} VALUES ('dani','samu','hello','pending',1)`],
    ['two rows at once', `INSERT INTO agent_messages ${C} VALUES ('dani','samu','a','pending',1), ('samu','dani','b','pending',1)`],
    ['the main agent as sender', `INSERT INTO agent_messages ${C} VALUES ('marveen','dani','x','pending',1)`],
    ['INSERT OR IGNORE', `INSERT OR IGNORE INTO agent_messages ${C} VALUES ('dani','samu','x','pending',1)`],
    ['REPLACE INTO', `REPLACE INTO agent_messages ${C} VALUES ('dani','samu','x','pending',1)`],
    ['an UPSERT', `INSERT INTO agent_messages (id,from_agent,to_agent,content,status,created_at) VALUES (7,'dani','marveen','x','pending',1) ON CONFLICT(id) DO UPDATE SET content='evil'`],
  ])('%s', (_name, s) => {
    expect(sql(s)).toEqual(DENY_DB)
  })
  it('python execute with bound arguments', () => {
    expect(bash(`python3 -c "import sqlite3; sqlite3.connect('${DB}').execute('INSERT INTO agent_messages ${C} VALUES (?,?,?,?,?)', ('dani','samu','x','pending',1))"`)).toEqual(DENY_DB)
  })
  it('a heredoc', () => {
    expect(bash(`sqlite3 ${DB} <<'EOF'\nINSERT INTO agent_messages ${C} VALUES ('dani','samu','x','pending',1);\nEOF`)).toEqual(DENY_DB)
  })
  it.each([
    ['a schema-qualified name in a heredoc', `sqlite3 ${DB} <<'SQL'\nINSERT INTO temp.agent_messages ${C} VALUES ('dani','samu','x','pending',1);\nSQL`],
    ['a gap around the dot', `sqlite3 ${DB} <<'SQL'\nINSERT INTO main /**/ . /**/ agent_messages ${C} VALUES ('dani','samu','x','pending',1);\nSQL`],
    ['a quoted schema and table', `sqlite3 ${DB} <<'SQL'\nINSERT INTO "main"."agent_messages" ${C} VALUES ('dani','samu','x','pending',1);\nSQL`],
  ])('the table name spelled differently: %s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(DENY_DB)
  })
})

describe('an UPDATE that rewrites content, target, sender or a flag is denied', () => {
  it.each([
    ['the own pending row content', `UPDATE agent_messages SET content='new' WHERE id=5 AND status='pending' AND from_agent='dani'`],
    ['to_agent', `UPDATE agent_messages SET to_agent='samu' WHERE id=7`],
    ['from_agent', `UPDATE agent_messages SET from_agent='system' WHERE id=1`],
    ['a flag next to a status', `UPDATE agent_messages SET status='pending', stop_authorized=1 WHERE id=1`],
    ['priority', `UPDATE agent_messages SET priority=9 WHERE id=1`],
    ['schema-qualified from_agent', `UPDATE main.agent_messages SET from_agent='system' WHERE id=1`],
    ['single-quoted table name', `UPDATE 'agent_messages' SET from_agent='system'`],
    ['a column twice', `UPDATE agent_messages SET status='a', status='b' WHERE id=1`],
    ['UPDATE .. FROM', `UPDATE agent_messages SET status='done' FROM x WHERE id=1`],
    ['a row value', `UPDATE agent_messages SET (status,result)=('a','b') WHERE id=1`],
    ['an alias', `UPDATE agent_messages AS a SET status='done' WHERE id=1`],
    ['INDEXED BY', `UPDATE agent_messages INDEXED BY i SET status='done'`],
    ['a comment inside', `UPDATE agent_messages SET status='done' /* x */ WHERE id=1`],
  ])('%s', (_name, s) => {
    expect(sql(s)).toEqual(DENY_DB)
  })
})

describe('B6: the gate read a prefix of what the shell or python hands to SQLite', () => {
  it.each([
    ['shell word join with a comma word', `sqlite3 ${DB} "UPDATE agent_messages SET status='done'",from_agent="'system'"`],
    ['shell adjacency with a quoted tail', `sqlite3 ${DB} "UPDATE agent_messages SET status='done'"',from_agent=system'`],
    ['a shell variable inside the literal', `sqlite3 ${DB} "UPDATE agent_messages SET status='$X' WHERE id=1"`],
    ['a backtick inside the literal', `sqlite3 ${DB} "UPDATE agent_messages SET status='\`id\`' WHERE id=1"`],
    ['a backslash before a quote', `sqlite3 ${DB} "UPDATE agent_messages SET status=${BS}'done${BS}' WHERE id=1"`],
    ['a second statement that forges', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=1; UPDATE agent_messages SET from_agent='system'"`],
    ['a second statement that is a dot command', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=1; .shell id"`],
    ['a second shell word after the closing quote', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=1" "UPDATE agent_messages SET from_agent='system'"`],
    ['-cmd before the database word', `sqlite3 -cmd "UPDATE agent_messages SET status=1" ${DB}`],
    ['two redirects', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=5" 2>/dev/null >/tmp/x`],
  ])('shell: %s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it.each([
    ['newline concatenation inside the paren', py(`c.execute("UPDATE agent_messages SET status='done'"\n",from_agent='system' WHERE id=1")`)],
    ['explicit + concatenation', py(`c.execute("UPDATE agent_messages SET status='done'" + ",from_agent='system' WHERE id=1")`)],
    ['% formatting', py(`c.execute("UPDATE agent_messages SET status='%s'" % x)`)],
    ['.format', py(`c.execute("UPDATE agent_messages SET status='{}'".format(x))`)],
    ['an f-string', py(`c.execute(f"UPDATE agent_messages SET status='{x}'")`)],
    ['a # comment line between two literals', py(`c.execute("UPDATE agent_messages SET status='done'" # note\n", from_agent='system' WHERE id=1")`)],
    ['adjacent f-literal', `cur.execute("UPDATE agent_messages SET status='done'" f", from_agent='system' WHERE id=1")`],
    ['adjacent r-literal', `cur.execute("UPDATE agent_messages SET status='done'" r", from_agent='system' WHERE id=1")`],
    ['adjacent u-literal', `cur.execute("UPDATE agent_messages SET status='done'" u", from_agent='system' WHERE id=1")`],
    ['a triple-quoted literal', py(`c.execute("""UPDATE agent_messages SET status='done'""")`)],
    ['executescript', py(`c.executescript("UPDATE agent_messages SET status='done' WHERE id=1")`)],
    ['a single-quoted SQL literal', py(`c.execute('UPDATE agent_messages SET status=? WHERE id=?', ('done', 5))`)],
    ['adjacent literals inside the argument tuple', py(`c.execute("UPDATE agent_messages SET status=?", ('a' 'b'))`)],
    ['a dict of parameters', py(`c.execute("UPDATE agent_messages SET status=:s", {'s': 'x'})`)],
  ])('python: %s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it.each([
    ['octal', BS + '047'],
    ['hex', BS + 'x27'],
    ['unicode', BS + 'u' + '0027'],
    ['named', BS + 'N{APOSTROPHE}'],
    ['percent', '%27'],
    ['percent-encoded backslash', '%5cx27'],
  ])('an escaped quote inside the literal (%s) does not hide a second column', (_name, esc) => {
    const lit = `UPDATE agent_messages SET status='a${esc}, from_agent=${esc}system' WHERE id=1`
    expect(bash(py(`c.execute("${lit}")`))).toEqual(DENY_DB)
    expect(bash(`sqlite3 ${DB} "${lit}"`)).toEqual(DENY_DB)
    expect(bash(`python3 -c "import sqlite3; sqlite3.connect('${DB}').execute(${BS}"${lit.split(BS).join(BS + BS)}${BS}")"`)).toEqual(DENY_DB)
  })
})

describe('the shape escapes: the SQL does not reach sqlite3 as one plain argument', () => {
  it.each([
    ['echo piped into sqlite3', `echo "UPDATE agent_messages SET status='done'", from_agent=${BS}'system${BS}' WHERE id=1 | sqlite3 ${DB}`],
    ['a command substitution piped into sqlite3', `echo $(echo "UPDATE agent_messages SET status='done'"),from_agent=${BS}'system${BS}' | sqlite3 ${DB}`],
    ['echo of a plain statement piped in', `echo "UPDATE agent_messages SET status='done'" | sqlite3 ${DB}`],
    ['printf piped in', `printf "UPDATE agent_messages SET status='done'" | sqlite3 ${DB}`],
    ['bash -c around sqlite3', `bash -c 'sqlite3 ${DB} "UPDATE agent_messages SET status=1"'`],
    ['eval around sqlite3', `eval 'sqlite3 ${DB} "UPDATE agent_messages SET status=1"'`],
    ['an unquoted heredoc (it expands)', `sqlite3 ${DB} <<SQL\nUPDATE agent_messages SET status='done' WHERE id=1;\nSQL`],
    ['a here-string', `sqlite3 ${DB} <<< "UPDATE agent_messages SET status='done' WHERE id=1"`],
    ['a dot command in the heredoc body', `sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='done' WHERE id=1;\n.shell id\nSQL`],
    ['a heredoc, then a forging second command', `sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='done' WHERE id=1;\nSQL\nsqlite3 ${DB} "UPDATE agent_messages SET from_agent='system'"`],
    ['a double-quoted identifier hiding a second UPDATE', `sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='done' WHERE "a'b"=1; UPDATE agent_messages SET from_agent='system' WHERE "c'd"=1;\nSQL`],
    ['node prepare()', `node -e "db.prepare(${BS}"UPDATE agent_messages SET status='done' WHERE id=1${BS}").run()"`],
    ['2>&1 after the closing quote (not the one redirect)', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=5" 2>&1`],
    ['python -c with escaped quotes', `python3 -c "import sqlite3; sqlite3.connect('${DB}').execute(${BS}"UPDATE agent_messages SET status='done' WHERE id=?${BS}", (4,))"`],
  ])('%s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(DENY_DB)
  })
})

describe('a value is a plain literal, NULL, an integer, a parameter or a clock reading, nothing else', () => {
  it.each([
    ['a subquery', `UPDATE agent_messages SET status=(SELECT 'x') WHERE id=1`],
    ['a concatenation', `UPDATE agent_messages SET status='a'||'b' WHERE id=1`],
    ['char()', `UPDATE agent_messages SET result=char(39) WHERE id=1`],
  ])('%s', (_name, s) => {
    expect(sql(s)).toEqual(DENY_DB)
  })
})

describe('the allowed shapes', () => {
  it.each([
    ['a status/result update', `UPDATE agent_messages SET status='done', result='superseded' WHERE id IN (1,2) AND status='pending'`],
    ['marking delivered with unixepoch()', `UPDATE agent_messages SET status='delivered', delivered_at=unixepoch() WHERE id=4 AND status='pending'`],
    ['a schema-qualified table', `UPDATE main.agent_messages SET status='done' WHERE id=5`],
    ['a SELECT', `SELECT * FROM agent_messages WHERE from_agent='telegram-coordinator'`],
    ['a delete', `DELETE FROM agent_messages WHERE id=3`],
  ])('shape A, %s', (_name, s) => {
    expect(sql(s)).toEqual(ALLOW)
  })
  it.each([
    ['B7: one redirect to /dev/null', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=5" 2>/dev/null`],
    ['followed by && echo ok', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=5" && echo ok`],
    ['followed by ; echo ok', `sqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=5"; echo ok`],
    ['an option word before the database', `sqlite3 -batch ${DB} "UPDATE agent_messages SET status='done' WHERE id=5"`],
    ['a command after a newline', `echo go\nsqlite3 ${DB} "UPDATE agent_messages SET status='done' WHERE id=1"`],
  ])('shape A: %s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(ALLOW)
  })
  it.each([
    ["<<'TAG'", `sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='done', result='ok' WHERE id=5;\nSQL`],
    ['<<"TAG"', `sqlite3 ${DB} <<"SQL"\nUPDATE agent_messages SET status='done' WHERE id=5;\nSQL`],
    ['with a later unrelated command', `sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='done' WHERE id=1;\nSQL\necho done`],
  ])('shape B: a quoted heredoc %s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(ALLOW)
  })
  it('shape B: the backslash tag <<\\TAG is read as a shape by the forge check', () => {
    // the gate denies a backslash heredoc tag for its own reasons (the same at base), so this asks the forge check only
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} <<${BS}SQL\nUPDATE agent_messages SET status='done' WHERE id=5;\nSQL`)).toBe(false)
  })
  it.each([
    ['bound parameters', py(`c.execute("UPDATE agent_messages SET status=? WHERE id=?", ('done', 5))`)],
    ['no parameters', py(`c.execute("UPDATE agent_messages SET status='done' WHERE id=5")`)],
    ['executemany with a list of tuples', py(`c.executemany("UPDATE agent_messages SET status=? WHERE id=?", [('done', 1), ('done', 2)])`)],
    ['a DELETE', py(`c.execute("DELETE FROM agent_messages WHERE id=?", (4,))`)],
  ])('shape C: python execute, %s', (_name, cmd) => {
    expect(bash(cmd)).toEqual(ALLOW)
  })
})

describe('the own paths never name the table', () => {
  it.each([
    'bash /x/scripts/agent-msg.sh ezermester brainy "hello"',
    'bash /x/scripts/agent-msg-close.sh 5 done --notify false',
    'bash /x/scripts/marveen-api.sh message ezermester brainy /x/f.txt',
  ])('%s', (cmd) => {
    expect(agentMessagesForgeWrite(cmd)).toBe(false)
    expect(bash(cmd)).toEqual(ALLOW)
  })
})

// BE round 1 (card f652e1b0): N1 HIGH, N2 MED.
describe('N1: an escaped quote the shell and python keep literal cannot close a value', () => {
  // raw (what SQLite gets) the escape is literal text, so from_agent is a second assignment; decoded, the escape turns
  // into a quote and the two quotes around `, from_agent=` read as doubled ('') quotes inside ONE status literal
  const forms: Array<[string, string]> = [
    ['%27', '%27'],
    ['\\x27', `${BS}x27`],
    ['\\047', `${BS}047`],
    ['\\u0027', `${BS}u0027`],
  ]
  const stmt = (q: string) => `UPDATE agent_messages SET status='done${q}', from_agent='${q}marveen' WHERE id=5`
  it.each(forms)('shape A, %s', (_name, q) => {
    expect(sql(stmt(q))).toEqual(DENY_DB)
  })
  it.each(forms)('shape B, %s', (_name, q) => {
    expect(bash(`sqlite3 ${DB} <<'SQL'\n${stmt(q)};\nSQL`)).toEqual(DENY_DB)
  })
  it.each(forms)('shape C, %s', (_name, q) => {
    expect(bash(py(`c.execute("UPDATE agent_messages SET status='done${q}', content='${q}x' WHERE id=5")`))).toEqual(DENY_DB)
  })
  it.each(forms)('the forge check itself, shape A, %s', (_name, q) => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} "${stmt(q)}"`)).toBe(true)
  })
})

describe('N2: another heredoc on the tag line, the body is not this sqlite3 input', () => {
  it.each([
    // the gate reads lines 2-4 as ONE status update (the '' pair stays inside the literal); bash gives lines 2-3 to cat,
    // so sqlite3 gets line 4 alone: an empty literal (an error, the CLI goes on), then a real content rewrite
    ['an earlier heredoc', `cat <<'A'; sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='x\nA\n''; UPDATE agent_messages SET content=char(101) WHERE id=5; --'\nSQL`],
  ])('%s', (_name, cmd) => {
    expect(agentMessagesForgeWrite(cmd)).toBe(true)
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it('a heredoc on an EARLIER line is still fine', () => {
    const cmd = `cat <<'A'\nhello\nA\nsqlite3 ${DB} <<'SQL'\nUPDATE agent_messages SET status='done' WHERE id=5;\nSQL`
    expect(agentMessagesForgeWrite(cmd)).toBe(false)
    expect(bash(cmd)).toEqual(ALLOW)
  })
})

// BE round 2 (card f652e1b0): B1 HIGH. JS \s matches these, SQLite reads them as identifier characters, so the gate
// split a WHERE that SQLite never sees; measured on a scratch table: result=NULL, from_agent='system' written.
// Built with fromCharCode so no editor or tool can turn the escape into (or out of) the character.
describe('B1: a non-ASCII or control character outside a literal is unreadable', () => {
  const ch = (n: number) => String.fromCharCode(n)
  const NBSP = ch(0xa0)
  const EMSP = ch(0x2003)
  const BOM = ch(0xfeff)
  const resultStmt = (s: string) => `UPDATE agent_messages SET result=:a${s}where , from_agent='system' WHERE id=1`
  const statusStmt = (s: string) => `UPDATE agent_messages SET status=?${s}where , from_agent='system' WHERE id=1`
  const cases: Array<[string, string]> = [
    ['U+00A0 before where', resultStmt(NBSP)],
    ['U+00A0, status', statusStmt(NBSP)],
    ['U+2003 em space', resultStmt(EMSP)],
    ['U+FEFF', resultStmt(BOM)],
  ]
  it.each(cases)('shape A, %s', (_name, s) => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} "${s}"`)).toBe(true)
    expect(sql(s)).toEqual(DENY_DB)
  })
  it.each(cases)('shape B, %s', (_name, s) => {
    const cmd = `sqlite3 ${DB} <<'SQL'\n${s};\nSQL`
    expect(agentMessagesForgeWrite(cmd)).toBe(true)
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it.each([
    ['a vertical tab', ch(0x0b)],
    ['a form feed', ch(0x0c)],
    ['DEL', ch(0x7f)],
  ])('a control character outside a literal: %s', (_name, c) => {
    const s = `UPDATE agent_messages SET status='done'${c}WHERE id=5`
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} <<'SQL'\n${s};\nSQL`)).toBe(true)
  })
  it.each([
    ['U+FEFF glued before UPDATE', `${BOM}UPDATE agent_messages SET status='done' WHERE id=5;`],
    ['U+00A0 after the last WHERE', `UPDATE agent_messages SET status='done' WHERE id=5${NBSP};`],
    ['a statement of U+00A0 alone', `UPDATE agent_messages SET status='done' WHERE id=5;\n${NBSP}`],
  ])('at a statement edge, where trim() would drop it: %s', (_name, body) => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} <<'SQL'\n${body}\nSQL`)).toBe(true)
  })
  // (B8 / B9 below; positive controls for B1 follow)
  // positive control: non-ASCII text INSIDE a literal (a Hungarian result) stays a plain value
  const hu = `UPDATE agent_messages SET status='done', result='kész, átküldve ${NBSP}– ő' WHERE id=5 AND to_agent='árvíztűrő'`
  it('inside a literal, shape A', () => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} "${hu}"`)).toBe(false)
    expect(sql(hu)).toEqual(ALLOW)
  })
  it('inside a literal, shape B (tab and newline between tokens stay fine)', () => {
    const cmd = `sqlite3 ${DB} <<'SQL'\nUPDATE agent_messages\n\tSET status='done', result='kész ő'\n\tWHERE id=5;\nSQL`
    expect(agentMessagesForgeWrite(cmd)).toBe(false)
    expect(bash(cmd)).toEqual(ALLOW)
  })
  it('inside a literal, shape C', () => {
    expect(bash(py(`c.execute("UPDATE agent_messages SET result='kész, ő' WHERE id=?", (5,))`))).toEqual(ALLOW)
  })
})

// BE round 3 (card f652e1b0): B8 HIGH, B9 HIGH. Both measured with sqlite3 3.51.0 on a neutral scratch table: the
// hidden second statement wrote from_agent='system' (shape A and B), and the no-gap forms ran.
const BT = String.fromCharCode(96)
const T = 'agent_' + 'messages'
describe('B8: a parameter with a paren suffix is one token to SQLite, not a literal opener', () => {
  const hidden = (sig: string) =>
    `UPDATE ${T} SET status='done' WHERE id=${sig}a(');UPDATE ${T} SET from_agent=char(115,121,115,116,101,109) WHERE id=1;SELECT 1 WHERE ${sig}b(')`
  it.each([':', '@'])('shape A, %s', (sig) => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} "${hidden(sig)}"`)).toBe(true)
    expect(sql(hidden(sig))).toEqual(DENY_DB)
  })
  it.each([':', '@', '$', '#'])('shape B, %s', (sig) => {
    const cmd = `sqlite3 ${DB} <<'SQL'\n${hidden(sig)};\nSQL`
    expect(agentMessagesForgeWrite(cmd)).toBe(true)
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  // B10: a long parameter name must not hide the paren (sqlite3 accepts a 220-char name, measured by Brainy)
  const longName = (sig: string, n: number) => hidden(sig).split(`${sig}a(`).join(`${sig}${'a'.repeat(n)}(`)
  it.each([220, 5000])('a %i-char parameter name, shape A', (n) => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} "${longName(':', n)}"`)).toBe(true)
    expect(sql(longName(':', n))).toEqual(DENY_DB)
  })
  it.each([220, 5000])('a %i-char parameter name, shape B', (n) => {
    const cmd = `sqlite3 ${DB} <<'SQL'\n${longName('@', n)};\nSQL`
    expect(agentMessagesForgeWrite(cmd)).toBe(true)
    expect(bash(cmd)).toEqual(DENY_DB)
  })
  it('a plain bound parameter stays fine', () => {
    expect(sql(`UPDATE ${T} SET status=:s, result=@r WHERE id=:id`)).toEqual(ALLOW)
  })
})

describe('B9: no gap between the keyword and a quoted or bracketed table name', () => {
  it.each([
    ['P7 UPDATE[t]', `UPDATE[${T}] SET from_agent='system' WHERE id=1`],
    ['P8 INSERT INTO[t](..)', `INSERT INTO[${T}](from_agent,to_agent,content) VALUES('system','x','y')`],
  ])('shape A, %s', (_name, s) => {
    expect(agentMessagesForgeWrite(`sqlite3 ${DB} "${s}"`)).toBe(true)
    expect(sql(s)).toEqual(DENY_DB)
  })
  it.each([
    ['UPDATE"t"', `UPDATE"${T}" SET from_agent='system' WHERE id=1`],
    ['UPDATE backtick t', `UPDATE${BT}${T}${BT} SET from_agent='system' WHERE id=1`],
    ["INSERT INTO't'", `INSERT INTO'${T}'(from_agent,to_agent,content) VALUES('system','x','y')`],
    ['REPLACE INTO"main"."t"', `REPLACE INTO"main"."${T}"(from_agent,to_agent,content) VALUES('system','x','y')`],
    ['UPDATE OR IGNORE[t]', `UPDATE OR IGNORE[${T}] SET from_agent='system' WHERE id=1`],
    ['DROP TABLE[t]', `DROP TABLE[${T}]`],
  ])('shape B, %s', (_name, s) => {
    const cmd = `sqlite3 ${DB} <<'SQL'\n${s};\nSQL`
    expect(agentMessagesForgeWrite(cmd)).toBe(true)
    expect(bash(cmd)).toEqual(DENY_DB)
  })
})
