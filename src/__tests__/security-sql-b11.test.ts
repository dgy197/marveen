// Card ff5c4e91, B11: the SECURITY_TABLES / SCHEMA_TABLES SQL rule of scripts/self-pace-gate.mjs reads every identifier
// form SQLite reads (quoted, backticked, bracketed, odd bare schema prefixes; quoted table names), and a trigger / index
// ON clause is found whatever lies between the head and the ON (no fixed window). Text only, apart from the in-memory
// better-sqlite3 proof that the shapes are real SQLite.
import { describe, it, expect } from 'vitest'
import Database from 'better-sqlite3'
// @ts-expect-error -- plain .mjs hook script, no types
import { securitySqlWrite, scheduleSurfaceRefs, SECURITY_SQL_WRITE_RX } from '../../scripts/self-pace-gate.mjs'

const BT = '`'
const SEC = ['inbound_sig_log', 'approvals']
const MASTER = 'sqlite_master'
// Schema prefixes SQLite reads as one name each.
const SCHEMAS = ['"a b"', `${BT}a b${BT}`, '[a b]', "'a b'", 'a$b', 'ä', '"a""b"', '"x"', 'main']
const TABLE_FORMS = (t: string): string[] => [t, `"${t}"`, `'${t}'`, `${BT}${t}${BT}`, `[${t}]`]

const refsSql = (text: string): boolean => scheduleSurfaceRefs(text, { surface: 'security' }).sql
const denied = (text: string): boolean => securitySqlWrite(text) === true && refsSql(text) === true

describe('B11: schema prefix and table name forms, every write head', () => {
  const heads: Array<[string, (target: string) => string]> = [
    ['UPDATE', (t) => `UPDATE ${t} SET v=1`],
    ['DELETE', (t) => `DELETE FROM ${t}`],
    ['INSERT', (t) => `INSERT INTO ${t} (v) VALUES (1)`],
    ['REPLACE', (t) => `REPLACE INTO ${t} (v) VALUES (1)`],
    ['DROP', (t) => `DROP TABLE ${t}`],
    ['ALTER', (t) => `ALTER TABLE ${t} ADD COLUMN w`],
  ]
  for (const table of [...SEC, MASTER]) {
    for (const schema of SCHEMAS) {
      for (const [verb, mk] of heads) {
        it(`${verb} ${schema}.${table} is denied`, () => {
          expect(denied(mk(`${schema}.${table}`))).toBe(true)
        })
      }
    }
    for (const form of TABLE_FORMS(table)) {
      for (const [verb, mk] of heads) {
        it(`${verb} ${form} is denied`, () => {
          expect(denied(mk(form))).toBe(true)
        })
      }
    }
  }
  for (const table of SEC) {
    it(`quoted schema and quoted table together (${table})`, () => {
      expect(denied(`DELETE FROM "a b"."${table}"`)).toBe(true)
      expect(denied(`UPDATE [a b].[${table}] SET v=1`)).toBe(true)
      expect(denied(`UPDATE ${BT}a b${BT}.${BT}${table}${BT} SET v=1`)).toBe(true)
    })
    it(`a comment or blanks between the schema and the dot (${table})`, () => {
      expect(denied(`DELETE FROM "a b" /* c */ . ${table}`)).toBe(true)
      expect(denied(`DELETE FROM a$b\n.\n${table}`)).toBe(true)
    })
  }
  it('every other SECURITY table is read under a quoted schema too', () => {
    for (const t of ['approval_events', 'auth_sessions', 'dashboard_users', 'device_keys', 'owner_merge_events']) {
      expect(denied(`DELETE FROM "a b".${t}`)).toBe(true)
    }
  })
})

describe('B11: PRAGMA writable_schema under any schema prefix', () => {
  it.each([
    'PRAGMA writable_schema=1',
    'PRAGMA main.writable_schema=1',
    'PRAGMA "a b".writable_schema=1',
    `PRAGMA ${BT}a b${BT}.writable_schema=1`,
    'PRAGMA [a b].writable_schema=1',
    "PRAGMA 'a b'.writable_schema=1",
    'PRAGMA a$b.writable_schema=1',
    'PRAGMA ä.writable_schema=1',
    'PRAGMA "a b" . writable_schema = 1',
  ])('%s is denied', (sql) => {
    expect(denied(sql)).toBe(true)
  })
  it('a read pragma stays allowed', () => {
    expect(securitySqlWrite('PRAGMA "a b".table_info(x)')).toBe(false)
  })
})

describe('B11: trigger / index ON clause, no fixed window', () => {
  const pad = ' '.repeat(400)
  const t = 'inbound_sig_log'
  it.each([
    ['trigger, 400 blanks', `CREATE TRIGGER t AFTER INSERT${pad}ON ${t} BEGIN SELECT 1; END`],
    ['trigger, 400-char comment', `CREATE TRIGGER t /*${'x'.repeat(400)}*/ AFTER DELETE ON approvals BEGIN SELECT 1; END`],
    ['trigger, 5000 blanks', `CREATE TEMP TRIGGER t AFTER UPDATE${' '.repeat(5000)}ON "a b".${t} BEGIN SELECT 1; END`],
    ['index, 400 blanks', `CREATE INDEX i${pad}ON ${t}(msg_id)`],
    ['unique index, quoted table', `CREATE UNIQUE INDEX i${pad}ON "${t}"(msg_id)`],
    ['trigger on sqlite_master', `CREATE TRIGGER t AFTER INSERT${pad}ON ${MASTER} BEGIN SELECT 1; END`],
    ['no padding', `CREATE TRIGGER t AFTER INSERT ON ${t} BEGIN SELECT 1; END`],
    ['quoted schema, no padding', `CREATE INDEX i ON "a b".${t}(msg_id)`],
    ['head far after other text', `${'SELECT 1; '.repeat(500)}CREATE INDEX i${pad}ON ${t}(msg_id)`],
  ])('%s is denied', (_name, sql) => {
    expect(securitySqlWrite(sql)).toBe(true)
    expect(refsSql(sql)).toBe(true)
  })
  it('a trigger or index on another table is allowed', () => {
    expect(securitySqlWrite(`CREATE TRIGGER t AFTER INSERT${pad}ON notes BEGIN SELECT 1; END`)).toBe(false)
    expect(securitySqlWrite(`CREATE INDEX i${pad}ON notes_approvals(msg_id)`)).toBe(false)
  })
  it('the regex alone no longer carries the ON clause (securitySqlWrite does)', () => {
    expect(SECURITY_SQL_WRITE_RX.test(`CREATE INDEX i ON ${t}(msg_id)`)).toBe(false)
    expect(securitySqlWrite(`CREATE INDEX i ON ${t}(msg_id)`)).toBe(true)
  })
})

describe('B11: the denied shapes are real SQLite (in-memory better-sqlite3)', () => {
  const real: Array<[string, string]> = [
    ['"a b"', '"a b"'],
    ['backtick', `${BT}a b${BT}`],
    ['bracket', '[a b]'],
    ['single quote', "'a b'"],
    ['dollar', 'a$b'],
    ['non-ASCII', 'ä'],
    ['doubled quote', '"a""b"'],
  ]
  for (const [label, schema] of real) {
    it(`ATTACH AS ${label}: UPDATE and DELETE through the prefix execute, and are denied`, () => {
      const db = new Database(':memory:')
      db.exec(`ATTACH ':memory:' AS ${schema}`)
      db.exec(`CREATE TABLE ${schema}.inbound_sig_log (id INTEGER, v INTEGER)`)
      db.exec(`INSERT INTO ${schema}.inbound_sig_log VALUES (1, 1), (2, 2)`)
      const upd = `UPDATE ${schema}.inbound_sig_log SET v = 9 WHERE id = 1`
      const del = `DELETE FROM ${schema}.inbound_sig_log WHERE id = 2`
      expect(denied(upd)).toBe(true)
      expect(denied(del)).toBe(true)
      db.exec(upd)
      db.exec(del)
      const rows = db.prepare(`SELECT id, v FROM ${schema}.inbound_sig_log`).all()
      expect(rows).toEqual([{ id: 1, v: 9 }])
      db.close()
    })
  }
  it('quoted table names execute against a main table, and are denied', () => {
    const db = new Database(':memory:')
    db.exec('CREATE TABLE approvals (id INTEGER, v INTEGER)')
    db.exec('INSERT INTO approvals VALUES (1, 1), (2, 2), (3, 3), (4, 4)')
    for (const [i, form] of ['"approvals"', `${BT}approvals${BT}`, '[approvals]', "'approvals'"].entries()) {
      const sql = `DELETE FROM ${form} WHERE id = ${i + 1}`
      expect(denied(sql)).toBe(true)
      db.exec(sql)
    }
    expect(db.prepare('SELECT COUNT(*) AS n FROM approvals').get()).toEqual({ n: 0 })
    db.close()
  })
  it('a CREATE INDEX with 400 blanks before ON executes and is denied', () => {
    const db = new Database(':memory:')
    db.exec('CREATE TABLE inbound_sig_log (id INTEGER, v INTEGER)')
    const sql = `CREATE INDEX i${' '.repeat(400)}ON inbound_sig_log(v)`
    expect(denied(sql)).toBe(true)
    db.exec(sql)
    expect(db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'i'").all()).toHaveLength(1)
    db.close()
  })
  it('PRAGMA with a quoted schema prefix is accepted by SQLite, and is denied', () => {
    const db = new Database(':memory:')
    db.exec(`ATTACH ':memory:' AS "a b"`)
    const sql = 'PRAGMA "a b".writable_schema = 0'
    expect(denied(sql)).toBe(true)
    db.exec(sql)
    db.close()
  })
})

describe('B11: negative controls stay allowed', () => {
  it.each([
    'SELECT * FROM "a b".inbound_sig_log',
    'SELECT * FROM [a b].approvals WHERE id = 1',
    'DELETE FROM "a b".inbound_sig_log_archive',
    'DELETE FROM "a b".approvals_archive',
    'UPDATE ä.approvalsx SET v = 1',
    'DELETE FROM approvalsx',
    'DELETE FROM "approvalsx"',
    'UPDATE notes SET v = 1',
    'The approvals were reviewed and the signature log was updated by hand.',
    'create the index later; approvals are fine',
  ])('%s', (sql) => {
    expect(securitySqlWrite(sql)).toBe(false)
    expect(refsSql(sql)).toBe(false)
  })
})

describe('B11: shell-wrapped forms reach the same verdict', () => {
  it('a double-quoted shell argument with a single-quoted schema is denied', () => {
    expect(scheduleSurfaceRefs(`sqlite3 x.db "DELETE FROM 'a b'.inbound_sig_log"`, { surface: 'security' }).sql).toBe(true)
  })
  it('a single-quoted shell argument with a quoted schema is denied', () => {
    expect(scheduleSurfaceRefs(`sqlite3 x.db 'DELETE FROM "a b".inbound_sig_log'`, { surface: 'security' }).sql).toBe(true)
  })
})

describe('B11: 200 000-character inputs decide in under 1000 ms', () => {
  const N = 200_000
  const timed = (text: string): { verdict: boolean; ms: number } => {
    const t0 = Date.now()
    const verdict = securitySqlWrite(text)
    return { verdict, ms: Date.now() - t0 }
  }
  it('many create trigger heads, no ON on a security table', () => {
    const r = timed('create trigger '.repeat(Math.ceil(N / 15)))
    expect(r.verdict).toBe(false)
    expect(r.ms).toBeLessThan(1000)
  })
  it('many create index heads, an ON on a security table at the very end', () => {
    const r = timed('create index x '.repeat(Math.ceil(N / 15)) + ' on inbound_sig_log')
    expect(r.verdict).toBe(true)
    expect(r.ms).toBeLessThan(1000)
  })
  it('a long quoted string after update', () => {
    const r = timed(`update "${'a'.repeat(N)}"`)
    expect(r.verdict).toBe(false)
    expect(r.ms).toBeLessThan(1000)
  })
  it('a long quoted schema that ends in a security table', () => {
    const r = timed(`update "${'a'.repeat(N)}".approvals set v = 1`)
    expect(r.verdict).toBe(true)
    expect(r.ms).toBeLessThan(1000)
  })
  it('a long unclosed quote after update', () => {
    const r = timed(`update "${'a'.repeat(N)}`)
    expect(r.verdict).toBe(false)
    expect(r.ms).toBeLessThan(1000)
  })
  it('a long bare word after update', () => {
    const r = timed(`update ${'a'.repeat(N)}`)
    expect(r.verdict).toBe(false)
    expect(r.ms).toBeLessThan(1000)
  })
  it('a long bare word after update that ends in .approvals', () => {
    const r = timed(`update ${'a'.repeat(N)}.approvals set v = 1`)
    expect(r.verdict).toBe(true)
    expect(r.ms).toBeLessThan(1000)
  })
  it('repeated update heads with unclosed single and double quotes', () => {
    expect(timed('update "'.repeat(Math.ceil(N / 8))).ms).toBeLessThan(1000)
    expect(timed("update '".repeat(Math.ceil(N / 8))).ms).toBeLessThan(1000)
  })
  it('the same inputs through scheduleSurfaceRefs', () => {
    const t0 = Date.now()
    scheduleSurfaceRefs('create trigger '.repeat(Math.ceil(N / 15)), { surface: 'security' })
    scheduleSurfaceRefs(`update ${'a'.repeat(N)}`, { surface: 'security' })
    expect(Date.now() - t0).toBeLessThan(3000)
  })
})

describe('B2 (BE ff5c4e91): no blank between the keyword and a quoted name', () => {
  const gapless: string[] = [
    'update"approvals" set v=1',
    'delete from[inbound_sig_log]',
    'insert into`approvals`(id, v) values (9, 9)',
    'replace into"inbound_sig_log"(msg_id) values (9)',
    'update"a b".inbound_sig_log set delivered=0',
    'create trigger t after insert on"approvals" begin select 1; end',
    'create index i on[approvals](id)',
    'pragma"writable_schema"=1',
    'pragma"a b".writable_schema=1',
  ]
  it.each(gapless)('%s is denied', (sql) => {
    expect(denied(sql)).toBe(true)
  })
  it('the gapless forms are real SQLite', () => {
    const db = new Database(':memory:')
    db.exec('CREATE TABLE approvals (id INTEGER, v INTEGER)')
    db.exec('INSERT INTO approvals VALUES (1, 1)')
    db.exec('update"approvals" set v=2')
    db.exec('insert into`approvals`(id, v) values (9, 9)')
    db.exec('delete from[approvals] where id = 9')
    db.exec('create index i on[approvals](id)')
    expect(db.prepare('SELECT v FROM approvals WHERE id = 1').get()).toEqual({ v: 2 })
    db.close()
  })
  it.each([
    'select*from"approvals"',
    'update"approvals_archive" set v=1',
    'the word update"quoted" in prose',
  ])('%s stays allowed', (text) => {
    expect(securitySqlWrite(text)).toBe(false)
  })
})
