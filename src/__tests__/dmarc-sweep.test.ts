import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// graphFetch is the only door to Graph; a fake mailbox behind it records every call.
const calls: Array<{ method: string; path: string; body?: string }> = []
let handler: (method: string, path: string, body?: string) => unknown = () => ({})
let failStatus: ((method: string, path: string) => number | null) | null = null

vi.mock('../graph-client.js', async (orig) => {
  const real = await orig<typeof import('../graph-client.js')>()
  return {
    ...real,
    userPath: () => '/users/box',
    graphFetch: async (path: string, init?: { method?: string; body?: string }) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, path, body: init?.body })
      const forced = failStatus?.(method, path)
      if (forced) return new Response('{}', { status: forced })
      return new Response(JSON.stringify(handler(method, path, init?.body)), { status: method === 'POST' ? 201 : 200 })
    },
  }
})

import { MAX_ACTED, MAX_SCAN, allKindSkipped, dmarcSweep, formatSweep, resolveDmarcFolderId, saveReport } from '../dmarc-sweep.js'

const SENDER = 'noreply-dmarc-support@google.com'
const GOOD_NAME = 'google.com!fireeng.hu!1700000000!1700086399.xml.gz'
const subj = (n: number): string => `Report Domain: fireeng.hu Submitter: google.com Report-ID: ${n}`
const mid = (n: number): string => `AAMkAGI000000000${String(n).padStart(4, '0')}=`
const b64 = (s: string): string => Buffer.from(s).toString('base64')
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')

interface FakeMsg {
  n: number
  subject?: string
  from?: string
  atts?: Array<{ id: string; name: string; size?: number; type?: string; content?: string }>
}

function install(msgs: FakeMsg[], folder: { id: string } | null = { id: 'FOLDER1' }): void {
  handler = (method, path) => {
    if (path.includes('/mailFolders/inbox/messages')) {
      return {
        value: msgs.map((m) => ({
          id: mid(m.n),
          subject: m.subject ?? subj(m.n),
          from: { emailAddress: { address: m.from ?? SENDER } },
          receivedDateTime: '2026-12-01T00:00:00Z',
        })),
      }
    }
    if (method === 'GET' && path.includes('/mailFolders?')) {
      return { value: folder ? [{ id: folder.id, displayName: 'DMARC' }] : [] }
    }
    if (method === 'POST' && path.endsWith('/mailFolders')) return { id: 'NEWFOLDER' }
    const am = /\/messages\/([^/]+)\/attachments(?:\/([^/?]+))?/.exec(path)
    if (am) {
      const m = msgs.find((x) => encodeURIComponent(mid(x.n)) === am[1])
      const atts = m?.atts ?? [{ id: 'att1', name: GOOD_NAME, content: `report-${m?.n}` }]
      if (am[2] === undefined) {
        return {
          value: atts.map((a) => ({
            id: a.id,
            name: a.name,
            size: a.size ?? 100,
            '@odata.type': a.type ?? '#microsoft.graph.fileAttachment',
          })),
        }
      }
      const a = atts.find((x) => x.id === decodeURIComponent(am[2]))
      return { id: a?.id, contentBytes: b64(a?.content ?? `report-${m?.n}`) }
    }
    return {}
  }
}

let dir: string
beforeEach(() => {
  calls.length = 0
  failStatus = null
  dir = join(mkdtempSync(join(tmpdir(), 'dmarc-sweep-')), 'reports')
})
afterEach(() => {
  rmSync(join(dir, '..'), { recursive: true, force: true })
})

const writes = (): typeof calls => calls.filter((c) => c.method !== 'GET')

describe('dmarc-sweep dry run', () => {
  it('makes only GET calls, creates no folder and no file', async () => {
    install([{ n: 1 }, { n: 2 }], null)
    const r = await dmarcSweep({ dry: true, reportsDir: dir })
    expect(writes()).toHaveLength(0)
    expect(existsSync(dir)).toBe(false)
    expect(r.lines.map((l) => l.kind)).toEqual(['WOULD-MOVE', 'WOULD-MOVE'])
    expect(r.lines[0].detail).toContain('would-be-created')
    expect(r.moved + r.saved).toBe(0)
  })
})

describe('dmarc-sweep live run', () => {
  it('saves before it moves, per message, and names the file after the content hash', async () => {
    install([{ n: 1 }])
    const r = await dmarcSweep({ dry: false, reportsDir: dir })
    const file = `${sha('report-1')}.xml.gz`
    expect(readdirSync(dir)).toEqual([file])
    expect(readFileSync(join(dir, file), 'utf-8')).toBe('report-1')
    expect(lstatSync(join(dir, file)).mode & 0o777).toBe(0o600)
    expect(lstatSync(dir).mode & 0o777).toBe(0o700)
    expect(r.lines.map((l) => l.kind)).toEqual(['SAVED', 'MOVED'])
    const w = writes()
    expect(w).toHaveLength(1)
    expect(w[0].path).toBe(`/users/box/messages/${encodeURIComponent(mid(1))}/move`)
    expect(JSON.parse(w[0].body ?? '{}')).toEqual({ destinationId: 'FOLDER1' })
    const out = formatSweep(r)
    expect(out[out.length - 1]).toMatch(/^SUMMARY dry=false scanned=1 qualifying=1 saved=1 moved=1 skipped=0 failed=0$/)
  })

  it('creates the DMARC folder only live and only when it is missing', async () => {
    install([{ n: 1 }], null)
    await dmarcSweep({ dry: false, reportsDir: dir })
    const w = writes()
    expect(w.map((c) => c.method + ' ' + c.path.replace(/messages\/.*\/move/, 'messages/X/move'))).toEqual([
      'POST /users/box/mailFolders',
      'POST /users/box/messages/X/move',
    ])
    expect(JSON.parse(w[0].body ?? '{}')).toEqual({ displayName: 'DMARC' })
    expect(JSON.parse(w[1].body ?? '{}')).toEqual({ destinationId: 'NEWFOLDER' })
  })

  it('a failed save means no move for that message, and the run exits with a failure count', async () => {
    install([{ n: 1, atts: [{ id: 'a1', name: GOOD_NAME, content: 'x' }] }, { n: 2 }])
    // The report directory is a symlink: every save of this run fails.
    const parent = join(dir, '..')
    symlinkSync(parent, dir)
    const r = await dmarcSweep({ dry: false, reportsDir: dir })
    expect(r.failed).toBe(2)
    expect(r.moved).toBe(0)
    expect(writes()).toHaveLength(0)
    expect(r.lines.every((l) => l.kind === 'FAIL')).toBe(true)
  })

  it('a failed move is a FAIL line, the file stays saved', async () => {
    install([{ n: 1 }])
    failStatus = (method, path) => (method === 'POST' && path.endsWith('/move') ? 500 : null)
    const r = await dmarcSweep({ dry: false, reportsDir: dir })
    expect(r.lines.map((l) => l.kind)).toEqual(['SAVED', 'FAIL'])
    expect(r.failed).toBe(1)
    expect(readdirSync(dir)).toHaveLength(1)
  })

  it('a rerun with the same content writes the same file (idempotent)', async () => {
    install([{ n: 1 }])
    await dmarcSweep({ dry: false, reportsDir: dir })
    const first = readdirSync(dir)
    await dmarcSweep({ dry: false, reportsDir: dir })
    expect(readdirSync(dir)).toEqual(first)
  })

  it('never uses the name of the mail attachment, and skips a traversal name', async () => {
    const evil = '../../x!fireeng.hu!1!2.xml.gz'
    install([{ n: 1, atts: [{ id: 'a1', name: evil, content: 'evil' }] }, { n: 2 }])
    const r = await dmarcSweep({ dry: false, reportsDir: dir })
    expect(r.lines[0]).toMatchObject({ kind: 'SKIP', detail: 'attachment-name' })
    const files = readdirSync(dir)
    expect(files).toEqual([`${sha('report-2')}.xml.gz`])
    expect(files.join('')).not.toContain('fireeng')
    expect(calls.some((c) => c.path.includes('/attachments/a1'))).toBe(false)
  })
})

describe('dmarc-sweep skip reasons', () => {
  const reasonOf = async (m: FakeMsg): Promise<string> => {
    install([m])
    const r = await dmarcSweep({ dry: false, reportsDir: dir })
    expect(writes()).toHaveLength(0)
    expect(existsSync(dir)).toBe(false)
    return r.lines[0].detail
  }
  it('subject', async () => expect(await reasonOf({ n: 1, subject: 'Report Domain: example.com Submitter: x Report-ID: 1' })).toBe('subject'))
  it('sender', async () => expect(await reasonOf({ n: 1, from: 'evil@example.com' })).toBe('sender'))
  it('no attachments', async () => expect(await reasonOf({ n: 1, atts: [] })).toBe('no-attachments'))
  it('too many attachments', async () => {
    const atts = [1, 2, 3, 4].map((i) => ({ id: `a${i}`, name: GOOD_NAME }))
    expect(await reasonOf({ n: 1, atts })).toBe('too-many-attachments')
  })
  it('attachment kind (item attachment)', async () =>
    expect(await reasonOf({ n: 1, atts: [{ id: 'a', name: GOOD_NAME, type: '#microsoft.graph.itemAttachment' }] })).toBe('attachment-kind'))
  it('attachment name', async () =>
    expect(await reasonOf({ n: 1, atts: [{ id: 'a', name: 'report.exe' }] })).toBe('attachment-name'))
  it('attachment size', async () =>
    expect(await reasonOf({ n: 1, atts: [{ id: 'a', name: GOOD_NAME, size: 5 * 1024 * 1024 + 1 }] })).toBe('attachment-size'))
  it('one bad attachment among good ones skips the whole message', async () =>
    expect(await reasonOf({ n: 1, atts: [{ id: 'a', name: GOOD_NAME }, { id: 'b', name: 'x.exe' }] })).toBe('attachment-name'))
})

describe('dmarc-sweep attachment-kind warning', () => {
  // type '' stands for a Graph answer without @odata.type (the fake falls back to fileAttachment only for undefined)
  const noType = (): { id: string; name: string; type: string } => ({ id: 'a', name: GOOD_NAME, type: '' })
  it('warns (CLI exits 3) when every envelope-matching mail is skipped for attachment-kind', async () => {
    install([{ n: 1, atts: [noType()] }, { n: 2, atts: [noType()] }])
    const r = await dmarcSweep({ dry: false, reportsDir: dir })
    expect(r.qualifying).toBe(0)
    expect(allKindSkipped(r)).toBe(true)
    const warn = formatSweep(r).filter((l) => l.startsWith('WARNING '))
    expect(warn).toHaveLength(1)
    expect(warn[0]).toContain('all 2 envelope-matching mails')
    expect(warn[0]).toContain('attachment-kind')
  })
  it('does not warn when one mail qualifies', async () => {
    install([{ n: 1, atts: [noType()] }, { n: 2 }])
    const r = await dmarcSweep({ dry: true, reportsDir: dir })
    expect(r.qualifying).toBe(1)
    expect(allKindSkipped(r)).toBe(false)
    expect(formatSweep(r).some((l) => l.startsWith('WARNING'))).toBe(false)
  })
  it('does not warn when no mail matched the envelope', async () => {
    install([{ n: 1, from: 'evil@example.com' }])
    const r = await dmarcSweep({ dry: true, reportsDir: dir })
    expect(allKindSkipped(r)).toBe(false)
  })
})

describe('dmarc-sweep caps', () => {
  it('scans at most 200 messages and acts on at most 50', async () => {
    const msgs = Array.from({ length: 260 }, (_, i) => ({ n: i + 1 }))
    install(msgs)
    // The inbox endpoint hands out 260 messages at once; the sweep must cut at 200.
    const r = await dmarcSweep({ dry: true, reportsDir: dir })
    expect(r.scanned).toBe(MAX_SCAN)
    expect(r.qualifying).toBe(MAX_ACTED)
    expect(r.lines.filter((l) => l.kind === 'WOULD-MOVE')).toHaveLength(MAX_ACTED)
    expect(r.lines.filter((l) => l.detail === 'run-cap')).toHaveLength(MAX_SCAN - MAX_ACTED)
    expect(writes()).toHaveLength(0)
  })
})

describe('resolveDmarcFolderId (list --folder dmarc)', () => {
  it('finds the root folder by name (case-insensitive) with a GET only', async () => {
    install([], { id: 'FOLDER9' })
    expect(await resolveDmarcFolderId()).toBe('FOLDER9')
    expect(calls).toHaveLength(1)
    expect(calls[0].method).toBe('GET')
  })
  it('returns null for a missing folder and never creates it', async () => {
    install([], null)
    expect(await resolveDmarcFolderId()).toBeNull()
    expect(writes()).toHaveLength(0)
  })
})

describe('saveReport', () => {
  it('refuses a report directory that is a symlink', () => {
    const parent = join(dir, '..')
    symlinkSync(parent, dir)
    expect(() => saveReport(dir, Buffer.from('x'), 'xml')).toThrow(/real 0700 directory/)
  })
})
