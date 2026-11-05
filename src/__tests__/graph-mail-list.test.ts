import { describe, expect, it, vi } from 'vitest'
import { MAX_LIST_TOTAL, buildListQuery, collectPages, listTotal, parseSince } from '../graph-mail.js'
import type { GraphMessage } from '../graph-mail.js'

const BASE = 'https://graph.microsoft.com/v1.0'

function msgs(n: number, tag: string): GraphMessage[] {
  return Array.from({ length: n }, (_, i) => ({ id: `${tag}-${i}` }))
}

describe('parseSince', () => {
  it('reads a bare date as 00:00 Europe/Budapest (summer, CEST)', () => {
    expect(parseSince('2026-07-15')).toBe('2026-07-14T22:00:00.000Z')
  })
  it('reads a bare date as 00:00 Europe/Budapest (winter, CET)', () => {
    expect(parseSince('2026-11-05')).toBe('2026-11-04T23:00:00.000Z')
  })
  it('accepts Z, +HH:MM and -HH:MM times, with or without seconds', () => {
    expect(parseSince('2026-11-05T10:00:00Z')).toBe('2026-11-05T10:00:00.000Z')
    expect(parseSince('2026-11-05T10:00Z')).toBe('2026-11-05T10:00:00.000Z')
    expect(parseSince('2026-11-05T10:00:00+02:00')).toBe('2026-11-05T08:00:00.000Z')
    expect(parseSince('2026-11-05T10:00-05:30')).toBe('2026-11-05T15:30:00.000Z')
  })
  it.each([
    '2026-02-30',
    '2026-11-05 10:00',
    '2026-11-05T10:00',
    'yesterday',
    "2026-11-05' or 1 eq 1",
    '',
  ])('rejects %j with a named error', (raw) => {
    expect(() => parseSince(raw)).toThrowError(/graph-mail: invalid --since/)
  })
})

describe('buildListQuery', () => {
  const select = 'id,subject,from,toRecipients,receivedDateTime,bodyPreview,isRead,webLink'
  it('unread only keeps the old filter', () => {
    const p = new URLSearchParams(buildListQuery({ pageSize: 10, unreadOnly: true }))
    expect(p.get('$filter')).toBe('isRead eq false')
    expect(p.get('$top')).toBe('10')
    expect(p.get('$orderby')).toBe('receivedDateTime desc')
    expect(p.get('$select')).toBe(select)
  })
  it('no filter without unread or since', () => {
    const p = new URLSearchParams(buildListQuery({ pageSize: 50, unreadOnly: false }))
    expect(p.has('$filter')).toBe(false)
  })
  it('since alone filters on receivedDateTime', () => {
    const p = new URLSearchParams(buildListQuery({ pageSize: 50, unreadOnly: false, sinceIso: '2026-11-04T23:00:00.000Z' }))
    expect(p.get('$filter')).toBe('receivedDateTime ge 2026-11-04T23:00:00.000Z')
  })
  it('since + unread puts the orderby property first', () => {
    const p = new URLSearchParams(buildListQuery({ pageSize: 50, unreadOnly: true, sinceIso: '2026-11-04T23:00:00.000Z' }))
    expect(p.get('$filter')).toBe('receivedDateTime ge 2026-11-04T23:00:00.000Z and isRead eq false')
  })
})

describe('collectPages', () => {
  it('MAX_LIST_TOTAL is 500', () => {
    expect(MAX_LIST_TOTAL).toBe(500)
  })
  it('3 pages of 50 with max 120 returns 120 and stops fetching', async () => {
    const fetchPage = vi.fn(async (url: string | null) => {
      const n = url === null ? 1 : Number(url.slice(-1)) + 1
      return { value: msgs(50, `p${n}`), '@odata.nextLink': `${BASE}/next?page=${n}` }
    })
    const out = await collectPages(fetchPage, 120)
    expect(out).toHaveLength(120)
    expect(fetchPage).toHaveBeenCalledTimes(3)
  })
  it('stops when there is no nextLink', async () => {
    const fetchPage = vi.fn(async () => ({ value: msgs(7, 'a') }))
    const out = await collectPages(fetchPage, 100)
    expect(out).toHaveLength(7)
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
  it('throws on a foreign-host nextLink and does not fetch it', async () => {
    const fetchPage = vi.fn(async (url: string | null) =>
      url === null
        ? { value: msgs(50, 'a'), '@odata.nextLink': 'https://evil.example/v1.0/x' }
        : { value: msgs(1, 'b') },
    )
    await expect(collectPages(fetchPage, 100)).rejects.toThrowError(/graph-mail: refusing nextLink/)
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
  it('throws on a look-alike prefix of the Graph base', async () => {
    const fetchPage = vi.fn(async () => ({ value: msgs(50, 'a'), '@odata.nextLink': `${BASE}.evil.example/x` }))
    await expect(collectPages(fetchPage, 100)).rejects.toThrowError(/graph-mail: refusing nextLink/)
  })
})

describe('listTotal', () => {
  it('defaults to 10, or MAX_LIST_TOTAL with since, and clamps to [1, MAX_LIST_TOTAL]', () => {
    expect(listTotal(undefined, undefined)).toBe(10)
    expect(listTotal(undefined, '2026-11-04T23:00:00.000Z')).toBe(MAX_LIST_TOTAL)
    expect(listTotal(0, undefined)).toBe(1)
    expect(listTotal(999, undefined)).toBe(MAX_LIST_TOTAL)
    expect(listTotal(120, '2026-11-04T23:00:00.000Z')).toBe(120)
  })

  it('a non-numeric --top (NaN) falls back to the default, never an unbounded total', () => {
    expect(listTotal(Number('abc'), undefined)).toBe(10)
    expect(listTotal(Number('abc'), '2026-11-04T23:00:00.000Z')).toBe(MAX_LIST_TOTAL)
    expect(listTotal(Infinity, undefined)).toBe(10)
  })
})
