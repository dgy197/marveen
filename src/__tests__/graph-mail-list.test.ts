import { describe, expect, it, vi } from 'vitest'
import { MAX_LIST_TOTAL, buildListQuery, collectPages, listTotal, parseSince } from '../graph-mail.js'
import type { GraphMessage } from '../graph-mail.js'

const BASE = 'https://graph.microsoft.com/v1.0'

function msgs(n: number, tag: string): GraphMessage[] {
  return Array.from({ length: n }, (_, i) => ({ id: `${tag}-${i}` }))
}

const BUD = 'Europe/Budapest'

describe('parseSince', () => {
  it('reads a bare date as 00:00 Europe/Budapest (summer, CEST)', () => {
    expect(parseSince('2026-07-15', BUD)).toBe('2026-07-14T22:00:00.000Z')
  })
  it('reads a bare date as 00:00 Europe/Budapest (winter, CET)', () => {
    expect(parseSince('2026-11-05', BUD)).toBe('2026-11-04T23:00:00.000Z')
  })
  it.each([
    ['America/New_York', '2026-07-15', '2026-07-15T04:00:00.000Z'],
    ['America/New_York', '2026-11-05', '2026-11-05T05:00:00.000Z'],
    ['Asia/Tokyo', '2026-07-15', '2026-07-14T15:00:00.000Z'],
    ['UTC', '2026-07-15', '2026-07-15T00:00:00.000Z'],
    // the days the clock changes, and the day after: midnight has the offset valid at midnight
    ['Europe/Budapest', '2026-03-29', '2026-03-28T23:00:00.000Z'],
    ['Europe/Budapest', '2026-03-30', '2026-03-29T22:00:00.000Z'],
    ['Europe/Budapest', '2026-10-25', '2026-10-24T22:00:00.000Z'],
    ['Europe/Budapest', '2026-10-26', '2026-10-25T23:00:00.000Z'],
    ['America/New_York', '2026-11-01', '2026-11-01T04:00:00.000Z'],
    ['America/New_York', '2026-11-02', '2026-11-02T05:00:00.000Z'],
    // the change falls between local and UTC midnight here: the offset at UTC midnight alone is wrong
    ['Pacific/Auckland', '2026-09-27', '2026-09-26T12:00:00.000Z'],
    ['Pacific/Auckland', '2026-09-28', '2026-09-27T11:00:00.000Z'],
  ])('reads a bare date as 00:00 of the given zone: %s %s', (tz, day, iso) => {
    expect(parseSince(day, tz)).toBe(iso)
  })
  it('a time with its own offset does not depend on the zone', () => {
    expect(parseSince('2026-11-05T10:00:00+02:00', 'America/New_York')).toBe('2026-11-05T08:00:00.000Z')
  })
  it('accepts Z, +HH:MM and -HH:MM times, with or without seconds', () => {
    expect(parseSince('2026-11-05T10:00:00Z', BUD)).toBe('2026-11-05T10:00:00.000Z')
    expect(parseSince('2026-11-05T10:00Z', BUD)).toBe('2026-11-05T10:00:00.000Z')
    expect(parseSince('2026-11-05T10:00:00+02:00', BUD)).toBe('2026-11-05T08:00:00.000Z')
    expect(parseSince('2026-11-05T10:00-05:30', BUD)).toBe('2026-11-05T15:30:00.000Z')
  })
  it.each([
    '2026-02-30',
    '2026-11-05 10:00',
    '2026-11-05T10:00',
    'yesterday',
    "2026-11-05' or 1 eq 1",
    '',
  ])('rejects %j with a named error', (raw) => {
    expect(() => parseSince(raw, BUD)).toThrowError(/graph-mail: invalid --since/)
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
  // The mocks below end the chain after a few calls so a missing guard fails the
  // assertion instead of hanging the run.
  it('throws on an empty page that still has a nextLink, and does not fetch it', async () => {
    const fetchPage = vi.fn(async (url: string | null) =>
      url === null
        ? { value: [] as GraphMessage[], '@odata.nextLink': `${BASE}/next?page=1` }
        : { value: msgs(1, 'b') },
    )
    await expect(collectPages(fetchPage, 100)).rejects.toThrowError(/graph-mail: empty page with a nextLink/)
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
  it('throws on a nextLink that repeats the previous one, and does not fetch it again', async () => {
    const fetchPage = vi.fn(async () => {
      const calls = fetchPage.mock.calls.length
      return calls <= 3
        ? { value: msgs(1, `r${calls}`), '@odata.nextLink': `${BASE}/next?page=1` }
        : { value: msgs(1, 'end') }
    })
    await expect(collectPages(fetchPage, 100)).rejects.toThrowError(/graph-mail: repeated nextLink/)
    expect(fetchPage).toHaveBeenCalledTimes(2)
  })
  it('caps the pages at ceil(max / 50) + 2 fetches', async () => {
    const fetchPage = vi.fn(async () => {
      const calls = fetchPage.mock.calls.length
      return calls <= 8
        ? { value: msgs(1, `c${calls}`), '@odata.nextLink': `${BASE}/next?page=${calls}` }
        : { value: msgs(1, 'end') }
    })
    await expect(collectPages(fetchPage, 120)).rejects.toThrowError(/graph-mail: nextLink page cap exceeded/)
    expect(fetchPage).toHaveBeenCalledTimes(5)
  })
  it('throws on a nextLink that climbs out of /v1.0 with dot segments, and does not fetch it', async () => {
    const fetchPage = vi.fn(async (url: string | null) =>
      url === null
        ? { value: msgs(1, 'a'), '@odata.nextLink': `${BASE}/../beta/x` }
        : { value: msgs(1, 'b') },
    )
    await expect(collectPages(fetchPage, 100)).rejects.toThrowError(/graph-mail: refusing nextLink/)
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
  it.each([
    ['a port', 'https://graph.microsoft.com:444/v1.0/x'],
    ['userinfo', 'https://a:b@graph.microsoft.com/v1.0/x'],
    ['plain http', 'http://graph.microsoft.com/v1.0/x'],
  ])('throws on a nextLink with %s, and does not fetch it', async (_label, link) => {
    const fetchPage = vi.fn(async (url: string | null) =>
      url === null
        ? { value: msgs(1, 'a'), '@odata.nextLink': link }
        : { value: msgs(1, 'b') },
    )
    await expect(collectPages(fetchPage, 100)).rejects.toThrowError(/graph-mail: refusing nextLink/)
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
  it('hands the normalised href of a valid nextLink to fetchPage', async () => {
    const fetchPage = vi.fn(async (url: string | null) =>
      url === null
        ? { value: msgs(1, 'a'), '@odata.nextLink': `${BASE}/me/./messages?x=1` }
        : { value: msgs(1, 'b') },
    )
    const out = await collectPages(fetchPage, 100)
    expect(out).toHaveLength(2)
    expect(fetchPage).toHaveBeenNthCalledWith(2, `${BASE}/me/messages?x=1`)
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
