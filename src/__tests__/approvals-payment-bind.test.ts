// Card a6eafcad: a payment approval is bound to its action_payload. Before, a payment request stored whatever
// description and hash it came with, so the owner approved a description while the consumer held an unrelated hash.
// Now: POST needs a hash that is the sha256 of a non-empty JSON-object payload; the dashboard owner approves only with
// the hash the dialog showed; the generic categories that carry both payload and hash must carry a matching pair.
import { describe, it, expect, vi, afterAll } from 'vitest'
import { createHash } from 'node:crypto'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const sendSpy = vi.hoisted(() => vi.fn(async () => 4242))
vi.mock('../config.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../config.js')>()), MAIN_AGENT_ID: 'marveen', TELEGRAM_BOT_TOKEN: 'test-token', CHANNEL_PROVIDER: 'telegram' }))
vi.mock('../owner-chat.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../owner-chat.js')>()), resolveOwnerChatId: () => '777' }))
vi.mock('../web/telegram.js', async (importOriginal) => ({ ...(await importOriginal<typeof import('../web/telegram.js')>()), sendTelegramMessage: sendSpy }))

import { initDatabase, getApproval, listApprovals } from '../db.js'
import { tryHandleApprovals } from '../web/routes/approvals.js'

const td = mkdtempSync(join(tmpdir(), 'approvals-payment-bind-'))
afterAll(() => rmSync(td, { recursive: true, force: true }))
const store = join(td, 'store'); mkdirSync(store, { recursive: true })
writeFileSync(join(store, 'autonomy-config.json'), JSON.stringify({ categories: [{ key: 'payment', label: 'Payment', level: 2, locked: false }] }))
initDatabase(join(store, 'claudeclaw.db'))

type Auth = { kind: 'token' | 'session'; agent?: string; user?: string }
const TOKEN: Auth = { kind: 'token', agent: 'soma' }
const OWNER: Auth = { kind: 'session', user: 'owner' }

async function call(method: 'POST' | 'PATCH', path: string, body: unknown, auth: Auth) {
  const out: { status: number; body: any } = { status: 0, body: null }
  const res: any = { writeHead(s: number) { out.status = s; return res }, end(c?: string) { if (c) out.body = JSON.parse(c) } }
  const str = JSON.stringify(body)
  const req: any = { headers: {}, on(ev: string, cb: (c?: Buffer) => void) { if (ev === 'data') cb(Buffer.from(str)); if (ev === 'end') cb() } }
  const url = new URL(`http://localhost${path}`)
  expect(await tryHandleApprovals({ req, res, path: url.pathname, method, url, auth } as any)).toBe(true)
  await new Promise((r) => setImmediate(r))
  return out
}
const post = (body: Record<string, unknown>) =>
  call('POST', '/api/approvals', { agent_id: 'brainy', action_description: 'Kifizetés: 10 000 Ft', timeout_seconds: 3600, ...body }, TOKEN)
const patch = (id: string, body: unknown) => call('PATCH', `/api/approvals/${id}`, body, OWNER)

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')
const PAYLOAD = JSON.stringify({ amount: '10000', currency: 'HUF', to: 'Minta Kft.' })
const rowCount = () => listApprovals({ limit: 500 }).length

describe('POST /api/approvals, category payment', () => {
  it('a payload and its sha256: 201, the row stores the payload exactly as sent', async () => {
    const r = await post({ category: 'payment', action_payload: PAYLOAD, content_hash: sha(PAYLOAD) })
    expect(r.status).toBe(201)
    expect(getApproval(r.body.id)).toMatchObject({ category: 'payment', action_payload: PAYLOAD, content_hash: sha(PAYLOAD), status: 'pending' })
  })

  it('no content_hash: 400 naming content_hash, no row', async () => {
    const before = rowCount()
    const r = await post({ category: 'payment', action_payload: PAYLOAD })
    expect(r.status).toBe(400)
    expect(r.body.field).toBe('content_hash')
    expect(rowCount()).toBe(before)
  })

  it('a hash with no payload (the legacy hash-only shape): 400 naming action_payload, no row', async () => {
    const before = rowCount()
    for (const extra of [{}, { action_payload: '' }, { action_payload: '   ' }]) {
      const r = await post({ category: 'payment', content_hash: sha(PAYLOAD), ...extra })
      expect(r.status).toBe(400)
      expect(r.body.field).toBe('action_payload')
    }
    expect(rowCount()).toBe(before)
  })

  it.each([
    ['not JSON', 'amount=10000'],
    ['a JSON array', '[1,2]'],
    ['an empty object', '{}'],
    ['a JSON scalar', '"x"'],
    ['null', 'null'],
  ])('a payload that is %s: 400 naming action_payload, the payload is not echoed', async (_n, bad) => {
    const before = rowCount()
    const r = await post({ category: 'payment', action_payload: bad, content_hash: sha(bad) })
    expect(r.status).toBe(400)
    expect(r.body.field).toBe('action_payload')
    expect(JSON.stringify(r.body)).not.toContain('amount=10000')
    expect(rowCount()).toBe(before)
  })

  it.each([
    ['a duplicate top-level key', '{"amount":"10","amount":"99999"}'],
    ['a duplicate nested key', '{"a":{"x":1,"x":2},"b":1}'],
    ['a duplicate key written with an escape', '{"a":"1","\\u0061":"2"}'],
    ['a duplicate key inside an array element', '{"l":[{"k":1,"k":2}]}'],
    ['a raw U+202E', '{"to":"Minta\u202eKft."}'],
    ['an escaped U+200B', '{"to":"Minta\\u200bKft."}'],
    ['an escaped U+202E', '{"to":"Minta\\u202eKft."}'],
    ['a raw U+2066', '{"to":"Minta\u2066Kft."}'],
    ['a raw U+FEFF', '{"to":"Minta\ufeffKft."}'],
    ['a raw U+034F making a look-alike key (BE B1)', '{"iban":"A","iban\u034f":"B"}'],
    ['a raw U+3164 filler', '{"to":"Minta\u3164Kft."}'],
    ['a raw U+115F filler', '{"to":"Minta\u115fKft."}'],
    ['a raw U+2800 braille blank', '{"to":"Minta\u2800Kft."}'],
    ['a raw U+2028 line separator', '{"to":"Minta\u2028Kft."}'],
    ['a raw U+0085 C1 control', '{"to":"Minta\u0085Kft."}'],
    ['a raw U+FE0F variation selector', '{"to":"Minta\ufe0fKft."}'],
    ['a raw U+E0100 variation selector', '{"to":"Minta\u{e0100}Kft."}'],
    ['an escaped U+3164 in a key', '{"a\\u3164":"1"}'],
    ['an escaped U+0000 in a key (BE B4)', '{"a\\u0000":"1"}'],
    ['an escaped U+001B in a value (BE B4)', '{"to":"Minta\\u001bKft."}'],
    ['an escaped U+0000 making a look-alike key (BE B4)', '{"iban":"A","iban\\u0000":"B"}'],
    ['a Cf character in a key', '{"am\u200bount":"10"}'],
  ])('a payload with %s: 400 naming action_payload, no row', async (_n, bad) => {
    const before = rowCount()
    const r = await post({ category: 'payment', action_payload: bad, content_hash: sha(bad) })
    expect(r.status).toBe(400)
    expect(r.body.field).toBe('action_payload')
    expect(rowCount()).toBe(before)
  })

  it.each([
    ['the same key in two different objects', '{"a":{"x":1},"b":{"x":2}}'],
    ['a pretty-printed payload (tab and newline stay allowed)', '{\n\t"amount": "10"\n}'],
    ['escaped tab, LF and CR inside a value', '{"note":"a\\tb\\nc\\rd"}'],
    ['non-ASCII letters', '{"to":"Kovács Ődön Kft.","amount":"10"}'],
    ['a key-like text inside a string value', '{"a":"\\"b\\":1,\\"b\\":2","c":[1,{"d":null}]}'],
  ])('a payload with %s: 201', async (_n, ok) => {
    const r = await post({ category: 'payment', action_payload: ok, content_hash: sha(ok) })
    expect(r.status).toBe(201)
  })

  it('a payload nested past the scanner stack: 400 naming action_payload, not 500 (BE B2)', async () => {
    const bad = '{"a":' + '['.repeat(30000) + ']'.repeat(30000) + '}'
    const before = rowCount()
    const r = await post({ category: 'payment', action_payload: bad, content_hash: sha(bad) })
    expect(r.status).toBe(400)
    expect(r.body.field).toBe('action_payload')
    expect(rowCount()).toBe(before)
  })

  it('a payload with a foreign hash (the description says 10 000, the hash is another one): 400 naming content_hash, no row', async () => {
    const before = rowCount()
    const other = JSON.stringify({ amount: '1000000', currency: 'HUF', to: 'Masik Kft.' })
    const r = await post({ category: 'payment', action_payload: PAYLOAD, content_hash: sha(other) })
    expect(r.status).toBe(400)
    expect(r.body.field).toBe('content_hash')
    expect(JSON.stringify(r.body)).not.toContain('Minta')
    expect(rowCount()).toBe(before)
  })

  it('the hash is over the bytes as sent: a re-spaced copy of the same object does not match', async () => {
    const spaced = JSON.stringify(JSON.parse(PAYLOAD), null, 2)
    const r = await post({ category: 'payment', action_payload: spaced, content_hash: sha(PAYLOAD) })
    expect(r.status).toBe(400)
    expect(r.body.field).toBe('content_hash')
  })
})

describe('POST /api/approvals, the other generic button categories', () => {
  it('payload and hash that do not match: 400 naming content_hash; matching pair and hash-only stay 201', async () => {
    const p = '{"skill":"x","patch":"y"}'
    const before = rowCount()
    const bad = await post({ category: 'skill_patch', action_payload: p, content_hash: sha('mas') })
    expect(bad.status).toBe(400)
    expect(bad.body.field).toBe('content_hash')
    expect(rowCount()).toBe(before)
    expect((await post({ category: 'skill_patch', action_payload: p, content_hash: sha(p) })).status).toBe(201)
    expect((await post({ category: 'skill_patch', content_hash: sha('csak hash') })).status).toBe(201)
    expect((await post({ category: 'routine_trivial_fix', action_payload: p })).status).toBe(201)
    expect((await post({ category: 'routine_trivial_fix' })).status).toBe(201)
  })

  it('data_delete is never filed through this route (card ba394c0b L1): 403 before any pair check', async () => {
    const r = await post({ category: 'data_delete', action_payload: '{"memory_id":1}', content_hash: sha('anchor of another kind') })
    expect(r.status).toBe(403)
  })

  it('a category off the list is untouched by the pair check', async () => {
    const r = await post({ category: 'uj_kategoria_x', action_payload: '{"a":1}', content_hash: sha('mas') })
    expect(r.status).toBe(201)
  })
})

describe('PATCH owner decision on a payment (dashboard)', () => {
  async function pending(): Promise<string> {
    const r = await post({ category: 'payment', action_payload: PAYLOAD, content_hash: sha(PAYLOAD) })
    expect(r.status).toBe(201)
    return r.body.id as string
  }

  it('approve without content_hash: 400, the row stays pending', async () => {
    const id = await pending()
    const r = await patch(id, { status: 'approved', resolved_by: 'dashboard' })
    expect(r.status).toBe(400)
    expect(getApproval(id)!.status).toBe('pending')
  })

  it('approve with a malformed or wrong hash: 400 / 409, the row stays pending', async () => {
    const id = await pending()
    expect((await patch(id, { status: 'approved', resolved_by: 'dashboard', content_hash: 'xyz' })).status).toBe(400)
    expect((await patch(id, { status: 'approved', resolved_by: 'dashboard', content_hash: sha('mas') })).status).toBe(409)
    expect(getApproval(id)!.status).toBe('pending')
  })

  it('approve with the shown hash: approved by dashboard_owner; a second approve is 409', async () => {
    const id = await pending()
    const r = await patch(id, { status: 'approved', resolved_by: 'dashboard', content_hash: sha(PAYLOAD) })
    expect(r.status).toBe(200)
    expect(r.body.status).toBe('approved')
    expect(getApproval(id)).toMatchObject({ status: 'approved', resolved_by: 'dashboard_owner' })
    expect((await patch(id, { status: 'approved', resolved_by: 'dashboard', content_hash: sha(PAYLOAD) })).status).toBe(409)
  })

  it('rejecting needs no hash', async () => {
    const id = await pending()
    const r = await patch(id, { status: 'rejected', resolved_by: 'dashboard' })
    expect(r.status).toBe(200)
    expect(getApproval(id)!.status).toBe('rejected')
  })

  it('a non-payment category still approves with a plain status write (no hash needed)', async () => {
    const r = await post({ category: 'routine_trivial_fix' })
    const ok = await patch(r.body.id, { status: 'approved', resolved_by: 'dashboard' })
    expect(ok.status).toBe(200)
    expect(getApproval(r.body.id)!.status).toBe('approved')
  })
})
