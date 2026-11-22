import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest'
import { mkdtempSync, realpathSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// sendMail per-request timeout and error classes (card 4b18e4b4, N1).
// The attachment POST gets 75 s, every other request (the plain POST, the token
// request inside a send) keeps 20 s. A POST that got no answer ends in
// SendOutcomeUnknownError, a non-2xx answer in GraphRequestError carrying only
// Graph's short error code. The fetch mock rejects on the signal's abort event,
// so a test is green only if the abort really happens (risk R4); the timer is
// the fake one, the signal listener is the real one. No socket, no real
// credentials, no retry anywhere.

const FAKE_TOKEN = `FAKE-st-access-token-${'z3k1'.repeat(4)}`
const MAILBOX = 'st-test-box@example.invalid'
const MARKER = 'BODY-MARKER-do-not-leak-7f3a'

const BASE = realpathSync(mkdtempSync(join(tmpdir(), 'st-n1-test-')))
const CREDS = join(BASE, 'fake-mail-creds')
writeFileSync(
  CREDS,
  [
    'TENANT_ID=00000000-0000-4000-8000-000000000001',
    'CLIENT_ID=00000000-0000-4000-8000-000000000002',
    `CLIENT_SECRET=FAKE-st-client-secret-${'q7x9'.repeat(4)}`,
    `MAILBOX=${MAILBOX}`,
  ].join('\n'),
  { mode: 0o600 },
)

const ATTACHMENT = { name: 'a.txt', contentBytes: 'QQ==' }
const PLAIN = { to: 'kovacs@fireeng.hu', subject: 'Tárgy', body: 'Szia' }
const WITH_ATTACHMENT = { ...PLAIN, attachments: [ATTACHMENT] }

type Outcome = { ok: true } | { ok: false; err: unknown }

describe('sendMail timeout and error classes (stubbed fetch, fake timers)', () => {
  let gm: typeof import('../graph-mail.js')
  let sendPosts = 0
  let tokenPosts = 0
  let sendAborted = false
  let tokenAborted = false

  /** A pending fetch that rejects the way the real one does when its signal aborts. */
  function hangUntilAbort(signal: AbortSignal | null | undefined, onAbort: () => void): Promise<Response> {
    return new Promise<Response>((_resolve, reject) => {
      signal?.addEventListener('abort', () => {
        onAbort()
        reject(new DOMException('This operation was aborted', 'AbortError'))
      })
    })
  }

  type SendBehaviour = (signal: AbortSignal | null | undefined) => Promise<Response>

  function stubFetch(opts: { token?: 'ok' | 'hang'; send: SendBehaviour }): void {
    sendPosts = 0
    tokenPosts = 0
    sendAborted = false
    tokenAborted = false
    vi.stubGlobal('fetch', (input: unknown, init: RequestInit = {}) => {
      const url = String(input)
      if (url.startsWith('https://login.microsoftonline.com/')) {
        tokenPosts++
        if (opts.token === 'hang') {
          return hangUntilAbort(init.signal, () => {
            tokenAborted = true
          })
        }
        return Promise.resolve(
          new Response(JSON.stringify({ access_token: FAKE_TOKEN, expires_in: 3600 }), { status: 200 }),
        )
      }
      if (init.method === 'POST' && url.endsWith('/sendMail')) {
        sendPosts++
        return opts.send(init.signal)
      }
      return Promise.reject(new Error(`unexpected request: ${init.method ?? 'GET'} ${url}`))
    })
  }

  /** Respond 202 after `ms` of (fake) time, or reject on abort, whichever comes first. */
  const answerAfter =
    (ms: number): SendBehaviour =>
    (signal) =>
      new Promise<Response>((resolve, reject) => {
        const timer = setTimeout(() => resolve(new Response(null, { status: 202 })), ms)
        signal?.addEventListener('abort', () => {
          clearTimeout(timer)
          sendAborted = true
          reject(new DOMException('This operation was aborted', 'AbortError'))
        })
      })

  const hang: SendBehaviour = (signal) =>
    hangUntilAbort(signal, () => {
      sendAborted = true
    })

  /** Start a send and record how it settled, so a rejection is never unhandled. */
  function startSend(opts: Parameters<typeof import('../graph-mail.js').sendMail>[0]): { settled: () => Outcome | null } {
    let outcome: Outcome | null = null
    gm.sendMail(opts).then(
      () => {
        outcome = { ok: true }
      },
      (err: unknown) => {
        outcome = { ok: false, err }
      },
    )
    return { settled: () => outcome }
  }

  beforeAll(() => {
    process.env.MARVEEN_MAIL_CREDS = CREDS
  })

  // A fresh module per test: the access-token cache is module state, and the
  // token-abort test needs it empty.
  async function freshModule(): Promise<void> {
    vi.resetModules()
    gm = await import('../graph-mail.js')
    const loggerMod = await import('../logger.js')
    for (const level of ['info', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(loggerMod.logger, level).mockImplementation((() => undefined) as never)
    }
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  }

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('attachment send survives 74.9 s and resolves on 202', async () => {
    await freshModule()
    stubFetch({ send: answerAfter(74_900) })
    const run = startSend(WITH_ATTACHMENT)
    await vi.advanceTimersByTimeAsync(74_899)
    expect(run.settled()).toBeNull()
    await vi.advanceTimersByTimeAsync(1)
    expect(run.settled()).toEqual({ ok: true })
    expect(sendAborted).toBe(false)
    expect(sendPosts).toBe(1)
    expect(tokenPosts).toBe(1)
    // nothing left that could abort the finished request afterwards
    await vi.advanceTimersByTimeAsync(200_000)
    expect(sendAborted).toBe(false)
    expect(sendPosts).toBe(1)
  })

  it('attachment send aborts at 75 s with SendOutcomeUnknownError, exactly one POST', async () => {
    await freshModule()
    stubFetch({ send: hang })
    const run = startSend(WITH_ATTACHMENT)
    await vi.advanceTimersByTimeAsync(74_999)
    expect(run.settled()).toBeNull()
    expect(sendAborted).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect(sendAborted).toBe(true)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err
    expect(err).toBeInstanceOf(gm.SendOutcomeUnknownError)
    expect((err as Error).message).toBe('graph-mail: sendMail request got no response (AbortError)')
    expect(sendPosts).toBe(1)
    await vi.advanceTimersByTimeAsync(300_000)
    expect(sendPosts).toBe(1)
  })

  it('plain send aborts at 20 s', async () => {
    await freshModule()
    stubFetch({ send: hang })
    const run = startSend(PLAIN)
    await vi.advanceTimersByTimeAsync(19_999)
    expect(run.settled()).toBeNull()
    expect(sendAborted).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect(sendAborted).toBe(true)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    expect((out as { err: unknown }).err).toBeInstanceOf(gm.SendOutcomeUnknownError)
    expect(sendPosts).toBe(1)
  })

  it('a network error (fetch throws) is SendOutcomeUnknownError with the cause code, one POST', async () => {
    await freshModule()
    stubFetch({
      send: () => {
        const e = new TypeError('fetch failed')
        ;(e as { cause?: unknown }).cause = { code: 'ECONNRESET' }
        return Promise.reject(e)
      },
    })
    const run = startSend(WITH_ATTACHMENT)
    await vi.advanceTimersByTimeAsync(0)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err
    expect(err).toBeInstanceOf(gm.SendOutcomeUnknownError)
    expect((err as Error).message).toBe('graph-mail: sendMail request got no response (TypeError ECONNRESET)')
    expect(sendPosts).toBe(1)
  })

  it('token request still aborts at 20 s even when the send carries attachments', async () => {
    await freshModule()
    stubFetch({ token: 'hang', send: hang })
    const run = startSend(WITH_ATTACHMENT)
    await vi.advanceTimersByTimeAsync(19_999)
    expect(run.settled()).toBeNull()
    expect(tokenAborted).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect(tokenAborted).toBe(true)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    // a token failure is a plain error: nothing was sent, so never "outcome unknown"
    expect((out as { err: unknown }).err).not.toBeInstanceOf(gm.SendOutcomeUnknownError)
    expect(sendPosts).toBe(0)
    expect(tokenPosts).toBe(1)
  })

  it('5xx -> GraphRequestError status 503, code from error.code, body text not in message', async () => {
    await freshModule()
    stubFetch({
      send: () =>
        Promise.resolve(
          new Response(JSON.stringify({ error: { code: 'ServiceUnavailable', message: MARKER } }), { status: 503 }),
        ),
    })
    const run = startSend(WITH_ATTACHMENT)
    await vi.advanceTimersByTimeAsync(0)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err as InstanceType<typeof gm.GraphRequestError>
    expect(err).toBeInstanceOf(gm.GraphRequestError)
    expect(err.operation).toBe('sendMail')
    expect(err.status).toBe(503)
    expect(err.code).toBe('ServiceUnavailable')
    expect(err.message).toBe('graph-mail: sendMail failed (503 ServiceUnavailable)')
    expect(err.message).not.toContain(MARKER)
    expect(sendPosts).toBe(1)
  })

  it('non-JSON 500 body -> code unknown', async () => {
    await freshModule()
    stubFetch({ send: () => Promise.resolve(new Response(`<html>${MARKER}</html>`, { status: 500 })) })
    const run = startSend(PLAIN)
    await vi.advanceTimersByTimeAsync(0)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err as InstanceType<typeof gm.GraphRequestError>
    expect(err).toBeInstanceOf(gm.GraphRequestError)
    expect(err.status).toBe(500)
    expect(err.code).toBe('unknown')
    expect(err.message).toBe('graph-mail: sendMail failed (500 unknown)')
    expect(err.message).not.toContain(MARKER)
  })

  it('4xx -> GraphRequestError with the short code, not an outcome-unknown error', async () => {
    await freshModule()
    stubFetch({
      send: () =>
        Promise.resolve(new Response(JSON.stringify({ error: { code: 'ErrorAccessDenied' } }), { status: 403 })),
    })
    const run = startSend(PLAIN)
    await vi.advanceTimersByTimeAsync(0)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err
    expect(err).toBeInstanceOf(gm.GraphRequestError)
    expect(err).not.toBeInstanceOf(gm.SendOutcomeUnknownError)
    expect((err as Error).message).toBe('graph-mail: sendMail failed (403 ErrorAccessDenied)')
  })

  it('SEND_WITH_ATTACHMENTS_TIMEOUT_MS + 20_000 + 10_000 < 120_000', async () => {
    await freshModule()
    expect(gm.SEND_WITH_ATTACHMENTS_TIMEOUT_MS).toBe(75_000)
    expect(gm.SEND_WITH_ATTACHMENTS_TIMEOUT_MS + 20_000 + 10_000).toBeLessThan(120_000)
  })

  // Card 4f77e698 (4b18e4b4 follow-up B1): the error body is read under its own limit, because
  // withTimeout's timer stops once the headers are in.
  it('ERROR_BODY_TIMEOUT_MS fits the Bash budget next to the attachment send and the token request', async () => {
    await freshModule()
    expect(gm.ERROR_BODY_TIMEOUT_MS).toBe(5_000)
    expect(gm.SEND_WITH_ATTACHMENTS_TIMEOUT_MS + gm.ERROR_BODY_TIMEOUT_MS + 20_000 + 10_000).toBeLessThan(120_000)
  })

  it('5xx whose body never ends -> GraphRequestError 503 unknown at 5 s, the body read is cancelled', async () => {
    await freshModule()
    let cancelled = false
    const stalled = () =>
      new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new TextEncoder().encode(`{"error":{"code":"ServiceUnavailable","message":"${MARKER}`))
        },
        cancel() {
          cancelled = true
        },
      })
    stubFetch({ send: () => Promise.resolve(new Response(stalled(), { status: 503 })) })
    const run = startSend(PLAIN)
    await vi.advanceTimersByTimeAsync(4_999)
    expect(run.settled()).toBeNull()
    await vi.advanceTimersByTimeAsync(1)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err as InstanceType<typeof gm.GraphRequestError>
    expect(err).toBeInstanceOf(gm.GraphRequestError)
    expect(err.status).toBe(503)
    expect(err.code).toBe('unknown')
    expect(err.message).not.toContain(MARKER)
    expect(cancelled).toBe(true)
    expect(sendPosts).toBe(1)
  })

  it('5xx body that arrives in pieces within the limit still yields its error.code', async () => {
    await freshModule()
    const parts = ['{"error":{"code":"Service', 'Unavailable","message":"x"}}']
    const slow = () =>
      new ReadableStream<Uint8Array>({
        async pull(c) {
          const p = parts.shift()
          if (p === undefined) {
            c.close()
            return
          }
          await new Promise((r) => setTimeout(r, 2_000))
          c.enqueue(new TextEncoder().encode(p))
        },
      })
    stubFetch({ send: () => Promise.resolve(new Response(slow(), { status: 503 })) })
    const run = startSend(PLAIN)
    await vi.advanceTimersByTimeAsync(4_100)
    const out = run.settled()
    expect(out?.ok).toBe(false)
    const err = (out as { err: unknown }).err as InstanceType<typeof gm.GraphRequestError>
    expect(err.status).toBe(503)
    expect(err.code).toBe('ServiceUnavailable')
  })
})
