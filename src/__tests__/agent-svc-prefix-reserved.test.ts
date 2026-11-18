// Card 8bf2b58e S2b: the `svc-` id prefix is reserved for service send keys
// (service-keys.ts mints principal svc-<name> into the same agent_send_keys
// table and key dir as agents). A real agent created later under svc-x would
// re-mint and own that service identity at launch, so every path that
// introduces an agent id refuses the prefix: POST /api/agents, the single and
// fleet bundle imports, and the fleet-transfer validation.
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import { afterEach, describe, expect, it } from 'vitest'
import { PROJECT_ROOT } from '../config.js'
import { agentDir } from '../web/agent-config.js'
import { SERVICE_PRINCIPAL_PREFIX as FROM_SERVICE_KEYS } from '../web/service-keys.js'
import {
  SERVICE_PRINCIPAL_PREFIX, SERVICE_PREFIX_RESERVED_MESSAGE, isServicePrincipalId, sanitizeAgentName,
} from '../web/sanitize.js'
import type { RouteContext } from '../web/routes/types.js'

const { tryHandleAgents } = await import('../web/routes/agents.js')

describe('isServicePrincipalId', () => {
  it('refuses ids starting with the service prefix', () => {
    expect(isServicePrincipalId('svc-x')).toBe(true)
    expect(isServicePrincipalId('svc-hangkapu')).toBe(true)
    expect(isServicePrincipalId('SVC-X')).toBe(true)
  })

  it('accepts normal ids and ids that merely contain svc elsewhere', () => {
    for (const n of ['hangkapu', 'my-svc', 'svcx', 'svc', 'a-svc-b', 'tuzvedelem', '']) {
      expect(isServicePrincipalId(n)).toBe(false)
    }
  })

  it('catches the prefix after the same sanitization the create route applies', () => {
    expect(isServicePrincipalId(sanitizeAgentName('  SVC-Hang Kapu '))).toBe(true)
    expect(isServicePrincipalId(sanitizeAgentName('svc_x'))).toBe(false) // underscore stripped: "svcx"
  })

  it('shares one constant with service-keys.ts', () => {
    expect(SERVICE_PRINCIPAL_PREFIX).toBe('svc-')
    expect(FROM_SERVICE_KEYS).toBe(SERVICE_PRINCIPAL_PREFIX)
  })
})

describe('POST /api/agents refuses a svc- id with 400', () => {
  const NAMES = ['svc-x', 'svc-hangkapu']

  afterEach(() => {
    // Safety net only: a red run must not leave a scaffolded agent behind.
    for (const n of NAMES) rmSync(agentDir(n), { recursive: true, force: true })
  })

  async function create(name: string) {
    const out: { status: number; body: Record<string, unknown> | null } = { status: 0, body: null }
    const res = {
      setHeader() {},
      writeHead(status: number) { out.status = status; return res },
      end(chunk?: string) { if (chunk) out.body = JSON.parse(chunk) as Record<string, unknown> },
    }
    const payload = JSON.stringify({ name, description: 'probe', model: 'sonnet' })
    const req = Object.assign(Readable.from([Buffer.from(payload)]), { headers: { 'content-type': 'application/json' } })
    const url = new URL('http://localhost:3420/api/agents')
    // U1C502 fixture (D1, OWNERGATE4-1104): POST /api/agents answers the owner gate before it validates the name, and a
    // context with no auth is refused (403). This test is about the name validation, so the caller is an owner session.
    const handled = await tryHandleAgents(
      { req, res, path: url.pathname, method: 'POST', url, auth: { kind: 'session', user: 'owner' } } as unknown as RouteContext,
      join(PROJECT_ROOT, 'web'),
    )
    return { handled, out }
  }

  for (const name of NAMES) {
    it(`${name}: 400, names the reserved prefix, scaffolds nothing`, async () => {
      const { handled, out } = await create(name)
      expect(handled).toBe(true)
      expect(out.status).toBe(400)
      expect(out.body?.error).toBe(SERVICE_PREFIX_RESERVED_MESSAGE)
      expect(String(out.body?.error)).toContain('svc-')
      expect(existsSync(agentDir(name))).toBe(false)
    })
  }

  it('the case-folded form is refused too (the route sanitizes to lower case first)', async () => {
    const { out } = await create('SVC-X')
    expect(out.status).toBe(400)
  })
})

describe('the other id-introducing paths use the same helper', () => {
  const read = (rel: string) => readFileSync(join(import.meta.dirname, '..', rel), 'utf8')

  it('single and fleet bundle import refuse the prefix', () => {
    const src = read('web/agent-bundle.ts')
    expect(src).toMatch(/isServicePrincipalId\(name\)\) throw new Error\(SERVICE_PREFIX_RESERVED_MESSAGE\)/)
    expect(src).toMatch(/isServicePrincipalId\(name\)\) \{ skipped\.push\(\{ name, reason: SERVICE_PREFIX_RESERVED_MESSAGE \}\)/)
  })

  it('fleet-transfer validation refuses the prefix', () => {
    const src = read('web/fleet-transfer.ts')
    expect(src).toMatch(/isServicePrincipalId\(String\(agent\.name \?\? ''\)\)/)
  })
})
