import { describe, it, expect, beforeEach, vi } from 'vitest'

// Card a5756c0a: every approval text prints its time and zone label in the install zone (APP_TZ). The
// Europe/Budapest block holds the literal lines of the base commit (the texts must not change there), so it
// imports only names the base already exports.

const state = vi.hoisted(() => ({ tz: 'Europe/Budapest' }))

vi.mock('../config.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../config.js')>()
  return { ...real, get APP_TZ() { return state.tz } }
})

import {
  buildArticlePublishPlainText, buildCreditGateApprovalText, buildCreditGatePlainText, buildProdMergePlainText,
  formatArticlePublishAlreadyResolvedText, formatArticlePublishOutcomeText, formatCreditGateOutcomeText,
  formatOutcomeText, formatProdMergeAlreadyResolvedText, formatProdMergeOutcomeText,
} from '../web/approval-telegram-text.js'
import { formatGenericOutcomeText } from '../web/approval-generic-buttons.js'
import {
  buildRelayedGoApprovalText, buildRelayedGoPlainText, formatRelayedGoAlreadyResolvedText, formatRelayedGoOutcomeText,
} from '../web/owner-go/telegram-text.js'
import { relayedGoMessageText } from '../web/owner-go/payload.js'

const AT = Date.UTC(2026, 11, 23, 15, 45, 0) / 1000
const BP = '2026. 12. 23. 16:45:00'
const NY = '2026. 12. 23. 10:45:00'
const APPROVAL_ID = '0b9d2c4e-1111-4222-8333-444455556666'

const go = { kind: 'relayed_go', out_of_scope: 'no deploy', recipient: 'fejleszto', scope: 'merge', v: 1, valid_minutes: 60 } as never
const meta = { agentId: 'brainy', id: APPROVAL_ID, timeoutAt: AT }
const gateMeta = { agentId: 'brainy', category: 'credit_gate', shortId: 'abcd1234', hash16: '0123456789abcdef', timeoutAt: null }
const decided = { resolvedAt: AT, byButton: true, consumed: false, changed: false }

const calibration = {
  v: 1,
  kind: 'credit_gate_calibration',
  captured_at_lb: '2026-10-15T08:00:00Z',
  grants: [{ granted: '2026-10-10', expires: '2026-10-17', original_usd: '200.00', remaining_usd: '195.64' }],
  protected: { R: { remaining_usd: '3.63', expires: '2027-01-31' }, V: { remaining_usd: '10.00' } },
  screenshot: '/tmp/console.png',
} as never

const enforce = {
  v: 1,
  kind: 'credit_gate_enforce',
  grant_model_hash: 'ef'.repeat(32),
  mode: 'enforce',
  canary: {
    config_hash: 'ab'.repeat(32), model: 'claude-sonnet-5-5', budget_usd: '0.90', min_expected_usd: '0.10',
    node: 'N4b', cwd: '/tmp/work', prompt_sha256: 'cd'.repeat(32),
  },
} as never

const grantModel = {
  state: 'match' as const, grantUsd: '200.00', grantDays: [10], periodLbMs: AT * 1000, periodExpiresMs: (AT + 86400) * 1000,
  boundaryLeadH: 2, multiplier: null, gapChargeUsd: null, remainingUsd: null,
}

const incidentClear = { v: 1, kind: 'credit_gate_incident_clear', incident_event_id: 42 } as never

const reservationVoid = {
  v: 1,
  kind: 'credit_gate_reservation_void',
  reservation_id: '79b3dfa2-3d28-4736-8130-7f0da13d3b04',
  reservation: { kind: 'batch', caller: 'gold', amount_micro: '32819712', created_at_ms: '1794507240716' },
  authority: {
    run_id: 's2-fe4179f4-20261112', head: '10', attempts: '0', charged_micro: '0', reserved_micro: '0',
    ledger_sha256: '0123456789abcdef'.repeat(4),
  },
} as never

interface Case {
  name: string
  run: () => string
  budapest: string
  newYork: string
}

/** A case whose line differs between the two zones only by the time and the label. */
const c = (name: string, run: () => string, line: (time: string, label: string) => string): Case =>
  ({ name, run, budapest: line(BP, 'Budapest'), newYork: line(NY, 'New York') })
const expiry = (time: string): string => `Lejárat: ${time}`

const cases: Case[] = [
  c('buildRelayedGoApprovalText: expiry',
    () => buildRelayedGoApprovalText(go, { agentId: 'brainy', shortId: 'abcd1234', hash16: '0123456789abcdef', timeoutAt: AT }), expiry),
  c('buildRelayedGoPlainText: expiry', () => buildRelayedGoPlainText(meta), expiry),
  c('formatRelayedGoOutcomeText: approved, sent', () => formatRelayedGoOutcomeText({ status: 'approved', resolvedAt: AT, sent: true }),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A GO elment (címzett: fejleszto).`),
  c('formatRelayedGoAlreadyResolvedText: rejected',
    () => formatRelayedGoAlreadyResolvedText({ ...decided, status: 'rejected' }), (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  {
    name: 'relayedGoMessageText: validity end with the full zone name',
    run: () => relayedGoMessageText(go, APPROVAL_ID, AT),
    budapest: 'The owner approved this with the Telegram button. Valid until 2026-12-23 17:45:00 (Europe/Budapest).',
    newYork: 'The owner approved this with the Telegram button. Valid until 2026-12-23 11:45:00 (America/New_York).',
  },
  c('formatGenericOutcomeText: rejected', () => formatGenericOutcomeText('data_delete', 'rejected', AT, 30),
    (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  c('formatGenericOutcomeText: approved data_delete', () => formatGenericOutcomeText('data_delete', 'approved', AT, 30),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A törlés 30 percen belül, egyszer futhat le.`),
  c('formatGenericOutcomeText: approved other', () => formatGenericOutcomeText('other', 'approved', AT, 30),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A kérő egyszer használhatja fel.`),
  {
    name: 'buildCreditGateApprovalText: calibration capture time',
    run: () => buildCreditGateApprovalText(calibration, gateMeta),
    budapest: 'A képernyőkép legkorábbi ideje: 2026-10-15T08:00:00Z (Budapest: 2026. 10. 15. 10:00:00)',
    newYork: 'A képernyőkép legkorábbi ideje: 2026-10-15T08:00:00Z (New York: 2026. 10. 15. 4:00:00)',
  },
  {
    name: 'buildCreditGateApprovalText: enforce period',
    run: () => buildCreditGateApprovalText(enforce, { ...gateMeta, grantModel }),
    budapest: 'Mostani periódus (Budapest): 2026. 12. 23. 16:45:00 - 2026. 12. 24. 16:45:00',
    newYork: 'Mostani periódus (New York): 2026. 12. 23. 10:45:00 - 2026. 12. 24. 10:45:00',
  },
  c('buildCreditGateApprovalText: incident clear start',
    () => buildCreditGateApprovalText(incidentClear, { ...gateMeta, incident: { reason: 'r', atMs: AT * 1000 } }),
    (t, l) => `Az INCIDENT kezdete: 2026-12-23T15:45:00Z (${l}: ${t})`),
  {
    name: 'buildCreditGateApprovalText: reservation void creation time',
    run: () => buildCreditGateApprovalText(reservationVoid, gateMeta),
    budapest: 'Létrehozva (Budapest): 2026. 11. 12. 19:14:00',
    newYork: 'Létrehozva (New York): 2026. 11. 12. 13:14:00',
  },
  c('buildCreditGateApprovalText: expiry', () => buildCreditGateApprovalText(incidentClear, { ...gateMeta, timeoutAt: AT }), expiry),
  c('buildCreditGatePlainText: expiry', () => buildCreditGatePlainText({ ...meta, category: 'credit_gate' }), expiry),
  c('formatCreditGateOutcomeText: approved', () => formatCreditGateOutcomeText('approved', AT),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A kredit-kapu dolgozza fel, egyszer.`),
  c('formatCreditGateOutcomeText: rejected', () => formatCreditGateOutcomeText('rejected', AT),
    (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  c('buildProdMergePlainText: expiry', () => buildProdMergePlainText(meta), expiry),
  c('formatProdMergeOutcomeText: approved', () => formatProdMergeOutcomeText('approved', AT),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A merge indul, az eredményről külön üzenet jön.`),
  c('formatProdMergeOutcomeText: rejected', () => formatProdMergeOutcomeText('rejected', AT),
    (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  c('formatProdMergeAlreadyResolvedText: rejected', () => formatProdMergeAlreadyResolvedText({ ...decided, status: 'rejected' }),
    (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  c('formatProdMergeAlreadyResolvedText: not by button',
    () => formatProdMergeAlreadyResolvedText({ ...decided, status: 'approved', byButton: false }),
    (t, l) => `Már eldöntve, nem gombbal: ✅ Jóváhagyva: ${t} (${l}). Merge-et csak a gazda gombja indít, ez a jóváhagyás nem indítja.`),
  c('formatProdMergeAlreadyResolvedText: consumed',
    () => formatProdMergeAlreadyResolvedText({ ...decided, status: 'approved', consumed: true }),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A merge egyszer már elindult, újra nem indul.`),
  c('formatProdMergeAlreadyResolvedText: not consumed',
    () => formatProdMergeAlreadyResolvedText({ ...decided, status: 'approved' }),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A jóváhagyás még nincs felhasználva; ha a merge nem indult el, új kérés kell.`),
  c('buildArticlePublishPlainText: expiry', () => buildArticlePublishPlainText(meta), expiry),
  c('formatArticlePublishOutcomeText: approved', () => formatArticlePublishOutcomeText('approved', AT),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). Lapszabász egyszer, ezzel a committal élesítheti a cikket.`),
  c('formatArticlePublishOutcomeText: rejected', () => formatArticlePublishOutcomeText('rejected', AT),
    (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  c('formatArticlePublishAlreadyResolvedText: rejected',
    () => formatArticlePublishAlreadyResolvedText({ ...decided, status: 'rejected' }), (t, l) => `❌ Elutasítva: ${t} (${l}).`),
  c('formatArticlePublishAlreadyResolvedText: not by button',
    () => formatArticlePublishAlreadyResolvedText({ ...decided, status: 'approved', byButton: false }),
    (t, l) => `Már eldöntve, nem gombbal: ✅ Jóváhagyva: ${t} (${l}). Élesítést csak a gazda gombja engedélyez, ez a jóváhagyás nem használható.`),
  c('formatArticlePublishAlreadyResolvedText: consumed',
    () => formatArticlePublishAlreadyResolvedText({ ...decided, status: 'approved', consumed: true }),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). Az engedélyt már felhasználták, újra nem használható.`),
  c('formatArticlePublishAlreadyResolvedText: not consumed',
    () => formatArticlePublishAlreadyResolvedText({ ...decided, status: 'approved' }),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). Az engedély még nincs felhasználva, rövid ideig érvényes.`),
  c('formatOutcomeText: approved', () => formatOutcomeText('approved', AT),
    (t, l) => `✅ Jóváhagyva: ${t} (${l}). A levél 30 percen belül, egyszer küldhető el.`),
  c('formatOutcomeText: rejected', () => formatOutcomeText('rejected', AT), (t, l) => `❌ Elutasítva: ${t} (${l}).`),
]

beforeEach(() => {
  state.tz = 'Europe/Budapest'
})

describe('approval texts in Europe/Budapest (unchanged from the base)', () => {
  it.each(cases)('$name', ({ run, budapest }) => {
    expect(run().split('\n')).toContain(budapest)
  })
})

describe('approval texts in another install zone', () => {
  it.each(cases)('$name', ({ run, newYork }) => {
    state.tz = 'America/New_York'
    const text = run()
    expect(text.split('\n')).toContain(newYork)
    expect(text).not.toContain('Budapest')
  })
})
