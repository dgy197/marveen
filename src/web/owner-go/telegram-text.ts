// Card 9f6ad95a (owner-button GO), node N2a: the texts the owner reads about a
// relayed_go approval. Scope and out_of_scope are shown WHOLE and verbatim (the
// payload parser already refused hidden characters and too long texts); nothing
// is ever cut and the requester's free description is never shown. Pure.

import { CREDIT_GATE_CHANGED_OUTCOME } from '../approval-telegram-text.js'
import { RELAYED_GO_RECIPIENT, type RelayedGoPayload } from './payload.js'

function when(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toLocaleString('hu-HU', { timeZone: 'Europe/Budapest' })
}

// Identifying fields only: nothing in them may forge a line.
function visible(s: string): string {
  return s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '?')
}

export function buildRelayedGoApprovalText(
  payload: RelayedGoPayload,
  meta: { agentId: string; shortId: string; hash16: string; timeoutAt: number | null },
): string {
  return [
    `[JÓVÁHAGYÁS KELL] ${visible(meta.agentId)} (önbevallott) | relayed_go`,
    `Címzett: ${RELAYED_GO_RECIPIENT}`,
    `Érvényesség: ${payload.valid_minutes} perc a gombnyomástól`,
    '',
    'Mit szabad:',
    payload.scope,
    '',
    'Mit nem:',
    payload.out_of_scope,
    '',
    `Kérés: ${visible(meta.shortId)}, tartalom-hash: ${visible(meta.hash16)}`,
    `Lejárat: ${meta.timeoutAt != null ? when(meta.timeoutAt) : 'nincs'}`,
    'A Jóváhagyás gomb azonnal elküldi a GO-t.',
  ].join('\n')
}

/** Sent WITHOUT buttons: no payload, no free text. It cannot be decided validly, it only holds the pending slot. */
export function buildRelayedGoPlainText(meta: { agentId: string; id: string; timeoutAt: number | null }): string {
  return [
    `[JÓVÁHAGYÁS KELL] ${visible(meta.agentId)} (önbevallott) | relayed_go`,
    `Gazda-GO kérés (id: ${visible(meta.id)}).`,
    'Gomb nélkül ment ki, ezért így nem dönthető el: GO-t csak a gazda Telegram-gombja küld.',
    'Új kéréshez ezt előbb el kell utasítani, vagy meg kell várni a lejáratát.',
    `Lejárat: ${meta.timeoutAt != null ? when(meta.timeoutAt) : 'nincs'}`,
  ].join('\n')
}

/** The outcome line under a button message the owner just decided: what really happened. */
export function formatRelayedGoOutcomeText(a: {
  status: 'approved' | 'rejected'
  resolvedAt: number
  sent: boolean
  reason?: string | undefined
}): string {
  const at = `${when(a.resolvedAt)} (Budapest)`
  if (a.status === 'rejected') return `❌ Elutasítva: ${at}. GO nem ment el.`
  if (a.sent) return `✅ Jóváhagyva: ${at}. A GO elment (címzett: ${RELAYED_GO_RECIPIENT}).`
  return `⚠️ Jóváhagyva: ${at}. A GO NEM ment el (ok: ${a.reason ?? 'ismeretlen'}). Új kérés kell.`
}

/** The outcome line for a press on a request that was ALREADY decided. It never sends anything. */
export function formatRelayedGoAlreadyResolvedText(a: {
  status: 'approved' | 'rejected'
  resolvedAt: number
  byButton: boolean
  consumed: boolean
  changed: boolean
}): string {
  if (a.changed) return CREDIT_GATE_CHANGED_OUTCOME
  const at = `${when(a.resolvedAt)} (Budapest)`
  const lead = a.byButton ? '' : 'Már eldöntve, nem gombbal: '
  if (a.status === 'rejected') return `${lead}❌ Elutasítva: ${at}.`
  if (!a.byButton) return `${lead}✅ Jóváhagyva: ${at}. GO-t csak a gazda gombja küld, ez a jóváhagyás nem küld.`
  return a.consumed
    ? `✅ Jóváhagyva: ${at}. A GO egyszer már elment, újra nem megy.`
    : `✅ Jóváhagyva: ${at}. A GO NEM ment el. Új kérés kell.`
}
