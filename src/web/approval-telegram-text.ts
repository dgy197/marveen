// Owner-facing Telegram text for a BOUND email approval (card 345f34e2, N1b).
// Pure functions, no I/O: the caller (the notifier) decides whether the
// envelope is bound and what to send. Plain text, proper accents: this is
// outgoing copy, same house style as buildOwnerApprovalText in
// routes/approvals.ts.
//
// The owner approves a letter by reading it, so the text is shown WITHOUT
// truncation: when it does not fit one message it is split into numbered
// chunks, followed by one short final message that identifies the letter on
// its own (recipients, subject, short ids, expiry).
// BE-3: the notifier puts buttons ONLY under the single-message form (zero
// chunks): a chunk without buttons can be rewritten in the owner's chat before
// the decision, the button message cannot be edited without losing its buttons.
// A letter that needs chunks gets the plain, button-less notification instead.

import {
  CREDIT_GATE_TEXT_CHARS,
  type CalibrationPayload, type CanaryPayload, type CreditGatePayload, type EnforcePayload, type IncidentClearPayload,
  type ReservationVoidPayload, type SourceRevalidatePayload,
} from './credit-gate/approval-payload.js'
import { formatInstallTime, installZoneLabel } from './install-time.js'
import type { ProdMergePayload } from './owner-merge/approval-payload.js'
import type { DiffSummary, ModeEntry } from './owner-merge/repo-state.js'

// The view the notifier builds from the verified envelope. Declared here so
// this module does not depend on the envelope parser.
export interface EnvelopeView {
  to: string[]
  cc: string[]
  bcc: string[]
  text: string
  // The payload's subject. Shown ONLY if it is exactly the FIRST line of
  // `text` (everything before the first "\n"): the subject is not covered by
  // the content hash on its own, and the gate's extractor joins a subject that
  // comes first (the --subject flag before --body, a JSON payload's subject
  // field) to the body with one "\n". Anywhere else in the text it could be
  // any line of the body, so it is not shown at all. Even a first-line match
  // is shown as "the first line, the requester says it is the subject".
  subjectHint?: string
  htmlSha256?: string
  attachments?: { name: string; sha256: string; size?: number }[]
}

export interface BoundApprovalMeta {
  agentId: string
  // First 8 chars of the approval UUID.
  shortId: string
  // First 8 chars of the envelope content hash.
  hash8: string
  // Epoch seconds (approvals.timeout_at); null = no expiry.
  timeoutAt: number | null
  // How long after approval the letter may be sent (once).
  windowMinutes: number
}

export interface BoundMessageOpts {
  // Per-message budget in UTF-16 code units, already net of TEST_RUN_PREFIX
  // (the caller passes 4096 - TEST_RUN_PREFIX.length).
  limit: number
  // Headroom kept free for the outcome text the plugin appends later.
  reserve: number
}

export type BoundApprovalMessages = { chunks: string[]; final: string } | { unfit: true }

const HASH_PREFIX_LEN = 16

// Control, format and line/paragraph-separator characters (bidi overrides,
// zero-width, C0/C1, U+2028/U+2029) must not reach the owner's screen raw in
// any identifying line: a newline in a field would forge a line, a bidi
// override would reorder what is displayed. Shown as <U+XXXX> instead. The
// letter body itself is NOT passed through this (it is shown verbatim).
const UNSAFE_CHAR = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u

function visible(s: string): string {
  let out = ''
  for (const ch of s) {
    out += UNSAFE_CHAR.test(ch) ? `<U+${hex(ch)}>` : ch
  }
  return out
}

function hex(ch: string): string {
  return (ch.codePointAt(0) as number).toString(16).toUpperCase().padStart(4, '0')
}

function escapeNonAscii(s: string): string {
  let out = ''
  for (const ch of s) {
    out += (ch.codePointAt(0) as number) > 0x7f || UNSAFE_CHAR.test(ch) ? `<U+${hex(ch)}>` : ch
  }
  return out
}

function hasNonAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 0x7f) return true
  return false
}

function list(label: string, addrs: string[]): string {
  return `${label}: ${addrs.length > 0 ? addrs.map(visible).join(', ') : 'nincs'}`
}

// The first line of the hashed text, exactly as the extractor joined it:
// everything before the first "\n" (a "\r" stays part of the line).
function firstLine(text: string): string {
  const nl = text.indexOf('\n')
  return nl === -1 ? text : text.slice(0, nl)
}

// The match proves only that the hint is the text's first line, not that the
// line is a subject: when the body came first (MCP, --body before --subject)
// it is the body's first line. So the label names what is proven and who
// claims the rest.
function subjectLine(view: EnvelopeView): string {
  const hint = view.subjectHint
  if (typeof hint === 'string' && hint.length > 0 && hint === firstLine(view.text)) {
    return `Első sor (a kérő szerint tárgy): ${visible(hint)}`
  }
  return 'Tárgy: a levél szövegében szerepel (nem külön hitelesített mező)'
}

// Everything the owner needs to identify the letter, without the body.
function identityLines(view: EnvelopeView, meta: BoundApprovalMeta): string[] {
  const lines = [
    `[JÓVÁHAGYÁS KELL] ${meta.agentId} | email_send`,
    `Levél jóváhagyása (id: ${meta.shortId}, boríték: ${meta.hash8})`,
    list('Címzett', view.to),
    list('Cc', view.cc),
    list('Bcc', view.bcc),
    subjectLine(view),
  ]
  const html = view.htmlSha256
  const atts = view.attachments ?? []
  if (html || atts.length > 0) {
    if (html) lines.push(`HTML-törzs sha256: ${visible(html.slice(0, HASH_PREFIX_LEN))}`)
    for (const a of atts) {
      lines.push(`Melléklet: ${visible(a.name)} | sha256: ${visible(a.sha256.slice(0, HASH_PREFIX_LEN))}`)
    }
    lines.push('A HTML-törzs és a mellékletek tartalma itt nem látszik, csak az ujjlenyomatuk.')
  }
  const odd = [...view.to, ...view.cc, ...view.bcc].filter(
    a => hasNonAscii(a) || UNSAFE_CHAR.test(a),
  )
  if (odd.length > 0) {
    lines.push(
      `FIGYELEM: nem-ASCII vagy irányvezérlő karakter van a címben: ${odd.map(escapeNonAscii).join(', ')}`,
    )
  }
  return lines
}

function tailLines(meta: BoundApprovalMeta): string[] {
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  return [
    `Lejárat: ${expires}`,
    `Jóváhagyás után ${meta.windowMinutes} percig, egyszer küldhető el.`,
  ]
}

function chunkHeader(shortId: string, i: number, n: number): string {
  return `[JÓVÁHAGYÁS ${shortId} | ${i}/${n}]\n`
}

// Split `text` into bodies of at most `bodyLimit` UTF-16 units. Never cuts a
// surrogate pair; prefers a line break when one sits in the second half of the
// window. The bodies concatenate to exactly `text`.
function splitText(text: string, bodyLimit: number): string[] {
  const bodies: string[] = []
  let pos = 0
  while (pos < text.length) {
    let end = Math.min(pos + bodyLimit, text.length)
    if (end < text.length) {
      const last = text.charCodeAt(end - 1)
      const next = text.charCodeAt(end)
      if (last >= 0xd800 && last <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) end--
      const nl = text.lastIndexOf('\n', end - 1)
      if (nl >= pos && nl + 1 - pos >= bodyLimit / 2) end = nl + 1
    }
    bodies.push(text.slice(pos, end))
    pos = end
  }
  return bodies
}

export function buildBoundApprovalMessages(
  view: EnvelopeView,
  meta: BoundApprovalMeta,
  opts: BoundMessageOpts,
): BoundApprovalMessages {
  const { limit, reserve } = opts
  // Every identifying field is untrusted until proven otherwise (agent_id only
  // gets a "non-empty" check at the POST): sanitize once, use everywhere.
  meta = { ...meta, agentId: visible(meta.agentId), shortId: visible(meta.shortId), hash8: visible(meta.hash8) }
  const identity = identityLines(view, meta)
  const tail = tailLines(meta)

  // One message: the whole letter plus identification, with headroom left.
  const single = [
    ...identity,
    '--- A levél szövege ---',
    view.text,
    '--- A levél szövegének vége ---',
    ...tail,
  ].join('\n')
  if (single.length + reserve <= limit) return { chunks: [], final: single }

  // Chunked: find a digit width for the "i/n" counters that holds for the
  // resulting n (the header length depends on it, n depends on the header).
  let digits = 1
  let bodies: string[] = []
  for (;;) {
    const bodyLimit = limit - chunkHeader(meta.shortId, 10 ** digits - 1, 10 ** digits - 1).length
    if (bodyLimit < 2) return { unfit: true }
    bodies = splitText(view.text, bodyLimit)
    if (String(bodies.length).length <= digits) break
    digits++
  }
  const n = bodies.length
  const chunks = bodies.map((b, i) => chunkHeader(meta.shortId, i + 1, n) + b)
  const final = [
    ...identity,
    ...(n > 0 ? [`A levél teljes szövege az előző ${n} üzenetben van.`] : []),
    ...tail,
  ].join('\n')
  if (final.length > limit) return { unfit: true }
  return { chunks, final }
}

// --- Credit-gate approvals (card fec6335f, N2b) ---------------------------------
//
// The button message of a credit_gate_* approval shows the BOUND payload and
// nothing else from the requester: every line is a fixed label plus a field of
// the payload its content_hash approves (numbers exactly as the strict decimal
// strings the gate parses), the request's short id and the hash prefix, and
// for an incident clear the INCIDENT's reason and time from the gate's own
// event row. The action_description (free text) never appears. The
// requester's agent id is shown, but the route accepts only a bare id for these
// categories. Plain text, like every other approval message
// (sendTelegramMessage sets no parse_mode): nothing is markdown- or
// HTML-escaped. BE-3b LOW-3: every field goes through cgVisible(), which shows
// only printable ASCII and the Hungarian accented letters (the payload's own
// alphabet) and anything else as <U+XXXX>; a path that carries a non-ASCII
// letter also gets a line with every such letter escaped.

export interface CreditGateIncidentView {
  // credit_gate_events.reason of the transition that entered INCIDENT.
  reason: string
  // credit_gate_events.at (epoch ms).
  atMs: number
}

export interface CreditGateApprovalMeta {
  agentId: string
  category: string
  // First 8 chars of the approval UUID.
  shortId: string
  // First 16 chars of the content hash.
  hash16: string
  // Epoch seconds (approvals.timeout_at); null = no expiry.
  timeoutAt: number | null
  // Incident clear only: the gate's own event row; null/absent = not found.
  incident?: CreditGateIncidentView | null
  // Enforce only (card 40e03382, R2 MED-1): what the credit-gate config says NOW,
  // read by the caller. null/absent reads as unreadable: the text then claims nothing.
  grantModel?: EnforceConfigView | null
  // Reservation void only (card 77853600): the gate's own credit_reservations row,
  // read by the caller. null/absent = not found: the text then warns.
  reservationVoid?: ReservationVoidView | null
  // Source revalidate only (card 0d86326c): the ledger's own cursor row of the source,
  // read by the caller. null/absent = not found: the text then warns.
  sourceRevalidate?: SourceRevalidateView | null
}

// The ledger's own cursor row of the source the owner is asked to revalidate, as the
// button text shows it next to the payload's claims.
export interface SourceRevalidateView {
  status: string
  reason: string | null
  dev: string | null
  ino: string | null
  offset: number | string
  tail_sha256: string | null
}

// The gate's own row of the reservation the owner is asked to void, as the
// button text shows it next to the payload's claims.
export interface ReservationVoidView {
  status: string
  kind: string
  ref: string | null
  amount_micro: number | string
  caller: string
  created_at_ms: number | string
  // The gate's own reason on the row (stale, unknown_outcome, ...); null/absent = none stored.
  reason?: string | null
}

// The grant-model config as the enforce button's text shows it. `match` only when
// the config, read now, hashes to the payload's grant_model_hash -- the hash is
// what binds these values; any other state shows no value as bound.
export type EnforceConfigView =
  | {
      state: 'match'
      grantUsd: string
      grantDays: readonly number[]
      periodLbMs: number
      periodExpiresMs: number
      boundaryLeadH: number
      // null: the config has no reconstructed block.
      multiplier: string | null
      gapChargeUsd: string | null
      // null: the remaining cannot be computed now (pricing or rows unusable).
      remainingUsd: string | null
    }
  | { state: 'mismatch' }
  | { state: 'unreadable' }

// The outcome line of a request the press closed because its content changed
// after the button message went out (BE-3b LOW-2).
export const CREDIT_GATE_CHANGED_OUTCOME = '❌ A kérés tartalma megváltozott, elutasítva.'

const CG_ALLOWED_CHAR = new RegExp(`^[${CREDIT_GATE_TEXT_CHARS}]$`)

function cgVisible(s: string): string {
  let out = ''
  for (const ch of s) out += CG_ALLOWED_CHAR.test(ch) ? ch : `<U+${hex(ch)}>`
  return out
}

function installTimeOfStamp(stamp: string): string | null {
  const ms = Date.parse(stamp)
  return Number.isFinite(ms) ? formatInstallTime(Math.floor(ms / 1000)) : null
}

function calibrationLines(p: CalibrationPayload): string[] {
  const local = installTimeOfStamp(p.captured_at_lb)
  const lines = [
    'Kredit-kapu: Console-leolvasás (kalibráció) jóváhagyása',
    `A képernyőkép legkorábbi ideje: ${cgVisible(p.captured_at_lb)}${local ? ` (${installZoneLabel()}: ${local})` : ''}`,
    `Team-grantok (${p.grants.length} db):`,
  ]
  p.grants.forEach((g, i) => {
    lines.push(
      `${i + 1}. jóváírva ${cgVisible(g.granted)}, lejár ${cgVisible(g.expires)}: ` +
        `maradék ${cgVisible(g.remaining_usd)} USD / eredeti ${cgVisible(g.original_usd)} USD`,
    )
  })
  lines.push(
    `Védett R: maradék ${cgVisible(p.protected.R.remaining_usd)} USD, lejár ${cgVisible(p.protected.R.expires)}`,
    `Védett V: maradék ${cgVisible(p.protected.V.remaining_usd)} USD`,
    `Képernyőkép: ${cgVisible(p.screenshot)}`,
  )
  if (hasNonAscii(p.screenshot)) {
    lines.push(`FIGYELEM: nem-ASCII karakter az útvonalban: ${escapeNonAscii(p.screenshot)}`)
  }
  return lines
}

function canaryLines(p: CanaryPayload): string[] {
  const lines = [
    'Kredit-kapu: kanári-futás jóváhagyása',
    `Modell: ${cgVisible(p.model)}`,
    `Költségplafon: ${cgVisible(p.budget_usd)} USD`,
    `Várt minimum költés: ${cgVisible(p.min_expected_usd)} USD`,
    `Futtató-konfiguráció (hash): ${cgVisible(p.config_hash)}`,
    `Előtte-kalibráció (jóváhagyás-azonosító): ${cgVisible(p.before_calibration_id)}`,
    // BE-4b P6: the run this approval is for.
    `Node: ${cgVisible(p.node)}`,
    `Munkakönyvtár: ${cgVisible(p.cwd)}`,
    `Prompt (sha256 eleje): ${cgVisible(p.prompt_sha256.slice(0, 16))}`,
  ]
  if (hasNonAscii(p.cwd)) lines.push(`FIGYELEM: nem-ASCII karakter a munkakönyvtárban: ${escapeNonAscii(p.cwd)}`)
  return lines
}

// Card 40e03382: the one button of the grant_model calibration. The owner sees
// what the press binds: the config hash, enforce, the grant model's numbers
// (R2 MED-1: read from the config at render time, shown only when it still
// hashes to the payload's grant_model_hash) and the canary's terms.
function grantModelLines(view: EnforceConfigView | null | undefined): string[] {
  if (!view || view.state === 'unreadable') {
    return [
      'FIGYELEM: a kredit-kapu konfigurációja most nem olvasható (vagy nem grant-modell), ' +
        'ezért nem ellenőrizhető, mit nyit meg a gomb. Ne hagyd jóvá, kérj új gombot.',
    ]
  }
  if (view.state === 'mismatch') {
    return [
      'FIGYELEM: a kredit-kapu konfigurációja a kérés óta megváltozott, nem egyezik a gomb hash-ével. ' +
        'A gomb NEM azt nyitja meg, amit a konfiguráció most mutat. Ne hagyd jóvá, kérj új gombot.',
    ]
  }
  return [
    `Grant összege: ${cgVisible(view.grantUsd)} USD`,
    `Grant napjai (a hónap napja): ${cgVisible(view.grantDays.join(', '))}`,
    `Mostani periódus (${installZoneLabel()}): ${formatInstallTime(Math.floor(view.periodLbMs / 1000))} - ${formatInstallTime(Math.floor(view.periodExpiresMs / 1000))}`,
    `Periódushatár előrehozása: ${cgVisible(String(view.boundaryLeadH))} óra`,
    `Szorzó: ${view.multiplier === null ? 'nincs helyreállított blokk' : cgVisible(view.multiplier)}`,
    `Hézag-terhelés: ${view.gapChargeUsd === null ? 'nincs helyreállított blokk' : `${cgVisible(view.gapChargeUsd)} USD`}`,
    `Várt maradék a periódus elején: ${view.remainingUsd === null ? 'most nem számolható' : `${cgVisible(view.remainingUsd)} USD`}`,
  ]
}

function enforceLines(p: EnforcePayload, grantModel: EnforceConfigView | null | undefined): string[] {
  const c = p.canary
  const lines = [
    'Kredit-kapu: grant-modell bekapcsolása (enforce + kanári, egy gomb)',
    `Grant-modell hash: ${cgVisible(p.grant_model_hash)}`,
    `Üzemmód: ${cgVisible(p.mode)}`,
    ...grantModelLines(grantModel),
    'Kanári-futás (ugyanebből a jóváhagyásból indulhat):',
    `Modell: ${cgVisible(c.model)}`,
    `Költségplafon: ${cgVisible(c.budget_usd)} USD`,
    `Várt minimum költés: ${cgVisible(c.min_expected_usd)} USD`,
    `Futtató-konfiguráció (hash): ${cgVisible(c.config_hash)}`,
    `Node: ${cgVisible(c.node)}`,
    `Munkakönyvtár: ${cgVisible(c.cwd)}`,
    `Prompt (sha256 eleje): ${cgVisible(c.prompt_sha256.slice(0, 16))}`,
    'A konfiguráció bármilyen változása után új gomb kell.',
  ]
  if (hasNonAscii(c.cwd)) lines.push(`FIGYELEM: nem-ASCII karakter a munkakönyvtárban: ${escapeNonAscii(c.cwd)}`)
  return lines
}

function utcStampOfMs(ms: number): string {
  return new Date(ms).toISOString().replace(/\.[0-9]{3}Z$/, 'Z')
}

function incidentClearLines(p: IncidentClearPayload, incident: CreditGateIncidentView | null | undefined): string[] {
  const lines = ['Kredit-kapu: INCIDENT feloldása', `INCIDENT esemény: #${String(p.incident_event_id)}`]
  if (incident) {
    lines.push(
      `Az INCIDENT oka: ${cgVisible(incident.reason)}`,
      `Az INCIDENT kezdete: ${utcStampOfMs(incident.atMs)} (${installZoneLabel()}: ${formatInstallTime(Math.floor(incident.atMs / 1000))})`,
    )
  } else {
    lines.push('Az INCIDENT oka és kezdete: nem található a kapu eseménysorában')
  }
  lines.push('Csak ezt az okot oldja fel: ha más ok is nyitva van, az INCIDENT marad.')
  lines.push('A feloldás után a kapu csak egy új, a feloldás után készült, jóváhagyott kalibrációval nyithat.')
  return lines
}

// micro-USD (a strict decimal string) as USD with exactly 6 decimals, by integer math.
function microToUsd6(micro: string): string {
  const n = BigInt(micro)
  return `${String(n / 1_000_000n)}.${String(n % 1_000_000n).padStart(6, '0')}`
}

// Card 77853600: the owner voids one 'unknown' batch reservation. The text shows
// the payload's claims IN FULL (id, hashes) and, next to them, what the gate's own
// row says now; any difference (or a missing row) is a loud warning.
const GATE_ROW_REASON_RE = /^[a-z0-9_]{1,40}$/

function reservationVoidLines(p: ReservationVoidPayload, view: ReservationVoidView | null | undefined): string[] {
  const r = p.reservation
  const a = p.authority
  const createdLocal = formatInstallTime(Math.floor(Number(r.created_at_ms) / 1000))
  const lines = [
    'Kredit-kapu: foglalás érvénytelenítése (void)',
    `Foglalás azonosító: ${cgVisible(p.reservation_id)}`,
    `Összeg: ${microToUsd6(r.amount_micro)} USD`,
    `Hívó: ${cgVisible(r.caller)}, fajta: ${cgVisible(r.kind)}`,
    `Létrehozva (${installZoneLabel()}): ${createdLocal}`,
    `A kérő állítása, a kapu NEM ellenőrizte (RAG gyökér-hatóság főkönyve): kísérlet ${cgVisible(a.attempts)}, terhelt ${cgVisible(a.charged_micro)}, foglalt ${cgVisible(a.reserved_micro)}`,
    `A kérő szerint ehhez a futáshoz tartozik: ${cgVisible(a.run_id)}, főkönyv-fej: ${cgVisible(a.head)}. A kapu ezt nem tudja összekötni.`,
    `A kérő szerinti főkönyv sha256: ${cgVisible(a.ledger_sha256)}`,
  ]
  if (!view) {
    lines.push('FIGYELEM: a foglalás nem található a kapu saját sorai között. Ne hagyd jóvá, kérj új gombot.')
  } else {
    lines.push(`A kapu sora: státusz ${cgVisible(view.status)}, ref ${view.ref === null ? 'nincs' : cgVisible(view.ref)}`)
    // The gate's own reason, shown only if it has the shape of one; anything else is "ismeretlen".
    const gateReason = typeof view.reason === 'string' && GATE_ROW_REASON_RE.test(view.reason) ? view.reason : null
    lines.push(`A kapu saját oka: ${gateReason === null ? 'ismeretlen' : cgVisible(gateReason)}`)
    if (gateReason === 'unknown_outcome') {
      lines.push('FIGYELEM: nem ismert, hogy a kérés kiment-e a szolgáltatóhoz. Csak akkor hagyd jóvá, ha biztos vagy benne, hogy batch nem indult el.')
    }
    const diffs: string[] = []
    if (view.status !== 'unknown') diffs.push('státusz')
    if (view.ref !== null) diffs.push('ref')
    if (view.kind !== r.kind) diffs.push('fajta')
    if (String(view.amount_micro) !== r.amount_micro) diffs.push('összeg')
    if (view.caller !== r.caller) diffs.push('hívó')
    if (String(view.created_at_ms) !== r.created_at_ms) diffs.push('létrehozás ideje')
    if (diffs.length > 0) {
      lines.push(
        `FIGYELEM: a kapu sora eltér a kérésben állítottól (${diffs.join(', ')}). ` +
          `A kapu sora: fajta ${cgVisible(view.kind)}, összeg ${cgVisible(String(view.amount_micro))} micro, ` +
          `hívó ${cgVisible(view.caller)}, létrehozva ${cgVisible(String(view.created_at_ms))} ms. Ne hagyd jóvá, kérj új gombot.`,
      )
    }
  }
  lines.push(
    'Csak ezt az egy foglalást szabadítja fel (ok: owner_void). Azt, hogy nem ment ki belőle semmi, a kérő állítja, a kapu nem ellenőrizte. ' +
      'Ha nem vagy benne biztos, utasítsd el.',
  )
  return lines
}

// Card 0d86326c: the owner revalidates one usage source the ledger holds as broken
// ('replaced') because its device id changed. The text shows the payload's claims IN
// FULL and, next to them, the ledger's own cursor row now; any difference (or a
// missing row) is a loud warning. Whether the file really is the same one (inode,
// device id, bytes before the offset) is checked by the gate when it applies this.
function sourceRevalidateLines(p: SourceRevalidatePayload, view: SourceRevalidateView | null | undefined): string[] {
  const c = p.cursor
  const lines = [
    'Kredit-kapu: használati forrás újraérvényesítése',
    `Forrás: ${cgVisible(p.source)}`,
    `A tárolt kurzor (a kérő szerint): eszköz ${cgVisible(c.dev)}, inode ${cgVisible(c.ino)}, offset ${cgVisible(c.offset)} bájt`,
    `A tárolt kurzor utolsó bájtjainak sha256: ${cgVisible(c.tail_sha256)}`,
    `Az eszközazonosító most (a kérő szerint): ${cgVisible(p.current_dev)}`,
  ]
  if (!view) {
    lines.push('FIGYELEM: a forrás kurzora nem található a főkönyv sorai között. Ne hagyd jóvá, kérj új gombot.')
  } else {
    lines.push(`A főkönyv sora: státusz ${cgVisible(view.status)}, ok ${view.reason === null ? 'nincs' : cgVisible(view.reason)}`)
    const diffs: string[] = []
    if (view.status !== 'broken') diffs.push('státusz')
    if (view.reason !== 'replaced') diffs.push('ok')
    if (view.dev !== c.dev) diffs.push('eszköz')
    if (view.ino !== c.ino) diffs.push('inode')
    if (String(view.offset) !== c.offset) diffs.push('offset')
    if (view.tail_sha256 !== c.tail_sha256) diffs.push('tail-hash')
    if (diffs.length > 0) {
      lines.push(
        `FIGYELEM: a főkönyv sora eltér a kérésben állítottól (${diffs.join(', ')}). ` +
          `A főkönyv sora: eszköz ${view.dev === null ? 'nincs' : cgVisible(view.dev)}, inode ${view.ino === null ? 'nincs' : cgVisible(view.ino)}, ` +
          `offset ${cgVisible(String(view.offset))}. Ne hagyd jóvá, kérj új gombot.`,
      )
    }
  }
  lines.push(
    'Csak ezt az egy forrást engedi vissza (a kurzor eszközazonosítója frissül, az offset marad, az olvasás onnan folytatódik; semmit nem olvas újra az elejétől). ' +
      'A kapu a végrehajtáskor újra ellenőrzi: ugyanaz az inode, a most jelentett eszközazonosító, és az offset előtti bájtok egyeznek a tárolt hash-sel; ha bármi eltér, nem történik semmi. ' +
      'Ha nem tudod, miért változott az eszközazonosító (például lemez-átcsatolás), utasítsd el.',
  )
  return lines
}

/** The one button message of a bound credit-gate approval. */
export function buildCreditGateApprovalText(payload: CreditGatePayload, meta: CreditGateApprovalMeta): string {
  const body =
    payload.kind === 'credit_gate_calibration' ? calibrationLines(payload)
      : payload.kind === 'credit_gate_canary' ? canaryLines(payload)
        : payload.kind === 'credit_gate_enforce' ? enforceLines(payload, meta.grantModel)
          : payload.kind === 'credit_gate_reservation_void' ? reservationVoidLines(payload, meta.reservationVoid)
            : payload.kind === 'credit_gate_source_revalidate' ? sourceRevalidateLines(payload, meta.sourceRevalidate)
              : incidentClearLines(payload, meta.incident)
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  return [
    `[JÓVÁHAGYÁS KELL] ${cgVisible(meta.agentId)} | ${cgVisible(meta.category)}`,
    body[0] as string,
    `Kérés: ${cgVisible(meta.shortId)}, tartalom-hash: ${cgVisible(meta.hash16)}`,
    ...body.slice(1),
    `Lejárat: ${expires}`,
    'Jóváhagyás után a kredit-kapu dolgozza fel, egyszer.',
  ].join('\n')
}

/**
 * The plain notification of a credit-gate approval that goes out WITHOUT
 * buttons: no payload, no free text. Without the button no valid decision
 * exists for it (the gate accepts only owner:telegram:), so it says so.
 */
export function buildCreditGatePlainText(meta: { agentId: string; category: string; id: string; timeoutAt: number | null }): string {
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  return [
    `[JÓVÁHAGYÁS KELL] ${cgVisible(meta.agentId)} | ${cgVisible(meta.category)}`,
    `Kredit-kapu jóváhagyás (id: ${cgVisible(meta.id)}).`,
    'Gomb nélkül ment ki, ezért így érvényesen nem dönthető el: a kredit-kapu csak a Telegram-gombos döntést fogadja el.',
    `Lejárat: ${expires}`,
  ].join('\n')
}

/** The outcome line under a decided credit-gate button message. */
export function formatCreditGateOutcomeText(status: 'approved' | 'rejected', resolvedAt: number): string {
  const when = formatInstallTime(resolvedAt)
  if (status === 'approved') return `✅ Jóváhagyva: ${when} (${installZoneLabel()}). A kredit-kapu dolgozza fel, egyszer.`
  return `❌ Elutasítva: ${when} (${installZoneLabel()}).`
}

// --- prod_merge (card 4e0013c8, N5; spec D6, B2, B5) ---------------------------------------
//
// The owner's button message of a prod_merge request. It is built only from the
// canonical payload, the request's `requested` owner_merge_events row (who asked,
// and whether a sub-agent's own token said so) and the server's own git reading of
// base..tip (repo-state.ts, the hardened runner): never from the requester's
// description. The path names come from the tip, so they are foreign input: each
// goes through pmPath() -- a control character becomes U+FFFD, anything else
// outside the credit-gate alphabet <U+XXXX> (as cgVisible), at most
// PROD_MERGE_PATH_MAX characters -- so a newline cannot forge a line. Plain text,
// no parse_mode: `<` and `&` are shown as they are and mean nothing. When the
// whole text is longer than PROD_MERGE_TEXT_MAX the lists shrink (the summary line
// with the counts stays).

export const PROD_MERGE_TEXT_MAX = 3500
export const PROD_MERGE_LIST_MAX = 15
export const PROD_MERGE_PATH_MAX = 120
// The caps the lists are tried with, largest first.
const PROD_MERGE_LIST_CAPS = [PROD_MERGE_LIST_MAX, 10, 5, 3, 1, 0]

export interface ProdMergeTextSummary {
  // realpath of the server's PROJECT_ROOT
  repo: string
  // rev-list --count base..tip
  commits: number
  diff: DiffSummary
}

export interface ProdMergeRequester {
  agentId: string
  // true unless the `requested` event names this very agent's own token
  selfDeclared: boolean
}

export interface ProdMergeTextMeta {
  // First 8 chars of the approval UUID.
  shortId: string
  // First 16 chars of the content hash.
  hash16: string
  // Epoch seconds (approvals.timeout_at); null = no expiry.
  timeoutAt: number | null
}

// eslint-disable-next-line no-control-regex
const PM_CONTROL_CHAR = /^[\u0000-\u001f\u007f-\u009f]$/u

function pmPath(path: string): string {
  const pieces: string[] = []
  let total = 0
  for (const ch of path) {
    const piece = PM_CONTROL_CHAR.test(ch) ? '\uFFFD' : CG_ALLOWED_CHAR.test(ch) ? ch : `<U+${hex(ch)}>`
    pieces.push(piece)
    total += piece.length
  }
  if (total <= PROD_MERGE_PATH_MAX) return pieces.join('')
  let out = ''
  for (const piece of pieces) {
    if (out.length + piece.length > PROD_MERGE_PATH_MAX - 1) break
    out += piece
  }
  return `${out}…`
}

function pmList(items: string[], cap: number): string[] {
  const lines = items.slice(0, cap).map((s) => `- ${s}`)
  if (items.length > cap) lines.push(`+${items.length - cap} további`)
  return lines
}

function pmModeItems(entries: ModeEntry[]): string[] {
  return entries.map((e) => `${pmPath(e.path)} (${e.oldMode} -> ${e.newMode})`)
}

function pmShort(sha: string): string {
  return `${cgVisible(sha.slice(0, 12))} (${cgVisible(sha)})`
}

function prodMergeTextWithCap(
  payload: ProdMergePayload, summary: ProdMergeTextSummary, requester: ProdMergeRequester, meta: ProdMergeTextMeta, cap: number,
): string {
  const d = summary.diff
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  const lines = [
    `[JÓVÁHAGYÁS KELL] ${cgVisible(requester.agentId)} | prod_merge`,
    'Éles merge: csak fast-forward, az élő repó célágára',
    `Kérés: ${cgVisible(meta.shortId)}, tartalom-hash: ${cgVisible(meta.hash16)}`,
    `Kérő: ${cgVisible(requester.agentId)}${requester.selfDeclared ? ' (önbevallott)' : ''}`,
    `Repó: ${cgVisible(summary.repo)}, célág: ${cgVisible(payload.branch)}`,
    `Alap (base): ${pmShort(payload.base_sha)}`,
    `Cél (tip): ${pmShort(payload.tip_sha)}`,
    `Forrás-ref: ${pmPath(payload.source_ref)}`,
    `Commitok: ${summary.commits}, fájlok: ${d.files}, +${d.additions}/-${d.deletions} sor` +
      (d.binaryFiles > 0 ? `, bináris fájl: ${d.binaryFiles}` : ''),
  ]
  if (d.sensitive.length === 0) {
    lines.push('ÉLESEDIK A MERGE-KOR (build nélkül): nincs érzékeny út')
  } else {
    lines.push(`ÉLESEDIK A MERGE-KOR (build nélkül), érzékeny utak (${d.sensitive.length}):`, ...pmList(d.sensitive.map(pmPath), cap))
  }
  if (d.symlinks.length > 0) lines.push(`Symlink (${d.symlinks.length}):`, ...pmList(pmModeItems(d.symlinks), cap))
  if (d.modeChanges.length > 0) lines.push(`Mód-váltás, futtathatóság (${d.modeChanges.length}):`, ...pmList(pmModeItems(d.modeChanges), cap))
  if (d.gitlinks.length > 0) lines.push(`Gitlink (${d.gitlinks.length}):`, ...pmList(pmModeItems(d.gitlinks), cap))
  if (d.symlinks.length + d.modeChanges.length + d.gitlinks.length === 0) lines.push('Symlink, mód-váltás, gitlink: nincs')
  lines.push(
    'A build nem része: utána Gyuri futtatja.',
    `Lejárat: ${expires}`,
    'Jóváhagyás után a szerver egyszer merge-el, az eredményről külön üzenet jön.',
  )
  return lines.join('\n')
}

/** The one button message of a bound prod_merge approval (spec D6). */
export function buildProdMergeApprovalText(
  payload: ProdMergePayload, summary: ProdMergeTextSummary, requester: ProdMergeRequester, meta: ProdMergeTextMeta,
): string {
  let text = ''
  for (const cap of PROD_MERGE_LIST_CAPS) {
    text = prodMergeTextWithCap(payload, summary, requester, meta, cap)
    if (text.length <= PROD_MERGE_TEXT_MAX) return text
  }
  return text
}

/**
 * The plain notification of a prod_merge approval that goes out WITHOUT buttons:
 * no payload, no free text. Only the owner's button starts the merge, so this
 * one cannot be decided validly; it still holds the single pending slot (D8).
 */
export function buildProdMergePlainText(meta: { agentId: string; id: string; timeoutAt: number | null }): string {
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  return [
    `[JÓVÁHAGYÁS KELL] ${cgVisible(meta.agentId)} | prod_merge`,
    `Éles merge kérés (id: ${cgVisible(meta.id)}).`,
    'Gomb nélkül ment ki, ezért így nem indítható: a merge-et csak a gazda Telegram-gombja indítja.',
    'Új kéréshez ezt előbb el kell utasítani, vagy meg kell várni a lejáratát.',
    `Lejárat: ${expires}`,
  ].join('\n')
}

/** The outcome line under a prod_merge button message the owner just decided. */
export function formatProdMergeOutcomeText(status: 'approved' | 'rejected', resolvedAt: number): string {
  const when = formatInstallTime(resolvedAt)
  if (status === 'approved') return `✅ Jóváhagyva: ${when} (${installZoneLabel()}). A merge indul, az eredményről külön üzenet jön.`
  return `❌ Elutasítva: ${when} (${installZoneLabel()}).`
}

/**
 * The outcome line for a press on a prod_merge request that was ALREADY decided.
 * `byButton` is the owner-verified trace (isOwnerVerified), `consumed` whether the
 * one consume happened, `changed` whether the press closed it because its content
 * changed after the button message.
 */
export function formatProdMergeAlreadyResolvedText(a: {
  status: 'approved' | 'rejected'
  resolvedAt: number
  byButton: boolean
  consumed: boolean
  changed: boolean
}): string {
  if (a.changed) return CREDIT_GATE_CHANGED_OUTCOME
  const when = formatInstallTime(a.resolvedAt)
  const lead = a.byButton ? '' : 'Már eldöntve, nem gombbal: '
  if (a.status === 'rejected') return `${lead}❌ Elutasítva: ${when} (${installZoneLabel()}).`
  if (!a.byButton) return `${lead}✅ Jóváhagyva: ${when} (${installZoneLabel()}). Merge-et csak a gazda gombja indít, ez a jóváhagyás nem indítja.`
  return a.consumed
    ? `✅ Jóváhagyva: ${when} (${installZoneLabel()}). A merge egyszer már elindult, újra nem indul.`
    : `✅ Jóváhagyva: ${when} (${installZoneLabel()}). A jóváhagyás még nincs felhasználva; ha a merge nem indult el, új kérés kell.`
}

// --- article_publish (card fe3ed181, B2) ----------------------------------------------------
//
// The owner's button message of an article publish request: the server-worded headline ("Cikk élesítése: <title>
// (<key>), ág <branch> @ <7 hex>", checked against the payload by the route before this is built), shown through
// cgVisible so no odd character forges a line. Nothing else comes from the requester.

/** The one button message of a bound article_publish approval. */
export function buildArticlePublishApprovalText(headline: string, meta: ProdMergeTextMeta): string {
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  return [
    '[JÓVÁHAGYÁS KELL] lapszabasz | article_publish',
    cgVisible(headline),
    `Kérés: ${cgVisible(meta.shortId)}, tartalom-hash: ${cgVisible(meta.hash16)}`,
    `Lejárat: ${expires}`,
    'Jóváhagyás után Lapszabász pontosan ezt a commitot merge-elheti; ha az ág közben mozdul, az engedély nem használható.',
  ].join('\n')
}

/** The plain notification of an article_publish approval that goes out WITHOUT buttons: no payload, no free text. */
export function buildArticlePublishPlainText(meta: { agentId: string; id: string; timeoutAt: number | null }): string {
  const expires = meta.timeoutAt != null ? formatInstallTime(meta.timeoutAt) : 'nincs'
  return [
    `[JÓVÁHAGYÁS KELL] ${cgVisible(meta.agentId)} | article_publish`,
    `Cikk-élesítési kérés (id: ${cgVisible(meta.id)}).`,
    'Gomb nélkül ment ki, ezért így nem dönthető el: az élesítést csak a gazda Telegram-gombja engedélyezi.',
    `Lejárat: ${expires}`,
  ].join('\n')
}

/** The outcome line under an article_publish button message the owner just decided. */
export function formatArticlePublishOutcomeText(status: 'approved' | 'rejected', resolvedAt: number): string {
  const when = formatInstallTime(resolvedAt)
  if (status === 'approved') return `✅ Jóváhagyva: ${when} (${installZoneLabel()}). Lapszabász egyszer, ezzel a committal élesítheti a cikket.`
  return `❌ Elutasítva: ${when} (${installZoneLabel()}).`
}

/** The outcome line for a press on an article_publish request that was ALREADY decided (same inputs as the prod_merge one). */
export function formatArticlePublishAlreadyResolvedText(a: {
  status: 'approved' | 'rejected'
  resolvedAt: number
  byButton: boolean
  consumed: boolean
  changed: boolean
}): string {
  if (a.changed) return CREDIT_GATE_CHANGED_OUTCOME
  const when = formatInstallTime(a.resolvedAt)
  const lead = a.byButton ? '' : 'Már eldöntve, nem gombbal: '
  if (a.status === 'rejected') return `${lead}❌ Elutasítva: ${when} (${installZoneLabel()}).`
  if (!a.byButton) return `${lead}✅ Jóváhagyva: ${when} (${installZoneLabel()}). Élesítést csak a gazda gombja engedélyez, ez a jóváhagyás nem használható.`
  return a.consumed
    ? `✅ Jóváhagyva: ${when} (${installZoneLabel()}). Az engedélyt már felhasználták, újra nem használható.`
    : `✅ Jóváhagyva: ${when} (${installZoneLabel()}). Az engedély még nincs felhasználva, rövid ideig érvényes.`
}

// Outcome line the server returns and the plugin appends under the buttons'
// message. Same locale and zone as the request text.
export function formatOutcomeText(
  status: 'approved' | 'rejected',
  resolvedAt: number,
  windowMinutes = 30,
): string {
  const when = formatInstallTime(resolvedAt)
  if (status === 'approved') {
    return `✅ Jóváhagyva: ${when} (${installZoneLabel()}). A levél ${windowMinutes} percen belül, egyszer küldhető el.`
  }
  return `❌ Elutasítva: ${when} (${installZoneLabel()}).`
}
