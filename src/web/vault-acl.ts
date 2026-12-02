// Per-secret reader allowlist for the vault (VAULTSZELES826, phase F0).
//
// F0 is AUDIT ONLY. Nothing here blocks a read: the route logs what the
// allowlist WOULD decide, so the seven-day log answers "who reads what" with
// measured rows instead of the skill_usage approximation the plan started
// from. Enforcement (403 for an agent principal that is not listed) is phase
// F2 and arrives behind a registry switch whose CODE default stays 'audit'.
//
// The allowlist lives in store/vault-acl.json, NOT inside the encrypted
// vault.json: it is not a secret, the dashboard must read and edit it without
// the master key, and every vault.json write goes through the master-key path
// (VAULTUJKULCS822). Shape: { "<secret-id>": ["agent-id", ...] }. An id with
// no entry, or an empty list, means "no agent may read it" once F2 enforces --
// a missing right shows up as one 403 line and is fixed with one click, an
// extra right shows up nowhere.
//
// Known limit, stated in the plan: the file is writable by the same OS user
// every agent runs as, so an agent could list itself. F2 adds a change log and
// a notification for that; the OS-user split (F3 prerequisite) closes it.
import { existsSync, readFileSync } from 'node:fs'
import type http from 'node:http'
import { join } from 'node:path'
import { STORE_DIR } from '../config.js'
import { logger } from '../logger.js'
import { getEffectiveSettingValue } from '../settings-store.js'
import { callerLabel } from './admin-switch.js'
import { AGENT_SEND_KEY_MAX_LEN, resolveAgentSendKey } from './agent-send-keys.js'
import type { RouteContext } from './routes/types.js'

export const VAULT_ACL_PATH = join(STORE_DIR, 'vault-acl.json')

export type VaultAcl = Record<string, string[]>

// Missing file = empty allowlist. A malformed file is ALSO an empty allowlist
// (plus a warning), never a throw: a broken ACL must not take the vault route
// down with it, and in F0 an empty list changes nothing anyway.
export function readVaultAcl(path: string = VAULT_ACL_PATH): VaultAcl {
  if (!existsSync(path)) return {}
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf-8'))
  } catch (err) {
    logger.warn({ path, err: (err as Error).message }, 'vault-acl: unreadable or malformed, treating as empty')
    return {}
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    logger.warn({ path }, 'vault-acl: top level is not an object, treating as empty')
    return {}
  }
  const acl: VaultAcl = Object.create(null)
  for (const [id, agents] of Object.entries(raw as Record<string, unknown>)) {
    if (!Array.isArray(agents)) continue
    acl[id] = agents.filter((a): a is string => typeof a === 'string' && a.trim().length > 0).map(a => a.trim())
  }
  return acl
}

// The principal is the NAME of who asked, never a credential. 'token' has no
// name by design: the shared dashboard token is one credential for everyone,
// which is the very gap this plan closes. Phase F1 adds { kind: 'agent' }.
export function principalOf(auth: RouteContext['auth']): { kind: string; principal: string } {
  if (!auth) return { kind: 'none', principal: 'none' }
  switch (auth.kind) {
    case 'session': return { kind: 'session', principal: auth.user ?? 'session' }
    case 'device': return { kind: 'device', principal: auth.device ?? 'device' }
    case 'federation': return { kind: 'federation', principal: auth.peer ?? 'federation' }
    // A sub-agent's OWN token (agent-tokens.ts) is the authenticated agent
    // principal phase F1 reserved the 'agent' kind for; the shared token stays
    // the nameless owner lane.
    case 'token': return auth.tokenAgent ? { kind: 'agent', principal: auth.tokenAgent } : { kind: 'token', principal: 'token' }
    default: {
      // Forward-compatible with the F1 'agent' kind without widening the union
      // here: an unknown kind carrying an `agent` name is reported as such.
      const a = auth as { kind: string; agent?: string }
      return { kind: a.kind, principal: a.agent ?? a.kind }
    }
  }
}

// What the allowlist decides for this read. Only an AGENT principal is ever
// subject to it (owner lanes -- token, session, device -- pass in F2 too, the
// plan says so explicitly); the verdict is still computed and logged for every
// kind so the audit rows are uniform.
export type VaultAclVerdict = 'owner-lane' | 'allowed' | 'not-listed' | 'no-acl'

// Own-property lookup only: an id like '__proto__' or 'constructor' must not reach Object.prototype.
function listedFor(acl: VaultAcl, id: string): string[] | undefined {
  return Object.prototype.hasOwnProperty.call(acl, id) && Array.isArray(acl[id]) ? acl[id] : undefined
}

export function evaluateVaultRead(id: string, auth: RouteContext['auth'], acl: VaultAcl): VaultAclVerdict {
  const { kind, principal } = principalOf(auth)
  if (kind !== 'agent') return 'owner-lane'
  const listed = listedFor(acl, id)
  if (!listed || listed.length === 0) return 'no-acl'
  return listed.includes(principal) ? 'allowed' : 'not-listed'
}

// D1 (1): the switch, read where the Settings page writes it: the registry value (store/config-overrides.json, then .env,
// then the default 'audit'), read fresh on every call. 'enforce' in the dashboard's process environment also enforces, so
// a strict environment cannot be undone from the Settings page. Only the exact value 'enforce' enforces.
export type VaultAclMode = 'audit' | 'enforce'
export function vaultAclMode(env: NodeJS.ProcessEnv = process.env): VaultAclMode {
  if ((env.VAULT_ACL_MODE ?? '').trim() === 'enforce') return 'enforce'
  return String(getEffectiveSettingValue('VAULT_ACL_MODE')).trim() === 'enforce' ? 'enforce' : 'audit'
}

// VAULTSZELES826 PR-A: how a sub-agent's OWN token (auth.tokenAgent) is held to the allowlist. 'enforce' (the code
// default, today's behaviour): only the ids store/vault-acl.json lists for it. 'audit': the observation week before the
// list exists -- every read passes and is logged with its verdict, so the list can be proposed from measured rows. The
// floor (isAgentReadableDecodedVaultId) holds in both. Only the exact value 'audit' loosens, and the key is
// overrides-only with a `loosens` rule: the owner sets it in Settings, a .env line or the shared token cannot.
// 'enforce' in the dashboard's process environment always wins, so a strict environment cannot be undone from Settings.
export type AgentVaultMode = 'audit' | 'enforce'
export function agentVaultMode(env: NodeJS.ProcessEnv = process.env): AgentVaultMode {
  if ((env.VAULT_ACL_AGENT_MODE ?? '').trim() === 'enforce') return 'enforce'
  return String(getEffectiveSettingValue('VAULT_ACL_AGENT_MODE')).trim() === 'audit' ? 'audit' : 'enforce'
}

// Vault ids a sub-agent token may never read, whatever the allowlist or the agent mode says: the vault's own
// sub-resources (bindings, scan, sync, import, resolve) and every SSH id -- ssh-servers, ssh-keys and the ssh-key-<id>
// PRIVATE keys. Judged on the DECODED, lower-cased id, the string the route hands to getSecret(). A floor under the ACL.
export function isAgentReadableDecodedVaultId(id: string): boolean {
  const lc = id.trim().toLowerCase()
  if (!lc || lc.includes('/')) return false
  if (['bindings', 'scan', 'sync', 'import', 'resolve'].includes(lc)) return false
  if (lc.startsWith('ssh')) return false
  if (lc.startsWith(WEB_LOGIN_SECRET_PREFIX)) return false
  return true
}

// The same floor on a RAW path segment (the auth gate sees the undecoded url). Undecodable = not readable.
export function isAgentReadableVaultId(rawId: string): boolean {
  let id: string
  try { id = decodeURIComponent(rawId) } catch { return false }
  return isAgentReadableDecodedVaultId(id)
}

// The agent name a shared-token caller CLAIMS (X-Agent-Id). Self-asserted: it can attribute a read and
// let an honest caller be held to its allowlist, it cannot authenticate anyone. This is a trail and an
// access rule, NOT isolation: every agent runs as the same OS user and can read the master-key file.
export function claimedAgentOf(auth: RouteContext['auth']): string | null {
  if (!auth || auth.kind !== 'token') return null
  const a = typeof auth.agent === 'string' ? auth.agent.trim() : ''
  return a || null
}

// Card 646f3f37 (S1): how a value read proves WHO it is. The shared token alone names nobody, and X-Agent-Id is a
// self-claimed label; only a session, a device key, a federation peer, a sub-agent's own token or a valid per-agent
// X-Agent-Key (the key of agent-send-keys.ts, minted per agent) vouches for a name.
//   session | device | federation   the owner lanes, kept as their own label
//   agent_token                     a sub-agent's own dashboard token (it already says who it is)
//   signed                          a valid X-Agent-Key (and any X-Agent-Id claim names the same agent)
//   mismatch                        a valid X-Agent-Key whose agent differs from the X-Agent-Id claim
//   invalid                         an X-Agent-Key that is repeated, empty, oversized, unknown, expired or whose lookup threw
//   claimed_unsigned                no key, but an X-Agent-Id claim
//   bare                            no key and no claim: the nameless shared token
export type VaultReadSig = 'session' | 'device' | 'federation' | 'agent_token' | 'signed' | 'mismatch' | 'invalid' | 'claimed_unsigned' | 'bare'

const READ_KEY_HEADER = 'x-agent-key'

// Never returns, logs or throws the key: it goes only to resolveAgentSendKey, which hashes it. A key-store error is 'invalid'.
export function vaultReadSignature(req: http.IncomingMessage, auth: RouteContext['auth']): { sig: VaultReadSig; signedAgent?: string } {
  if (auth?.kind === 'session') return { sig: 'session' }
  if (auth?.kind === 'device') return { sig: 'device' }
  if (auth?.kind === 'federation') return { sig: 'federation' }
  if (auth?.kind === 'token' && auth.tokenAgent) return { sig: 'agent_token' }
  const headers = req.headers as Record<string, string | string[] | undefined> | undefined
  const value = headers?.[READ_KEY_HEADER]
  const rawHeaders: unknown = (req as { rawHeaders?: unknown }).rawHeaders
  const repeated = Array.isArray(rawHeaders)
    ? rawHeaders.reduce<number>((n, h, i) => (i % 2 === 0 && typeof h === 'string' && h.toLowerCase() === READ_KEY_HEADER ? n + 1 : n), 0) > 1
    : false
  const claimed = claimedAgentOf(auth)
  if (value === undefined && !repeated) return { sig: claimed ? 'claimed_unsigned' : 'bare' }
  if (repeated || typeof value !== 'string' || value.length === 0 || value.length > AGENT_SEND_KEY_MAX_LEN) return { sig: 'invalid' }
  try {
    const resolved = resolveAgentSendKey(value)
    if (!resolved) return { sig: 'invalid' }
    if (claimed && claimed !== resolved.agentId) return { sig: 'mismatch' }
    return { sig: 'signed', signedAgent: resolved.agentId }
  } catch {
    return { sig: 'invalid' }
  }
}

// Whether a verdict may read a value once signed reads are enforced.
export function vaultReadSigAllowed(sig: VaultReadSig): boolean {
  return sig === 'session' || sig === 'device' || sig === 'federation' || sig === 'agent_token' || sig === 'signed'
}

// The S1 switch, same pattern as vaultAclMode: 'enforce' in the process environment or in the registry setting
// (Settings page / .env) enforces; anything else, and the code default, is 'shadow'.
export type VaultSignedReadsMode = 'shadow' | 'enforce'
export function vaultSignedReadsMode(env: NodeJS.ProcessEnv = process.env): VaultSignedReadsMode {
  if ((env.VAULT_SIGNED_READS ?? '').trim() === 'enforce') return 'enforce'
  return String(getEffectiveSettingValue('VAULT_SIGNED_READS')).trim() === 'enforce' ? 'enforce' : 'shadow'
}

const readSigCounters = new Map<VaultReadSig, number>()
/** Per-process tally of the read verdicts since the dashboard started (the shadow-mode meter; bare and claimed_unsigned are the ones to watch). */
export function getVaultReadSigCounters(): Record<string, number> {
  return Object.fromEntries(readSigCounters)
}

// Whether this read is refused. Only in 'enforce', only for a caller that claims an agent, and only when
// the allowlist does not list that agent for the secret (no entry, an empty list, or another agent).
//
// A sub-agent's own token (auth.tokenAgent) is NOT governed by VAULT_ACL_MODE: that switch decides how far a
// self-asserted claim is trusted. The own token has its own switch, VAULT_ACL_AGENT_MODE (agentVaultMode above),
// enforce by default; the SSH/sub-resource floor binds it in both positions.
//
// Card 8bf2b58e (S2a): `signedAgent` is the agent a VALID X-Agent-Key belongs to (vaultReadSignature, verdict 'signed'; a
// service key names svc-<name>). A caller that is signed but sends no X-Agent-Id has no claim, and without this it would
// pass as nameless; it is judged by its signed name instead. When both exist they are the same name (a different claim is
// the 'mismatch' verdict, which carries no signedAgent). The tokenAgent branch above is unchanged.
// Merge 502aae6b: the fork's signedAgent keeps the 5th position (connectors.ts passes it there); upstream's agentMode
// moved to the 6th.
export function vaultReadRefused(
  id: string,
  auth: RouteContext['auth'],
  acl: VaultAcl,
  mode: VaultAclMode = vaultAclMode(),
  signedAgent?: string,
  agentMode: AgentVaultMode = agentVaultMode(),
): boolean {
  if (auth?.kind === 'token' && auth.tokenAgent) {
    // The floor holds in both agent modes: SSH material and the vault's own sub-resources are never an agent's.
    if (!isAgentReadableDecodedVaultId(id)) return true
    // Merge 502aae6b D2 (Brainy 11825): the fork rule, an agent principal is held to the allowlist in EVERY mode;
    // VAULT_ACL_AGENT_MODE=audit only labels the logged row, it never lets an unlisted read through.
    void agentMode
    const listed = listedFor(acl, id)
    return !listed || !listed.includes(auth.tokenAgent)
  }
  if (mode !== 'enforce') return false
  const claimed = claimedAgentOf(auth) ?? (signedAgent || null)
  if (!claimed) return false
  const listed = listedFor(acl, id)
  return !listed || !listed.includes(claimed)
}

// The allowlist's verdict for a name a caller claims (not the credential kind's lane).
function claimedVerdict(id: string, claimed: string, acl: VaultAcl): VaultAclVerdict {
  const listed = listedFor(acl, id)
  if (!listed || listed.length === 0) return 'no-acl'
  return listed.includes(claimed) ? 'allowed' : 'not-listed'
}

// The ONE audit line per value read. Fields: which secret, which credential
// kind, which principal, what the allowlist says, whether the secret existed,
// and the caller label. The VALUE is never passed in and never logged -- the
// function signature has no parameter for it on purpose.
//
// `caller` (card 053f4e66, F0.5) is the self-asserted X-Agent-Id, computed HERE
// from the request through the one sanitiser (callerLabel: capped, safe charset,
// 'unknown' when absent), so a caller of this function cannot hand in raw text.
// It exists ONLY to build the vault-acl allowlist proposal from the log. It is
// NEVER an authorization input: nothing reads it back, it never blocks, and the
// response is identical with and without the header. Anyone can send any label.
//
// `extra` (upstream, VAULT_ACL_MODE=enforce): which channel the read came
// through and whether the read was refused. Parameter order after the merge:
// (id, auth, found, req, acl, extra). `extra.sig` (card 646f3f37) is the signature verdict: the line carries the
// verdict string and, when signed, the agent the key belongs to -- never the key.
export function logVaultRead(
  id: string,
  auth: RouteContext['auth'],
  found: boolean,
  req: http.IncomingMessage,
  acl: VaultAcl = readVaultAcl(),
  extra: { channel?: 'value' | 'resolve'; refused?: boolean; sig?: { sig: VaultReadSig; signedAgent?: string } } = {},
): void {
  const { kind, principal } = principalOf(auth)
  const claimed = claimedAgentOf(auth)
  // The route computes the verdict once per request and passes it; a caller that does not gets it computed here.
  const verdict = extra.sig ?? vaultReadSignature(req, auth)
  readSigCounters.set(verdict.sig, (readSigCounters.get(verdict.sig) ?? 0) + 1)
  logger.info({
    event: 'vault-read',
    id,
    kind,
    principal,
    caller: callerLabel(req),
    acl: claimed ? claimedVerdict(id, claimed, acl) : evaluateVaultRead(id, auth, acl),
    mode: vaultAclMode(),
    // How a sub-agent's own token was judged (PR-A). In 'audit' an agent row with acl 'no-acl' / 'not-listed' and
    // refused:false is a read that 'enforce' would refuse: the week's list is proposed from exactly these rows.
    agent_mode: agentVaultMode(),
    claimed,
    channel: extra.channel ?? 'value',
    refused: extra.refused === true,
    found,
    sig: verdict.sig,
    ...(verdict.sig === 'signed' && verdict.signedAgent ? { signed_agent: verdict.signedAgent } : {}),
  }, 'vault: secret value read')
}

// SSH private keys live in the vault as `ssh-key-<id>` and are consumed ONLY in-process by
// the SSH feature (routes/vault-ssh-keys.ts). No generic path may hand one out: not the
// value route, not a binding (env var / header), not the runtime resolvers. One predicate,
// so the concept is closed at every writer, not at one endpoint (Samu, #1512 review).
// The two .mjs resolvers cannot import TypeScript and carry the same one-line check.
export function isSshPrivateKeyId(id: string): boolean {
  return id.trim().startsWith('ssh-key-')
}

// VAULTLOGIN1112: a web login's password lives in the vault as `web-login-<id>` and is used ONLY in-process, by the
// filler (vault-web-login.ts), which types it into the agent's browser. Like an SSH private key, no generic path hands
// it out or lets it be written: not the value route, not resolve, not a binding, not the generic write routes. The two
// .mjs resolvers carry the same one-line check.
export const WEB_LOGIN_SECRET_PREFIX = 'web-login-'
export function isWebLoginSecretId(id: string): boolean {
  return id.trim().toLowerCase().startsWith(WEB_LOGIN_SECRET_PREFIX)
}
