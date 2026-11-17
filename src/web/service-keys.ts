// Service keys (card 8bf2b58e, S2a): identities for the callers that are not agents (the voice gate, the invoice
// archive, the scheduler). Each name N in the owner-only setting VAULT_SERVICE_KEYS gets the principal `svc-N`, the SAME
// agent_send_keys row and the SAME key file format as an agent ("X-Agent-Key: <key>\n", 0600, in store/.agent-keys/),
// so a read signed with it resolves to `svc-N` in the vault audit line (sig: signed, signed_agent: svc-N).
//
// The key is minted and written by provisionAgentSendKey (agent-process.ts): the one safe writer with the parent-chain,
// dir and file checks. This module only decides WHEN: at dashboard start, a listed service whose key file is missing or
// does not hold a live key gets one; a valid key is left alone (no rotation, a replacement is a deliberate re-mint). A
// name removed from the list has its keys revoked; its file is left where it is (no deletion). The key is never
// logged: the only line is `service key ready: svc-<name>`.
//
// Same-user caveat as every agent key: a process of the same OS user can read the file. This gives a non-agent caller a
// name in the audit trail and a handle for the allowlist, not isolation.
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from 'node:fs'
import { MAIN_AGENT_ID, MESSAGE_SENDER_AUTH, type MessageSenderAuthMode } from '../config.js'
import { parseServiceKeyNames } from '../config-registry.js'
import { getDb } from '../db.js'
import { logger } from '../logger.js'
import { getEffectiveSettingValue } from '../settings-store.js'
import { listAllAgentNames } from './agent-config.js'
import { AGENT_KEYS_DIR, agentKeyFilePath, agentSendKeysEnabled, provisionAgentSendKey } from './agent-process.js'
import { resolveAgentSendKey, revokeAgentSendKey } from './agent-send-keys.js'
import { SERVICE_PRINCIPAL_PREFIX } from './sanitize.js'

// The prefix lives in sanitize.ts so the agent id validators can refuse it
// without an import cycle; re-exported to keep this module's public surface.
export { SERVICE_PRINCIPAL_PREFIX }

export function servicePrincipal(name: string): string {
  return `${SERVICE_PRINCIPAL_PREFIX}${name}`
}

const KEY_FILE_MAX_BYTES = 256
const KEY_LINE_RE = /^X-Agent-Key: ([A-Za-z0-9_.~-]{1,128})\n?$/

/**
 * The key a service key file holds, or null. Opened O_NOFOLLOW and judged on the open descriptor: a regular file of this
 * uid, no group/other bits, one link, at most 256 bytes, exactly one header line. Never throws, never returns the path.
 */
function readServiceKeyFile(path: string): string | null {
  let fd: number
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
  } catch {
    return null
  }
  try {
    const st = fstatSync(fd)
    if (!st.isFile() || st.nlink !== 1 || st.size === 0 || st.size > KEY_FILE_MAX_BYTES) return null
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return null
    if ((st.mode & 0o077) !== 0) return null
    const buf = Buffer.alloc(st.size)
    const n = readSync(fd, buf, 0, st.size, 0)
    const m = KEY_LINE_RE.exec(buf.subarray(0, n).toString('latin1'))
    return m ? m[1] : null
  } catch {
    return null
  } finally {
    try { closeSync(fd) } catch { /* already closed */ }
  }
}

export interface EnsureServiceKeysResult {
  /** Principals whose key file holds a live key after this call (kept or freshly minted). */
  ready: string[]
  /** Subset of `ready` that was minted by this call. */
  minted: string[]
  /** Listed names refused because a real agent has the id svc-<name>. */
  refused: string[]
  /** Principals revoked because their name left the list. */
  revoked: string[]
  /** Principals whose key could not be provisioned (nothing is left behind: the writer revokes a hash it could not deliver). */
  failed: string[]
}

export interface EnsureServiceKeysOptions {
  /** The listed names; default: the registry setting VAULT_SERVICE_KEYS. null (an unparseable list) means do nothing. */
  names?: string[] | null
  dir?: string
  root?: string
  mode?: MessageSenderAuthMode
  /** The ids of the real agents (the collision check); default: the agents/ directory plus the main agent. */
  agentIds?: () => string[]
}

function configuredNames(): string[] | null {
  return parseServiceKeyNames(String(getEffectiveSettingValue('VAULT_SERVICE_KEYS') ?? ''))
}

function realAgentIds(): Set<string> {
  const ids = new Set<string>([MAIN_AGENT_ID])
  try { for (const n of listAllAgentNames()) ids.add(n) } catch { /* no agents dir: only the main agent */ }
  return ids
}

/**
 * Make every listed service ready and revoke the ones that left the list. Called once at dashboard start; safe to call
 * again (a valid key is kept). Never throws: a failure is a warning, the caller (boot) goes on. With MESSAGE_SENDER_AUTH
 * off the whole key feature is inert and so is this.
 */
export function ensureServiceKeys(opts: EnsureServiceKeysOptions = {}): EnsureServiceKeysResult {
  const result: EnsureServiceKeysResult = { ready: [], minted: [], refused: [], revoked: [], failed: [] }
  const mode = opts.mode ?? MESSAGE_SENDER_AUTH
  if (!agentSendKeysEnabled(mode)) return result
  const dir = opts.dir ?? AGENT_KEYS_DIR
  try {
    const names = opts.names !== undefined ? opts.names : configuredNames()
    if (names === null) {
      // A malformed list: act on nothing (a half-read list would revoke live keys).
      logger.warn('service keys: VAULT_SERVICE_KEYS is malformed, nothing changed')
      return result
    }
    const agents = opts.agentIds ? new Set(opts.agentIds()) : realAgentIds()
    const wanted = new Set<string>()
    for (const name of names) {
      const principal = servicePrincipal(name)
      if (agents.has(principal)) {
        // An agent named svc-<name> shares the row and the file: it must not be able to rotate or read the service key.
        logger.warn(`service key refused: ${principal} is the id of an agent`)
        result.refused.push(principal)
        continue
      }
      wanted.add(principal)
      try {
        const path = agentKeyFilePath(principal, dir)
        const held = readServiceKeyFile(path)
        const live = held !== null ? resolveAgentSendKey(held) : null
        if (live && live.agentId === principal && live.which === 'current') {
          result.ready.push(principal)
        } else {
          provisionAgentSendKey(principal, dir, opts.root, mode)
          result.ready.push(principal)
          result.minted.push(principal)
        }
        logger.info(`service key ready: ${principal}`)
      } catch (err) {
        result.failed.push(principal)
        logger.warn({ principal, err: err instanceof Error ? err.message : 'unknown' }, 'service key provisioning failed')
      }
    }
    // A name that left the list: revoke its keys, leave the file. Only svc- rows that no real agent owns.
    const rows = getDb().prepare("SELECT agent_id FROM agent_send_keys WHERE substr(agent_id, 1, 4) = 'svc-'").all() as Array<{ agent_id: string }>
    for (const { agent_id } of rows) {
      if (wanted.has(agent_id) || agents.has(agent_id)) continue
      try {
        if (revokeAgentSendKey(agent_id)) {
          result.revoked.push(agent_id)
          logger.info(`service key revoked: ${agent_id}`)
        }
      } catch (err) {
        logger.warn({ principal: agent_id, err: err instanceof Error ? err.message : 'unknown' }, 'service key revoke failed')
      }
    }
  } catch (err) {
    logger.warn({ err: err instanceof Error ? err.message : 'unknown' }, 'service keys: ensure failed')
  }
  return result
}
