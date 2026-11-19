import { join } from 'node:path'
import { readFileSync, appendFileSync } from 'node:fs'
import { PROJECT_ROOT } from '../config.js'
import { atomicWriteFileSync } from './atomic-write.js'
import { setStoreWriteActor } from '../store-watcher.js'
import { readContextGuardConfig, mergeContextGuardConfig } from './context-guard-store.js'
import { CONTEXT_PROFILE_AGENTS, CONTEXT_PROFILES, CONTEXT_PROFILE_FIELDS, matchedContextProfile } from '../context-guard-profiles.js'
import type { ContextGuardConfig } from '../context-guard.js'

// DEEPEXPIRY24 (card 24cb66ca): the server itself records when the DEEP context profile starts for the
// CONTEXT_PROFILE_AGENTS and puts the agent back on the LIGHT tuple after DEEP_TTL_MS, independent of the
// kontextus-profil.py state file. The record lives in its own sidecar (never in context-guard.json, so the PUT key
// set is unchanged and the fields cannot be set from a request body). No secret or auth data is stored or logged.

export const DEEP_TTL_MS = 8 * 3600 * 1000

const EXPIRY_PATH = join(PROJECT_ROOT, 'store', 'context-profile-expiry.json')
const LOG_PATH = join(PROJECT_ROOT, 'store', 'context-profile-expiry.log')

export type ExpiryEntry = { since: number; expiresAt: number; setBy: 'token' | 'owner' | 'adopted' }
type ExpiryMap = Record<string, ExpiryEntry>

function isEntry(v: unknown): v is ExpiryEntry {
  if (!v || typeof v !== 'object') return false
  const e = v as Record<string, unknown>
  return Number.isFinite(e.since) && Number.isFinite(e.expiresAt)
    && (e.setBy === 'token' || e.setBy === 'owner' || e.setBy === 'adopted')
}

/** Unreadable or corrupt sidecar = empty (fail-safe: at most one more window, never an endless DEEP). */
function readMap(): ExpiryMap {
  try {
    const parsed = JSON.parse(readFileSync(EXPIRY_PATH, 'utf-8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
    const out: ExpiryMap = {}
    for (const [k, v] of Object.entries(parsed)) if (isEntry(v)) out[k] = { since: v.since, expiresAt: v.expiresAt, setBy: v.setBy }
    return out
  } catch {
    return {}
  }
}

function writeMap(map: ExpiryMap): void {
  atomicWriteFileSync(EXPIRY_PATH, JSON.stringify(map, null, 2))
}

type LogEvent = 'set' | 'kept' | 'extended' | 'cleared' | 'adopted' | 'expired' | 'revert-failed'

function logEvent(event: LogEvent, agent: string, nowMs: number, extra: Record<string, unknown> = {}): void {
  try {
    appendFileSync(LOG_PATH, JSON.stringify({ ts: nowMs, event, agent, ...extra }) + '\n')
  } catch { /* the log must never break a PUT or the sweep */ }
}

export type PutDecision =
  | { action: 'set' | 'extended'; entry: ExpiryEntry }
  | { action: 'kept'; entry: ExpiryEntry }
  | { action: 'cleared'; entry: null }
  | { action: 'none'; entry: ExpiryEntry | null }

/**
 * What a successful PUT does to the record. `after` is the merged config the route just stored. A token PUT that
 * lands on a live DEEP record keeps its expiresAt; only the owner session opens a fresh window. An expired record
 * (the sweep has not run yet) counts as no record.
 */
export function decideOnPut(entry: ExpiryEntry | null, after: ContextGuardConfig, owner: boolean, nowMs: number): PutDecision {
  if (matchedContextProfile(after) !== 'mely') {
    return entry ? { action: 'cleared', entry: null } : { action: 'none', entry: null }
  }
  const fresh: ExpiryEntry = { since: nowMs, expiresAt: nowMs + DEEP_TTL_MS, setBy: owner ? 'owner' : 'token' }
  if (entry && nowMs < entry.expiresAt) {
    return owner ? { action: 'extended', entry: fresh } : { action: 'kept', entry }
  }
  return { action: 'set', entry: fresh }
}

export type SweepDecision = 'none' | 'expire' | 'clear' | 'adopt'

export function decideOnSweep(entry: ExpiryEntry | null, cfg: ContextGuardConfig, nowMs: number): SweepDecision {
  if (matchedContextProfile(cfg) !== 'mely') return entry ? 'clear' : 'none'
  if (!entry) return 'adopt'
  return nowMs >= entry.expiresAt ? 'expire' : 'none'
}

/** Called by the PUT route AFTER the gate and the merge succeeded. Never throws. */
export function recordProfilePut(
  name: string,
  after: ContextGuardConfig,
  opts: { owner: boolean; nowMs?: number },
): void {
  if (!CONTEXT_PROFILE_AGENTS.includes(name)) return
  const nowMs = opts.nowMs ?? Date.now()
  try {
    const map = readMap()
    const d = decideOnPut(map[name] ?? null, after, opts.owner, nowMs)
    if (d.action === 'none') return
    if (d.action === 'cleared') {
      delete map[name]
      writeMap(map)
    } else if (d.action !== 'kept') {
      map[name] = d.entry
      writeMap(map)
    }
    logEvent(d.action, name, nowMs, d.entry ? { since: d.entry.since, expiresAt: d.entry.expiresAt, setBy: d.entry.setBy } : {})
  } catch { /* bookkeeping must not fail the PUT */ }
}

/** Runner sweep step: put expired DEEP agents back on the LIGHT tuple (3 profile fields only), adopt untracked DEEP. */
export function expireDeepProfiles(nowMs: number): void {
  const map = readMap()
  let dirty = false
  for (const name of CONTEXT_PROFILE_AGENTS) {
    const entry = map[name] ?? null
    const cfg = readContextGuardConfig(name)
    const d = decideOnSweep(entry, cfg, nowMs)
    if (d === 'none') continue
    if (d === 'clear') {
      delete map[name]
      dirty = true
      logEvent('cleared', name, nowMs, { reason: 'not-mely' })
    } else if (d === 'adopt') {
      map[name] = { since: nowMs, expiresAt: nowMs + DEEP_TTL_MS, setBy: 'adopted' }
      dirty = true
      logEvent('adopted', name, nowMs, { expiresAt: nowMs + DEEP_TTL_MS })
    } else {
      try {
        const patch: Record<string, unknown> = {}
        for (const k of CONTEXT_PROFILE_FIELDS) patch[k] = CONTEXT_PROFILES.konnyu[k]
        setStoreWriteActor('context-guard-expiry')
        mergeContextGuardConfig(name, patch)
        delete map[name]
        dirty = true
        logEvent('expired', name, nowMs, { expiresAt: entry?.expiresAt })
      } catch (err) {
        logEvent('revert-failed', name, nowMs, { error: err instanceof Error ? err.message : String(err) })
      }
    }
  }
  if (dirty) {
    try { writeMap(map) } catch { /* retried next sweep */ }
  }
}
