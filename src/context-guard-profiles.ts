// PROFILE502 (card 84c912fd, fork-only): the narrow exception to the OWNERGATE3-1104 context-guard direction gate for
// scripts/kontextus-profil.py. That script switches the two Opus specialist agents between a LIGHT and a DEEP context
// profile with the shared token (at task start, at task end with --vege, and from the kontextus-profil-lejarat
// preCheck when a deep profile expires). Both directions are refused by contextGuardTokenRefusals (the values are
// neither switches turned on nor shipped defaults), so on the candidate every call would be 403.
//
// The exception is deliberately small:
//   - only the agents in CONTEXT_PROFILE_AGENTS (never the main agent, never another sub-agent);
//   - only a change whose every refused field is one of the three profile fields;
//   - and only when the three profile fields AFTER the change equal one of the two fixed profile tuples exactly.
// Any other field the request changes keeps the full upstream gate (it lands in the refusal list as before).
// The values mirror PROFILOK in scripts/kontextus-profil.py; a test pins that the two stay identical.

import type { ContextGuardConfig } from './context-guard.js'

export const CONTEXT_PROFILE_AGENTS: readonly string[] = Object.freeze(['tuzvedelem', 'paragrafus'])

export const CONTEXT_PROFILE_FIELDS = Object.freeze(['limitTokens', 'idleFlushTokens', 'idleMinutes'] as const)

type ProfileTuple = Readonly<Pick<ContextGuardConfig, 'limitTokens' | 'idleFlushTokens' | 'idleMinutes'>>

export const CONTEXT_PROFILES: Readonly<Record<'konnyu' | 'mely', ProfileTuple>> = Object.freeze({
  konnyu: Object.freeze({ limitTokens: 300_000, idleFlushTokens: 120_000, idleMinutes: 20 }),
  mely: Object.freeze({ limitTokens: null, idleFlushTokens: 450_000, idleMinutes: 90 }),
})

/** The profile name the AFTER state matches exactly, or null. */
export function matchedContextProfile(after: ContextGuardConfig): 'konnyu' | 'mely' | null {
  for (const name of ['konnyu', 'mely'] as const) {
    const p = CONTEXT_PROFILES[name]
    if (CONTEXT_PROFILE_FIELDS.every(k => after[k] === p[k])) return name
  }
  return null
}

/**
 * The fields of `refused` (the output of contextGuardTokenRefusals) that this exception lifts for `agent`.
 * Returns the remaining refusals: empty means the token may write. Never adds a refusal, never lifts one outside
 * the three profile fields, and lifts nothing unless the agent is listed and the after-state is an exact profile.
 */
export function contextGuardRefusalsAfterProfileException(agent: string, refused: string[], after: ContextGuardConfig): string[] {
  if (refused.length === 0) return refused
  if (!CONTEXT_PROFILE_AGENTS.includes(agent)) return refused
  if (matchedContextProfile(after) === null) return refused
  const lift = new Set<string>(CONTEXT_PROFILE_FIELDS)
  return refused.filter(f => !lift.has(f))
}
