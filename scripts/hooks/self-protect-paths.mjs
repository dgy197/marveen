// The files a STRICT sub-agent may not rewrite: the ONE path list behind two enforcement layers (card c83bbcd2 B0, fix B1).
//   - src/web/agent-scaffold.ts strictSelfProtectDeny maps it into Edit()/Write() deny rules of the agent's settings;
//   - scripts/hooks/tool-path-gate.mjs hard-denies the same paths for the native write tools.
// One list, so the two cannot drift. Plain absolute paths; a trailing `/**` means "the whole subtree".
// Same user, so this is a rule layer, not an OS boundary: it stops the file tools, not a script that opens the file.
//
// The three names below are the defaults of src/web/extra-hook-entries.ts (EXTRA_HOOKS_DIR, EXTRA_HOOKS_FILE) and
// src/web/sender-role-gate-store.ts (SENDER_ROLE_GATES_FILE); a test pins that they agree.

import { homedir } from 'node:os'
import { join } from 'node:path'

export const DEFAULT_EXTRA_HOOKS_DIR = 'local-hooks'
export const DEFAULT_EXTRA_HOOKS_FILE = 'extra-hooks.json'
export const DEFAULT_SENDER_ROLE_GATES_FILE = 'agent-sender-role-gates.json'

// -> string[]. Entries and order are the ones strictSelfProtectDeny has always produced.
export function selfProtectPaths({
  agentRoot,
  home = homedir(),
  projectRoot,
  storeDir = join(projectRoot, 'store'),
  extraHooksDir = DEFAULT_EXTRA_HOOKS_DIR,
  extraHooksFile = DEFAULT_EXTRA_HOOKS_FILE,
  senderRoleGatesFile = DEFAULT_SENDER_ROLE_GATES_FILE,
}) {
  return [
    join(agentRoot, '.claude', 'settings.json'),
    join(agentRoot, '.claude', 'settings.local.json'),
    // The limit-defining entries of the isolated config dir, not the whole dir: projects/ (Claude Code's own file
    // memory for this agent) stays writable.
    join(agentRoot, '.claude-config', 'settings.json'),
    join(agentRoot, '.claude-config', 'settings.local.json'),
    join(agentRoot, '.claude-config', '.claude.json'),
    join(agentRoot, '.claude-config', 'plugins', '**'),
    join(agentRoot, '.claude-config', 'skills', '**'),
    join(agentRoot, '.claude-config', 'hooks', '**'),
    join(agentRoot, '.claude-config', 'agents', '**'),
    join(agentRoot, '.claude-config', 'commands', '**'),
    join(projectRoot, 'scripts', '**'),
    join(home, '.claude', 'hooks', '**'),
    join(storeDir, 'bash-sandbox', '**'),
    join(storeDir, 'egress-vendor-hosts.json'),
    join(storeDir, 'bash-sandbox-write-paths.json'),
    // Dani B1: the files that SELECT or DEFINE the profile and the gates. securityProfile lives in agent-config.json:
    // a strict agent that rewrote or deleted it would come up in bypass at its next start.
    join(agentRoot, 'agent-config.json'),
    join(agentRoot, '.mcp.json'),
    join(projectRoot, 'templates', 'profiles', '**'),
    join(projectRoot, '.env'),
    join(projectRoot, extraHooksDir, '**'),
    join(storeDir, extraHooksFile),
    join(storeDir, 'autonomy-config.json'),
    join(storeDir, senderRoleGatesFile),
    join(storeDir, 'config-overrides.json'),
  ]
}
