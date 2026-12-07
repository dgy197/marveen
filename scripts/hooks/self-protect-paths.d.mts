export const DEFAULT_EXTRA_HOOKS_DIR: string
export const DEFAULT_EXTRA_HOOKS_FILE: string
export const DEFAULT_SENDER_ROLE_GATES_FILE: string
export function selfProtectPaths(opts: {
  agentRoot: string
  home?: string
  projectRoot: string
  storeDir?: string
  extraHooksDir?: string
  extraHooksFile?: string
  senderRoleGatesFile?: string
}): string[]
