import { existsSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { readEnvFile } from '../../env.js'

// Article review: pure logic, no HTTP. ARTICLES_REPO points at the local
// checkout of the website repo whose content/blog-* branches hold the drafts.
// Only git READ commands are ever run against it (see git-reader.ts).

export interface ArticlesConfig {
  /** Realpath of the website repo checkout. */
  repo: string
}

/** Read per request: the .env is the source (launchd does not pass it in env).
 *  null = feature off (the routes answer 503). */
export function articlesConfig(): ArticlesConfig | null {
  const env = readEnvFile(['ARTICLES_REPO'])
  const raw = (env['ARTICLES_REPO'] ?? '').trim()
  if (!raw || raw.includes('\0') || !isAbsolute(raw)) return null
  try {
    const real = realpathSync(raw)
    if (!statSync(real).isDirectory()) return null
    // .git is a directory in a normal clone and a file in a linked worktree.
    if (!existsSync(join(real, '.git'))) return null
    return { repo: real }
  } catch {
    return null
  }
}
