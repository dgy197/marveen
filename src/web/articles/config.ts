import { existsSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { readEnvFile } from '../../env.js'
import { isSafeBranch } from './git-reader.js'

// Article review: pure logic, no HTTP. ARTICLES_REPO points at the local
// checkout of the website repo whose content/blog-* branches hold the drafts.
// Only git READ commands are ever run against it (see git-reader.ts).

export interface ArticlesConfig {
  /** Realpath of the website repo checkout. */
  repo: string
}

/** The branch the site is published from (ARTICLES_LIVE_BRANCH, default 'main'). An unsafe value
 *  gives '' (never a name git is asked for), which the publish checks answer as live_branch_missing. */
export function articlesLiveBranch(): string {
  const raw = (readEnvFile(['ARTICLES_LIVE_BRANCH'])['ARTICLES_LIVE_BRANCH'] ?? '').trim()
  if (!raw) return 'main'
  return isSafeBranch(raw) ? raw : ''
}

/** The Sveltia admin page the review page links a cms entry to (ARTICLES_CMS_URL). Only a plain https URL (no whitespace,
 *  control character, quote, backtick, < > or backslash) passes; anything else is '' = no link. */
export function articlesCmsUrl(): string {
  const raw = (readEnvFile(['ARTICLES_CMS_URL'])['ARTICLES_CMS_URL'] ?? '').trim()
  // eslint-disable-next-line no-control-regex
  return /^https?:\/\/[^\s\u0000-\u001f\u007f"'`<>\\]+$/.test(raw) ? raw : ''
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
