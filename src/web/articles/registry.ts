import { closeSync, constants as fsConstants, existsSync, fstatSync, mkdirSync, openSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { PROJECT_ROOT, STORE_DIR } from '../../config.js'
import { logger } from '../../logger.js'
import { atomicWriteFileSync } from '../atomic-write.js'
import { ARTICLE_BRANCH_RE, isCmsBranch } from './branches.js'

// The article registry: which website branch/files make up one article under
// review, where its LinkedIn/Facebook drafts live, and its review status. One
// JSON file in the store, written atomically at 0600. Every field is validated
// with a strict pattern on the way in AND on the way out (a hand-edited file
// cannot smuggle an odd path to the git reader or the social-text reader).

export const ARTICLE_STATUSES = [
  'vazlat',
  'langesz_atnezte',
  'jovahagyasra_var',
  'modositas_kerve',
  'jovahagyva',
  'elo',
  'elvetve',
] as const
export type ArticleStatus = (typeof ARTICLE_STATUSES)[number]

export interface ArticleSocial {
  linkedin?: string
  facebook?: string
}

export interface ArticleEntry {
  key: string
  branch: string
  hu_path: string
  en_path?: string
  pr?: number
  social?: ArticleSocial
  status: ArticleStatus
  live_url?: string
  /** Kanban card (id or 8-char prefix) that gets a comment when a change batch is submitted. */
  card?: string
  updated_at: string
  updated_by: string
}

export type UpsertResult = { ok: true; entry: ArticleEntry } | { ok: false; error: string }

export const MAX_ENTRIES = 500
const KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/
const BASE_AUTHOR_RE = /^[A-Za-z0-9][A-Za-z0-9._\/-]{0,119}$/
// Total length <= 300, the same cap as git-reader's isSafeRepoPath (17 / 20 prefix chars + name + 3 for ".md").
const HU_PATH_RE = /^src\/content\/blog\/[A-Za-z0-9._-]{1,280}\.md$/
const EN_PATH_RE = /^src\/content\/blog\/en\/[A-Za-z0-9._-]{1,277}\.md$/
const SOCIAL_PATH_RE = /^agents\/(kommunikacio|tuzvedelem|lapszabasz)\/[A-Za-z0-9._\/-]+\.md$/
const LIVE_URL_RE = /^https:\/\/www\.fireeng\.hu\/[^\s\x00-\x1f"'<>\\]*$/
const AGENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/
const CARD_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$|^[0-9a-f]{8}$/
const INPUT_ONLY = new Set(['base', 'author']) // accepted on input, never stored
const INPUT_FIELDS = new Set(['key', 'branch', 'hu_path', 'en_path', 'pr', 'social', 'status', 'live_url', 'card', ...INPUT_ONLY])
const SOCIAL_FIELDS = new Set(['linkedin', 'facebook'])
const OPTIONAL_FIELDS = ['en_path', 'pr', 'social', 'live_url', 'card'] as const

function registryFile(): string {
  return join(STORE_DIR, 'article-registry.json')
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function hasDotSegment(p: string): boolean {
  // A segment that starts with '.' (.claude, .claude-config, .git, ..) is refused: an agent's hidden
  // folders hold its private memory and config, never a social text (card 7b674eec S6 B1).
  return p.split('/').some((seg) => seg === '' || seg.startsWith('.'))
}

function isStatus(v: unknown): v is ArticleStatus {
  return typeof v === 'string' && (ARTICLE_STATUSES as readonly string[]).includes(v)
}

function isUnder(root: string, candidate: string): boolean {
  return candidate === root || candidate.startsWith(root + sep)
}

/** Realpath of the path, or of its nearest existing ancestor when the file is not there yet. */
function realpathOrAncestor(abs: string): string | null {
  let cur = abs
  for (let i = 0; i < 64; i++) {
    try {
      return realpathSync(cur)
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') return null
    }
    const parent = join(cur, '..')
    if (parent === cur) return null
    cur = parent
  }
  return null
}

/** Pattern check only (no filesystem): a project-relative social text path. */
function socialPatternOk(p: unknown): p is string {
  if (typeof p !== 'string' || p.length > 200 || p.includes('\0')) return false
  return SOCIAL_PATH_RE.test(p) && !hasDotSegment(p)
}

/**
 * The REAL path of a social text: under the agent folder, no segment starting with '.' relative to it
 * (an agent's hidden folders hold its private memory and config, also when reached through a symlink),
 * and, when it is the file itself, a .md file (card 7b674eec S6-fix2 R1).
 */
function realTargetOk(agentReal: string, real: string, isFileTarget: boolean): boolean {
  if (!isUnder(agentReal, real)) return false
  if (relative(agentReal, real).split(sep).some((seg) => seg.startsWith('.'))) return false
  return !isFileTarget || real.endsWith('.md')
}

/** Pattern + realpath check: the path must stay under PROJECT_ROOT/agents/<that agent>, symlinks resolved. */
function socialPathOk(p: unknown): p is string {
  if (!socialPatternOk(p)) return false
  const agent = p.split('/')[1]!
  let agentReal: string
  try {
    agentReal = realpathSync(join(PROJECT_ROOT, 'agents', agent))
  } catch {
    return false
  }
  const full = join(PROJECT_ROOT, p)
  let real: string | null
  let exists = true
  try {
    real = realpathSync(full)
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') return false
    exists = false
    real = realpathOrAncestor(full)
  }
  if (real === null || !realTargetOk(agentReal, real, exists)) return false
  if (exists) {
    try {
      const st = statSync(real)
      if (!st.isFile() || st.nlink > 1) return false
    } catch {
      return false
    }
  }
  return true
}

export interface SocialFileId {
  path: string
  dev: bigint
  ino: bigint
}

/**
 * For readers of the social texts: the real absolute path (and dev+ino) of an EXISTING single-link
 * regular file, or null when the pattern, the realpath containment or the file kind fails. Re-checked
 * at read time, because a symlink can appear after the path was registered.
 */
/** Test-only seam between the realpath and the stat in resolveSocialFileId; production never sets it. */
export const socialTestHooks: { afterRealpath?: () => void } = {}

export function resolveSocialFileId(rel: string): SocialFileId | null {
  if (!socialPatternOk(rel)) return null
  try {
    const agentReal = realpathSync(join(PROJECT_ROOT, 'agents', rel.split('/')[1]!))
    const real = realpathSync(join(PROJECT_ROOT, rel))
    if (!realTargetOk(agentReal, real, true)) return null
    socialTestHooks.afterRealpath?.()
    const st = statSync(real, { bigint: true })
    if (!st.isFile() || st.nlink > 1n) return null
    return { path: real, dev: st.dev, ino: st.ino }
  } catch {
    return null
  }
}

export function resolveSocialFile(rel: string): string | null {
  return resolveSocialFileId(rel)?.path ?? null
}

/**
 * Opens a validated social text read-only and returns the fd (the caller closes it), or null.
 * O_NOFOLLOW covers only the last component, so the opened fd must be the very file that was
 * validated (dev+ino) - an intermediate directory swapped for a symlink after the check is refused
 * (R2). O_NONBLOCK keeps a FIFO swapped in from blocking the open, and fstat refuses non-regular
 * files and extra hard links (R3, R4).
 * `testHookAfterResolve` is a test-only seam between the resolve and the open; the HTTP route never passes it.
 */
export function openSocialFile(rel: string, testHookAfterResolve?: () => void): number | null {
  const id = resolveSocialFileId(rel)
  if (!id) return null
  testHookAfterResolve?.()
  let fd: number | null = null
  let good = false
  try {
    fd = openSync(id.path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd, { bigint: true })
    // The stat in the first resolve can already see a swapped intermediate directory, so validate
    // AGAIN after the open: the fd must be the file a fresh, clean resolve names (R2 remainder).
    const again = resolveSocialFileId(rel)
    good = again !== null && st.isFile() && st.nlink <= 1n && st.dev === id.dev && st.ino === id.ino &&
      again.dev === st.dev && again.ino === st.ino
  } catch {
    good = false
  }
  if (good) return fd
  if (fd !== null) {
    try {
      closeSync(fd)
    } catch {
      /* already unusable */
    }
  }
  return null
}

type Fields = Partial<Omit<ArticleEntry, 'updated_at' | 'updated_by'>> & { clear: Set<string>; base?: string; author?: string }

/** Validates a client-supplied patch. `fsChecks` adds the realpath test of the social paths; `stored` refuses the input-only fields. */
function parsePatch(input: unknown, fsChecks: boolean, stored = false): { ok: true; fields: Fields } | { ok: false; error: string } {
  if (!isPlainObject(input)) return { ok: false, error: 'body_not_object' }
  for (const k of Object.keys(input)) if (!INPUT_FIELDS.has(k) || (stored && INPUT_ONLY.has(k))) return { ok: false, error: `unknown_field: ${k}` }
  const fields: Fields = { clear: new Set() }
  const v = input as Record<string, unknown>

  if (v['key'] !== undefined) {
    if (typeof v['key'] !== 'string' || !KEY_RE.test(v['key'])) return { ok: false, error: 'bad_key' }
    fields.key = v['key']
  }
  if (v['branch'] !== undefined) {
    if (typeof v['branch'] !== 'string' || !ARTICLE_BRANCH_RE.test(v['branch'])) {
      return { ok: false, error: typeof v['branch'] === 'string' && v['branch'].startsWith('cms/') ? 'bad_cms_entry: bad_branch' : 'bad_branch' }
    }
    fields.branch = v['branch']
  }
  for (const name of ['base', 'author'] as const) {
    const t = v[name]
    if (t === undefined) continue
    if (typeof t !== 'string' || !BASE_AUTHOR_RE.test(t)) return { ok: false, error: `bad_cms_entry: bad_${name}` }
    fields[name] = t
  }
  if (v['hu_path'] !== undefined) {
    if (typeof v['hu_path'] !== 'string' || !HU_PATH_RE.test(v['hu_path'])) return { ok: false, error: 'bad_hu_path' }
    fields.hu_path = v['hu_path']
  }
  for (const name of OPTIONAL_FIELDS) if (v[name] === null) fields.clear.add(name)
  if (v['en_path'] !== undefined && v['en_path'] !== null) {
    if (typeof v['en_path'] !== 'string' || !EN_PATH_RE.test(v['en_path'])) return { ok: false, error: 'bad_en_path' }
    fields.en_path = v['en_path']
  }
  if (v['pr'] !== undefined && v['pr'] !== null) {
    if (typeof v['pr'] !== 'number' || !Number.isSafeInteger(v['pr']) || v['pr'] < 1) return { ok: false, error: 'bad_pr' }
    fields.pr = v['pr']
  }
  if (v['status'] !== undefined) {
    if (!isStatus(v['status'])) return { ok: false, error: 'bad_status' }
    fields.status = v['status']
  }
  if (v['live_url'] !== undefined && v['live_url'] !== null) {
    if (typeof v['live_url'] !== 'string' || v['live_url'].length > 300 || !LIVE_URL_RE.test(v['live_url'])) return { ok: false, error: 'bad_live_url' }
    fields.live_url = v['live_url']
  }
  if (v['card'] !== undefined && v['card'] !== null) {
    if (typeof v['card'] !== 'string' || !CARD_RE.test(v['card'])) return { ok: false, error: 'bad_card' }
    fields.card = v['card']
  }
  if (v['social'] !== undefined && v['social'] !== null) {
    const s = v['social']
    if (!isPlainObject(s)) return { ok: false, error: 'bad_social' }
    const social: ArticleSocial = {}
    for (const k of Object.keys(s)) {
      if (!SOCIAL_FIELDS.has(k)) return { ok: false, error: `unknown_social_field: ${k}` }
      const p = s[k]
      if (typeof p !== 'string' || !(fsChecks ? socialPathOk(p) : socialPatternOk(p))) return { ok: false, error: `bad_social_path: ${k}` }
      social[k as keyof ArticleSocial] = p
    }
    fields.social = social
  }
  return { ok: true, fields }
}

/** One stored entry, re-validated (no filesystem checks); null when anything is off. */
function revalidate(raw: unknown): ArticleEntry | null {
  if (!isPlainObject(raw)) return null
  const { updated_at, updated_by, ...patch } = raw as Record<string, unknown>
  const p = parsePatch(patch, false, true)
  if (!p.ok) return null
  const f = p.fields
  if (!f.key || !f.branch || !f.hu_path || !f.status) return null
  if (typeof updated_at !== 'string' || typeof updated_by !== 'string' || !AGENT_RE.test(updated_by) || updated_at.length > 40) return null
  return buildEntry(f, updated_at, updated_by)
}

function buildEntry(f: Fields, updated_at: string, updated_by: string): ArticleEntry {
  return {
    key: f.key!,
    branch: f.branch!,
    hu_path: f.hu_path!,
    ...(f.en_path ? { en_path: f.en_path } : {}),
    ...(f.pr !== undefined ? { pr: f.pr } : {}),
    ...(f.social && Object.keys(f.social).length > 0 ? { social: f.social } : {}),
    status: f.status!,
    ...(f.live_url ? { live_url: f.live_url } : {}),
    ...(f.card ? { card: f.card } : {}),
    updated_at,
    updated_by,
  }
}

type FileState = { ok: true; entries: ArticleEntry[] } | { ok: false }

function readFileState(): FileState {
  const file = registryFile()
  if (!existsSync(file)) return { ok: true, entries: [] }
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown
    const list = isPlainObject(parsed) && Array.isArray(parsed['entries']) ? (parsed['entries'] as unknown[]) : null
    if (!list) return { ok: false }
    const entries: ArticleEntry[] = []
    const seen = new Set<string>()
    for (const raw of list) {
      const e = revalidate(raw)
      if (!e || seen.has(e.key)) {
        logger.warn('article registry: skipped an invalid or duplicate entry')
        continue
      }
      seen.add(e.key)
      entries.push(e)
    }
    return { ok: true, entries }
  } catch {
    logger.warn('article registry: file unreadable')
    return { ok: false }
  }
}

function writeEntries(entries: ArticleEntry[]): void {
  mkdirSync(STORE_DIR, { recursive: true, mode: 0o700 })
  atomicWriteFileSync(registryFile(), JSON.stringify({ version: 1, entries }, null, 2) + '\n', { mode: 0o600 })
}

/** All stored entries (an unreadable file reads as empty; writes refuse to overwrite it). */
export function loadRegistry(): ArticleEntry[] {
  const s = readFileState()
  return s.ok ? s.entries : []
}

export function getEntry(key: string): ArticleEntry | null {
  return loadRegistry().find((e) => e.key === key) ?? null
}

/** Create or update an entry; absent fields keep their value, `null` clears an optional field. */
export function upsertEntry(input: unknown, agentId: string, opts?: { expect: ArticleEntry | null }): UpsertResult {
  if (typeof agentId !== 'string' || !AGENT_RE.test(agentId)) return { ok: false, error: 'bad_agent' }
  const p = parsePatch(input, true)
  if (!p.ok) return p
  const f = p.fields
  if (!f.key) return { ok: false, error: 'bad_key' }
  const state = readFileState()
  if (!state.ok) return { ok: false, error: 'registry_unreadable' }
  const entries = state.entries
  const idx = entries.findIndex((e) => e.key === f.key)
  const old = idx === -1 ? null : entries[idx]!
  // `expect` is the row a caller measured earlier: if the row is not that snapshot any more, nothing is written.
  const ex = opts?.expect
  if (opts && !(ex ? old !== null && (['updated_at', 'branch', 'hu_path', 'en_path', 'pr'] as const).every((k) => old[k] === ex[k]) : old === null)) return { ok: false, error: 'registry_changed' }
  if (!old && entries.length >= MAX_ENTRIES) return { ok: false, error: 'registry_full' }

  const merged: Fields = { clear: new Set(), key: f.key }
  merged.branch = f.branch ?? old?.branch
  merged.hu_path = f.hu_path ?? old?.hu_path
  merged.status = f.status ?? old?.status ?? 'vazlat'
  for (const name of OPTIONAL_FIELDS) {
    if (f.clear.has(name)) continue
    ;(merged as Record<string, unknown>)[name] = f[name] ?? old?.[name]
  }
  if (!merged.branch) return { ok: false, error: 'bad_branch' }
  if (!merged.hu_path) return { ok: false, error: 'bad_hu_path' }
  const cms = isCmsBranch(merged.branch)
  if (!cms && (f.base !== undefined || f.author !== undefined)) return { ok: false, error: `unknown_field: ${f.base !== undefined ? 'base' : 'author'}` }
  if (old && merged.branch !== old.branch) {
    // A hand branch may change freely; a cms branch is taken over only from a published or rejected article of the same file, and never back.
    const toCms = cms && (old.status === 'elo' || old.status === 'elvetve') && merged.hu_path === old.hu_path
    if (cms ? !toCms : isCmsBranch(old.branch)) return { ok: false, error: 'key_taken' }
    if (cms) merged.status = 'vazlat'
  }
  // PRESENCE only (the base/author values are the route's job): pr, base and author are required when a cms entry is created or its branch, files or pr change.
  if (cms && (!old || merged.branch !== old.branch || merged.hu_path !== old.hu_path || merged.en_path !== old.en_path || merged.pr !== old.pr)) {
    if (merged.pr === undefined) return { ok: false, error: 'bad_cms_entry: missing_pr' }
    for (const n of ['base', 'author'] as const) if (f[n] === undefined) return { ok: false, error: `bad_cms_entry: missing_${n}` }
  }
  // One file, one article: an entry naming another entry's HU or EN file could get that live text overwritten under
  // its own approval (the publish scope refuses an existing clash too).
  const mine = [merged.hu_path, merged.en_path].filter((p): p is string => typeof p === 'string')
  if (entries.some((e) => e.key !== f.key && [e.hu_path, e.en_path].some((p) => p !== undefined && mine.includes(p)))) {
    return { ok: false, error: 'path_taken' }
  }

  const entry = buildEntry(merged, new Date().toISOString(), agentId)
  if (idx === -1) entries.push(entry)
  else entries[idx] = entry
  writeEntries(entries)
  return { ok: true, entry }
}

export function setStatus(key: string, status: string, by: string): UpsertResult {
  if (!isStatus(status)) return { ok: false, error: 'bad_status' }
  if (typeof by !== 'string' || !AGENT_RE.test(by)) return { ok: false, error: 'bad_agent' }
  const state = readFileState()
  if (!state.ok) return { ok: false, error: 'registry_unreadable' }
  const idx = state.entries.findIndex((e) => e.key === key)
  if (idx === -1) return { ok: false, error: 'not_found' }
  const entry: ArticleEntry = { ...state.entries[idx]!, status, updated_at: new Date().toISOString(), updated_by: by }
  state.entries[idx] = entry
  writeEntries(state.entries)
  return { ok: true, entry }
}
