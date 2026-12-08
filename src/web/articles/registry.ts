import { existsSync, mkdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, sep } from 'node:path'
import { PROJECT_ROOT, STORE_DIR } from '../../config.js'
import { logger } from '../../logger.js'
import { atomicWriteFileSync } from '../atomic-write.js'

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
const BRANCH_RE = /^content\/blog-[a-z0-9-]{1,80}$/
const HU_PATH_RE = /^src\/content\/blog\/[A-Za-z0-9._-]+\.md$/
const EN_PATH_RE = /^src\/content\/blog\/en\/[A-Za-z0-9._-]+\.md$/
const SOCIAL_PATH_RE = /^agents\/(kommunikacio|tuzvedelem|lapszabasz)\/[A-Za-z0-9._\/-]+\.md$/
const LIVE_URL_RE = /^https:\/\/www\.fireeng\.hu\/[^\s\x00-\x1f"'<>\\]*$/
const AGENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/
const CARD_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$|^[0-9a-f]{8}$/
const INPUT_FIELDS = new Set(['key', 'branch', 'hu_path', 'en_path', 'pr', 'social', 'status', 'live_url', 'card'])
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
  const real = realpathOrAncestor(join(PROJECT_ROOT, p))
  return real !== null && isUnder(agentReal, real)
}

/**
 * For readers of the social texts: the real absolute path of an EXISTING regular
 * file, or null when the pattern or the realpath containment fails. Re-checked
 * at read time, because a symlink can appear after the path was registered.
 */
export function resolveSocialFile(rel: string): string | null {
  if (!socialPatternOk(rel)) return null
  try {
    const agentReal = realpathSync(join(PROJECT_ROOT, 'agents', rel.split('/')[1]!))
    const real = realpathSync(join(PROJECT_ROOT, rel))
    if (!isUnder(agentReal, real) || !statSync(real).isFile()) return null
    return real
  } catch {
    return null
  }
}

type Fields = Partial<Omit<ArticleEntry, 'updated_at' | 'updated_by'>> & { clear: Set<string> }

/** Validates a client-supplied patch. `fsChecks` adds the realpath test of the social paths. */
function parsePatch(input: unknown, fsChecks: boolean): { ok: true; fields: Fields } | { ok: false; error: string } {
  if (!isPlainObject(input)) return { ok: false, error: 'body_not_object' }
  for (const k of Object.keys(input)) if (!INPUT_FIELDS.has(k)) return { ok: false, error: `unknown_field: ${k}` }
  const fields: Fields = { clear: new Set() }
  const v = input as Record<string, unknown>

  if (v['key'] !== undefined) {
    if (typeof v['key'] !== 'string' || !KEY_RE.test(v['key'])) return { ok: false, error: 'bad_key' }
    fields.key = v['key']
  }
  if (v['branch'] !== undefined) {
    if (typeof v['branch'] !== 'string' || !BRANCH_RE.test(v['branch'])) return { ok: false, error: 'bad_branch' }
    fields.branch = v['branch']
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
  const p = parsePatch(patch, false)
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
export function upsertEntry(input: unknown, agentId: string): UpsertResult {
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
