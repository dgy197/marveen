import { closeSync, readSync } from 'node:fs'
import { extname, join } from 'node:path'
import { PROJECT_ROOT } from '../../config.js'
import { addKanbanComment, createAgentMessage } from '../../db.js'
import { logger } from '../../logger.js'
import { articlesCmsUrl, articlesConfig, articlesLiveBranch, type ArticlesConfig } from '../articles/config.js'
import { isCmsBranch } from '../articles/branches.js'
import { ArticleReadError, fetchLiveCommit, filesWithTranslationKey, IMAGE_MAX_BYTES, isAncestor, isSafeBranch, isSafeRepoPath, MD_MAX_BYTES, mergeChangedFiles, type MergeChanges, readRemoteRef, resolveArticleTip, resolveCommit, showFile } from '../articles/git-reader.js'
import { batchHoldsOpen, batchSummary, BODY_MAX_BYTES as CHANGES_BODY_MAX, BATCH_ID_RE, closeItem, findBatch, loadBatches, submitChanges, viewBatches, type ChangeBatch } from '../articles/changes.js'
import { fmString, parseFrontmatter, type FmData } from '../articles/frontmatter.js'
import { renderBlock, type RenderContext, type RenderImage } from '../articles/render.js'
import { getEntry, loadRegistry, openSocialFile, upsertEntry, type ArticleEntry } from '../articles/registry.js'
import { FM_FIELDS, IMAGE_TYPES, loadArticleVersion, type ArticleVersion, type LangVersion } from '../articles/version.js'
import {
  ARTICLE_PUBLISH_CATEGORY, ARTICLE_PUBLISH_REQUESTER, ARTICLE_PUBLISH_TIMEOUT_S, articlePublishDescription, buildArticlePublishPayload,
} from '../articles/publish-payload.js'
import { approvedLiveCommit, consumeArticlePublishApproval, publishStateFor, type PublishState } from '../articles/publish-store.js'
import { json, methodNotAllowed, readBody, RequestBodyTooLargeError, serveFile } from '../http-helpers.js'
import { vaultReadSignature } from '../vault-acl.js'
import { fileServerApproval, telegramOwnerUserId } from './approvals.js'
import { mayActAsOwner, refuseOwner } from './auth.js'
import type { RouteContext } from './types.js'

// Article review read API (card 7b674eec, node S2). Every /api/articles* call is
// behind the dashboard auth gate (<img> rides the session cookie, so the asset
// route needs no exemption). The only write is POST /api/articles/registry, and
// it does not trust the self-claimed X-Agent-Id: the caller must present a valid
// per-agent X-Agent-Key (the same check the message close path uses) whose agent
// is one of REGISTRY_SIGNERS (or lapszabasz's OWN per-agent token). Nothing in a response carries a filesystem path.
// Change requests (node S4): the owner writes them (POST /api/articles/:key/changes, .../close), an agent only
// reads one batch verbatim (GET /api/articles/changes/:id, bound to lapszabasz alone in auth-gate.ts).
// Publish approval (card fe3ed181, B2): the owner asks for it (POST /api/articles/:key/approve: the server files an
// article_publish approval from the branch tip it reads itself), the owner's Telegram button decides it, and only
// lapszabasz spends it (POST /api/articles/:key/publish-consume), once, while the tip is still the approved commit.

const KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/
const IMAGE_ID_RE = /^img-(?:cover|[0-9a-f]{12})$/
const REGISTRY_SIGNERS: ReadonlySet<string> = new Set(['lapszabasz', 'brainy'])
const REGISTRY_MAX_BYTES = 16 * 1024
const RESERVED_KEYS: ReadonlySet<string> = new Set(['registry', 'changes', 'live-status'])
const SOCIAL_MAX_BYTES = 64 * 1024
const CSS_MAX_BYTES = 256 * 1024
const META_STRING_MAX = 2000
const CACHE_MAX = 8
const TITLE_CACHE_MAX = 300
const LIST_CONCURRENCY = 4

// --- small caches (content-addressed by commit, so they never go stale) ---------

const versionCache = new Map<string, ArticleVersion>()
const cssCache = new Map<string, { css: string; error?: string }>()
const titleCache = new Map<string, string | null>()

function remember<V>(cache: Map<string, V>, key: string, value: V, max: number): void {
  if (cache.size >= max) cache.delete(cache.keys().next().value as string)
  cache.set(key, value)
}

/** Test hook: the caches are per process. */
export function clearArticleCaches(): void {
  versionCache.clear()
  cssCache.clear()
  titleCache.clear()
}

const versionKey = (commit: string, entry: ArticleEntry): string => `${commit}|${entry.hu_path}|${entry.en_path ?? ''}`

/** The tip is resolved ONCE here (resolveArticleTip) and the very same commit is read: a cms tip comes from origin. */
async function loadVersion(cfg: ArticlesConfig, entry: ArticleEntry, opts?: { fresh?: boolean }): Promise<ArticleVersion> {
  const commit = await resolveArticleTip(cfg.repo, entry.branch, opts)
  const hit = versionCache.get(versionKey(commit, entry))
  if (hit) return hit
  const v = await loadArticleVersion(cfg, entry, commit)
  remember(versionCache, versionKey(v.commit, entry), v, CACHE_MAX)
  return v
}

/** Approve and consume read a cms tip from origin with a fresh fetch (never the 30 s reuse); a content branch is a local ref. */
const freshTip = (entry: ArticleEntry): { fresh: true } | undefined => (isCmsBranch(entry.branch) ? { fresh: true } : undefined)

// --- responses ------------------------------------------------------------------

/** Defence in depth: a response never names the repo checkout or the project root. */
function scrubPaths(text: string, cfg: ArticlesConfig | null): string {
  let out = text
  for (const root of [cfg?.repo, PROJECT_ROOT]) {
    if (root && root.length > 3) out = out.split(root).join('[path]')
  }
  return out
}

function sendJson(ctx: RouteContext, cfg: ArticlesConfig, data: unknown): void {
  ctx.res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'private, no-store' })
  ctx.res.end(scrubPaths(JSON.stringify(data), cfg))
}

function readError(ctx: RouteContext, err: unknown): void {
  if (err instanceof ArticleReadError) {
    const status = err.code === 'branch_not_found' || err.code === 'not_found' ? 404
      : err.code === 'git_failed' || err.code === 'unsafe_repo' ? 502
      : err.code === 'frontmatter_invalid' || err.code === 'too_large' || err.code === 'not_a_file' ? 422
      : 400
    json(ctx.res, { error: err.code }, status)
    return
  }
  logger.error({ err: err instanceof Error ? err.message : 'unknown' }, 'Article read failed')
  json(ctx.res, { error: 'internal_error' }, 500)
}

// --- site CSS -------------------------------------------------------------------

function stripImports(css: string): string {
  return css.replace(/@import\b[^;\n]*;?/gi, '')
}

async function siteCss(cfg: ArticlesConfig, commit: string): Promise<{ css: string; error?: string }> {
  const hit = cssCache.get(commit)
  if (hit) return hit
  let result: { css: string; error?: string }
  try {
    const global = stripImports((await showFile(cfg.repo, commit, 'src/styles/global.css', CSS_MAX_BYTES)).toString('utf8'))
    let blog = ''
    try {
      const astro = (await showFile(cfg.repo, commit, 'src/components/BlogDetail.astro', CSS_MAX_BYTES)).toString('utf8')
      blog = [...astro.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)].map((m) => stripImports(m[1] ?? '')).join('\n')
    } catch (e) {
      if (!(e instanceof ArticleReadError)) throw e
    }
    const css = blog ? `${global}\n${blog}` : global
    result = Buffer.byteLength(css, 'utf8') > CSS_MAX_BYTES ? { css: '', error: 'site_css_too_large' } : { css }
  } catch (e) {
    if (!(e instanceof ArticleReadError)) throw e
    result = { css: '', error: `site_css_${e.code}` }
  }
  remember(cssCache, commit, result, CACHE_MAX)
  return result
}

// --- article JSON ---------------------------------------------------------------

const META_STRING_KEYS = [
  'title', 'description', 'publishDate', 'updatedDate', 'author', 'cover', 'coverAlt', 'coverCaption',
  'draft', 'lang', 'translationKey', 'miTamogatott',
] as const

const cap = (s: string): string => (s.length > META_STRING_MAX ? s.slice(0, META_STRING_MAX) : s)

/** Plain data only: the UI must put these in with textContent. Unknown frontmatter keys are not passed on. */
function metaOf(data: FmData): Record<string, unknown> {
  const meta: Record<string, unknown> = {}
  for (const k of META_STRING_KEYS) {
    const v = fmString(data, k)
    if (v !== undefined) meta[k] = cap(v)
  }
  const tags = data['tags']
  if (Array.isArray(tags)) meta['tags'] = tags.filter((t): t is string => typeof t === 'string').slice(0, 50).map(cap)
  const sources = data['forrasok']
  if (Array.isArray(sources)) {
    meta['forrasok'] = sources
      .filter((s): s is Record<string, string> => typeof s === 'object' && s !== null)
      .slice(0, 100)
      .map((s) => ({ cim: cap(String(s['cim'] ?? '')), url: /^https?:\/\//i.test(String(s['url'] ?? '')) ? cap(String(s['url'])) : '' }))
  }
  return meta
}

function langJson(lang: LangVersion, ctx: RenderContext, assetUrl: (id: string) => string, hasImage: (id: string) => boolean): unknown {
  const cover = lang.cover
  return {
    meta: metaOf(lang.data),
    blocks: lang.blocks.map((b) => ({ id: b.id, kind: b.kind, md: b.md, html: renderBlock(b, ctx) })),
    // The frontmatter anchors that can take a note or a replacement (title, description); the UI shows a pencil for these only.
    fmAnchors: FM_FIELDS.filter((f) => lang.fm?.[f] !== undefined).map((f) => `fm-${f}`),
    ...(cover
      ? {
          cover: {
            id: cover.id,
            src: cover.src,
            alt: cap(fmString(lang.data, 'coverAlt') ?? ''),
            caption: cap(fmString(lang.data, 'coverCaption') ?? ''),
            assetUrl: hasImage(cover.id) ? assetUrl(cover.id) : null,
          },
        }
      : {}),
  }
}

function readSocialText(rel: string): { text: string; truncated: boolean } | { error: string } {
  // openSocialFile re-validates the path and returns an fd that is the validated regular file (dev+ino).
  const fd = openSocialFile(rel)
  if (fd === null) return { error: 'unreadable' }
  try {
    const buf = Buffer.alloc(SOCIAL_MAX_BYTES + 1)
    const n = readSync(fd, buf, 0, buf.length, 0)
    const truncated = n > SOCIAL_MAX_BYTES
    return { text: buf.subarray(0, Math.min(n, SOCIAL_MAX_BYTES)).toString('utf8').replace(/\0/g, ''), truncated }
  } catch {
    return { error: 'unreadable' }
  } finally {
    closeSync(fd)
  }
}

/**
 * An open change batch (or the registry status that says so) holds the article back from a publish request. With the
 * current version known, a batch whose only unclosed items are replacements already in the article no longer holds it
 * (batchHoldsOpen, card d8e32f83); without it (the list view on a cold cache) every open batch still does.
 */
function hasOpenChanges(entry: ArticleEntry, current: ArticleVersion | null): boolean {
  if (entry.status === 'modositas_kerve') return true
  return loadBatches(entry.key).some((b) => (current ? batchHoldsOpen(b, current) : b.status === 'open'))
}

/** What the page shows about publishing: none | pending | approved | consumed, and whether a request may be made now. */
function publishView(
  entry: ArticleEntry, version: { versionHash?: string; commit?: string }, current: ArticleVersion | null,
): PublishState & { can_request: boolean } {
  const s = publishStateFor(entry.key, version)
  return { ...s, can_request: s.state === 'none' && !hasOpenChanges(entry, current) }
}

async function articleJson(cfg: ArticlesConfig, entry: ArticleEntry): Promise<unknown> {
  const v = await loadVersion(cfg, entry)
  const css = await siteCss(cfg, v.commit)
  const errors = [...v.errors, ...(css.error ? [css.error] : [])]
  const assetUrl = (id: string): string => `/api/articles/${entry.key}/asset/${id}?v=${v.hash}`
  const isMissing = (repoPath: string | null): boolean =>
    repoPath !== null && v.errors.some((e) => e.startsWith('image_') && e.endsWith(`: ${repoPath}`))
  const images = v.images.map((i) => ({ ...i, missing: isMissing(i.repoPath) }))
  const renderImages = new Map<string, RenderImage>(images.map((i) => [i.id, { external: i.external, missing: i.missing }]))
  const usable = (id: string): boolean => images.some((i) => i.id === id && !i.external && !i.missing)
  const rctx: RenderContext = { images: renderImages, assetUrl }

  const social: Record<string, unknown> = {}
  for (const net of ['linkedin', 'facebook'] as const) {
    const rel = entry.social?.[net]
    if (rel) social[net] = readSocialText(rel)
  }

  return {
    key: entry.key,
    status: entry.status,
    source: isCmsBranch(entry.branch) ? 'cms' : 'agent',
    ...(isCmsBranch(entry.branch) && articlesCmsUrl() ? { cms_url: articlesCmsUrl() } : {}),
    ...(entry.pr !== undefined ? { pr: entry.pr } : {}),
    ...(entry.live_url ? { live_url: entry.live_url } : {}),
    updated_at: entry.updated_at,
    updated_by: entry.updated_by,
    commit: v.commit,
    shortCommit: v.commit.slice(0, 12),
    hash: v.hash,
    hu: langJson(v.hu, rctx, assetUrl, usable),
    ...(v.en ? { en: langJson(v.en, rctx, assetUrl, usable) } : {}),
    images: images.map((i) => ({ id: i.id, src: i.src, external: i.external, missing: i.missing, assetUrl: usable(i.id) ? assetUrl(i.id) : null })),
    social,
    changes: viewBatches(entry.key, v),
    publish: publishView(entry, { versionHash: v.hash, commit: v.commit }, v),
    siteCss: css.css,
    errors,
  }
}

// --- list -----------------------------------------------------------------------

async function titleOf(cfg: ArticlesConfig, entry: ArticleEntry, commit: string): Promise<string | null> {
  const k = `${commit}|${entry.hu_path}`
  if (titleCache.has(k)) return titleCache.get(k) ?? null
  let title: string | null = null
  try {
    const fm = parseFrontmatter((await showFile(cfg.repo, commit, entry.hu_path, MD_MAX_BYTES)).toString('utf8'))
    if (fm.ok) title = cap(fmString(fm.data, 'title') ?? '') || null
  } catch {
    title = null
  }
  remember(titleCache, k, title, TITLE_CACHE_MAX)
  return title
}

async function listJson(cfg: ArticlesConfig): Promise<unknown> {
  const entries = loadRegistry()
  const rows: unknown[] = new Array(entries.length)
  for (let i = 0; i < entries.length; i += LIST_CONCURRENCY) {
    await Promise.all(entries.slice(i, i + LIST_CONCURRENCY).map(async (e, j) => {
      let commit: string | null = null
      let error: string | undefined
      const cms = isCmsBranch(e.branch)
      try {
        // A cms row shows what an earlier view fetched from origin; the list never touches the network.
        commit = cms ? await readRemoteRef(cfg.repo, e.branch) : await resolveCommit(cfg.repo, e.branch)
        if (!commit) error = cms ? 'not_fetched' : 'branch_not_found'
      } catch {
        error = 'bad_branch'
      }
      const title = commit ? await titleOf(cfg, e, commit) : null
      rows[i + j] = {
        key: e.key,
        title,
        status: e.status,
        source: cms ? 'cms' : 'agent',
        commit: commit ? commit.slice(0, 12) : null,
        updated_at: e.updated_at,
        ...(e.pr !== undefined ? { pr: e.pr } : {}),
        ...(commit ? { publish: publishView(e, { commit }, versionCache.get(versionKey(commit, e)) ?? null) } : {}),
        ...(error ? { error } : {}),
      }
    }))
  }
  return { articles: rows }
}

// --- asset ----------------------------------------------------------------------

async function serveAsset(ctx: RouteContext, cfg: ArticlesConfig, entry: ArticleEntry, imageId: string): Promise<void> {
  const { res, url } = ctx
  if (!IMAGE_ID_RE.test(imageId)) { json(res, { error: 'not_found' }, 404); return }
  const v = await loadVersion(cfg, entry)
  const want = url.searchParams.get('v')
  if (!want) { json(res, { error: 'version_required' }, 400); return }
  if (want !== v.hash) { json(res, { error: 'version_changed' }, 409); return }
  const img = v.images.find((i) => i.id === imageId)
  if (!img || img.external || !img.repoPath) { json(res, { error: 'not_found' }, 404); return }
  const type = IMAGE_TYPES[extname(img.repoPath).toLowerCase()]
  if (!type) { json(res, { error: 'unsupported_type' }, 415); return }
  const bytes = await showFile(cfg.repo, v.commit, img.repoPath, IMAGE_MAX_BYTES)
  res.writeHead(200, {
    'Content-Type': type,
    'Content-Length': String(bytes.length),
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Cache-Control': 'private, max-age=3600',
  })
  res.end(bytes)
}

// --- registry write ---------------------------------------------------------------

function isJsonRequest(ctx: RouteContext): boolean {
  const ct = String(ctx.req.headers['content-type'] ?? '').toLowerCase()
  return ct.split(';')[0]!.trim() === 'application/json'
}

/** The agent a VALID X-Agent-Key belongs to, when that agent may write the registry. Never the claimed X-Agent-Id. */
function registrySigner(ctx: RouteContext): { ok: true; agent: string } | { ok: false; sig: string; signedAgent?: string } {
  // lapszabasz's own per-agent token: the gate authenticated it (tokenAgent is never a claim), and the gate entry for
  // this route is bound to that one agent. Any other per-agent token is refused here as well.
  if (ctx.auth?.kind === 'token' && ctx.auth.tokenAgent === 'lapszabasz') return { ok: true, agent: 'lapszabasz' }
  const v = vaultReadSignature(ctx.req, ctx.auth)
  if (v.sig === 'signed' && v.signedAgent && REGISTRY_SIGNERS.has(v.signedAgent)) return { ok: true, agent: v.signedAgent }
  return { ok: false, sig: v.sig, ...(v.signedAgent ? { signedAgent: v.signedAgent } : {}) }
}

function changedFields(before: ArticleEntry | null, after: ArticleEntry): string[] {
  const b = (before ?? {}) as unknown as Record<string, unknown>
  const a = after as unknown as Record<string, unknown>
  return [...new Set([...Object.keys(a), ...Object.keys(b)])]
    .filter((k) => k !== 'updated_at' && k !== 'updated_by' && JSON.stringify(a[k]) !== JSON.stringify(b[k]))
    .sort()
}

const CMS_AUTHOR = 'dgy197'
type CmsRefusal = { status: number; reason: string; files?: string[] }
/** Read failures of a cms intake: the tip fetch and the HU file. Any other code fails closed as a fetch fault (502 fetch_failed). */
const CMS_READ_REFUSAL: Record<string, CmsRefusal> = {
  branch_not_found: { status: 409, reason: 'branch_missing' },
  not_found: { status: 409, reason: 'hu_missing' },
  frontmatter_invalid: { status: 409, reason: 'frontmatter_error' },
  too_large: { status: 409, reason: 'hu_unreadable' },
  not_a_file: { status: 409, reason: 'hu_unreadable' },
}

/**
 * Intake check of a cms entry (card 735dd4d8, N3), run BEFORE upsertEntry writes; null = no cms trigger, 'checked' = all
 * checks ran and passed. It runs only when the entry is created or its branch, hu_path, en_path or pr change (the trigger
 * of upsertEntry's presence rule), so a partial patch such as {status:'elo'} costs no fetch. Once the trigger is live it
 * fails closed: a missing or malformed path, pr, base or author is refused here, never deferred. The tip is fetched
 * fresh, then the files, then the publish scope.
 */
async function cmsIntake(cfg: ArticlesConfig, body: unknown, before: ArticleEntry | null): Promise<CmsRefusal | 'checked' | null> {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return null
  const b = body as Record<string, unknown>
  const pick = (k: 'branch' | 'hu_path' | 'en_path' | 'pr'): unknown => (b[k] === undefined ? before?.[k] : b[k] === null ? undefined : b[k])
  const [key, branch, hu, en, pr] = [b['key'], pick('branch'), pick('hu_path'), pick('en_path'), pick('pr')]
  if (typeof key !== 'string' || !KEY_RE.test(key) || typeof branch !== 'string' || !isCmsBranch(branch)) return null
  if (before && branch === before.branch && hu === before.hu_path && en === before.en_path && pr === before.pr) return null
  if (pr === undefined) return { status: 400, reason: 'missing_pr' }
  if (b['base'] === undefined) return { status: 400, reason: 'missing_base' }
  if (b['author'] === undefined) return { status: 400, reason: 'missing_author' }
  if (typeof pr !== 'number' || !Number.isSafeInteger(pr) || pr < 1) return { status: 400, reason: 'bad_pr' }
  if (!isSafeRepoPath(hu)) return { status: 400, reason: 'bad_hu_path' }
  if (en !== undefined && !isSafeRepoPath(en)) return { status: 400, reason: 'bad_en_path' }
  if (b['base'] !== articlesLiveBranch()) return { status: 400, reason: 'base_mismatch' }
  if (b['author'] !== CMS_AUTHOR) return { status: 400, reason: 'author_mismatch' }
  const cand: ArticleEntry = { key, branch, hu_path: hu, ...(en !== undefined ? { en_path: en as string } : {}), pr, status: 'vazlat', updated_at: '', updated_by: '' }
  let v: ArticleVersion
  try {
    v = await loadVersion(cfg, cand, { fresh: true })
  } catch (err) {
    if (!(err instanceof ArticleReadError)) throw err
    return CMS_READ_REFUSAL[err.code] ?? { status: 502, reason: 'fetch_failed' }
  }
  const wrong = (l: LangVersion, lang: string): boolean => { const x = fmString(l.data, 'lang'); return x !== undefined && x !== lang }
  if (fmString(v.hu.data, 'translationKey') !== key) return { status: 409, reason: 'translation_key_mismatch' }
  if (wrong(v.hu, 'hu')) return { status: 409, reason: 'lang_mismatch' }
  if (cand.en_path) {
    if (v.enMissing) return { status: 409, reason: 'en_missing' }
    // An EN file that exists but could not be read is reported by the scope below (en_unbound); a parse failure is ours.
    if (!v.en && !v.unbound.includes(cand.en_path)) return { status: 409, reason: 'frontmatter_error' }
    if (v.en && fmString(v.en.data, 'translationKey') !== key) return { status: 409, reason: 'translation_key_mismatch' }
    if (v.en && wrong(v.en, 'en')) return { status: 409, reason: 'lang_mismatch' }
  }
  const scope = await checkPublishScope(cfg, cand, v)
  if (scope.ok) return 'checked'
  const files = scope.body['files']
  return { status: scope.status, reason: String(scope.body['error']), ...(Array.isArray(files) ? { files: files.slice(0, FOREIGN_FILES_MAX) } : {}) }
}

async function handleRegistryWrite(ctx: RouteContext, cfg: ArticlesConfig): Promise<void> {
  const { res } = ctx
  const signer = registrySigner(ctx)
  if (!signer.ok) {
    logger.warn({ sig: signer.sig, ...(signer.signedAgent ? { signedAgent: signer.signedAgent } : {}) }, 'Article registry write refused: signer not allowed')
    json(res, { error: 'signer_not_allowed' }, 403)
    return
  }
  if (!isJsonRequest(ctx)) { json(res, { error: 'content_type_must_be_json' }, 415); return }
  // A declared oversize body is refused without reading it (readBody would cut the connection instead of answering).
  const declared = Number(ctx.req.headers['content-length'])
  if (Number.isFinite(declared) && declared > REGISTRY_MAX_BYTES) { json(res, { error: 'body_too_large' }, 413); return }
  let body: unknown
  try {
    body = JSON.parse((await readBody(ctx.req, { maxBytes: REGISTRY_MAX_BYTES })).toString('utf8'))
  } catch (err) {
    if (err instanceof RequestBodyTooLargeError) { json(res, { error: 'body_too_large' }, 413); return }
    json(res, { error: 'body_invalid' }, 400)
    return
  }
  // 'registry', 'changes' and 'live-status' are path segments of routes under /api/articles/, so an article cannot own those keys.
  if (typeof body === 'object' && body !== null && RESERVED_KEYS.has(String((body as Record<string, unknown>)['key']))) {
    json(res, { error: 'reserved_key' }, 400)
    return
  }
  const key = typeof body === 'object' && body !== null ? (body as Record<string, unknown>)['key'] : undefined
  const before = typeof key === 'string' ? getEntry(key) : null
  const refusal = await cmsIntake(cfg, body, before)
  if (refusal && refusal !== 'checked') {
    logger.warn({ agent: signer.agent, key, reason: refusal.reason }, 'Article registry write refused: cms intake')
    json(res, { error: 'bad_cms_entry', reason: refusal.reason, ...(refusal.files ? { files: refusal.files } : {}) }, refusal.status)
    return
  }
  // The intake measured `before` (across an await): the write is refused if the row changed since.
  const r = upsertEntry(body, signer.agent, refusal === 'checked' ? { expect: before } : undefined)
  if (!r.ok) {
    if (r.error === 'registry_changed') { json(res, { error: 'bad_cms_entry', reason: 'registry_changed' }, 409); return }
    const cmsReason = /^bad_cms_entry: ([a-z_]+)$/.exec(r.error)
    if (cmsReason) { json(res, { error: 'bad_cms_entry', reason: cmsReason[1] }, 400); return }
    const status = r.error === 'registry_full' || r.error === 'path_taken' ? 409 : r.error === 'registry_unreadable' ? 500 : 400
    json(res, { error: r.error }, status)
    return
  }
  logger.info({ agent: signer.agent, key: r.entry.key, created: before === null, fields: changedFields(before, r.entry), ...(isCmsBranch(r.entry.branch) ? { cms: true } : {}) }, 'Article registry write')
  json(res, { ok: true, entry: r.entry })
}

// --- change requests --------------------------------------------------------------

const CHANGES_POST_RE = /^\/api\/articles\/([^/]+)\/changes$/
const CHANGES_GET_RE = /^\/api\/articles\/changes\/([^/]+)$/
const CHANGES_CLOSE_RE = /^\/api\/articles\/changes\/([^/]+)\/items\/([^/]+)\/close$/
const CHANGE_RECIPIENTS = ['lapszabasz', 'brainy'] as const

/** What the stored batch says about who made it: a principal kind, never a credential. */
function principalKind(ctx: RouteContext): string {
  const kind = ctx.auth?.kind
  return kind === 'session' ? 'owner' : kind === 'device' ? 'owner-bridge' : 'owner-token'
}

/** The batch is already stored when this runs, so a failure here is logged and reported, never a 500 that invites a duplicate. */
function notifyBatch(entry: ArticleEntry, batch: ChangeBatch): { lapszabasz: boolean; brainy: boolean; kanban: boolean } {
  const summary = batchSummary(batch)
  const sent = { lapszabasz: false, brainy: false, kanban: false }
  for (const agent of CHANGE_RECIPIENTS) {
    try {
      createAgentMessage('articles', agent, summary, 'articles (dashboard)')
      sent[agent] = true
    } catch (err) {
      logger.warn({ to: agent, batch: batch.id, err: err instanceof Error ? err.message : 'unknown' }, 'Article change message not queued')
    }
  }
  if (entry.card) {
    try {
      addKanbanComment(entry.card, 'dashboard', summary)
      sent.kanban = true
    } catch (err) {
      logger.warn({ card: entry.card, batch: batch.id, err: err instanceof Error ? err.message : 'unknown' }, 'Article change kanban comment failed')
    }
  }
  return sent
}

async function handleChangesPost(ctx: RouteContext, cfg: ArticlesConfig, key: string): Promise<void> {
  const { res } = ctx
  const entry = KEY_RE.test(key) ? getEntry(key) : null
  if (!entry) { json(res, { error: 'not_found' }, 404); return }
  // A cms entry is edited in Sveltia, not by a change batch: refused before any read, store write or agent message.
  if (isCmsBranch(entry.branch)) { json(res, { error: 'cms_entry_edit_in_sveltia' }, 409); return }
  if (!isJsonRequest(ctx)) { json(res, { error: 'content_type_must_be_json' }, 415); return }
  const declared = Number(ctx.req.headers['content-length'])
  if (Number.isFinite(declared) && declared > CHANGES_BODY_MAX) { json(res, { error: 'body_too_large' }, 413); return }
  let body: unknown
  try {
    body = JSON.parse((await readBody(ctx.req, { maxBytes: CHANGES_BODY_MAX })).toString('utf8'))
  } catch (err) {
    if (err instanceof RequestBodyTooLargeError) { json(res, { error: 'body_too_large' }, 413); return }
    json(res, { error: 'body_invalid' }, 400)
    return
  }
  const version = await loadVersion(cfg, entry)
  const r = submitChanges(entry.key, body, version, principalKind(ctx))
  if (!r.ok) { json(res, { error: r.error }, r.status); return }
  logger.info({ key: entry.key, batch: r.batch.id, items: r.batch.items.length }, 'Article change batch stored')
  json(res, { ok: true, batch_id: r.batch.id, items: r.batch.items.length, notified: notifyBatch(entry, r.batch) })
}

function handleChangeClose(ctx: RouteContext, batchId: string, itemId: string): void {
  const r = closeItem(batchId, itemId, principalKind(ctx))
  if (!r.ok) { json(ctx.res, { error: r.error }, r.status); return }
  logger.info({ batch: batchId, item: itemId }, 'Article change item closed')
  json(ctx.res, { ok: true, item: { id: r.item.id, status: 'lezarva' }, batch_status: r.batch.status })
}

// --- publish approval (card fe3ed181, B2) ---------------------------------------------

const APPROVE_POST_RE = /^\/api\/articles\/([^/]+)\/approve$/
const PUBLISH_CONSUME_RE = /^\/api\/articles\/([^/]+)\/publish-consume$/
const PUBLISH_BODY_MAX = 4 * 1024
const HASH_RE = /^[0-9a-f]{64}$/
const COMMIT_RE = /^[0-9a-f]{40}$/
const APPROVAL_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const CONSUME_STATUS: Record<string, number> = { bad_request: 400, not_found: 404 }

/** A small JSON object body with exactly the `allowed` fields; the error answer is written here, null is returned. */
async function readSmallJson(ctx: RouteContext, allowed: readonly string[]): Promise<Record<string, unknown> | null> {
  const { res } = ctx
  if (!isJsonRequest(ctx)) { json(res, { error: 'content_type_must_be_json' }, 415); return null }
  const declared = Number(ctx.req.headers['content-length'])
  if (Number.isFinite(declared) && declared > PUBLISH_BODY_MAX) { json(res, { error: 'body_too_large' }, 413); return null }
  let body: unknown
  try {
    body = JSON.parse((await readBody(ctx.req, { maxBytes: PUBLISH_BODY_MAX })).toString('utf8'))
  } catch (err) {
    if (err instanceof RequestBodyTooLargeError) { json(res, { error: 'body_too_large' }, 413); return null }
    json(res, { error: 'body_invalid' }, 400)
    return null
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) { json(res, { error: 'body_not_object' }, 400); return null }
  const extra = Object.keys(body).find((k) => !allowed.includes(k))
  if (extra !== undefined) { json(res, { error: 'unknown_field' }, 400); return null }
  return body as Record<string, unknown>
}

const FOREIGN_FILES_MAX = 20

/** `live`: the live-branch commit the check measured against (the approve binds it, the consume re-checks it). */
type PublishScope = { ok: true; live: string } | { ok: false; status: number; body: Record<string, unknown> }

/**
 * The approval binds a whole commit but the version hash covers only the article files, so the files
 * merging the commit would change on the live branch (the real merge result, see mergeChangedFiles) must all belong to
 * the article: its HU/EN markdown and the repo paths of the images this very version references, all of which are read
 * and under the hash (else image_unbound). Anything else is refused (foreign_files). A merge that conflicts is refused
 * (merge_conflict), and so is one whose result at an article path is not the tip's own bytes (merge_differs). Every
 * allowed path must also be a plain file (100644/100755, so no symlink or submodule: bad_file_mode), an image already on
 * the live branch is never changed (overwrites_shared_image), and the HU/EN path must not be another registered
 * article's (path_taken).
 */
async function checkPublishScope(cfg: ArticlesConfig, entry: ArticleEntry, v: ArticleVersion): Promise<PublishScope> {
  // Two registry entries naming one file would let one article's approval overwrite the other's live text.
  const clash = loadRegistry().find((e) => e.key !== entry.key && [e.hu_path, e.en_path].some((p) => p !== undefined && (p === entry.hu_path || p === entry.en_path)))
  if (clash) return { ok: false, status: 409, body: { error: 'path_taken', key: clash.key } }
  // An EN markdown that exists but could not be read is outside the version hash while its path is allowed to change.
  if (entry.en_path && v.unbound.includes(entry.en_path)) return { ok: false, status: 409, body: { error: 'en_unbound', path: entry.en_path } }
  // An image whose bytes are outside the version hash (unresolved, deleted, unreadable, over the cap) would let its
  // path change unreviewed, so its path is never allowed: while one is left the version cannot be published.
  if (v.unbound.length > 0) return { ok: false, status: 409, body: { error: 'image_unbound', src: v.unbound[0], srcs: v.unbound.slice(0, FOREIGN_FILES_MAX) } }
  const liveBranch = articlesLiveBranch()
  const liveRes = liveBranch && isSafeBranch(liveBranch) ? await fetchLiveCommit(cfg.repo, liveBranch) : null
  if (!liveRes) return { ok: false, status: 409, body: { error: 'live_branch_missing' } }
  if (!liveRes.ok) return { ok: false, status: 409, body: { error: liveRes.error === 'unsafe_repo' ? 'unsafe_repo_config' : liveRes.error } }
  const live = liveRes.commit
  let merge: MergeChanges
  try {
    merge = await mergeChangedFiles(cfg.repo, live, v.commit)
  } catch (err) {
    if (!(err instanceof ArticleReadError)) throw err
    // A merge driver or repo attributes could make the measured merge differ from the real one: refused, never measured.
    if (err.code === 'unsafe_repo') return { ok: false, status: 409, body: { error: 'unsafe_repo_config' } }
    return { ok: false, status: 502, body: { error: 'diff_unreadable' } }
  }
  if (merge.kind === 'conflict') return { ok: false, status: 409, body: { error: 'merge_conflict' } }
  // One translationKey, one article (card 40251e20): a cms article may not land next to another live md file that
  // carries its key. The scope below lets only this entry's own files change, so the live tree is the merged tree.
  if (isCmsBranch(entry.branch)) {
    let dup: string[]
    try {
      dup = (await filesWithTranslationKey(cfg.repo, live, entry.key)).filter((p) => p !== entry.hu_path && p !== entry.en_path)
    } catch (err) {
      if (!(err instanceof ArticleReadError)) throw err
      return { ok: false, status: 502, body: { error: 'diff_unreadable' } }
    }
    if (dup.length > 0) return { ok: false, status: 409, body: { error: 'duplicate_translation_key', files: dup.sort().slice(0, FOREIGN_FILES_MAX) } }
  }
  const changed = merge.files
  if (entry.en_path) {
    const enChange = changed.find((f) => f.path === entry.en_path)
    // Deleting the EN translation that is on the live branch is not covered by the hash: the owner never sees it.
    if (enChange?.status === 'D') return { ok: false, status: 409, body: { error: 'en_deleted', path: entry.en_path } }
    // The EN file changes yet its bytes were not read (showFile answered not_found, e.g. a timed-out cat-file): fail closed.
    if (enChange && v.enMissing) return { ok: false, status: 409, body: { error: 'en_unbound', path: entry.en_path } }
  }
  const allowed = new Set<string>([entry.hu_path])
  if (entry.en_path) allowed.add(entry.en_path)
  const imagePaths = new Set<string>()
  for (const img of v.images) if (img.repoPath) { allowed.add(img.repoPath); imagePaths.add(img.repoPath) }
  const foreign = changed.filter((f) => !allowed.has(f.path))
  if (foreign.length > 0) return { ok: false, status: 409, body: { error: 'foreign_files', files: foreign.slice(0, FOREIGN_FILES_MAX).map((f) => f.path) } }
  // Only regular files: a symlink (120000) or a submodule (160000) at an allowed path would make the merge pull in
  // something other than the bytes the hash covers. A deletion has no mode left.
  const badMode = changed.filter((f) => f.status !== 'D' && f.newMode !== '100644' && f.newMode !== '100755')
  if (badMode.length > 0) return { ok: false, status: 409, body: { error: 'bad_file_mode', files: badMode.slice(0, FOREIGN_FILES_MAX).map((f) => f.path) } }
  // An image that is already on the live branch is not changed by this check's merge: the list is measured against the
  // live commit itself (M/T), and a new image whose path appeared on the live branch meanwhile conflicts (merge_conflict
  // above). Other pages may use it, and no folder can be proven to belong to this article (a key may equal a shared
  // folder name such as `authors` or `en`). New images only. Git still decides the final merge: a conflict resolved by
  // hand outside this check is not covered.
  const shared = changed.filter((f) => imagePaths.has(f.path) && f.path !== entry.hu_path && f.path !== entry.en_path
    && (f.status === 'M' || f.status === 'T'))
  if (shared.length > 0) return { ok: false, status: 409, body: { error: 'overwrites_shared_image', files: shared.slice(0, FOREIGN_FILES_MAX).map((f) => f.path) } }
  // The hash covers the tip's bytes; where git would combine both sides the merged bytes were never shown to the owner.
  if (merge.drift.length > 0) return { ok: false, status: 409, body: { error: 'merge_differs', files: merge.drift.slice(0, FOREIGN_FILES_MAX) } }
  return { ok: true, live }
}

/** The owner asks for the article's publish approval; the server reads the tip and the hash itself and files it. */
async function handleApprove(ctx: RouteContext, cfg: ArticlesConfig, key: string): Promise<void> {
  const { res } = ctx
  const entry = KEY_RE.test(key) ? getEntry(key) : null
  if (!entry) { json(res, { error: 'not_found' }, 404); return }
  const body = await readSmallJson(ctx, ['version_hash'])
  if (!body) return
  const asked = body['version_hash']
  if (typeof asked !== 'string' || !HASH_RE.test(asked)) { json(res, { error: 'bad_version_hash' }, 400); return }
  const v = await loadVersion(cfg, entry, freshTip(entry))
  // The one extra await comes BEFORE the synchronous section below, which stays await-free.
  const scope = COMMIT_RE.test(v.commit) ? await checkPublishScope(cfg, entry, v) : null
  // Nothing below awaits: the checks and the filing see one state, so two requests cannot both file.
  if (!COMMIT_RE.test(v.commit)) { json(res, { error: 'commit_unreadable' }, 502); return }
  if (asked !== v.hash) { json(res, { error: 'stale_version' }, 409); return }
  if (hasOpenChanges(entry, v)) { json(res, { error: 'open_changes' }, 409); return }
  if (!scope || !scope.ok) { if (scope) json(res, scope.body, scope.status); return }
  // The same version the page shows (hash AND tip): a request filed for an older tip with the same bytes cannot be spent
  // any more, so it must not block a new one (the page offers can_request for it).
  const state = publishStateFor(entry.key, { versionHash: v.hash, commit: v.commit })
  if (state.state === 'pending') { json(res, { error: 'already_pending', approval_id: state.approval_id }, 409); return }
  if (state.state !== 'none') { json(res, { error: 'already_approved', approval_id: state.approval_id }, 409); return }
  const payload = { key: entry.key, branch: entry.branch, commit: v.commit, liveCommit: scope.live, versionHash: v.hash }
  const built = buildArticlePublishPayload(payload)
  const approval = fileServerApproval({
    agent_id: ARTICLE_PUBLISH_REQUESTER,
    category: ARTICLE_PUBLISH_CATEGORY,
    action_description: articlePublishDescription(fmString(v.hu.data, 'title') ?? '', { key: entry.key, branch: entry.branch, commit: v.commit }),
    action_payload: built.canonical,
    content_hash: built.contentHash,
    timeout_seconds: ARTICLE_PUBLISH_TIMEOUT_S,
  })
  logger.info({ key: entry.key, approval: approval.id, commit: v.commit.slice(0, 12) }, 'Article publish approval filed')
  json(res, { approval_id: approval.id })
}

/** Only lapszabasz: its own per-agent token (the gate authenticated it), or a valid X-Agent-Key signed as lapszabasz. Never a claim. */
function isLapszabasz(ctx: RouteContext): boolean {
  if (ctx.auth?.kind === 'token' && ctx.auth.tokenAgent === ARTICLE_PUBLISH_REQUESTER) return true
  const v = vaultReadSignature(ctx.req, ctx.auth)
  return v.sig === 'signed' && v.signedAgent === ARTICLE_PUBLISH_REQUESTER
}

/** Lapszabasz spends the owner's approval: the answer names the one commit it may merge. */
async function handlePublishConsume(ctx: RouteContext, cfg: ArticlesConfig, key: string): Promise<void> {
  const { res } = ctx
  if (!isLapszabasz(ctx)) { json(res, { error: 'signer_not_allowed' }, 403); return }
  const entry = KEY_RE.test(key) ? getEntry(key) : null
  if (!entry) { json(res, { error: 'not_found' }, 404); return }
  const body = await readSmallJson(ctx, ['approval_id'])
  if (!body) return
  const id = body['approval_id']
  if (typeof id !== 'string' || !APPROVAL_ID_RE.test(id)) { json(res, { error: 'bad_approval_id' }, 400); return }
  // The owner the button trace must name. Unresolved = nothing can be verified: refuse (never consume).
  const ownerId = telegramOwnerUserId()
  if (ownerId === null) { json(res, { error: 'owner_unresolved' }, 503); return }
  // The branch tip NOW, then one synchronous transaction that re-checks everything and spends the row.
  const v = await loadVersion(cfg, entry, freshTip(entry))
  // Files outside the article: refused BEFORE the row is touched, so nothing is consumed.
  let liveVerified: string | null = null
  if (COMMIT_RE.test(v.commit)) {
    const scope = await checkPublishScope(cfg, entry, v)
    if (!scope.ok) {
      logger.warn({ key: entry.key, reason: scope.body['error'] }, 'Article publish approval not consumed')
      json(res, scope.body, scope.status)
      return
    }
    // The live branch must still be where the approve measured it, or have moved forward from there: a ref moved back
    // or sideways would make the scope above measure against a commit the owner's approval never saw.
    const approvedLive = approvedLiveCommit(id)
    if (approvedLive !== null) {
      try {
        if (approvedLive === scope.live || await isAncestor(cfg.repo, approvedLive, scope.live)) liveVerified = approvedLive
      } catch (err) {
        if (!(err instanceof ArticleReadError)) throw err
      }
    }
  }
  const r = consumeArticlePublishApproval({
    id, key: entry.key, ownerId, consumer: ARTICLE_PUBLISH_REQUESTER,
    current: { branch: entry.branch, commit: v.commit, versionHash: v.hash, liveVerified },
  })
  if (!r.ok) {
    logger.warn({ key: entry.key, reason: r.reason }, 'Article publish approval not consumed')
    // A cms tip comes from origin (fetched fresh above): a different one is tip_moved. A content branch keeps `moved`.
    json(res, { error: r.reason === 'moved' && isCmsBranch(entry.branch) ? 'tip_moved' : r.reason }, CONSUME_STATUS[r.reason] ?? 409)
    return
  }
  logger.info({ key: entry.key, approval: id, commit: r.payload.commit.slice(0, 12) }, 'Article publish approval consumed')
  json(res, { ok: true, branch: r.payload.branch, commit: r.payload.commit, version_hash: r.payload.version_hash })
}

// --- dispatcher -----------------------------------------------------------------

const ARTICLE_PATH_RE = /^\/api\/articles\/([^/]+)(?:\/asset\/([^/]+))?$/

// The page shell (/articles, /articles.js) is public HTML like /video-review: it
// holds no article data, and every /api/articles* call it makes is behind the auth
// gate. It is served before the config check, so an unconfigured install still shows
// the page with the 503 message instead of a bare 404. webDir is optional so API-only
// callers (and the S2 route tests) keep the one-argument call.
export async function tryHandleArticles(ctx: RouteContext, webDir?: string): Promise<boolean> {
  const { path, method, res } = ctx
  if (webDir !== undefined) {
    if (path === '/articles' && (method === 'GET' || method === 'HEAD')) {
      serveFile(ctx.req, res, join(webDir, 'articles.html'))
      return true
    }
    if (path === '/articles.js' && (method === 'GET' || method === 'HEAD')) {
      serveFile(ctx.req, res, join(webDir, 'articles.js'))
      return true
    }
  }
  if (path !== '/api/articles' && !path.startsWith('/api/articles/')) return false

  const cfg = articlesConfig()
  if (!cfg) { json(res, { error: 'articles_not_configured' }, 503); return true }

  try {
    if (path === '/api/articles/registry' && method === 'POST') {
      await handleRegistryWrite(ctx, cfg)
      return true
    }
    if (path === '/api/articles/registry') { methodNotAllowed(res, method, ['POST']); return true }

    // Change requests: the owner writes (the gate runs before any body is read), a lapszabasz token reads one batch.
    const closeMatch = CHANGES_CLOSE_RE.exec(path)
    if (method === 'POST' && closeMatch) {
      if (!mayActAsOwner(ctx.auth, ctx.req)) { refuseOwner(res); return true }
      handleChangeClose(ctx, closeMatch[1]!, closeMatch[2]!)
      return true
    }
    if (closeMatch) { methodNotAllowed(res, method, ['POST']); return true }
    const postChangesMatch = CHANGES_POST_RE.exec(path)
    if (method === 'POST' && postChangesMatch) {
      if (!mayActAsOwner(ctx.auth, ctx.req)) { refuseOwner(res); return true }
      await handleChangesPost(ctx, cfg, postChangesMatch[1]!)
      return true
    }
    if (postChangesMatch) { methodNotAllowed(res, method, ['POST']); return true }
    // Publish approval: the owner asks (gate first), lapszabasz spends (its own check inside, the gate row binds its token).
    const approveMatch = APPROVE_POST_RE.exec(path)
    if (method === 'POST' && approveMatch) {
      if (!mayActAsOwner(ctx.auth, ctx.req)) { refuseOwner(res); return true }
      await handleApprove(ctx, cfg, approveMatch[1]!)
      return true
    }
    if (approveMatch) { methodNotAllowed(res, method, ['POST']); return true }
    const publishConsumeMatch = PUBLISH_CONSUME_RE.exec(path)
    if (method === 'POST' && publishConsumeMatch) {
      await handlePublishConsume(ctx, cfg, publishConsumeMatch[1]!)
      return true
    }
    if (publishConsumeMatch) { methodNotAllowed(res, method, ['POST']); return true }
    if (method !== 'GET') { methodNotAllowed(res, method, ['GET']); return true }
    const getChangesMatch = CHANGES_GET_RE.exec(path)
    if (getChangesMatch) {
      const batch = BATCH_ID_RE.test(getChangesMatch[1]!) ? findBatch(getChangesMatch[1]!) : null
      // Verbatim: the item texts go out unchanged (no path scrubbing); the batch holds no path.
      if (!batch) json(res, { error: 'not_found' }, 404)
      else json(res, batch)
      return true
    }
    if (path === '/api/articles/live-status') {
      const branch = articlesLiveBranch()
      if (!branch || !isSafeBranch(branch)) { json(res, { ok: false, branch: branch ?? null, error: 'live_branch_missing' }); return true }
      const r = await fetchLiveCommit(cfg.repo, branch)
      json(res, r.ok ? { ok: true, branch, live_commit: r.commit } : { ok: false, branch, error: r.error })
      return true
    }
    if (path === '/api/articles') { sendJson(ctx, cfg, await listJson(cfg)); return true }

    const m = ARTICLE_PATH_RE.exec(path)
    if (!m || !KEY_RE.test(m[1]!)) { json(res, { error: 'not_found' }, 404); return true }
    const entry = getEntry(m[1]!)
    if (!entry) { json(res, { error: 'not_found' }, 404); return true }
    if (m[2] !== undefined) { await serveAsset(ctx, cfg, entry, m[2]); return true }
    sendJson(ctx, cfg, await articleJson(cfg, entry))
  } catch (err) {
    readError(ctx, err)
  }
  return true
}
