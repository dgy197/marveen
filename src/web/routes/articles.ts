import { closeSync, readSync } from 'node:fs'
import { extname, join } from 'node:path'
import { PROJECT_ROOT } from '../../config.js'
import { addKanbanComment, createAgentMessage } from '../../db.js'
import { logger } from '../../logger.js'
import { articlesConfig, type ArticlesConfig } from '../articles/config.js'
import { ArticleReadError, IMAGE_MAX_BYTES, MD_MAX_BYTES, resolveCommit, showFile } from '../articles/git-reader.js'
import { batchSummary, BODY_MAX_BYTES as CHANGES_BODY_MAX, BATCH_ID_RE, closeItem, findBatch, submitChanges, viewBatches, type ChangeBatch } from '../articles/changes.js'
import { fmString, parseFrontmatter, type FmData } from '../articles/frontmatter.js'
import { renderBlock, type RenderContext, type RenderImage } from '../articles/render.js'
import { getEntry, loadRegistry, openSocialFile, upsertEntry, type ArticleEntry } from '../articles/registry.js'
import { FM_FIELDS, loadArticleVersion, type ArticleVersion, type LangVersion } from '../articles/version.js'
import { json, methodNotAllowed, readBody, RequestBodyTooLargeError, serveFile } from '../http-helpers.js'
import { vaultReadSignature } from '../vault-acl.js'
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

const KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/
const IMAGE_ID_RE = /^img-(?:cover|[0-9a-f]{12})$/
const REGISTRY_SIGNERS: ReadonlySet<string> = new Set(['lapszabasz', 'brainy'])
const REGISTRY_MAX_BYTES = 16 * 1024
const RESERVED_KEYS: ReadonlySet<string> = new Set(['registry', 'changes'])
const SOCIAL_MAX_BYTES = 64 * 1024
const CSS_MAX_BYTES = 256 * 1024
const META_STRING_MAX = 2000
const CACHE_MAX = 8
const TITLE_CACHE_MAX = 300
const LIST_CONCURRENCY = 4

const IMAGE_TYPES: Record<string, string> = {
  '.webp': 'image/webp',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
}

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

async function loadVersion(cfg: ArticlesConfig, entry: ArticleEntry): Promise<ArticleVersion> {
  const commit = await resolveCommit(cfg.repo, entry.branch)
  if (!commit) throw new ArticleReadError('branch_not_found', `branch_not_found: ${entry.branch}`)
  const hit = versionCache.get(versionKey(commit, entry))
  if (hit) return hit
  const v = await loadArticleVersion(cfg, entry)
  remember(versionCache, versionKey(v.commit, entry), v, CACHE_MAX)
  return v
}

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
      : err.code === 'git_failed' ? 502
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
      try {
        commit = await resolveCommit(cfg.repo, e.branch)
        if (!commit) error = 'branch_not_found'
      } catch {
        error = 'bad_branch'
      }
      const title = commit ? await titleOf(cfg, e, commit) : null
      rows[i + j] = {
        key: e.key,
        title,
        status: e.status,
        commit: commit ? commit.slice(0, 12) : null,
        updated_at: e.updated_at,
        ...(e.pr !== undefined ? { pr: e.pr } : {}),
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

async function handleRegistryWrite(ctx: RouteContext): Promise<void> {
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
  // 'registry' and 'changes' are path segments of routes under /api/articles/, so an article cannot own those keys.
  if (typeof body === 'object' && body !== null && RESERVED_KEYS.has(String((body as Record<string, unknown>)['key']))) {
    json(res, { error: 'reserved_key' }, 400)
    return
  }
  const key = typeof body === 'object' && body !== null ? (body as Record<string, unknown>)['key'] : undefined
  const before = typeof key === 'string' ? getEntry(key) : null
  const r = upsertEntry(body, signer.agent)
  if (!r.ok) {
    const status = r.error === 'registry_full' ? 409 : r.error === 'registry_unreadable' ? 500 : 400
    json(res, { error: r.error }, status)
    return
  }
  logger.info({ agent: signer.agent, key: r.entry.key, created: before === null, fields: changedFields(before, r.entry) }, 'Article registry write')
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
      await handleRegistryWrite(ctx)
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
    if (method !== 'GET') { methodNotAllowed(res, method, ['GET']); return true }
    const getChangesMatch = CHANGES_GET_RE.exec(path)
    if (getChangesMatch) {
      const batch = BATCH_ID_RE.test(getChangesMatch[1]!) ? findBatch(getChangesMatch[1]!) : null
      // Verbatim: the item texts go out unchanged (no path scrubbing); the batch holds no path.
      if (!batch) json(res, { error: 'not_found' }, 404)
      else json(res, batch)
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
