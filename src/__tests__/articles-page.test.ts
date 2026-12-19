import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { allowKey, scanAppJs } from './helpers/app-js-sink-scan.js'

// Card 7b674eec, node S3: the article review page. The page shows text from git
// branches and agent-written files, so the one rule that must not drift is: no
// untrusted string reaches an HTML sink. The same sink scanner that guards
// web/app.js runs here over web/articles.js; the only reviewed sink is the
// server-rendered, already sanitised block html (src/web/articles/render.ts).
const __dirname = dirname(fileURLToPath(import.meta.url))
const web = join(__dirname, '..', '..', 'web')
const js = readFileSync(join(web, 'articles.js'), 'utf8')
const html = readFileSync(join(web, 'articles.html'), 'utf8')
// whole-line comments out, so a comment that names a sink does not count as one
const code = js.replace(/^\s*\/\/.*$/gm, '')

describe('web/articles.js sinks', () => {
  const { strict, review } = scanAppJs(js, [])
  const fmt = (r: { line: number; context: string; fn: string; expr: string }) => `articles.js:${r.line} [${r.context}] ${allowKey(r)}`

  it('has no strict finding (urls only through safeHref, no selectors or handlers built from data)', () => {
    expect(strict.map(fmt)).toEqual([])
  })

  it('the only reviewed finding is the block html in setBlockHtml', () => {
    // fn is the enclosing function chain (the file is one IIFE), so match the end
    expect(review.filter((r) => !(r.context === 'innerHTML=' && r.fn.endsWith('setBlockHtml'))).map(fmt)).toEqual([])
    expect(review.length).toBe(1)
  })

  it('the file has exactly one innerHTML and none of the other markup sinks', () => {
    expect(code.match(/\binnerHTML\b/g)?.length).toBe(1)
    expect(code.match(/\.innerHTML\s*=/g)?.length).toBe(1)
    for (const sink of ['outerHTML', 'insertAdjacentHTML', 'document.write', 'srcdoc', 'createContextualFragment', 'DOMParser', 'eval(', 'new Function', 'setHTMLUnsafe']) {
      expect(code.includes(sink), sink).toBe(false)
    }
    // the assignment sits in setBlockHtml and nowhere else
    const fn = /function setBlockHtml\([^)]*\)\s*\{([\s\S]*?)\n  \}/.exec(code)
    expect(fn).not.toBeNull()
    expect(fn![1]).toMatch(/\.innerHTML\s*=/)
  })

  it('setBlockHtml is only fed the server block html (b.html)', () => {
    const calls = [...code.matchAll(/setBlockHtml\(([^)]*)\)/g)].map((m) => m[1]!.trim()).filter((a) => a !== 'holder, html')
    expect(calls).toEqual(['holder, b.html'])
  })

  it('the site css goes in as <style> textContent inside a shadow root', () => {
    expect(js).toMatch(/attachShadow\(\{ mode: 'open' \}\)/)
    expect(js).toMatch(/style\.textContent = HOST_CSS \+ scopeSiteCss\(art\.siteCss\)/)
    expect(js).toMatch(/root\.appendChild\(style\)/)
    expect(js).toMatch(/':host \{ all: initial; display: block; \}/)
  })

  it('every link and image source is assigned through safeHref', () => {
    const urlWrites = [...js.matchAll(/\.(?:href|src)\s*=\s*([^\n]+)/g)].map((m) => m[1]!.trim())
    expect(urlWrites.length).toBeGreaterThan(0)
    for (const rhs of urlWrites) expect(rhs, rhs).toMatch(/^safeHref\(/)
    // the two variables are initialised from safeHref as well
    expect(js).toMatch(/var url = c\.assetUrl \? safeHref\(c\.assetUrl\) : ''/)
    expect(js).toMatch(/var href = safeHref\(s\.url\)/)
  })

  it('safeHref lets through only http(s), the article asset path and blob: urls', () => {
    const m = /function safeHref\(u\) \{([\s\S]*?)\n  \}/.exec(js)
    expect(m).not.toBeNull()
    // run the real function body
    const safeHref = new Function('u', m![1]!) as (u: unknown) => string
    expect(safeHref('https://www.fireeng.hu/blog/x')).toBe('https://www.fireeng.hu/blog/x')
    expect(safeHref('/api/articles/bio-1/asset/img-cover?v=' + 'a'.repeat(64))).toMatch(/^\/api\/articles\//)
    expect(safeHref('blob:https://localhost/abc')).toMatch(/^blob:/)
    for (const bad of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,x', '//evil.example/x', '/api/other', '/api/articles/../x', 'vbscript:x', '', null, undefined, 42]) {
      expect(safeHref(bad), String(bad)).toBe('')
    }
  })
})

describe('web/articles.html and the page contract', () => {
  it('loads only /articles.js and has no inline script or handler', () => {
    expect([...html.matchAll(/<script\b[^>]*>/gi)].map((m) => m[0])).toEqual(['<script src="/articles.js">'])
    expect(html).not.toMatch(/\son[a-z]+\s*=/i)
  })

  it('shows the banner, the hint and the Hungarian actions', () => {
    expect(html).toContain('Közelítő nézet: a szöveg a cikk-ág pontos tartalma, a kinézet a honlap stílusának közelítése.')
    expect(html).toContain('Az Élesítés és az Elvetés a következő körben (B) készül.')
    for (const id of ['ar-send', 'ar-approve', 'ar-reject']) {
      expect(html, id).toMatch(new RegExp(`id="${id}"[^>]*\\bdisabled\\b`))
    }
    expect(html).toContain('Teljes bekezdés csere')
  })

  it('the bottom sheet rule exists below 700px', () => {
    expect(html).toMatch(/@media \(max-width: 700px\)[\s\S]*\.ar-editor \{ position: fixed;[^}]*bottom: 0/)
  })

  it('labels every registry status in Hungarian', () => {
    for (const s of ['Vázlat', 'Lángész átnézte', 'Jóváhagyásra vár', 'Módosítás kérve', 'Jóváhagyva', 'Élő', 'Elvetve']) {
      expect(js).toContain(`'${s}'`)
    }
  })

  it('the publish approval goes through apiPost with the shown hash, and its texts are set through textContent only', () => {
    expect(js).toContain("'/approve', { version_hash: state.art.hash }")
    const fn = /function publishText\(p\) \{[\s\S]*?\n  \}\n/.exec(js)
    expect(fn).not.toBeNull()
    const render = /function renderPublish\(\) \{[\s\S]*?\n  \}\n/.exec(js)![0]
    expect(render).toMatch(/span\.textContent = publishText\(p\)/)
    expect(render).toMatch(/btn\.textContent = 'Élesítés kérése'/)
    expect(fn![0] + render).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML/)
  })

  it('a cms article hides the send button and the note editor and shows the Sveltia link', () => {
    const tag = /<a\b[^>]*id="ar-sveltia"[^>]*>/.exec(html)
    expect(tag).not.toBeNull()
    expect(tag![0]).toMatch(/\bhidden\b/)
    expect(tag![0]).toContain('target="_blank"')
    expect(tag![0]).toContain('rel="noopener noreferrer"')
    expect(html).toContain('Szerkesztés a Sveltiában')
    expect(html).toMatch(/id="ar-approve"/)
    const render = /function renderCms\(\) \{[\s\S]*?\n  \}\n/.exec(js)![0]
    expect(render).toMatch(/state\.art\.source === 'cms'/)
    expect(render).toMatch(/\$\('ar-send'\)\.hidden = cms/)
    expect(render).toMatch(/link\.href = safeHref\(url\)/)
    expect(render).not.toMatch(/innerHTML/)
    expect(js).toMatch(/renderPublish\(\)\n\s+renderCms\(\)/)
    expect(js).toMatch(/function openEditor\(target, existing\) \{\n\s+if \(state\.art && state\.art\.source === 'cms'\) return/)
    expect(code.match(/\binnerHTML\b/g)?.length).toBe(1)
  })

  it('keeps the drafts per article key and version hash, in sessionStorage', () => {
    expect(js).toMatch(/NOTES_KEY \+ state\.art\.key \+ ':' \+ state\.art\.hash/)
    expect(js).toContain('sessionStorage.setItem(storeKey()')
  })

  it('sends the dashboard bearer like video-review.js and nothing else', () => {
    expect(js).toContain("var TOKEN_KEY = 'marveen-dashboard-token'")
    expect(js).toContain("headers.set('Authorization', 'Bearer ' + t)")
    // S4: the one write the page makes is the JSON POST of apiPost (change requests and item close); never PUT/PATCH/DELETE
    expect(js).not.toMatch(/method:\s*'(?:PUT|PATCH|DELETE)'/)
    expect(js.match(/method:\s*'POST'/g) ?? []).toHaveLength(1)
    expect(js).toMatch(/async function apiPost\(path, body\) \{[\s\S]*?method: 'POST'/)
  })
})
