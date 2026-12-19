// ARTICLEREVIEW (card 7b674eec, node S3): the article review page. Same auth as
// the dashboard (and as video-review.js): the bearer token the dashboard stored
// after its ?token= bootstrap (localStorage), sent only to same-origin /api/ calls.
//
// Safety contract (pinned by src/__tests__/articles-page.test.ts):
// - every server string reaches the DOM through textContent / properties;
// - the ONLY innerHTML in this file is setBlockHtml(), which receives the block
//   html the server already rendered escape-first (src/web/articles/render.ts);
// - every URL goes through safeHref();
// - the site CSS goes into a <style> element's textContent inside a shadow root,
//   so it cannot restyle the dashboard.
(function () {
  'use strict'
  var TOKEN_KEY = 'marveen-dashboard-token'
  var NOTES_KEY = 'marveen-articles-notes:'
  var KEY_RE = /^[a-z0-9][a-z0-9-]{0,79}$/
  var $ = function (id) { return document.getElementById(id) }

  var STATUS_HU = {
    vazlat: 'Vázlat',
    langesz_atnezte: 'Lángész átnézte',
    jovahagyasra_var: 'Jóváhagyásra vár',
    modositas_kerve: 'Módosítás kérve',
    jovahagyva: 'Jóváhagyva',
    elo: 'Élő',
    elvetve: 'Elvetve',
  }
  var KIND_HU = { heading: 'Cím', paragraph: 'Bekezdés', list: 'Lista', table: 'Táblázat', html: 'HTML-blokk' }
  var NOTE_KIND_HU = { note: 'megjegyzés', replace: 'teljes bekezdés csere', image: 'képmegjegyzés' }

  // The shadow-root stylesheet: the host reset first, then the (rewritten) site CSS,
  // then the review chrome (gutter buttons), which the site CSS cannot override.
  var HOST_CSS = ':host { all: initial; display: block; }\n.art-root { display: block; position: relative; padding: 0 12px 24px 46px; }\n'
  var CHROME_CSS = [
    '.ab { position: relative; }',
    '.art-root .gb, .art-root .gi { all: unset; box-sizing: border-box; cursor: pointer; font: 14px/1 sans-serif; color: #444; background: #f1efe8; border: 1px solid #c9c6ba; border-radius: 6px; text-align: center; }',
    '.art-root .gb { position: absolute; left: -38px; top: 2px; width: 28px; height: 28px; line-height: 26px; }',
    '.art-root .gi { display: inline-block; width: 26px; height: 26px; line-height: 24px; margin: 4px; vertical-align: top; }',
    '.art-root .gb:hover, .art-root .gi:hover, .art-root .gb:focus-visible, .art-root .gi:focus-visible { background: #ffe9c7; border-color: #d97757; outline: 2px solid #d97757; outline-offset: 1px; }',
    '.art-root .gb.noted, .art-root .gi.noted { background: #ffd9a8; border-color: #d97757; font-weight: 700; }',
    '.art-root .flash { outline: 3px solid #d97757; outline-offset: 4px; }',
    '.art-root .ab-miss, .art-root .meta-line { font: 13px/1.4 sans-serif; color: #666; }',
    '.art-root .mi-mark { display: inline-block; border: 1px solid #af1e23; color: #af1e23; border-radius: 999px; padding: 1px 10px; font: 12px/1.6 sans-serif; margin-left: 8px; }',
    '.art-root img { max-width: 100%; height: auto; }',
  ].join('\n')

  var state = {
    list: [],
    key: null,
    art: null,
    lang: 'hu',
    notes: [],
    marks: [],        // { btn, type, id } of the gutter buttons of the shown language
    editing: null,    // { type, id, label, noteId }
    blobUrls: [],
    seq: 0,           // guards against a slow response landing after a newer navigation
  }

  function token() {
    try { return localStorage.getItem(TOKEN_KEY) || '' } catch (e) { return '' }
  }

  function authHeaders() {
    var headers = new Headers()
    var t = token()
    if (t) headers.set('Authorization', 'Bearer ' + t)
    return headers
  }

  async function api(path) {
    var res = await fetch(path, { method: 'GET', headers: authHeaders(), credentials: 'same-origin' })
    var data = null
    try { data = await res.json() } catch (e) { data = null }
    if (!res.ok) {
      var err = new Error((data && data.error) || ('http_' + res.status))
      err.status = res.status
      throw err
    }
    return data
  }

  async function apiPost(path, body) {
    var headers = authHeaders()
    headers.set('Content-Type', 'application/json')
    var res = await fetch(path, { method: 'POST', headers: headers, credentials: 'same-origin', body: JSON.stringify(body || {}) })
    var data = null
    try { data = await res.json() } catch (e) { data = null }
    if (!res.ok) {
      var err = new Error((data && data.error) || ('http_' + res.status))
      err.status = res.status
      throw err
    }
    return data
  }

  // The single URL gate of the page: http(s) links, the article asset path and blob: URLs.
  function safeHref(u) {
    var s = typeof u === 'string' ? u : ''
    if (/^https?:\/\//i.test(s)) return s
    if (/^\/api\/articles\/[a-z0-9-]+\/asset\/img-[a-z0-9]+\?v=[0-9a-f]+$/.test(s)) return s
    if (/^blob:/i.test(s)) return s
    return ''
  }

  // The ONLY innerHTML of this file: block html the server rendered and sanitised.
  function setBlockHtml(holder, html) {
    holder.innerHTML = typeof html === 'string' ? html : ''
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag)
    if (cls) n.className = cls
    if (text !== undefined && text !== null) n.textContent = String(text)
    return n
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild)
  }

  function msg(text, isErr) {
    var m = $('ar-msg')
    m.textContent = text || ''
    m.className = 'ar-msg' + (isErr ? ' err' : '')
  }

  function errorText(err) {
    var code = err && err.message
    if (err && err.status === 401) return 'Nincs bejelentkezve a böngésző: nyisd meg a dashboardot, majd térj vissza ide.'
    if (code === 'articles_not_configured') return 'A cikk-áttekintés ezen a telepítésen nincs beállítva (hiányzik az ARTICLES_REPO).'
    if (code === 'branch_not_found') return 'A cikk ága nem található a tárolóban.'
    if (code === 'not_found') return 'Nincs ilyen cikk.'
    return 'Hiba a betöltésnél: ' + (code || 'ismeretlen')
  }

  function fmtDate(s) {
    if (!s) return ''
    var d = new Date(s)
    if (isNaN(d.getTime())) return String(s)
    try { return d.toLocaleString('hu-HU', { dateStyle: 'short', timeStyle: 'short' }) } catch (e) { return d.toISOString() }
  }

  function statusLabel(s) { return STATUS_HU[s] || String(s || '') }

  // ---- list view ------------------------------------------------------------

  function renderList() {
    var ul = $('ar-list')
    clear(ul)
    if (!state.list.length) {
      ul.appendChild(el('li', 'ar-hint', 'Még nincs cikk a nyilvántartásban.'))
      return
    }
    state.list.forEach(function (a) {
      var li = document.createElement('li')
      var row = el('button', 'ar-row')
      row.type = 'button'
      var ttl = el('span', 'ttl', a.title || '(a cím nem olvasható)')
      if (a.error) ttl.appendChild(el('span', 'err', ' · ' + (a.error === 'branch_not_found' ? 'az ág nem található' : 'hiba: ' + a.error)))
      row.appendChild(ttl)
      row.appendChild(el('span', 'ar-badge s-' + String(a.status || '').replace(/[^a-z_]/g, ''), statusLabel(a.status)))
      row.appendChild(el('span', 'meta', fmtDate(a.updated_at)))
      row.appendChild(el('span', 'meta', a.pr !== undefined ? 'PR #' + a.pr : ''))
      row.addEventListener('click', function () { go(a.key) })
      li.appendChild(row)
      ul.appendChild(li)
    })
  }

  async function showList() {
    var mine = ++state.seq
    state.key = null
    state.art = null
    closeEditor()
    $('ar-view').hidden = true
    $('ar-listview').hidden = false
    document.title = 'Cikkek'
    msg('Betöltés…')
    try {
      var data = await api('/api/articles')
      if (mine !== state.seq) return
      state.list = (data && Array.isArray(data.articles)) ? data.articles : []
      renderList()
      msg('')
    } catch (e) {
      if (mine !== state.seq) return
      clear($('ar-list'))
      msg(errorText(e), true)
    }
  }

  function go(key) {
    try { history.pushState(null, '', '#' + encodeURIComponent(key)) } catch (e) { /* ignore */ }
    route()
  }

  function route() {
    var key = ''
    try { key = decodeURIComponent((location.hash || '').replace(/^#/, '')) } catch (e) { key = '' }
    if (KEY_RE.test(key)) openArticle(key)
    else showList()
  }

  // ---- notes (client-side drafts) ---------------------------------------------

  function storeKey() { return NOTES_KEY + state.art.key + ':' + state.art.hash }

  function validNote(n) {
    return !!n && typeof n === 'object' && typeof n.id === 'string' && typeof n.targetId === 'string' &&
      typeof n.text === 'string' && (n.lang === 'hu' || n.lang === 'en') &&
      (n.kind === 'note' || n.kind === 'replace' || n.kind === 'image') && typeof n.label === 'string'
  }

  function loadNotes() {
    try {
      var raw = sessionStorage.getItem(storeKey())
      var arr = raw ? JSON.parse(raw) : []
      return Array.isArray(arr) ? arr.filter(validNote) : []
    } catch (e) { return [] }
  }

  function saveNotes() {
    try { sessionStorage.setItem(storeKey(), JSON.stringify(state.notes)) } catch (e) { /* private mode: drafts stay in memory */ }
  }

  function newNoteId() { return 'n' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6) }

  function noteCount(lang, id) {
    return state.notes.filter(function (n) { return n.lang === lang && n.targetId === id }).length
  }

  function refreshMarks() {
    state.marks.forEach(function (m) {
      var c = noteCount(state.lang, m.id)
      m.btn.classList.toggle('noted', c > 0)
      m.btn.textContent = c > 0 ? String(c) : '✎'
    })
  }

  function renderNotes() {
    var ul = $('ar-notes')
    clear(ul)
    $('ar-count').textContent = String(state.notes.length)
    $('ar-notes-empty').hidden = state.notes.length > 0
    $('ar-send').disabled = state.notes.length === 0 || sending
    state.notes.forEach(function (n) {
      var li = el('li', 'ar-note')
      li.appendChild(el('div', 'hd', n.lang.toUpperCase() + ' · ' + n.label + ' · ' + (NOTE_KIND_HU[n.kind] || n.kind)))
      li.appendChild(el('div', 'txt', n.text))
      var acts = el('div', 'acts')
      var jump = el('button', 'ar-btn', 'Ugrás')
      jump.type = 'button'
      jump.addEventListener('click', function () { jumpTo(n) })
      var edit = el('button', 'ar-btn', 'Szerkesztés')
      edit.type = 'button'
      edit.addEventListener('click', function () { editNote(n) })
      var del = el('button', 'ar-btn', 'Törlés')
      del.type = 'button'
      del.addEventListener('click', function () { removeNote(n.id) })
      acts.appendChild(jump)
      acts.appendChild(edit)
      acts.appendChild(del)
      li.appendChild(acts)
      ul.appendChild(li)
    })
    refreshMarks()
  }

  function removeNote(id) {
    state.notes = state.notes.filter(function (n) { return n.id !== id })
    if (state.editing && state.editing.noteId === id) closeEditor()
    saveNotes()
    renderNotes()
  }

  function jumpTo(n) {
    if (n.lang !== state.lang) {
      if (n.lang === 'en' && !state.art.en) return
      setLang(n.lang)
    }
    for (var i = 0; i < state.marks.length; i++) {
      if (state.marks[i].id === n.targetId) {
        var target = state.marks[i].btn
        target.scrollIntoView({ block: 'center', behavior: 'smooth' })
        target.classList.add('flash')
        setTimeout(function () { target.classList.remove('flash') }, 1600)
        return
      }
    }
  }

  // ---- note editor -------------------------------------------------------------

  function blockSource(id) {
    var ver = (state.art && state.art[state.lang]) || {}
    // The frontmatter anchors carry the plain title / subtitle (a replacement is a one-line value, not markdown).
    if (id === 'fm-title' || id === 'fm-description') return String((ver.meta || {})[id.slice(3)] || '')
    var blocks = ver.blocks || []
    for (var i = 0; i < blocks.length; i++) if (blocks[i].id === id) return String(blocks[i].md || '')
    return ''
  }

  function currentMode() { return $('ar-mode-replace').checked ? 'replace' : 'note' }

  function syncPlaceholder() {
    var ta = $('ar-ed-text')
    if (state.editing && state.editing.type === 'block' && currentMode() === 'replace' && !ta.value.trim()) ta.value = blockSource(state.editing.id)
    if (state.editing && state.editing.type === 'image') ta.placeholder = 'Mi a gond a képpel? (cserekép, képaláírás, vágás...)'
    else if (currentMode() === 'replace' && /^fm-/.test(state.editing ? state.editing.id : '')) ta.placeholder = 'Írd ide az új értéket (egy sor, legfeljebb 300 karakter).'
    else if (currentMode() === 'replace') ta.placeholder = 'Írd ide a bekezdés teljes új szövegét (a jelenlegi forrás elő van töltve, egy bekezdés lehet).'
    else ta.placeholder = 'Mi a gond ennél a résznél?'
  }

  function openEditor(target, existing) {
    if (state.art && state.art.source === 'cms') return
    state.editing = { type: target.type, id: target.id, label: target.label, noteId: existing ? existing.id : null }
    var isImage = target.type === 'image'
    $('ar-ed-title').textContent = isImage ? 'Képmegjegyzés' : 'Megjegyzés a részhez'
    $('ar-ed-target').textContent = state.lang.toUpperCase() + ' · ' + target.label
    $('ar-ed-modes').hidden = isImage
    $('ar-mode-note').checked = !existing || existing.kind !== 'replace'
    $('ar-mode-replace').checked = !!existing && existing.kind === 'replace'
    $('ar-ed-text').value = existing ? existing.text : ''
    $('ar-editor').hidden = false
    syncPlaceholder()
    $('ar-ed-text').focus()
  }

  function closeEditor() {
    state.editing = null
    $('ar-editor').hidden = true
    $('ar-ed-text').value = ''
  }

  function editNote(n) {
    if (n.lang !== state.lang) {
      if (n.lang === 'en' && !state.art.en) return
      setLang(n.lang)
    }
    openEditor({ type: n.kind === 'image' ? 'image' : 'block', id: n.targetId, label: n.label }, n)
  }

  function saveEditor() {
    var ed = state.editing
    if (!ed) return
    var text = $('ar-ed-text').value.trim()
    if (!text) { msg('Üres megjegyzést nem lehet menteni.', true); return }
    var kind = ed.type === 'image' ? 'image' : currentMode()
    if (kind === 'replace' && /^fm-/.test(ed.id) && (/[\r\n]/.test(text) || text.length > 300)) {
      msg('A cím és az alcím egy sor lehet, legfeljebb 300 karakter.', true)
      return
    }
    msg('')
    var existing = null
    if (ed.noteId) {
      existing = state.notes.filter(function (n) { return n.id === ed.noteId })[0] || null
    }
    if (existing) {
      existing.text = text
      existing.kind = kind
    } else {
      state.notes.push({ id: newNoteId(), lang: state.lang, targetId: ed.id, label: ed.label, kind: kind, text: text, at: Date.now() })
    }
    saveNotes()
    closeEditor()
    renderNotes()
  }

  // ---- send and the batch list ----------------------------------------------------

  var sending = false
  var KIND_API = { note: 'megjegyzes', replace: 'csere', image: 'kep_megjegyzes' }
  var ITEM_STATUS_HU = { nyitott: 'nyitott', bekerult: 'bekerült', hianyzik: 'hiányzik', modositva: 'módosítva', arva: 'árva', lezarva: 'lezárva' }
  // bekerult too (card d8e32f83): the server no longer needs it closed, but the owner may still close it by hand
  var CLOSABLE = { nyitott: true, bekerult: true, hianyzik: true, modositva: true, arva: true }

  async function sendNotes() {
    if (sending || !state.art || state.notes.length === 0) return
    sending = true
    $('ar-send').disabled = true
    msg('Küldés…')
    try {
      var items = state.notes.map(function (n) { return { lang: n.lang, anchor: n.targetId, kind: KIND_API[n.kind], text: n.text } })
      var out = await apiPost('/api/articles/' + encodeURIComponent(state.art.key) + '/changes', { version_hash: state.art.hash, items: items })
      state.notes = []
      saveNotes()
      sending = false
      msg('Elküldve (' + out.items + ' tétel, köteg: ' + out.batch_id + ').')
      await openArticle(state.art.key)
    } catch (e) {
      sending = false
      if (e && e.status === 409 && e.message === 'version_changed') msg('A cikk közben megváltozott, töltsd újra.', true)
      else msg(errorText(e), true)
      renderNotes()
    }
  }

  async function closeItem(batchId, itemId) {
    try {
      await apiPost('/api/articles/changes/' + encodeURIComponent(batchId) + '/items/' + encodeURIComponent(itemId) + '/close', {})
      await openArticle(state.art.key)
    } catch (e) {
      msg(errorText(e), true)
    }
  }

  // ---- publish approval (card fe3ed181, B2) ---------------------------------------

  var PUBLISH_ERR_HU = {
    stale_version: 'Közben új verzió jött, frissítsd az oldalt',
    open_changes: 'Előbb a nyitott módosítások',
    already_pending: 'Már vár jóváhagyásra',
    already_approved: 'Már jóvá van hagyva'
  }
  var asking = false

  function publishText(p) {
    if (!p || p.state === 'none') return ''
    if (p.state === 'pending') return 'Élesítés: Gyuri jóváhagyására vár (lejár: ' + fmtDate(p.expires_at * 1000) + ')'
    if (p.state === 'approved') return 'Élesítés: jóváhagyva, Lapszabász élesíti'
    if (p.state === 'consumed') return 'Élesítés: élesítve'
    return ''
  }

  function renderPublish() {
    var btn = $('ar-approve')
    var span = $('ar-publish-state')
    if (!span) {
      span = el('span', 'meta')
      span.id = 'ar-publish-state'
      btn.parentNode.insertBefore(span, btn.nextSibling)
    }
    var p = (state.art && state.art.publish) || { state: 'none' }
    btn.textContent = 'Élesítés kérése'
    btn.title = 'Gyuri jóváhagyását kéri a most látott verzió élesítéséhez'
    btn.disabled = asking || p.can_request !== true
    span.textContent = publishText(p)
  }

  // A cms article is edited in Sveltia, not through change batches (the server refuses
  // them with 409 cms_entry_edit_in_sveltia): no send button, no note editor, a link instead.
  function renderCms() {
    var cms = state.art.source === 'cms'
    var link = $('ar-sveltia')
    var url = cms ? safeHref(state.art.cms_url) : ''
    $('ar-send').hidden = cms
    $('ar-notes').parentNode.hidden = cms
    link.hidden = !url
    if (url) link.href = safeHref(url)
    else link.removeAttribute('href')
  }

  async function requestPublish() {
    if (asking || !state.art) return
    asking = true
    renderPublish()
    msg('Kérés küldése…')
    try {
      await apiPost('/api/articles/' + encodeURIComponent(state.art.key) + '/approve', { version_hash: state.art.hash })
      asking = false
      msg('Jóváhagyás kérve.')
      await openArticle(state.art.key)
    } catch (e) {
      asking = false
      var hu = e && e.status === 409 && PUBLISH_ERR_HU[e.message]
      msg(hu || errorText(e), true)
      renderPublish()
    }
  }

  function renderBatches() {
    var box = $('ar-batches')
    clear(box)
    var list = (state.art && Array.isArray(state.art.changes)) ? state.art.changes : []
    $('ar-batches-empty').hidden = list.length > 0
    list.slice().reverse().forEach(function (b) {
      var wrap = el('div', 'ar-batch')
      wrap.appendChild(el('div', 'hd', fmtDate(b.created_at) + ' · köteg ' + b.id + (b.current ? '' : ' · régebbi verzió')))
      b.items.forEach(function (it) {
        var row = el('div', 'ar-bitem')
        row.appendChild(el('span', 'ar-st ar-st-' + it.status, ITEM_STATUS_HU[it.status] || it.status))
        row.appendChild(el('span', 'txt', it.lang.toUpperCase() + ' · ' + (NOTE_KIND_HU[{ megjegyzes: 'note', csere: 'replace', kep_megjegyzes: 'image' }[it.kind]] || it.kind) + ': ' + it.text))
        // exact is only sent for a csere that is already in the article: false = it matches only after normalization
        if (it.exact === false) row.appendChild(el('span', 'ar-st ar-st-nyitott', 'nem szó szerinti'))
        if (CLOSABLE[it.status]) {
          var btn = el('button', 'ar-btn', 'Lezárás')
          btn.type = 'button'
          btn.addEventListener('click', function () { closeItem(b.id, it.id) })
          row.appendChild(btn)
        }
        wrap.appendChild(row)
      })
      if (Array.isArray(b.nem_kert) && b.nem_kert.length) {
        var warn = el('div', 'ar-scope')
        warn.appendChild(el('div', 'hd', 'Nem kért változás ebben a verzióban (' + b.nem_kert.length + '):'))
        b.nem_kert.slice(0, 20).forEach(function (n) {
          warn.appendChild(el('div', 'txt', n.lang.toUpperCase() + ' · ' + (n.side === 'removed' ? 'régi' : 'új') + ': ' + n.snippet))
        })
        wrap.appendChild(warn)
      }
      box.appendChild(wrap)
    })
  }

  // ---- article view -------------------------------------------------------------

  // The site css assumes :root / html / body, which do not exist inside a shadow root.
  function scopeSiteCss(css) {
    return String(css || '')
      .replace(/:root\b/g, ':host')
      .replace(/(^|[\s,}])(?:html|body)(?=\s*[,{])/g, '$1.art-root')
  }

  function revokeBlobs() {
    state.blobUrls.forEach(function (u) { try { URL.revokeObjectURL(u) } catch (e) { /* ignore */ } })
    state.blobUrls = []
  }

  // <img> sends the session cookie but not the bearer: if the asset 401s, fetch it with the bearer.
  function wireImage(img) {
    img.addEventListener('error', function () {
      if (img.getAttribute('data-retry')) return
      img.setAttribute('data-retry', '1')
      var src = img.getAttribute('src') || ''
      if (!safeHref(src) || src.indexOf('/api/articles/') !== 0) return
      fetch(src, { method: 'GET', headers: authHeaders(), credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.blob() : null })
        .then(function (b) {
          if (!b) return
          var u = URL.createObjectURL(b)
          state.blobUrls.push(u)
          img.src = safeHref(u)
        })
        .catch(function () {})
    })
  }

  function gutterButton(cls, title, type, id, label) {
    var btn = el('button', cls, '✎')
    btn.type = 'button'
    btn.title = title
    btn.setAttribute('aria-label', title)
    btn.addEventListener('click', function (ev) {
      ev.preventDefault()
      ev.stopPropagation()
      openEditor({ type: type, id: id, label: label }, null)
    })
    state.marks.push({ btn: btn, type: type, id: id })
    return btn
  }

  function blockLabel(b, index) {
    return (index + 1) + '. blokk (' + (KIND_HU[b.kind] || String(b.kind || 'blokk')).toLowerCase() + ')'
  }

  function buildHero(ver, en) {
    var meta = ver.meta || {}
    var hero = el('header', 'page-hero')
    var wrap = el('div', 'container')
    var line = el('p', 'mono')
    var dateText = meta.publishDate ? String(meta.publishDate) : ''
    line.textContent = dateText
    if (meta.miTamogatott && /^(true|igen|yes|1)$/i.test(String(meta.miTamogatott))) {
      line.appendChild(el('span', 'mi-mark', en ? 'AI-assisted' : 'MI-támogatott'))
    }
    wrap.appendChild(line)
    var fmAnchors = Array.isArray(ver.fmAnchors) ? ver.fmAnchors : []
    var h1 = el('h1', 'display h2', meta.title || '')
    if (fmAnchors.indexOf('fm-title') !== -1) h1.appendChild(gutterButton('gi', 'Megjegyzés a címhez', 'block', 'fm-title', 'Cím'))
    wrap.appendChild(h1)
    if (meta.description) {
      var lead = el('p', 'lead', meta.description)
      if (fmAnchors.indexOf('fm-description') !== -1) lead.appendChild(gutterButton('gi', 'Megjegyzés az alcímhez', 'block', 'fm-description', 'Alcím'))
      wrap.appendChild(lead)
    }
    if (Array.isArray(meta.tags) && meta.tags.length) wrap.appendChild(el('p', 'meta-line', meta.tags.join(' · ')))
    hero.appendChild(wrap)
    return hero
  }

  function buildCover(ver, en) {
    var c = ver.cover
    if (!c) return null
    var fig = el('figure', 'cover-figure')
    var url = c.assetUrl ? safeHref(c.assetUrl) : ''
    if (url) {
      var img = document.createElement('img')
      img.className = 'cover'
      img.alt = c.alt || ''
      img.setAttribute('data-image', c.id)
      img.src = safeHref(url)
      wireImage(img)
      fig.appendChild(img)
      fig.appendChild(gutterButton('gi', 'Képmegjegyzés a borítóképhez', 'image', c.id, 'borítókép'))
    } else {
      fig.appendChild(el('p', 'ab-miss', en ? '[cover image unavailable]' : '[a borítókép nem érhető el]'))
    }
    if (c.caption || c.alt) {
      var cap = el('figcaption')
      if (c.caption) cap.appendChild(el('span', null, c.caption))
      if (c.alt) cap.appendChild(el('span', 'meta-line', (c.caption ? ' ' : '') + (en ? 'Alt: ' : 'Alt-szöveg: ') + c.alt))
      fig.appendChild(cap)
    }
    return fig
  }

  function buildSources(ver, en) {
    var meta = ver.meta || {}
    var list = Array.isArray(meta.forrasok) ? meta.forrasok : []
    if (!list.length) return null
    var aside = el('aside', 'sources prose')
    aside.appendChild(el('h2', null, en ? 'Sources' : 'Források'))
    var ul = el('ul')
    list.forEach(function (s) {
      var li = el('li')
      var href = safeHref(s.url)
      if (href) {
        var a = el('a', null, s.cim || s.url)
        a.href = safeHref(href)
        a.target = '_blank'
        a.rel = 'noopener noreferrer'
        li.appendChild(a)
      } else {
        li.textContent = s.cim || ''
      }
      ul.appendChild(li)
    })
    aside.appendChild(ul)
    return aside
  }

  function buildBlocks(ver) {
    var body = el('div', 'prose article-body')
    var blocks = Array.isArray(ver.blocks) ? ver.blocks : []
    blocks.forEach(function (b, i) {
      var holder = document.createElement('div')
      setBlockHtml(holder, b.html)
      var sec = holder.firstElementChild
      if (!sec) return
      sec.appendChild(gutterButton('gb', 'Megjegyzés ehhez a részhez', 'block', b.id, blockLabel(b, i)))
      var imgs = sec.querySelectorAll('img[data-image]')
      for (var k = 0; k < imgs.length; k++) {
        var im = imgs[k]
        var imgId = im.getAttribute('data-image') || ''
        if (!imgId) continue
        wireImage(im)
        im.after(gutterButton('gi', 'Képmegjegyzés', 'image', imgId, 'kép a(z) ' + (i + 1) + '. blokkban'))
      }
      body.appendChild(sec)
    })
    return body
  }

  function renderArticle() {
    var art = state.art
    var ver = art[state.lang] || art.hu
    var en = state.lang === 'en'
    var host = $('ar-host')
    var root = host.shadowRoot || host.attachShadow({ mode: 'open' })
    clear(root)
    revokeBlobs()
    state.marks = []

    var style = document.createElement('style')
    style.textContent = HOST_CSS + scopeSiteCss(art.siteCss) + '\n' + CHROME_CSS
    root.appendChild(style)

    var wrap = el('div', 'art-root')
    var article = el('article')
    article.appendChild(buildHero(ver, en))
    var section = el('div', 'section section--paper')
    var container = el('div', 'container')
    var cover = buildCover(ver, en)
    if (cover) container.appendChild(cover)
    container.appendChild(buildBlocks(ver))
    var sources = buildSources(ver, en)
    if (sources) container.appendChild(sources)
    section.appendChild(container)
    article.appendChild(section)
    wrap.appendChild(article)
    root.appendChild(wrap)

    $('ar-lang-hu').classList.toggle('on', !en)
    $('ar-lang-en').classList.toggle('on', en)
    refreshMarks()
  }

  function renderSocial(id, entry) {
    var pre = $(id)
    pre.className = ''
    if (!entry) {
      pre.textContent = 'még nincs'
      pre.className = 'none'
    } else if (entry.error) {
      pre.textContent = 'nem olvasható'
      pre.className = 'none'
    } else {
      pre.textContent = String(entry.text || '') + (entry.truncated ? '\n[…csonkolva]' : '')
    }
  }

  function setLang(lang) {
    if (!state.art) return
    if (lang === 'en' && !state.art.en) lang = 'hu'
    state.lang = lang
    if (state.editing) closeEditor()
    renderArticle()
  }

  function renderHeader() {
    var a = state.art
    var st = $('ar-status')
    st.className = 'ar-badge s-' + String(a.status || '').replace(/[^a-z_]/g, '')
    st.textContent = statusLabel(a.status)
    var bits = []
    if (a.pr !== undefined) bits.push('PR #' + a.pr)
    bits.push('commit ' + (a.shortCommit || ''))
    bits.push('frissítve: ' + fmtDate(a.updated_at) + (a.updated_by ? ' (' + a.updated_by + ')' : ''))
    $('ar-info').textContent = bits.join(' · ')
    $('ar-lang-en').hidden = !a.en
    var title = a.hu && a.hu.meta && a.hu.meta.title
    document.title = title ? 'Cikkek: ' + title : 'Cikkek'
    var social = a.social || {}
    renderSocial('ar-linkedin', social.linkedin)
    renderSocial('ar-facebook', social.facebook)
  }

  async function openArticle(key) {
    var mine = ++state.seq
    closeEditor()
    $('ar-listview').hidden = true
    $('ar-view').hidden = true
    msg('Betöltés…')
    try {
      var art = await api('/api/articles/' + encodeURIComponent(key))
      if (mine !== state.seq) return
      state.key = key
      state.art = art
      state.lang = 'hu'
      state.notes = loadNotes()
      renderHeader()
      renderArticle()
      renderNotes()
      renderBatches()
      renderPublish()
      renderCms()
      $('ar-view').hidden = false
      var errs = Array.isArray(art.errors) ? art.errors : []
      msg(errs.length ? 'Figyelem, a betöltés közben hibák voltak: ' + errs.slice(0, 5).join(', ') : '', errs.length > 0)
    } catch (e) {
      if (mine !== state.seq) return
      $('ar-listview').hidden = false
      msg(errorText(e), true)
    }
  }

  // ---- wiring -------------------------------------------------------------------

  $('ar-reload').addEventListener('click', function () { route() })
  $('ar-tolist').addEventListener('click', function () {
    try { history.pushState(null, '', location.pathname) } catch (e) { /* ignore */ }
    route()
  })
  $('ar-lang-hu').addEventListener('click', function () { setLang('hu') })
  $('ar-lang-en').addEventListener('click', function () { setLang('en') })
  $('ar-send').addEventListener('click', sendNotes)
  $('ar-approve').addEventListener('click', requestPublish)
  $('ar-ed-save').addEventListener('click', saveEditor)
  $('ar-ed-cancel').addEventListener('click', closeEditor)
  $('ar-mode-note').addEventListener('change', syncPlaceholder)
  $('ar-mode-replace').addEventListener('change', syncPlaceholder)
  window.addEventListener('popstate', route)
  window.addEventListener('hashchange', route)

  route()
})()
