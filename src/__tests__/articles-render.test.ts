// Article review renderer (card 7b674eec, node S2). Pure function tests: the output
// of every fixture is parsed by a strict mini checker that fails on any tag or
// attribute outside the allowlist, any href/src outside the allowed prefixes, any
// stray `<` and any bad nesting. So a hostile input passes only when nothing
// dangerous is EMITTED (an escaped, visible copy of it in the text is fine).
import { describe, it, expect } from 'vitest'
import { imageId, splitBlocks } from '../web/articles/blocks.js'
import { decodeEntities, escapeHtml, renderBlock, safeHref, type RenderContext } from '../web/articles/render.js'

const SRC_OK = '../../assets/blog/a.webp'
const SRC_EXT = 'https://img.example.test/e.png'
const SRC_GONE = '../../assets/blog/gone.png'

const ctx: RenderContext = {
  images: new Map([
    [imageId(SRC_OK), { external: false, missing: false }],
    [imageId(SRC_EXT), { external: true, missing: false }],
    [imageId(SRC_GONE), { external: false, missing: true }],
  ]),
  assetUrl: (id) => `/api/articles/k/asset/${id}?v=H`,
}

function render(md: string): string {
  return splitBlocks(md).map((b) => renderBlock(b, ctx)).join('')
}

const OK_TAGS = new Set([
  'section', 'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'th', 'td',
  'a', 'img', 'strong', 'em', 'code', 'pre', 'blockquote', 'hr', 'br', 'figure', 'figcaption', 'div', 'span',
])
const OK_ATTRS = new Set(['class', 'data-block', 'href', 'target', 'rel', 'title', 'src', 'alt', 'width', 'height', 'loading', 'data-image', 'style', 'start'])
const VOID = new Set(['img', 'br', 'hr'])
const HREF_OK = /^(?:https?:\/\/|mailto:|#|\/(?!\/))/i

/** Fails on anything the renderer must never emit. */
function assertSafe(html: string): void {
  const tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)((?:\s+[a-zA-Z-]+(?:="[^"]*")?)*)\s*>/g
  const stack: string[] = []
  let rest = ''
  let last = 0
  for (const m of html.matchAll(tagRe)) {
    rest += html.slice(last, m.index)
    last = (m.index ?? 0) + m[0].length
    const closing = m[1] === '/'
    const name = m[2]!
    expect(OK_TAGS.has(name), `tag <${name}> is not allowed`).toBe(true)
    if (closing) {
      expect(m[3]!.trim()).toBe('')
      expect(stack.pop(), `closing </${name}> without its opener`).toBe(name)
      continue
    }
    for (const a of m[3]!.matchAll(/\s+([a-zA-Z-]+)(?:="([^"]*)")?/g)) {
      const an = a[1]!
      expect(OK_ATTRS.has(an), `attribute ${an} is not allowed`).toBe(true)
      if (an === 'href') expect(a[2], 'href prefix').toMatch(HREF_OK)
      if (an === 'src') expect(a[2], 'img src prefix').toMatch(/^\/api\/articles\//)
    }
    if (!VOID.has(name)) stack.push(name)
  }
  rest += html.slice(last)
  expect(rest, 'a `<` outside a recognised tag').not.toContain('<')
  expect(stack, 'unclosed tags').toEqual([])
}

describe('escape helpers', () => {
  it('escapeHtml covers & < > quotes', () => {
    expect(escapeHtml(`<a href="x" b='y'>&`)).toBe('&lt;a href=&quot;x&quot; b=&#39;y&#39;&gt;&amp;')
  })
  it('decodeEntities: named, decimal, hex, bad numerics; unknown names and unterminated forms stay', () => {
    expect(decodeEntities('&amp;&lt;&gt;&quot;&#39;&#x41;&#65;')).toBe('&<>"\'AA')
    expect(decodeEntities('&#0;&#xD800;&#1114112;')).toBe('���')
    expect(decodeEntities('&foo; &amp &#65')).toBe('&foo; &amp &#65')
  })
  it('safeHref: strict prefix allowlist after decoding', () => {
    for (const ok of ['https://a.test/x?y=1&z=2', 'HTTP://a.test', 'mailto:a@b.test', '/blog/x', '#top', 'https:&#47;&#47;a.test']) {
      expect(safeHref(ok), ok).not.toBeNull()
    }
    for (const bad of [
      'javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', '&#106;avascript:alert(1)', 'java&#x09;script:alert(1)',
      'jav&#x61;script:alert(1)', 'data:text/html,x', 'DATA:image/png;base64,AA', 'vbscript:msgbox(1)', '//evil.test/x', '/\\evil.test',
      'https://a.test/ x', 'https://a.test/\u0000', 'file:///etc/passwd', 'x.html', '', '   ',
    ]) {
      expect(safeHref(bad), JSON.stringify(bad)).toBeNull()
    }
  })
})

describe('markdown blocks', () => {
  it('wraps each block in a section with its id', () => {
    const [b] = splitBlocks('Hello')
    expect(renderBlock(b!, ctx)).toBe(`<section class="ab" data-block="${b!.id}"><p>Hello</p></section>`)
  })
  it('heading levels and inline grammar', () => {
    const html = render('## Cím **vastag** és *dőlt* `kód <b>`')
    expect(html).toContain('<h2>Cím <strong>vastag</strong> és <em>dőlt</em> <code>kód &lt;b&gt;</code></h2>')
    assertSafe(html)
  })
  it('closing hashes are dropped from a heading', () => {
    expect(render('### Cím ###')).toContain('<h3>Cím</h3>')
  })
  it('paragraph text is escaped; a hard break becomes <br>', () => {
    const html = render('a <script>alert(1)</script> b\\*c  \nnext')
    expect(html).toContain('a &lt;script&gt;alert(1)&lt;/script&gt; b*c<br>\nnext')
    assertSafe(html)
  })
  it('unclosed emphasis and code stay literal text', () => {
    const html = render('**nincs lezárva és `sem ez és *ez sem')
    expect(html).toContain('**nincs lezárva és `sem ez és *ez sem')
    assertSafe(html)
  })
  it('links: https renders an anchor with rel, a bad scheme renders the plain text', () => {
    expect(render('[a](https://example.test/x?y=1&z=2 "t")')).toContain('<a href="https://example.test/x?y=1&amp;z=2" target="_blank" rel="noopener noreferrer">a</a>')
    const bad = render('[kattints](javascript:alert)')
    expect(bad).toContain('kattints')
    expect(bad).not.toContain('<a ')
  })
  it('lists: nesting, ordered start, lazy continuation', () => {
    const html = render('3. egy\n   - bent *a*\n   - bent b\n4. kettő\n   folytatás')
    expect(html).toContain('<ol start="3"><li>egy<ul><li>bent <em>a</em></li><li>bent b</li></ul></li><li>kettő\nfolytatás</li></ol>')
    assertSafe(html)
  })
  it('tables: header, alignment, escaped pipes, escaped cells', () => {
    const html = render('| A | B | C |\n|:--|:-:|--:|\n| <i>1 | a\\|b | **3** |')
    expect(html).toContain('<th style="text-align:left">A</th><th style="text-align:center">B</th><th style="text-align:right">C</th>')
    expect(html).toContain('<td style="text-align:left">&lt;i&gt;1</td><td style="text-align:center">a|b</td><td style="text-align:right"><strong>3</strong></td>')
    assertSafe(html)
  })
  it('a table without a separator row has body rows only', () => {
    const html = render('| x | y |\n| z | w |')
    expect(html).not.toContain('<thead>')
    expect(html).toContain('<td>x</td><td>y</td>')
  })
  it('code blocks are escaped in pre/code; the language class is sanitised', () => {
    const html = render('```js\n<script>alert(1)</script>\n```\n\n```a" onclick="x\nplain\n```')
    expect(html).toContain('<pre><code class="language-js">&lt;script&gt;alert(1)&lt;/script&gt;</code></pre>')
    expect(html).toContain('<pre><code>plain</code></pre>')
    assertSafe(html)
  })
  it('quote renders a blockquote with inline grammar; hr renders <hr>', () => {
    const html = render('> idézet **fontos** <u>x</u>\n> második\n\n---')
    expect(html).toContain('<blockquote><p>idézet <strong>fontos</strong> &lt;u&gt;x&lt;/u&gt;\nmásodik</p></blockquote>')
    expect(html).toContain('<hr>')
    assertSafe(html)
  })
})

describe('images', () => {
  it('a known image becomes an asset URL; alt is escaped', () => {
    const html = render(`Szöveg ![kép "x" <b>](${SRC_OK}) vége`)
    expect(html).toContain(`<img src="/api/articles/k/asset/${imageId(SRC_OK)}?v=H" alt="kép &quot;x&quot; &lt;b&gt;" loading="lazy" data-image="${imageId(SRC_OK)}">`)
    assertSafe(html)
  })
  it('unknown, missing, external and hostile srcs are placeholders, never an img', () => {
    for (const src of ['nincs.png', SRC_GONE, SRC_EXT, 'javascript:alert(1)', 'data:image/svg+xml,<svg/onload=alert(1)>','vbscript:x', '/etc/passwd', 'http://127.0.0.1:18800/json']) {
      const html = render(`![alt](${src})`)
      expect(html, src).not.toContain('<img')
      expect(html, src).toContain('class="ab-img-')
      assertSafe(html)
    }
    expect(render(`![alt](${SRC_EXT})`)).toContain('ab-img-external')
    expect(render(`![alt](${SRC_GONE})`)).toContain('ab-img-missing')
  })
  it('an alt that tries to break out of the attribute stays inside it', () => {
    const html = render(`![a" onerror="alert(1)](${SRC_OK})`)
    assertSafe(html)
    expect(html).toContain('alt="a&quot; onerror=&quot;alert(1)"')
  })
})

describe('raw HTML blocks (allowlist tokenizer)', () => {
  it('the real shapes render: figure, img, figcaption, div class, a', () => {
    const html = render(`<figure class="x">\n<img src="${SRC_OK}" alt="Ábra &amp; több" width="640" height="360" loading="eager" onerror="x()">\n<figcaption>Felirat <a href="https://example.test/">link</a></figcaption>\n</figure>`)
    expect(html).toContain('<figure>')
    expect(html).toContain(`<img src="/api/articles/k/asset/${imageId(SRC_OK)}?v=H" alt="Ábra &amp; több" width="640" height="360" loading="lazy"`)
    expect(html).toContain('<figcaption>Felirat <a href="https://example.test/" target="_blank" rel="noopener noreferrer">link</a></figcaption>')
    expect(html).not.toContain('onerror')
    expect(html).not.toContain('class="x"')
    assertSafe(html)
  })
  it('div keeps a plain class and drops everything else', () => {
    const html = render('<div class="callout note" id="x" style="position:fixed" onclick="x()">tartalom<br/>sor</div>')
    expect(html).toContain('<div class="callout note">tartalom<br>sor</div>')
    assertSafe(html)
  })
  it('script, iframe, svg, object, style and form tags are shown as text, not emitted', () => {
    for (const raw of [
      '<script>alert(1)</script>', '<iframe src="https://evil.test"></iframe>', '<svg onload=alert(1)><circle/></svg>',
      '<object data="x"></object>', '<style>body{display:none}</style>', '<form action="/x"><input name=a></form>', '<SCRIPT SRC=//evil.test></SCRIPT>',
    ]) {
      const html = render(raw)
      assertSafe(html)
      expect(html, raw).toContain('&lt;')
    }
  })
  it('event handler, javascript:/data:/vbscript: hrefs and srcs, mixed case and entity-encoded, are never emitted', () => {
    const hostile = [
      '<a href="javascript:alert(1)">x</a>',
      '<A HREF="JaVaScRiPt:alert(1)">x</A>',
      '<a href="&#106;avascript:alert(1)">x</a>',
      '<a href="&#x6A;avascript:alert(1)">x</a>',
      '<a href="java&#x09;script:alert(1)">x</a>',
      '<a href="  javascript:alert(1)">x</a>',
      "<a href='data:text/html;base64,PHNjcmlwdD4='>x</a>",
      '<a href=vbscript:msgbox(1)>x</a>',
      '<a href="https://a.test/&quot;onmouseover=&quot;alert(1)">x</a>',
      '<a href="https://a.test/" onclick="alert(1)" onmouseover=alert(1)>x</a>',
      '<img src="javascript:alert(1)">',
      '<img src="data:image/svg+xml;base64,AAAA" onerror="alert(1)">',
      '<img src=vbscript:x onload=y>',
      '<img src="&#106;avascript:alert(1)">',
      '<img src="https://evil.test/track.png">',
      '<div onmouseover="x" class="a">x</div>',
      '<p style="background:url(javascript:alert(1))">x</p>',
    ]
    for (const raw of hostile) {
      const html = render(raw)
      assertSafe(html)
      // (an on* name inside an escaped attribute VALUE is inert; assertSafe rejects it as an attribute NAME)
      expect(html, raw).not.toMatch(/(?:href|src)="(?:javascript|data|vbscript):/i)
    }
    // A rejected href leaves a plain anchor-less text, not a link to somewhere else.
    expect(render('<a href="javascript:alert(1)">x</a>')).toContain('<a>x</a>')
  })
  it('an <a> inside an html block must pass the href rule (https stays, the rest loses its href)', () => {
    expect(render('<a href="https://example.test/p">ok</a>')).toContain('<a href="https://example.test/p" target="_blank" rel="noopener noreferrer">ok</a>')
    expect(render('<a href="/blog/x" title="T &amp; U">ok</a>')).toContain('<a href="/blog/x" target="_blank" rel="noopener noreferrer" title="T &amp; U">ok</a>')
  })
  it('an anchor inside an anchor closes the first one', () => {
    const html = render('<a href="https://a.test/">one <a href="https://b.test/">two</a></a>')
    assertSafe(html)
    expect(html).toContain('one </a><a href="https://b.test/"')
  })
  it('comments are shown as escaped text, an unclosed comment too', () => {
    for (const raw of ['<!-- <script>alert(1)</script> -->', '<!-- unclosed <img src=x onerror=alert(1)>', '<!-->x']) {
      const html = render(raw)
      assertSafe(html)
      expect(html, raw).toContain('&lt;!--')
    }
  })
  it('unclosed and stray closing tags leave a balanced fragment inside the section', () => {
    for (const raw of ['<div><figure><figcaption>text', '</div></div></figure><p>x</p></p>', '<em><strong>a</em></strong>', '<div>' + '<div>'.repeat(80) + 'deep']) {
      const html = render(raw)
      assertSafe(html)
      expect(html.startsWith('<section class="ab"')).toBe(true)
      expect(html.endsWith('</section>')).toBe(true)
    }
  })
  it('malformed tags become text: no closing >, stray quotes, a < inside the tag', () => {
    for (const raw of ['<div class="a', '<div class=a"b>x</div>', '<div <script>>x</div>', '<img src="x" <b>', '< script>alert(1)</ script>', '<a href="x\n']) {
      assertSafe(render(raw))
    }
  })
  it('markdown inside an html block is NOT interpreted (CommonMark html block rule): shown as text', () => {
    const html = render('<div>**vastag** [x](javascript:alert(1)) ![a](http://evil.test/x.png) `c`</div>')
    assertSafe(html)
    expect(html).toContain('<div>**vastag** [x](javascript:alert(1)) ![a](http://evil.test/x.png) `c`</div>')
    expect(html).not.toContain('<strong>')
    expect(html).not.toContain('<img')
  })
  it('entities in html text are decoded once and escaped again', () => {
    expect(render('<p>a &amp; b &lt;script&gt; &#60;b&#62;</p>')).toContain('<p>a &amp; b &lt;script&gt; &lt;b&gt;</p>')
  })
})

describe('limits', () => {
  it('pathological inline input stays fast and safe', () => {
    const t0 = Date.now()
    for (const unit of ['[', '`', '*', '**', '![', '[a](', '*a ', '`a']) {
      const html = render(unit.repeat(8000))
      assertSafe(html)
    }
    expect(Date.now() - t0).toBeLessThan(8000)
  })
  it('an oversized block is shown as escaped raw text', () => {
    const html = render('<' + 'script>'.repeat(40000))
    assertSafe(html)
    expect(html).toContain('ab-raw')
  })
})
