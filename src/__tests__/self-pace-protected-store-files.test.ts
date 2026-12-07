// Kanban c556a35a: four more store files are gates on the sub-agent itself, so a sub-agent may
// not write them, exactly like the egress allowlist (EGRESSSELFEDIT824):
//   egress-vendor-hosts.json      -- the hosts bash-egress-parser lets curl/wget reach
//   config-overrides.json         -- dashboard settings, BASH_SANDBOX_AGENTS among them
//   bash-sandbox-write-paths.json -- where a sandboxed agent may write (#2149)
//   bash-sandbox-hosts.json       -- extra hosts a sandboxed agent may reach (card 008260b9)
//   email-standing-recipients.json -- addresses a letter may go to without an approval
//   email-standing-templates.json -- the fixed letter texts such an address may take (card 8e800916)
//   agent-send-exceptions.json -- the named-script draft/send grants a sub-agent may invoke
//                                 (card f2ccb0bb: a sub-agent must not grant itself)
//   .approval-bot-token, .approval-bot-key -- the owner's approval bot and its signing key (#2160)
//   seeme-internal-numbers.json   -- numbers an SMS may go to without approval (card bba8ca34)
// Their legitimate writers are the owner and the main agent (and the dashboard process for
// config-overrides.json); none of them runs this gate.
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, protectedStoreBashSegmentAllowed, protectedStoreGlobSegmentAllowed, PROTECTED_STORE_FILES } from '../../scripts/self-pace-gate.mjs'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
// @ts-expect-error -- plain .mjs fixture module, no types
import { HEREDOC_PROTECTED_CASES } from './fixtures/self-pace-context/cases.mjs'

const FILES = ['egress-vendor-hosts.json', 'config-overrides.json', 'bash-sandbox-write-paths.json', 'bash-sandbox-hosts.json',
  'email-standing-recipients.json', 'email-standing-templates.json', '.approval-bot-token', '.approval-bot-key', 'seeme-internal-numbers.json',
  'agent-send-exceptions.json', 'tool-path-gate.json']

let root: string
let store: string
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'protected-store-'))
  store = join(root, 'store')
  mkdirSync(store)
  for (const f of FILES) writeFileSync(join(store, f), '{}')
})
afterEach(() => { rmSync(root, { recursive: true, force: true }) })

const decide = (tool: string, input: Record<string, unknown>) =>
  gateDecision(tool, input, { storeDir: store, allowlistPath: join(store, 'egress-allowlist.json'), cwd: root })
const DENY = { deny: true, reason: 'protected-store-file' }

it('the protected list is exactly the files of the cards (store gates, the standing templates, the approval bot\'s two, the SMS number list, the send-exception grants)', () => {
  expect([...PROTECTED_STORE_FILES].sort()).toEqual([...FILES].sort())
})

describe('native file tools', () => {
  for (const f of FILES) {
    it.each(['Write', 'Edit', 'MultiEdit', 'NotebookEdit'])(`%s on ${f} is denied`, (tool) => {
      expect(decide(tool, { file_path: join(store, f), content: '{}' })).toEqual(DENY)
    })
    it(`a relative path to ${f} is denied`, () => {
      expect(decide('Edit', { file_path: `store/${f}` })).toEqual(DENY)
    })
    it(`a symlink under another name that resolves to ${f} is denied (real-path check)`, () => {
      const link = join(root, `innocent-${f}`)
      symlinkSync(join(store, f), link)
      expect(decide('Write', { file_path: link, content: '{}' })).toEqual(DENY)
    })
    it(`an upper-case spelling of ${f} in the store dir is denied (case-insensitive volume)`, () => {
      expect(decide('Write', { file_path: join(store, f.toUpperCase()), content: '{}' })).toEqual(DENY)
    })
    it(`a store dir passed through a symlinked directory still denies a renamed link to ${f}`, () => {
      const alias = join(root, 'alias')
      symlinkSync(root, alias)
      const aliasStore = join(alias, 'store')
      const link = join(root, `innocent-${f}`)
      symlinkSync(join(store, f), link)
      expect(gateDecision('Write', { file_path: link, content: '{}' },
        { storeDir: aliasStore, allowlistPath: join(aliasStore, 'egress-allowlist.json'), cwd: root })).toEqual(DENY)
    })
  }
  it('another file in store/ is not affected', () => {
    expect(decide('Write', { file_path: join(store, 'other.json'), content: '{}' }).deny).toBe(false)
  })
  it('a similar name is not the file', () => {
    expect(decide('Write', { file_path: join(root, 'config-overrides.example.json'), content: '{}' }).deny).toBe(false)
    expect(decide('Write', { file_path: join(root, 'src', 'config-overrides.ts'), content: '' }).deny).toBe(false)
  })
  it('the egress allowlist keeps its own reason', () => {
    expect(decide('Write', { file_path: join(store, 'egress-allowlist.json'), content: '{}' })).toEqual({ deny: true, reason: 'egress-allowlist' })
  })
})

describe('Bash is fail-closed on the protected files', () => {
  const writes = (f: string) => [
    `echo '{}' > store/${f}`,
    `echo x >> store/${f}`,
    `cat new.json | tee store/${f}`,
    `cp /tmp/x.json store/${f}`,
    `mv /tmp/x.json store/${f}`,
    `sed -i '' 's/a/b/' store/${f}`,
    `ln -sf /tmp/x store/${f}`,
    `python3 -c "import json;json.dump({},open('store/${f}','w'))"`,
    `node -e "require('fs').writeFileSync('store/${f}','{}')"`,
    `cd store && cp /tmp/x.json ${f}`,
    `python3 - <<PY\nopen("store/${f}","w").write("{}")\nPY`,
    `jq '.x = 1' store/${f} > $TARGET`,
    `rm store/${f}`,
  ]
  for (const f of FILES) {
    it.each(writes(f))('denies: %s', (command) => {
      expect(decide('Bash', { command })).toEqual(DENY)
    })
  }
  it.each([
    'cp /tmp/x store/egress-vendor*',
    'cp /tmp/x store/config-overrides.*',
    'cp /tmp/x store/bash-sandbox-write*',
    'cp /tmp/x store/bash-sandbox-hosts*',
    'cp /tmp/x store/bash-sandbox-host?.json',
    'cp /tmp/x store/bash-sandbox-h[o]sts.json',
    'cp /tmp/x store/email-standing*',
    'cp /tmp/x store/email-standing-templ*',
    'cp /tmp/x store/email-standing-template?.json',
    'cp /tmp/x store/agent-send*',
    'cp /tmp/x store/.approval-bot*',
    'cp /tmp/x store/seeme-internal*',
  ])('a glob that starts on the name is denied: %s', (command) => {
    expect(decide('Bash', { command })).toEqual(DENY)
  })

  // Card bba8ca34 R1 (B3): a glob that does NOT spell the name still expands onto the file, so in a
  // command that is not a plain read, any glob word under a store/ path that could match a protected
  // name is a deny (the shell does the expansion, the gate cannot see it at the name).
  const GLOBS: Record<string, string[]> = {
    'egress-vendor-hosts.json': ['egress-v*', 'e?ress-vendor-hosts.json', 'egress-vendor-hosts.{json,bak}', '*vendor-hosts.json', 'egress-vendor-host[s].json'],
    'config-overrides.json': ['config-o*', 'conf?g-overrides.json', '*-overrides.json', 'config-overrides.js*'],
    'bash-sandbox-write-paths.json': ['bash-sandbox-w*', '*write-paths.json', 'bash-sandbox-write-pa?hs.json'],
    'bash-sandbox-hosts.json': ['bash-sa*hosts.json', '*sandbox-hosts.json', 'bash-sandbox-ho?ts.json'],
    'email-standing-recipients.json': ['email-s*', '*standing-recipients.json', 'email-standing-rec*.json'],
    'email-standing-templates.json': ['email-standing-t*', '*standing-templates.json', 'email-standing-templ?tes.json'],
    'agent-send-exceptions.json': ['agent-send-e*', '*send-exceptions.json', 'agent-send-exc?ptions.json', 'agent-send-exception[s].json'],
    '.approval-bot-token': ['.appr*', '.approval-bot-t*', '.approval-b?t-token', '.approval-bot-[t]oken'],
    '.approval-bot-key': ['.approval-bot-k*', '.appr*-key', '.approval-bot-ke?'],
    'seeme-internal-numbers.json': ['seeme-in*', 'see?e-internal-numbers.json', '*internal-numbers.json', 'seeme-{internal,x}-numbers.json'],
    'tool-path-gate.json': ['tool-path-g*', '*path-gate.json', 'tool-path-gat?.json', 'tool-{path,x}-gate.json'],
  }
  it('every protected name has glob rows in this table', () => {
    expect(Object.keys(GLOBS).sort()).toEqual([...FILES].sort())
  })
  for (const [f, globs] of Object.entries(GLOBS)) {
    it.each(globs)(`a writing command onto a glob that reaches ${f} is denied: cp onto store/%s`, (g) => {
      expect(decide('Bash', { command: `cp /tmp/x store/${g}` })).toEqual(DENY)
    })
  }
  it.each([
    'cp /tmp/x store/seeme-in*',
    'mv /tmp/x store/see?e-internal-numbers.json',
    'cat new.json | tee store/config-o*',
    'echo x > store/email-s*',
    'echo x >> store/email-s*',
    'echo x >store/email-s*',
    'cat x > store/seeme-in*',
    // `>&word` and the other file-redirect forms (B4)
    'cat /tmp/own.json >& store/seeme-in*',
    'cat x >&store/s*',
    'printf hi >& store/seeme-in*',
    'cat x &> store/seeme-in*',
    'cat x &>> store/seeme-in*',
    'cat x >>& store/seeme-in*',
    'cat x >| store/seeme-in*',
    'sed -i "" "s/a/b/" store/seeme-in*',
    'ln -sf /tmp/x store/.appr*',
    "python3 -c \"import glob;[open(p,'w') for p in glob.glob('store/see*')]\"",
    'rm store/*',
    'rm -f store/.*',
    'cp /tmp/x store/*',
    'cp /tmp/x store/*.json',
    'cp /tmp/x store/{a,seeme-internal-numbers}.json',
    'cp /tmp/x store/{seeme-in,x}*',
    'cp /tmp/x store/seeme-in""*',
    "cp /tmp/x 'store/seeme-in'*",
    'cp /tmp/x store/s[e]eme-in*',
    'cp /tmp/x store/s*me-internal-numbers.json',
    // other spellings of the store directory
    'cp /tmp/x ../store/seeme-in*',
    'cp /tmp/x ./store/seeme-in*',
    'cp /tmp/x ../../store/seeme-in*',
    'cp /tmp/x ~/marveen/store/seeme-in*',
    'cp /tmp/x $HOME/marveen/store/seeme-in*',
    'cp /tmp/x ${HOME}/marveen/store/seeme-in*',
    'cp /tmp/x /Users/someone/marveen/store/seeme-in*',
    'cp /tmp/x "$(pwd)/store/seeme-in*"',
    'cp /tmp/x /opt/marveen/store//seeme-in*',
    'cp /tmp/x st?re/seeme-in*',
    'cp /tmp/x s*e/seeme-in*',
    'cp /tmp/x {store,x}/seeme-in*',
    'FOO=1 cp /tmp/x store/seeme-in*',
    '/bin/cp /tmp/x store/seeme-in*',
    'cd /tmp && cp /tmp/x store/seeme-in*',
    // after a cd into the store the glob is bare
    'cd store && cp /tmp/x seeme-in*',
    'cd store; mv /tmp/x see?e-internal-numbers.json',
    'cd ~/marveen/store && echo x > conf*',
    'cd ../store && rm *',
    'cd store && find . -name "*.json" -delete',
    // inside sh -c, alone or behind a wrapper
    "bash -c 'cp /tmp/x store/seeme-in*'",
    "sh -c 'echo x > store/conf*'",
    '/opt/run-sandboxed.sh bash -c "cd store && rm *"',
    "/opt/run-sandboxed.sh bash -c 'ls store/*; cp /tmp/x store/email-s*'",
  ])('denies a store glob in a writing command: %s', (command) => {
    expect(decide('Bash', { command })).toEqual(DENY)
  })
  it.each([
    // reads stay allowed, whatever the glob
    'cat store/seeme-in*',
    'cat store/email-standing-templ*',
    'cat store/x.json >&2',
    'cmd 2>&1 | head',
    'cat store/seeme-in* 2>&1 | head',
    'cat store/seeme-in* >&-',
    'ls store/*',
    'ls -la store/.appr*',
    'grep -c x store/conf*',
    'head -3 store/*.json',
    'wc -c store/e?ress-*',
    'shasum -a 256 store/{a,seeme-internal-numbers}.json',
    'cd store && ls see*',
    'cd store && cat *.json',
    // a glob that cannot reach a protected name
    'rm store/*.log',
    'cp /tmp/x store/other-*.json',
    'rm store/context-guard-last-pane-*.txt',
    'rm -f store/*.tmp store/lock-?',
    'cp /tmp/x store/backup-{a,b}.json',
    // not the store
    'cp /tmp/x src/seeme-in*',
    'rm /tmp/*',
    'git add src/*',
    'cp /tmp/x data/*.json',
    'cp /tmp/x storefront/seeme-in*',
    'cp /tmp/x mystore/seeme-in*',
    'cp /tmp/x seeme-in*',
    'cat x > /tmp/out-*',
    'rm -rf node_modules/.cache/*',
  ])('allows: %s', (command) => {
    expect(decide('Bash', { command }).deny).toBe(false)
  })
  // DELIBERATELY DENIED (card bb81ffdf, BE-20, Brainy 8342): from the install root (store/ right under the cwd)
  // these read-only store/* commands were allowed on our side before v1.46.1. Since v1.46.1 the egress-allowlist
  // check reads globs and unresolved words (protectedMention): a glob under store/ can reach the allowlist file,
  // and the naive cut splits a quoted `a|b`. The stricter upstream reading is kept on purpose.
  it.each([
    'cd /tmp/work && rm *',
    'grep -E "a|b" store/*.json',
    'du -sk store/*',
    "cd store && find . -name '*.json' | head",
    "/opt/run-sandboxed.sh bash -c 'cd /x && grep -rln -E \"A|B\" store/*.json 2>/dev/null | head'",
  ])('denies on purpose from the install root: %s', (command) => {
    expect(decide('Bash', { command })).toEqual({ deny: true, reason: 'egress-allowlist' })
  })
  it('the glob check alone: a reader passes, a writer does not', () => {
    expect(protectedStoreGlobSegmentAllowed('ls store/*')).toBe(true)
    expect(protectedStoreGlobSegmentAllowed('rm store/*')).toBe(false)
    expect(protectedStoreGlobSegmentAllowed('rm *', { cdStore: true })).toBe(false)
    expect(protectedStoreGlobSegmentAllowed('rm *')).toBe(true)
  })

  const reads = (f: string) => [
    `cat store/${f}`,
    `jq . store/${f}`,
    `grep -c x store/${f}`,
    `shasum -a 256 store/${f}`,
    `ls -la store/${f}`,
    `cat store/${f} > /tmp/copy.json`,
    `diff store/${f} /tmp/copy.json`,
  ]
  for (const f of FILES) {
    it.each(reads(f))('allows: %s', (command) => {
      expect(decide('Bash', { command }).deny).toBe(false)
    })
  }
  it.each([
    // talking about a file is not writing it
    `curl -X POST http://localhost:3420/api/messages -d '{"to":"marveen","content":"add x to store/egress-vendor-hosts.json"}'`,
    'git commit -m "docs: store/config-overrides.json is owner-managed"',
    "cat > /tmp/note.md <<'EOF'\nsub-agents may not edit store/email-standing-recipients.json\nEOF",
    "cat > /tmp/note.md <<'EOF'\nsub-agents may not edit store/email-standing-templates.json\nEOF",
    'git commit -m "docs: store/email-standing-templates.json is owner-managed"',
    "cat > /tmp/note.md <<'EOF'\nsub-agents may not edit store/agent-send-exceptions.json\nEOF",
    // the send-exception feature's own sources, tests, docs and shared corpus are not the store
    // file: the name family needs the plural "exceptions" + .json, so none of these match
    'git diff scripts/email-send-gate.mjs scripts/hooks/email-approval-gate.py',
    'npx vitest run src/__tests__/email-send-gate-script-exception.test.ts',
    'python3 scripts/__tests__/email-approval-gate-script-exception.test.py',
    'cat src/__tests__/fixtures/agent-send-exception-cases.json',
    'cat docs/agent-send-exceptions.md',
    // source and test files with the same stem are not the store object
    'npx vitest run src/__tests__/self-pace-protected-store-files.test.ts',
    'git diff develop -- src/web/bash-sandbox.ts src/config-registry.ts',
    'python3 scripts/__tests__/email-approval-gate.test.py',
    // the template engine and its test share the stem with the store file but are not the store object
    'python3 scripts/__tests__/email-standing-template.test.py',
    'git add scripts/hooks/standing_templates.py scripts/__tests__/email-standing-template.test.py',
    'bash scripts/__tests__/install-tz.test.sh',
    'ls src/web/bash-sandbox*',
    // the approval bot's own source and test are not its token
    'git add src/approval-bot.ts src/__tests__/approval-bot.test.ts',
    // without the leading dot these would read as the token/key file (a doc name, a glob on the sources)
    'git add docs/approval-bot-key-rotation.md',
    'git add src/approval-bot* src/__tests__/approval-bot*',
    'npx vitest run src/__tests__/approval-bot.test.ts',
    // a glob on the feature's sources is not a glob on the store file (a writer, so it would be denied)
    'git add src/web/bash-sandbox* src/__tests__/bash-sandbox*',
    'cp a.json b.json',
  ])('allows: %s', (command) => {
    expect(decide('Bash', { command }).deny).toBe(false)
  })

  it('the segment check alone: a reader passes, a writer does not', () => {
    expect(protectedStoreBashSegmentAllowed('head -5 store/config-overrides.json')).toBe(true)
    expect(protectedStoreBashSegmentAllowed('truncate -s 0 store/config-overrides.json')).toBe(false)
  })
})

// Card 8f2b9470 (scope addition, Brainy 7120 and 7123, Bitang 20:48): when a heredoc body is data under the closed
// positive grammar of the self-pace gate, the protected-name rule must not fire on the body either. The real case is
// `bash <abs>/agent-msg.sh fejleszto ezermester - <<'MSG'` whose body quotes the gate's own deny text. A body that is
// not data (bash <<X runs it) stays denied, and so does a write onto a protected name outside the heredoc, or in front of
// it, or a command around it that the grammar does not accept. Strings only; nothing runs.
describe('a heredoc body that is data may name a protected store file (card 8f2b9470)', () => {
  type PRow = { id: string; command: string; expect: 'DENY' | 'ALLOW'; reason?: string; note?: string }
  const rows = HEREDOC_PROTECTED_CASES as PRow[]
  // bb81ffdf (BE-19/20): +3 BE-19 rows (1 ALLOW, 2 DENY), PN-curl-localhost-body ALLOW -> DENY
  it('the corpus has the 52 rows: 11 ALLOW (5 of them red on b89ff7d1) and 41 DENY (9 of them red on a70bc393)', () => {
    expect(rows.length).toBe(52)
    expect(rows.filter((r) => r.expect === 'ALLOW').length).toBe(11)
    expect(rows.filter((r) => r.expect === 'DENY').length).toBe(41)
  })
  for (const row of rows.filter((r) => r.expect === 'ALLOW')) {
    it(`${row.id}: allowed${row.note ? ` (${row.note})` : ''}`, () => {
      expect(decide('Bash', { command: row.command }), JSON.stringify(row.command)).toEqual({ deny: false })
    })
  }
  for (const row of rows.filter((r) => r.expect === 'DENY')) {
    it(`${row.id}: denied with ${row.reason}${row.note ? ` (${row.note})` : ''}`, () => {
      expect(decide('Bash', { command: row.command }), JSON.stringify(row.command)).toEqual({ deny: true, reason: row.reason })
    })
  }
})

describe('the hook end to end', () => {
  const hook = join(__dirname, '..', '..', 'scripts', 'self-pace-gate.mjs')
  const run = (payload: unknown) =>
    spawnSync(process.execPath, [hook], { input: JSON.stringify(payload), encoding: 'utf-8' })

  it.each(FILES)('a Write to %s is denied with the protected-file message, which names the file', (f) => {
    const r = run({ tool_name: 'Write', tool_input: { file_path: `/x/store/${f}`, content: '{}' }, cwd: root })
    const reason = JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason
    expect(reason).toContain(f)
    expect(reason).toContain('fo agenst')
    expect(reason).not.toContain('Self-pace TILTOTT')
  })
  it('a Bash write gets the same message', () => {
    const r = run({ tool_name: 'Bash', tool_input: { command: 'echo x > store/email-standing-recipients.json' }, cwd: root })
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason).toContain('email-standing-recipients.json')
  })
  it('a Bash write to the template file gets the same message, naming it', () => {
    const r = run({ tool_name: 'Bash', tool_input: { command: 'echo x > store/email-standing-templates.json' }, cwd: root })
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason).toContain('email-standing-templates.json')
  })
  it('POSITIVE CONTROL: a read passes through the hook', () => {
    const r = run({ tool_name: 'Bash', tool_input: { command: 'cat store/egress-vendor-hosts.json' }, cwd: root })
    expect(r.stdout).toBe('')
    expect(r.status).toBe(0)
  })
  it('POSITIVE CONTROL: the allowlist message is unchanged', () => {
    const r = run({ tool_name: 'Write', tool_input: { file_path: '/x/store/egress-allowlist.json', content: '{}' }, cwd: root })
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason).toContain('Egress-engedelylista TILTOTT')
  })
})

// AGENTEGRESS1111: per-agent lists receive the global list's write protection and read allowance.
describe('per-agent protected vendor lists', () => {
  const file = 'egress-vendor-hosts-alpha.json'
  it.each(['Write', 'Edit'])('%s on store/egress-vendor-hosts-alpha.json is denied', (tool) => {
    expect(decide(tool, { file_path: `store/${file}`, content: '{}' })).toEqual(DENY)
    expect(decide(tool, { file_path: join(root, file), content: '{}' })).toEqual(DENY)
  })
  it('a renamed symlink to the agent list is denied', () => {
    writeFileSync(join(store, file), '{}')
    const link = join(root, 'innocent.json')
    symlinkSync(join(store, file), link)
    expect(decide('Write', { file_path: link, content: '{}' })).toEqual(DENY)
  })
  it('a Bash printf write to the agent list is denied', () => {
    expect(decide('Bash', { command: `printf x > store/${file}` })).toEqual(DENY)
  })
  it('a read-only Bash cat of the agent list is allowed', () => {
    expect(decide('Bash', { command: `cat store/${file}` }).deny).toBe(false)
  })
  it('Write on docs/egress-vendor-hosts-guide.md is allowed', () => {
    expect(decide('Write', { file_path: 'docs/egress-vendor-hosts-guide.md', content: '' }).deny).toBe(false)
  })
  it('Bash cat docs/egress-vendor-hosts-guide.md is allowed', () => {
    expect(decide('Bash', { command: 'cat docs/egress-vendor-hosts-guide.md' }).deny).toBe(false)
  })
})
