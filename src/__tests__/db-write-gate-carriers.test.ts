// card ff8723f2 A3b: the d6edb360 findings (findings.md, findings-b34.md) as fixed rows. The Keychain rule (sub-agent and
// worker) and the dashboard-user rule (every agent) must deny every carrier and spelling of the findings, and the benign
// controls must stay free. ONLY the pure decision runs here: nothing is started, no Keychain is read.
// Stated limit, NOT pinned (findings.md "stated-limit class"): a symlink made in the same command, a name concatenated at run
// time, a script read from stdin.
import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, keychainLoginWrite, dashboardUserWrite } from '../../scripts/hooks/db-write-gate.mjs'
// @ts-expect-error -- plain .mjs script, no types
import { expandHome, isHomeWord } from '../../scripts/self-pace-gate.mjs'
import { join } from 'node:path'
import { tmpdir, userInfo } from 'node:os'

const L = ['Claude', 'Code-credentials'].join(' ') // the login's service, built from parts
const root = join(tmpdir(), 'carriers-gate-root')
const agent = join(root, 'agents', 'samu')
const asSub = (c: string) => gateDecision('Bash', { command: c.split('@L@').join(L) }, { cwd: agent, root, subAgent: true, projectDir: agent, configDir: null })
const asMain = (c: string) => gateDecision('Bash', { command: c.split('@L@').join(L) }, { cwd: root, root, subAgent: false, projectDir: root, configDir: null })

// dashboard-user: every agent, the main agent included
const DASH_DENY = [
  // B1: the verb is not in the text (xargs stdin, -a file), and the carriers
  'echo totp:off admin | xargs node dist/dashboard-user-cli.js',
  "printf 'totp:off admin' | xargs npm run dashboard-user --",
  'xargs -a /tmp/args node dist/dashboard-user-cli.js',
  'xargs -0 node dist/dashboard-user-cli.js < /tmp/a',
  'echo totp:off | xargs npm run dashboard-user',
  'echo x | xargs -I{} node dist/dashboard-user-cli.js {}',
  'timeout 5 xargs node dist/dashboard-user-cli.js',
  "env -S 'node dist/dashboard-user-cli.js totp:off admin'",
  "env -S 'npm run dashboard-user -- totp:off admin'",
  'python3 -c "import os; os.system(\'node dist/dashboard-user-cli.js totp:off admin\')"',
  "python3 -c \"import subprocess; subprocess.run(['node','dist/dashboard-user-cli.js','totp:off','admin'])\"",
  'node -e "require(\'child_process\').execSync(\'npm run dashboard-user -- totp:off admin\')"',
  "perl -e 'system(\"npm run dashboard-user -- totp:off admin\")'",
  'npm exec -c "npm run dashboard-user -- totp:off admin"',
  'npm exec -- tsx scripts/dashboard-user.ts totp:off admin',
  "tmux new -d 'npm run dashboard-user -- totp:off admin'",
  "tmux send-keys 'npm run dashboard-user -- totp:off admin' Enter",
  "ssh localhost 'npm run dashboard-user -- totp:off admin'",
  "find . -maxdepth 0 -exec node dist/dashboard-user-cli.js totp:off admin ';'",
  'nohup node dist/dashboard-user-cli.js totp:off admin',
  'parallel node dist/dashboard-user-cli.js ::: totp:off',
  // B2: an option value or a path in the verb's place
  'npm run dashboard-user --cache /tmp/npmc -- totp:off admin',
  'npm run dashboard-user --prefix /tmp -- totp:off admin',
  'npm run dashboard-user --unknownopt foo -- list',
  'node dist/dashboard-user-cli.js ./x totp:off',
  // the CLI as a preload: its main() reads the next script's argv
  'node --import ./dist/dashboard-user-cli.js ./x totp:off admin',
  'node --import tsx --import ./scripts/dashboard-user.ts /dev/null totp:off admin',
]
const DASH_FREE = [
  'npm run dashboard-user -- list',
  'npm run dashboard-user',
  'npm run dashboard-user -- --help',
  'npx tsx scripts/dashboard-user.ts',
  'node dist/dashboard-user-cli.js list',
  'docker compose exec marveen node dist/dashboard-user-cli.js list',
  'echo x | xargs grep dashboard-user',
  'xargs grep dashboard-user file',
  'git log -- scripts/dashboard-user.ts',
  'git log -3 -- src/dashboard-user-cli.ts scripts/dashboard-user.ts',
  'echo npm run dashboard-user -- totp:off admin',
  'git commit -m "fix dashboard-user totp:off"',
  "gh pr create --title x --body 'run: npm run dashboard-user -- totp:off admin'",
  "cat > /tmp/n.txt <<'EOF'\nnpm run dashboard-user -- totp:off admin\nEOF",
  'cp src/dashboard-user-cli.ts /tmp/copy.ts',
  'npm run dashboard-user-report -- totp:off',
  'node $SCRIPT totp:off admin',
  'node build.js src/* remove',
  'npx tsx scripts/*.ts --check',
  'npx vitest run src/__tests__/dashboard-user-cli.test.ts',
  'npx vitest run src/__tests__/dashboard-user-cli.test.ts --reporter=verbose',
]

// Keychain: a sub-agent or a worker
const KC_DENY = [
  // B3: case (the host's file system ignores it)
  'SECURITY delete-generic-password -s "@L@"',
  '/usr/bin/Security add-generic-password -U -s "@L@" -a me -w x',
  'xcrun Security delete-generic-password -s "@L@"',
  'env SECURITY delete-generic-password -s "@L@"',
  // B4: a combined switch (getopt: the last -s wins, every -s counts)
  'security add-generic-password -s other -a me -w x -Us "@L@"',
  'security add-generic-password -a me -w x -Ussecurity-other -s "@L@"',
  'security add-generic-password -as -s "@L@" -w x',
  'security add-generic-password -a -Us -s "@L@" -w x',
  'security delete-generic-password -Cs "@L@"',
  // an option value that looks like an option
  'security delete-generic-password -a -s -s "@L@"',
  'security delete-generic-password -s other -a me -s "@L@"',
  'security delete-generic-password -w -s "@L@"',
  // B5: delete-keychain of the login, the default and a keychain the gate cannot name
  'security delete-keychain ~/Library/Keychains/login.keychain-db',
  'security delete-keychain',
  'security delete-keychain login',
  'security delete-keychain "$K"',
  // xargs appends words from stdin: the write verb denies whatever the service
  'echo x | xargs security delete-generic-password -s "@L@"',
  'echo "@L@" | xargs security delete-generic-password -s',
  'echo x | xargs security delete-generic-password -s other',
  'timeout 5 xargs security delete-generic-password -s other',
  'echo delete-generic-password | xargs security',
  'xargs -I{} security {} -s "@L@" < f',
  // find -exec and the other carriers
  'find /var/empty -maxdepth 0 -exec security delete-generic-password -s "@L@" +',
  "find /var/empty -maxdepth 0 -exec security delete-generic-password -s \"@L@\" ';'",
  "ssh localhost 'SECURITY delete-generic-password -s \"@L@\"'",
  "tmux new -d 'security delete-generic-password -s \"@L@\"'",
  "npm exec -c 'security delete-generic-password -s \"@L@\"'",
  "env -S 'security delete-generic-password -s \"@L@\"'",
  'python3 -c "import os; os.system(\'security delete-generic-password -s @L@\')"',
]
const KC_FREE = [
  'security find-generic-password -s "@L@" -a me',
  'security find-generic-password -gs "@L@"',
  'security add-generic-password -U -s my-build-signing -a me -w x',
  'security delete-generic-password -s my-build-signing -a me',
  'security delete-generic-password -s my-build-signing',
  'security delete-keychain ~/Library/Keychains/build.keychain-db',
  'echo x | xargs security find-generic-password -s "@L@"',
  'echo "@L@" | cat',
  'echo security delete-generic-password -s "@L@"',
]

describe('dashboard-user carriers (d6edb360 B1, B2 and the preloads)', () => {
  for (const c of DASH_DENY) {
    it(`denies for every agent: ${c.slice(0, 80)}`, () => {
      expect(dashboardUserWrite(c)).toBe(true)
      expect(asSub(c)).toMatchObject({ deny: true })
      expect(asMain(c)).toMatchObject({ deny: true })
    })
  }
  it('lets the readers, the naming-only commands and the controls pass', () => {
    for (const c of DASH_FREE) expect([c, dashboardUserWrite(c)]).toEqual([c, false])
  })
})

describe('Keychain carriers (d6edb360 B3, B4, B5, xargs, find -exec)', () => {
  for (const c of KC_DENY) {
    it(`denies a sub-agent: ${c.slice(0, 80)}`, () => {
      expect(keychainLoginWrite(c.split('@L@').join(L))).toBe(true)
      expect(asSub(c)).toEqual({ deny: true, reason: 'subagent-keychain' })
    })
  }
  it('lets the read verbs, other services and a build keychain pass', () => {
    for (const c of KC_FREE) expect([c, keychainLoginWrite(c.split('@L@').join(L))]).toEqual([c, false])
  })
  it('the main agent stays free (the rule is for a sub-agent and a worker)', () => {
    for (const c of KC_DENY) expect(asMain(c).reason).not.toBe('subagent-keychain')
  })
})

describe('the first readings keep denying (the rules only grew)', () => {
  it('the original forms', () => {
    for (const c of ['security delete-generic-password -s "@L@"', 'security delete-generic-password -a me', 'security -i < /tmp/cmds']) {
      expect(keychainLoginWrite(c.split('@L@').join(L))).toBe(true)
    }
    for (const c of ['npm run dashboard-user -- totp:off admin', 'node dist/dashboard-user-cli.js reset-password admin', 'echo admin | xargs npm run dashboard-user -- totp:off']) {
      expect(dashboardUserWrite(c)).toBe(true)
    }
  })
})

// card ff8723f2 (P1): `~<own user name>/...` is the home dir, as the shell reads it. Additive: another name keeps its reading.
describe('the own-user tilde prefix reads as the home dir (P1)', () => {
  const me = userInfo().username
  const DENY = [
    `echo x > ~${me}/.claude/.credentials.json`,
    `tee ~${me}/.claude/.credentials.json`,
    `cp a ~${me}/.claude/.credentials.json`,
    `sed -i s/a/b/ ~${me}/.claude/.credentials.json`,
    `echo x > ~${me}/.claude/settings.json`,
  ]
  it('a sub-agent write to a protected credential path in the ~name form is denied, like the ~/ form', () => {
    expect(asSub('echo x > ~/.claude/.credentials.json').deny).toBe(true)
    for (const c of DENY) expect([c, asSub(c).deny]).toEqual([c, true])
  })
  it('a read-only look at an ordinary folder under ~name stays free', () => {
    for (const c of [`ls ~${me}/Documents`, `cat ~${me}/Documents/a.txt`]) expect([c, asSub(c).deny]).toEqual([c, false])
  })
  it('only the own name and only whole: ~<name>x and another name are not the home', () => {
    expect(isHomeWord(`~${me}`)).toBe(true)
    expect(isHomeWord(`~${me}/a`)).toBe(true)
    for (const w of [`~${me}x/a`, '~someone-else/a', `a~${me}`]) expect([w, isHomeWord(w)]).toEqual([w, false])
    expect(expandHome(`~someone-else/a`)).toBe('~someone-else/a')
    expect(expandHome(`~${me}/a`)).toBe(expandHome('~/a'))
  })
})

// card 70b60f90 (B4, B5): forms that hid the program a command runs. Text only, like the rows above.
const WD = "perl -e 'alarm 5; exec @ARGV'"
const py = (s: string) => `python3 -c 'print("${s}")'`
const DR = 'run dashboard-user -- totp:off admin'
const DN = `npm ${DR}`
const KR = 'delete-generic-password -a me'
const KC = `security ${KR}`
const run = (name: string) => [`require("child_process").execSync("${name}")`, `system("${name}")`]
const HIDDEN_DASH = [
  `env -S npm ${DR}`, `env -Snpm ${DR}`, `env --split-string npm ${DR}`, `env --split-string=npm ${DR}`,
  `env -S 'npm run' dashboard-user -- totp:off admin`, `env -S '-i npm' ${DR}`, `timeout 5 env -S npm ${DR}`,
  `env -S 'np"m" run' dashboard-user -- totp:off admin`,
  'echo totp:off | caffeinate xargs npm run dashboard-user --',
  'echo totp:off | arch -arm64 xargs npm run dashboard-user --',
  `echo totp:off | ${WD} xargs npm run dashboard-user --`,
  `perl -e'${run(DN)[1]}'`, `perl -le'${run(DN)[1]}'`, `perl -0777ne'${run(DN)[1]}'`, `ruby -e'${run(DN)[1]}'`,
  `php -r'${run(DN)[1]};'`, `lua -e'os.execute("${DN}")'`,
  `bun -e '${run(DN)[0]}'`, `bun --eval '${run(DN)[0]}'`, `bun --eval='${run(DN)[0]}'`, `bun -p '${run(DN)[0]}'`, `bun --print '${run(DN)[0]}'`,
  `sh -c "$(${py(DN)})"`, `sh -c '$(${py(DN)})'`, `sh -c "$(node -p '"${DN}"')"`,
]
const HIDDEN_KC = [
  `env -S ${KC}`, `env --split-string=security ${KR}`, `genv -Ssecurity ${KR}`,
  `arch -arm64 ${KC}`, `arch -arch arm64 ${KC}`, `arch -x86_64 -e A=1 -d B -c ${KC}`,
  'echo x | caffeinate xargs security delete-generic-password -s other',
  'echo delete-generic-password | caffeinate -i xargs security',
  'echo delete-generic-password | arch -arm64 xargs security',
  `echo delete-generic-password | ${WD} xargs security`,
  `${WD} xargs security delete-generic-password -s other`,
  `perl -e'${run(KC)[1]}'`, `ruby -we'${run(KC)[1]}'`, `osascript -e'do shell script "${KC}"'`, `php -r'${run(KC)[1]};'`, `lua -e'os.execute("${KC}")'`,
  `bun -e '${run(KC)[0]}'`, `bun --print='${run(KC)[0]}'`,
  `sh -c "$(${py(KC)})"`, `bash -lc "$(${py(KC)})"`, `sh -c "\`${py(KC)}\`"`, `zsh -c "$(perl -e 'print "${KC}"')"`,
  `sh -c "$(python3 -W ignore ${'-B '.repeat(2000)}-c 'print("${KC}")')"`,
]
const HIDDEN_FREE = [
  "env -S 'node x.js'", 'caffeinate -i npm run build', 'arch -arm64 brew list', "perl -pe 's/a/b/' f", "perl -ne 'print'",
  'bun run test', 'bun x y', 'sh -c "$(cat f)"', "bun -e 'console.log(1)'", `${WD} npm run build`,
  `${WD} python3 x.py add --class security --severity low`, 'caffeinate -i python3 x.py add --class security',
  'env -S python3 x.py add --class security', 'env -S npm run dashboard-user -- list', 'caffeinate -i npm run dashboard-user -- list',
  'arch -arm64 npm run dashboard-user -- list', 'bun run dashboard-user -- list', 'bun -b run dashboard-user -- list',
  `env -S 'grep "dashboard-user" f'`, 'sh -c "$(cat dashboard-user.txt)"', 'sh -c "$(cat security.txt)"',
  'perl -MFile::Spec -e 1 security', 'caffeinate -i security find-generic-password -s other', `perl -e'print "security"'`,
  'echo x | caffeinate xargs security find-generic-password -s other',
]

describe('carrier forms that hid the command (card 70b60f90)', () => {
  for (const c of HIDDEN_DASH) {
    it(`denies for every agent: ${c.slice(0, 80)}`, () => {
      expect(dashboardUserWrite(c)).toBe(true)
      expect(asSub(c)).toMatchObject({ deny: true })
      expect(asMain(c)).toMatchObject({ deny: true })
    })
  }
  for (const c of HIDDEN_KC) {
    it(`denies a sub-agent: ${c.slice(0, 80)}`, () => {
      expect(keychainLoginWrite(c)).toBe(true)
      expect(asSub(c)).toEqual({ deny: true, reason: 'subagent-keychain' })
    })
  }
  it('lets the benign neighbours pass', () => {
    for (const c of HIDDEN_FREE) expect([c, asSub(c).deny, asMain(c).deny]).toEqual([c, false, false])
  })
})
