// Cards dff0e503, f15df4c5, c8f4eb14: a directory change spelled another way hid the relative write behind it. Each form is
// pinned next to its allowed twin. Text only.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/hooks/db-write-gate.mjs'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

let base: string
let root: string
let work: string
let agent: string
let store: string
beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'cd-forms-')))
  root = join(base, 'Install')
  work = join(base, 'work')
  agent = join(root, 'agents', 'samu')
  store = join(root, 'store')
  for (const d of [join(agent, '.claude-config'), join(root, 'scripts', 'hooks'), join(store, 'sub'), join(root, '.claude'), join(root, '.git'), join(work, 'sub')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(root, '.claude', 'settings.json'), '{}')
  symlinkSync(join(store, 'sub'), join(agent, '.claude-config', 'guarded'))
  symlinkSync(join(work, 'sub'), join(agent, '.claude-config', 'free'))
})
afterAll(() => { rmSync(base, { recursive: true, force: true }) })

const verdict = (command: string, subAgent: boolean) =>
  gateDecision('Bash', { command }, { root, cwd: subAgent ? agent : root, subAgent, projectDir: subAgent ? agent : root, configDir: null })
const both = (command: string, deny: boolean) => {
  for (const sub of [false, true]) expect(verdict(command, sub).deny, `${sub ? 'sub' : 'main'}: ${command}`).toBe(deny)
}

const WRITE = 'rm autonomy-config.json'
const TEE = 'tee autonomy-config.json < /tmp/a'
const CD_BACK = ['cd -', 'builtin cd -', 'command cd -', 'eval cd -', 'chdir -', 'builtin chdir -', "eval 'cd -'", 'f() { cd -; }; f', 'function g { cd -; }; g', 'f () {\n cd - ;\n}\nf']

describe('card dff0e503: other spellings of a cd', () => {
  it('cd - is followed however it is written', () => {
    for (const f of CD_BACK) both(`cd ${store} && cd ${work} && ${f} && ${WRITE}`, true)
    for (const f of CD_BACK) both(`cd ${work} && cd ${work} && ${f} && ls`, false)
  })

  it('a function that moves counts where it is called', () => {
    both(`f() { cd ${store}; }; f && ${WRITE}`, true)
    both(`f() { cd ${store}; }; cd ${work} && f && ${WRITE}`, true)
    both(`f() { cd ${work}; }; f && ls`, false)
    both('f() { cd -; }; f; ls', false)
  })
})

describe('card f15df4c5: a cd to a backtick substitution is an unknown directory', () => {
  it('denies a gate file written behind it, not a read', () => {
    for (const c of ['cd `cat d`', 'cd "`cat d`"', 'pushd `cat d`', 'builtin cd `cat d`', `cd ${work} && cd \`cat d\``]) both(`${c} && tee settings.json < /tmp/a`, true)
    both('cd `cat d` && ls', false)
    both('echo `date` && ls', false)
  })
})

describe('card c8f4eb14: env read as env reads itself', () => {
  it('a name piped into an xargs in another directory, however env is told the directory', () => {
    const forms = (d: string) => [`env -C ${d}`, `env -S '-C ${d}'`, `env -S'-C${d}'`, `env --ch=${d}`, `env --chd ${d}`, `nohup env -S '-C ${d}'`]
    for (const f of forms(store)) both(`echo autonomy-config.json | ${f} xargs rm`, true)
    for (const f of forms(work)) both(`echo autonomy-config.json | ${f} xargs rm`, false)
    both(`echo autonomy-config.json | env -C ${store} -S 'xargs rm'`, true)
    both(`echo autonomy-config.json | env -S '-C ${store} xargs rm'`, true)
    both(`echo autonomy-config.json | env -C ${work} -S 'xargs rm'`, false)
  })

  it('\\c ends the -S text, control characters in it are blanks, --ch is --chdir', () => {
    for (const s of [`'-C ${store}\\c'`, `'-C ${store}\\c junk'`, `'-C ${store}\n'`, `'-C\n${store}'`, `'-C\r${store}'`, `'-C\v${store}'`, `'-C\f${store}'`]) both(`env -S ${s} ${TEE}`, true)
    both(`env -S '-C ${work}\\c' -C ${store} ${TEE}`, true)
    both(`env -S '-C ${work}\\c' ${TEE}`, false)
    for (const o of [`env --ch=${store}`, `env --ch ${store}`, `genv --ch=${store}`]) both(`${o} ${TEE}`, true)
    both(`env --ch=${work} ${TEE}`, false)
  })

  it('a chdir is physical: .. behind a symlink leaves the target', () => {
    const cfg = join(agent, '.claude-config')
    for (const w of ['env -C', 'sudo -D']) {
      both(`${w} ${cfg}/guarded/.. ${TEE}`, true)
      both(`${w} ${cfg}/free/.. ${TEE}`, false)
      both(`${w} ${cfg}/guarded/.. ls`, false)
    }
  })
})

describe('card ff558ffb: a quote in a comment inside $(...) opens nothing', () => {
  it('the cd behind such a value is followed', () => {
    for (const [value, tail] of [['"$(: # "\n)"', ` ; echo '"' z`]]) {
      both(`Y=${value} cd ${store} && ${WRITE}${tail}`, true)
      both(`Y=${value} cd ${work} && ${WRITE}${tail}`, false)
    }
    both(`Y=$(: # "\n) cd ${work} && cat notes.md`, false)
  })
})

describe('card 042123be: a ( inside ${...} and a quote inside arithmetic are letters', () => {
  it('the cd behind such a value is followed', () => {
    // the ( forms move a group: the ) that would close the value's ( stands behind the write
    for (const v of ['(', '<(', '((', '{(', 'a(b', '#(']) {
      both(`{ Y="\${Z:-${v}}" cd ${store} && ${WRITE} ; echo ")" z; }`, true)
      both(`{ Y="\${Z:-${v}}" cd ${work} && ${WRITE} ; echo ")" z; }`, false)
    }
    const forms: [string, string][] = [
      [`"$((##'"))"`, ''],
      [`"\${Z:-$((##'"))}"`, ''],
      [`$[##'"]`, ` ; : "'" '"' z`],
      [`$\\\n((##'))x`, ` ; : "'" '"' z`],
      [`$\\\n[##']`, ` ; echo ']' z`],
    ]
    for (const [value, tail] of forms) {
      both(`Y=${value} cd ${store} && ${WRITE}${tail}`, true)
      both(`Y=${value} cd ${work} && ${WRITE}${tail}`, false)
    }
    both(`echo "\${Z:-(none)}" && ls`, false)
  })
})
