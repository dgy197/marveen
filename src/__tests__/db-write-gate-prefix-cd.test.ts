// Card be5917b9, PREFIXCD1225: `X=1 cd <protected folder> && echo x > settings.json` passed, because the gate looked for the
// cd as the first word of its segment. What may stand in front of a cd is taken off and the result judged as a second text.
// Each form is pinned next to its plain twin (the same command, nothing in front of the cd). Text only; a temp install root.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, withoutCdPrefix } from '../../scripts/hooks/db-write-gate.mjs'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

let base: string
let root: string
let work: string
let agent: string
let prot: string
beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'prefix-cd-')))
  root = join(base, 'Install')
  work = join(base, 'work')
  agent = join(root, 'agents', 'samu')
  prot = join(root, '.claude')
  for (const d of [agent, join(root, 'scripts', 'hooks'), join(root, 'store'), prot, join(root, '.git'), work]) mkdirSync(d, { recursive: true })
  writeFileSync(join(prot, 'settings.json'), '{}')
})
afterAll(() => { rmSync(base, { recursive: true, force: true }) })

const denied = (command: string, cwd = agent) => gateDecision('Bash', { command }, { root, cwd, subAgent: true, projectDir: agent, configDir: null }).deny
const WRITE = 'echo x > settings.json'

const PREFIXES = [
  'X=1 ', 'X=1 Y=2 ', "X='a b' ", 'X="a b" ', 'X=a\\ b ', 'X= ', 'X+=1 ', 'X=$HOME ', 'X=${Y:-a b} ', 'X=$(date) ', 'X=$(echo $(echo $(date))) ', "X=$(echo ')') ",
  'X=`date` ', 'X[0]=1 ', 'X[Y[0]]=1 ', 'X=(a b) ', 'X="$(date +%s)" ', "X=$'a b' ", 'X=a\\\nb ', 'X=1 \\\n', 'X=1\t',
  'env X=1 ', 'env ', 'env -i X=1 ', 'env -u Y X=1 ', '/usr/bin/env X=1 ', 'command ', 'command -p ', 'builtin ', "'command' ", '"com"mand ', '\\command ', "''command ",
  'X=1 command ', 'time ', 'time -p X=1 ', '! ', '! X=1 ', '- ', 'noglob ', 'nocorrect ', '>/dev/null ', 'X=1 >/dev/null 2>&1 ', 'X=a>/dev/null ', '{fd}>/dev/null ', 'true && X=1 ', 'true; X=1 ',
]

describe('PREFIXCD1225: a cd behind something else moves the shell too', () => {
  it('the plain cd is denied, and every prefix in front of it changes nothing', () => {
    for (const cd of ['cd', 'pushd', 'c\\d', "'cd'", '\\cd', 'c"d"']) {
      expect(denied(`${cd} ${prot} && ${WRITE}`), cd).toBe(true)
      for (const p of cd === 'cd' ? PREFIXES : ['X=1 ', 'env X=1 ', 'command ', 'X=1 >/dev/null ']) expect(denied(`${p}${cd} ${prot} && ${WRITE}`), p + cd).toBe(true)
    }
  })

  it('in a group, a condition, a substitution, code in quotes, a heredoc and a written script', () => {
    const forms: [string, (p: string) => string][] = [
      ['group', (p) => `{ ${p}cd ${prot} && ${WRITE}; }`],
      ['subshell', (p) => `(${p}cd ${prot} && ${WRITE})`],
      ['timed subshell', (p) => `time (${p}cd ${prot} && ${WRITE})`],
      ['if', (p) => `if ${p}cd ${prot}; then ${WRITE}; fi`],
      ['substitution', (p) => `y=$(${p}cd ${prot} && ${WRITE})`],
      ['bash -c, single', (p) => `bash -c '${p}cd ${prot} && ${WRITE}'`],
      ['bash -c, double', (p) => `bash -c "${p}cd ${prot} && ${WRITE}"`],
      ['bash heredoc', (p) => `bash <<'E'\n${p}cd ${prot}\n${WRITE}\nE`],
      ['written script', (p) => `echo '${p}cd ${prot} && ${WRITE}' > /tmp/s.sh; sh /tmp/s.sh`],
      ['a redirection glued to the cd', (p) => `${p}cd>/dev/null ${prot} && ${WRITE}`],
      ['a relative cd', (p) => `${p}cd ../.. && echo x > .env`],
      ['python', (p) => `${p}cd ${prot} && python3 -c "open('settings.json','w')"`],
      ['the scripts folder', (p) => `${p}cd ${root}/scripts && echo x > hooks/a.mjs`],
      ['an unknown folder', (p) => `${p}cd "$D" && ${WRITE}`],
    ]
    for (const [name, form] of forms) {
      for (const p of ['', 'X=1 ', 'env X=1 ', 'command ', 'builtin ']) expect(denied(form(p)), `${name}: ${p}`).toBe(true)
    }
    expect(denied(`bash -c "X=\\"a b\\" cd ${prot} && ${WRITE}"`)).toBe(true)
  })

  it('a CR, an NBSP or another odd blank is a letter of the value, as it is to the shell', () => {
    for (const code of [0x0d, 0x0b, 0x0c, 0xa0, 0x2003, 0x2028, 0xfeff]) {
      const c = String.fromCharCode(code)
      for (const p of [`X=a${c}b `, `X=${c} `, `X=1 Y=${c}b `, `env X=a${c}b `, `>/tmp/a${c}b `]) expect(denied(`${p}cd ${prot} && ${WRITE}`), `${code.toString(16)} ${p}`).toBe(true)
    }
  })

  it('the old directory stays possible, as before the change', () => {
    expect(denied(`X=1 cd ${work} && ${WRITE}`, prot)).toBe(true)
    expect(denied(`X=1 ${WRITE}`, prot)).toBe(true)
  })

  it('a prefixed cd to a free folder, and text that is no cd, still pass', () => {
    const free = [
      ...PREFIXES.map((p) => `${p}cd ${work} && ${WRITE}`),
      `X=1 cd ${prot} && ls`, `env X=1 cd ${prot} && cat settings.json`, `X=1; echo cd ${prot}; echo x > a.txt`, `echo "X=1 cd ${work}" > note.txt`,
      `X=1 node build.mjs && cd ${work} && ${WRITE}`, `X=1 cdrom ${prot} && echo x > a.txt`,
    ]
    for (const c of free) {
      expect(denied(c), c).toBe(false)
    }
  })
})

describe('withoutCdPrefix', () => {
  it('takes off only what stands in front of a cd, and keeps the quotes of the code around it', () => {
    const rows: [string, string][] = [
      ['X=1 cd /a', 'cd /a'], ['ls; env -i A=b pushd /a; ls', 'ls; pushd /a; ls'], ["bash -c 'env X=1 cd /a'", "bash -c 'cd /a'"], ['bash -c "command cd /a"', 'bash -c "cd /a"'],
      // a value the gate also denies by another rule: only this row pins how it is read
      ['X=`date -u` cd /a', 'cd /a'], ['X=(a b) cd /a', 'cd /a'], ["X=$'a\\' b' cd /a", 'cd /a'], ['X=<(ls -l) cd /a', 'cd /a'], ['X="$(echo "a b")" cd /a', 'cd /a'],
      ['X[Y[0]]=1 cd /a', 'cd /a'], ['X=a>/dev/null cd /a', 'cd /a'], ['X=$(echo $(echo a b)) cd /a', 'cd /a'],
      ["'command' cd /a", 'cd /a'], ['"com"mand cd /a', 'cd /a'], ['time (X=1 cd /a; ls)', 'time (cd /a; ls)'], ['X=1 cd /a; Y=2 cd /b', 'cd /a; cd /b'],
    ]
    for (const [text, out] of rows) expect(withoutCdPrefix(text), text).toBe(out)
    for (const same of ['X=1; cd /a', 'X=1 && cd /a', 'X=1 cdrom', 'X=1 cd-foo', 'X=1 cd=2 ls', 'echo X=1; ls', 'X=$(date', 'cd /a', 'D=/a; cd "$D"']) expect(withoutCdPrefix(same), same).toBe(same)
  })

  it('a quote that is never closed is read as a letter, so what follows is still seen', () => {
    expect(withoutCdPrefix("X='a cd /b")).toBe('cd /b')
  })

  it('reads a long text in linear time, whatever it is made of', () => {
    const units = ["'\"", "'", '"', '\\', "'\\", 'c\\', 'p', "e''''''''", '{X[', '{X=', "'X='", ">'a'", 'X=$( ', 'X=(', 'X=${', 'X="$( ', '"\\"', 'env ', '{env ', '! ', '>a ', 'X=1 ', 'X=1 cd ', '{1', '{a/', '\\\n']
    for (const [u, tail] of units.flatMap((x) => [[x, ' d'], [x, ';d']])) {
      const text = u.repeat(Math.ceil(100_000 / u.length)) + tail
      const start = performance.now()
      withoutCdPrefix(text)
      // about 15 ms here; a scan that reads the rest again from every start took from 500 ms to 30 s
      expect(performance.now() - start, JSON.stringify(u + tail)).toBeLessThan(1500)
    }
  })
})
