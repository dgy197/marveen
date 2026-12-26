// Card 1cf1eb54, WRAPPERCHDIR1226: `env -C <protected folder> tee <gate file>` passed, because the relative names of the command
// were read at the caller's directory. Each form is pinned next to its plain twin (`cd DIR && CMD`). Text only; a temp install root.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, wrapperDirReading } from '../../scripts/hooks/db-write-gate.mjs'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

let base: string
let root: string
let work: string
let agent: string
let prot: string
beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'wrapper-dir-')))
  root = join(base, 'Install')
  work = join(base, 'work')
  agent = join(root, 'agents', 'samu')
  prot = join(root, '.claude')
  for (const d of [agent, join(root, 'scripts', 'hooks'), join(root, 'store'), prot, join(root, '.git'), work]) mkdirSync(d, { recursive: true })
  writeFileSync(join(prot, 'settings.json'), '{}')
})
afterAll(() => { rmSync(base, { recursive: true, force: true }) })

const verdict = (command: string, cwd = agent) => gateDecision('Bash', { command }, { root, cwd, subAgent: true, projectDir: agent, configDir: null })
const denied = (command: string, cwd = agent) => verdict(command, cwd).deny
const F = 'settings.json'

describe('WRAPPERCHDIR1226: a wrapper that changes the directory of its command', () => {
  it('every writer is denied behind env -C as it is behind a cd', () => {
    const writers = [`tee ${F} < /tmp/a`, `cp /tmp/a ${F}`, `mv /tmp/a ${F}`, `rm -f ${F}`, `sed -i '' s/3/1/ ${F}`, `touch ${F}`, `ln -sf /tmp/a ${F}`, `dd if=/tmp/a of=${F}`, `truncate -s 0 ${F}`,
      `chmod 666 ${F}`, `sh -c 'echo x > ${F}'`, `python3 -c "open('${F}','w')"`, `cp /tmp/${F} .`, `find . -name '*.json' -delete`, `tar xf /tmp/a.tar`]
    for (const w of writers) {
      expect(denied(`cd ${prot} && ${w}`), 'cd ' + w).toBe(true)
      expect(denied(`env -C ${prot} ${w}`), 'env ' + w).toBe(true)
      expect(denied(`sudo -D ${prot} ${w}`), 'sudo ' + w).toBe(true)
    }
  })

  it('every spelling of the option', () => {
    const p = prot
    const forms = [`env -C${p}`, `env --chdir=${p}`, `env --chdir ${p}`, `env --chd=${p}`, `env --c=${p}`, `env -iC ${p}`, `env -iC${p}`, `env -u X -C ${p}`, `env --unset X -C ${p}`, `env -P /bin -C ${p}`, `env -v -C ${p}`,
      `env --ignore-environment --chdir ${p}`, `env -C ${p} A=1`, `env A=1 env -C ${p}`, `env -C ${p} --`, `env - -C ${p}`, `env -C "${p}"`, `env "-C" '${p}'`, `env -"C" ${p}`, `'env' -C ${p}`, `e"n"v -C ${p}`, `\\env -C ${p}`,
      `/usr/bin/env -C ${p}`, `genv -C ${p}`, `ENV -C ${p}`, `command env -C ${p}`, `exec env -C ${p}`, `nice env -C ${p} nohup`, `timeout 5 env -C ${p}`, `A=1 env -C ${p}`, `env -C \\\n ${p}`, `env -C $'${p}'`,
      `env -C /tmp -C ${p}`, `env -C ${root} env -C .claude`, `env -C ${root} nice env -C .claude`, 'env -C ../../.claude', `env -C ${p}/x/..`, `cd ${root} && env -C .claude`, `X=1 cd ${root} && env -C .claude`,
      `D=${p}; env -C "$D"`, 'env -C "$D"', 'env -C "$(cat /tmp/d)"', 'env -C `cat /tmp/d`', 'env $O', `env {-C,${p}}`, `env -C ${p} $O`,
      `sudo -D${p}`, `sudo --chdir=${p}`, `sudo --chdir ${p}`, `sudo -u root -D ${p}`, `sudo -nD ${p}`, `sudo --user root -D ${p}`, `sudo -C 3 -D ${p}`, `sudo env -C ${p}`]
    for (const f of forms) expect(denied(`${f} tee ${F} < /tmp/a`), f).toBe(true)
    expect(denied(`env < /tmp/a -C ${p} tee ${F}`), 'a redirection in the middle').toBe(true)
  })

  it('env -S: the text env splits itself', () => {
    for (const f of [`env -S '-C ${prot} tee ${F}'`, `env -S'-C ${prot} tee ${F}'`, `env --split-string='-C ${prot} tee ${F}'`, `env -C ${prot} -S 'tee ${F}'`, `env -iS '-C ${prot} tee ${F}'`, `env -S "-C ${prot}" tee ${F}`,
      `env -S '-C\\_${prot}\\_tee\\_${F}'`, `env -S "-S '-C ${prot} tee ${F}'"`, `env -C ${root} true; env -S '-C ${prot} tee ${F}'`]) expect(denied(`${f} < /tmp/a`), f).toBe(true)
    expect(verdict("env -S '".repeat(20) + 'x')).toMatchObject({ deny: true, reason: 'quote-undecidable' })
  })

  it('a command name in a variable is read in the directory it gets', () => {
    expect(denied(`cd ${prot} && $CMD ${F}`)).toBe(true)
    expect(denied(`env -C ${prot} $CMD ${F}`)).toBe(true)
    expect(verdict(`env -C ${work} $X ls; `.repeat(9))).toMatchObject({ deny: true, reason: 'quote-undecidable' })
    expect(denied(`env -C ${work} $X ls; `.repeat(8))).toBe(false)
  })

  it('in a pipe, a group, a condition, code in quotes, a heredoc and a find', () => {
    const e = `env -C ${prot}`
    for (const c of [`cat /tmp/a | ${e} tee ${F}`, `echo ${F} | ${e} xargs rm -f`, `echo ok; echo ${F} | ${e} xargs rm -f`, `echo ${F} | env -C "$D" xargs rm -f`, `echo x | xargs ${e} rm -f ${F}`, `(${e} tee ${F})`, `{ ${e} tee ${F}; }`,
      `if true; then ${e} tee ${F}; fi`, `for i in 1; do ${e} tee ${F}; done`, `case a in a) ${e} tee ${F};; esac`, `sleep 1 & ${e} tee ${F}`, `y=$(${e} tee ${F})`, `sh -c '${e} tee ${F}'`, `eval "${e} tee ${F}"`,
      `bash <<'E'\n${e} tee ${F}\nE`, `cat <<E\nit's\nE\n${e} tee ${F}`, `cat <<E\nit's\nE\n${e} sh -c 'echo x > ${F}'`, `# it's\n${e} sh -c 'echo x > ${F}' && echo 'y'`, `echo "it's" && ${e} tee ${F}`, `find /tmp -name a -exec ${e} cp {} ${F} \\;`, `env -C ${root} sh -c 'X=1 cd .claude && echo x > ${F}'`]) expect(denied(c), c).toBe(true)
    expect(verdict(`env -C ${root} git reset --hard`)).toMatchObject({ deny: true, reason: 'git' })
    expect(denied(`env -C ${root} git status`)).toBe(false)
  })

  it('reading, a free folder and quoted prose stay free', () => {
    const e = `env -C ${prot} tee ${F}`
    for (const c of [`env -C ${prot} cat ${F}`, `env -C ${prot} ls -la`, `env -C ${work} tee ${F} < /tmp/a`, `env -C ${work} rm -rf build`, `env -C ${work} sh -c 'echo x > out.txt'`, `env -C ${work} git commit -m x`, `sudo -D ${work} tee a < b`,
      'env -C "$D" npm test', 'env A=1 node x.mjs', 'env $OPTS node x.mjs', `echo a b | env -C ${work} xargs rm -f`, `git -C ${work} commit -m "fix: ${e} passed"`, `git -C ${work} commit -m "it's ${e} that passed"`,
      `cat > ${work}/n.md <<'E'\nIt's ${e}; sudo -D ${prot} rm ${F}\nE`, `grep -n "${e}" ${work}/n.md`, `echo "${e}" > ${work}/n.txt`]) expect(denied(c), c).toBe(false)
  })

  it('the directory is the wrapper command\'s alone: the next command is back in the caller\'s', () => {
    for (const w of [`env -C ${prot}`, `sudo -D ${prot}`]) for (const c of [`${w} true && tar xf /tmp/a.tar`, `${w} ls; tee ${F} < /tmp/a`, `${w} ls | head -3`, `(${w} ls) && touch ${F}`]) expect(denied(c, work), c).toBe(false)
    for (const c of [`env -C ${work} ls; tee ${F} < /tmp/a`, `env -C ${work} ls | tee ${F}`]) expect(denied(c, prot), c).toBe(true)
  })

  it('the text that is judged next to the command', () => {
    expect(wrapperDirReading('env -C /a tee x')).toBe('(cd /a && tee x)')
    expect(wrapperDirReading('nice env -C /a env -C b tee x')).toBe('nice ; (cd /a && cd b && tee x)')
    expect(wrapperDirReading('env -C /a -C /b tee x')).toBe('(cd /b && tee x)')
    expect(wrapperDirReading('env -C /a nice env -C b tee x < y; ls')).toBe('(cd /a && nice ; (cd b && tee x < y)); ls')
    expect(wrapperDirReading("env -C /a sh -c 'env -C b tee x' | cat")).toBe("(cd /a && sh -c '; (cd b && tee x)') | cat")
    expect(wrapperDirReading("sh -c 'env -C b tee x' | cat", false)).toBe("sh -c '; (cd b && tee x') | cat") // without the bounds of the quotes
    expect(wrapperDirReading('ls | env -C /a tee x')).toBe('ls | : ; (cd /a && tee x)')
    expect(wrapperDirReading('env -C /a $X y; ls')).toBe('; (cd /a && $X y) ; (cd "$UNKNOWN" && y); ls')
    for (const same of ['ls', 'env A=1 ls', 'env -u C ls', 'env', 'env -C /a', 'printenv -C /a x', 'sudo -C 3 ls', 'env ls -C /a']) expect(wrapperDirReading(same), same).toBe(same)
  })

  it('a long command is read in linear time', () => {
    for (const long of ['env -u X '.repeat(4000) + 'x', 'env A=1 '.repeat(4000) + 'x', 'env ('.repeat(4000), "env '".repeat(4000), 'env -C /a '.repeat(4000) + 'x', 'env -C $X '.repeat(4000) + 'x', 'env -C /a nice '.repeat(9000) + 'x', 'env -C /a x; '.repeat(3000)]) {
      const at = performance.now()
      wrapperDirReading(long)
      expect(performance.now() - at, long.slice(0, 12)).toBeLessThan(1000)
    }
  })
})
