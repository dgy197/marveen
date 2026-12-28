// Card 02b86d67: `nohup git -C <install> reset --hard` passed while the same command without `nohup` was denied. Each wrapper
// is pinned with a git write and with a directory changer after a cd; the reads through a wrapper stay free. Text only.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/hooks/db-write-gate.mjs'
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

let base: string
let root: string
let work: string
let agent: string
let store: string
beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'wrapped-run-')))
  root = join(base, 'Install')
  work = join(base, 'work')
  agent = join(root, 'agents', 'samu')
  store = join(root, 'store')
  for (const d of [agent, join(root, 'scripts', 'hooks'), store, join(root, '.claude'), join(root, '.git'), work]) mkdirSync(d, { recursive: true })
  writeFileSync(join(root, '.claude', 'settings.json'), '{}')
})
afterAll(() => { rmSync(base, { recursive: true, force: true }) })

const verdict = (command: string, subAgent: boolean) =>
  gateDecision('Bash', { command }, { root, cwd: subAgent ? agent : root, subAgent, projectDir: subAgent ? agent : root, configDir: null })
const both = (command: string, deny: boolean) => {
  for (const sub of [false, true]) expect(verdict(command, sub).deny, `${sub ? 'sub' : 'main'}: ${command}`).toBe(deny)
}

const WRAPPERS = ['nohup', 'nice', 'nice -n 5', 'nice -5', 'timeout 5', 'timeout -k 2 5', 'timeout --signal=KILL 5', 'gtimeout 5', 'command', 'command -p',
  'time', 'time -p', 'caffeinate', 'caffeinate -t 5', 'nohup nice timeout 5', 'exec', 'exec -a x', 'builtin command', 'stdbuf -oL', 'setsid', 'ionice -c 3',
  'sudo', 'sudo -u root', 'doas', 'env', 'env -u X', 'env -i', 'env -', 'env nohup', 'A=1 nohup', '/usr/bin/nohup', '\\nohup', "'nohup'", 'NOHUP', 'nohup --',
  'noglob', 'nocorrect', '-', 'arch -arm64', 'arch -arch x86_64', 'taskpolicy -c utility', 'unbuffer', 'fakeroot', 'gnice', 'gnohup', 'gstdbuf -oL', 'genv', 'gtime',
  'nohup --bogus x', 'sudo -Z x', 'nohup '.repeat(40).trim()]

describe('card 02b86d67: a wrapper in front of a command hides it no more', () => {
  it('a git write on the install is denied behind every wrapper', () => {
    for (const w of WRAPPERS) both(`${w} git -C ${root} reset --hard`, true)
  })

  it('a directory changer after a cd is denied behind every wrapper', () => {
    for (const w of WRAPPERS) for (const c of ['rm -rf .', 'tar -xf /tmp/a.tar']) both(`cd ${store} && ${w} ${c}`, true)
  })

  it('other git writes, changers, reserved words, substitutions and an unreadable command', () => {
    for (const c of [`nohup git -C ${root} checkout develop`, `nohup git -C ${root} clean -fdx`, `nohup git -C ${root} config core.hooksPath /tmp/h`,
      `if nohup git -C ${root} reset --hard; then :; fi`, `echo "$(timeout 5 git -C ${root} reset --hard)"`,
      `cd ${root} && echo "$(date $y)"; time -p git -C ${root} reset --hard`, `cd ${root} && echo "$(date $y)"; \\nohup git -C ${root} reset --hard`,
      `cd ${store} && nohup find . -delete`, `cd ${store} && nohup unzip /tmp/a.zip`, `cd ${store} && nice rm -rf *`, `cd ${root} && nohup rm -rf store`,
      `cd ${root} && timeout 5 cp /tmp/a .claude/settings.json`, `cd ${root} && nohup mv store /tmp/x`,
      `env -C ${root} nohup git reset --hard`, `timeout 5 env -C ${store} rm -rf .`]) both(c, true)
  })

  it('reads through a wrapper, a lookup, a free folder and quoted prose stay free', () => {
    for (const c of [`nohup git -C ${root} status`, `timeout 5 git -C ${root} log --oneline -3`, `command git -C ${root} diff`, `nohup git -C ${work} reset --hard`,
      `cd ${work} && nohup rm -rf .`, `cd ${work} && timeout 5 git clean -fdx`, 'command -v git', 'command -v git reset', 'command -V rm',
      `cd ${store} && nohup ls .`, `cd ${store} && timeout 5 find . -name x`, `cd ${store} && nohup cp a.json ${work}/`, `env -C ${work} git commit -am wip`,
      `env -C ${work} tar xf /tmp/a.tar`, `nohup env -C ${work} git commit -am wip`, `sudo -D ${work} git reset --hard`, 'nohup --bogus x ls',
      `git -C ${work} commit -m "$(cat <<'EOF'\nfix: a\n\n- git reset --hard is refused\n- nohup git clean -fdx is refused\nEOF\n)"`,
      `echo "nohup git -C ${root} reset --hard"`, `grep -rn "nohup git -C ${root} reset" ${work}`]) both(c, false)
  })
})
