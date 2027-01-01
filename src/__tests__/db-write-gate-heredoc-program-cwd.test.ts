// Card af04a38e: two false denials of the write gate, both met by a read-and-build script of a sub-agent.
// HEREDOCPROG1225: `x=$(python3 - <<'H' ... H)` was read as an interpreter that runs the names of a pipe.
// LOSTCWDLITERAL1225: after `D=/abs/dir; cd "$D"` a relative word was compared with every protected path's tail.
// Both only allow, so each allowed form is pinned next to its older twin (the command without the substitution, the cd
// with the literal path) and next to the forms that must stay denied. Text only; a temp install root.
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
beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'heredoc-prog-')))
  root = join(base, 'Install')
  work = join(base, 'work')
  agent = join(root, 'agents', 'samu')
  for (const d of [agent, join(root, 'scripts', 'hooks'), join(root, 'store'), join(root, '.claude'), join(root, '.git'), join(work, 'commands'), join(work, 'v7')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(root, '.claude', 'settings.json'), '{}')
})
afterAll(() => { rmSync(base, { recursive: true, force: true }) })

const denied = (command: string, cwd = agent) => gateDecision('Bash', { command }, { root, cwd, subAgent: true, projectDir: agent, configDir: null }).deny
const py = (body: string, head = 'python3 -') => `${head} <<'PY'\n${body}\nPY`

describe('HEREDOCPROG1225: a quoted heredoc is the program of the interpreter in a substitution', () => {
  it('passes, as the same command outside a substitution does', () => {
    const heads = ['python3 -', 'python3', '/usr/bin/python3 -I -B -', 'python3 - "$S" a', 'python3 - "${S}" \'b c\'', 'node -', 'python3.13 -']
    for (const h of heads) {
      expect(denied(py('pass', h)), h).toBe(false)
      expect(denied(`x=$(${py('pass', h)}\n)`), h).toBe(false)
      expect(denied(`x="$(${py('pass', h)}\n)"; echo "$x" | wc -c`), h).toBe(false)
    }
    expect(denied(`x=$(python3 - <<'PY' 2>/dev/null\npass\nPY\n)`)).toBe(false)
    expect(denied(`x=$(python3 - <<-'PY' 2>&1\npass\n\tPY\n)`)).toBe(false)
  })

  it('a protected path in the program is still denied', () => {
    for (const p of [`${root}/.claude/settings.json`, '../../.claude/settings.json', `${root}/.env`, '../../scripts/hooks/a.mjs']) {
      expect(denied(`x=$(${py(`open('${p}','w').write('x')`)}\n)`), p).toBe(true)
    }
  })

  it('a program or names that do not come from the quoted heredoc stay a consumer', () => {
    const cases: [string, string][] = [
      ['piped names, no heredoc', `x=$(ls | python3 -)`],
      ['piped names as shell code', `x=$(ls | bash)`],
      ['the marker is a quoted argument', `x=$(ls | python3 - "<<'PY'")`],
      ['the marker is a quoted argument, the heredoc on descriptor 3', `x=$(ls | python3 - "<<'PY'" 3<<'X'\npass\nX\n)`],
      ['the marker is a single-quoted argument', `x=$(ls | python3 - '<<PY')`],
      ['the same for perl', `x=$(ls | perl - "<<'PY'")`],
      ['the same inside a quoted substitution', `echo "$(ls | python3 - '<<PY')"`],
      ['the heredoc on descriptor 3', `x=$(ls | python3 - 3<<'PY'\npass\nPY\n)`],
      ['a later input redirect wins', `x=$(python3 - <<'PY' < names.txt\npass\nPY\n)`],
      ['a second heredoc', `x=$(python3 - <<'PY' <<'Q'\npass\nPY\npass\nQ\n)`],
      ['an unquoted heredoc: the shell builds the text', `x=$(python3 - <<PY\n$(ls)\nPY\n)`],
      ['a substitution among the words', `x=$(python3 - "$(ls)" <<'PY'\npass\nPY\n)`],
      ['a shell reads the heredoc', `x=$(bash <<'PY'\npass\nPY\n)`],
      ['xargs reads the heredoc', `x=$(xargs rm <<'PY'\npass\nPY\n)`],
      ['another consumer next to it', `x=$(ls | xargs rm; python3 - <<'PY'\npass\nPY\n)`],
      ['another consumer after it', `x=$(python3 - <<'PY' | xargs rm\npass\nPY\n)`],
    ]
    for (const [name, c] of cases) expect(denied(c), name).toBe(true)
  })
})

describe('LOSTCWDLITERAL1225: a relative word after `D=<dir>; cd "$D"` is read from that directory', () => {
  const build = "import pathlib\np=pathlib.Path('commands/measure.sh');p.write_text('x')\nfor q in pathlib.Path('.').glob('*.py'): print(q)"
  it('passes where the same cd with the literal path does', () => {
    const heads = (): [string, string][] => [
      [`D=${work}; cd "$D" && `, `cd ${work} && `],
      [`D=${work}; cd "$D" || exit 1; `, `cd ${work} || exit 1; `],
      [`D=${work}\ncd "$D"\n`, `cd ${work}\n`],
      [`D='${work}' && cd -- "\${D}/v7" && `, `cd ${work}/v7 && `],
      [`set -euo pipefail; A=1; D="${work}"; cd "$D/v7/.." && `, `set -euo pipefail; cd ${work}/v7/.. && `],
    ]
    for (const [head, twin] of heads()) {
      for (const tail of [py(build), 'echo x > commands/m.sh', 'rm -rf commands']) {
        expect(denied(twin + tail), twin + tail).toBe(false)
        expect(denied(head + tail), head + tail).toBe(false)
      }
    }
  })

  it('the literal is the install or a place in it: denied', () => {
    for (const [d, w] of [[`${root}/.claude`, 'settings.json'], [root, '.env'], [root, 'scripts/hooks/a.mjs'], [`${root}/scripts`, 'hooks/a.mjs'], [`${root}/scripts/hooks`, 'a.mjs'], [work, '../Install/.env']]) {
      expect(denied(`D=${d}; cd "$D" && echo x > ${w}`), `${d} ${w}`).toBe(true)
      expect(denied(`D=${d}; cd "$D" && ${py(`open('${w}','w')`)}`), `${d} ${w} (python)`).toBe(true)
    }
  })

  it('the old directory still counts when the cd may fail, and a directory that is not there proves nothing', () => {
    expect(denied(`D=${work}; cd "$D"; echo x > settings.json`, `${root}/.claude`)).toBe(true)
    expect(denied(`D=${work}/none; cd "$D" && true; echo x > settings.json`, `${root}/.claude`)).toBe(true)
  })

  it('whatever could give the name another value, or leave the shell elsewhere, keeps the unknown directory', () => {
    const tail = 'echo x > commands/m.sh'
    const cases: [string, string][] = [
      ['no assignment', `cd "$D" && ${tail}`],
      ['assigned from an expansion', `D=$HOME; cd "$D" && ${tail}`],
      ['assigned from a substitution', `D=$(pwd); cd "$D" && ${tail}`],
      ['read again', `D=${work}; read D < /tmp/p; cd "$D" && ${tail}`],
      ['sourced file between', `D=${work}; . /tmp/f; cd "$D" && ${tail}`],
      ['printf -v between', `D=${work}; printf -v D %s ${root}; cd "$D" && ${tail}`],
      ['a trap before', `trap 'D=${root}' DEBUG; D=${work}; cd "$D" && ${tail}`],
      ['appended', `D=${work}; D+=/x; cd "$D" && ${tail}`],
      ['conditional assignment', `false && D=${work}; cd "$D" && ${tail}`],
      ['relative value', `D=work; cd "$D" && ${tail}`],
      ['relative value that exists under the hook process (src)', `D=src; cd "$D" && ${tail}`],
      ['a script written there, run after an unknown cd', `D=${work}; cd "$D" && echo 'echo x > settings.json' > s.sh; cd "$E" && sh s.sh`],
      ['shell-managed name', `OLDPWD=${work}; cd "$OLDPWD" && ${tail}`],
      ['the last-argument name', `_=${work}; cd "$_" && ${tail}`],
      ['a special name before', `IFS=/; D=${work}; cd "$D" && ${tail}`],
      ['single-quoted use', `D=${work}; cd '$D' && ${tail}`],
      ['unquoted use', `D=${work}; cd $D && ${tail}`],
      ['a continuation that makes another name', `D=${work}; cd "$D\\\nX" && ${tail}`],
      ['the cd in a pipe', `D=${work}; cd "$D" | cat; ${tail}`],
      ['the cd in the background', `D=${work}; cd "$D" & ${tail}`],
      ['a second unknown cd', `D=${work}; cd "$D" && cd "$E" && ${tail}`],
      ['popd after it', `D=${work}; cd "$D" && popd; ${tail}`],
    ]
    for (const [name, c] of cases) expect(denied(c), name).toBe(true)
  })

  it('the git and the extract rules keep their unknown directory (Brainy 16010)', () => {
    for (const tail of ['git fetch https://example.invalid/r', 'git reset --hard', 'tar -xf /tmp/a.tar', 'tar -xf /tmp/a.tar -C out', 'ls | xargs rm']) {
      expect(denied(`D=${work}; cd "$D" && ${tail}`), tail).toBe(true)
    }
  })
})

describe('review of af04a38e: F1 blanks, F2 time', () => {
  // String.fromCharCode, so that no editor or tool can turn the character into a blank
  const ODD: [string, string][] = ([['CR', 0x0d], ['VT', 0x0b], ['FF', 0x0c], ['NBSP', 0xa0], ['LS', 0x2028], ['BOM', 0xfeff], ['EM SPACE', 0x2003]] as [string, number][])
    .map(([n, c]) => [n, String.fromCharCode(c)])

  it('F1: a character that is no blank to the shell hides the assignment, so the old directory counts', () => {
    const prot = join(root, '.claude')
    for (const [name, c] of ODD) {
      const cases: [string, string][] = [
        [`${c}D=${work}; cd "$D" && echo x > settings.json`, prot],
        [`${c}D=${work}; cd "$D" && echo x > scripts/hooks/db-write-gate.mjs`, root],
        [`D=${prot};${c}D=${work}; cd "$D" && echo x > settings.json`, work],
        [`D=${prot}\n${c}D=${work}\ncd "$D" && echo x > settings.json`, work],
        [`set -e;${c}D=${work}; cd "$D" && echo x > settings.json`, prot],
        [`E=/a;${c}D=${work}; cd "$D" && echo x > settings.json`, prot],
        [`D=${work};${c}cd "$D" && echo x > settings.json`, prot],
      ]
      for (const [text, cwd] of cases) expect(denied(text, cwd), `${name}: ${JSON.stringify(text)}`).toBe(true)
    }
  })

  it('F1: space, tab and newline still separate', () => {
    for (const b of [' ', '\t', '\n', ' \n\t ']) expect(denied(`${b}D=${work};${b}cd "$D" && echo x > commands/x.sh`), JSON.stringify(b)).toBe(false)
  })

  it('F2: the heredoc program is read in linear time', () => {
    const heads = ['"' + '$aaaaaaaaa'.repeat(10) + '"', '"$' + 'a'.repeat(100_000) + '"', '"' + '$a'.repeat(50_000) + '"', '"' + '${a}'.repeat(25_000) + '"']
    for (const h of heads) {
      const start = performance.now()
      denied(`x=$(python3 ${h} <<'H' 3>x\npass\nH\n)`)
      expect(performance.now() - start, h.slice(0, 24)).toBeLessThan(3000)
    }
  })
})
