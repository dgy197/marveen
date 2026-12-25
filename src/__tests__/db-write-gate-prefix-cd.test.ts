// Card be5917b9, PREFIXCD1225: `X=1 cd <protected folder> && echo x > settings.json` passed, because the gate looked for the
// cd as the first word of its segment. What may stand in front of a cd is taken off and the result judged as a second text.
// Each form is pinned next to its plain twin (the same command, nothing in front of the cd). Text only; a temp install root.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, prefixedCdReadings, withoutCdPrefix } from '../../scripts/hooks/db-write-gate.mjs'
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

  it('317dbdc8 F1: a word start inside a string does not hide the real prefixed cd', () => {
    const before = ['echo "X=" && ', "echo 'X=' ; ", 'printf "PATH=" | cat; ', 'grep -n "A=" f; ', 'echo ">" && ', '# it\'s\necho "X=" && ', '(echo "X="); ', 'echo "X=" ; cat <<E\nit\'s\nE\n', "echo 'X=' ; cat <<-'E'\nit's\n\tE\n"]
    const after = ['', " ; echo '' z", ' && echo "" X=1 cd /tmp']
    for (const b of before) {
      for (const p of ['Y=1 ', 'X="a;b" ', 'X=$(a | b) ', '"command" ', '']) {
        for (const a of after) expect(denied(`${b}${p}cd ${prot} && ${WRITE}${a}`), b + p + a).toBe(true)
        expect(denied(`(${b}${p}cd ${prot} && ${WRITE} && echo "" cd z)`), b + p).toBe(true)
        expect(denied(`y=$(${b}${p}cd ${prot} && ${WRITE} && echo "" cd z)`), b + p).toBe(true)
        expect(denied(`${b}${p}cd ${work} && ${WRITE} && echo "" z`), 'free ' + b + p).toBe(false)
      }
    }
  })

  it('0a528931 N1-N3: an apostrophe that opens no quote does not hide it either', () => {
    const before = [
      ...['E', "'E'", '"E"', '\\E', "E'F'"].map((w) => `cat <<${w}\nit's\n${w.replace(/['"\\]/g, '')}\n`), "cat <<-'E'\nit's\n\tE\n", "cat <<'A' <<'B'\nit's\nA\nB\n", "cat <<'A' <<'B'\nA\nit's\nB\n",
      "y=$(case a in a) :;; esac)\ncat <<E\nit's\nE\n", "x=`#'`\n", "x=`ls #'`\n", 'cat <<< x; # it\'s\n',
    ]
    for (const b of before) {
      for (const p of ['Y=1 ', 'X="a;b" ']) {
        for (const a of [' && echo "" cd /tmp\n#\'', ' ; echo "" z\n#\'']) {
          expect(denied(`${b}echo "X=" && ${p}cd ${prot} && ${WRITE}${a}`), b + p + a).toBe(true)
          expect(denied(`${b}echo "X=" && ${p}cd ${work} && ${WRITE}${a}`), 'free ' + b + p + a).toBe(false)
        }
      }
    }
  })

  it('0a528931: a cd that only the last round of a reading uncovers', () => {
    const text = (dir: string) => `cat <<'E'\nit's\nE\necho "X=" ; Q=2 cd /tmp && X=1 ''X='say "hi"' X="a;b" cd ${dir} && ${WRITE} && echo "" X=1 cd /tmp`
    expect(denied(text(prot))).toBe(true)
    expect(denied(text(work))).toBe(false)
  })

  // Which line ends each of these was measured in bash 3.2 and zsh 5.9: never the E the old reader took.
  it('a2814efe: a heredoc whose end is not certain does not hide a prefixed cd', () => {
    const slashes = '\\'.repeat(65)
    const hidden = (dir: string) => `echo "X=" && X='a;b' cd ${dir} && ${WRITE} && echo "" cd /tmp\n`
    const words: [string, string][] = [
      ['E`x`', 'E`x`'], ['$(x)', '$(x)'], ['E$(x y)', 'E$(x y)'], ['E${x y}', 'E${x y}'], ["$'E\\x46'", 'EF'], ['$"E"', '$E'], ["E'a\\'", 'Ea\\'], ['E"a\\nb"', 'Ea\\nb'],
      ['E\u00a0x', 'E\u00a0x'], ['E\r', 'E\r'], ['E\vx', 'E\vx'], ['E<(x)', 'E<(x)'], ['"E`x`"', 'E`x`'],
    ]
    const before = [
      ...words.map(([w, end]) => `cat <<${w}\nE\nit's\n${end}\n`), `cat <<E\nfoo\\\nE\nit's\nE\n`, `cat <<E\nfoo${slashes}\nE\nit's\nE\n`, `cat <<-E\n\tfoo\\\n\tE\nit's\nE\n`,
      // the line a careless reader of the word takes for the end stands in the body
      "cat <<${x y}\n${x\nit's\n${x y}\n", "cat <<E'a\\'\nEa'\nit's\nEa\\\n", 'cat <<E"a\\nb"\nEanb\nit\'s\nEa\\nb\n',
      "y=$(cat <<E\nit's\nE)\n", "cat <<'A' <<E`x`\nA\nE\nit's\nE`x`\n",
    ]
    for (const b of before) {
      expect(denied(`${b}${hidden(prot)}#'`), b).toBe(true)
      // (a word in $'...' or $"..." is denied by an older rule, whatever follows)
      if (!/<<\$['"]/.test(b)) expect(denied(`${b}cd ${work} && ${WRITE}`), 'no prefix ' + b).toBe(false)
    }
    // the joined line is the end, the EF behind the cd is not
    expect(denied(`cat <<EF\nit's\nE\\\nF\n${hidden(prot)}EF\n#'`)).toBe(true)
    expect(prefixedCdReadings('cat <<EF\nE\\\nF\nX=1 cd /a\nEF\n')).toBe('undecidable')
  })

  it('a2814efe: an ordinary heredoc and a prefixed cd stay free', () => {
    for (const b of ["cat <<'EOF' > f\nit's\nEOF\n", "y=$(cat <<'E'\nit's\nE\n)\n", "cat <<E >f\ncurl -s \\\n  -o x \\\n  y\nit's\nE\n", "cat <<-E | sort\n\tit's\n\tE\n", 'python3 - <<"PY"\nx = 1 << (3)\nPY\n']) {
      for (const p of ['X=1 ', "X='a;b' ", 'command ', '! ']) expect(denied(`${b}${p}cd ${work} && ${WRITE}`), b + p).toBe(false)
    }
    expect(prefixedCdReadings('cat <<E`x`\nE`x`\nls')).toEqual(new Set())
    expect(prefixedCdReadings('cat <<E`x`\nE`x`\nX=1 cd /a')).toBe('undecidable')
    expect(prefixedCdReadings('cat <<E\nX=1 cd /a')).toBe('undecidable')
    expect(prefixedCdReadings('cat <<E\na\\\\\nE\nX=1 cd /a')).toEqual(new Set(['cat <<E\na\\\\\nE\ncd /a']))
    expect(prefixedCdReadings('cat <<E\r\na\nE\r\nX=1 cd /a')).toEqual(new Set(['cat <<E\r\na\nE\r\ncd /a']))
  })

  it("82cafbd1: an apostrophe in \"${...}\" or $[...] is a letter to zsh and hides no prefixed cd", () => {
    const tails: ((b: string) => string)[] = [(b) => b, (b) => `{ ${b} ; echo '' z; }`, (b) => `{ ${b} ; echo '"' z; }`, (b) => `${b} ; echo ']' z`]
    const values = [
      ...[':-', '-', ':=', '+', '#', '##', '%', '/', '//', '/a/'].map((op) => `"\${Z${op}'}"`), `"\${Z:-$'}"`, `"\${Z:-\${Q:-'}}"`, `"\${(j:':)Z}"`, `"\${Z[(r)']}"`, "$[##']", `"$[##']"`,
      `"\${Z:-"'}"}"`, `"\${Z:-[}\${Q:-'}"`, "$[a[##']]", "${Z:-$((##'))}", "$((##'))",
    ]
    for (const v of values) {
      for (const [i, tail] of tails.entries()) {
        for (const p of ['Y=', 'X=1 Y=', 'command Y=1 Q=']) {
          expect(denied(tail(`${p}${v} cd ${prot} && ${WRITE}`)), `${p}${v} ${i}`).toBe(true)
          expect(denied(tail(`${p}${v} cd ${work} && ${WRITE}`)), `free ${p}${v} ${i}`).toBe(false)
        }
      }
    }
    // the same apostrophe in front of the command, and a quote that both shells read alike
    expect(denied(`{ : "\${Z:-'}" ; echo "X=" && Y=1 cd ${prot} && ${WRITE} ; echo "" cd z ; echo '' z; }`)).toBe(true)
    expect(denied(`{ Y="\${Z:-'}'}" cd ${prot} && ${WRITE} ; echo '' z; }`)).toBe(true)
    // a quote to bash: this one moves bash, not zsh
    for (const [i, tail] of tails.entries()) expect(denied(tail(`Y="\${Z:-'"'}" cd ${prot} && ${WRITE}`)), String(i)).toBe(true)
    expect(denied(`X="\${Y:-it}" cd ${work} && echo 'a' > settings.json`)).toBe(false)
  })

  it('82cafbd1: the reading of zsh stands next to the one of bash, and only where they can differ', () => {
    const z = (text: string) => withoutCdPrefix(text, false, false, {}, true)
    const rows: [string, string][] = [
      [`Y="\${Z:-'}" cd /a; echo '' z; }`, "cd /a; echo '' z; }"], ["Y=$[##'] cd /a; echo ']' z", "cd /a; echo ']' z"], ["Y=$[a[##'] + 1] cd /a; echo ']]' z", "cd /a; echo ']]' z"],
      ['Y="${Z:-"}"}" cd /a; echo "b" c', 'cd /a; echo "b" c'],
      ["Y=$(( (1) + ##' )) cd /a; echo '))' z", "cd /a; echo '))' z"], ["Y=$((echo a) ; echo '))') cd /a", 'cd /a'],
      // outside double quotes, and in a $(...) inside them, the apostrophe is a quote to zsh too
      ["Y=${Z:-'} '} cd /a", 'cd /a'], [`Y="\${Z:-$(echo '}" ')}" cd /a`, 'cd /a'], [`Y="\${Z:-"} '"}" cd /a`, 'cd /a'],
    ]
    for (const [text, out] of rows) expect(z(text), text).toBe(out)
    expect([...prefixedCdReadings(`Y="\${Z:-'} '}" cd /a`)]).toEqual(['cd /a'])
    expect([...prefixedCdReadings(`{ Y="\${Z:-'}" cd /a; echo '' z; }`)]).toEqual(["{ cd /a; echo '' z; }"])
    expect(prefixedCdReadings("Y=$((##')) cd /a; echo '))' z")).toContain("cd /a; echo '))' z")
    // each reading of each shell is judged: every one of the six is the only one with its text in one of these rows
    for (const text of [
      `echo "X=" && Y="\${Z:-'}" cd /a && echo "" cd z; echo '}' "Q=1 cd /b" 'W=1 cd /c'`, `Y="\${Z:-';}" cd /a; echo '}' "Q=1 cd /b" 'W=1 cd /c'`,
    ]) {
      const all = prefixedCdReadings(text)
      for (const [outer, narrow] of [[false, false], [true, false], [false, true]]) {
        for (const zsh of [false, true]) {
          const out = withoutCdPrefix(text, outer, narrow, {}, zsh)
          if (out !== text) expect(all, `${text} ${outer} ${narrow} ${zsh}`).toContain(out)
        }
      }
    }
    expect(withoutCdPrefix(`{ Y="\${Z:-'}" cd /a; echo '' z; }`)).toBe(`{ Y="\${Z:-'}" cd /a; echo '' z; }`)
  })

  it('0a528931 L1: many rounds end in a deny, in linear time', () => {
    for (const n of [300, 5000]) {
      const start = performance.now()
      expect(denied(`${"X=1 ''".repeat(n)}cd ${work}`), String(n)).toBe(true)
      expect(performance.now() - start, String(n)).toBeLessThan(3000)
    }
    expect(prefixedCdReadings(`${"X=1 ''".repeat(300)}cd /a`)).toBe('undecidable')
    expect(prefixedCdReadings('ls -la; cd /a').size).toBe(0)
    expect([...prefixedCdReadings('X=1 Y=2 command cd /a')]).toEqual(['cd /a'])
  })

  it('317dbdc8 F2: a keyword in quotes, first or behind something else', () => {
    for (const k of ['"command"', "'command'", '"c"ommand', "'builtin'", '"time"', 'env "command"', '"command" "builtin"', "X=2 'command' Y=3"]) {
      for (const p of ['', 'X=1 ', 'X=1 >/dev/null ', '! ']) {
        expect(denied(`${p}${k} cd ${prot} && ${WRITE}`), p + k).toBe(true)
        expect(denied(`${p}${k} cd ${work} && ${WRITE}`), p + k).toBe(false)
      }
    }
  })

  it('317dbdc8 F3-F5: $[ ], the zsh redirections, the long options of env', () => {
    for (const p of ['X=$[ 1 ] ', 'X="$[ 1 ]" ', '>&|/dev/null ', '&>|/dev/null ', '>>&!/dev/null ', '&>>!/dev/null ', '>>|/dev/null ', 'env --unset=X ', 'env -P /bin ', 'env -C /tmp X=1 ']) {
      expect(denied(`${p}cd ${prot} && ${WRITE}`), p).toBe(true)
      expect(denied(`${p}cd ${work} && ${WRITE}`), p).toBe(false)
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
  it('the outer reading steps over quotes and comments, and enters a group and a substitution', () => {
    const rows: [string, string][] = [
      ['echo "X=" && Y=1 cd /a && echo "" cd z', 'echo "X=" && cd /a && echo "" cd z'], ["# it's\nY=1 cd /a; echo 'X=1 cd /b'", "# it's\ncd /a; echo 'X=1 cd /b'"],
      ['(echo "X="; Y=1 cd /a)', '(echo "X="; cd /a)'], ['y=$(echo "X="; Y=1 cd /a)', 'y=$(echo "X="; cd /a)'], ['y=`Y=1 cd /a`', 'y=`cd /a`'],
      ['"command" cd /a', 'cd /a'], ["bash -c 'Y=1 cd /a'", "bash -c 'Y=1 cd /a'"], ["cat <<E\nit's\nE\nY=1 cd /a", "cat <<E\nit's\nE\ncd /a"], ['echo a#b "; " ; Y=1 cd /a', 'echo a#b "; " ; cd /a'],
    ]
    for (const [text, out] of rows) expect(withoutCdPrefix(text, true), text).toBe(out)
  })

  it('the outer reading knows every heredoc body, the comment behind a backtick, and no heredoc in arithmetic', () => {
    const tail = "it's\nE\nY=1 cd /a; echo 'X=1 cd /b'"
    const done = "it's\nE\ncd /a; echo 'X=1 cd /b'"
    const rows: [string, string][] = [
      ...["<<E", "<<'E'", '<<"E"', '<<\\E', "<< 'E'", "<<'E' >f"].map((h): [string, string] => [`cat ${h}\n${tail}`, `cat ${h}\n${done}`]),
      ["cat <<-'E'\nit's\n\t\tE\nY=1 cd /a", "cat <<-'E'\nit's\n\t\tE\ncd /a"], ["cat <<'E'\nit's\n\tE\nY=1 cd /a\nE\nY=1 cd /b", "cat <<'E'\nit's\n\tE\nY=1 cd /a\nE\ncd /b"],
      ["cat <<'E'\nit's\nE x\nE\nY=1 cd /a", "cat <<'E'\nit's\nE x\nE\ncd /a"], ["<<'E' cd /a\nit's\nE\nY=1 cd /b", "cd /a\nit's\nE\ncd /b"],
      ["x=`#'`; Y=1 cd /a", "x=`#'`; cd /a"], ["x=`a`#'b'; Y=1 cd /a", "x=`a`#'b'; cd /a"], ['x=$((1<<E))\nY=1 cd /a\nE\n', 'x=$((1<<E))\ncd /a\nE\n'],
      ['((x=1<<E))\nY=1 cd /a\nE\n', '((x=1<<E))\ncd /a\nE\n'], ['((echo "X="); Y=1 cd /a)', '((echo "X="); cd /a)'], ['y=$((echo "X="); Y=1 cd /a)', 'y=$((echo "X="); cd /a)'],
      // the quote closes behind the cd: read as open from the apostrophe on, it would hide the cd and show the one in the string
      ["cat <<-'E'\nit's\n\tE\nY=1 cd /a; echo 'X=1 cd /b'", "cat <<-'E'\nit's\n\tE\ncd /a; echo 'X=1 cd /b'"],
      ["cat <<'A' <<'B'\na\nA\nit's\nB\nY=1 cd /a; echo 'X=1 cd /b'", "cat <<'A' <<'B'\na\nA\nit's\nB\ncd /a; echo 'X=1 cd /b'"],
      ["x=`#'`; Y=1 cd /a; echo 'X=1 cd /b'", "x=`#'`; cd /a; echo 'X=1 cd /b'"],
      ["<<'E' cd /a\nit's\nE\nY=1 cd /b; echo 'X=1 cd /c'", "cd /a\nit's\nE\ncd /b; echo 'X=1 cd /c'"],
      ['cat <<<<E\nY=1 cd /a\nE\n', 'cat <<<<E\ncd /a\nE\n'],
    ]
    for (const [text, out] of rows) expect(withoutCdPrefix(text, true), text).toBe(out)
  })

  it('each of the three readings is judged, its first and its last text', () => {
    expect([...prefixedCdReadings(`echo "X=" && Y=1 cd /a && echo "" cd z; echo 'Q=1 cd /b'`)]).toEqual([
      "echo cd z; echo 'cd /b'", `echo "X=" && cd /a && echo "" cd z; echo 'Q=1 cd /b'`, `echo "X=" && cd /a && echo "" cd z; echo 'cd /b'`,
    ])
    expect([...prefixedCdReadings("X=1 ''X=1 ''X=1 cd /a")]).toEqual(["X=1 ''X=1 ''cd /a", "''''cd /a"])
  })

  it('the narrow reading leaves a run that holds a command separator', () => {
    const rows: [string, string][] = [
      ['echo "X=" && Y=1 cd /a && echo "" cd z', 'echo "X=" && cd /a && echo "" cd z'], ['X="a;b" cd /a', 'X="a;b" cd /a'], ['X=1 2>&1 >&|/x &>/x cd /a', 'cd /a'],
      ['X=a\\;b cd /a', 'cd /a'], ['X="a|b" cd /a', 'X="a|b" cd /a'], ['X="a & b" cd /a', 'X="a & b" cd /a'], ['X="a\nb" cd /a', 'X="a\nb" cd /a'],
    ]
    for (const [text, out] of rows) expect(withoutCdPrefix(text, false, true), text).toBe(out)
  })

  it('the wide reading does not jump over what a false start read', () => {
    expect(withoutCdPrefix('echo "X=" && Y=1 cd /a && echo "" z')).toBe('echo "X=" && cd /a && echo "" z')
  })

  it('takes off only what stands in front of a cd, and keeps the quotes of the code around it', () => {
    const rows: [string, string][] = [
      ['X=1 cd /a', 'cd /a'], ['ls; env -i A=b pushd /a; ls', 'ls; pushd /a; ls'], ["bash -c 'env X=1 cd /a'", "bash -c 'cd /a'"], ['bash -c "command cd /a"', 'bash -c "cd /a"'],
      // a value the gate also denies by another rule: only this row pins how it is read
      ['X=`date -u` cd /a', 'cd /a'], ['X=(a b) cd /a', 'cd /a'], ["X=$'a\\' b' cd /a", 'cd /a'], ['X=<(ls -l) cd /a', 'cd /a'], ['X="$(echo "a b")" cd /a', 'cd /a'],
      ['X[Y[0]]=1 cd /a', 'cd /a'], ['&>|/x cd /a', 'cd /a'], ['>&|/x cd /a', 'cd /a'], ['X=a>/dev/null cd /a', 'cd /a'], ['X=$(echo $(echo a b)) cd /a', 'cd /a'],
      ["'command' cd /a", 'cd /a'], ['"com"mand cd /a', 'cd /a'], ['time (X=1 cd /a; ls)', 'time (cd /a; ls)'], ['X=1 cd /a; Y=2 cd /b', 'cd /a; cd /b'],
    ]
    for (const [text, out] of rows) expect(withoutCdPrefix(text), text).toBe(out)
    for (const same of ['X=1; cd /a', 'X=1 && cd /a', 'X=1 cdrom', 'X=1 cd-foo', 'X=1 cd=2 ls', 'echo X=1; ls', 'X=$(date', 'cd /a', 'D=/a; cd "$D"']) expect(withoutCdPrefix(same), same).toBe(same)
  })

  it('a quote that is never closed is read as a letter, so what follows is still seen', () => {
    expect(withoutCdPrefix("X='a cd /b")).toBe('cd /b')
  })

  it('reads a long text in linear time, whatever it is made of', () => {
    const units = ['<<E`', 'a\\\n', '<<a\nb\\\n', "<<'E'\nit's\nE\n", '<<a\n<<b\n', '<<E\n', '`#', "# '\n", "'\"", "'", '"', '\\', "'\\", 'c\\', 'p', "e''''''''", '{X[', '{X=', "'X='", ">'a'", 'X=$( ', 'X=(', 'X=${', '"${', "\"${'", '$[', "$['[", 'X="$( ', '"\\"', 'env ', '{env ', '! ', '>a ', 'X=1 ', 'X=1 cd ', '{X={X=1 ', '#', '# ', '(', '`', '{1', '{a/', '\\\n']
    for (const [u, tail] of units.flatMap((x) => [[x, ' d'], [x, ';d']])) {
      const text = u.repeat(Math.ceil(100_000 / u.length)) + tail
      const start = performance.now()
      withoutCdPrefix(text)
      withoutCdPrefix(text, true)
      withoutCdPrefix(text, false, true)
      for (const [outer, narrow] of [[false, false], [true, false], [false, true]]) withoutCdPrefix(text, outer, narrow, {}, true)
      // about 15 ms here; a scan that reads the rest again from every start took from 500 ms to 30 s
      expect(performance.now() - start, JSON.stringify(u + tail)).toBeLessThan(1500)
    }
  })
})
