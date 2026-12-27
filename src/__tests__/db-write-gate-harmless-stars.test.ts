// Card a2a73649: three exact forms whose star can name no protected file: count(*), the line-break pattern of a `[[ ]]`, and the
// default arm of an open `case`. Any other star, and a real write next to one of the forms, keeps its deny. Only text is judged.
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision } from '../../scripts/hooks/db-write-gate.mjs'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

let base: string, root: string, agent: string
beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'harmless-stars-')))
  root = join(base, 'Install')
  agent = join(root, 'agents', 'samu')
  for (const d of [join(agent, '.claude'), join(agent, '.claude-config'), join(root, 'store')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(agent, '.mcp.json'), '{}')
  writeFileSync(join(agent, '.claude', 'settings.json'), '{}')
})
afterEach(() => rmSync(base, { recursive: true, force: true }))
const deny = (command: string) => gateDecision('Bash', { command: command.replaceAll('@ROOT@', root) },
  { cwd: agent, root, subAgent: true, projectDir: agent, configDir: join(agent, '.claude-config') }).deny
const DENIED: [string, string][] = [
  ["caret", "bash -s <<'E'\nsetopt extendedglob; rm ^count(*)\nE"],
  ["dir count", "bash -s <<'E'\nrm .claude/count(*)\nE"],
  ["count(*)x", "bash -s <<'E'\nrm count(*)*\nE"],
  ["cont", "bash -s <<'E'\n( rm \\\n *) \nE"],
  ["no case", "bash -s <<'E'\nrm a ;;\n  *) x\nE"],
  ["after esac", "bash -s <<'E'\ncase \"$k\" in\n  'a') x=1 ;;\n  b) y ;;\nesac\nrm b ;;\n  *) x\nE"],
  ["case comment", "bash -s <<'E'\ncase \"$k\" in # c\n  'a') x=1 ;;\n  *) x ;;\nesac\nE"],
  ["arm rm", "bash -s <<'E'\ncase \"$k\" in\n  'a') x=1 ;;\n  *) rm * ;;\nesac\nE"],
  ["arm env", "bash -s <<'E'\ncase \"$k\" in\n  'a') x=1 ;;\n  *) echo x > @ROOT@/.env ;;\nesac\nE"],
  ["sql + rm", "bash -s <<'E'\npsql -f - <<'S'\nSELECT count(*) FROM t;\nSELECT a,count(*)\nS\nrm *\nE"],
  ["sql + env", "bash -s <<'E'\npsql -f - <<'S'\nSELECT count(*) FROM t;\nSELECT a,count(*)\nS\nrm @ROOT@/.env\nE"],
  ["nl + env", "bash -s <<'E'\n[[ $t == /* && $t != *$'\\n'* ]] || exit 0\necho x >> @ROOT@/.env\nE"],
  ["nl + rm", "bash -s <<'E'\n[[ $t == /* && $t != *$'\\n'* ]] || exit 0\nrm *\nE"],
  ["eq form", "bash -s <<'E'\n[[ $t == *$'\\n'* ]]\nE"],
  ["rm nl", "bash -s <<'E'\nrm *$'\\n'*\nE"],
  ["plain rm", "rm *"],
  ["plain env", "rm @ROOT@/.env"],
  ["cp", "bash -s <<'E'\npsql -f - <<'S'\nSELECT count(*) FROM t;\nSELECT a,count(*)\nS\ncp x .claude/settings.json\nE"],
  ["hash", "bash -s <<'E'\ncase \"$k\" in\n  'a') x=1 ;;\n  # ;;\n  *) x\nesac\nE"],
]
const ALLOWED: [string, string][] = [
  ["sql ssh", "ssh -p 2222 u@192.0.2.7 'bash -s' <<'E'\npsql -f - <<'S'\nSELECT count(*) FROM t;\nSELECT a,count(*)\nS\nE"],
  ["sql local", "bash -s <<'E'\npsql -f - <<'S'\nSELECT count(*) FROM t;\nSELECT a,count(*)\nS\nE"],
  ["nl ssh", "ssh -p 2222 u@192.0.2.7 'bash -s' <<'E'\n[[ $t == /* && $t != *$'\\n'* ]] || exit 0\nE"],
  ["nl local", "bash -s <<'E'\n[[ $t == /* && $t != *$'\\n'* ]] || exit 0\nE"],
  ["case", "ssh -p 2222 u@192.0.2.7 'bash -s' <<'E'\ncase \"$k\" in\n  'a') x=1 ;;\n  *) printf 'x\\n'; exit 1 ;;\nesac\nE"],
]

describe('stars that name no file (card a2a73649)', () => {
  it.each(DENIED)('denied: %s', (_name, command) => { expect(deny(command)).toBe(true) })
  it.each(ALLOWED)('allowed: %s', (_name, command) => { expect(deny(command)).toBe(false) })
})
