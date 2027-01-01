// VOICETOKENLEAK1101 PR-A0: the agent's launch command carries the helper's token choice (agent-tokens.ts helperTokenEnv).
import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const SRC = readFileSync(join(__dirname, '..', 'web', 'agent-process.ts'), 'utf-8')

describe('the launch command tells marveen-api.sh which token to read', () => {
  it('the piece is built from helperTokenEnv for this agent and sits in the launch command, before the claude call', () => {
    expect(SRC).toContain('const helperTokenEnvPiece = tokenStep.ownEnv ?? helperTokenEnv(name, shSingleQuote)')
    const cmd = SRC.slice(SRC.indexOf('const buildLaunchCmd = '))
    // Card bb81ffdf: the fec6335f guard put an assert after the template, so buildLaunchCmd is a block now;
    // the launch string is the `const cmd = ` line inside it.
    const start = cmd.indexOf('const cmd = ')
    expect(start).toBeGreaterThan(-1)
    const line = cmd.slice(start, cmd.indexOf('\n', start))
    expect(line).toContain('${claudeConfigEnv}${helperTokenEnvPiece}')
    expect(line.indexOf('${helperTokenEnvPiece}')).toBeLessThan(line.indexOf('${claudeBin()}'))
  })
})
