// Card 2ff2428c S3: with every new v1.58.0 switch off, a Claude agent starts as it did before the merge. The pure
// pieces are called; agent-process.ts and agent-worker.ts are pinned as source.
import { describe, it, expect, vi } from 'vitest'
import { readFileSync } from 'node:fs'

vi.mock('../settings-store.js', async (orig) => {
  const real = await orig<typeof import('../settings-store.js')>()
  const { SETTINGS_REGISTRY } = await import('../config-registry.js')
  return {
    ...real,
    // The shipped defaults of the token switches, whatever this machine's store says.
    getEffectiveSettingValue: (key: string) => key === 'AGENT_TOKENS' || key === 'AGENT_TOKENS_FOR'
      ? SETTINGS_REGISTRY.find((e) => e.key === key)!.default
      : real.getEffectiveSettingValue(key),
  }
})

const { DISTRIBUTION_DEFAULT_AGENT_MODEL } = await import('../config-registry.js')
const { MODEL_ALIASES } = await import('../web/agent-config.js')
const { latestModelChoice } = await import('../web/latest-model.js')
const { CHANNEL_TOKEN_UNSET } = await import('../web/agent-engine.js')
const { helperTokenEnv } = await import('../web/agent-tokens.js')
const { buildBashSandboxSettings } = await import('../web/bash-sandbox.js')

const src = (file: string) => readFileSync(new URL(`../web/${file}`, import.meta.url), 'utf-8')
const PROC = src('agent-process.ts')

describe('a start after v1.58.0, switches off', () => {
  it('model: the default and the pinned models are the same', () => {
    expect(DISTRIBUTION_DEFAULT_AGENT_MODEL).toBe('claude-opus-5-5[1m]')
    expect(MODEL_ALIASES.opus).toBe('claude-opus-5[1m]')
    expect(MODEL_ALIASES.sonnet).toBe('claude-sonnet-5')
    for (const model of ['claude-opus-5-5[1m]', 'claude-sonnet-5-5', 'opus', 'qwen3:30b']) {
      expect(latestModelChoice({ model }), model).toBeNull()
    }
  })

  it('env names: only the main session marker joins the unset line, and no token file is named', () => {
    expect(CHANNEL_TOKEN_UNSET).toBe('unset TELEGRAM_BOT_TOKEN SLACK_BOT_TOKEN SLACK_APP_TOKEN DISCORD_BOT_TOKEN TELEGRAM_STATE_DIR SLACK_STATE_DIR DISCORD_STATE_DIR GOOGLECHAT_STATE_DIR TEAMS_STATE_DIR MARVEEN_MAIN_SESSION_ID')
    expect(helperTokenEnv('alap', (s) => `'${s}'`)).toBe('')
  })

  it('launch line: model, plugin-dir and settings pieces in their places; the new flag is empty without its marker', () => {
    expect(PROC).toContain('${continueFlag}${skipFlag}${excludeDynamicPromptFlag(name)}--model ${shSingleQuote(model)}${disallowedToolsFlag()} ${channelFlag}${worksourceFlags}${bashSandboxFlag}`')
    expect(PROC).toContain("return existsSync(join(agentDir(name), '.exclude-dynamic-prompt')) ? '--exclude-dynamic-system-prompt-sections ' : ''")
    expect(PROC).toContain('const helperTokenEnvPiece = tokenStep.ownEnv ?? helperTokenEnv(name, shSingleQuote)')
    // The agent's SOUL.md is not copied into its CLAUDE.md at a start.
    expect(PROC).not.toContain('ensureSoulSection')
  })

  it('sandbox: an agent without its own token gets the same settings file, byte for byte', () => {
    expect(JSON.stringify(buildBashSandboxSettings(['a.example.com'], ['/w'], '/h'))).toBe(
      '{"sandbox":{"enabled":true,"failIfUnavailable":true,"allowUnsandboxedCommands":false,' +
      '"network":{"strictAllowlist":true,"allowLocalBinding":true,"allowedDomains":["a.example.com"]},' +
      '"filesystem":{"allowWrite":["/w"],"denyRead":["/h/Library/Application Support/Marveen"]}}}')
  })

  it('sandbox: the token read rules add to our read denial, they do not replace it', () => {
    const settings = buildBashSandboxSettings([], [], '/h', { denyRead: ['/t/shared', '/t/*'], allowRead: ['/t/own'] })
    expect(settings).toMatchObject({ sandbox: { filesystem: {
      denyRead: ['/h/Library/Application Support/Marveen', '/t/shared', '/t/*'],
      allowRead: ['/t/own'],
    } } })
  })

  it('effort: the worker exports a level only when one is set for it', () => {
    expect(src('agent-worker.ts')).toContain("(workerEffort ? `export CLAUDE_CODE_EFFORT_LEVEL=${shArg(workerEffort)}; ` : '') +")
  })
})
