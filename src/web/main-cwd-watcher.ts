// Card a719cfbd: the main session must run from the install folder. Claude Code
// loads the project's .claude/settings.json from the folder it was started in,
// so a main session started anywhere else (channels.sh has a /tmp fallback) runs
// with no hook at all: no approval gate, no db-write gate, no inbox drain. It
// also writes its transcript under another folder, which the scheduler then
// reads as "the prompt never started a turn". Nothing said so on 2026-12-28 for
// two hours. This watcher only reports; it never restarts anything.
import { execFile } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { sep } from 'node:path'
import { promisify } from 'node:util'
import { PROJECT_ROOT } from '../config.js'
import { logger } from '../logger.js'
import { makeLazyBinResolver } from '../platform.js'
import { exactTmuxTarget } from '../tmux-target.js'
import { sendAlert } from './channel-monitor.js'
import { whileNotFrozen } from './fleet-freeze.js'
import { MAIN_CHANNELS_SESSION } from './main-agent.js'

export const MAIN_CWD_INTERVAL_MS = 60_000
/** Readings in a row before the alert: one odd reading during a restart is not a fault. */
export const MAIN_CWD_CONFIRM = 2
export const MAIN_CWD_REALERT_MS = 60 * 60_000

export interface MainCwdState { bad: number; lastAlertAt: number | null }
export const INITIAL_MAIN_CWD_STATE: MainCwdState = { bad: 0, lastAlertAt: null }

/** The folder itself or one below it (a session may step into a worktree under the install). */
export function isInside(dir: string, root: string): boolean {
  return dir === root || dir.startsWith(root.endsWith(sep) ? root : root + sep)
}

/** Pure step. `cwd` null = unreadable or no session: no evidence either way, the state stays. */
export function stepMainCwd(
  state: MainCwdState, cwd: string | null, root: string, now: number,
): { state: MainCwdState; alert: boolean } {
  if (cwd === null) return { state, alert: false }
  if (isInside(cwd, root)) return { state: INITIAL_MAIN_CWD_STATE, alert: false }
  const bad = state.bad + 1
  const due = state.lastAlertAt === null || now - state.lastAlertAt >= MAIN_CWD_REALERT_MS
  const alert = bad >= MAIN_CWD_CONFIRM && due
  return { state: { bad, lastAlertAt: alert ? now : state.lastAlertAt }, alert }
}

export function mainCwdAlertText(cwd: string): string {
  return `⛔ A fő ügynök (${MAIN_CHANNELS_SESSION}) rossz mappából fut: ${cwd}\n`
    + 'Emiatt nála egyetlen kapu és hook sem működik (levél-jóváhagyás, db-write, egress), és az üzeneteit sem kapja meg magától. '
    + 'Teendő: a fő csatorna-szolgáltatás újraindítása. Magától nem indul újra.'
}

const run = promisify(execFile)
const tmuxBin = makeLazyBinResolver('tmux')

function real(path: string): string {
  try { return realpathSync(path) } catch { return path }
}

async function readMainCwd(): Promise<string | null> {
  try {
    const { stdout } = await run(tmuxBin(),
      ['display-message', '-p', '-t', exactTmuxTarget(MAIN_CHANNELS_SESSION), '#{pane_dead}|#{pane_current_path}'],
      { timeout: 3000, encoding: 'utf-8' })
    const m = /^0\|(\/.*)$/.exec(stdout.trim())
    return m ? real(m[1]) : null
  } catch {
    return null // no session or no tmux: the channel monitor reports that
  }
}

let state = INITIAL_MAIN_CWD_STATE

export async function runMainCwdTick(
  io: { read: () => Promise<string | null>; alert: (text: string) => void; now: () => number }
    = { read: readMainCwd, alert: sendAlert, now: Date.now },
): Promise<void> {
  try {
    const cwd = await io.read()
    const step = stepMainCwd(state, cwd, real(PROJECT_ROOT), io.now())
    state = step.state
    if (!step.alert || cwd === null) return
    logger.error({ session: MAIN_CHANNELS_SESSION, cwd, expected: PROJECT_ROOT }, 'main session runs outside the install folder: its project hooks and gates are NOT loaded')
    io.alert(mainCwdAlertText(cwd))
  } catch (err) {
    logger.warn({ err }, 'main-cwd watcher: tick error')
  }
}

export function startMainCwdWatcher(): NodeJS.Timeout {
  return setInterval(whileNotFrozen('main-cwd', () => { void runMainCwdTick() }), MAIN_CWD_INTERVAL_MS)
}
