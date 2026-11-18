import { describe, it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs hook script, no types
import { gateDecision, stripHeredocBodies } from '../../scripts/self-pace-gate.mjs'

// A heredoc piped into an interpreter runs its body exactly like the same heredoc
// redirected into it: `cat <<'EOF' | bash` == `bash <<'EOF'`. The redirect form was
// already denied (PR #770 review); the pipe form was read as data and let through.
const deny = (command: string): boolean => gateDecision('Bash', { command }).deny
const TMUX = 'tmux send-keys -t agent-dev hi Enter'
const PY_TMUX = "import subprocess\nsubprocess.run(['tmux', 'send-keys', '-t', 'agent-dev', 'hi', 'Enter'])"

describe('self-pace-gate: heredoc piped into an interpreter', () => {
  it('DENIES pane injection in a heredoc piped into a shell', () => {
    for (const cmd of [
      `cat <<'EOF' | bash\n${TMUX}\nEOF`,
      `cat <<EOF | sh\n${TMUX}\nEOF`,
      `cat <<'EOF' | sudo bash -s\n${TMUX}\nEOF`,
      `cat <<'EOF' |& bash\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash; echo done\n${TMUX}\nEOF`,
    ]) {
      expect(deny(cmd), cmd).toBe(true)
    }
  })

  it('DENIES pane injection in a heredoc piped into python / ssh', () => {
    expect(deny(`cat <<'EOF' | python3\n${PY_TMUX}\nEOF`)).toBe(true)
    expect(deny(`cat <<'EOF' | ssh box\n${TMUX}\nEOF`)).toBe(true)
  })

  it('DENIES a scheduler call in a heredoc piped into a shell', () => {
    expect(deny("cat <<'EOF' | bash\ncrontab -r\nEOF")).toBe(true)
    expect(deny("cat <<'EOF' | bash\nat now + 1 minute\nEOF")).toBe(true)
  })

  it('still ALLOWS a heredoc that only goes to a file or a non-interpreter', () => {
    for (const cmd of [
      `cat <<'EOF' > notes.txt\n${TMUX} is the incident vector\nEOF`,
      `cat <<'EOF' | tee notes.txt\n${TMUX} is the incident vector\nEOF`,
      `git commit -F - <<'EOF'\nfix: ${TMUX} handling | bash\nEOF`,
    ]) {
      expect(deny(cmd), cmd).toBe(false)
    }
  })

  it('stripHeredocBodies keeps a piped-into-interpreter body, blanks a piped-into-tee one', () => {
    expect(stripHeredocBodies(`cat <<'EOF' | bash\n${TMUX}\nEOF`)).toContain(TMUX)
    expect(stripHeredocBodies(`cat <<'EOF' | tee f\n${TMUX}\nEOF`)).not.toContain(TMUX)
  })
})

// SELFPACE502 (card 502aae6b, Brainy 11989): the fleet message helper scripts/agent-msg.sh reads its stdin as the
// message content, so a heredoc piped into the LONE helper call is data (as on db495a22). The list is fixed in the
// gate; any other script, shell, path or shape keeps the stricter v1.50.0 reading.
describe('SELFPACE502: a heredoc piped into the fleet message helper is data, nothing else is', () => {
  const ROOT = new URL('../..', import.meta.url).pathname.replace(/\/$/, '')
  const HELPER = `${ROOT}/scripts/agent-msg.sh`
  it('ALLOWS the fleet idiom when the message names a pane verb or a protected store file', () => {
    for (const cmd of [
      `cat <<'EOF' | bash ${HELPER} ezermester brainy -\nreport: ${TMUX} is blocked by the gate\nEOF`,
      `cat <<'MSG' | bash ${HELPER} fejleszto ezermester -\nprotected store file: store/egress-vendor-hosts.json\nMSG`,
    ]) {
      expect(deny(cmd), cmd).toBe(false)
    }
  })
  it('DENIES the same body piped into anything outside the fixed list or shape', () => {
    for (const cmd of [
      `cat <<'EOF' | bash ${ROOT}/scripts/other.sh ezermester brainy -\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash ${ROOT}/scripts/agent-msg-close.sh 1 done --result-file -\n${TMUX}\nEOF`,
      `cat <<'EOF' | sh ${HELPER} a b -\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash scripts/agent-msg.sh a b -\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash ${HELPER} a b c\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash -x ${HELPER} a b -\n${TMUX}\nEOF`,
      `cat <<'EOF' | X=1 bash ${HELPER} a b -\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash ${HELPER} "$A" b -\n${TMUX}\nEOF`,
      `cat <<'EOF' | bash /tmp/x/scripts/agent-msg.sh a b -\n${TMUX}\nEOF`,
    ]) {
      expect(deny(cmd), cmd).toBe(true)
    }
  })
})
