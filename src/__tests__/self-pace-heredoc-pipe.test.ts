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

  it('DENIES pane injection in a heredoc fed through xargs to a shell', () => {
    for (const cmd of [
      `cat <<'EOF' | xargs -I{} sh -c {}\n${TMUX}\nEOF`,
      `cat <<'EOF' | xargs -0 bash -c\n${TMUX}\nEOF`,
      `cat <<'EOF' | xargs -I % /bin/sh -c %\n${TMUX}\nEOF`,
      `xargs -I{} sh -c {} <<'EOF'\n${TMUX}\nEOF`,
    ]) {
      expect(deny(cmd), cmd).toBe(true)
    }
  })

  it('DENIES a scheduler call in a heredoc fed through xargs or parallel to a shell: the body is decided as code', () => {
    for (const body of ['crontab -r', 'at now + 1 minute', 'launchctl load x.plist']) {
      for (const cmd of [
        `cat <<'EOF' | xargs -I{} sh -c {}\n${body}\nEOF`,
        `cat <<'EOF' | xargs -0 bash -c\n${body}\nEOF`,
        `cat <<'EOF' | xargs -I{} env sh -c {}\n${body}\nEOF`,
        `cat <<'EOF' | xargs -I{} timeout 5 sh -c {}\n${body}\nEOF`,
        `xargs -I{} sh -c {} <<'EOF'\n${body}\nEOF`,
        `xargs -0 bash -c <<< '${body}'`,
        `cat <<'EOF' | parallel sh -c\n${body}\nEOF`,
        `cat <<'EOF' | parallel {}\n${body}\nEOF`,
        `parallel <<'EOF'\n${body}\nEOF`,
      ]) {
        // card ff8723f2 (v1.56.0 merge): a plain scheduler call is also denied by an earlier, reason-less rule of the
        // fork's gate, so a denied row carries reason 'shell-code' or none
        const d = gateDecision('Bash', { command: cmd })
        expect(d.deny === true && (d.reason === undefined || d.reason === 'shell-code'), cmd).toBe(true)
      }
    }
  })

  // card ff8723f2 (v1.56.0 merge): upstream lets a heredoc fed to `xargs -I{} echo {}` pass as data; the fork's gate denied
  // it before the merge (measured on 4c33925e), so it stays DENIED here (relaxing it is the owner's decision).
  it('the fork keeps denying a scheduler call that only reaches xargs echo as data', () => {
    expect(deny("cat <<'EOF' | xargs -I{} echo {}\ncrontab -r is the incident\nEOF")).toBe(true)
  })

  it('still ALLOWS xargs without a shell, and xargs as a plain argument', () => {
    for (const cmd of [
      'grep -rn xargs src | head -3',
      "find src -name '*.sh' | xargs grep -l bash",
      'git ls-files | xargs wc -l',
      "cat <<'EOF' > notes.md\nuse xargs sh -c with crontab -r\nEOF",
    ]) {
      expect(deny(cmd), cmd).toBe(false)
    }
  })

  // card ff8723f2 (v1.56.0 merge): upstream allows both rows (xargs with a non-interpreter command: the body is data); the
  // fork's gate denied them before the merge (measured on 4c33925e), so they stay DENIED here.
  it('the fork keeps denying a heredoc fed to xargs with a non-interpreter command', () => {
    expect(deny(`cat <<'EOF' | xargs echo\n${TMUX} is the incident vector\nEOF`)).toBe(true)
    expect(deny(`cat <<'EOF' | xargs -n1 printf '%s\\n'\n${TMUX} is the incident vector\nEOF`)).toBe(true)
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
  // card ff8723f2 A1 (upstream 7d03a5e2 widened what a shell reads as its program: the heredocs of every upstream stage, a
  // here-string upstream, the words of an echo or printf upstream): the helper exception holds for the echo, printf and
  // here-string sources too, and anything else those sources feed stays decided as code.
  const STORE = 'protected store file: store/egress-vendor-hosts.json'
  it('ALLOWS the fleet idiom through an echo, a printf or a here-string', () => {
    for (const cmd of [
      `echo '${STORE}' | bash ${HELPER} ezermester brainy -`,
      `printf '%s\\n' '${STORE}' | bash ${HELPER} fejleszto ezermester -`,
      `cat <<<'${STORE}' | bash ${HELPER} a b -`,
    ]) {
      expect(deny(cmd), cmd).toBe(false)
    }
  })
  it('DENIES the same echo, printf or here-string piped into anything outside the fixed list or shape', () => {
    for (const cmd of [
      `echo '${STORE}' | bash ${ROOT}/scripts/other.sh a b -`,
      `echo '${STORE}' | sh ${HELPER} a b -`,
      `printf '%s\\n' '${STORE}' | bash -x ${HELPER} a b -`,
      `cat <<<'${STORE}' | bash /tmp/x/scripts/agent-msg.sh a b -`,
      `echo '${STORE}' | tee /dev/null | bash`,
    ]) {
      expect(deny(cmd), cmd).toBe(true)
    }
  })
})
