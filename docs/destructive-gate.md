# destructive-gate: PreToolUse hook

`scripts/hooks/destructive-gate.py` reads the text of a sub-agent's Bash command (and the path of Read/Edit/Write) before
it runs and refuses what cannot be undone: deletions, `mv`, `sudo`, `dd`, forced or main-branch pushes, credential files.
The background and the first measurements: `docs/destruktiv-kapu-hamis-pozitiv-meres.md`.

## It is a brake, not an OS boundary

The gate sees the command line only. **`rm -rf "$UNSET/"` inside a script file (`bash x.sh`) is not seen** (measured
2026-12-26), nor is a deletion in a program the command starts, a remote command, or an alias defined elsewhere. It stops the
mistake typed into a command, not a determined bypass. What protects the data behind it is the backup.

## What a sub-agent may clean up on a live install (OWNAREA1226)

On a live root (the `store/` markers exist) every `rm`, `unlink`, `mv` and `find -delete` is refused, except in the own,
disposable work areas:

| Area | Allowed | Never |
|---|---|---|
| `<root>-wt/<one tree>` and below | `rm`, `rm -r`, `mv`, `find -delete`, `git clean -f`, `rsync --delete` into it | the `-wt` root, a glob over the trees, `.git` |
| own scratchpad: `/private/tmp/claude-<uid>/<own project>/<session>/scratchpad/...` | the same, without `git clean` | another agent's scratchpad, the rest of `/private/tmp` |
| own folder `agents/<name>` | `rm` and `mv` of single files | anything recursive, `.claude*`, `CLAUDE.md`, `SOUL.md`, `agent-config*`, `.mcp*`, `.env*`, `.dashboard-token`, `memory` |

The target must be readable from the text: no variable or substitution, no `..`, no glob above the last name, no wrapper
(`sudo`, `xargs`, `env`, `bash -c`), no `ln` in the same command. A relative path counts only when the folder is certain:
`cd X && rm y` yes, `cd X | ...; rm y` no. The owner of a scratchpad or folder is the hook's `CLAUDE_PROJECT_DIR`, which the
harness sets, not the command.

## Other rules of card 1f42a49d

- **RSYNCDELETE1226**: `rsync --delete*` outside those areas is refused; a dry run is not.
- **GITCLEAN1226**: `git clean -f` runs only in a disposable tree; `git clean -n` anywhere.
- **SSHKEYUSE1226**: a key named by `ssh/scp/sftp -i <key>` before the host is use, not reading. Everywhere else `~/.ssh` stays refused.
- **COMMANDSTART1226**: the command after a lone `&`, in `<(...)`, a function body, a case branch, `eval`, `\rm`, or in a
  `"$(...)"` is judged too. All of these let `rm -rf ~` through before.

## Switching it on and off

The switch is `"destructiveGate"` in `templates/profiles/<profile>.json`. Agents share profiles, so it applies to every agent
of the profile. The dashboard writes it into the agent's `settings.json` at its next start and at a dashboard start.

- `true`: the hook is wired. The main agent never gets it.
- absent: nothing is wired, nothing is removed.
- `false`: **the way back.** The hook is taken out of the agent's settings, every other hook stays. Merge the `false`, build,
  restart the dashboard, restart the agents of the profile, and check that `destructive-gate.py` is gone from their
  `settings.json`. A plain revert of the `true` is not enough: absent does not remove.

Tests: `scripts/__tests__/destructive-gate.test.py`, `scripts/__tests__/destructive-gate-areas.test.py`,
`src/__tests__/destructive-gate-wiring.test.ts`.
