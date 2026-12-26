# destructive-gate: PreToolUse hook

`scripts/hooks/destructive-gate.py` reads the text of a sub-agent's Bash command (and the path of Read/Edit/Write/NotebookEdit/Grep/Glob) before
it runs and refuses what cannot be undone: deletions, `mv`, `sudo`, `dd`, forced or main-branch pushes, credential files.
The background and the first measurements: `docs/destruktiv-kapu-hamis-pozitiv-meres.md`.

## It is a brake, not an OS boundary

The gate sees the command line only. **`rm -rf "$UNSET/"` inside a script file (`bash x.sh`) is not seen** (measured
2026-12-26), nor is a deletion in a program the command starts, a remote command, or an alias defined elsewhere. It stops the
mistake typed into a command, not a determined bypass. What protects the data behind it is the backup.

Known forms that still pass (independent review, 2026-12-26; the gate before this card let all of them through too):

- `rm -rf ~` as data that a shell then runs: `echo 'rm -rf ~' | bash`, `bash <<<'rm -rf ~'`, `cat <<EOF | bash`,
  `source <(echo ...)`, a `$(rm -rf ~)` in the body of an unquoted data heredoc, `dash`/`ksh`/`fish <<EOF`.
- a command name or text that comes from somewhere else: `X=rm; $X -rf ~`, `$(echo rm) -rf ~`, `eval "$X"`,
  `eval "$(echo rm -rf ~)"`.
- a deletion the shell keeps for later: `trap 'rm -rf ~' EXIT`.
- `git clean` behind a git alias (`git -c alias.x=clean x -fdx`) or with `GIT_WORK_TREE=<root>` in the environment. This
  gate does not see them; whether the db-write gate does in every form was not measured.
- a file emptied or overwritten instead of deleted: `truncate -s0`, `: > file`, `cp /dev/null file`, `tee file`, also through
  a link (`echo x | tee <tree>/link/file`).
- a full clone deeper inside a deleted folder or glob (`rm -rf <tree>` that holds `<tree>/x/.git/`): only the named path is looked at.

## What a sub-agent may clean up on a live install (OWNAREA1226)

On a live root (the `store/` markers exist) every `rm`, `unlink`, `mv` and `find -delete` is refused, except in the own,
disposable work areas:

| Area | Allowed | Never |
|---|---|---|
| `<root>-wt/<one tree>` and below | `rm`, `rm -r`, `mv`, `find -delete`, `git clean -f`, `rsync --delete` into it | the `-wt` root, a glob over the trees, `.git`; a full clone (its `.git` is a folder) as a whole; the loose files at the top |
| own scratchpad: `/private/tmp/claude-<uid>/<own project>/<session>/scratchpad/...` | the same, without `git clean` | another agent's scratchpad, the rest of `/private/tmp` |
| own folder `agents/<name>` | `rm` and `mv` of single files | anything recursive, `.claude*`, `CLAUDE.md`, `SOUL.md`, `agent-config*`, `.mcp*`, `.env*`, `.dashboard-token`, `memory`; `rm HANDOFF.md` (a `mv` over it or away is allowed: that is how a new handoff is put in place, and the old text is lost with it) |

The target must be readable from the text: no variable or substitution, no `..`, no glob above the last name, no wrapper
(`sudo`, `xargs`, `env`, `bash -c`), no `ln` in the same command. A symlink is judged by where it leads: `link/`, `link/.`,
and for `find` and `rsync` the link itself. **LINKSWAP1226**: the gate resolves links before the command runs, so the
cleanup is allowed only if nothing before it can make or move one: after `cd`, `ls`, `echo`, `test`, `cat`, `grep`,
`mkdir`, `rm` and the like yes, after `mv`, `cp`, `git`, `tar`, `python3`, a script or a variable no. In a function, a
subshell or next to a background job every other command counts, in a pipeline its other members (`rm x; git log | head` is
fine; with a heredoc in the command the whole of it counts, because in `rm x | cat <<EOF |` the command after the body is a member
too), and in a loop it is refused. The way out: the
cleanup in a call of its own. **Not seen**: a background process started in an EARLIER call (`(sleep 3; mv link q) &`) that
moves a link while the cleanup of the next call runs. A check of the text alone cannot close that. A relative path counts only when the folder is certain:
`cd X && rm y` yes, `cd X | ...; rm y` no. The owner of a scratchpad or folder is the hook's `CLAUDE_PROJECT_DIR`, which the
harness sets, not the command.

## Other rules of card 1f42a49d

- **RSYNCDELETE1226**: `rsync --delete*` outside those areas is refused; a dry run is not. `--remove-source-files` is a `mv`:
  its sources have to be in those areas.
- **GITCLEAN1226**: `git clean -f` runs only in a disposable tree; `git clean -n` anywhere. The `n` in `-en`, `-e -n` or `--exclude -n` is
  a pattern, not a dry run.
- **SSHKEYUSE1226**: a key named by `ssh/scp/sftp -i <key>` before the host is use, not reading. Everywhere else `~/.ssh` stays refused.
  The rule trusts the command's name: a function, an alias or a `PATH=` that redefines `ssh` gets the key past it. Low
  impact: `cat ~/.s?h/<key>` passed before this card as well.
- **SEARCHREAD1226**: Grep and Glob on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.gmail-mcp` or `.env`, by path, pattern or link; and
  Grep on the home folder or above it, because it reads hidden folders.
- **COMMANDSTART1226**: the command after a lone `&`, in `<(...)`, a function body, a case branch, `eval`, `\rm`, or in a
  `"$(...)"` is judged too. All of these let `rm -rf ~` through before.
- **HEREDOCLEX1226**: only a real heredoc hides its lines. `echo '<<X'`, `ls # <<X`, `$((1<<X))` and `cat <<<X` open none, and the
  lines after them are judged. The body also ends where the shell ends it. A heredoc inside a quoted script
  (`bash -c 'cat > f <<EOF ...'`) is judged as a command, its data too: write the file in a call of its own.
- **HEREDOCQUOTE1226**: a quote in the body of a heredoc does not hide the lines after the body, neither with an unusual
  delimiter (`<<\EOF`, `<<1`, `<<'my eof'`) nor in a body that runs (`python3 - <<PY` with `# don't` in it). Such a command is
  judged more than once: as before, with the shell's reading of the body, and without the body; one refusal is enough. So the
  body of a `<<\EOF` is still judged as a command: use `<<'EOF'` for data.
- **SHELLBODY1226**: a heredoc body that a shell runs is also judged as the script it is: `bash <<EOF`, `ssh h 'bash -s' <<EOF`,
  and `cat <<EOF | bash`. A quote in a comment of that script, or in a heredoc inside it, hides nothing. Not covered: a script
  that reaches the shell another way (`eval "$(cat <<EOF ...)"`, `source /dev/stdin <<EOF`, `{ cat <<EOF ...; } | bash`,
  `echo '...' | bash`, `bash <<<'...'`, `ssh h <<EOF` with no command), and a delimiter with a quote in it (`<<"it's"`).
- **SHELLFLAGS1226**: `-e`, `-E` and `-p` take no script in a shell: the script of `bash -e -c '...'` and the body of
  `bash -e <<EOF` are judged.
- **SHELLWORDS1226**: the script of a shell is also read from the words the shell gets, whatever their quoting: `\bash -c`,
  `bash '-c' '...'`, `bash -c $'...'`, `bash -c 'ls'"; ..."`, `bash -oc pipefail '...'`, `find -exec bash -c '...'`, `su -c`, `fish -c`,
  `\eval`. Not covered: a script that another command prints (`bash -c "$(echo '...')"`).
- **TAILCHECK1226**: there is no list of wrappers to keep complete. Behind every command that is not known to take data (`grep`,
  `echo`, `git`, `man`, ... in `_DATA_HEADS`), the line from a judged program on is checked as a command (`caffeinate -i rm -rf x`,
  `ssh h rm -rf x`, `uv run bash -c '...'`), and a word with white space in it as a script (`tmux new -d '...'`, `trap '...' EXIT`,
  `csh -c '...'`). `$'rm' -rf x` and `{rm,-rf,x}` are read as the shell reads them. Not covered: an `alias`, a script or a program
  name that comes from a variable (`set -- '...'; bash -c "$1"`), the arguments of a script file (`bash x.sh rm -rf x`), and what
  a script file does by itself.
- **COMMENTQUOTE1226**: a quote in a comment at the end of a line (`ls # don't`) or an escaped one in `$'...'` does not hide the
  lines after it.
- **HEREDOCSUBST1226**: in the body of a heredoc with a bare delimiter (`cat <<EOF`) a `$(...)` and a backtick run, in quotes too, so
  they are judged as commands. Text that only names a command goes behind a quoted delimiter (`<<'EOF'`), and the refusal says so;
  `\$(` and `` \` `` do not run and pass. A line that ends in a backslash is joined to the next one before the delimiter is looked for.
  In a heredoc that stands in backticks `\$(` runs, and is refused. Nested backticks are read down to 6 levels, a deeper body is refused.
  Not covered: `${ command; }`, which only ksh and bash 5.3 run.
- **BRANCHDELETE1226**: `git branch -D` (also `-d -f`, `--delete --force`) and `git update-ref -d` are refused in the repository of the
  install: in the main checkout and in every worktree, which share the branches. Where the folder cannot be told (`-C $X`, `GIT_DIR`,
  `--git-dir`, a folder that is not there yet) they are refused too. Another repository and `git branch -d` are free. Not covered: a
  git alias, `git branch -f` and `-M` over an existing branch, `git update-ref --stdin`, `git worktree remove --force`.
- **QUOTEDHASH1226**: a line that starts with a `#` inside a quote (a commit message), or in a word joined by a backslash over the line, is no
  comment: the command is also judged with only that text blanked, so what stands behind the quote is seen.
- **TICKHASH1226**: a comment in backticks ends at the closing one: the command is also judged with those comments blanked.
- **GITWORDS1226**: a git or gh command is also judged as the words the shell gets, whatever their quoting (`git pu\sh`, `git branch "-"D x`,
  `gh repo dele\te`, `env GIT_D''IR=...`), and without `--config-env` and `--attr-source`, which take a word of their own. Not covered: a
  subcommand from a variable (`git $P --force`), git and gh aliases.
- **GHDELETE1226**: `gh repo delete`, and `gh api -X DELETE` on a repository or a `git/refs` path (what `git push --delete` does), and the
  graphql `deleteRef` / `deleteRepository`. Other deletions through `gh api` pass. Not covered: a query from a file or `--input`.
- **NAMECASE1226**: a program name is read in any case (`RM -rf x`, `/BIN/RM`, `R"M"`, `GIT push --force`), because the macOS disk does not
  tell them apart. A subcommand and a flag are not: `git PUSH` and `find -DELETE` do not run. The commands that take data are known in
  lower case only, so `ECHO 'rm -rf x'` is refused.
- The credential folders and `.env` are refused in any case (`~/.SSH`): the macOS disk does not tell them apart.

## Switching it on and off

The switch is `"destructiveGate"` in `templates/profiles/<profile>.json`. Agents share profiles, so it applies to every agent
of the profile. The dashboard writes it into the agent's `settings.json` at its next start and at a dashboard start.

- `true`: the hook is wired. The main agent never gets it.
- absent: nothing is wired, nothing is removed. So it is in the `applier`, `developer-junior` and `sub-dev` profiles. An agent with
  `team.role` "leader" and no profile of its own gets `applier`, that is, no gate (there is no such agent on 2026-12-26). An
  agent folder without an `agent-config.json` gets `default`, with the gate.
- `false`: **the way back.** The hook is taken out of the agent's settings, every other hook stays. Merge the `false`, build,
  restart the dashboard, restart the agents of the profile, and check that `destructive-gate.py` is gone from their
  `settings.json`. A plain revert of the `true` is not enough: absent does not remove.

Tests: `scripts/__tests__/destructive-gate.test.py`, `scripts/__tests__/destructive-gate-areas.test.py`,
`src/__tests__/destructive-gate-wiring.test.ts`.
