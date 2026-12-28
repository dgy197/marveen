#!/bin/bash
# When the startup guard in channels.sh may read "EPERM" on the pane as a failed
# launch (card a719cfbd).
#
# MEASURED (2026-12-28): the main session had started normally from the install
# folder and was already working. 35 s in, a tool output with "Operation not
# permitted" was on its screen. The guard took it for the 2.1.183 launch failure,
# killed the working session and started it again from /tmp. There the project's
# .claude/settings.json is not loaded, so for two hours not one hook ran (no
# approval gate, no db-write gate, no inbox drain).
#
# The failure the fallback exists for comes BEFORE any screen of the session is
# drawn. So once the input prompt is drawn (and the process lives) the launch
# succeeded: the guard is finished, and text on the pane is only content.
#
# Needs main-rename.sh (main_rename_prompt_drawn, main_rename_dialog_visible).

# main_boot_session_up <pane-text> <pane_dead>
# Exit 0 only when the input prompt is drawn, no start dialog is on screen and
# tmux does not report the pane as dead.
main_boot_session_up() {
  [ "$2" = "1" ] && return 1
  main_rename_dialog_visible "$1" && return 1
  main_rename_prompt_drawn "$1"
}
