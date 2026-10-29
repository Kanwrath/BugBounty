#!/bin/sh
# Interpreter shim for Kanwrath_SecAgents hooks.
#
# Claude Code runs hook commands under sh (Git Bash on Windows), so this one
# file works on every platform. It finds a Python 3 interpreter and hands the
# hook payload on stdin to hooks/secagents_gate.py with the requested mode.
#
# Usage from .claude/settings.json:
#   sh "$CLAUDE_PROJECT_DIR/hooks/run-hook.sh" pre-bash
#
# If no Python is available the gate fails closed for PreToolUse events by
# asking the operator, so a broken toolchain never becomes a silent allow.
HERE=$(cd "$(dirname "$0")" && pwd)
MODE="$1"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
elif command -v py >/dev/null 2>&1; then
  PY="py -3"
else
  case "$MODE" in
    pre-bash|pre-write|webfetch|agent|mcp)
      printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"[secagents] No Python 3 interpreter found for the approval gate. Install Python 3.10+ and run pip install -r requirements-dev.txt."}}'
      ;;
  esac
  exit 0
fi

exec $PY "$HERE/secagents_gate.py" "$@"
