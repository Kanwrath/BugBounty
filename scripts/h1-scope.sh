#!/bin/sh
# Import a HackerOne program's structured scope into an engagement.
# Usage: scripts/h1-scope.sh <program-handle> [--create] [--engagement ID] [--dry-run]
# Needs H1_USERNAME and H1_API_TOKEN in the environment.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
if command -v python3 >/dev/null 2>&1; then PY=python3; elif command -v python >/dev/null 2>&1; then PY=python; else echo "python 3 not found" >&2; exit 1; fi
exec "$PY" "$HERE/h1_scope.py" "$@"
