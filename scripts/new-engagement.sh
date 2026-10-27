#!/bin/sh
# Create engagements/<id>/ from the template and activate it.
# Usage: scripts/new-engagement.sh <id> [--name NAME] [--environment lab|staging|prod] [--type TYPE] [--no-activate]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
if command -v python3 >/dev/null 2>&1; then PY=python3; elif command -v python >/dev/null 2>&1; then PY=python; else echo "python 3 not found" >&2; exit 1; fi
exec "$PY" "$HERE/new_engagement.py" "$@"
