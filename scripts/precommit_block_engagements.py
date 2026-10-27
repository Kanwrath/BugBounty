#!/usr/bin/env python3
"""Pre-commit hook: reject any staged path under engagements/ except the README.

pre-commit already filters paths with `files: ^engagements/` and
`exclude: ^engagements/README\.md$`, so any filename that reaches this script
is a violation. The check is repeated here so the script is also safe to run
by hand or from CI with an explicit file list.
"""
from __future__ import annotations

import sys

ALLOWED = {"engagements/README.md"}


def main(paths: list[str]) -> int:
    offending = []
    for raw in paths:
        p = raw.replace("\\", "/").lstrip("./")
        if p.startswith("engagements/") and p not in ALLOWED:
            offending.append(p)
    if offending:
        sys.stderr.write(
            "ERROR: engagement data must never be committed. Refusing these paths:\n"
        )
        for p in offending:
            sys.stderr.write(f"  - {p}\n")
        sys.stderr.write(
            "engagements/ is gitignored by design (see engagements/README.md). "
            "Unstage with: git restore --staged <path>\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
