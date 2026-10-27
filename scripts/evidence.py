#!/usr/bin/env python3
"""Evidence registry for an engagement: hash, timestamp, and track every file findings cite.

Usage (run from anywhere; the active engagement is resolved like the hooks do):

    python scripts/evidence.py add <file> --agent <agent> [--note "<what it shows>"] [--tool <tool>]
    python scripts/evidence.py verify [--path <path>]
    python scripts/evidence.py list
    python scripts/evidence.py hash <file>

`add` copies the file into <engagement>/evidence/ if it is not already
there, computes its SHA-256, and appends a record to
<engagement>/evidence/manifest.jsonl. It prints a JSON object shaped like a
finding `evidence[]` item (path, sha256, collected_at, collected_by, tool,
note) so an agent can paste it into a finding after adding an `excerpt`.

`verify` recomputes every hash in the manifest and exits non-zero on any
mismatch or missing file. Run it before trusting a finding.

Engagement resolution: --engagement-dir, else SEC_ENGAGEMENT or
engagements/.current under SEC_ENGAGEMENTS_DIR or <repo>/engagements.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTS = [
    "hunt-lead", "program-analyst", "surface-mapper", "app-mapper", "hunt-planner", "authz-tester", "auth-tester", "logic-tester", "injection-tester", "client-tester", "triage-verifier", "report-drafter", "operator",
]


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def engagements_dir() -> Path:
    env = os.environ.get("SEC_ENGAGEMENTS_DIR")
    if env:
        return Path(env)
    proj = os.environ.get("CLAUDE_PROJECT_DIR")
    if proj and (Path(proj) / "engagements").is_dir():
        return Path(proj) / "engagements"
    return REPO_ROOT / "engagements"


def resolve_engagement(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.is_dir():
            sys.exit(f"error: engagement directory not found: {p}")
        return p
    base = engagements_dir()
    eid = os.environ.get("SEC_ENGAGEMENT", "").strip()
    if not eid:
        cur = base / ".current"
        if cur.is_file():
            eid = cur.read_text(encoding="utf-8").strip()
    if not eid:
        sys.exit("error: no active engagement. Run scripts/new-engagement or set SEC_ENGAGEMENT.")
    p = base / eid
    if not p.is_dir():
        sys.exit(f"error: engagement directory not found: {p}")
    return p


def manifest_path(eng: Path) -> Path:
    return eng / "evidence" / "manifest.jsonl"


def read_manifest(eng: Path) -> list[dict]:
    mp = manifest_path(eng)
    if not mp.is_file():
        return []
    out = []
    for line in mp.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def cmd_add(args: argparse.Namespace) -> int:
    eng = resolve_engagement(args.engagement_dir)
    src = Path(args.file)
    if not src.is_absolute():
        # Try relative to cwd first, then relative to the engagement dir.
        if not src.exists() and (eng / src).exists():
            src = eng / src
    src = src.resolve()
    if not src.is_file():
        sys.exit(f"error: file not found: {src}")
    evidence_dir = (eng / "evidence").resolve()
    evidence_dir.mkdir(parents=True, exist_ok=True)

    try:
        inside = src.is_relative_to(evidence_dir)
    except AttributeError:  # Python < 3.9
        inside = str(src).startswith(str(evidence_dir))

    if inside:
        dest = src
    else:
        dest = evidence_dir / src.name
        n = 1
        while dest.exists() and sha256_of(dest) != sha256_of(src):
            dest = evidence_dir / f"{src.stem}-{n}{src.suffix}"
            n += 1
        if not dest.exists():
            shutil.copy2(src, dest)

    digest = sha256_of(dest)
    rel = dest.relative_to(eng.resolve()).as_posix()
    record = {
        "path": rel,
        "sha256": digest,
        "size": dest.stat().st_size,
        "added_at": now_iso(),
        "agent": args.agent,
        "tool": args.tool or "",
        "note": args.note or "",
        "original": str(src) if not inside else "",
    }
    with manifest_path(eng).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    finding_item = {
        "path": rel,
        "sha256": digest,
        "excerpt": "<paste the lines that support the claim>",
        "collected_at": record["added_at"],
        "collected_by": args.agent,
    }
    if args.tool:
        finding_item["tool"] = args.tool
    if args.note:
        finding_item["note"] = args.note
    print(json.dumps(finding_item, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    eng = resolve_engagement(args.engagement_dir)
    records = read_manifest(eng)
    if args.path:
        wanted = Path(args.path).as_posix()
        records = [r for r in records if r.get("path") == wanted or r.get("path", "").endswith("/" + wanted)]
        if not records:
            print(f"MISSING-FROM-MANIFEST {wanted}")
            return 1
    problems = 0
    seen: dict[str, str] = {}
    for r in records:
        p = eng / r["path"]
        if not p.is_file():
            print(f"MISSING   {r['path']}")
            problems += 1
            continue
        actual = sha256_of(p)
        if actual != r["sha256"]:
            print(f"MISMATCH  {r['path']} manifest={r['sha256'][:12]}... actual={actual[:12]}...")
            problems += 1
        else:
            print(f"OK        {r['path']}")
        seen[r["path"]] = actual
    if not args.path:
        # Files present in evidence/ but never registered.
        for p in sorted((eng / "evidence").rglob("*")):
            if p.is_file() and p.name not in {"manifest.jsonl", "README.md", "custody.md", "collection-plan.md"}:
                rel = p.relative_to(eng).as_posix()
                if rel not in seen:
                    print(f"UNREGISTERED {rel}")
    print(f"{len(records)} record(s) checked, {problems} problem(s)")
    return 1 if problems else 0


def cmd_list(args: argparse.Namespace) -> int:
    eng = resolve_engagement(args.engagement_dir)
    for r in read_manifest(eng):
        print(f"{r['sha256'][:16]}  {r.get('added_at','')}  {r.get('agent',''):<20} {r['path']}  {r.get('note','')}")
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    p = Path(args.file)
    if not p.is_file():
        sys.exit(f"error: file not found: {p}")
    print(f"{sha256_of(p)}  {p}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement-dir", help="engagement directory (default: active engagement)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("add", help="register a file as evidence")
    a.add_argument("file")
    a.add_argument("--agent", required=True, choices=AGENTS)
    a.add_argument("--note", default="")
    a.add_argument("--tool", default="")
    a.set_defaults(fn=cmd_add)

    v = sub.add_parser("verify", help="recompute hashes against the manifest")
    v.add_argument("--path", help="verify a single manifest path")
    v.set_defaults(fn=cmd_verify)

    ls = sub.add_parser("list", help="print the manifest")
    ls.set_defaults(fn=cmd_list)

    h = sub.add_parser("hash", help="print the sha256 of a file")
    h.add_argument("file")
    h.set_defaults(fn=cmd_hash)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
