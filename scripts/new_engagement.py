#!/usr/bin/env python3
"""Create engagements/<id>/ from templates/engagement/ and make it the active engagement.

    python scripts/new_engagement.py <id> [--name NAME] [--environment lab|staging|prod]
                                          [--type TYPE] [--days N] [--no-activate]
                                          [--engagements-dir DIR] [--template DIR]

Wrapped by scripts/new-engagement.sh and scripts/new-engagement.ps1.

What it does:
  1. Copies the template directory (refuses to overwrite an existing engagement).
  2. Rewrites engagement.id, name, environment, type, start, end in scope.yaml
     by text substitution so the template's comments survive.
  3. For environment lab, sets autonomy.autonomous_tiers to [0, 1, 2, 3].
  4. Rewrites state.json and timeline.md with the id and current time.
  5. Validates scope.yaml against conventions/scope.schema.json when
     jsonschema and PyYAML are installed.
  6. Writes engagements/.current unless --no-activate.

The engagements directory is gitignored. Nothing created here is ever committed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")
TYPES = ["pentest", "web-pentest", "incident-response", "malware-analysis", "code-review",
         "cloud-review", "detection-engineering", "threat-hunt", "mobile-pentest", "smart-contract-review",
         "bug-bounty", "ctf", "mixed"]


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def sub_line(text: str, key_regex: str, replacement: str, count: int = 1) -> str:
    new, n = re.subn(key_regex, replacement, text, count=count, flags=re.M)
    if n == 0:
        sys.exit(f"error: template line not found for pattern: {key_regex}")
    return new


def rewrite_scope(path: Path, eid: str, name: str, environment: str, etype: str, start: dt.date, end: dt.date) -> None:
    text = path.read_text(encoding="utf-8")
    text = sub_line(text, r"^(\s*id:\s*)TEMPLATE\b.*$", rf"\g<1>{eid}")
    quoted = json.dumps(name)  # YAML double-quoted scalar; safe for colons, quotes, and '#'
    text = sub_line(text, r"^(\s*name:\s*)Template engagement.*$", lambda m: m.group(1) + quoted)
    text = sub_line(text, r"^(\s*environment:\s*)\S+(\s*#.*)?$", rf"\g<1>{environment}\g<2>")
    text = sub_line(text, r"^(\s*type:\s*)\S+(\s*#.*)?$", rf"\g<1>{etype}\g<2>")
    text = sub_line(text, r'^(\s*start:\s*)"[0-9-]+"(.*)$', rf'\g<1>"{start.isoformat()}"\g<2>')
    text = sub_line(text, r'^(\s*end:\s*)"[0-9-]+"(.*)$', rf'\g<1>"{end.isoformat()}"\g<2>')
    if environment == "lab":
        text = sub_line(text, r"^(\s*autonomous_tiers:\s*)\[[0-9, ]*\](.*)$", r"\g<1>[0, 1, 2, 3]\g<2>")
    path.write_text(text, encoding="utf-8", newline="\n")


def rewrite_state(path: Path, eid: str) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    data["engagement_id"] = eid
    data["updated_at"] = now_iso()
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


def rewrite_timeline(path: Path, eid: str) -> None:
    text = path.read_text(encoding="utf-8")
    text = text.replace("# Timeline: TEMPLATE", f"# Timeline: {eid}")
    text = re.sub(r"^- \S+ \| operator \| engagement created from template \| scope\.yaml$",
                  f"- {now_iso()} | operator | engagement created from template | scope.yaml",
                  text, count=1, flags=re.M)
    path.write_text(text, encoding="utf-8", newline="\n")


def validate_scope(path: Path) -> list[str]:
    try:
        import jsonschema  # type: ignore
        import yaml  # type: ignore
    except ImportError:
        return ["(validation skipped: install jsonschema and pyyaml via requirements-dev.txt)"]

    def jsonable(obj):  # type: ignore[no-untyped-def]
        if isinstance(obj, dict):
            return {str(k): jsonable(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [jsonable(v) for v in obj]
        if isinstance(obj, (dt.date, dt.datetime)):
            return obj.isoformat()
        return obj

    schema = json.loads((REPO_ROOT / "conventions" / "scope.schema.json").read_text(encoding="utf-8"))
    data = jsonable(yaml.safe_load(path.read_text(encoding="utf-8")))
    v = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in v.iter_errors(data)]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("id", help="engagement id, e.g. EX-2026-001 (letters, digits, - and _)")
    ap.add_argument("--name", help="human-readable name (default: the id)")
    ap.add_argument("--environment", choices=["lab", "staging", "prod"], default="prod")
    ap.add_argument("--type", dest="etype", choices=TYPES, default="mixed")
    ap.add_argument("--days", type=int, default=30, help="engagement length for the end date (default 30)")
    ap.add_argument("--no-activate", action="store_true", help="do not write engagements/.current")
    ap.add_argument("--engagements-dir", default=str(REPO_ROOT / "engagements"))
    ap.add_argument("--template", default=str(REPO_ROOT / "templates" / "engagement"))
    args = ap.parse_args(argv)

    if not ID_RE.match(args.id):
        sys.exit("error: id must match ^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")
    template = Path(args.template)
    if not (template / "scope.yaml").is_file():
        sys.exit(f"error: template not found at {template}")
    base = Path(args.engagements_dir)
    base.mkdir(parents=True, exist_ok=True)
    dest = base / args.id
    if dest.exists():
        sys.exit(f"error: {dest} already exists. Choose another id or remove it yourself.")

    shutil.copytree(template, dest)
    start = dt.date.today()
    end = start + dt.timedelta(days=args.days)
    rewrite_scope(dest / "scope.yaml", args.id, args.name or args.id, args.environment, args.etype, start, end)
    rewrite_state(dest / "state.json", args.id)
    rewrite_timeline(dest / "timeline.md", args.id)

    problems = validate_scope(dest / "scope.yaml")
    if not args.no_activate:
        (base / ".current").write_text(args.id + "\n", encoding="utf-8", newline="\n")

    print(f"Created {dest}")
    print(f"  environment: {args.environment}   type: {args.etype}   {start} to {end}")
    print(f"  active: {'yes (engagements/.current)' if not args.no_activate else 'no'}")
    if problems and not problems[0].startswith("(validation skipped"):
        print("  scope.yaml validation problems (fix before running the team):")
        for p in problems:
            print(f"    - {p}")
    elif problems:
        print(f"  {problems[0]}")
    else:
        print("  scope.yaml: valid against conventions/scope.schema.json")
    print("Next steps:")
    print(f"  1. Edit {dest / 'scope.yaml'}: replace every example asset with the real scope, ROE reference, windows, and contacts.")
    print("  2. Reference credentials by location only (env:, vault:, keychain:). Never paste a secret.")
    print("  3. Start Claude Code in the repository and run: /hunt <your request>")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
