#!/usr/bin/env python3
"""Split a target list into in-scope, out-of-scope, third-party, and undeclared.

    python scripts/scope_filter.py <list.txt> [-o in-scope.txt] [--engagement ID]

Recon output (subfinder, crt.sh, archive URLs) mixes in-scope assets with
excluded ones and with hosts nobody declared. Scanners that read a target file
(httpx -l, nuclei -l, nmap -iL) are denied by the approval gate unless every
entry is in scope, so filter first and hand the scanner the in-scope file.

Each line is classified with the same code the gate uses, against the active
engagement's scope.yaml (SEC_ENGAGEMENT, engagements/.current, or
--engagement). A line is in scope only if every target on it is. Blank lines
and # comments are skipped; duplicates are dropped.

Writes, next to the input unless -o is given:
  <stem>.in-scope.txt       hand this to the scanner
  <stem>.out-of-scope.txt   listed in out_of_scope; never test
  <stem>.third-party.txt    third_party_allowed or callback hosts; not targets
  <stem>.undeclared.txt     owned or not, not in scope.yaml; candidates for the operator

Local files only (Tier 0). Nothing is resolved or contacted.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "hooks"))

import secagents_gate as gate  # noqa: E402

BUCKETS = ("in-scope", "out-of-scope", "third-party", "undeclared")


def classify_line(line: str, scope: "gate.Scope") -> str:
    targets = gate.extract_targets(line) or [{"kind": "host", "value": line.lower(), "host": line.lower()}]
    verdicts = {scope.classify_target(t) for t in targets}
    if "out" in verdicts:
        return "out-of-scope"
    if verdicts == {"in"}:
        return "in-scope"
    if verdicts == {"third_party"}:
        return "third-party"
    return "undeclared"


def split(lines: list[str], scope: "gate.Scope") -> dict[str, list[str]]:
    out: dict[str, list[str]] = {b: [] for b in BUCKETS}
    seen: set[str] = set()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.lower() in seen:
            continue
        seen.add(line.lower())
        out[classify_line(line, scope)].append(line)
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="file with one host, IP, CIDR, or URL per line")
    ap.add_argument("-o", "--output", help="path for the in-scope list (default <stem>.in-scope.txt)")
    ap.add_argument("--engagement", help="engagement id (default: SEC_ENGAGEMENT or engagements/.current)")
    args = ap.parse_args(argv)

    if args.engagement:
        os.environ["SEC_ENGAGEMENT"] = args.engagement
    scope, err = gate.load_scope(gate.load_tiers())
    if scope is None:
        print(f"error: {err}", file=sys.stderr)
        return 2

    src = Path(args.input)
    if not src.is_file():
        print(f"error: {src} not found", file=sys.stderr)
        return 2
    buckets = split(src.read_text(encoding="utf-8", errors="replace").splitlines(), scope)

    stem = src.with_suffix("")
    paths = {b: stem.with_name(f"{stem.name}.{b}.txt") for b in BUCKETS}
    if args.output:
        paths["in-scope"] = Path(args.output)
    for bucket, items in buckets.items():
        paths[bucket].write_text("".join(f"{i}\n" for i in items), encoding="utf-8", newline="\n")

    print(f"engagement {scope.id}: {sum(len(v) for v in buckets.values())} unique entries from {src}")
    for bucket in BUCKETS:
        print(f"  {bucket:<13} {len(buckets[bucket]):>6}  -> {paths[bucket]}")
    if buckets["undeclared"]:
        print("Undeclared entries are not tested. If any are owned by the client and worth adding, the operator "
              "decides and edits scope.yaml.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
