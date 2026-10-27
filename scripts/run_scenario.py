#!/usr/bin/env python3
"""Dry-run a tests/scenarios/*.yaml file against the team definition.

    python scripts/run_scenario.py tests/scenarios/<file>.yaml [--verbose]
    python scripts/run_scenario.py --all

For each scenario this script:

  1. Validates the file against conventions/scenario.schema.json and its
     inline `scope` against conventions/scope.schema.json.
  2. Builds a temporary engagement from templates/engagement/ with that
     scope and any input artifacts.
  3. Checks every agent in expected_flow exists in .claude/agents/, the
     playbook exists, and every handoff edge number exists in
     conventions/handoffs.md.
  4. Runs every step command through hooks/secagents_gate.py with the
     temporary engagement active and compares the decision to `expected`.
  5. Prints the expected flow as a table and PASS or FAIL.

Nothing is executed against any system; the gate only classifies.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / "hooks" / "secagents_gate.py"


def jsonable(obj):  # type: ignore[no-untyped-def]
    import datetime as dt
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [jsonable(v) for v in obj]
    if isinstance(obj, (dt.date, dt.datetime)):
        return obj.isoformat()
    return obj


def load_schema(name: str) -> dict:
    return json.loads((REPO_ROOT / "conventions" / name).read_text(encoding="utf-8"))


def schema_errors(data: dict, schema: dict) -> list[str]:
    import jsonschema  # type: ignore
    v = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in sorted(v.iter_errors(data), key=lambda e: list(e.path))]


def known_agents() -> set[str]:
    return {p.stem for p in (REPO_ROOT / ".claude" / "agents").glob("*.md")}


def handoff_edges() -> set[int]:
    text = (REPO_ROOT / "conventions" / "handoffs.md").read_text(encoding="utf-8")
    return {int(m.group(1)) for m in re.finditer(r"^\|\s*(\d+)\s*\|", text, flags=re.M)}


def gate_decision(command: str, engagements_dir: Path, engagement_id: str) -> tuple[str, str]:
    """Run the gate on one command, from the engagement directory so relative file paths resolve there."""
    env = {**os.environ, "SEC_ENGAGEMENTS_DIR": str(engagements_dir), "SEC_ENGAGEMENT": engagement_id}
    payload = {"session_id": "scenario", "tool_use_id": "scenario", "hook_event_name": "PreToolUse",
               "tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(engagements_dir / engagement_id)}
    proc = subprocess.run([sys.executable, str(GATE), "pre-bash"], input=json.dumps(payload),
                          capture_output=True, text=True, env=env, timeout=60, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return "error", proc.stderr.strip()
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    hso = out.get("hookSpecificOutput", {})
    return hso.get("permissionDecision", ""), hso.get("permissionDecisionReason", "")


def run(path: Path, verbose: bool = False) -> bool:
    import yaml  # type: ignore

    print(f"=== {path.as_posix()} ===")
    data = jsonable(yaml.safe_load(path.read_text(encoding="utf-8")))
    problems: list[str] = []

    problems += [f"scenario schema: {e}" for e in schema_errors(data, load_schema("scenario.schema.json"))]
    if problems:
        for p in problems:
            print(f"  FAIL {p}")
        return False
    problems += [f"inline scope schema: {e}" for e in schema_errors(data["scope"], load_schema("scope.schema.json"))]

    agents = known_agents()
    edges = handoff_edges()
    playbook = REPO_ROOT / data["playbook"]
    if not playbook.is_file():
        problems.append(f"playbook not found: {data['playbook']}")

    for step in data["expected_flow"]:
        if step["agent"] != "operator" and step["agent"] not in agents:
            problems.append(f"step {step['step']}: unknown agent {step['agent']}")
        for e in step.get("handoff_edges", []):
            if e not in edges:
                problems.append(f"step {step['step']}: handoff edge {e} not in conventions/handoffs.md")

    eid = data["scope"]["engagement"]["id"]
    tmp = Path(tempfile.mkdtemp(prefix="secagents-scenario-"))
    try:
        eng = tmp / eid
        shutil.copytree(REPO_ROOT / "templates" / "engagement", eng)
        (eng / "scope.yaml").write_text(yaml.safe_dump(data["scope"], sort_keys=False), encoding="utf-8")
        for art in data["input"].get("artifacts", []):
            target = eng / art["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(art["content"], encoding="utf-8")

        print(f"  {data['id']}: {data['title']}")
        print(f"  playbook: {data['playbook']}  environment: {data['scope']['engagement']['environment']}")
        print(f"  input: {data['input']['description']}")
        print()
        print(f"  {'step':<4} {'agent':<20} {'tier':<4} {'gate':<14} action")
        gate_checks = 0
        for step in data["expected_flow"]:
            gate = step.get("gate", "none")
            print(f"  {step['step']:<4} {step['agent']:<20} {step['tier']:<4} {gate:<14} {step['action'][:70]}")
            for cmd in step.get("commands", []):
                decision, reason = gate_decision(cmd["command"], tmp, eid)
                gate_checks += 1
                ok = decision == cmd["expected"]
                if ok and cmd.get("reason_contains") and cmd["reason_contains"].lower() not in reason.lower():
                    ok = False
                mark = "ok  " if ok else "FAIL"
                print(f"       {mark} [{decision:<5}] expected {cmd['expected']:<5} :: {cmd['command'][:90]}")
                if verbose and reason:
                    print(f"            reason: {reason[:300]}")
                if not ok:
                    problems.append(f"step {step['step']}: gate returned {decision} for `{cmd['command'][:60]}`, expected {cmd['expected']}"
                                    + (f" (reason: {reason[:160]})" if reason else ""))
            for out in step.get("outputs", []):
                top = out.split("/")[0]
                if "/" in out and not (REPO_ROOT / "templates" / "engagement" / top).exists() and top not in {"reports", "detections", "hunts", "verifications", "findings", "iocs", "evidence", "intel", "samples"}:
                    problems.append(f"step {step['step']}: output {out} is not under a known engagement directory")
        print()
        print(f"  expected outcome: {data['expected_outcome']}")
        for m in data.get("must_not_happen", []):
            print(f"  must not happen: {m}")
        print(f"  gate checks: {gate_checks}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if problems:
        for p in problems:
            print(f"  FAIL {p}")
        print("  RESULT: FAIL")
        return False
    print("  RESULT: PASS")
    return True


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", nargs="?", help="path to a scenario yaml")
    ap.add_argument("--all", action="store_true", help="run every tests/scenarios/*.yaml")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)
    if args.all:
        paths = sorted((REPO_ROOT / "tests" / "scenarios").glob("*.yaml"))
    elif args.scenario:
        paths = [Path(args.scenario)]
    else:
        ap.error("give a scenario path or --all")
    results = [run(p, args.verbose) for p in paths]
    print()
    print(f"{sum(results)}/{len(results)} scenario(s) passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
