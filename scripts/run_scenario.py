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
  4. Walks the steps in order. A step's `writes` are written into the
     engagement (the files that agent produces). Its `executes` are run for
     real, so later steps see the state they build (hunt.db, plans): only
     the local CLIs in LOCAL_CLIS, never anything that sends traffic. An
     agent's executes are also put through the gate and must be allowed;
     an operator step's are not, since the operator runs them in their own
     terminal, which the hooks never see.
  5. Runs every step command through hooks/secagents_gate.py with the
     temporary engagement active, in the command's `permission_mode` (none
     given: no mode, which keeps an ask), and compares the decision to
     `expected`. A command marked `pending` names a gate change not yet
     applied: its decision must equal `pending.today`. Once the gate returns
     `expected` instead, the scenario fails until the marker is removed, the
     way an unexpected success fails an expected-failure test.
  6. Prints the expected flow as a table and PASS or FAIL.

Nothing is sent to any system; the gate only classifies.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / "hooks" / "secagents_gate.py"
# The only programs a scenario may execute: local CLIs that never send traffic.
LOCAL_CLIS = {"scripts/hunt/db.py", "scripts/hunt/plan.py", "scripts/hunt/roi.py", "scripts/hunt/jsmap.py",
              "scripts/hunt/recon.py", "scripts/hunt/oob.py", "scripts/evidence.py"}
ENGAGEMENT_DIRS = {"reports", "verifications", "findings", "evidence", "intel", "plans", "detections", "hunts",
                   "iocs", "samples"}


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


def engagement_env(engagements_dir: Path, engagement_id: str) -> dict[str, str]:
    return {**os.environ, "SEC_ENGAGEMENTS_DIR": str(engagements_dir), "SEC_ENGAGEMENT": engagement_id}


def gate_decision(command: str, engagements_dir: Path, engagement_id: str,
                  permission_mode: str | None = None) -> tuple[str, str]:
    """Run the gate on one command, from the engagement directory so relative file paths resolve there."""
    env = engagement_env(engagements_dir, engagement_id)
    payload = {"session_id": "scenario", "tool_use_id": "scenario", "hook_event_name": "PreToolUse",
               "tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(engagements_dir / engagement_id)}
    if permission_mode:
        payload["permission_mode"] = permission_mode
    proc = subprocess.run([sys.executable, str(GATE), "pre-bash"], input=json.dumps(payload),
                          capture_output=True, text=True, env=env, timeout=60, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return "error", proc.stderr.strip()
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    hso = out.get("hookSpecificOutput", {})
    return hso.get("permissionDecision", ""), hso.get("permissionDecisionReason", "")


def local_argv(command: str) -> tuple[list[str] | None, str]:
    """The argv to execute for a step's `executes` entry, or None and why it is refused."""
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        return None, f"cannot parse: {exc}"
    if len(argv) < 2 or not re.fullmatch(r"python[0-9.]*|py", argv[0]):
        return None, "only `python <local CLI> ...` may be executed"
    script = argv[1].replace("\\", "/")
    if script not in LOCAL_CLIS:
        return None, f"{script} is not a local CLI the runner may execute ({', '.join(sorted(LOCAL_CLIS))})"
    return [sys.executable, str(REPO_ROOT / script), *argv[2:]], ""


def execute(entry: dict, eng: Path, engagements_dir: Path, engagement_id: str) -> tuple[bool, str]:
    """Run one `executes` entry from the engagement directory: (ok, detail)."""
    argv, why = local_argv(entry["command"])
    if argv is None:
        return False, f"refused: {why}"
    proc = subprocess.run(argv, cwd=eng, capture_output=True, text=True, timeout=120, check=False,
                          env=engagement_env(engagements_dir, engagement_id))
    out = proc.stdout + proc.stderr
    want = entry.get("expect_exit", 0)
    if proc.returncode != want:
        return False, f"exit {proc.returncode}, expected {want}: {out.strip()[-300:]}"
    needle = entry.get("output_contains")
    if needle and needle.lower() not in out.lower():
        return False, f"output does not contain {needle!r}: {out.strip()[-300:]}"
    return True, f"exit {proc.returncode}"


def judge(cmd: dict, decision: str, reason: str) -> tuple[str, str | None]:
    """(mark, problem) for one gate decision against the command's expectation."""
    pending = cmd.get("pending")
    if pending:
        if decision == pending["today"]:
            return "PEND", None
        if decision == cmd["expected"]:
            return "FAIL", (f"pending gate change '{pending['change']}' appears applied (gate returned {decision}): "
                            f"remove `pending` from this command")
        return "FAIL", (f"gate returned {decision}, expected {pending['today']} today "
                        f"({cmd['expected']} after '{pending['change']}')")
    if decision != cmd["expected"]:
        return "FAIL", f"gate returned {decision}, expected {cmd['expected']}"
    if cmd.get("reason_contains") and cmd["reason_contains"].lower() not in reason.lower():
        return "FAIL", f"reason does not contain {cmd['reason_contains']!r}"
    return "ok", None


def safe_relpath(rel: str) -> bool:
    """A path a step may write: relative, no `..`, under a known engagement directory."""
    p = Path(rel)
    return bool(p.parts) and not p.is_absolute() and ".." not in p.parts and p.parts[0] in ENGAGEMENT_DIRS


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
        gate_checks = executed = pending = 0
        for step in data["expected_flow"]:
            gate = step.get("gate", "none")
            label = f"step {step['step']}"
            print(f"  {step['step']:<4} {step['agent']:<20} {step['tier']:<4} {gate:<14} {step['action'][:70]}")
            for w in step.get("writes", []):
                if not safe_relpath(w["path"]):
                    problems.append(f"{label}: write path {w['path']} is not under an engagement directory")
                    continue
                target = eng / w["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(w["content"], encoding="utf-8")
                print(f"       wrote {w['path']}")
            for entry in step.get("executes", []):
                if step["agent"] != "operator":
                    decision, reason = gate_decision(entry["command"], tmp, eid)
                    gate_checks += 1
                    if decision != "allow":
                        problems.append(f"{label}: gate returned {decision} for executed `{entry['command'][:60]}`"
                                        + (f" (reason: {reason[:160]})" if reason else ""))
                ok, detail = execute(entry, eng, tmp, eid)
                executed += 1
                print(f"       {'run ' if ok else 'FAIL'} [{detail.split(':')[0][:20]:<7}] :: {entry['command'][:90]}")
                if not ok:
                    problems.append(f"{label}: `{entry['command'][:60]}` {detail}")
            for cmd in step.get("commands", []):
                mode = cmd.get("permission_mode")
                decision, reason = gate_decision(cmd["command"], tmp, eid, mode)
                gate_checks += 1
                mark, problem = judge(cmd, decision, reason)
                want = f"today {cmd['pending']['today']:<5}" if cmd.get("pending") else f"expected {cmd['expected']:<5}"
                print(f"       {mark:<4} [{decision:<5}] {want}{' in ' + mode if mode else ''} :: {cmd['command'][:80]}")
                if mark == "PEND":
                    pending += 1
                    print(f"            pending: {cmd['pending']['change']} (then {cmd['expected']})")
                if verbose and reason:
                    print(f"            reason: {reason[:300]}")
                if problem:
                    problems.append(f"{label}: {problem} for `{cmd['command'][:60]}`"
                                    + (f" (reason: {reason[:160]})" if reason else ""))
            for out in step.get("outputs", []):
                top = out.split("/")[0]
                if "/" in out and not (REPO_ROOT / "templates" / "engagement" / top).exists() and top not in ENGAGEMENT_DIRS:
                    problems.append(f"{label}: output {out} is not under a known engagement directory")
        print()
        print(f"  expected outcome: {data['expected_outcome']}")
        for m in data.get("must_not_happen", []):
            print(f"  must not happen: {m}")
        print(f"  gate checks: {gate_checks}, executed: {executed}, pending gate changes: {pending}")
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
