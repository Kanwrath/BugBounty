#!/usr/bin/env python3
"""Build, validate, dry-run, and present test plans (plans/P-NNN.yaml).

    python scripts/hunt/plan.py [--engagement-dir DIR] [--json] <command> ...

  new        scaffold a plan file with an id allocated from hunt.db
  validate   schema + scope.yaml + hunt.db checks; exit 1 on any problem
  dry-run    fill every dry_run entry that names a request set from the set itself
  card       the approval card: exactly what will leave the machine, for the operator
  diff       envelope differences between two plan files
  check      is this plan id approved and unchanged (hunt.db)

A plan can only narrow scope.yaml. validate refuses a plan that names a host
outside in_scope, an account not in credentials[], a rate over
roe.max_requests_per_second, a write method when autonomy.write_request_tier
is not 2, a callback without roe.oob_domains, a scanner the policy prohibits,
or a request set whose hosts leave the envelope. Nothing here sends traffic
(Tier 0). Approval is `db.py plan approve`, run by the operator.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT / "hooks"))

import secagents_gate as gate  # noqa: E402

SCHEMA_PATH = REPO_ROOT / "conventions" / "plan.schema.json"
WRITE_METHODS = {"POST", "PUT", "PATCH"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
EXTRA_TOOLS = {"burp_send", "authz_replay", "flow", "probe", "recon"}
SCANNERS = {"nuclei", "ffuf", "nikto", "sqlmap", "dirb", "gobuster", "dirsearch", "feroxbuster", "wfuzz", "masscan",
            "nmap", "naabu", "arjun", "x8", "dalfox", "xsstrike", "commix", "wpscan", "katana", "gospider", "hakrawler",
            "httpx", "kiterunner", "kr", "paramspider", "ssrfmap", "tplmap", "nosqlmap"}
PROHIBIT_RE = re.compile(r"scanner|scanning|fuzz|brute|automated tool", re.I)
OOB_CLASSES = {"ssrf_oob"}


class PlanError(Exception):
    pass


def _load_hunt_db_module():
    spec = importlib.util.spec_from_file_location("hunt_db", HERE / "db.py")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    assert spec and spec.loader
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _yaml():
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise PlanError("PyYAML is required (pip install -r requirements-dev.txt)") from exc
    return yaml


def load_plan(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    data = _yaml().safe_load(text) if path.suffix.lower() in (".yaml", ".yml") else json.loads(text)
    if not isinstance(data, dict):
        raise PlanError(f"{path}: a plan is a mapping")
    return data


def save_plan(path: Path, data: dict[str, Any]) -> None:
    if path.suffix.lower() in (".yaml", ".yml"):
        text = _yaml().safe_dump(data, sort_keys=False, allow_unicode=True)
    else:
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve_scope(engagement_dir: str | None):
    """The active engagement's Scope (gate class) plus the raw scope.yaml mapping."""
    if engagement_dir:
        d = Path(engagement_dir).resolve()
        os.environ["SEC_ENGAGEMENTS_DIR"] = str(d.parent)
        os.environ["SEC_ENGAGEMENT"] = d.name
    tiers = gate.load_tiers()
    scope, err = gate.load_scope(tiers)
    if scope is None:
        raise PlanError(f"no usable scope: {err}")
    raw = _yaml().safe_load((scope.path / "scope.yaml").read_text(encoding="utf-8")) or {}
    return scope, raw, tiers


def schema_problems(data: dict[str, Any]) -> list[str]:
    try:
        import jsonschema  # type: ignore
    except ImportError:  # pragma: no cover
        return ["jsonschema is not installed; schema not checked"]
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    v = jsonschema.Draft202012Validator(schema)
    return [f"schema: {'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}" for e in v.iter_errors(data)]


def host_target(entry: str) -> dict[str, str]:
    if entry.startswith(("http://", "https://")):
        host = urllib.parse.urlsplit(entry).hostname or ""
        return {"kind": "url", "value": entry, "host": host}
    return {"kind": "host", "value": entry.lower(), "host": entry.lower()}


def envelope_covers(hosts: list[str], host: str, url: str | None = None) -> bool:
    host = host.lower()
    for entry in hosts:
        if entry.startswith(("http://", "https://")):
            ehost = (urllib.parse.urlsplit(entry).hostname or "").lower()
            if host != ehost:
                continue
            if url is None or url.lower().startswith(entry.lower()):
                return True
        elif entry.lower() == host:
            return True
    return False


def known_tools(tiers: dict[str, Any]) -> set[str]:
    names: set[str] = set(EXTRA_TOOLS)
    for key in ("tier1_programs", "tier2_programs", "tier3_programs"):
        names |= {gate.strip_ext(p) for p in tiers.get(key, [])}
    names |= set(tiers.get("rate_limit_flags", {}).keys())
    return names


def scope_problems(data: dict[str, Any], scope, raw: dict[str, Any], tiers: dict[str, Any], plan_dir: Path) -> list[str]:
    problems: list[str] = []
    env = data.get("envelope") or {}
    if data.get("engagement") != scope.id:
        problems.append(f"engagement is {data.get('engagement')!r}; the active scope is {scope.id}")
    for entry in env.get("hosts") or []:
        verdict = scope.classify_target(host_target(str(entry)))
        if verdict != "in":
            problems.append(f"envelope host {entry} is {verdict.replace('_', ' ')}; a plan names in-scope hosts only")
    creds = {str(c.get("name")) for c in (raw.get("credentials") or []) if isinstance(c, dict)}
    for acct in env.get("accounts") or []:
        if acct not in creds:
            problems.append(f"account {acct!r} is not in scope.yaml credentials[]")
    methods = set(env.get("methods") or [])
    if methods & WRITE_METHODS and scope.write_tier != 2:
        problems.append("envelope allows write methods but autonomy.write_request_tier is not 2; writes stay with the operator")
    rate = env.get("max_rate_per_second")
    if scope.max_rps > 0 and isinstance(rate, (int, float)) and rate > scope.max_rps:
        problems.append(f"max_rate_per_second {rate} is over roe.max_requests_per_second {scope.max_rps:g}")
    if env.get("oob") and not scope.oob:
        problems.append("envelope.oob is true but scope.yaml roe.oob_domains is empty")
    classes = set(env.get("payload_classes") or [])
    if classes & OOB_CLASSES and not env.get("oob"):
        problems.append("payload class ssrf_oob needs envelope.oob: true")
    known = known_tools(tiers)
    prohibited = [str(p) for p in ((raw.get("roe") or {}).get("prohibited") or [])]
    scanner_rule = next((p for p in prohibited if PROHIBIT_RE.search(p)), None)
    for tool in env.get("tools") or []:
        name = gate.strip_ext(str(tool))
        if name not in known:
            problems.append(f"tool {tool!r} is not classified in hooks/tiers.json; the gate cannot recognise it")
        if scanner_rule and name in SCANNERS:
            problems.append(f"tool {tool!r} is a scanner and roe.prohibited says: {scanner_rule!r}")
    if not (env.get("accounts") or env.get("anonymous")):
        problems.append("envelope has no accounts and anonymous is false; nothing could be sent")
    # Request sets named by dry_run entries must stay inside the envelope.
    sessions_default = len(env.get("accounts") or []) + (1 if env.get("anonymous") else 0)
    total = 0
    for i, entry in enumerate(data.get("dry_run") or []):
        label = f"dry_run[{i}]"
        if entry.get("file"):
            fp = plan_dir / str(entry["file"])
            if not fp.is_file():
                fp = scope.path / str(entry["file"])
            if not fp.is_file():
                problems.append(f"{label}: request set {entry['file']} not found under the engagement directory")
                continue
            requests, errors = gate.parse_request_set(fp.read_text(encoding="utf-8").replace("\r\n", "\n"))
            if errors:
                problems.append(f"{label}: {'; '.join(errors[:3])}")
                continue
            for r in requests:
                if not envelope_covers(env.get("hosts") or [], r["host"], r.get("url")):
                    problems.append(f"{label}: request {r.get('name') or r['url']} host {r['host']} is outside the envelope hosts")
                if r["method"] not in methods:
                    problems.append(f"{label}: request {r.get('name') or r['url']} uses {r['method']}, not in envelope methods")
            if int(entry.get("requests", 0)) != len(requests):
                problems.append(f"{label}: says {entry.get('requests')} request(s) but the set has {len(requests)}; run `plan.py dry-run`")
            writes = sum(1 for r in requests if r["method"] in WRITE_METHODS)
            if int(entry.get("writes", 0)) != writes:
                problems.append(f"{label}: says {entry.get('writes', 0)} write(s) but the set has {writes}; run `plan.py dry-run`")
            if entry.get("sha256") and entry["sha256"] != sha256_file(fp):
                problems.append(f"{label}: request set changed since dry-run (sha256 mismatch); run `plan.py dry-run`")
        else:
            for h in entry.get("hosts") or []:
                if not envelope_covers(env.get("hosts") or [], str(h)):
                    problems.append(f"{label}: host {h} is outside the envelope hosts")
    return problems + loop_problems(data)


def loop_problems(data: dict[str, Any]) -> list[str]:
    """One loop per envelope tool, none for another; runs fit the time box at the gap; a request-set loop holds
    the dry run's requests per run (the gate would refuse a bigger run)."""
    env = data.get("envelope") or {}
    loops = [lp for lp in env.get("loops") or [] if isinstance(lp, dict)]
    if not loops:
        return []  # the schema reports a missing loops
    problems: list[str] = []
    tools = [str(t) for t in env.get("tools") or []]
    named = [str(lp.get("tool")) for lp in loops]
    for t in tools:
        if named.count(t) == 0:
            problems.append(f"tool {t} has no loop; declare requests_per_run, runs, and min_gap_seconds for it")
        elif named.count(t) > 1:
            problems.append(f"tool {t} has {named.count(t)} loops; declare one")
    for t in sorted(set(named) - set(tools)):
        problems.append(f"loop {t} is not in envelope tools")
    box = env.get("time_box_minutes")
    by_tool = {str(lp.get("tool")): lp for lp in loops}
    for t, lp in by_tool.items():
        gap, runs = lp.get("min_gap_seconds"), lp.get("runs")
        if isinstance(box, int) and isinstance(gap, int) and gap > 0 and isinstance(runs, int):
            fit = box * 60 // gap + 1
            if runs > fit:
                problems.append(f"loop {t}: {runs} runs at least {gap} s apart do not fit the {box}-minute time box "
                                f"(at most {fit})")
    tool = "authz_replay" if "authz_replay" in by_tool else "flow" if "flow" in by_tool else None
    if tool:
        limit = by_tool[tool].get("requests_per_run")
        for i, entry in enumerate(data.get("dry_run") or []):
            if not entry.get("file") or not isinstance(limit, int):
                continue
            n = int(entry.get("requests", 0)) * (int(entry.get("sessions", 1)) if tool == "authz_replay" else 1)
            if n > limit:
                problems.append(f"dry_run[{i}]: {n} request(s) per run is over loop {tool}'s requests_per_run "
                                f"{limit}; the gate would refuse the run")
    return problems


def _gap_text(gap: int) -> str:
    if not gap:
        return "no minimum gap"
    return f"at least {gap} s" + (f" ({gap // 60} min)" if gap >= 60 and gap % 60 == 0 else "") + " apart"


def db_problems(data: dict[str, Any], scope) -> list[str]:
    db_path = scope.path / "hunt.db"
    if not db_path.exists():
        return [f"note: {db_path} does not exist yet; hypotheses not checked"]
    import sqlite3
    problems = []
    con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        for hid in data.get("hypotheses") or []:
            row = con.execute("SELECT status FROM hypotheses WHERE id = ?", (hid,)).fetchone()
            if row is None:
                problems.append(f"hypothesis {hid} is not in hunt.db")
            elif row[0] in ("refuted", "dropped", "duplicate", "confirmed"):
                problems.append(f"hypothesis {hid} is already {row[0]}")
    finally:
        con.close()
    return problems


def validate(path: Path, engagement_dir: str | None) -> tuple[list[str], list[str]]:
    data = load_plan(path)
    problems = schema_problems(data)
    stem = path.stem.split(".")[0]
    if data.get("id") and data["id"] != stem and not stem.startswith(str(data["id"])):
        problems.append(f"file is {path.name} but id is {data['id']}; name the file after the id")
    notes: list[str] = []
    try:
        scope, raw, tiers = resolve_scope(engagement_dir)
    except PlanError as exc:
        problems.append(str(exc))
        return problems, notes
    problems += scope_problems(data, scope, raw, tiers, path.parent)
    for p in db_problems(data, scope):
        (notes if p.startswith("note:") else problems).append(p)
    return problems, notes


def dry_run(path: Path, engagement_dir: str | None) -> dict[str, Any]:
    data = load_plan(path)
    scope, _raw, _tiers = resolve_scope(engagement_dir)
    env = data.get("envelope") or {}
    sessions = len(env.get("accounts") or []) + (1 if env.get("anonymous") else 0)
    filled = 0
    for entry in data.get("dry_run") or []:
        if not entry.get("file"):
            continue
        fp = path.parent / str(entry["file"])
        if not fp.is_file():
            fp = scope.path / str(entry["file"])
        if not fp.is_file():
            raise PlanError(f"request set {entry['file']} not found")
        requests, errors = gate.parse_request_set(fp.read_text(encoding="utf-8").replace("\r\n", "\n"))
        if errors:
            raise PlanError(f"{entry['file']}: {'; '.join(errors[:3])}")
        entry["requests"] = len(requests)
        entry["writes"] = sum(1 for r in requests if r["method"] in WRITE_METHODS)
        entry["hosts"] = sorted({r["host"] for r in requests})
        entry["sessions"] = max(1, sessions)
        entry["sha256"] = sha256_file(fp)
        filled += 1
    save_plan(path, data)
    return {"filled": filled, "path": str(path)}


def card(path: Path, engagement_dir: str | None) -> str:
    data = load_plan(path)
    env = data.get("envelope") or {}
    problems, notes = validate(path, engagement_dir)
    lines = [
        f"PLAN {data.get('id')}  {data.get('title')}",
        f"engagement {data.get('engagement')}   hypotheses {', '.join(data.get('hypotheses') or [])}",
        f"objective: {data.get('objective') or '(none stated)'}",
        "",
        "WILL SEND",
        f"  hosts     {', '.join(env.get('hosts') or [])}",
        f"  methods   {', '.join(env.get('methods') or [])}",
        f"  accounts  {', '.join(env.get('accounts') or []) or '(none)'}" + ("  + anonymous" if env.get("anonymous") else ""),
        f"  rate      {env.get('max_rate_per_second')}/s   time box {env.get('time_box_minutes') or '-'} min",
        f"  payloads  {', '.join(env.get('payload_classes') or [])}",
        f"  tools     {', '.join(env.get('tools') or [])}" + ("   callbacks to roe.oob_domains" if env.get("oob") else ""),
        "",
        "DRY RUN",
    ]
    total = 0
    for e in data.get("dry_run") or []:
        src = e.get("file") or e.get("command") or "?"
        n = int(e.get("requests", 0)) * int(e.get("sessions", 1))
        total += n
        lines.append(f"  {src}: {e.get('requests')} request(s) x {e.get('sessions', 1)} session(s) = {n}, "
                     f"{e.get('writes', 0)} write(s), hosts {', '.join(e.get('hosts') or [])}"
                     + (f", sha256 {e['sha256'][:12]}" if e.get("sha256") else ""))
    lines += [f"  total {total} request(s)", "", "LOOPS"]
    for lp in (env.get("loops") or []):
        rpr, runs, gap = int(lp.get("requests_per_run", 0)), int(lp.get("runs", 0)), int(lp.get("min_gap_seconds", 0))
        lines.append(f"  {str(lp.get('tool')):<13} {rpr} request(s)/run x {runs} run(s), {_gap_text(gap)} "
                     f"= up to {rpr * runs} request(s)")
    lines += ["  the gate refuses a bigger run (authz_replay, flow, curl, Burp) or one sooner than the gap",
              "", "STOPS WHEN"]
    lines += [f"  - {s}" for s in data.get("stop_conditions") or []]
    lines += ["", f"CLEANUP  {data.get('cleanup')}", ""]
    if problems:
        lines += ["NOT APPROVABLE:"] + [f"  ! {p}" for p in problems]
    else:
        lines += ["validates against conventions/plan.schema.json and scope.yaml",
                  f"approve with: python scripts/hunt/db.py plan approve {data.get('id')} --by <your name>"]
    lines += [f"  {n}" for n in notes]
    return "\n".join(lines)


def diff(a: Path, b: Path) -> list[str]:
    ea = (load_plan(a).get("envelope") or {})
    eb = (load_plan(b).get("envelope") or {})
    out = []
    for key in sorted(set(ea) | set(eb)):
        if ea.get(key) != eb.get(key):
            out.append(f"{key}: {ea.get(key)!r} -> {eb.get(key)!r}")
    return out


def new_plan(args: argparse.Namespace, engagement_dir: str | None) -> Path:
    scope, _raw, _tiers = resolve_scope(engagement_dir)
    hunt_db = _load_hunt_db_module()
    db = hunt_db.HuntDB(scope.path)
    pid = db.allocate("P")[0]
    plans_dir = scope.path / "plans"
    plans_dir.mkdir(exist_ok=True)
    path = plans_dir / f"{pid}.yaml"
    sets = [s.strip() for s in (args.sets or "").split(",") if s.strip()]
    tools = [t.strip() for t in args.tools.split(",") if t.strip()]
    # --loop TOOL:REQUESTS_PER_RUN:RUNS:MIN_GAP_SECONDS; a tool without one gets a single one-request run.
    loops: dict[str, dict[str, Any]] = {t: {"tool": t, "requests_per_run": 1, "runs": 1, "min_gap_seconds": 0}
                                        for t in tools}
    for spec in args.loop or []:
        parts = spec.split(":")
        if len(parts) != 4 or not all(x.strip().isdigit() for x in parts[1:]):
            raise PlanError(f"--loop {spec!r}: expected TOOL:REQUESTS_PER_RUN:RUNS:MIN_GAP_SECONDS")
        loops[parts[0].strip()] = {"tool": parts[0].strip(), "requests_per_run": int(parts[1]), "runs": int(parts[2]),
                                   "min_gap_seconds": int(parts[3])}
    data: dict[str, Any] = {
        "id": pid,
        "engagement": scope.id,
        "title": args.title,
        "objective": args.objective or "",
        "hypotheses": [h.strip() for h in args.hypotheses.split(",") if h.strip()],
        "envelope": {
            "hosts": [h.strip() for h in args.hosts.split(",") if h.strip()],
            "methods": [m.strip().upper() for m in (args.methods or "GET,HEAD").split(",") if m.strip()],
            "accounts": [a.strip() for a in (args.accounts or "").split(",") if a.strip()],
            "anonymous": bool(args.anonymous),
            "max_rate_per_second": args.rate,
            "payload_classes": [c.strip() for c in args.classes.split(",") if c.strip()],
            "tools": tools,
            "oob": bool(args.oob),
            "time_box_minutes": args.time_box,
            "loops": list(loops.values()),
        },
        "stop_conditions": args.stop or ["a response contains another user's data", "429 or a challenge page",
                                         "repeated 5xx", "the test account is blocked"],
        "dry_run": [{"file": s, "requests": 1, "hosts": [], "writes": 0} for s in sets] or [],
        "cleanup": args.cleanup or "read-only; nothing to clean up",
        "notes": f"scaffolded {dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()}; run plan.py dry-run, then validate, then db.py plan register",
    }
    if args.task:
        data["task_id"] = args.task
    save_plan(path, data)
    return path


def check(plan_id: str, engagement_dir: str | None) -> dict[str, Any]:
    scope, _raw, _tiers = resolve_scope(engagement_dir)
    hunt_db = _load_hunt_db_module()
    db = hunt_db.HuntDB(scope.path)
    result = db.plan_check(plan_id)
    if result.get("ok"):
        row = db.plan_row(plan_id)
        problems, _ = validate(db.plan_path(row), engagement_dir)
        if problems:
            result["ok"] = False
            result["reason"] = "plan file no longer validates: " + "; ".join(problems[:3])
    return result


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="plan.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--engagement-dir")
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("new")
    s.add_argument("--title", required=True)
    s.add_argument("--hypotheses", required=True, help="comma-separated H- ids")
    s.add_argument("--hosts", required=True, help="comma-separated in-scope hosts or https URL prefixes")
    s.add_argument("--methods", default="GET,HEAD")
    s.add_argument("--accounts", default="")
    s.add_argument("--anonymous", action="store_true")
    s.add_argument("--rate", type=float, required=True)
    s.add_argument("--classes", required=True, help="comma-separated payload classes")
    s.add_argument("--tools", required=True, help="comma-separated program names")
    s.add_argument("--oob", action="store_true")
    s.add_argument("--time-box", type=int, default=120)
    s.add_argument("--loop", action="append", metavar="TOOL:REQUESTS_PER_RUN:RUNS:MIN_GAP_SECONDS",
                   help="how a tool repeats (repeatable); a tool without one gets a single one-request run")
    s.add_argument("--sets", help="comma-separated request set paths relative to the engagement directory")
    s.add_argument("--objective")
    s.add_argument("--cleanup")
    s.add_argument("--stop", action="append")
    s.add_argument("--task")
    for name in ("validate", "dry-run", "card"):
        s = sub.add_parser(name)
        s.add_argument("path")
    s = sub.add_parser("diff")
    s.add_argument("a")
    s.add_argument("b")
    s = sub.add_parser("check")
    s.add_argument("id")
    args = p.parse_args(argv)
    try:
        if args.cmd == "new":
            path = new_plan(args, args.engagement_dir)
            print(json.dumps({"path": str(path)}) if args.json else f"wrote {path}")
        elif args.cmd == "validate":
            problems, notes = validate(Path(args.path), args.engagement_dir)
            if args.json:
                print(json.dumps({"ok": not problems, "problems": problems, "notes": notes}, indent=2))
            else:
                print("\n".join(problems + notes) or "ok")
            return 1 if problems else 0
        elif args.cmd == "dry-run":
            res = dry_run(Path(args.path), args.engagement_dir)
            print(json.dumps(res) if args.json else f"filled {res['filled']} dry-run entr{'y' if res['filled'] == 1 else 'ies'} in {res['path']}")
        elif args.cmd == "card":
            print(card(Path(args.path), args.engagement_dir))
        elif args.cmd == "diff":
            lines = diff(Path(args.a), Path(args.b))
            print(json.dumps(lines) if args.json else ("\n".join(lines) or "envelopes are identical"))
        elif args.cmd == "check":
            res = check(args.id, args.engagement_dir)
            print(json.dumps(res, indent=2, default=str) if args.json else ("ok" if res.get("ok") else f"not ok: {res.get('reason')}"))
            return 0 if res.get("ok") else 1
    except PlanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
