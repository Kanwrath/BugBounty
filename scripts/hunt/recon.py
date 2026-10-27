#!/usr/bin/env python3
"""The Wildcard recon workflow as literal, gated scanner commands, consolidated into hunt.db.

    python scripts/hunt/recon.py [--engagement-dir DIR] [--json] start [--domain D ...] [--rate N]
                                 [--name NAME] [--dry-run]
    python scripts/hunt/recon.py [--engagement-dir DIR] [--json] ingest --run NAME --step STEP [--file F]
    python scripts/hunt/recon.py [--engagement-dir DIR] [--json] status --run NAME

recon.py never sends traffic. It writes each step's input list, prints the
exact command for the step, and reads the step's output back in. You run the
printed command yourself, through the shell, where the approval gate sees the
scanner, its target list, its rate flag, and the program user agent:

  1 subfinder  passive subdomain sources for the in-scope apex domains
  2 dnsx       resolve the names subfinder found
  3 httpx      find live web services (title, status, tech, TLS, headers)
  4 katana     crawl the live services, staying on each exact host

Between steps (`ingest`) every host is classified against scope.yaml and
written to hunt.db assets with its scope status; only in-scope hosts go into
the next step's input list, so out-of-scope, third-party, and undeclared
hosts are recorded and never touched. httpx results become asset status,
title, tech, and `signal:` entries for roi.py; katana results become
endpoints.

A step is skipped, with the reason recorded, when roe.prohibited rules out
its tool (the same scanner rule plan.py applies, a rule naming the tool, a
crawling rule for katana, or a subdomain enumeration rule for subfinder), or
when the engagement does not allow the tool's tier. Before printing a
command, recon.py runs it through the gate's own decision function (Manual
mode, nothing logged); a command the gate would deny is not printed, and the
denial is shown instead.

`start --dry-run` is the check mode: it shows the domains, the steps, the
skips, and the first command, and writes nothing. recon.py itself is Tier 0;
the printed commands keep their own tiers (hooks/tiers.json).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shlex
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (Refused, emit, gate, gate_preview, inside_engagement, load_hunt_module, open_db,  # noqa: E402
                    resolve_scope, rule_against, scope_status)

STEPS = ["subfinder", "dnsx", "httpx", "katana"]
# step -> (input list, output file, list the step's ingest writes for the next step)
FILES = {
    "subfinder": ("seeds.txt", "subfinder.jsonl", "names.txt"),
    "dnsx": ("names.txt", "dnsx.jsonl", "resolved.txt"),
    "httpx": ("resolved.txt", "httpx.jsonl", "live.txt"),
    "katana": ("live.txt", "katana.jsonl", None),
}
SCANNER = {"subfinder": False, "dnsx": False, "httpx": True, "katana": True}
ALSO = {"subfinder": re.compile(r"subdomain\s+(enumeration|discovery|brute)", re.I),
        "dnsx": re.compile(r"dns\s+brute", re.I)}
DEFAULT_RATE = 2.0
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
MAX_LINES = 200000


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def posix(p: Path) -> str:
    return p.resolve().as_posix()


def command_for(step: str, run_dir: Path, rate: float, ua: str) -> str:
    inp, outp, _ = FILES[step]
    i, o = posix(run_dir / inp), posix(run_dir / outp)
    rl = f"{rate:g}"
    hdr = ["-H", f"User-Agent: {ua}"] if ua else []
    if step == "subfinder":
        argv = ["subfinder", "-dL", i, "-silent", "-oJ", "-o", o]
    elif step == "dnsx":
        argv = ["dnsx", "-l", i, "-silent", "-json", "-a", "-aaaa", "-cname", "-resp", "-rl", rl, "-o", o]
    elif step == "httpx":
        argv = ["httpx", "-l", i, "-silent", "-json", "-title", "-status-code", "-tech-detect", "-web-server",
                "-tls-grab", "-irh", "-rl", rl, *hdr, "-o", o]
    else:
        argv = ["katana", "-list", i, "-silent", "-jsonl", "-d", "2", "-fs", "fqdn", "-rl", rl, *hdr, "-o", o]
    return shlex.join(argv)


def domains_from_scope(raw: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for d in ((raw.get("in_scope") or {}).get("domains") or []):
        d = str(d).strip().lower()
        d = d[2:] if d.startswith("*.") else d
        if d and d not in out:
            out.append(d)
    return out


def skip_reason(step: str, raw: dict[str, Any], scope: Any, tiers: dict[str, Any]) -> str | None:
    rule = rule_against(raw, step, SCANNER[step], crawler=step == "katana", also=ALSO.get(step))
    if rule:
        return f"roe.prohibited: {rule!r}"
    tier = gate.classify(f"{step} -silent", tiers)["tier"]
    if tier not in scope.allowed:
        return f"{step} is Tier {tier} and autonomy.allowed_tiers is {sorted(scope.allowed)}"
    return None


# ---------------------------------------------------------------------------
# Run state (recon/<name>/run.json, an artefact; hunt.db gets the events)
# ---------------------------------------------------------------------------

def run_dir_of(scope: Any, name: str) -> Path:
    if not NAME_RE.match(name):
        raise Refused(f"--run {name!r}: letters, digits, dot, dash, underscore only")
    return inside_engagement(scope, Path("recon") / name, "--run")


def load_run(scope: Any, name: str) -> tuple[Path, dict[str, Any]]:
    d = run_dir_of(scope, name)
    f = d / "run.json"
    if not f.is_file():
        raise Refused(f"no recon run {name!r} ({f} not found); start one with `recon.py start`")
    return d, json.loads(f.read_text(encoding="utf-8"))


def save_run(d: Path, run: dict[str, Any]) -> None:
    tmp = d / "run.json.tmp"
    tmp.write_text(json.dumps(run, indent=2) + "\n", encoding="utf-8")
    tmp.replace(d / "run.json")


def write_list(path: Path, items: list[str]) -> None:
    path.write_text("".join(f"{x}\n" for x in items), encoding="utf-8")


def event(scope: Any, text: str, ref: str, artifact: str | None = None) -> None:
    _m, db = open_db(scope)
    try:
        db.begin()
        db.event("cli", text, ref=ref, artifact=artifact)
        db.commit()
    finally:
        db.conn.close()


def advance(scope: Any, tiers: dict[str, Any], d: Path, run: dict[str, Any], after: str | None,
            write: bool = True) -> dict[str, Any]:
    """Find the next step to run after `after`, carrying input lists over skipped steps.

    Returns {"step", "command", "gate", "reason"} or {"done": True}.
    """
    idx = STEPS.index(after) + 1 if after else 0
    while idx < len(STEPS):
        step = STEPS[idx]
        state = run["steps"][step]
        inp = d / FILES[step][0]
        if state["status"] == "skipped":
            # The next step reads this step's input instead (dnsx skipped: httpx probes the names directly).
            nxt = STEPS[idx + 1] if idx + 1 < len(STEPS) else None
            if nxt and step != "httpx" and write and inp.is_file():
                (d / FILES[nxt][0]).write_text(inp.read_text(encoding="utf-8"), encoding="utf-8")
            elif nxt and step == "httpx" and run["steps"][nxt]["status"] == "pending":
                run["steps"][nxt].update(status="skipped", reason="no live URL list: httpx was skipped")
            idx += 1
            continue
        if write and (not inp.is_file() or not inp.read_text(encoding="utf-8").strip()):
            state.update(status="empty", reason=f"{FILES[step][0]} has no in-scope entries")
            idx += 1
            continue
        cmd = command_for(step, d, run["rate"], run["user_agent"])
        decision, why = gate_preview(cmd, tiers) if write else ("not checked", "dry run: the input list is not written yet")
        if decision == "deny":
            state.update(status="blocked", reason=why, command=cmd)
            return {"step": step, "command": None, "gate": decision, "reason": why}
        state.update(status="emitted", command=cmd, gate=decision)
        return {"step": step, "command": cmd, "gate": decision, "reason": why}
    return {"done": True}


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_start(args: argparse.Namespace, scope: Any, raw: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    domains = [d.strip().lower().rstrip(".") for d in (args.domain or [])] or domains_from_scope(raw)
    if not domains:
        raise Refused("no domains: pass --domain or list in_scope.domains in scope.yaml")
    bad = {d: scope_status(scope, d) for d in domains if scope_status(scope, d) != "in"}
    if bad:
        raise Refused("not in scope: " + ", ".join(f"{d} ({s})" for d, s in bad.items()) + ". Nothing was written.")
    rate = args.rate if args.rate is not None else (min(DEFAULT_RATE, scope.max_rps) if scope.max_rps > 0 else DEFAULT_RATE)
    if not rate > 0:
        raise Refused("--rate must be above 0")
    if scope.max_rps > 0 and rate > scope.max_rps:
        raise Refused(f"--rate {rate:g} is over roe.max_requests_per_second {scope.max_rps:g}")
    ok, window = scope.window_status()
    name = args.name or "R-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d = run_dir_of(scope, name)
    if (d / "run.json").exists():
        raise Refused(f"recon run {name!r} exists; pick another --name")
    run: dict[str, Any] = {"run": name, "engagement": scope.id, "created_at": now(), "domains": domains,
                           "rate": rate, "user_agent": scope.required_ua, "steps": {}}
    for step in STEPS:
        reason = skip_reason(step, raw, scope, tiers)
        run["steps"][step] = {"status": "skipped", "reason": reason} if reason else {"status": "pending"}
    result: dict[str, Any] = {"run": name, "dir": posix(d), "domains": domains, "rate": rate,
                              "window": window if not ok else "open", "written": not args.dry_run}
    if args.dry_run:
        result["next"] = advance(scope, tiers, d, run, None, write=False)
        result["steps"] = run["steps"]
        return result
    d.mkdir(parents=True)
    write_list(d / FILES["subfinder"][0], domains)
    result["next"] = advance(scope, tiers, d, run, None)
    result["steps"] = run["steps"]
    save_run(d, run)
    event(scope, f"recon run {name} started for {', '.join(domains)} at {rate:g}/s", ref=name,
          artifact=f"recon/{name}/run.json")
    return result


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if n > MAX_LINES:
                raise Refused(f"{path}: over {MAX_LINES} lines")
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue  # a progress line in the file; skip it
            if isinstance(obj, dict):
                rows.append(obj)
    return rows


def header_map(obj: dict[str, Any]) -> dict[str, str]:
    h = obj.get("header") or obj.get("headers") or {}
    if not isinstance(h, dict):
        return {}
    return {str(k).lower().replace("-", "_"): str(v) for k, v in h.items()}


def httpx_signals(obj: dict[str, Any]) -> list[str]:
    sig = []
    tls = obj.get("tls") or {}
    if isinstance(tls, dict):
        for key, name in (("expired", "tls-expired"), ("self_signed", "tls-self-signed"),
                          ("mismatched", "tls-mismatch"), ("untrusted", "tls-untrusted")):
            if tls.get(key):
                sig.append(name)
    h = header_map(obj)
    if h:
        if "content_security_policy" not in h:
            sig.append("no-csp")
        if str(obj.get("url", "")).startswith("https") and "strict_transport_security" not in h:
            sig.append("no-hsts")
        if "set_cookie" in h:
            sig.append("dynamic")
        if any(k in h for k in ("cache_control", "etag", "x_cache", "age")):
            sig.append("cache-headers")
    return [f"signal:{s}" for s in sig]


def ingest_rows(step: str, rows: list[dict[str, Any]], scope: Any, db: Any, jsmap: Any) -> tuple[list[str], dict[str, int]]:
    """Upsert assets (and endpoints for katana); return the next step's in-scope input list and counts."""
    counts = {"rows": len(rows), "in": 0, "out": 0, "third_party": 0, "undeclared": 0, "endpoints": 0}
    nxt: list[str] = []
    seen: set[str] = set()

    def asset(host: str, **fields: Any) -> str:
        status = scope_status(scope, host)
        if host not in seen:
            seen.add(host)
            counts[status] += 1
        db.asset_upsert({"host": host, "source": step, "scope_status": status, **fields})
        return status

    for obj in rows:
        if step in ("subfinder", "dnsx"):
            host = str(obj.get("host") or "").strip().lower().rstrip(".")
            if not host:
                continue
            resolved = step == "subfinder" or any(obj.get(k) for k in ("a", "aaaa", "cname"))
            if asset(host) == "in" and resolved and host not in nxt:
                nxt.append(host)
        elif step == "httpx":
            url = str(obj.get("url") or "")
            host = (urllib.parse.urlsplit(url).hostname or str(obj.get("input") or "")).lower()
            if not host:
                continue
            tech = [str(t) for t in (obj.get("tech") or [])]
            if obj.get("webserver") and str(obj["webserver"]) not in tech:
                tech.append(str(obj["webserver"]))
            fields: dict[str, Any] = {"tech": tech + httpx_signals(obj)}
            if isinstance(obj.get("status_code"), int):
                fields["status_code"] = obj["status_code"]
            if obj.get("title"):
                fields["title"] = str(obj["title"])[:200]
            if asset(host, kind="host", **fields) == "in" and url and url not in nxt:
                nxt.append(url)
        else:  # katana
            req = obj.get("request") or {}
            url = str(req.get("endpoint") or obj.get("endpoint") or "")
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if not host:
                continue
            if asset(host) != "in":
                continue
            r = jsmap.normalise_route(url, None)
            if not r:
                continue
            db.endpoint_upsert({"host": host, "method": str(req.get("method") or "GET").upper(), "path": r["path"],
                                "params": r["params"] or None, "object_id_params": r["object_id_params"] or None,
                                "source": "katana"})
            counts["endpoints"] += 1
    return nxt, counts


def cmd_ingest(args: argparse.Namespace, scope: Any, raw: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    d, run = load_run(scope, args.run)
    step = args.step
    state = run["steps"][step]
    if state["status"] not in ("emitted", "ingested"):
        why = f" ({state['reason']})" if state.get("reason") else ""
        raise Refused(f"step {step} is {state['status']}{why}; only a step whose command recon.py printed is ingested")
    f = inside_engagement(scope, args.file, "--file") if args.file else d / FILES[step][1]
    if not f.is_file():
        raise Refused(f"{f} not found; run the {step} command first")
    rows = read_jsonl(f)
    _hunt_db, db = open_db(scope)
    jsmap = load_hunt_module("jsmap")
    try:
        db.begin()
        try:
            nxt, counts = ingest_rows(step, rows, scope, db, jsmap)
            db.event("cli", f"recon {args.run} {step}: {counts['rows']} row(s), {counts['in']} in-scope host(s), "
                            f"{counts['out'] + counts['third_party'] + counts['undeclared']} not in scope recorded, "
                            f"{counts['endpoints']} endpoint(s)", ref=args.run,
                     artifact=f"recon/{args.run}/{f.name}" if f.parent == d else None)
            db.commit()
        except Exception:
            db.rollback()
            raise
    finally:
        db.conn.close()
    target = FILES[step][2]
    if target:
        if step == "subfinder":  # the apex domains resolve too
            nxt = list(dict.fromkeys(run["domains"] + nxt))
        write_list(d / target, nxt)
    state.update(status="ingested", ingested_at=now(), counts=counts)
    result = {"run": args.run, "step": step, "counts": counts, "next_list": target, "next_entries": len(nxt),
              "next": advance(scope, tiers, d, run, step)}
    result["steps"] = run["steps"]
    save_run(d, run)
    return result


def cmd_status(args: argparse.Namespace, scope: Any, raw: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    _d, run = load_run(scope, args.run)
    return {"run": args.run, "domains": run["domains"], "rate": run["rate"], "steps": run["steps"]}


def render(result: dict[str, Any]) -> str:
    lines = []
    if "domains" in result:
        lines.append(f"recon run {result['run']}: {', '.join(result['domains'])}"
                     + (f" at {result['rate']:g}/s" if "rate" in result else ""))
    if result.get("window") not in (None, "open"):
        lines.append(f"test window: {result['window']}")
    if "counts" in result:
        c = result["counts"]
        lines.append(f"{result['step']}: {c['rows']} row(s); hosts in scope {c['in']}, out {c['out']}, third party "
                     f"{c['third_party']}, undeclared {c['undeclared']} (recorded, never touched); "
                     f"endpoints {c['endpoints']}")
        if result.get("next_list"):
            lines.append(f"{result['next_list']}: {result['next_entries']} in-scope entr(y/ies)")
    for step in STEPS:
        s = result["steps"][step]
        lines.append(f"  {step:<9} {s['status']}" + (f": {s['reason']}" if s.get("reason") else ""))
    nxt = result.get("next") or {}
    if nxt.get("done"):
        lines.append("no step left: run `roi.py score`, then hand the top assets to app-mapper")
    elif nxt.get("command"):
        lines.append(f"next ({nxt['step']}; gate preview: {nxt['gate']}). Run it as written:")
        lines.append(f"  {nxt['command']}")
        lines.append(f"then: python scripts/hunt/recon.py ingest --run {result['run']} --step {nxt['step']}")
    elif nxt.get("step"):
        lines.append(f"next ({nxt['step']}) not printed: the gate would {nxt['gate']}: {nxt['reason']}")
    if result.get("written") is False:
        lines.append("dry run: nothing written")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement-dir", help="engagement directory (default: SEC_ENGAGEMENT or engagements/.current)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("start", help="write the seed list and print the first step's command")
    p.add_argument("--domain", action="append", help="in-scope apex domain (default: in_scope.domains)")
    p.add_argument("--rate", type=float, help=f"requests per second for every step (default {DEFAULT_RATE:g}, "
                                              f"at most roe.max_requests_per_second)")
    p.add_argument("--name", help="run name (default R-<UTC time>)")
    p.add_argument("--dry-run", action="store_true", help="show the run; write nothing")
    p = sub.add_parser("ingest", help="read a step's output into hunt.db and print the next step's command")
    p.add_argument("--run", required=True)
    p.add_argument("--step", required=True, choices=STEPS)
    p.add_argument("--file", help="the step's output, inside the engagement (default recon/<run>/<step>.jsonl)")
    p = sub.add_parser("status", help="show a run's steps")
    p.add_argument("--run", required=True)
    args = ap.parse_args(argv)

    try:
        scope, raw, tiers = resolve_scope(args.engagement_dir)
        fn = {"start": cmd_start, "ingest": cmd_ingest, "status": cmd_status}[args.cmd]
        result = fn(args, scope, raw, tiers)
        emit(args.json, result, render(result))
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
