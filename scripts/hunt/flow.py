#!/usr/bin/env python3
"""Replay a recorded multi-step request flow, carrying values from earlier responses into later requests.

    python scripts/hunt/flow.py check   --requests FLOW.http (--session NAME=CREDENTIAL | --anonymous)
                                        [--var NAME=VALUE ...] [--allow-writes] [--plan P-NNN]
    python scripts/hunt/flow.py run     --requests FLOW.http (--session ... | --anonymous) [--rate R]
                                        [--var ...] [--allow-writes] [--plan P-NNN]
    python scripts/hunt/flow.py history --requests FLOW.http

A flow is a request set in the .http format of scripts/authz_replay.py (the
same parser the gate uses), sent in order as one actor. Each request may
capture values from its response for later requests:

    ### create-cart
    # @capture cart = json:data.cart.id
    # @capture csrf = header:X-CSRF-Token
    POST https://api.shop.test/v1/carts
    Content-Type: application/json

    {"currency": "EUR"}

    ### add-item
    POST https://api.shop.test/v1/carts/[[cart]]/items
    X-CSRF-Token: [[csrf]]

    {"sku": "TEST-1", "qty": 1}

Captures: json:<dot.path[0].field>, header:<Name>, regex:<pattern> (group 1
if it has one). [[name]] placeholders go in the path, query, header values,
or body, never the scheme or host, so every host is literal in the file the
gate reads. --var sets a starting value (an id, not a secret). check refuses
a placeholder that no earlier request captures and no --var sets.

Enforced here, and again by the approval gate (program flow, Tier 2, or the
write tier when the flow writes): every host in scope by the gate's own
classification, the test window, allowed tiers, --rate at or under
roe.max_requests_per_second, writes only with --allow-writes, no DELETE,
redirects not followed, roe.required_user_agent in every User-Agent, and
under --plan the plan's envelope (flow in tools, hosts, methods, account,
rate, budget, time box) with the budget charged before the first send. The
flow stops at a missing capture, a 429, or a request that gets no response.

run refuses to send until the gate classifies `python scripts/hunt/flow.py
run` as program flow (hooks/secagents_gate.py GATED_SCRIPTS, an operator
change). Evidence: evidence/flows/<flow>/recordings/<sha12>.http keeps every
version of the recording (content-addressed, never overwritten) and
evidence/flows/<flow>/runs/vNNN-<time>/ each run, with credentials and
captured values redacted from the saved exchanges (captured values are kept
as sha256 and length only).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sqlite3
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import authz_replay  # noqa: E402
from common import (Refused, emit, gate, inside_engagement, open_db, rel, require_gate_sees,  # noqa: E402
                    resolve_scope, target_of)

CAPTURE_RE = re.compile(r"^\s*(?:#|//)\s*@capture\s+([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*(json|header|regex):(.+?)\s*$")
PLACEHOLDER_RE = re.compile(r"\[\[([A-Za-z_][A-Za-z0-9_]{0,31})\]\]")
VAR_ARG_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,31})=(.{0,200})$")
SLUG_RE = re.compile(r"[^A-Za-z0-9_-]")
DEFAULT_UA = "hunt-flow/1.0"


# ---------------------------------------------------------------------------
# Parsing (no network)
# ---------------------------------------------------------------------------

def parse_flow(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Requests from the shared parser, each with its captures and the placeholders it uses."""
    text = text.replace("\r\n", "\n")
    early = [f"line {no}: a placeholder in the scheme or host; hosts stay literal"
             for no, line in enumerate(text.split("\n"), 1)
             if re.match(r"^[A-Za-z]{1,12}\s+[a-z]*\[\[|^[A-Za-z]{1,12}\s+[a-z][a-z0-9+.-]*://[^/\s]*\[\[|^host\s*:.*\[\[",
                         line, re.I)]
    if early:
        return [], early
    try:
        requests, errors = gate.parse_request_set(text)
    except ValueError as exc:  # urlsplit on a malformed authority
        return [], [f"cannot parse the flow: {exc}"]
    # Captures sit in the comment lines of a request's block; blocks split on ### exactly as the parser does.
    blocks: list[tuple[int, int, list[tuple[str, str, str]]]] = []
    start, caps = 1, []
    lines = text.split("\n")
    for no, line in enumerate(lines, 1):
        if line.startswith("###"):
            blocks.append((start, no - 1, caps))
            start, caps = no + 1, []
        elif (m := CAPTURE_RE.match(line)):
            caps.append((m.group(1), m.group(2), m.group(3)))
        elif re.match(r"^\s*(?:#|//)\s*@capture\b", line):
            errors.append(f"line {no}: malformed capture; expected `# @capture name = json:path | header:Name | regex:...`")
    blocks.append((start, len(lines), caps))
    for r in requests:
        r["captures"] = next((c for s, e, c in blocks if s <= r["line"] <= e), [])
        parts = urllib.parse.urlsplit(r["url"])
        if "[[" in parts.netloc or "[[" in parts.scheme:
            errors.append(f"{r['name']}: a placeholder in the scheme or host; hosts stay literal")
        used = set(PLACEHOLDER_RE.findall(r["url"]))
        used |= {n for _h, v in r["headers"] for n in PLACEHOLDER_RE.findall(v)}
        used |= set(PLACEHOLDER_RE.findall(r["body"]))
        if any(PLACEHOLDER_RE.search(h) for h, _v in r["headers"]):
            errors.append(f"{r['name']}: a placeholder in a header name")
        r["uses"] = sorted(used)
    return requests, errors


def static_check(requests: list[dict[str, Any]], given: set[str]) -> list[str]:
    known, problems = set(given), []
    for r in requests:
        missing = [n for n in r["uses"] if n not in known]
        if missing:
            problems.append(f"{r['name']}: [[{']], [['.join(missing)}]] is not captured by an earlier request or set by --var")
        known |= {c[0] for c in r["captures"]}
    return problems


def build(args: argparse.Namespace) -> dict[str, Any]:
    scope, _raw, tiers = resolve_scope(args.engagement_dir)
    src = Path(args.requests)
    if not src.is_file():
        raise Refused(f"{src}: file not found")
    data = src.read_bytes()
    if len(data) > authz_replay.MAX_BODY:
        raise Refused(f"{src}: over {authz_replay.MAX_BODY} bytes")
    requests, errors = parse_flow(data.decode("utf-8", errors="replace"))
    if errors:
        raise Refused(f"{src}: " + "; ".join(errors))
    if args.command == "history":
        return {"scope": scope, "tiers": tiers, "src": src, "data": data, "requests": requests}

    problems: list[str] = []
    for r in requests:
        verdict = scope.classify_target(target_of(r["url"]))
        if verdict != "in":
            label = "out_of_scope" if verdict == "out" else "not declared in in_scope"
            problems.append(f"{r['name']}: {r['host']} is {label}")
    if problems:
        raise Refused(f"scope.yaml for {scope.id}: " + "; ".join(problems) + ". Nothing was sent.")
    writes = sum(1 for r in requests if r["method"] not in gate.SAFE_METHODS)
    needed = {2, scope.write_tier} if writes else {2}
    if not needed <= scope.allowed:
        raise Refused(f"engagement {scope.id} allows tiers {sorted(scope.allowed)}; this flow needs {sorted(needed)}")
    if writes and not args.allow_writes:
        raise Refused(f"the flow has {writes} write request(s); pass --allow-writes if that is intended, "
                      f"against the test account's own objects only")
    ok, window = scope.window_status()
    if not ok:
        raise Refused(f"{window} (scope.yaml roe.test_windows)")
    if not args.rate > 0:
        raise Refused("--rate must be above 0")
    if scope.max_rps > 0 and args.rate > scope.max_rps:
        raise Refused(f"--rate {args.rate:g} is over roe.max_requests_per_second {scope.max_rps:g}")
    if bool(args.session) == bool(args.anonymous) or len(args.session or []) > 1:
        raise Refused("a flow runs as one actor: give exactly one --session, or --anonymous")
    sessions = authz_replay.resolve_sessions(args.session or [], args.anonymous, args.auth_template, scope,
                                             min_sessions=1)
    variables: dict[str, str] = {}
    for spec in args.var or []:
        m = VAR_ARG_RE.match(spec)
        if not m:
            raise Refused(f"--var {spec!r}: expected NAME=VALUE")
        variables[m.group(1)] = m.group(2)
    problems = static_check(requests, set(variables))
    if problems:
        raise Refused("; ".join(problems))
    budget_left = None
    if args.plan:
        try:
            budget_left = authz_replay.check_test_plan(args.plan, scope, requests, sessions, float(args.rate), tool="flow")
        except authz_replay.Refused as exc:
            raise Refused(str(exc)) from exc
    strip = set(authz_replay.CREDENTIAL_HEADERS) | {n.lower() for s in sessions for n, _ in s.headers}
    own = {n.lower() for n, _ in sessions[0].headers}
    for r in requests:
        # A credential header filled from a capture (a CSRF token, a token from a login step) is the
        # point of the flow, so it is sent; one the session also sets would be sent twice.
        r["keep"] = {n.lower() for n, v in r["headers"] if PLACEHOLDER_RE.search(v)}
        clash = r["keep"] & own
        if clash:
            raise Refused(f"{r['name']}: header {', '.join(sorted(clash))} comes from a capture and from the session; "
                          f"run the flow --anonymous if it logs in itself")
    return {"scope": scope, "tiers": tiers, "src": src, "data": data, "sha256": hashlib.sha256(data).hexdigest(),
            "requests": requests, "session": sessions[0], "variables": variables, "writes": writes,
            "rate": float(args.rate), "plan": args.plan, "budget_left": budget_left, "strip": strip,
            "user_agent": scope.required_ua}


def describe(fp: dict[str, Any]) -> list[str]:
    s, sess = fp["scope"], fp["session"]
    lines = [f"engagement {s.id}; flow {fp['src']} sha256 {fp['sha256'][:12]}; as {sess.name}"
             + (f" ({sess.credential})" if sess.credential else ""),
             f"{len(fp['requests'])} request(s), {fp['writes']} write(s), at {fp['rate']:g}/s; hosts in scope: "
             + ", ".join(sorted({r['host'] for r in fp['requests']}))]
    for i, r in enumerate(fp["requests"], 1):
        caps = ", ".join(f"{n} <- {k}:{e}" for n, k, e in r["captures"])
        lines.append(f"  {i:02d} {r['method']} {r['url']}" + (f"   uses {', '.join(r['uses'])}" if r["uses"] else "")
                     + (f"   captures {caps}" if caps else ""))
    if fp["user_agent"]:
        lines.append(f"User-Agent carries {fp['user_agent']!r}")
    if fp["plan"]:
        lines.append(f"plan {fp['plan']}: approved, unchanged, envelope covers this flow"
                     + (f"; {fp['budget_left']} request(s) of its budget left after it" if fp["budget_left"] is not None else ""))
    return lines


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------

def substitute(text: str, values: dict[str, str]) -> str:
    return PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], text)


def extract(kind: str, expr: str, resp: dict[str, Any]) -> str | None:
    if kind == "header":
        return next((v for n, v in resp["headers"] if n.lower() == expr.strip().lower()), None)
    body = resp["body"].decode("utf-8", errors="replace")
    if kind == "regex":
        try:
            m = re.search(expr, body)
        except re.error:
            return None
        return (m.group(1) if m.re.groups else m.group(0)) if m else None
    try:
        node: Any = json.loads(body)
    except json.JSONDecodeError:
        return None
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", expr.strip()):
        if part.startswith("["):
            idx = int(part[1:-1])
            node = node[idx] if isinstance(node, list) and idx < len(node) else None
        else:
            node = node.get(part) if isinstance(node, dict) else None
        if node is None:
            return None
    return node if isinstance(node, str) else json.dumps(node)


def redact(text: str, captured: dict[str, str]) -> str:
    for name, value in sorted(captured.items(), key=lambda kv: -len(kv[1])):
        if len(value) >= 4:
            text = text.replace(value, f"<captured:{name}>")
    return text


def run_dir(fp: dict[str, Any]) -> tuple[Path, Path]:
    """(flow directory, new run directory). The recording is filed by content hash, never overwritten."""
    scope = fp["scope"]
    name = SLUG_RE.sub("-", fp["src"].stem)[:48] or "flow"
    base = inside_engagement(scope, Path("evidence") / "flows" / name)
    rec = base / "recordings" / f"{fp['sha256'][:12]}.http"
    rec.parent.mkdir(parents=True, exist_ok=True)
    if not rec.exists():
        rec.write_bytes(fp["data"])
    elif hashlib.sha256(rec.read_bytes()).hexdigest() != fp["sha256"]:
        raise Refused(f"{rec} exists with other content; it is never overwritten. Nothing was sent.")
    runs = base / "runs"
    runs.mkdir(exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for _ in range(100):
        nums = [int(m.group(1)) for p in runs.iterdir() if (m := re.match(r"^v(\d{3,})-", p.name))]
        d = runs / f"v{(max(nums) + 1) if nums else 1:03d}-{stamp}"
        try:
            d.mkdir()
            return base, d
        except FileExistsError:
            continue
    raise Refused("could not allocate a run version")


def charge_plan(fp: dict[str, Any], d: Path) -> None:
    hunt_db, db = open_db(fp["scope"])
    try:
        db.plan_sent(fp["plan"], len(fp["requests"]), actor="cli", reserve=True,
                     event=f"flow run: {len(fp['requests'])} request(s) charged to the plan", artifact=rel(fp["scope"], d))
    except (hunt_db.CliError, sqlite3.Error) as exc:
        raise Refused(f"--plan {fp['plan']}: {exc}. Nothing was sent.") from exc
    finally:
        db.conn.close()


def write_exchange(path: Path, idx: int, r: dict[str, Any], headers: list[tuple[str, str]], body: bytes,
                   resp: dict[str, Any], fp: dict[str, Any], captured: dict[str, str], url: str, sent_at: str) -> None:
    sess = fp["session"]
    head = [f"# flow {fp['scope'].id}: step {idx:02d} {r['name']}, session {sess.name}", f"# sent {sent_at}, {resp['ms']} ms",
            f"{r['method']} {url}"]
    head += [f"{n}: {v}" for n, v in authz_replay.redact_headers(headers, sess, fp["strip"])]
    tail = ["", "# response"]
    if resp["status"] == 0:
        tail.append(f"(no response: {resp['error']})")
    else:
        tail.append(f"HTTP {resp['status']} {resp['reason']}".rstrip())
        tail += [f"{n}: {v}" for n, v in authz_replay.redact_headers(resp["headers"], sess, fp["strip"])]
    text = ("\n".join(head) + "\n\n" + body.decode("utf-8", errors="replace") + "\n" + "\n".join(tail) + "\n\n"
            + resp["body"].decode("utf-8", errors="replace"))
    path.write_text(redact(text, captured), encoding="utf-8")


def run(fp: dict[str, Any], send=authz_replay.send) -> dict[str, Any]:
    base, d = run_dir(fp)
    if fp["plan"]:
        charge_plan(fp, d)
    sess = fp["session"]
    opener = urllib.request.build_opener(authz_replay._NoRedirect(),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    values = dict(fp["variables"])
    captured: dict[str, str] = {}
    steps: list[dict[str, Any]] = []
    stop = None
    interval, next_at = 1.0 / fp["rate"], time.monotonic()
    for idx, r in enumerate(fp["requests"], 1):
        req = {**r, "url": substitute(r["url"], values), "body": substitute(r["body"], values),
               "headers": [(n, substitute(v, values)) for n, v in r["headers"]]}
        if not any(n.lower() == "user-agent" for n, _ in req["headers"]):
            req["headers"].append(("User-Agent", DEFAULT_UA))
        if urllib.parse.urlsplit(req["url"]).hostname != r["host"]:
            stop = f"step {idx}: a substituted value changed the host; stopped"
            break
        time.sleep(max(0.0, next_at - time.monotonic()))
        next_at = time.monotonic() + interval
        shim = authz_replay.Plan(fp["scope"], [], [sess], fp["strip"] - r["keep"], fp["rate"], fp["user_agent"],
                                 fp["sha256"], 0)
        headers, body = authz_replay.build_request(req, sess, shim)
        sent_at = gate.now_iso()
        resp = send(opener, req, headers, body)
        new: dict[str, dict[str, Any]] = {}
        missing = []
        for name, kind, expr in r["captures"]:
            value = extract(kind, expr, resp)
            if value is None:
                missing.append(f"{name} ({kind}:{expr})")
                continue
            values[name] = captured[name] = value
            new[name] = {"sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(), "length": len(value)}
        slug = SLUG_RE.sub("-", r["name"])[:48]
        write_exchange(d / f"{idx:02d}-{slug}.txt", idx, r, headers, body, resp, fp, captured, req["url"], sent_at)
        steps.append({"index": idx, "name": r["name"], "method": r["method"], "url": redact(req["url"], captured),
                      "status": resp["status"], "ms": resp["ms"], "bytes": len(resp["body"]), "error": resp["error"],
                      "sha256": hashlib.sha256(resp["body"]).hexdigest(), "captured": new,
                      "evidence": f"{idx:02d}-{slug}.txt"})
        if resp["status"] == 0:
            stop = f"step {idx}: no response ({resp['error']})"
        elif resp["status"] == 429:
            stop = f"step {idx}: 429 rate limited"
        elif missing:
            stop = f"step {idx}: capture failed: {', '.join(missing)}"
        if stop:
            break
    summary = {"tool": "flow", "engagement": fp["scope"].id, "plan": fp["plan"], "flow": str(fp["src"]),
               "recording": rel(fp["scope"], base / "recordings" / f"{fp['sha256'][:12]}.http"),
               "sha256": fp["sha256"], "session": {"name": sess.name, "credential": sess.credential},
               "rate_per_second": fp["rate"], "finished_at": gate.now_iso(), "completed": stop is None,
               "stop": stop, "steps": steps}
    (d / "results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (d / "summary.md").write_text(render(summary) + "\n", encoding="utf-8")
    record(fp, summary, d)
    return {**summary, "evidence": rel(fp["scope"], d)}


def record(fp: dict[str, Any], summary: dict[str, Any], d: Path) -> None:
    scope = fp["scope"]
    hunt_db, db = open_db(scope)
    try:
        db.begin()
        try:
            db.event("cli", f"flow {fp['src'].stem}: {len(summary['steps'])}/{len(fp['requests'])} step(s), "
                            + ("completed" if summary["completed"] else summary["stop"]),
                     ref=fp["plan"] or fp["src"].stem, artifact=rel(scope, d / "results.json"))
            if fp["plan"]:
                for s in summary["steps"]:
                    db.conn.execute("INSERT INTO tests(plan_id, request_path, response_path, verdict, notes, sent_at) "
                                    "VALUES (?, ?, ?, 'review', ?, ?)",
                                    (fp["plan"], rel(scope, d / s["evidence"]), rel(scope, d / s["evidence"]),
                                     f"flow step {s['index']} {s['method']} {s['name']}: {s['status']}", hunt_db.now_iso()))
            db.commit()
        except Exception:
            db.rollback()
            raise
    finally:
        db.conn.close()


def render(summary: dict[str, Any]) -> str:
    lines = [f"# flow: {summary['engagement']}", "",
             f"Recording `{summary['recording']}`, as {summary['session']['name']}, {summary['rate_per_second']:g} requests/s"
             + (f", under plan {summary['plan']}" if summary.get("plan") else "") + ".", "",
             "| # | request | status | captured |", "|---|---|---|---|"]
    for s in summary["steps"]:
        caps = ", ".join(f"{n} (len {c['length']})" for n, c in s["captured"].items())
        lines.append(f"| {s['index']} | {s['method']} {s['name']} | {s['status'] or 'error'} | {caps} |")
    lines += ["", "Completed." if summary["completed"] else f"Stopped: {summary['stop']}.", ""]
    return "\n".join(lines)


def history(fp: dict[str, Any]) -> dict[str, Any]:
    scope = fp["scope"]
    name = SLUG_RE.sub("-", fp["src"].stem)[:48] or "flow"
    base = scope.path / "evidence" / "flows" / name
    recs = sorted(p.name for p in (base / "recordings").glob("*.http")) if (base / "recordings").is_dir() else []
    runs = []
    for p in sorted((base / "runs").iterdir()) if (base / "runs").is_dir() else []:
        f = p / "results.json"
        if f.is_file():
            s = json.loads(f.read_text(encoding="utf-8"))
            runs.append({"run": p.name, "recording": Path(s["recording"]).name, "completed": s["completed"],
                         "stop": s["stop"], "steps": len(s["steps"])})
    current = hashlib.sha256(fp["data"]).hexdigest()[:12] + ".http"
    return {"flow": name, "current": current, "current_recorded": current in recs, "recordings": recs, "runs": runs}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    for name, text in (("check", "validate the flow, scope, and placeholders; send nothing"),
                       ("run", "send the flow in order and record a new version"),
                       ("history", "list the recordings and runs of a flow")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--requests", required=True, help="the flow, a request set in .http format")
        p.add_argument("--engagement-dir", help="engagement directory (default: SEC_ENGAGEMENT or engagements/.current)")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "history":
            continue
        p.add_argument("--session", action="append", metavar="NAME=CREDENTIAL",
                       help="the test account: NAME and a scope.yaml credentials entry with location env:VAR")
        p.add_argument("--anonymous", action="store_true", help="run with no credentials")
        p.add_argument("--var", action="append", metavar="NAME=VALUE", help="a starting value for [[NAME]]")
        p.add_argument("--rate", type=float, default=1.0, help="requests per second (default 1)")
        p.add_argument("--allow-writes", action="store_true", help="permit POST, PUT, and PATCH requests")
        p.add_argument("--auth-template", default=authz_replay.DEFAULT_TEMPLATE,
                       help=f"header for a bare token (default {authz_replay.DEFAULT_TEMPLATE!r})")
        p.add_argument("--plan", metavar="P-NNN", help="approved plan whose envelope must cover this flow")
    args = ap.parse_args(argv)

    try:
        fp = build(args)
        if args.command == "history":
            h = history(fp)
            text = "\n".join([f"flow {h['flow']}: current recording {h['current']}"
                              + ("" if h["current_recorded"] else " (not run yet)")]
                             + [f"  recording {r}" for r in h["recordings"]]
                             + [f"  {r['run']}: {r['recording']}, {r['steps']} step(s), "
                                + ("completed" if r["completed"] else r["stop"]) for r in h["runs"]])
            emit(args.json, h, text)
            return 0
        if args.command == "check":
            emit(args.json, {"requests": len(fp["requests"]), "writes": fp["writes"], "sha256": fp["sha256"],
                             "plan": fp["plan"], "sent": False}, "\n".join(describe(fp) + ["check passed; nothing was sent"]))
            return 0
        require_gate_sees("flow", argv, "flow", 2, fp["tiers"])
        if not args.json:
            print("\n".join(describe(fp)))
        result = run(fp)
        emit(args.json, result, render(result) + f"evidence: {fp['scope'].path / result['evidence']}")
    except (Refused, authz_replay.Refused) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
