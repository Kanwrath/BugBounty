#!/usr/bin/env python3
"""Out-of-band callbacks on the operator's own interactsh server, correlated to the requests that caused them.

    python scripts/hunt/oob.py [--engagement-dir DIR] [--json] token --base HOST --ref REF [--plan P-NNN]
                               [--count N] [--dry-run]
    python scripts/hunt/oob.py [--engagement-dir DIR] [--json] command --server HOST [--out FILE] [--poll SECONDS]
    python scripts/hunt/oob.py [--engagement-dir DIR] [--json] ingest [FILE] [--dry-run]

token    allocate a unique DNS label per payload in hunt.db (oob_tokens) and
         print the callback host <label>.<base>. --base is the payload host
         interactsh-client printed, or any name under it, and must sit under
         roe.oob_domains; a public callback service is refused. --ref names
         the request that will carry it (T-012/orders-3, say).
command  print the interactsh-client command that polls your server and
         appends interactions as JSON lines to FILE (default oob/interactions.jsonl).
         You run it, in the background, where the gate sees it (Tier 1).
ingest   read new lines of that file (lines read before are skipped), match
         each interaction's labels to tokens, count the hit on the token,
         and log an event naming the request. Uncorrelated callbacks are
         listed, not dropped: a scanner or a resolver may have found the name.

An interaction is an indicator, not a finding: record the request that
carried the token and the callback (protocol, source address, time) as
evidence. oob.py itself is Tier 0 and never contacts a target or the server.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import Refused, emit, gate_preview, inside_engagement, open_db, rel, resolve_scope  # noqa: E402

LABEL_RE = re.compile(r"(?<![a-z0-9])(h[a-z0-9]{11})(?![a-z0-9])")
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:-]{0,79}$")
HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
PLAN_RE = re.compile(r"^P-\d{3,}$")
DEFAULT_OUT = "oob/interactions.jsonl"
STATE = "oob/ingested.json"
MAX_COUNT = 50


def host_of(value: str) -> str:
    v = value.strip().lower()
    if "://" in v:
        v = urllib.parse.urlsplit(v).hostname or ""
    return v.rstrip(".")


def require_oob_host(scope: Any, value: str, flag: str) -> str:
    host = host_of(value)
    if not HOST_RE.match(host):
        raise Refused(f"{flag} {value!r}: expected a hostname")
    if not scope.oob:
        raise Refused("scope.yaml roe.oob_domains is empty; out-of-band payloads need your own callback domain")
    if not any(host == d or host.endswith("." + d) for d in scope.oob):
        raise Refused(f"{flag} {host} is not under roe.oob_domains ({', '.join(scope.oob)}); "
                      f"public or shared callback services are never used (shared-rules section 2)")
    return host


def cmd_token(args: argparse.Namespace, scope: Any, tiers: dict[str, Any]) -> dict[str, Any]:
    base = require_oob_host(scope, args.base, "--base")
    if not REF_RE.match(args.ref):
        raise Refused(f"--ref {args.ref!r}: letters, digits, and _ . / : - only, up to 80 characters")
    if not 1 <= args.count <= MAX_COUNT:
        raise Refused(f"--count must be 1 to {MAX_COUNT}")
    hunt_db, db = open_db(scope, readonly=args.dry_run)
    try:
        if args.plan:
            if not PLAN_RE.match(args.plan):
                raise Refused(f"--plan {args.plan!r}: expected a plan id such as P-001")
            try:
                check = db.plan_check(args.plan)
            except hunt_db.CliError as exc:
                raise Refused(f"--plan {args.plan}: {exc}") from exc
            if not check["ok"]:
                raise Refused(f"--plan {args.plan}: {check.get('reason')}")
            if not check["envelope"].get("oob"):
                raise Refused(f"--plan {args.plan}: envelope oob is false; the plan does not cover callback payloads")
        if args.dry_run:
            return {"written": False, "base": base, "ref": args.ref, "plan": args.plan, "count": args.count,
                    "example": f"h<11 random characters>.{base}"}
        db.init(None)  # brings an older hunt.db up to the schema with oob_tokens
        tokens = []
        for _ in range(args.count):
            row = db.oob_token_add(base, args.ref, args.plan)
            tokens.append({"label": row["label"], "host": f"{row['label']}.{base}", "ref": args.ref,
                           "plan": args.plan})
    finally:
        db.conn.close()
    return {"written": True, "tokens": tokens}


def cmd_command(args: argparse.Namespace, scope: Any, tiers: dict[str, Any]) -> dict[str, Any]:
    server = require_oob_host(scope, args.server, "--server")
    out = inside_engagement(scope, args.out, "--out")
    if not 1 <= args.poll <= 300:
        raise Refused("--poll must be 1 to 300 seconds")
    argv = ["interactsh-client", "-server", f"https://{server}", "-json", "-o", out.as_posix(),
            "-poll-interval", str(args.poll)]
    cmd = shlex.join(argv)
    decision, why = gate_preview(cmd, tiers)
    return {"command": cmd, "out": rel(scope, out), "gate": decision, "gate_reason": why,
            "note": "If your server needs an auth token, interactsh-client takes it with -token; that puts the "
                    "token in the command the gate logs (approvals.log). Prefer a server reachable only from "
                    "your test host, or rotate the token after the engagement."}


def load_state(scope: Any) -> dict[str, int]:
    f = scope.path / STATE
    try:
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {}
    except json.JSONDecodeError:
        return {}


def summary_of(row: dict[str, Any]) -> str:
    proto = str(row.get("protocol") or "?")
    src = str(row.get("remote-address") or row.get("remote_address") or "?")
    at = str(row.get("timestamp") or "?")
    extra = f" {row['q-type']}" if row.get("q-type") else ""
    return f"{proto}{extra} from {src} at {at}"


def cmd_ingest(args: argparse.Namespace, scope: Any, tiers: dict[str, Any]) -> dict[str, Any]:
    f = inside_engagement(scope, args.file or DEFAULT_OUT, "FILE")
    if not f.is_file():
        raise Refused(f"{f} not found; run the interactsh-client command from `oob.py command` first")
    key = rel(scope, f)
    state = load_state(scope)
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    start = int(state.get(key, 0))
    if start > len(lines):
        start = 0  # the file was replaced; read it again
    new = lines[start:]
    hunt_db, db = open_db(scope, readonly=args.dry_run)
    correlated: list[dict[str, Any]] = []
    uncorrelated: list[dict[str, Any]] = []
    try:
        if not args.dry_run:
            db.init(None)
            db.begin()
        try:
            known = {r["label"]: dict(r) for r in db.conn.execute("SELECT * FROM oob_tokens")} \
                if db.conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'oob_tokens'").fetchone() else {}
            for line in new:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict):
                    continue
                text = " ".join(str(row.get(k) or "") for k in ("full-id", "unique-id", "raw-request")).lower()
                labels = sorted({m for m in LABEL_RE.findall(text) if m in known})
                summary = summary_of(row)
                digest = hashlib.sha256(line.encode("utf-8")).hexdigest()[:16]
                if not labels:
                    uncorrelated.append({"summary": summary, "full_id": row.get("full-id"), "line_sha256": digest})
                    continue
                for label in labels:
                    tok = known[label]
                    correlated.append({"label": label, "ref": tok["ref"], "plan": tok["plan_id"], "summary": summary,
                                       "line_sha256": digest})
                    if not args.dry_run:
                        db.oob_hit(label, str(row.get("timestamp") or hunt_db.now_iso()), summary)
            if not args.dry_run:
                db.commit()
        except Exception:
            if not args.dry_run:
                db.rollback()
            raise
    finally:
        db.conn.close()
    if not args.dry_run:
        if correlated:
            out = scope.path / "oob" / "correlations.jsonl"
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("a", encoding="utf-8") as fh:
                for c in correlated:
                    fh.write(json.dumps({**c, "source": key}) + "\n")
        state[key] = len(lines)
        sf = scope.path / STATE
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return {"file": key, "new_lines": len(new), "correlated": correlated, "uncorrelated": uncorrelated,
            "written": not args.dry_run}


def render(cmd: str, r: dict[str, Any]) -> str:
    if cmd == "token":
        if not r["written"]:
            return f"dry run: would allocate {r['count']} label(s) like {r['example']} for {r['ref']}"
        return "\n".join(f"{t['host']}  ({t['ref']}{', plan ' + t['plan'] if t['plan'] else ''})" for t in r["tokens"])
    if cmd == "command":
        return (f"gate preview: {r['gate']}. Run it in the background, as written:\n  {r['command']}\n"
                f"then: python scripts/hunt/oob.py ingest {r['out']}\nnote: {r['note']}")
    lines = [f"{r['file']}: {r['new_lines']} new line(s), {len(r['correlated'])} correlated, "
             f"{len(r['uncorrelated'])} uncorrelated"]
    lines += [f"  {c['ref']} <- {c['summary']} (token {c['label']})" for c in r["correlated"]]
    lines += [f"  uncorrelated: {u['summary']} ({u['full_id']})" for u in r["uncorrelated"]]
    if not r["written"]:
        lines.append("dry run: nothing written")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement-dir", help="engagement directory (default: SEC_ENGAGEMENT or engagements/.current)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("token", help="allocate callback hosts for payloads")
    p.add_argument("--base", required=True, help="payload host from interactsh-client, under roe.oob_domains")
    p.add_argument("--ref", required=True, help="the request that will carry the token")
    p.add_argument("--plan", help="approved plan whose envelope allows oob")
    p.add_argument("--count", type=int, default=1, help=f"labels to allocate (1 to {MAX_COUNT})")
    p.add_argument("--dry-run", action="store_true", help="check the base and plan; allocate nothing")
    p = sub.add_parser("command", help="print the interactsh-client polling command")
    p.add_argument("--server", required=True, help="your interactsh server, under roe.oob_domains")
    p.add_argument("--out", default=DEFAULT_OUT, help=f"interactions file inside the engagement (default {DEFAULT_OUT})")
    p.add_argument("--poll", type=int, default=5, help="poll interval in seconds (default 5)")
    p = sub.add_parser("ingest", help="correlate new interactions to tokens")
    p.add_argument("file", nargs="?", help=f"interactions file inside the engagement (default {DEFAULT_OUT})")
    p.add_argument("--dry-run", action="store_true", help="show the correlation; write nothing")
    args = ap.parse_args(argv)

    try:
        scope, _raw, tiers = resolve_scope(args.engagement_dir)
        fn = {"token": cmd_token, "command": cmd_command, "ingest": cmd_ingest}[args.cmd]
        result = fn(args, scope, tiers)
        emit(args.json, result, render(args.cmd, result))
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
