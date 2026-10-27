#!/usr/bin/env python3
"""Score assets in hunt.db by return on investment, so testing starts where it pays.

    python scripts/hunt/roi.py [--engagement-dir DIR] [--json] score [--dry-run] [--host HOST ...]
                               [--weights FILE] [--program FILE]
    python scripts/hunt/roi.py [--engagement-dir DIR] [--json] explain HOST [--weights FILE] [--program FILE]

score     compute roi_score and roi_breakdown for every asset (or the --host
          ones) and write them through hunt.db in one transaction;
          --dry-run prints the same table and writes nothing
explain   the breakdown for one asset, computed now, written nowhere

Weights live in conventions/roi-weights.json (ars0n-framework-v2 Wildcard
factors plus bounty factors). An asset scores from its status code, title,
host name, technologies, recon signals (tech entries 'signal:<name>' from
recon.py ingest), endpoints, object-id parameters, and authentication
surface, multiplied by its eligibility, maximum severity, and payout, minus a
dedupe penalty for reports already disclosed against it.

Program data (--program, default intel/program.json when it exists) is read
for two keys only, so program-analyst can write more without breaking this:

    {"assets": {"api.shop.test": {"payout_max": 5000, "max_severity": "critical", "eligibility": "bounty"}},
     "disclosed": [{"asset": "api.shop.test", "title": "..."}]}

Scope: an asset scores 0 unless both hunt.db and scope.yaml say it is in
scope; a disagreement is reported. Local only (Tier 0): reads hunt.db,
scope.yaml, and the weights; never contacts a target.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import REPO_ROOT, Refused, emit, inside_engagement, open_db, resolve_scope, scope_status  # noqa: E402

DEFAULT_WEIGHTS = REPO_ROOT / "conventions" / "roi-weights.json"
REQUIRED_POINTS = {"tls_issue", "endpoint", "endpoint_cap", "tech", "tech_cap", "missing_security_headers",
                   "dynamic_content", "error_page", "server_error", "auth_surface", "object_id_param",
                   "object_id_param_cap", "keyword", "keyword_cap"}


def load_weights(path: Path) -> dict[str, Any]:
    try:
        w = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Refused(f"weights {path}: {exc}") from exc
    missing = REQUIRED_POINTS - set((w.get("points") or {}))
    if missing:
        raise Refused(f"weights {path}: points is missing {', '.join(sorted(missing))}")
    bad = [k for k, v in w["points"].items() if not isinstance(v, (int, float)) or v < 0]
    if bad:
        raise Refused(f"weights {path}: points must be numbers at or above 0: {', '.join(bad)}")
    for key in ("signals", "keywords", "multipliers", "dedupe"):
        if key not in w:
            raise Refused(f"weights {path}: {key} is missing")
    return w


def load_program(scope: Any, path: str | None) -> dict[str, Any]:
    if path:
        p = inside_engagement(scope, path, "--program")
        if not p.is_file():
            raise Refused(f"--program {p}: file not found")
    else:
        p = scope.path / "intel" / "program.json"
        if not p.is_file():
            return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise Refused(f"{p}: {exc}") from exc
    return data if isinstance(data, dict) else {}


def _json_list(text: str | None) -> list[Any]:
    try:
        v = json.loads(text) if text else []
    except json.JSONDecodeError:
        return []
    return v if isinstance(v, list) else []


def score_asset(asset: dict[str, Any], endpoints: list[dict[str, Any]], weights: dict[str, Any],
                program: dict[str, Any], yaml_status: str) -> dict[str, Any]:
    """roi_score and its breakdown for one asset row."""
    host = asset["host"]
    db_status = asset["scope_status"]
    if db_status != "in" or yaml_status != "in":
        why = f"hunt.db says {db_status}, scope.yaml says {yaml_status}"
        return {"score": 0.0, "breakdown": {"excluded": why}}

    pts, w = weights["points"], weights
    parts: dict[str, float] = {}
    tech = [str(t) for t in _json_list(asset.get("tech"))]
    signals = {t.split(":", 1)[1].lower() for t in tech if t.lower().startswith("signal:")}
    stack = [t for t in tech if not t.lower().startswith("signal:")]

    for name in ("tls_issue", "missing_security_headers", "dynamic_content"):
        hits = signals & {s.lower() for s in w["signals"].get(name, [])}
        if hits:
            parts[name] = pts[name] * (len(hits) if name == "tls_issue" else 1)
    if stack:
        parts["tech"] = min(pts["tech"] * len(stack), pts["tech_cap"])
    status = asset.get("status_code")
    if status == 404:
        parts["error_page"] = pts["error_page"]
    elif isinstance(status, int) and status >= 500:
        parts["server_error"] = pts["server_error"]
    if endpoints:
        parts["endpoints"] = min(pts["endpoint"] * len(endpoints), pts["endpoint_cap"])
    if status in (401, 403) or any(e.get("auth_required") == "yes" for e in endpoints):
        parts["auth_surface"] = pts["auth_surface"]
    oid = sum(len(_json_list(e.get("object_id_params"))) for e in endpoints)
    if oid:
        parts["object_id_params"] = min(pts["object_id_param"] * oid, pts["object_id_param_cap"])
    words = set(re.split(r"[^a-z0-9]+", f"{host} {asset.get('title') or ''}".lower()))
    kw = sorted(words & {k.lower() for k in w["keywords"]})
    if kw:
        parts["keywords"] = min(pts["keyword"] * len(kw), pts["keyword_cap"])

    prog_asset = (program.get("assets") or {}).get(host) or {}
    disclosed = sum(1 for d in (program.get("disclosed") or []) if isinstance(d, dict)
                    and str(d.get("asset", "")).lower() == host)
    dedupe = min(w["dedupe"]["per_disclosed_report"] * disclosed, w["dedupe"]["cap"])

    m = w["multipliers"]
    elig = prog_asset.get("eligibility") or asset.get("eligibility") or "unknown"
    elig_x = float(m["eligibility"].get(elig, m["eligibility"].get("unknown", 0.6)))
    sev = str(prog_asset.get("max_severity") or asset.get("max_severity") or "").lower()
    sev_x = float(m["max_severity"].get(sev, m["max_severity_default"]))
    pay = prog_asset.get("payout_max")
    pay_x = 1.0
    if isinstance(pay, (int, float)) and pay > 0:
        pm = m["payout"]
        pay_x = max(pm["min"], min(pm["max"], math.sqrt(pay / pm["reference"])))

    raw = sum(parts.values())
    score = round(max(0.0, (raw - dedupe) * elig_x * sev_x * pay_x), 1)
    breakdown: dict[str, Any] = {"points": parts, "raw": raw, "dedupe": -dedupe,
                                 "eligibility": [elig, elig_x], "max_severity": [sev or "unset", sev_x],
                                 "payout": [pay, round(pay_x, 3)]}
    if kw:
        breakdown["keyword_hits"] = kw
    if disclosed:
        breakdown["disclosed_reports"] = disclosed
    return {"score": score, "breakdown": breakdown}


def compute(db: Any, scope: Any, weights: dict[str, Any], program: dict[str, Any],
            hosts: list[str] | None) -> list[dict[str, Any]]:
    rows = [dict(r) for r in db.conn.execute("SELECT * FROM assets ORDER BY host")]
    if hosts:
        wanted = {h.lower() for h in hosts}
        unknown = wanted - {r["host"] for r in rows}
        if unknown:
            raise Refused(f"not in hunt.db assets: {', '.join(sorted(unknown))}")
        rows = [r for r in rows if r["host"] in wanted]
    results = []
    for r in rows:
        eps = [dict(e) for e in db.conn.execute("SELECT * FROM endpoints WHERE asset_id = ?", (r["id"],))]
        yaml_status = scope_status(scope, r["host"])
        res = score_asset(r, eps, weights, program, yaml_status)
        res.update({"host": r["host"], "scope_status": r["scope_status"], "scope_yaml": yaml_status,
                    "previous": r["roi_score"]})
        results.append(res)
    results.sort(key=lambda x: (-x["score"], x["host"]))
    return results


def render(results: list[dict[str, Any]]) -> str:
    lines = [f"{'score':>7}  {'was':>7}  host"]
    for r in results:
        was = "-" if r["previous"] is None else f"{r['previous']:g}"
        note = f"  ({r['breakdown']['excluded']})" if "excluded" in r["breakdown"] else ""
        lines.append(f"{r['score']:>7g}  {was:>7}  {r['host']}{note}")
    mismatched = [r["host"] for r in results if r["scope_status"] != r["scope_yaml"]]
    if mismatched:
        lines.append(f"scope disagreement (hunt.db vs scope.yaml) for: {', '.join(mismatched)}; "
                     f"fix with `db.py asset set HOST --scope-status ...`")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement-dir", help="engagement directory (default: SEC_ENGAGEMENT or engagements/.current)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (("score", "score assets and write the scores to hunt.db"),
                       ("explain", "show one asset's breakdown")):
        p = sub.add_parser(name, help=text)
        if name == "explain":
            p.add_argument("host")
        else:
            p.add_argument("--host", action="append", help="score only this asset (repeatable)")
            p.add_argument("--dry-run", action="store_true", help="print the scores; write nothing")
        p.add_argument("--weights", default=str(DEFAULT_WEIGHTS), help="weights file (default conventions/roi-weights.json)")
        p.add_argument("--program", help="program profile JSON inside the engagement (default intel/program.json)")
    args = ap.parse_args(argv)

    try:
        scope, _raw, _tiers = resolve_scope(args.engagement_dir)
        weights = load_weights(Path(args.weights))
        program = load_program(scope, args.program)
        write = args.cmd == "score" and not args.dry_run
        _hunt_db, db = open_db(scope, readonly=not write)
        try:
            hosts = [args.host] if args.cmd == "explain" else args.host
            results = compute(db, scope, weights, program, hosts)
            if args.cmd == "explain":
                r = results[0]
                emit(args.json, r, json.dumps(r, indent=2, default=str))
                return 0
            if write:
                db.begin()
                try:
                    for r in results:
                        db.asset_upsert({"host": r["host"], "roi_score": r["score"], "roi_breakdown": r["breakdown"]})
                    db.event("cli", f"roi.py scored {len(results)} asset(s)")
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
            emit(args.json, {"written": write, "results": results},
                 render(results) + ("" if write else "\ndry run: nothing written"))
        finally:
            db.conn.close()
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
