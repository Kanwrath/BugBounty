#!/usr/bin/env python3
"""Map routes, parameters, GraphQL operations, and secret locations from saved JavaScript bundles.

    python scripts/hunt/jsmap.py [--engagement-dir DIR] [--json] extract PATH [PATH ...]
                                 [--base-url URL] [--write]

PATH is a saved bundle (.js, .mjs, .cjs), a source map (.map, read through
its sourcesContent), a saved HTML page, or a directory of them, relative to
the engagement directory or absolute inside it (evidence/ is the usual place). Nothing is fetched: save
bundles first with a gated tool (Burp, curl), then map them here.

Found:

  routes      absolute URLs and path literals ("/api/v1/orders", `/users/${id}`),
              with the method when the call site shows one (fetch method:,
              axios.post, xhr.open("PUT", ...)); template and :name segments
              become {name} and are marked as object-id parameters
  params      query string names and URLSearchParams append/set/get names
  graphql     query, mutation, and subscription operation names
  secrets     where something credential-shaped sits: file, line, type,
              sha256, and length. Never the value; check it by hand and
              treat any live credential under shared-rules section 5.

Relative routes need --base-url to know their host. Without --write the
result is printed only. With --write, endpoints on in-scope hosts go into
hunt.db; hosts that are out of scope, third party, or undeclared are recorded
as assets with that scope status and never given endpoints; secret locations
become notes (topic secret-location). Local only (Tier 0): never contacts a
target.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import Refused, emit, inside_engagement, open_db, rel, resolve_scope, scope_status  # noqa: E402

EXTENSIONS = {".js", ".mjs", ".cjs", ".map", ".html", ".htm"}
MAX_FILE = 20 * 1024 * 1024
MAX_FILES = 2000
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
STATIC_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|scss|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|map|"
                        r"js|mjs|cjs|html?|txt|pdf|zip)$", re.I)

QUOTED = re.compile(r"""(["'`])((?:https?:)?/[^"'`\s<>\\]{1,300}?)\1""")
# `${API_BASE}/orders/${id}`: a template that starts with a base variable.
BASE_TEMPLATE = re.compile(r"`\$\{[^}`]{1,60}\}(/[^`\s]{1,300}?)`")
CALL_RE = [
    # fetch("/x", {method: "POST"}) -- method optional
    re.compile(r"""\bfetch\(\s*(["'`])([^"'`\s]{1,300})\1\s*(?:,\s*\{[^{}]{0,300}?\bmethod\s*:\s*["'](\w+)["'])?""", re.I),
    # axios.post("/x") / http.get(`/x`) / this.api.put('/x')
    re.compile(r"""\b(?:axios|http|https|api|client|request|\$http|\$axios)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*(["'`])([^"'`\s]{1,300})\2""", re.I),
    # xhr.open("PUT", "/x")
    re.compile(r"""\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*(["'`])([^"'`\s]{1,300})\2""", re.I),
]
SEARCH_PARAM_RE = re.compile(r"""\.(?:append|set|get|has)\(\s*["']([A-Za-z_][A-Za-z0-9_.\[\]-]{0,63})["']""")
GRAPHQL_RE = re.compile(r"\b(query|mutation|subscription)\s+([A-Z_a-z][A-Za-z0-9_]{1,80})\s*[({]")
OPNAME_RE = re.compile(r"""\boperationName\s*[:=]\s*["']([A-Za-z_][A-Za-z0-9_]{1,80})["']""")
TEMPLATE_VAR = re.compile(r"\$\{([^}]{1,80})\}")
COLON_VAR = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)")
BRACE_VAR = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
ID_SEGMENT = re.compile(r"^(?:\d{2,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)

# Credential shapes. The value is hashed and measured, never stored or printed.
SECRET_RE = [
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe-secret-key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}\b")),
    ("stripe-publishable-key", re.compile(r"\bpk_live_[0-9A-Za-z]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----")),
    ("assigned-secret", re.compile(r"""\b(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{8,200})["']""", re.I)),
]


def collect_files(scope: Any, paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = inside_engagement(scope, raw, "PATH")
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in EXTENSIONS)
        elif p.is_file():
            files.append(p)
        else:
            raise Refused(f"{raw}: not found")
    if len(files) > MAX_FILES:
        raise Refused(f"{len(files)} files is over the limit of {MAX_FILES}; map a narrower directory")
    return files


def sources_of(path: Path, label: str) -> list[tuple[str, str]]:
    """(label, text) pairs: the file itself, or each sourcesContent entry of a source map."""
    if path.stat().st_size > MAX_FILE:
        raise Refused(f"{label}: over {MAX_FILE} bytes")
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() != ".map":
        return [(label, text)]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [(label, text)]
    names = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    return [(f"{label}:{names[i] if i < len(names) else i}", c) for i, c in enumerate(contents) if isinstance(c, str)]


def normalise_route(raw: str, base: urllib.parse.SplitResult | None) -> dict[str, Any] | None:
    """{host, path, params, object_id_params} for a route literal, or None when it is not a route."""
    oids: list[str] = []

    def tvar(m: re.Match) -> str:
        name = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", m.group(1))
        name = name[-1] if name else "var"
        oids.append(name)
        return "{" + name + "}"

    s = TEMPLATE_VAR.sub(tvar, raw.strip())
    if s.startswith("//"):
        s = "https:" + s
    host = None
    if re.match(r"^https?://", s, re.I):
        parts = urllib.parse.urlsplit(s)
        host = (parts.hostname or "").lower()
        if not host or "{" in host:
            return None
        path, query = parts.path or "/", parts.query
    elif s.startswith("/"):
        path, _, query = s.partition("?")
        path = path.split("#")[0]
        if base is not None:
            host = (base.hostname or "").lower()
    else:
        return None
    if path in ("", "/") and not query:
        return None
    if STATIC_EXT.search(path) or "//" in path or len(path) > 200 or not re.search(r"[A-Za-z]", path):
        return None
    path = COLON_VAR.sub(lambda m: (oids.append(m.group(1)), "{" + m.group(1) + "}")[1], path)
    segs = []
    for seg in path.split("/"):
        if ID_SEGMENT.match(seg):
            oids.append("id")
            seg = "{id}"
        segs.append(seg)
    path = "/".join(segs)
    oids += [n for n in BRACE_VAR.findall(path) if n not in oids]
    params = sorted({k for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True) if k})
    return {"host": host, "path": path, "params": params, "object_id_params": sorted(set(oids))}


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan(label: str, text: str, base: urllib.parse.SplitResult | None, out: dict[str, Any]) -> None:
    routes: dict[tuple[Any, str, str], dict[str, Any]] = out["_routes"]

    def add(raw: str, method: str | None, offset: int) -> None:
        r = normalise_route(raw, base)
        if not r:
            return
        m = (method or "").upper()
        m = m if m in METHODS else ""
        # A method seen at a call site replaces a bare literal of the same route.
        if m:
            routes.pop((r["host"], "", r["path"]), None)
        elif any(k[0] == r["host"] and k[2] == r["path"] for k in routes):
            return
        key = (r["host"], m, r["path"])
        entry = routes.setdefault(key, {**r, "method": m, "sources": []})
        entry["params"] = sorted(set(entry["params"]) | set(r["params"]))
        entry["object_id_params"] = sorted(set(entry["object_id_params"]) | set(r["object_id_params"]))
        src = f"{label}:{line_of(text, offset)}"
        if src not in entry["sources"] and len(entry["sources"]) < 10:
            entry["sources"].append(src)

    for rx in CALL_RE:
        for m in rx.finditer(text):
            g = m.groups()
            if rx is CALL_RE[0]:
                add(g[1], g[2], m.start())
            else:
                add(g[2], g[0], m.start())
    for m in QUOTED.finditer(text):
        add(m.group(2), None, m.start())
    for m in BASE_TEMPLATE.finditer(text):
        add(m.group(1), None, m.start())
    for m in SEARCH_PARAM_RE.finditer(text):
        out["_params"].add(m.group(1))
    for m in GRAPHQL_RE.finditer(text):
        out["_graphql"].add((m.group(1), m.group(2)))
    for m in OPNAME_RE.finditer(text):
        out["_graphql"].add(("operation", m.group(1)))
    for kind, rx in SECRET_RE:
        for m in rx.finditer(text):
            value = m.group(1) if rx.groups else m.group(0)
            out["secrets"].append({"type": kind, "source": f"{label}:{line_of(text, m.start())}",
                                   "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(), "length": len(value)})


def extract(scope: Any, paths: list[str], base_url: str | None) -> dict[str, Any]:
    base = None
    if base_url:
        base = urllib.parse.urlsplit(base_url)
        if base.scheme not in ("http", "https") or not base.hostname:
            raise Refused(f"--base-url {base_url!r}: expected https://host")
    files = collect_files(scope, paths)
    out: dict[str, Any] = {"_routes": {}, "_params": set(), "_graphql": set(), "secrets": []}
    for f in files:
        for label, text in sources_of(f, rel(scope, f)):
            scan(label, text, base, out)
    endpoints = sorted(out["_routes"].values(), key=lambda e: (e["host"] or "", e["path"], e["method"]))
    hosts = sorted({e["host"] for e in endpoints if e["host"]})
    return {
        "files": [rel(scope, f) for f in files],
        "base_url": base_url,
        "endpoints": endpoints,
        "hosts": {h: scope_status(scope, h) for h in hosts},
        "unhosted_routes": sum(1 for e in endpoints if not e["host"]),
        "params": sorted(out["_params"]),
        "graphql": [{"kind": k, "name": n} for k, n in sorted(out["_graphql"])],
        "secrets": out["secrets"],
    }


def write(scope: Any, result: dict[str, Any]) -> dict[str, int]:
    _hunt_db, db = open_db(scope)
    counts = {"endpoints": 0, "assets_not_in_scope": 0, "secret_notes": 0}
    try:
        db.begin()
        try:
            for host, status in result["hosts"].items():
                if status != "in":
                    db.asset_upsert({"host": host, "source": "jsmap", "scope_status": status})
                    counts["assets_not_in_scope"] += 1
            for e in result["endpoints"]:
                if not e["host"] or result["hosts"].get(e["host"]) != "in":
                    continue
                db.endpoint_upsert({"host": e["host"], "method": e["method"] or "GET", "path": e["path"],
                                    "params": e["params"] or None, "object_id_params": e["object_id_params"] or None,
                                    "source": "jsmap",
                                    "notes": None if e["method"] else "method not seen in code; GET assumed"})
                counts["endpoints"] += 1
            for s in result["secrets"]:
                db.conn.execute("INSERT INTO notes(at, actor, topic, body) VALUES (?, ?, ?, ?)",
                                (_hunt_db.now_iso(), "cli", "secret-location", json.dumps(s, sort_keys=True)))
                counts["secret_notes"] += 1
            db.event("cli", f"jsmap.py: {counts['endpoints']} endpoint(s) from {len(result['files'])} file(s)")
            db.commit()
        except Exception:
            db.rollback()
            raise
    finally:
        db.conn.close()
    return counts


def render(result: dict[str, Any], counts: dict[str, int] | None) -> str:
    lines = [f"{len(result['files'])} file(s), {len(result['endpoints'])} route(s), "
             f"{len(result['params'])} extra parameter name(s), {len(result['graphql'])} GraphQL operation(s), "
             f"{len(result['secrets'])} secret location(s)"]
    for e in result["endpoints"]:
        status = result["hosts"].get(e["host"], "no host: pass --base-url") if e["host"] else "no host: pass --base-url"
        extra = []
        if e["params"]:
            extra.append("params " + ",".join(e["params"]))
        if e["object_id_params"]:
            extra.append("ids " + ",".join(e["object_id_params"]))
        lines.append(f"  {e['method'] or '?':<7} {e['host'] or '-'}{e['path']}  [{status}]"
                     + (f"  {'; '.join(extra)}" if extra else ""))
    for g in result["graphql"]:
        lines.append(f"  graphql {g['kind']} {g['name']}")
    for s in result["secrets"]:
        lines.append(f"  secret {s['type']} at {s['source']} (length {s['length']}, sha256 {s['sha256'][:12]})")
    lines.append(f"written: {counts}" if counts else "not written (pass --write to record in-scope endpoints)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement-dir", help="engagement directory (default: SEC_ENGAGEMENT or engagements/.current)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("extract", help="map saved bundles; --write records in-scope endpoints in hunt.db")
    p.add_argument("paths", nargs="+", metavar="PATH")
    p.add_argument("--base-url", help="origin the bundles were served from, for relative routes (https://host)")
    p.add_argument("--write", action="store_true", help="record results in hunt.db (default: print only)")
    args = ap.parse_args(argv)

    try:
        scope, _raw, _tiers = resolve_scope(args.engagement_dir)
        result = extract(scope, args.paths, args.base_url)
        counts = write(scope, result) if args.write else None
        emit(args.json, {**result, "written": counts}, render(result, counts))
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
