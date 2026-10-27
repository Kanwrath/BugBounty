#!/usr/bin/env python3
"""Replay a request set as each test account and compare the responses.

    python scripts/authz_replay.py check --requests sets/idor.http --session A=account-a --session B=account-b
    python scripts/authz_replay.py run --requests sets/idor.http --session A=account-a --session B=account-b \\
        --anonymous --rate 2 [--marker A=1001] [--allow-writes] [--out evidence/authz/idor] [--plan P-001]

Authorization testing (OWASP API1 object level, API5 function level) with
the operator's own test accounts. Every request in the set is sent once as
its owner, then once as every other session (and with no credentials when
--anonymous is given), and each response is compared with the owner's. The
summary marks each pair:

  candidate     another session got a 2xx with the owner's response (same or
                nearly the same body, or the owner's --marker text)
  enforced      401, 403, or 404
  review        any other answer: a different 2xx body, a redirect, 4xx, 5xx
  inconclusive  the owner's own request failed, or the request did not complete

A candidate is not a finding. Confirm it by hand (is the object public? is
the body the owner's data or the caller's own?), and the verifier replays it.

Request set (.http, the format of editor REST clients):

    ### get-account
    # @owner A
    GET https://api.example.test/v1/accounts/1001
    Accept: application/json

    ### rename-account
    # @owner A
    PATCH https://api.example.test/v1/accounts/1001
    Content-Type: application/json

    {"nickname": "replay-test"}

A path with a Host header (a raw request copied from Burp) means https.
Authorization, Cookie, and the other credential headers in the set are
removed; each session supplies its own. # @owner names the session that owns
the object (default: the first --session).

Sessions: --session NAME=CREDENTIAL, where CREDENTIAL is a `credentials`
entry in scope.yaml with location env:VAR. The variable holds header lines
("Cookie: sid=...", several separated by newlines or a literal \\n) or a bare
token, which goes into --auth-template (default "Authorization: Bearer
{token}"). Secrets never appear on the command line, in output, or in
evidence.

Enforced here, and again by the approval gate before the command runs:

* Every request's host is in scope, by the gate's own classification; one
  undeclared or out-of-scope host refuses the whole run. Redirects are not
  followed.
* The test window, allowed tiers, and roe.max_requests_per_second hold.
  Requests are sequential at --rate per second (default 1).
* roe.required_user_agent is added to every User-Agent.
* Write requests (POST, PUT, PATCH) need --allow-writes and are sent once per
  session; DELETE is never sent.
* Evidence goes inside the engagement directory, with session credentials
  and Set-Cookie values redacted. Bodies are saved as received (first 1 MiB):
  test accounts only.

Under a test plan (--plan P-NNN, both commands), the plan must be approved in
the engagement's hunt.db with its file unchanged since approval, and the run
must fit its envelope: authz_replay in tools, every host, method, and
session's credential in the envelope (--anonymous needs anonymous: true), the
rate at or under max_rate_per_second, the sends within the remaining
max_requests budget, and the time box still open. `run` records the plan id
in the summary and adds the requests it sent to the plan's requests_sent.

`check` reads local files only (Tier 0), with or without --plan. `run` is a
Tier 2 command for the gate, or the write tier when the set has write requests.
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
import importlib.util
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "hooks"))

import secagents_gate as gate  # noqa: E402

CREDENTIAL_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key", "api-key", "x-auth-token",
                      "x-access-token", "x-csrf-token", "x-xsrf-token"}
DROP_HEADERS = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "te", "upgrade",
                "proxy-connection", "accept-encoding", "user-agent"}
MAX_BODY = 1024 * 1024
TIMEOUT = 20
DEFAULT_UA = "authz-replay/1.0"
DEFAULT_TEMPLATE = "Authorization: Bearer {token}"
SESSION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,15}$")
HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:\s+\S")
PLAN_ID_RE = re.compile(r"^P-\d{3,}$")
CANDIDATE_SIMILARITY = 0.9


class Refused(Exception):
    """The run would break scope or the rules; nothing was sent."""


@dataclass
class Session:
    name: str
    credential: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class Plan:
    scope: Any
    requests: list[dict[str, Any]]
    sessions: list[Session]
    strip: set[str]
    rate: float
    user_agent_suffix: str
    set_sha256: str
    writes: int
    test_plan: str | None = None
    budget_left: int | None = None


# ---------------------------------------------------------------------------
# Planning (no network)
# ---------------------------------------------------------------------------

def _load_hunt_module(name: str):
    """scripts/hunt/<name>.py by path, as plan.py loads db.py."""
    spec = importlib.util.spec_from_file_location(f"hunt_{name}", REPO_ROOT / "scripts" / "hunt" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    assert spec and spec.loader
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod

def _scope_data(scope: Any) -> dict[str, Any]:
    import yaml  # type: ignore

    data = yaml.safe_load((scope.path / "scope.yaml").read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def session_headers(value: str, template: str) -> list[tuple[str, str]]:
    """Header lines from a credential value: header lines as given, or a bare token in the template."""
    lines = [ln.strip() for ln in value.replace("\\n", "\n").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("is empty")
    if all(HEADER_LINE_RE.match(ln) for ln in lines):
        return [(n.strip(), v.strip()) for n, _, v in (ln.partition(":") for ln in lines)]
    if len(lines) == 1 and not any(HEADER_LINE_RE.match(ln) for ln in lines):
        name, _, val = template.replace("{token}", lines[0]).partition(":")
        return [(name.strip(), val.strip())]
    raise ValueError("mixes header lines and other text; use one header per line, Name: value")


def resolve_sessions(specs: list[str], anonymous: bool, template: str, scope: Any,
                     min_sessions: int = 2) -> list[Session]:
    if "{token}" not in template or not HEADER_LINE_RE.match(template.replace("{token}", "x")):
        raise Refused(f"--auth-template must look like 'Header: ...{{token}}...', got {template!r}")
    creds = {str(c.get("name")): c for c in (_scope_data(scope).get("credentials") or []) if isinstance(c, dict)}
    sessions: list[Session] = []
    problems: list[str] = []
    for spec in specs:
        name, sep, cred = spec.partition("=")
        if not sep or not SESSION_RE.match(name) or not cred:
            problems.append(f"--session {spec!r}: expected NAME=CREDENTIAL, NAME being letters, digits, - or _")
            continue
        if name.lower() == "anonymous" or any(s.name == name for s in sessions):
            problems.append(f"--session {name}: the name is reserved or used twice")
            continue
        entry = creds.get(cred)
        if entry is None:
            problems.append(f"--session {name}: no credential named {cred!r} in scope.yaml credentials "
                            f"(have: {', '.join(sorted(creds)) or 'none'})")
            continue
        location = str(entry.get("location", ""))
        if not location.startswith("env:"):
            problems.append(f"--session {name}: credential {cred!r} is at {location.split(':')[0] or '?'}:, "
                            f"not env:VAR; export it to an environment variable and reference that")
            continue
        var = location[4:]
        value = os.environ.get(var, "")
        if not value.strip():
            problems.append(f"--session {name}: environment variable {var} (credential {cred!r}) is not set")
            continue
        try:
            sessions.append(Session(name, cred, session_headers(value, template)))
        except ValueError as exc:
            problems.append(f"--session {name}: the value of {var} {exc}")
    if anonymous:
        sessions.append(Session("anonymous"))
    if problems:
        raise Refused("; ".join(problems))
    if len(sessions) < min_sessions:
        raise Refused("need at least two sessions: two --session test accounts, or one and --anonymous")
    return sessions


def check_test_plan(plan_id: str, scope: Any, requests: list[dict[str, Any]], sessions: list[Session],
                    rate: float, tool: str = "authz_replay") -> int | None:
    """Refuse unless plan_id is approved, unchanged, and its envelope covers this run by `tool`.

    Returns the plan's request budget left after this run (None when it has no max_requests).
    """
    if not PLAN_ID_RE.match(plan_id):
        raise Refused(f"--plan {plan_id!r}: expected a plan id such as P-001")
    hunt_db = _load_hunt_module("db")
    try:
        db = hunt_db.HuntDB(scope.path, readonly=True)
        try:
            result = db.plan_check(plan_id)
            approved_at = db.plan_row(plan_id)["approved_at"]
        finally:
            db.conn.close()
    except (hunt_db.CliError, sqlite3.Error) as exc:
        raise Refused(f"--plan {plan_id}: {exc}") from exc
    if not result["ok"]:
        raise Refused(f"--plan {plan_id}: {result.get('reason')}. Nothing was sent.")

    env = result["envelope"]
    covers = _load_hunt_module("plan").envelope_covers
    problems: list[str] = []
    if tool not in (env.get("tools") or []):
        problems.append(f"{tool} is not in envelope tools")
    methods = {str(m).upper() for m in env.get("methods") or []}
    for r in requests:
        if not covers(env.get("hosts") or [], r["host"], r["url"]):
            problems.append(f"{r['name']}: {r['url']} is outside envelope hosts")
        if r["method"] not in methods:
            problems.append(f"{r['name']}: {r['method']} is not in envelope methods")
    accounts = set(env.get("accounts") or [])
    for s in sessions:
        if s.name == "anonymous":
            if not env.get("anonymous"):
                problems.append("--anonymous needs envelope anonymous: true")
        elif s.credential not in accounts:
            problems.append(f"--session {s.name}: credential {s.credential!r} is not in envelope accounts")
    cap = env.get("max_rate_per_second")
    if isinstance(cap, (int, float)) and rate > cap:
        problems.append(f"--rate {rate:g} is over envelope max_rate_per_second {cap:g}")
    sends = len(requests) * len(sessions)
    left = result.get("requests_remaining")
    if left is not None and sends > left:
        problems.append(f"{sends} sends are over the budget left ({left} of max_requests {env.get('max_requests')})")
    box = env.get("time_box_minutes")
    if box and approved_at:
        start = dt.datetime.fromisoformat(approved_at)
        ends = (start if start.tzinfo else start.replace(tzinfo=dt.timezone.utc)) + dt.timedelta(minutes=box)
        if dt.datetime.now(dt.timezone.utc) >= ends:
            problems.append(f"the time box closed at {ends.isoformat()} ({box} min after approval)")
    if problems:
        raise Refused(f"plan {plan_id} does not cover this run: " + "; ".join(problems) + ". Nothing was sent.")
    return None if left is None else left - sends


def build_plan(args: argparse.Namespace) -> Plan:
    if args.engagement:
        os.environ["SEC_ENGAGEMENT"] = args.engagement
    scope, err = gate.load_scope(gate.load_tiers())
    if scope is None:
        raise Refused(err)

    src = Path(args.requests)
    if not src.is_file():
        raise Refused(f"{src}: file not found")
    data = src.read_bytes()
    if len(data) > MAX_BODY:
        raise Refused(f"{src}: over {MAX_BODY} bytes; split the set")
    requests, errors = gate.parse_request_set(data.decode("utf-8", errors="replace"))
    if errors:
        raise Refused(f"{src}: " + "; ".join(errors))

    problems: list[str] = []
    for r in requests:
        targets = gate.extract_targets(r["url"]) or [{"kind": "host", "value": r["host"], "host": r["host"]}]
        verdicts = {scope.classify_target(t) for t in targets}
        if verdicts != {"in"}:
            label = "out_of_scope" if "out" in verdicts else "not declared in in_scope"
            problems.append(f"{r['name']}: {r['host']} is {label}")
    if problems:
        raise Refused(f"scope.yaml for {scope.id}: " + "; ".join(problems) + ". Nothing was sent.")

    writes = sum(1 for r in requests if r["method"] not in gate.SAFE_METHODS)
    needed = {2, scope.write_tier} if writes else {2}
    if not needed <= scope.allowed:
        raise Refused(f"engagement {scope.id} allows tiers {sorted(scope.allowed)}; this set needs {sorted(needed)}")
    if writes and not args.allow_writes:
        raise Refused(f"the set has {writes} write request(s), each sent once per session; "
                      f"pass --allow-writes if that is intended, against test accounts' own objects only")
    ok, window = scope.window_status()
    if not ok:
        raise Refused(f"{window} (scope.yaml roe.test_windows)")
    if not args.rate > 0:
        raise Refused("--rate must be above 0")
    if scope.max_rps > 0 and args.rate > scope.max_rps:
        raise Refused(f"--rate {args.rate:g} is over roe.max_requests_per_second {scope.max_rps:g}")

    sessions = resolve_sessions(args.session or [], args.anonymous, args.auth_template, scope)
    names = [s.name for s in sessions]
    for r in requests:
        if r["owner"] and r["owner"] not in names:
            problems.append(f"{r['name']}: # @owner {r['owner']} is not a session ({', '.join(names)})")
        r["owner"] = r["owner"] or names[0]
        if r["owner"] == "anonymous":
            problems.append(f"{r['name']}: the owner must be a test account, not anonymous")
    for spec in args.marker or []:
        name, sep, text = spec.partition("=")
        if not sep or name not in names or len(text) < 3:
            problems.append(f"--marker {spec!r}: expected SESSION=TEXT with a session name and at least 3 characters")
    if problems:
        raise Refused("; ".join(problems))
    budget_left = check_test_plan(args.plan, scope, requests, sessions, float(args.rate)) if args.plan else None

    strip = set(CREDENTIAL_HEADERS) | {h.lower() for h in (args.strip_header or [])}
    strip |= {n.lower() for s in sessions for n, _ in s.headers}
    return Plan(scope, requests, sessions, strip, float(args.rate), scope.required_ua,
                hashlib.sha256(data).hexdigest(), writes, args.plan, budget_left)


def describe(plan: Plan, src: str) -> list[str]:
    sends = len(plan.requests) * len(plan.sessions)
    lines = [
        f"engagement {plan.scope.id} ({plan.scope.environment}); set {src} sha256 {plan.set_sha256[:12]}",
        f"{len(plan.requests)} request(s), {plan.writes} write(s), all hosts in scope: "
        + ", ".join(sorted({r["host"] for r in plan.requests})),
        f"sessions: " + ", ".join(
            f"{s.name} ({s.credential}: {', '.join(n for n, _ in s.headers)})" if s.headers else s.name
            for s in plan.sessions),
        f"{sends} sends at {plan.rate:g}/s, about {sends / plan.rate:.0f}s"
        + (f"; cap {plan.scope.max_rps:g}/s" if plan.scope.max_rps > 0 else ""),
    ]
    if plan.user_agent_suffix:
        lines.append(f"User-Agent carries {plan.user_agent_suffix!r}")
    if plan.test_plan:
        lines.append(f"plan {plan.test_plan}: approved, unchanged, envelope covers this run"
                     + (f"; {plan.budget_left} request(s) of its budget left after it"
                        if plan.budget_left is not None else ""))
    return lines


def reserve_plan_budget(plan: Plan, out: Path) -> None:
    """Charge this run's sends to the plan before the first send, in one transaction with the budget check."""
    hunt_db = _load_hunt_module("db")
    sends = len(plan.requests) * len(plan.sessions)
    try:
        db = hunt_db.HuntDB(plan.scope.path)
        try:
            db.plan_sent(plan.test_plan, sends, actor="cli", reserve=True,
                         event=f"authz_replay run: {sends} request(s) charged to the plan",
                         artifact=out.relative_to(plan.scope.path.resolve()).as_posix())
        finally:
            db.conn.close()
    except (hunt_db.CliError, sqlite3.Error) as exc:
        raise Refused(f"--plan {plan.test_plan}: {exc}. Nothing was sent.") from exc


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: D102
        return None


def build_request(req: dict[str, Any], session: Session, plan: Plan) -> tuple[list[tuple[str, str]], bytes]:
    headers = [(n, v) for n, v in req["headers"] if n.lower() not in plan.strip and n.lower() not in DROP_HEADERS]
    ua = next((v for n, v in req["headers"] if n.lower() == "user-agent"), "") or DEFAULT_UA
    if plan.user_agent_suffix and plan.user_agent_suffix.lower() not in ua.lower():
        ua = f"{ua} ({plan.user_agent_suffix})"
    headers.append(("User-Agent", ua))
    headers += session.headers
    return headers, req["body"].encode("utf-8")


def send(opener: urllib.request.OpenerDirector, req: dict[str, Any], headers: list[tuple[str, str]],
         body: bytes) -> dict[str, Any]:
    r = urllib.request.Request(req["url"], data=body if body or req["method"] not in gate.SAFE_METHODS else None,
                               method=req["method"])
    for n, v in headers:
        r.add_header(n, v)
    started = time.monotonic()
    try:
        resp = opener.open(r, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:  # 3xx (not followed), 4xx, 5xx
        resp = exc
    except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"status": 0, "reason": "", "headers": [], "body": b"", "truncated": False,
                "error": str(reason)[:300], "ms": int((time.monotonic() - started) * 1000)}
    try:
        raw = resp.read(MAX_BODY + 1)
    except (OSError, ValueError, AttributeError):
        raw = b""
    status = getattr(resp, "status", None) or getattr(resp, "code", 0)
    out = {"status": int(status), "reason": str(getattr(resp, "reason", "") or ""),
           "headers": list(resp.headers.items()) if resp.headers else [],
           "body": raw[:MAX_BODY], "truncated": len(raw) > MAX_BODY, "error": "",
           "ms": int((time.monotonic() - started) * 1000)}
    resp.close()
    return out


# ---------------------------------------------------------------------------
# Comparison and evidence
# ---------------------------------------------------------------------------

def similarity(a: bytes, b: bytes) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    tok = re.compile(rb"\w+|[^\w\s]")
    return difflib.SequenceMatcher(None, tok.findall(a[:65536]), tok.findall(b[:65536]), autojunk=False).ratio()


def judge(owner: dict[str, Any], other: dict[str, Any], marker: str = "") -> tuple[str, str]:
    """Verdict and reason for one non-owner response against the owner's."""
    if owner["status"] == 0 or other["status"] == 0:
        return "inconclusive", f"request failed: {owner['error'] or other['error']}"
    if not 200 <= owner["status"] < 300:
        return "inconclusive", f"the owner got {owner['status']}; fix the baseline request first"
    st = other["status"]
    if st in (401, 403, 404):
        return "enforced", f"{st}"
    if 300 <= st < 400:
        return "review", f"{st} redirect, not followed"
    if not 200 <= st < 300:
        return "review", f"{st}; check it is the authorization check and not a malformed request"
    if marker and marker.encode("utf-8") in other["body"]:
        return "candidate", f"{st} and the body contains the owner's marker"
    sim = similarity(owner["body"], other["body"])
    if sim >= CANDIDATE_SIMILARITY:
        return "candidate", f"{st}, body {'identical to' if sim == 1.0 else f'{sim:.0%} similar to'} the owner's"
    return "review", f"{st}, body {sim:.0%} similar to the owner's"


def redact_headers(headers: list[tuple[str, str]], session: Session, strip: set[str]) -> list[tuple[str, str]]:
    own = {n.lower() for n, _ in session.headers}
    out = []
    for n, v in headers:
        low = n.lower()
        if low in own:
            v = f"<redacted: session {session.name}>"
        elif low in strip or low == "set-cookie":
            v = "<redacted>"
        out.append((n, v))
    return out


def write_exchange(path: Path, idx: int, req: dict[str, Any], session: Session, headers: list[tuple[str, str]],
                   body: bytes, resp: dict[str, Any], plan: Plan, sent_at: str) -> None:
    head = [f"# authz_replay {plan.scope.id}: request {idx:02d} {req['name']}, session {session.name} "
            f"(owner {req['owner']})",
            f"# sent {sent_at}, {resp['ms']} ms",
            f"{req['method']} {req['url']}"]
    head += [f"{n}: {v}" for n, v in redact_headers(headers, session, plan.strip)]
    resp_head = ["", "# response"]
    if resp["status"] == 0:
        resp_head.append(f"(no response: {resp['error']})")
    else:
        resp_head.append(f"HTTP {resp['status']} {resp['reason']}".rstrip())
        resp_head += [f"{n}: {v}" for n, v in redact_headers(resp["headers"], session, plan.strip)]
    with path.open("wb") as fh:
        fh.write(("\n".join(head) + "\n\n").encode("utf-8"))
        fh.write(body)
        fh.write(("\n" + "\n".join(resp_head) + "\n\n").encode("utf-8"))
        fh.write(resp["body"])
        if resp["truncated"]:
            fh.write(f"\n# body truncated at {MAX_BODY} bytes\n".encode("utf-8"))


def output_dir(plan: Plan, out: str | None, src: Path) -> Path:
    eng = plan.scope.path.resolve()
    if out:
        d = Path(out)
        d = (d if d.is_absolute() else eng / d).resolve()
    else:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        d = eng / "evidence" / "authz-replay" / f"{stamp}-{re.sub(r'[^A-Za-z0-9_-]', '-', src.stem)}"
    if d != eng and eng not in d.parents:
        raise Refused(f"--out {d} is outside the engagement directory {eng}; evidence stays there")
    if d.exists() and any(d.iterdir()):
        raise Refused(f"--out {d} exists and is not empty")
    return d


def run(plan: Plan, args: argparse.Namespace) -> int:
    src = Path(args.requests)
    out = output_dir(plan, args.out, src)
    if plan.test_plan:
        reserve_plan_budget(plan, out)
    out.mkdir(parents=True, exist_ok=True)
    markers = dict(spec.split("=", 1) for spec in (args.marker or []))
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    interval = 1.0 / plan.rate
    next_at = time.monotonic()
    results: list[dict[str, Any]] = []
    for idx, req in enumerate(plan.requests, 1):
        slug = re.sub(r"[^A-Za-z0-9_-]", "-", req["name"])[:48]
        rdir = out / f"{idx:02d}-{slug}"
        rdir.mkdir()
        order = sorted(plan.sessions, key=lambda s: s.name != req["owner"])
        responses: dict[str, dict[str, Any]] = {}
        for session in order:
            time.sleep(max(0.0, next_at - time.monotonic()))
            next_at = time.monotonic() + interval
            headers, body = build_request(req, session, plan)
            sent_at = gate.now_iso()
            resp = send(opener, req, headers, body)
            responses[session.name] = resp
            write_exchange(rdir / f"{session.name}.txt", idx, req, session, headers, body, resp, plan, sent_at)
        owner = responses[req["owner"]]
        entry: dict[str, Any] = {"index": idx, "name": req["name"], "method": req["method"], "url": req["url"],
                                 "owner": req["owner"], "responses": {}, "verdicts": {}}
        for name, resp in responses.items():
            entry["responses"][name] = {"status": resp["status"], "bytes": len(resp["body"]),
                                        "truncated": resp["truncated"], "ms": resp["ms"], "error": resp["error"],
                                        "sha256": hashlib.sha256(resp["body"]).hexdigest(),
                                        "evidence": f"{rdir.name}/{name}.txt"}
            if name != req["owner"]:
                verdict, why = judge(owner, resp, markers.get(req["owner"], ""))
                entry["verdicts"][name] = {"verdict": verdict, "reason": why}
        anon = entry["verdicts"].get("anonymous", {})
        if anon.get("verdict") == "candidate":
            for name, v in entry["verdicts"].items():
                if name != "anonymous" and v["verdict"] == "candidate":
                    v["reason"] += "; anonymous gets it too, so the object may be public"
        results.append(entry)

    summary = {"tool": "authz_replay", "engagement": plan.scope.id, "plan": plan.test_plan, "requests_file": str(src),
               "requests_sha256": plan.set_sha256, "rate_per_second": plan.rate,
               "sessions": [{"name": s.name, "credential": s.credential, "headers": [n for n, _ in s.headers]}
                            for s in plan.sessions],
               "finished_at": gate.now_iso(), "results": results}
    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out / "summary.md").write_text(render_summary(summary), encoding="utf-8")
    print(render_summary(summary))
    print(f"evidence: {out}")
    print("Candidates are leads, not findings: confirm each by hand, then register the files with "
          "scripts/evidence.py add and hand the finding to the verifier.")
    return 0


def render_summary(summary: dict[str, Any]) -> str:
    lines = [f"# authz_replay: {summary['engagement']}", "",
             f"Set `{summary['requests_file']}` (sha256 {summary['requests_sha256'][:12]}), "
             f"{summary['rate_per_second']:g} requests/s, finished {summary['finished_at']}"
             + (f", under plan {summary['plan']}." if summary.get("plan") else "."), "",
             "| # | request | owner | session | status | verdict | reason |", "|---|---|---|---|---|---|---|"]
    counts: dict[str, int] = {}
    for e in summary["results"]:
        own = e["responses"][e["owner"]]
        lines.append(f"| {e['index']} | {e['method']} {e['name']} | {e['owner']} | {e['owner']} | "
                     f"{own['status'] or 'error'} | baseline | |")
        for name, v in e["verdicts"].items():
            counts[v["verdict"]] = counts.get(v["verdict"], 0) + 1
            lines.append(f"| {e['index']} | {e['method']} {e['name']} | {e['owner']} | {name} | "
                         f"{e['responses'][name]['status'] or 'error'} | {v['verdict']} | {v['reason']} |")
    lines += ["", "Totals: " + (", ".join(f"{k} {n}" for k, n in sorted(counts.items())) or "none"), ""]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    for name, text in (("check", "validate the set, scope, and sessions; send nothing"),
                       ("run", "send the set as every session and compare")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--requests", required=True, help="replay set in .http format")
        p.add_argument("--session", action="append", metavar="NAME=CREDENTIAL",
                       help="a test account: NAME and a scope.yaml credentials entry with location env:VAR")
        p.add_argument("--anonymous", action="store_true", help="also send each request with no credentials")
        p.add_argument("--rate", type=float, default=1.0, help="requests per second (default 1)")
        p.add_argument("--allow-writes", action="store_true", help="permit POST, PUT, and PATCH requests")
        p.add_argument("--marker", action="append", metavar="SESSION=TEXT",
                       help="text only that session's data contains, such as its account id")
        p.add_argument("--auth-template", default=DEFAULT_TEMPLATE,
                       help=f"header for a bare token (default {DEFAULT_TEMPLATE!r})")
        p.add_argument("--strip-header", action="append", metavar="NAME",
                       help="another header to remove from the set's requests")
        p.add_argument("--out", help="evidence directory inside the engagement (default evidence/authz-replay/<time>-<set>)")
        p.add_argument("--engagement", help="engagement id (default: SEC_ENGAGEMENT or engagements/.current)")
        p.add_argument("--plan", metavar="P-NNN",
                       help="approved test plan in hunt.db whose envelope must cover this run; run charges its budget")
    args = ap.parse_args(argv)

    try:
        plan = build_plan(args)
        for line in describe(plan, args.requests):
            print(line)
        if args.command == "check":
            print("check passed; nothing was sent")
            return 0
        return run(plan, args)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
