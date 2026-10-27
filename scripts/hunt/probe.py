#!/usr/bin/env python3
"""Pre-flight: how fast can one in-scope URL be asked before a WAF challenge or a 429?

    python scripts/hunt/probe.py check --url URL --max-rate R [--steps 0.5,1,2] [--per-step N] [--method GET|HEAD]
    python scripts/hunt/probe.py run   --url URL --max-rate R [--steps ...] [--per-step N] [--method ...] [--out DIR]

Sends the same harmless GET (or HEAD) to one URL in a slow ramp: --per-step
requests at each rate in --steps (default 0.5/s, doubling, up to --max-rate),
sequentially. It stops at the first sign of pushback and reports the highest
rate that finished clean and a rate to put in the plan:

  429                      rate limited (Retry-After recorded)
  challenge page           Cloudflare (cf-mitigated, cf-chl, "Attention Required"),
                           Akamai ("Reference #" from AkamaiGHost), AWS WAF
                           (x-amzn-waf-*), or a CAPTCHA, at 403, 429, or 503
  baseline turned into 403 the first answer was 2xx or 3xx and a later one is 403
  2 x 5xx in a row         the service is struggling
  2 x no response in a row connection errors or timeouts

Enforced here, and again by the approval gate before the command runs: the
URL's host is in scope by the gate's own classification, the test window is
open, Tier 1 is allowed, every rate is at or under --max-rate and
roe.max_requests_per_second, at most MAX_REQUESTS requests in total,
redirects are not followed, and roe.required_user_agent is in the User-Agent.

check prints the exact schedule and sends nothing (Tier 0). run sends (Tier 1,
program probe, rate flag --max-rate). run refuses to send until the gate
classifies `python scripts/hunt/probe.py run` as program probe
(hooks/secagents_gate.py GATED_SCRIPTS, an operator change), so it is never
invisible to the gate. Results go to evidence/probe/<time>-<host>/ inside the
engagement (status, timing, and rate headers; bodies are hashed, not saved)
and a summary event and note (topic rate-probe) to hunt.db.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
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

MAX_REQUESTS = 60
DEFAULT_PER_STEP = 5
DEFAULT_UA = "hunt-probe/1.0"
RATE_HEADERS = re.compile(r"^(retry-after|x-ratelimit-.*|ratelimit.*|x-rate-limit-.*|server|cf-ray|cf-mitigated|"
                          r"x-amzn-waf-.*|x-amz-cf-id|x-cache|akamai-.*|x-iinfo|x-sucuri-.*)$", re.I)
CHALLENGE_BODY = [
    ("cloudflare", re.compile(rb"cf-chl|challenge-platform|Attention Required!|cf_chl_opt|Just a moment\.\.\.", re.I)),
    ("akamai", re.compile(rb"Reference&#32;&#35;|Reference #[0-9a-f.]+", re.I)),
    ("aws-waf", re.compile(rb"Request blocked\.|AwsWafIntegration|aws-waf-token", re.I)),
    ("captcha", re.compile(rb"captcha|hcaptcha|recaptcha|turnstile", re.I)),
]


def ramp(max_rate: float, steps: str | None) -> list[float]:
    if steps:
        try:
            rates = [float(x) for x in steps.split(",") if x.strip()]
        except ValueError as exc:
            raise Refused(f"--steps {steps!r}: comma-separated numbers") from exc
        if not rates or any(r <= 0 for r in rates):
            raise Refused("--steps: every rate must be above 0")
        if any(r > max_rate for r in rates):
            raise Refused(f"--steps {steps}: every rate must be at or under --max-rate {max_rate:g}")
        return rates
    rates, r = [], 0.5
    while r < max_rate:
        rates.append(r)
        r *= 2
    return rates + [max_rate]


def build(args: argparse.Namespace) -> dict[str, Any]:
    scope, _raw, tiers = resolve_scope(args.engagement_dir)
    parts = urllib.parse.urlsplit(args.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Refused(f"--url {args.url!r}: expected http(s)://host/path")
    verdict = scope.classify_target(target_of(args.url))
    if verdict != "in":
        label = {"out": "out of scope", "third_party": "a third party", "unknown": "not declared in in_scope"}[verdict]
        raise Refused(f"{parts.hostname} is {label} in scope.yaml for {scope.id}. Nothing was sent.")
    if 1 not in scope.allowed:
        raise Refused(f"engagement {scope.id} allows tiers {sorted(scope.allowed)}; a probe is Tier 1")
    ok, window = scope.window_status()
    if not ok:
        raise Refused(f"{window} (scope.yaml roe.test_windows)")
    if not args.max_rate > 0:
        raise Refused("--max-rate must be above 0")
    if scope.max_rps > 0 and args.max_rate > scope.max_rps:
        raise Refused(f"--max-rate {args.max_rate:g} is over roe.max_requests_per_second {scope.max_rps:g}")
    if not 1 <= args.per_step <= 20:
        raise Refused("--per-step must be 1 to 20")
    rates = ramp(args.max_rate, args.steps)
    total = len(rates) * args.per_step
    if total > MAX_REQUESTS:
        raise Refused(f"{total} requests is over the probe limit of {MAX_REQUESTS}; use fewer --steps or --per-step")
    ua = DEFAULT_UA + (f" ({scope.required_ua})" if scope.required_ua else "")
    seconds = sum(args.per_step / r for r in rates)
    return {"scope": scope, "tiers": tiers, "url": args.url, "host": parts.hostname.lower(), "method": args.method,
            "rates": rates, "per_step": args.per_step, "total": total, "user_agent": ua, "seconds": seconds}


def challenge_of(resp: dict[str, Any]) -> str | None:
    headers = {n.lower(): v for n, v in resp["headers"]}
    if "challenge" in headers.get("cf-mitigated", "").lower():
        return "cloudflare (cf-mitigated)"
    if any(k.startswith("x-amzn-waf-") for k in headers) and resp["status"] in (403, 405, 429):
        return "aws-waf (header)"
    if resp["status"] in (403, 429, 503):
        for name, rx in CHALLENGE_BODY:
            if rx.search(resp["body"][:65536]):
                return name
    return None


def probe(plan: dict[str, Any], send=authz_replay.send) -> dict[str, Any]:
    opener = urllib.request.build_opener(authz_replay._NoRedirect(),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = {"url": plan["url"], "method": plan["method"]}
    headers = [("User-Agent", plan["user_agent"]), ("Accept", "*/*")]
    log: list[dict[str, Any]] = []
    stop: dict[str, Any] | None = None
    clean: float | None = None
    baseline: int | None = None
    fives = errors = 0
    idx = 0
    for rate in plan["rates"]:
        interval = 1.0 / rate
        next_at = time.monotonic()
        for _ in range(plan["per_step"]):
            time.sleep(max(0.0, next_at - time.monotonic()))
            next_at = time.monotonic() + interval
            idx += 1
            sent_at = gate.now_iso()
            resp = send(opener, req, headers, b"")
            entry = {"n": idx, "rate": rate, "sent_at": sent_at, "status": resp["status"], "ms": resp["ms"],
                     "bytes": len(resp["body"]), "sha256": hashlib.sha256(resp["body"]).hexdigest(),
                     "headers": {n: v for n, v in resp["headers"] if RATE_HEADERS.match(n)}, "error": resp["error"]}
            log.append(entry)
            st = resp["status"]
            if baseline is None and st:
                baseline = st
            reason = None
            if st == 429:
                ra = next((v for n, v in resp["headers"] if n.lower() == "retry-after"), None)
                reason = "429 rate limited" + (f" (Retry-After {ra})" if ra else "")
            elif (ch := challenge_of(resp)):
                reason = f"challenge page: {ch} ({st})"
            elif st == 403 and baseline is not None and baseline < 400 and idx > 1:
                reason = f"403 after a {baseline} baseline"
            fives = fives + 1 if st >= 500 else 0
            errors = errors + 1 if st == 0 else 0
            if fives >= 2:
                reason = f"two 5xx in a row ({st})"
            if errors >= 2:
                reason = f"two requests in a row without a response ({resp['error']})"
            if reason:
                entry["stop"] = reason
                stop = {"rate": rate, "request": idx, "reason": reason}
                break
        if stop:
            break
        clean = rate
    if stop:
        recommended = round(clean / 2, 2) if clean else None
    else:
        recommended = clean
    return {"requests": log, "stop": stop, "highest_clean_rate": clean, "recommended_rate": recommended,
            "baseline_status": baseline}


def describe(plan: dict[str, Any]) -> list[str]:
    s = plan["scope"]
    return [f"engagement {s.id}; {plan['method']} {plan['url']} (in scope)",
            f"ramp {', '.join(f'{r:g}/s' for r in plan['rates'])}, {plan['per_step']} request(s) each: "
            f"at most {plan['total']} requests, about {plan['seconds']:.0f}s"
            + (f"; cap {s.max_rps:g}/s" if s.max_rps > 0 else ""),
            f"User-Agent: {plan['user_agent']}; redirects not followed; stops at the first 429, challenge, "
            f"403 after a clean baseline, two 5xx, or two failures"]


def record(plan: dict[str, Any], result: dict[str, Any], out: Path) -> None:
    scope = plan["scope"]
    summary = {"tool": "probe", "engagement": scope.id, "url": plan["url"], "method": plan["method"],
               "rates": plan["rates"], "per_step": plan["per_step"], "finished_at": gate.now_iso(), **result}
    out.mkdir(parents=True)
    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out / "summary.md").write_text(render(summary) + "\n", encoding="utf-8")
    hunt_db, db = open_db(scope)
    try:
        db.begin()
        try:
            db.event("cli", f"probe {plan['host']}: highest clean rate {result['highest_clean_rate']}/s, "
                            f"stop {result['stop']['reason'] if result['stop'] else 'none'}",
                     ref=plan["host"], artifact=rel(scope, out / "results.json"))
            note = {k: summary[k] for k in ("url", "highest_clean_rate", "recommended_rate", "stop", "finished_at")}
            db.conn.execute("INSERT INTO notes(at, actor, topic, body) VALUES (?, ?, ?, ?)",
                            (hunt_db.now_iso(), "cli", "rate-probe", json.dumps(note, sort_keys=True)))
            db.commit()
        except Exception:
            db.rollback()
            raise
    finally:
        db.conn.close()


def render(summary: dict[str, Any]) -> str:
    lines = [f"# probe: {summary['method']} {summary['url']}", "",
             f"{len(summary['requests'])} request(s); baseline status {summary['baseline_status']}"]
    stop = summary["stop"]
    lines.append(f"stopped at request {stop['request']} ({stop['rate']:g}/s): {stop['reason']}" if stop
                 else "no pushback seen at any step")
    lines.append(f"highest clean rate: {summary['highest_clean_rate'] if summary['highest_clean_rate'] is not None else 'none'}"
                 f"; recommended plan rate: {summary['recommended_rate'] if summary['recommended_rate'] is not None else 'none: do not automate against this host'}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    for name, text in (("check", "print the schedule; send nothing"), ("run", "send the ramp and stop at pushback")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--url", required=True, help="one in-scope URL, harmless to GET")
        p.add_argument("--max-rate", type=float, required=True,
                       help="highest rate in the ramp, requests per second (at most roe.max_requests_per_second)")
        p.add_argument("--steps", help="comma-separated rates (default 0.5, doubling, up to --max-rate)")
        p.add_argument("--per-step", type=int, default=DEFAULT_PER_STEP, help=f"requests per rate (default {DEFAULT_PER_STEP})")
        p.add_argument("--method", default="GET", choices=["GET", "HEAD"])
        p.add_argument("--out", help="evidence directory inside the engagement (default evidence/probe/<time>-<host>)")
        p.add_argument("--engagement-dir", help="engagement directory (default: SEC_ENGAGEMENT or engagements/.current)")
        p.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    try:
        plan = build(args)
        if args.command == "check":
            lines = describe(plan) + ["check passed; nothing was sent"]
            emit(args.json, {"url": plan["url"], "rates": plan["rates"], "per_step": plan["per_step"],
                             "max_requests": plan["total"], "user_agent": plan["user_agent"], "sent": False},
                 "\n".join(lines))
            return 0
        require_gate_sees("probe", argv, "probe", 1, plan["tiers"])
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = inside_engagement(plan["scope"], args.out or Path("evidence") / "probe" / f"{stamp}-{plan['host']}")
        n = 1
        while not args.out and out.exists():  # two probes in the same second
            n += 1
            out = out.with_name(f"{stamp}-{plan['host']}-{n}")
        if out.exists() and any(out.iterdir()):
            raise Refused(f"--out {out} exists and is not empty")
        if not args.json:
            print("\n".join(describe(plan)))
        result = probe(plan)
        record(plan, result, out)
        summary = json.loads((out / "results.json").read_text(encoding="utf-8"))
        emit(args.json, {**summary, "evidence": rel(plan["scope"], out)},
             render(summary) + f"\nevidence: {out}")
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
