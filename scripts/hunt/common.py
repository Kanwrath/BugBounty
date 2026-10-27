"""Shared plumbing for the scripts/hunt tools: scope, hunt.db, the gate interlock, output.

Not a command. The tools import it by path (`_load_hunt_module("common")` in
authz_replay.py style, or a plain import with scripts/hunt on sys.path).

The scope checks here use the gate's own classes and functions
(hooks/secagents_gate.py), so a tool and the gate agree on what is in scope.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import re
import shlex
import sys
import urllib.parse
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT / "hooks"))

import secagents_gate as gate  # noqa: E402

# Rule text in roe.prohibited that rules out scanners. The same expression as
# plan.py PROHIBIT_RE, so a plan and recon.py refuse the same tools.
SCANNER_RULE_RE = re.compile(r"scanner|scanning|fuzz|brute|automated tool", re.I)
CRAWL_RULE_RE = re.compile(r"crawl|spider", re.I)


class Refused(Exception):
    """The command would break scope or the rules; nothing was sent or written."""


def load_hunt_module(name: str):
    """scripts/hunt/<name>.py by path, as plan.py loads db.py."""
    spec = importlib.util.spec_from_file_location(f"hunt_{name}", HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    assert spec and spec.loader
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def resolve_scope(engagement_dir: str | None) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """The active engagement's Scope (gate class), the raw scope.yaml mapping, and tiers.json."""
    if engagement_dir:
        d = Path(engagement_dir).resolve()
        os.environ["SEC_ENGAGEMENTS_DIR"] = str(d.parent)
        os.environ["SEC_ENGAGEMENT"] = d.name
    tiers = gate.load_tiers()
    scope, err = gate.load_scope(tiers)
    if scope is None:
        raise Refused(f"no usable scope: {err}")
    import yaml  # type: ignore

    raw = yaml.safe_load((scope.path / "scope.yaml").read_text(encoding="utf-8")) or {}
    return scope, raw, tiers


def open_db(scope: Any, readonly: bool = False):
    """(db module, HuntDB) for the engagement. Raises Refused when hunt.db is missing."""
    hunt_db = load_hunt_module("db")
    try:
        return hunt_db, hunt_db.HuntDB(scope.path, readonly=readonly)
    except hunt_db.CliError as exc:
        raise Refused(str(exc)) from exc


def target_of(value: str) -> dict[str, str]:
    """A gate target dict for a host, IP, or URL string."""
    value = value.strip()
    if re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I):
        host = (urllib.parse.urlsplit(value).hostname or "").lower()
        return {"kind": "url", "value": value, "host": host}
    bare = value.strip("[]")
    try:
        ipaddress.ip_address(bare)
        return {"kind": "ip", "value": bare, "host": bare}
    except ValueError:
        pass
    host = value.lower().rstrip(".")
    return {"kind": "host", "value": host, "host": host}


SCOPE_WORDS = {"in": "in", "out": "out", "third_party": "third_party", "unknown": "undeclared"}


def scope_status(scope: Any, value: str) -> str:
    """hunt.db scope_status for a host, IP, or URL: in, out, third_party, or undeclared."""
    return SCOPE_WORDS[scope.classify_target(target_of(value))]


def prohibited(raw: dict[str, Any]) -> list[str]:
    return [str(p) for p in ((raw.get("roe") or {}).get("prohibited") or [])]


def rule_against(raw: dict[str, Any], program: str, scanner: bool, crawler: bool = False,
                 also: re.Pattern[str] | None = None) -> str | None:
    """The roe.prohibited entry that rules this program out, if any.

    An entry rules a program out when it names the program, when the program
    is a scanner and the entry speaks of scanners, scanning, fuzzing, brute
    force, or automated tools (plan.py applies the same rule), when the
    program crawls and the entry speaks of crawling or spidering, or when it
    matches the program's own `also` expression.
    """
    for rule in prohibited(raw):
        if re.search(r"(?<![\w-])" + re.escape(program) + r"(?![\w-])", rule, re.I):
            return rule
        if scanner and SCANNER_RULE_RE.search(rule):
            return rule
        if crawler and CRAWL_RULE_RE.search(rule):
            return rule
        if also is not None and also.search(rule):
            return rule
    return None


def gate_preview(command: str, tiers: dict[str, Any], cwd: str | None = None) -> tuple[str, str]:
    """(decision, reason) the gate would give this command in Manual mode, without logging anything.

    Uses hooks/secagents_gate.py decide_command, the same function the
    PreToolUse hook runs. In auto mode an "ask" becomes a "deny".
    """
    response, _record = gate.decide_command(command, tiers, {"tool_name": "Bash", "cwd": cwd or str(REPO_ROOT),
                                                             "permission_mode": "default"})
    out = response.get("hookSpecificOutput", {})
    return out.get("permissionDecision", "ask"), out.get("permissionDecisionReason", "")


def require_gate_sees(script: str, argv: list[str], program: str, min_tier: int, tiers: dict[str, Any]) -> None:
    """Refuse unless the gate classifies this very command as `program` at min_tier or above.

    A repository script that sends traffic is only visible to the gate when
    hooks/secagents_gate.py GATED_SCRIPTS names it; otherwise
    `python scripts/hunt/<script>.py run` is a Tier 0 python command, allowed
    with no scope check. This interlock keeps such a script from sending
    anything until the gate would have seen it.
    """
    command = shlex.join(["python", f"scripts/hunt/{script}.py", *argv])
    cls = gate.classify(command, tiers)
    if program not in cls["programs"] or cls["tier"] < min_tier:
        raise Refused(
            f"the approval gate does not see this command as {program} (it classifies it as Tier {cls['tier']}, "
            f"programs {', '.join(cls['programs']) or 'none'}). Sending is disabled until "
            f"hooks/secagents_gate.py GATED_SCRIPTS lists {script!r} (operator change, HANDOFF.md). Nothing was sent.")


def inside_engagement(scope: Any, path: str | Path, label: str = "--out") -> Path:
    """Resolve path against the engagement directory and refuse anything outside it."""
    eng = scope.path.resolve()
    p = Path(path)
    p = (p if p.is_absolute() else eng / p).resolve()
    if p != eng and eng not in p.parents:
        raise Refused(f"{label} {p} is outside the engagement directory {eng}; engagement files stay there")
    return p


def rel(scope: Any, path: Path) -> str:
    """A path relative to the engagement directory, with forward slashes."""
    try:
        return path.resolve().relative_to(scope.path.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def emit(as_json: bool, data: Any, text: str | None = None) -> None:
    if as_json or text is None:
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
    else:
        print(text)
