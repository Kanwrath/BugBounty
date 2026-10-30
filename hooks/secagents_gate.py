#!/usr/bin/env python3
"""Kanwrath_SecAgents approval gate and scope enforcement.

One script, six hook entry points, wired in .claude/settings.json through
hooks/run-hook.sh:

    secagents_gate.py pre-bash        PreToolUse   matcher Bash|PowerShell
    secagents_gate.py post-bash       PostToolUse  matcher Bash|PowerShell
    secagents_gate.py webfetch        PreToolUse   matcher WebFetch
    secagents_gate.py agent           PreToolUse   matcher Agent
    secagents_gate.py mcp             PreToolUse   matcher mcp__burp__.*
    secagents_gate.py subagent-start  SubagentStart

and one manual entry point for testing a command without running it:

    secagents_gate.py classify "nmap -sV 192.0.2.10"

The hook payload arrives on stdin as JSON. The response is printed to stdout
as JSON and the exit code is always 0; a PreToolUse response carries
hookSpecificOutput.permissionDecision = allow | ask | deny.

Rules implemented (see conventions/shared-rules.md):

* Tier classification from hooks/tiers.json (programs, patterns, hard stops).
* Targets (IPs, CIDRs, hostnames, URLs) are extracted from the command and
  checked against the active engagement's scope.yaml. out_of_scope wins.
* Tier 0: allow silently. Hard stop: deny.
* No active engagement: Tier 1 asks, Tier 2+ denies.
* Tier 1: allow when every target is in scope or a known third party and
  tier 1 is autonomous; otherwise ask.
* Tier 2: every target must be declared; ask with the expected impact.
  Autonomous only in a lab engagement that lists 2 in autonomous_tiers.
* Tier 3: as Tier 2, and autonomous only in a lab engagement that lists 3.
  Approving the prompt delegates execution to the agent.
* Test windows, allowed_tiers, and the sandbox declaration are enforced.
* Mobile app ids and contract addresses in scope.yaml are targets too; an
  out-of-scope app or contract is denied like an out-of-scope host.
* Chain tools (cast, forge, anvil) pointed only at a local node are Tier 0; a
  broadcast anywhere else is Tier 3 and must name an in-scope contract.
* roe.required_user_agent: HTTP tools aimed at in-scope hosts must carry it.
* roe.max_requests_per_second: scanners aimed at in-scope hosts must set a
  rate flag at or under it (tiers.json rate_limit_flags), or are denied.
* `python scripts/authz_replay.py run` is classified as program
  authz_replay (GATED_SCRIPTS): its replay set is parsed, every request's
  host is scope-checked, and write requests take autonomy.write_request_tier.
* Control operators inside quotes do not split a command, and wallet keys,
  mnemonics, and auth headers are redacted before anything is logged.
* Every non-Tier-0 decision is appended to <engagement>/approvals.log.
* approvals.log and hunt.db are protected: an agent's Write, Edit, redirect,
  sqlite3, or other write to either is denied in every mode (pre-write).
* An "ask" becomes a "deny" when the session's permission_mode can answer
  prompts without a person (auto, bypassPermissions, ...); only the modes in
  tiers.json prompting_permission_modes keep it.

The engagement is resolved from SEC_ENGAGEMENT or engagements/.current, and
the engagements directory from SEC_ENGAGEMENTS_DIR, CLAUDE_PROJECT_DIR, or
the repository that contains this file.

Fails closed: an internal error produces "ask" with the error text, never a
silent allow.
"""
from __future__ import annotations

import base64
import codecs
import datetime as dt
import fnmatch
import functools
import hashlib
import ipaddress
import json
import math
import os
import re
import sqlite3
import sys
import urllib.parse
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
TIERS_PATH = HERE / "tiers.json"

TEAM_AGENTS = [
    "hunt-lead",
    "program-analyst",
    "surface-mapper",
    "app-mapper",
    "hunt-planner",
    "authz-tester",
    "auth-tester",
    "logic-tester",
    "injection-tester",
    "client-tester",
    "triage-verifier",
    "report-drafter",
]

# "TLDs" that are really file extensions; a dotted token ending in one of
# these is a filename, not a hostname.
NOT_TLDS = {
    "yaml", "yml", "json", "jsonl", "py", "pyc", "sh", "ps1", "psm1", "bat", "cmd", "txt", "md", "csv", "tsv",
    "log", "exe", "dll", "sys", "xml", "html", "htm", "js", "ts", "tsx", "jsx", "mjs", "cjs", "css", "scss",
    "pcap", "pcapng", "cap", "raw", "mem", "dmp", "vmem", "bin", "elf", "apk", "ipa", "zip", "7z", "rar",
    "tar", "gz", "tgz", "xz", "bz2", "zst", "yar", "yara", "rules", "kql", "spl", "eql", "conf", "cfg", "ini",
    "toml", "lock", "map", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "pdf", "doc", "docx", "xls",
    "xlsx", "ppt", "pptx", "docm", "xlsm", "pptm", "rtf", "evtx", "plaso", "lime", "img", "iso", "vhd",
    "vhdx", "vmdk", "ova", "ovf", "e01", "sql", "db", "sqlite", "bak", "tmp", "pem", "key", "crt", "cer",
    "der", "p12", "pfx", "jks", "nmap", "gnmap", "sarif", "sbom", "cdx", "spdx", "pub", "sig", "asc",
    "gpg", "env", "example", "sample", "template", "tpl", "j2", "jinja", "rc", "bashrc", "zshrc", "profile",
    "gitignore", "gitattributes", "editorconfig", "pyi", "pyd", "so", "dylib", "o", "a", "lib", "class",
    "jar", "war", "ear", "whl", "egg", "deb", "rpm", "msi", "scr", "lnk", "hta", "vbs", "vba", "wsf",
    "jse", "vbe", "ps1xml", "xaml", "reg", "hiv", "dat", "idx", "pf", "mft", "cache", "swp", "old", "orig",
    "patch", "diff", "rej", "pid", "sock", "service", "timer", "desktop", "plist", "mobileconfig",
    "vmx", "vmsd", "vmxf", "nvram", "vbox", "vdi", "qcow", "qcow2", "snap", "ovpn", "kdbx", "wordlist",
    "sol", "vy", "yul", "abi", "smali", "dex", "aab", "xapk", "apks", "hbc", "jsbundle", "bundle",
    "http", "har", "localhost",
}

# The IANA root zone list (https://data.iana.org/TLD/tlds-alpha-by-domain.txt).
# In the command check, a bare dotted token counts as a host only if its last
# label is a real TLD, so p.hdr or json.load is not read as an undeclared host.
# If the file is missing or short, the check falls back to NOT_TLDS alone.
TLD_LIST_PATH = HERE / "tlds-alpha-by-domain.txt"
# Not in the root zone, but they name real targets: RFC 2606/6761/6762/7686
# special-use names, the ICANN-reserved .internal, and common lab and CTF names.
SPECIAL_TLDS = {"test", "example", "invalid", "localhost", "local", "onion", "internal", "alt", "arpa",
                "lan", "home", "corp", "intranet", "private", "htb", "thm"}
# A local path is exempt from the host check only in a segment run by a Tier 0
# program that is not an interpreter, since interpreter code can open sockets.
INTERPRETERS = {"python", "py", "python3", "node", "deno", "bun", "perl", "ruby", "php", "bash", "sh", "zsh",
                "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "osascript", "lua", "tclsh", "java"}
# Repository scripts that only read and write local files. Quoted argument
# values given to them (evidence.py --note "...") are data, so tool names in
# them do not trigger tier patterns. Scripts that send traffic are not listed.
LOCAL_REPO_SCRIPTS = {"evidence", "validate", "run_scenario", "new_engagement", "scope_filter",
                      "precommit_block_engagements"}
# Tier 0 tools under scripts/hunt/ (tiers.json hunt_scripts with tier 0).
LOCAL_HUNT_SCRIPTS = {"db", "plan", "roi", "jsmap", "recon", "oob"}

# Plan decisions are the operator's, made in their own terminal, which never
# reaches this hook (HANDOFF.md, Phase 5 gate entry). A db.py plan approve,
# deny, or revoke seen here came from Claude and is denied in every mode.
PLAN_DECISION_VERBS = {"approve", "deny", "revoke"}

SEGMENT_SPLIT = re.compile(r"(?:\|\||&&|;|\||\r?\n|\$\(|`|\{\s*|\}\s*)")
ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
PREFIX_WORDS = {"sudo", "doas", "time", "nohup", "env", "command", "exec", "nice", "ionice", "proxychains",
                "proxychains4", "timeout", "builtin", "xargs", "stdbuf", "unbuffer", "script", "caffeinate",
                "winpty", "runas", "start", "call"}
# Prefix-word options that take a separate value (`xargs -n 1 nmap`), so the value is not read as the program.
PREFIX_OPTIONS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "--user", "--group", "--host", "--prompt",
             "--role", "--type", "--other-user", "--chdir", "--chroot", "--close-from"},
    "doas": {"-u", "-C"},
    "xargs": {"-n", "-I", "-L", "-P", "-s", "-d", "-E", "-a", "-e", "--max-args", "--max-lines", "--max-procs",
              "--max-chars", "--delimiter", "--eof", "--arg-file", "--process-slot-var"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "env": {"-u", "-C", "--unset", "--chdir"},
    "time": {"-f", "-o", "--format", "--output"},
    "exec": {"-a"},
    "proxychains": {"-f"},
    "proxychains4": {"-f"},
    "caffeinate": {"-t", "-w"},
    "script": {"-E", "-I", "-O", "-B", "-T", "-m", "--echo", "--log-in", "--log-out", "--log-io", "--log-timing",
               "--logging-format", "--output-limit"},
}
# Options whose value is a whole command line: classified as a wrapped shell (sh -c).
PREFIX_COMMAND_OPTIONS = {"script": {"-c", "--command"}, "env": {"-S", "--split-string"}}
WINDOWS_PREFIXES = {"start", "runas", "call"}  # take /switches
# Shell keywords that come before a command, and segments that are loop headers or closers with no command.
SHELL_KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!"}
SHELL_NO_COMMAND = {"for", "select", "done", "fi", "esac"}
# Flags that only print a version or usage. Subcommand words are left out: `kubectl version` asks the cluster.
VERSION_HELP_FLAGS = {"--version", "-version", "-Version", "-V", "--help", "-help", "-Help", "-h", "-hh", "-?",
                      "/?", "--usage"}
STRIP_EXT = (".exe", ".py", ".sh", ".ps1", ".cmd", ".bat", ".pl", ".rb", ".js", ".com")

# Repository scripts that send target traffic themselves. Run by a Python
# interpreter, they are classified as their own program, so
# `python scripts/authz_replay.py run ...` is program authz_replay in
# tiers.json (tier, target files, rate flags). The subcommands listed here
# only read local files and stay Tier 0; any other subcommand is gated.
# Matched by basename, so scripts/hunt/probe.py and flow.py are covered.
GATED_SCRIPTS = {"authz_replay": {"check", "-h", "--help"},
                 "probe": {"check", "-h", "--help"},
                 "flow": {"check", "history", "-h", "--help"}}
PYTHON_RE = re.compile(r"^(?:python[0-9.]*|py)$")

# The host follows any userinfo@ (up to the last @ before / ? #) and ends at / ? # (Phase 3 gate fix 5b).
URL_RE = re.compile(r"\b([a-z][a-z0-9+.-]{1,15})://(?:[^/?#\s'\"<>`]*@)?(\[[0-9a-fA-F:.]+\]|[^/?#\s'\"<>:@`\\]+)"
                    r"(?::(\d{1,5}))?([^\s'\"<>`]*)", re.I)
IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?!\d)")
IPV6_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]|(?<![\w:])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?![\w:])")
HOST_RE = re.compile(r"(?<![\w./\-\\])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})(?![\w\-])", re.I)
LOCALHOST_RE = re.compile(r"(?<![\w.-])localhost(?![\w.-])", re.I)
NET_DEVICE_TARGET_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s'\"<>`;|&()]+)/")
VAR_RE = re.compile(r"\$\{?[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%|\$env:|\$\(")
HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")

TOKEN_RE = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def jsonable(obj: Any) -> Any:
    """Convert YAML-native dates and datetimes to ISO strings for JSON Schema validation."""
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [jsonable(v) for v in obj]
    if isinstance(obj, (dt.date, dt.datetime)):
        return obj.isoformat()
    return obj


def load_tiers() -> dict[str, Any]:
    with TIERS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def read_payload() -> dict[str, Any]:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    return json.loads(raw)


def emit(obj: dict[str, Any] | None) -> None:
    if obj is not None:
        sys.stdout.write(json.dumps(obj))
        sys.stdout.write("\n")
    sys.stdout.flush()


def pre_response(decision: str, reason: str | None = None, context: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"hookEventName": "PreToolUse", "permissionDecision": decision}
    if reason:
        out["permissionDecisionReason"] = reason
    if context:
        out["additionalContext"] = context
    return {"hookSpecificOutput": out}


def strip_ext(name: str) -> str:
    low = name.lower()
    for ext in STRIP_EXT:
        if low.endswith(ext):
            return low[: -len(ext)]
    return low


def tokenize(segment: str) -> list[str]:
    toks = []
    for t in TOKEN_RE.findall(segment):
        if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
            t = t[1:-1]
        toks.append(t)
    return toks


def mask_quoted(command: str) -> str:
    """Blank out quoted text so control operators inside quotes do not split segments.

    `grep -E "a|nuclei" file` is one grep, not a pipe into nuclei. Double-quoted
    text that contains command substitution ($( or a backtick) is left alone,
    because the shell executes it. Backslash escapes outside quotes are skipped,
    so `\\'` cannot open a fake quoted region. Unbalanced quotes return the
    command unchanged, which keeps the old quote-blind split (fails closed).
    """
    out = list(command)
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            j = command.find("'", i + 1)
            if j == -1:
                return command
            for k in range(i + 1, j):
                out[k] = "_"
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            while j < n and command[j] != '"':
                j += 2 if command[j] == "\\" else 1
            if j >= n:
                return command
            body = command[i + 1:j]
            if "$(" not in body and "`" not in body:
                for k in range(i + 1, j):
                    out[k] = "_"
            i = j + 1
            continue
        i += 1
    return "".join(out)


def split_segments(command: str) -> list[str]:
    """Split a command on shell control operators that are not inside quotes."""
    masked = mask_quoted(command)
    parts: list[str] = []
    last = 0
    for m in SEGMENT_SPLIT.finditer(masked):
        parts.append(command[last:m.start()])
        last = m.end()
    parts.append(command[last:])
    return [s.strip() for s in parts if s and s.strip()]


SECRET_PATTERNS = [
    (re.compile(r"(?i)(--private-key[= ]\s*['\"]?)(0x)?[0-9a-f]{64}"), r"\1<redacted>"),
    (re.compile(r"(?i)(--mnemonic[= ]\s*)(['\"])[^'\"]+\2"), r"\1<redacted>"),
    (re.compile(r"(?i)((?:authorization|cookie|x-api-key|api-key|x-auth-token)\s*:\s*)[^'\"\r\n]+"), r"\1<redacted>"),
]


def redact(text: str) -> str:
    """Remove wallet keys, mnemonics, and auth headers before a command is logged or shown."""
    for pat, repl in SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text


def strip_heredocs(command: str) -> str:
    """Remove heredoc bodies so file content is not classified as commands."""
    lines = command.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = HEREDOC_RE.search(line)
        if m:
            terminator = m.group(2)
            i += 1
            while i < len(lines) and lines[i].strip() != terminator:
                i += 1
            # skip the terminator line too
        i += 1
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Engagement and scope
# ---------------------------------------------------------------------------

def engagements_dir() -> Path:
    env = os.environ.get("SEC_ENGAGEMENTS_DIR")
    if env:
        return Path(env)
    proj = os.environ.get("CLAUDE_PROJECT_DIR")
    if proj and (Path(proj) / "engagements").is_dir():
        return Path(proj) / "engagements"
    return REPO_ROOT / "engagements"


def active_engagement() -> tuple[str | None, Path | None]:
    base = engagements_dir()
    eid = os.environ.get("SEC_ENGAGEMENT", "").strip()
    if not eid:
        cur = base / ".current"
        if cur.is_file():
            eid = cur.read_text(encoding="utf-8").strip()
    if not eid:
        return None, None
    return eid, base / eid


class AssetSet:
    def __init__(self, data: dict[str, Any] | None, cover_subdomains: bool = False):
        data = data or {}
        # An exclusion covers everything under it: out_of_scope corp.example.test
        # must also exclude vpn.corp.example.test, even when *.example.test is in
        # scope. In-scope domains stay exact unless written as *.domain.
        self.cover_subdomains = cover_subdomains
        self.domains = [str(d).lower().strip() for d in (data.get("domains") or [])]
        self.hosts = {str(h).lower().strip() for h in (data.get("hosts") or [])}
        self.networks: list[ipaddress._BaseNetwork] = []
        for r in data.get("ip_ranges") or []:
            try:
                self.networks.append(ipaddress.ip_network(str(r).strip(), strict=False))
            except ValueError:
                pass
        self.urls = [str(u).lower().strip() for u in (data.get("urls") or [])]
        self.cloud = data.get("cloud_accounts") or []
        self.repos = [str(r).lower() for r in (data.get("repositories") or [])]
        # Mobile app ids look like hostnames (co.example.app), so the target
        # extractor reports them as hosts; match them here. Store prefixes such
        # as google_play_app_id: are dropped.
        self.apps = {str(a).strip().lower().split(":", 1)[-1] for a in (data.get("mobile_apps") or []) if str(a).strip()}
        self.contracts = {str(c.get("address", "")).lower() for c in (data.get("contracts") or [])
                          if isinstance(c, dict) and c.get("address")}

    def matches_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if host in self.hosts or host in self.apps:
            return True
        for d in self.domains:
            if d.startswith("*."):
                apex = d[2:]
                if host == apex or host.endswith("." + apex):
                    return True
            elif host == d or (self.cover_subdomains and host.endswith("." + d)):
                return True
        return False

    def matches_ip(self, ip: str) -> bool:
        try:
            obj = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            return False
        for n in self.networks:
            if obj.version != n.version:
                continue
            if obj.num_addresses == 1:
                if obj.network_address in n:
                    return True
            elif obj.subnet_of(n):  # type: ignore[arg-type]
                return True
        return False

    def matches_url(self, url: str) -> bool:
        u = url.lower()
        for p in self.urls:
            if u.startswith(p) or u.rstrip("/") == p.rstrip("/"):
                return True
        return False

    def providers(self) -> set[str]:
        return {str(c.get("provider", "")).lower().split("-")[0] for c in self.cloud if isinstance(c, dict)}


class Scope:
    def __init__(self, data: dict[str, Any], tiers: dict[str, Any], eid: str, path: Path):
        self.id = eid
        self.path = path
        eng = data.get("engagement") or {}
        self.environment = str(eng.get("environment", "prod")).lower()
        auto = data.get("autonomy") or {}
        self.allowed = {int(t) for t in (auto.get("allowed_tiers") or [0])}
        self.autonomous = {int(t) for t in (auto.get("autonomous_tiers") or [0])}
        self.write_tier = 2 if auto.get("write_request_tier") == 2 else 3
        self.standing = [a for a in (auto.get("standing_approvals") or []) if isinstance(a, dict)]
        self.sandbox_declared = bool((data.get("sandbox") or {}).get("declared"))
        self.sandbox_name = str((data.get("sandbox") or {}).get("name", ""))
        roe = data.get("roe") or {}
        self.windows = roe.get("test_windows") or []
        self.agreed_evasion = [str(x) for x in (roe.get("agreed_evasion") or [])]
        self.required_ua = str(roe.get("required_user_agent") or "").strip()
        try:
            self.max_rps = float(roe.get("max_requests_per_second") or 0)
        except (TypeError, ValueError):
            self.max_rps = 0.0
        self.oob = [str(d).lower().strip().lstrip("*.") for d in (roe.get("oob_domains") or []) if str(d).strip()]
        self.inside = AssetSet(data.get("in_scope"))
        self.outside = AssetSet(data.get("out_of_scope"), cover_subdomains=True)
        third = {h.lower() for h in tiers.get("third_party_default", [])}
        third |= {str(h).lower() for h in (data.get("third_party_allowed") or [])}
        self.third_party = third

    def is_third_party(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if host in self.third_party:
            return True
        # Callback hosts under the operator's own OOB domain are payload
        # destinations, not targets.
        if any(host == d or host.endswith("." + d) for d in self.oob):
            return True
        for t in self.third_party:
            if t.startswith("*.") and (host == t[2:] or host.endswith(t[1:])):
                return True
        return False

    def classify_target(self, target: dict[str, str]) -> str:
        """Return 'out', 'in', 'third_party', or 'unknown'."""
        kind, value = target["kind"], target["value"]
        host = target.get("host", value)
        if kind == "ip":
            if self.outside.matches_ip(value):
                return "out"
            if self.inside.matches_ip(value):
                return "in"
            if self.is_third_party(value):
                return "third_party"
            return "unknown"
        if kind == "url":
            if self.outside.matches_url(value) or self.outside.matches_host(host) or self.outside.matches_ip(host):
                return "out"
            if self.inside.matches_url(value) or self.inside.matches_host(host) or self.inside.matches_ip(host):
                return "in"
            if self.is_third_party(host):
                return "third_party"
            return "unknown"
        # host
        if self.outside.matches_host(value):
            return "out"
        if self.inside.matches_host(value):
            return "in"
        if self.is_third_party(value):
            return "third_party"
        return "unknown"

    def window_status(self) -> tuple[bool, str]:
        if not self.windows:
            return True, "no test windows declared"
        now = dt.datetime.now(dt.timezone.utc).astimezone()
        for w in self.windows:
            try:
                start = _parse_dt(str(w.get("start")))
                end = _parse_dt(str(w.get("end")))
            except Exception:
                continue
            if start <= now <= end:
                return True, f"window open until {end.isoformat(timespec='minutes')}"
        return False, "outside every declared test window"

    def summary(self) -> str:
        def head(items: list[str], n: int = 5) -> str:
            items = [str(i) for i in items]
            return ", ".join(items[:n]) + (f" (+{len(items) - n} more)" if len(items) > n else "")

        ok, wtext = self.window_status()
        lines = [
            f"Active engagement: {self.id} (environment: {self.environment})",
            f"Scope file: {self.path / 'scope.yaml'}",
            f"Allowed tiers: {sorted(self.allowed)}; autonomous tiers: {sorted(self.autonomous)}"
            + ("" if self.environment == "lab" else " (Tier 2+ always prompts outside lab)"),
            f"Test window: {wtext}",
            f"Sandbox declared: {self.sandbox_declared}" + (f" ({self.sandbox_name})" if self.sandbox_name else ""),
            "In scope: domains [" + head(self.inside.domains) + "]; hosts [" + head(sorted(self.inside.hosts))
            + "]; ip_ranges [" + head([str(n) for n in self.inside.networks]) + "]; urls [" + head(self.inside.urls)
            + "]; cloud providers [" + head(sorted(self.inside.providers())) + "]; mobile apps ["
            + head(sorted(self.inside.apps)) + "]; contracts [" + head(sorted(self.inside.contracts)) + "]",
            "Out of scope: domains [" + head(self.outside.domains) + "]; hosts [" + head(sorted(self.outside.hosts))
            + "]; ip_ranges [" + head([str(n) for n in self.outside.networks]) + "]; mobile apps ["
            + head(sorted(self.outside.apps)) + "]; contracts [" + head(sorted(self.outside.contracts)) + "]",
        ]
        if self.required_ua:
            lines.append(f"Required User-Agent text on every in-scope HTTP request: '{self.required_ua}' "
                         f"(write it literally in the command; the gate checks).")
        if self.max_rps > 0:
            lines.append(f"Request rate cap on every in-scope command: {_fmt(self.max_rps)} requests/s. Set the "
                         f"scanner's rate flag at or under it (nuclei -rl, ffuf -rate, nmap --max-rate, "
                         f"sqlmap --delay); the gate denies scanners without one. One scanner at a time.")
        lines += [
            "Read scope.yaml in full before acting. Refuse any work on assets not listed in in_scope. "
            "Write artifacts to the engagement directory; follow conventions/shared-rules.md.",
        ]
        return "\n".join(lines)


def _parse_dt(s: str) -> dt.datetime:
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    d = dt.datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.astimezone()
    return d


def load_scope(tiers: dict[str, Any]) -> tuple[Scope | None, str]:
    eid, path = active_engagement()
    if not eid or path is None:
        return None, "no active engagement (set engagements/.current or SEC_ENGAGEMENT)"
    f = path / "scope.yaml"
    if not f.is_file():
        return None, f"scope.yaml not found at {f}"
    try:
        import yaml  # type: ignore
    except ImportError:
        return None, "PyYAML is not installed; run: pip install -r requirements-dev.txt"
    try:
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return None, f"scope.yaml failed to parse: {exc}"
    if not isinstance(data, dict):
        return None, "scope.yaml is not a mapping"
    return Scope(data, tiers, eid, path), ""


def validate_scope_schema(scope: Scope) -> list[str]:
    """Validate scope.yaml against conventions/scope.schema.json if possible."""
    schema_path = REPO_ROOT / "conventions" / "scope.schema.json"
    if not schema_path.is_file():
        return []
    try:
        import jsonschema  # type: ignore
        import yaml  # type: ignore
    except ImportError:
        return []
    data = jsonable(yaml.safe_load((scope.path / "scope.yaml").read_text(encoding="utf-8")))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    return [f"{'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors[:5]]


# ---------------------------------------------------------------------------
# Target extraction
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def iana_tlds() -> frozenset[str] | None:
    """The IANA TLD list, lowercased, or None if the file is missing or implausibly short."""
    try:
        lines = TLD_LIST_PATH.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    tlds = frozenset(ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#"))
    return tlds if len(tlds) >= 1000 else None


def known_tlds(scope: "Scope | None") -> frozenset[str] | None:
    """TLDs that make a bare dotted token a host: IANA, special-use, and every TLD scope.yaml names."""
    base = iana_tlds()
    if base is None:
        return None
    extra = set(SPECIAL_TLDS)
    if scope is not None:
        for assets in (scope.inside, scope.outside):
            for name in [*assets.domains, *assets.hosts]:
                extra.add(name.rstrip(".").rsplit(".", 1)[-1])
        for name in scope.third_party:
            extra.add(name.rstrip(".").rsplit(".", 1)[-1])
    return base | frozenset(extra)


def extract_targets(command: str, tlds: frozenset[str] | None = None,
                    keep: frozenset[str] = frozenset()) -> list[dict[str, str]]:
    """Find URLs, IPs, and hostnames in a command.

    With tlds given, a bare dotted token is a host only if its last label is in
    tlds or the token is in keep (mobile app ids from scope.yaml). Without it,
    every dotted token not ending in a NOT_TLDS extension is a host; target-list
    parsing uses that default, so no list entry is dropped.
    """
    targets: dict[str, dict[str, str]] = {}
    text = command
    url_spans: list[tuple[int, int]] = []

    for m in URL_RE.finditer(text):
        scheme = m.group(1).lower()
        if scheme in {"file", "data", "javascript"}:
            continue
        host = m.group(2).strip("[]").lower()
        port = m.group(3) or ""
        path = m.group(4) or ""
        url = f"{scheme}://{host}{(':' + port) if port else ''}{path}"
        key = "url:" + url
        targets[key] = {"kind": "url", "value": url, "host": host}
        # Anything inside the URL (an IP in the path or query of an enrichment
        # API call, for example) belongs to the URL's host, not to a second target.
        url_spans.append((m.start(), m.end()))

    # Bash connects for /dev/tcp/HOST/PORT and /dev/udp/HOST/PORT, so HOST is a target in any form, and an
    # address there is not a range (Phase 3 gate fix 6b).
    for m in NET_DEVICE_TARGET_RE.finditer(text):
        host = m.group(1).lower()
        try:
            ipaddress.ip_address(host)
            kind = "ip"
        except ValueError:
            kind = "host"
        targets.setdefault(f"{kind}:{host}", {"kind": kind, "value": host, "host": host})
        url_spans.append((m.start(), m.end()))

    def inside_url(pos: int) -> bool:
        return any(s <= pos < e for s, e in url_spans)

    for m in IPV4_RE.finditer(text):
        if inside_url(m.start()):
            continue
        ip = m.group(1)
        cidr = m.group(2)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        value = f"{ip}/{cidr}" if cidr else ip
        targets.setdefault("ip:" + value, {"kind": "ip", "value": value, "host": ip})

    for m in IPV6_RE.finditer(text):
        if inside_url(m.start()):
            continue
        cand = m.group(1) or m.group(2)
        if not cand or cand.count(":") < 2:
            continue
        try:
            ipaddress.ip_address(cand)
        except ValueError:
            continue
        targets.setdefault("ip:" + cand, {"kind": "ip", "value": cand, "host": cand})

    for m in HOST_RE.finditer(text):
        if inside_url(m.start()):
            continue
        host = m.group(1).lower()
        tld = host.rsplit(".", 1)[-1]
        if tld in NOT_TLDS:
            continue
        if host.replace(".", "").isdigit():
            continue
        if tlds is not None and tld not in tlds and host not in keep:
            continue
        targets.setdefault("host:" + host, {"kind": "host", "value": host, "host": host})

    if LOCALHOST_RE.search(text):
        targets.setdefault("host:localhost", {"kind": "host", "value": "localhost", "host": "localhost"})

    return list(targets.values())


ADDRESS_RE = re.compile(r"(?<![0-9a-fA-Fx])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")


def extract_addresses(command: str) -> list[str]:
    """EVM addresses named in the command, lowercased, in order of appearance."""
    seen: list[str] = []
    for m in ADDRESS_RE.finditer(command):
        a = m.group(0).lower()
        if a not in seen:
            seen.append(a)
    return seen


REPLAY_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
REPLAY_MAX_REQUESTS = 200
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


def parse_request_set(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse a replay set for scripts/authz_replay.py: (requests, errors).

    The format is the .http file of editor REST clients. Requests are
    separated by lines starting with ###, whose remaining text names the
    request. Each request is optional # comments (# @owner NAME says which
    session owns the object), a request line METHOD URL [HTTP/x], header
    lines, a blank line, and an optional body. The URL is absolute, or a
    path with a Host header (a raw request pasted from Burp), which means
    https. The gate and the script both parse with this function, so the
    hosts the gate checks are the hosts the script sends to.
    """
    blocks: list[tuple[str, int, list[str]]] = []
    name, start, cur = "", 1, []
    for no, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        if line.startswith("###"):
            blocks.append((name, start, cur))
            name, start, cur = line[3:].strip(), no + 1, []
        else:
            cur.append(line)
    blocks.append((name, start, cur))

    requests: list[dict[str, Any]] = []
    errors: list[str] = []
    for name, start, lines in blocks:
        i, owner = 0, ""
        while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith(("#", "//"))):
            m = re.match(r"^\s*(?:#|//)\s*@owner\s+(\S+)\s*$", lines[i])
            if m:
                owner = m.group(1)
            i += 1
        if i == len(lines):
            continue  # an empty block: text before the first ### or a trailing separator
        line_no = start + i
        label = f"request {len(requests) + 1}" + (f" '{name}'" if name else "") + f" (line {line_no})"
        parts = lines[i].split()
        if (len(parts) not in (2, 3) or not re.fullmatch(r"[A-Za-z]{1,12}", parts[0])
                or (len(parts) == 3 and not parts[2].upper().startswith("HTTP/"))):
            errors.append(f"{label}: expected METHOD URL [HTTP/x], got {lines[i].strip()[:80]!r}")
            continue
        method, target = parts[0].upper(), parts[1]
        headers: list[tuple[str, str]] = []
        i += 1
        bad_header = False
        while i < len(lines) and lines[i].strip():
            hname, sep, value = lines[i].partition(":")
            if not sep or not HEADER_NAME_RE.match(hname.strip()):
                if not lines[i].startswith(":"):  # HTTP/2 pseudo-headers from Burp are dropped
                    errors.append(f"{label}: malformed header line {lines[i].strip()[:80]!r}")
                    bad_header = True
            else:
                headers.append((hname.strip(), value.strip()))
            i += 1
        body = "\n".join(lines[i + 1:]).rstrip("\n") if i < len(lines) else ""
        if bad_header:
            continue
        host_hdr = next((v for k, v in headers if k.lower() == "host"), "").lower()
        if re.match(r"^https?://", target, re.I):
            url = target
        elif target.startswith("/") and host_hdr:
            url = f"https://{host_hdr}{target}"
        else:
            errors.append(f"{label}: the URL must be absolute (https://host/path), or a path with a Host header")
            continue
        split = urllib.parse.urlsplit(url)
        host = (split.hostname or "").lower()
        if not host or VAR_RE.search(url) or "{{" in url:
            errors.append(f"{label}: no literal host in {url[:80]!r}")
            continue
        if host_hdr and host_hdr.split(":")[0].strip("[]") != host:
            errors.append(f"{label}: Host header {host_hdr!r} does not match the URL host {host!r}")
            continue
        if method == "DELETE":
            errors.append(f"{label}: DELETE is never replayed (shared rules section 3, hard stop 2); the operator "
                          f"runs a single delete by hand if one is needed")
            continue
        if method not in REPLAY_METHODS:
            errors.append(f"{label}: method {method} is not replayed (allowed: {', '.join(sorted(REPLAY_METHODS))})")
            continue
        requests.append({"name": name or f"request-{len(requests) + 1}", "owner": owner, "method": method,
                         "url": url, "host": host, "headers": headers, "body": body, "line": line_no})
    if not requests and not errors:
        errors.append("no requests")
    if len(requests) > REPLAY_MAX_REQUESTS:
        errors.append(f"{len(requests)} requests is over the limit of {REPLAY_MAX_REQUESTS}; split the set")
    return requests, errors


def _read_target_file(raw_path: str, kind: str, cwd: str | None, tiers: dict[str, Any]) -> tuple[list[dict[str, str]], dict[str, Any] | None, str | None]:
    """Targets listed in a file named by a scanner flag: (targets, note, error).

    kind "list" is one target per line (host, IP, CIDR, or URL; blank lines and
    # comments skipped). kind "request" is a raw HTTP request (sqlmap -r,
    ffuf -request) whose Host header and absolute request line name the target.
    A line that names no recognisable target is kept as-is so it is reported
    as undeclared rather than silently dropped.
    """
    if not raw_path or VAR_RE.search(raw_path):
        return [], None, f"{raw_path or '(missing)'}: the path is missing or uses a variable"
    path = Path(os.path.expanduser(raw_path))
    if not path.is_absolute():
        path = Path(cwd or os.getcwd()) / path
    max_bytes = int(tiers.get("target_file_max_bytes", 1048576))
    max_entries = int(tiers.get("target_file_max_entries", 20000))
    try:
        if not path.is_file():
            return [], None, f"{raw_path}: file not found"
        data = path.read_bytes()
    except OSError as exc:
        return [], None, f"{raw_path}: cannot read ({exc})"
    if len(data) > max_bytes:
        return [], None, f"{raw_path}: {len(data)} bytes is over the {max_bytes}-byte limit; split it"
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    found: list[dict[str, str]] = []
    writes = 0
    set_methods: list[str] = []
    if kind == "request_set":
        requests, errors = parse_request_set(text)
        if errors:
            return [], None, f"{raw_path}: {'; '.join(errors[:5])}" + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
        for r in requests:
            found += extract_targets(r["url"]) or [{"kind": "host", "value": r["host"], "host": r["host"]}]
        entries = len(requests)
        writes = sum(1 for r in requests if r["method"] not in SAFE_METHODS)
        set_methods = sorted({r["method"] for r in requests})
    elif kind == "request":
        lines = text.split("\n")
        parts = lines[0].split() if lines else []
        if len(parts) > 1 and re.match(r"^https?://", parts[1], re.I):
            found += extract_targets(parts[1])
        for line in lines[1:]:
            if not line.strip():
                break
            name, _, value = line.partition(":")
            if name.strip().lower() == "host" and value.strip():
                host = value.strip().lower()
                if host.startswith("["):
                    host = host[1:].split("]")[0]
                elif host.count(":") == 1:
                    host = host.rsplit(":", 1)[0]
                found.append({"kind": "host", "value": host, "host": host})
        if not found:
            return [], None, f"{raw_path}: no Host header or absolute URL in the request"
        entries = 1
    else:
        entries = 0
        for line in text.split("\n"):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            entries += 1
            if entries > max_entries:
                return [], None, f"{raw_path}: more than {max_entries} entries; split it"
            hits = extract_targets(s)
            found += hits or [{"kind": "host", "value": s.lower(), "host": s.lower()}]
        if not entries:
            return [], None, f"{raw_path}: no entries"
    note = {"path": raw_path, "kind": kind, "entries": entries, "sha256": hashlib.sha256(data).hexdigest()}
    if kind == "request_set":
        note["writes"] = writes
        note["methods"] = set_methods
    return found, note, None


def targets_from_files(command: str, tiers: dict[str, Any], cwd: str | None) -> tuple[list[dict[str, str]], list[dict[str, Any]], list[str]]:
    """Targets from files named by the scanner flags in tiers.json target_file_flags."""
    flag_map = {strip_ext(k): v for k, v in tiers.get("target_file_flags", {}).items()}
    targets: list[dict[str, str]] = []
    notes: list[dict[str, Any]] = []
    errors: list[str] = []
    for seg in split_segments(strip_heredocs(command)):
        prog, args = _program_and_args(seg)
        inner = _inner_shell_command(prog, args)
        if inner:
            t2, n2, e2 = targets_from_files(inner, tiers, cwd)
            targets += t2
            notes += n2
            errors += e2
            continue
        flags = flag_map.get(prog)
        if not flags:
            continue
        for i, arg in enumerate(args):
            name, eq, value = arg.partition("=")
            if name not in flags:
                continue
            raw = value if eq else (args[i + 1] if i + 1 < len(args) else "")
            found, note, err = _read_target_file(raw, flags[name], cwd, tiers)
            if err:
                errors.append(f"{prog} {name} {err}")
            else:
                targets += found
                notes.append({**note, "program": prog})  # type: ignore[dict-item]
    return targets, notes, errors


# A shell word, quotes included (--header="Referer: x" is one word); a header value starts `Name:` but not `Name://`.
WORD_RE = re.compile(r"""(?:[^\s"']+|"[^"]*"|'[^']*')+""")
HEADER_VALUE_RE = re.compile(r"^\s*[A-Za-z0-9!#%&*+.^_|~-]+\s*:(?!//)")
ROUTING_HEADER_RE = re.compile(r"(?i)(?<![-_])host\s*:")
# An output redirection (>, >>, 2>, &>, *>, >|) with its file attached or in the next word.
REDIRECT_RE = re.compile(r"^(?:\d|&|\*)?>>?\|?(.*)$")
NET_DEVICE_RE = re.compile(r"/dev/(?:tcp|udp)/")


def drop_data_values(command: str, tiers: dict[str, Any]) -> str:
    """The command without words that are data rather than targets, for target extraction.

    Header values of HTTP tools (tiers.json header_flags, Phase 3 gate fix 4): a Referer or Origin URL is sent to
    the request's target, not contacted. A value naming Host, which can route the request, stays, and so does one
    that is not a `Name: value` header. Output files (output_flags, redirections, tee's files; fix 6): a file
    written is not contacted, but a redirection to /dev/tcp or /dev/udp opens a connection, so it stays, and a
    segment with process substitution is left whole. Command substitution is its own segment, so its targets stay.
    """
    header_map = {k: set(v) for k, v in tiers.get("header_flags", {}).items()}
    output_map = {k: set(v) for k, v in tiers.get("output_flags", {}).items()}
    out: list[str] = []
    changed = False
    for seg in split_segments(command):
        prog = _program_and_args(seg)[0]
        headers, outputs = header_map.get(prog, set()), output_map.get(prog, set())
        words = WORD_RE.findall(seg)
        kept: list[str] = []
        i = 0
        while i < len(words) and ">(" not in seg and "<(" not in seg:
            name, eq, value = words[i].partition("=")
            raw = value if eq else (words[i + 1] if i + 1 < len(words) else "")
            raw = raw.replace('"', "").replace("'", "")
            redirect = REDIRECT_RE.match(words[i])
            if name in headers and HEADER_VALUE_RE.match(raw) and not ROUTING_HEADER_RE.search(raw):
                skip = 1 if eq else 2
            elif name in outputs and not raw.startswith("-"):
                skip = 1 if eq else 2
            elif redirect and not NET_DEVICE_RE.match(redirect.group(1) or raw):
                skip = 1 if redirect.group(1) else 2
            elif prog == "tee":
                skip = 1
            else:
                kept.append(words[i])
                i += 1
                continue
            i += skip
            changed = True
        out.append(" ".join(kept + words[i:]))
    # Unchanged commands keep their exact text.
    return "\n".join(out) if changed else command


def shell_unquote(text: str) -> str:
    """The text as the shell passes it to programs: quotes removed, backslash escapes and $'...' resolved.

    Operators and spacing stay, so word boundaries do not move; $VAR and $(...) are not expanded. Targets are
    read from this as well as the raw text, so quotes or a backslash spliced into a host cannot hide the host the
    client reaches (Phase 3 gate fix 5c).
    """
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            out.append("" if text[i + 1:i + 2] == "\n" else text[i + 1:i + 2])
            i += 2
        elif ch == "$" and text[i + 1:i + 2] == "'":
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            body = text[i + 2:j]
            try:
                body = codecs.decode(body, "unicode_escape")
            except (UnicodeError, ValueError):
                pass
            out.append(body)
            i = j + 1
        elif ch == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            out.append(text[i + 1:j])
            i = j + 1
        elif ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\" and text[j + 1:j + 2] in ("$", "`", '"', "\\", "\n"):
                    out.append("" if text[j + 1] == "\n" else text[j + 1])
                    j += 2
                else:
                    out.append(text[j])
                    j += 1
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


PS_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"
PS_DOUBLE_QUOTES = '"\u201c\u201d\u201e'
PS_UNICODE_ESCAPE_RE = re.compile(r"u\{([0-9a-fA-F]{1,6})\}")


def powershell_unquote(text: str) -> str:
    """The text as PowerShell passes it: quotes (typographic ones too) removed, backtick escapes resolved.

    A backtick outside single quotes escapes the next character, `u{...} is a code point, and a backtick at
    the end of a line continues it. Read alongside the raw and shell_unquote() text (Phase 3 gate fix 5d).
    """
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if ch == "`" and quote != "'":
            m = PS_UNICODE_ESCAPE_RE.match(text, i + 1)
            if m and int(m.group(1), 16) <= 0x10FFFF:
                out.append(chr(int(m.group(1), 16)))
                i = m.end()
                continue
            nxt = text[i + 1:i + 3] if text[i + 1:i + 3] == "\r\n" else text[i + 1:i + 2]
            out.append("" if nxt in ("\n", "\r\n") else nxt)
            i += 1 + len(nxt)
        elif not quote and ch in PS_SINGLE_QUOTES + PS_DOUBLE_QUOTES:
            quote = "'" if ch in PS_SINGLE_QUOTES else '"'
            i += 1
        elif ch in (PS_SINGLE_QUOTES if quote == "'" else PS_DOUBLE_QUOTES if quote else ""):
            quote = ""
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _head(items: list[str], n: int = 15) -> str:
    return ", ".join(items[:n]) + (f" (+{len(items) - n} more)" if len(items) > n else "")


def is_local_target(target: dict[str, str]) -> bool:
    host = target.get("host", target["value"]).lower()
    if host == "localhost":
        return True
    try:
        net = ipaddress.ip_network(host, strict=False)
    except ValueError:
        return False
    if net.version == 6:
        return net == ipaddress.ip_network("::1/128")
    return net.subnet_of(ipaddress.ip_network("127.0.0.0/8"))  # type: ignore[arg-type]


def drop_local_paths(command: str, targets: list[dict[str, str]], tiers: dict[str, Any],
                     cwd: str | None) -> list[dict[str, str]]:
    """Drop bare host tokens that are existing paths under cwd and appear only in local segments.

    `grep x report.co` names a file, not a host. The exemption holds only when
    every segment that names the token runs a Tier 0 program that is not an
    interpreter; a token that also reaches curl, nmap, python, or a wrapped
    shell stays a target, so a same-named local file cannot hide a host.
    """
    if not cwd:
        return targets
    t0 = {strip_ext(p) for p in tiers.get("tier0_programs", [])}
    segments = []
    for seg in split_segments(strip_heredocs(command)):
        prog = _program_and_args(seg)[0]
        if prog:
            segments.append((prog, seg))
    kept = []
    for t in targets:
        if t["kind"] == "host":
            try:
                exists = (Path(cwd) / t["value"]).exists()
            except (OSError, ValueError):
                exists = False
            if exists:
                name = re.compile(r"(?<![\w.-])" + re.escape(t["value"]) + r"(?![\w.-])", re.I)
                runners = [prog for prog, seg in segments if name.search(seg)]
                if runners and all(p in t0 and p not in INTERPRETERS for p in runners):
                    continue
        kept.append(t)
    return kept


# ---------------------------------------------------------------------------
# Command classification
# ---------------------------------------------------------------------------

def _program_and_args(segment: str) -> tuple[str, list[str]]:
    toks = tokenize(segment)
    # A subshell's ( and shell keywords are not programs: `(nmap ...)`, `do nmap ...`, `then nmap ...`. A loop
    # header or closer runs nothing itself; a case arm's command follows its `pattern)`.
    if toks and toks[0].startswith("(") and not toks[0].startswith("(("):
        toks[0] = toks[0].lstrip("(")
        if not toks[0]:
            toks.pop(0)
    while toks and toks[0] in SHELL_KEYWORDS:
        toks.pop(0)
    if toks and toks[0] == "case":
        arm = next((i for i, t in enumerate(toks) if t.endswith(")") and "(" not in t), None)
        toks = toks[arm + 1:] if arm is not None else []
    elif toks and toks[0].endswith(")") and "(" not in toks[0]:
        toks.pop(0)  # the next case arm's pattern
    if not toks or toks[0] in SHELL_NO_COMMAND:
        return "", []
    while toks and ENV_ASSIGN.match(toks[0]):
        toks.pop(0)
    while toks and strip_ext(toks[0].replace("\\", "/").split("/")[-1]) in PREFIX_WORDS:
        word = strip_ext(toks.pop(0).replace("\\", "/").split("/")[-1])
        # Skip the prefix word's options and their values; a command-string option becomes a wrapped shell.
        while toks and ((toks[0].startswith("-") and (toks[0] != "-" or word == "env"))
                        or (word in WINDOWS_PREFIXES and toks[0].startswith("/"))
                        or (word == "env" and ENV_ASSIGN.match(toks[0]))):
            flag = toks.pop(0)
            name, eq, value = flag.partition("=")
            if name in PREFIX_COMMAND_OPTIONS.get(word, set()):
                line = value if eq else (toks.pop(0) if toks else "")
                rest = toks if word == "env" else []  # env -S runs the string with the remaining arguments
                return "sh", ["-c", " ".join([line, *rest]).strip()]
            if not eq and name in PREFIX_OPTIONS.get(word, set()) and toks:
                toks.pop(0)
        if word == "timeout" and toks and re.match(r"^\d", toks[0]):
            toks.pop(0)
    if not toks:
        return "", []
    prog = strip_ext(toks[0].replace("\\", "/").split("/")[-1])
    args = toks[1:]
    if PYTHON_RE.match(prog):
        i = 0
        while i < len(args) and args[i].startswith("-") and args[i] not in {"-c", "-m", "-"}:
            i += 2 if args[i] in {"-X", "-W"} else 1
        if i < len(args) and not args[i].startswith("-"):
            script = strip_ext(args[i].replace("\\", "/").split("/")[-1])
            if script in GATED_SCRIPTS and (i + 1 >= len(args) or args[i + 1] not in GATED_SCRIPTS[script]):
                return script, args[i + 1:]
    return prog, args


def _is_local_repo_script(segment: str) -> bool:
    """True if the segment runs python on scripts/<name>.py for a name in LOCAL_REPO_SCRIPTS."""
    toks = tokenize(segment)
    while toks and ENV_ASSIGN.match(toks[0]):
        toks.pop(0)
    if not toks or not PYTHON_RE.match(strip_ext(toks[0].replace("\\", "/").split("/")[-1])):
        return False
    args, i = toks[1:], 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] in {"-c", "-m", "-"}:
            return False
        i += 2 if args[i] in {"-X", "-W"} else 1
    if i >= len(args):
        return False
    parts = args[i].replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[-3] == "scripts" and parts[-2] == "hunt" and parts[-1].endswith(".py"):
        return parts[-1][:-3] in LOCAL_HUNT_SCRIPTS
    return (len(parts) >= 2 and parts[-2] == "scripts" and parts[-1].endswith(".py")
            and parts[-1][:-3] in LOCAL_REPO_SCRIPTS)


def _plan_decision(segment: str) -> str | None:
    """The verb if the segment runs python on a db.py with `plan approve|deny|revoke`, else None.

    Matches db.py by basename and does not parse its options, since argparse
    accepts abbreviated long options (--act for --actor). Errs toward denying.
    """
    prog, args = _program_and_args(segment)
    if not PYTHON_RE.match(prog):
        return None
    args = [a.strip("'\"") for a in args]
    for i, arg in enumerate(args):
        if arg.replace("\\", "/").split("/")[-1] == "db.py":
            rest = args[i + 1:]
            if "plan" not in rest:
                return None
            return next((v for v in rest[rest.index("plan") + 1:] if v in PLAN_DECISION_VERBS), None)
    return None


def _inner_shell_command(prog: str, args: list[str]) -> str | None:
    """Return the command string wrapped by bash -c / powershell -Command, if any."""
    if prog in {"bash", "sh", "zsh", "dash", "ksh", "fish"}:
        for i, a in enumerate(args):
            if a in {"-c", "-lc", "-ic", "-ec", "-xc"} and i + 1 < len(args):
                return args[i + 1]
        return None
    if prog in {"powershell", "pwsh"}:
        for i, a in enumerate(args):
            low = a.lower()
            if re.fullmatch(r"-(c|co|com|comm|comma|comman|command)", low) and i + 1 < len(args):
                return " ".join(args[i + 1:])
            if re.fullmatch(r"-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)", low) and i + 1 < len(args):
                try:
                    return base64.b64decode(args[i + 1]).decode("utf-16-le", errors="replace")
                except Exception:  # noqa: BLE001
                    return None
        return None
    if prog == "cmd":
        for i, a in enumerate(args):
            if a.lower() in {"/c", "/k"} and i + 1 < len(args):
                return " ".join(args[i + 1:])
    return None


# ---------------------------------------------------------------------------
# Request rate
# ---------------------------------------------------------------------------

DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)")
DURATION_UNITS = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0}
RATE_UNITS = ("per_second", "per_minute", "floor_per_second", "delay_seconds", "delay_ms", "delay", "threads")


def _fmt(x: float) -> str:
    return f"{x:.4g}"


def _parse_seconds(value: str, bare_unit: str | None) -> float | None:
    """Seconds from '500ms', '1.5s', '1m30s', or a bare number in bare_unit.

    A bare number is refused when bare_unit is None (Go durations need a
    unit, and guessing one could pass an unintended rate).
    """
    v = value.strip().strip("'\"")
    if not v:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", v):
        return float(v) * DURATION_UNITS[bare_unit] if bare_unit else None
    total, pos = 0.0, 0
    for m in DURATION_RE.finditer(v):
        if m.start() != pos:
            return None
        total += float(m.group(1)) * DURATION_UNITS[m.group(2)]
        pos = m.end()
    return total if pos == len(v) and pos else None


def _rate_hint(spec: dict[str, Any], max_rps: float) -> str:
    """The flag and value that would bring a tool under max_rps."""
    cap = str(math.floor(max_rps)) if max_rps >= 1 else _fmt(max_rps)
    if spec.get("per_second"):
        return f"{spec['per_second'][0]} {cap}"
    if spec.get("per_minute"):
        return f"{spec['per_minute'][0]} {math.floor(max_rps * 60)}"
    threads_flag = (spec.get("threads") or [None])[0]
    threads = 1.0 if threads_flag else float(spec.get("default_threads", 1))
    delay = threads / max_rps
    if spec.get("delay_seconds"):
        text = f"{spec['delay_seconds'][0]} {_fmt(delay)}"
    elif spec.get("delay_ms"):
        text = f"{spec['delay_ms'][0]} {math.ceil(delay * 1000)}"
    elif spec.get("delay"):
        text = f"{spec['delay'][0]} {math.ceil(delay * 1000)}ms"
    else:
        return "a rate flag listed in hooks/tiers.json rate_limit_flags"
    return text + (f" {threads_flag} 1" if threads_flag else "")


def check_rate_limits(command: str, tiers: dict[str, Any], max_rps: float) -> tuple[list[str], list[str]]:
    """Check every rate-capable program in the command against max_rps.

    Returns (violations, settings): problems to deny on, and the rate each
    checked program sets, for the approval prompt. No rate flag, a flag in a
    variable, a value the gate cannot read, 0 (unlimited), a floor above the
    cap, or a rate over the cap is a violation. A delay flag gives a rate of
    threads divided by delay, with the tool's default thread count unless
    the command sets one.
    """
    specs = {strip_ext(k): v for k, v in tiers.get("rate_limit_flags", {}).items()}
    violations: list[str] = []
    settings: list[str] = []
    for seg in split_segments(strip_heredocs(command)):
        prog, args = _program_and_args(seg)
        inner = _inner_shell_command(prog, args)
        if inner:
            v2, s2 = check_rate_limits(inner, tiers, max_rps)
            violations += v2
            settings += s2
            continue
        spec = specs.get(prog)
        if not spec:
            continue
        units = {flag: unit for unit in RATE_UNITS for flag in spec.get(unit, [])}
        found: dict[str, str] = {}
        shown: list[str] = []
        for i, arg in enumerate(args):
            name, eq, value = arg.partition("=")
            unit = units.get(name)
            if unit is None:
                continue
            raw = value if eq else (args[i + 1] if i + 1 < len(args) else "")
            found[unit] = raw
            shown.append(f"{name} {raw}".strip())
        label = f"{prog} {' '.join(shown)}".strip()
        hint = _rate_hint(spec, max_rps)
        if not found or not (found.keys() & {"per_second", "per_minute", "delay_seconds", "delay_ms", "delay"}):
            violations.append(f"{prog} sets no rate flag (its default is {spec.get('default', 'unlimited')}); "
                              f"add {hint}")
            continue
        if any(VAR_RE.search(v) for v in found.values()):
            violations.append(f"{label}: the rate flag uses a variable the gate cannot read; write the value literally")
            continue

        def number(unit: str) -> float | None:
            raw = found[unit]
            if unit in ("delay_seconds", "delay_ms", "delay"):
                return _parse_seconds(raw, {"delay_seconds": "s", "delay_ms": "ms", "delay": None}[unit])
            try:
                return float(raw.strip("'\""))
            except ValueError:
                return None

        rate: float | None
        if "per_second" in found or "per_minute" in found:
            if "per_second" in found:
                rate = number("per_second")
            else:
                per_min = number("per_minute")
                rate = per_min / 60 if per_min is not None else None
            if rate is None:
                violations.append(f"{label}: the rate value could not be read; use {hint}")
                continue
            if rate <= 0:
                violations.append(f"{label}: 0 means unlimited; use {hint}")
                continue
        else:
            delay_unit = next(u for u in ("delay_seconds", "delay_ms", "delay") if u in found)
            delay = number(delay_unit)
            threads = number("threads") if "threads" in found else float(spec.get("default_threads", 1))
            if delay is None or threads is None:
                violations.append(f"{label}: the delay or thread value could not be read "
                                  f"(a Go duration needs a unit, for example 500ms); use {hint}")
                continue
            if delay <= 0 or threads <= 0:
                violations.append(f"{label}: a delay of 0 means unlimited; use {hint}")
                continue
            rate = threads / delay
        if "floor_per_second" in found:
            floor = number("floor_per_second")
            if floor is None or floor > max_rps:
                violations.append(f"{label}: a minimum rate above the cap of {_fmt(max_rps)}/s; remove it or lower it")
                continue
        if rate > max_rps:
            violations.append(f"{label}: about {_fmt(rate)} requests/s"
                              + (f" ({_fmt(threads)} threads / {_fmt(delay)}s)" if "per_second" not in found and "per_minute" not in found else "")
                              + f", over the cap of {_fmt(max_rps)}/s; use {hint}")
            continue
        settings.append(f"{label} (about {_fmt(rate)}/s)")
    return violations, settings


def classify(command: str, tiers: dict[str, Any], tlds: frozenset[str] | None = None,
             keep: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Classify a shell command. Returns tier, reasons, programs, flags.

    tlds and keep are passed to extract_targets for the unknown-program check.
    """
    result: dict[str, Any] = {
        "tier": 0,
        "reasons": [],
        "programs": [],
        "unknown_programs": [],
        "hard_stop": None,
        "sandbox": False,
        "scope_sensitive_only": False,
        "implicit_providers": [],
    }
    cmd = strip_heredocs(command)

    for hs in tiers.get("hard_stop_patterns", []):
        if re.search(hs["pattern"], cmd, re.S):
            result["hard_stop"] = hs["reason"]
            result["tier"] = 3
            result["reasons"].append("hard stop: " + hs["reason"])
            return result

    t3 = {strip_ext(p) for p in tiers.get("tier3_programs", [])}
    t2 = {strip_ext(p) for p in tiers.get("tier2_programs", [])}
    t1 = {strip_ext(p) for p in tiers.get("tier1_programs", [])}
    t0 = {strip_ext(p) for p in tiers.get("tier0_programs", [])}
    implicit = {k.lower(): v for k, v in tiers.get("implicit_target_programs", {}).items()}

    def bump(tier: int, reason: str) -> None:
        if tier > result["tier"]:
            result["tier"] = tier
        if reason not in result["reasons"]:
            result["reasons"].append(reason)

    for seg in split_segments(cmd):
        prog, args = _program_and_args(seg)
        if not prog:
            continue
        inner = _inner_shell_command(prog, args)
        if inner:
            sub = classify(inner, tiers, tlds, keep)
            if sub["hard_stop"]:
                result.update({"hard_stop": sub["hard_stop"], "tier": 3})
                result["reasons"].append("hard stop: " + sub["hard_stop"])
                return result
            bump(sub["tier"], f"wrapped shell command: {', '.join(sub['reasons']) or 'tier ' + str(sub['tier'])}")
            result["programs"].extend(sub["programs"])
            result["unknown_programs"].extend(sub["unknown_programs"])
            result["sandbox"] = result["sandbox"] or sub["sandbox"]
            result["implicit_providers"].extend(sub["implicit_providers"])
            continue
        result["programs"].append(prog)
        # Only version or help flags, so no target: the program prints and exits (Phase 3 gate fix 3).
        if args and all(a.strip("'\"") in VERSION_HELP_FLAGS for a in args):
            continue
        if prog in implicit:
            result["implicit_providers"].append(implicit[prog])
        if prog in t3:
            bump(3, f"{prog}: exploitation or state-changing tool")
        elif prog in t2:
            bump(2, f"{prog}: intrusive tool")
        elif prog in t1:
            bump(1, f"{prog}: low-touch network tool")
        elif prog in t0:
            pass
        else:
            result["unknown_programs"].append(prog)

    # Quoted argument values given to local repo scripts are data: a note that
    # names openssl s_client is not a TLS handshake. Hard stops above still
    # see the whole command.
    pattern_cmd = cmd
    for seg in split_segments(cmd):
        if _is_local_repo_script(seg):
            pattern_cmd = pattern_cmd.replace(seg, mask_quoted(seg), 1)

    pattern_tier = 0
    scope_sensitive_hits = 0
    pattern_hits = 0
    for pat in tiers.get("tier3_patterns", []):
        if re.search(pat["pattern"], pattern_cmd, re.S):
            pattern_hits += 1
            pattern_tier = 3
            bump(3, pat["reason"])
            if pat.get("scope_sensitive"):
                scope_sensitive_hits += 1
    for pat in tiers.get("tier2_patterns", []):
        if re.search(pat["pattern"], pattern_cmd, re.S):
            pattern_hits += 1
            pattern_tier = max(pattern_tier, 2)
            bump(2, pat["reason"])
            if pat.get("sandbox"):
                result["sandbox"] = True
    for pat in tiers.get("tier1_patterns", []):
        if re.search(pat["pattern"], pattern_cmd, re.S):
            bump(1, pat["reason"])
    # Bash opens a connection for a /dev/tcp or /dev/udp path whatever the program (Phase 3 gate fix 6b).
    if NET_DEVICE_RE.search(shell_unquote(pattern_cmd)):
        bump(1, "a /dev/tcp or /dev/udp redirection opens a network connection")

    # If the only reason for tier 3 is a scope-sensitive pattern (for example
    # a POST request), the tier applies to in-scope or unknown targets only;
    # third-party API queries stay at tier 1.
    program_tier = 0
    for p in result["programs"]:
        if p in t3:
            program_tier = 3
        elif p in t2:
            program_tier = max(program_tier, 2)
        elif p in t1:
            program_tier = max(program_tier, 1)
    if scope_sensitive_hits and scope_sensitive_hits == pattern_hits and program_tier <= 1:
        result["scope_sensitive_only"] = True

    # Unknown program contacting a literal target is at least tier 1.
    if result["unknown_programs"] and result["tier"] == 0 and extract_targets(cmd, tlds, keep):
        bump(1, f"unknown program(s) {', '.join(sorted(set(result['unknown_programs'])))} with a network target")

    result["programs"] = sorted(set(result["programs"]))
    result["unknown_programs"] = sorted(set(result["unknown_programs"]))
    result["implicit_providers"] = sorted(set(result["implicit_providers"]))
    return result


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def log_decision(scope: Scope | None, record: dict[str, Any]) -> None:
    try:
        if scope is not None:
            target = scope.path / "approvals.log"
        else:
            base = engagements_dir()
            if not base.is_dir():
                return
            target = base / ".no-engagement-approvals.log"
        record = {"ts": now_iso(), **record}
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Protected files (gate edit 1.4d): approvals.log is written only by this gate,
# hunt.db only by scripts/hunt/db.py. Reading either is fine.
# ---------------------------------------------------------------------------

PROTECTED_NAMES = {"approvals.log", ".no-engagement-approvals.log", "hunt.db", "hunt.db-wal", "hunt.db-shm",
                   "hunt.db-journal"}
PROTECTED_SHORT_RE = re.compile(r"^approv~\d+\.log$")
PROTECTED_MENTION_RE = re.compile(r"(?i)approvals\.log|hunt\.db|approv~\d+\.log")
# Programs that only read the files they name.
PROTECTED_READERS = {"cat", "head", "tail", "grep", "egrep", "fgrep", "wc", "jq", "sha256sum", "sha1sum", "md5sum",
                     "shasum", "stat", "ls", "file", "du", "diff", "cmp", "get-content", "gc", "type",
                     "select-string", "sls", "get-filehash", "get-item", "gi", "get-childitem", "gci", "dir",
                     "test-path"}
# Programs that run code from an argument or stdin, where a file name hides inside a string; python too
# (PYTHON_RE), and a PowerShell .NET call such as [IO.File]::WriteAllText(...).
CODE_PROGRAMS = {"node", "deno", "bun", "perl", "ruby", "php", "lua", "sqlite3", "sqlite", "sed", "awk", "gawk",
                 "mawk", "osascript"}
PROTECTED_REASON = ("approvals.log is the gate's audit trail and hunt.db is written only through "
                    "scripts/hunt/db.py; an agent never writes either directly (protected file). If one needs "
                    "repair, the operator does it in their own terminal.")


def _protected_name(word: str) -> bool:
    """True if a shell word or tool path names a protected file: by basename, case-insensitively, ignoring
    trailing dots and spaces, an NTFS stream suffix, and an option prefix (--out=, -Path:), or as a glob."""
    for part in re.split(r"[\\/=]", word.strip("'\""))[-1].split(":"):
        p = part.rstrip(". ").lower()
        if p in PROTECTED_NAMES or PROTECTED_SHORT_RE.match(p):
            return True
        if any(c in p for c in "*?[") and any(fnmatch.fnmatchcase(n, p) for n in PROTECTED_NAMES):
            return True
    return False


def protected_write(command: str) -> str | None:
    """Why the command may write approvals.log or hunt.db, else None."""
    for seg in split_segments(strip_heredocs(command)):
        prog, args = _program_and_args(seg)
        inner = _inner_shell_command(prog, args)
        if inner:
            why = protected_write(inner)
            if why:
                return why
            continue
        # Redirects; a quoted word is never one.
        raw = TOKEN_RE.findall(seg)
        for i, tok in enumerate(raw):
            at = tok.find(">")
            if at < 0 or tok[:1] in "\"'":
                continue
            target = tok[at:].lstrip(">|&") or (raw[i + 1] if i + 1 < len(raw) else "")
            if target and _protected_name(target):
                return f"a redirect writes {target.strip(chr(39) + chr(34))}"
        if prog not in PROTECTED_READERS:
            hit = next((a for a in args if _protected_name(a)), None)
            if hit:
                return f"{prog or 'the command'} names {hit}"
        code = PYTHON_RE.match(prog) or prog in CODE_PROGRAMS or prog.startswith("[") or "::" in prog
        if code and not _is_local_repo_script(seg) and PROTECTED_MENTION_RE.search(command):
            return f"{prog} runs code in a command that mentions approvals.log or hunt.db"
    return None


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Plan envelope (HANDOFF.md, "Gate change" and "Gate edit 1.4: order")
# ---------------------------------------------------------------------------

PLAN_PIN_RE = re.compile(r"--plan[= ](P-\d{3,})\b")
PLAN_WRITE_METHODS = {"POST", "PUT", "PATCH"}
DELETE_RE = re.compile(r"-X\s*DELETE|--request[= ]DELETE|^DELETE\b", re.M)
# Repository scripts whose --session and --anonymous are checked against envelope accounts.
SESSION_PROGRAMS = {"authz_replay", "flow"}


def _approved_plans(scope: Scope, pin: str | None) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Approved plans whose file still hashes to the approved SHA-256: (plans, refused plan id -> why).

    Read-only: the gate never writes hunt.db. Any error means no plan, so the
    command falls through to the ask or deny it would get without one.
    """
    db_path = scope.path / "hunt.db"
    if not db_path.is_file():
        return [], ({pin: "the engagement has no hunt.db"} if pin else {})
    try:
        con = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=2)
        try:
            con.row_factory = sqlite3.Row
            rows = con.execute("SELECT id, path, sha256, status, envelope, approved_at FROM plans"
                               + (" WHERE id = ?" if pin else " WHERE status = 'approved'") + " ORDER BY id",
                               (pin,) if pin else ()).fetchall()
        finally:
            con.close()
    except sqlite3.Error as exc:
        return [], ({pin: f"hunt.db could not be read ({exc})"} if pin else {})
    if pin and not rows:
        return [], {pin: "it is not in hunt.db"}
    root = scope.path.resolve()
    plans: list[dict[str, Any]] = []
    refused: dict[str, str] = {}
    for row in rows:
        if row["status"] != "approved":
            refused[row["id"]] = f"it is {row['status']}, not approved"
            continue
        p = Path(row["path"])
        p = (p if p.is_absolute() else root / p).resolve()
        try:
            same = root in p.parents and p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == row["sha256"]
        except OSError:
            same = False
        if not same:
            refused[row["id"]] = "its file is missing, outside the engagement, or changed since approval"
            continue
        try:
            envelope = json.loads(row["envelope"] or "{}")
        except ValueError:
            envelope = None
        if not isinstance(envelope, dict):
            refused[row["id"]] = "its envelope is not readable"
            continue
        plans.append({"id": row["id"], "envelope": envelope, "approved_at": row["approved_at"]})
    return plans, refused


def _envelope_host(entries: list[Any], target: dict[str, str]) -> bool:
    """The target's host is an envelope host, or the host of an envelope URL prefix the target URL starts with."""
    host = str(target.get("host") or target.get("value") or "").lower()
    value = str(target.get("value") or "").lower()
    for entry in entries:
        e = str(entry).lower()
        if e.startswith(("http://", "https://")):
            if (urllib.parse.urlsplit(e).hostname or "") == host and (target.get("kind") != "url" or value.startswith(e)):
                return True
        elif e == host:
            return True
    return False


def _option_value(args: list[str], i: int, name: str) -> str | None:
    """The value of option `name` at args[i], accepting argparse's abbreviations (--sess for --session), else None."""
    opt, eq, val = args[i].partition("=")
    if len(opt) < 4 or not name.startswith(opt):
        return None
    if eq:
        return val
    return args[i + 1].strip("'\"") if i + 1 < len(args) else ""


def _plan_problems(plan: dict[str, Any], command: str, tiers: dict[str, Any], cls: dict[str, Any],
                   targets: list[dict[str, str]], classified: dict[str, str],
                   target_files: list[dict[str, Any]], file_writes: int, burp_method: str | None = None) -> list[str]:
    """Why the plan does not cover the command; empty when it does. burp_method is set for a Burp send."""
    env = plan["envelope"]
    problems: list[str] = []
    # Hosts: every target is in scope and inside the envelope.
    hosts = env.get("hosts") or []
    for t in targets:
        if classified.get(t["value"]) != "in" or not _envelope_host(hosts, t):
            problems.append(f"{t['value']} is not an envelope host")
    # Methods: DELETE never; a request set's methods are listed; a write needs a write method.
    methods = {str(m).upper() for m in env.get("methods") or []}
    if DELETE_RE.search(command):
        problems.append("DELETE is never covered")
    for m in sorted({m for n in target_files for m in n.get("methods") or []} - methods):
        problems.append(f"{m} is not in envelope methods")
    if (cls.get("scope_sensitive_only") or file_writes) and not methods & PLAN_WRITE_METHODS:
        problems.append("the command writes and the envelope lists no write method")
    # Tools: every program above Tier 0; a Burp send needs burp_send, and its
    # real method (the curl rewrite shows any write as POST) must be listed.
    tier0 = {strip_ext(p) for p in tiers.get("tier0_programs", [])}
    tools = {str(t) for t in env.get("tools") or []}
    if burp_method:
        if "burp_send" not in tools:
            problems.append("burp_send is not in envelope tools")
        if burp_method == "DELETE":
            problems.append("DELETE is never covered")
        elif burp_method not in methods:
            problems.append(f"{burp_method} is not in envelope methods")
    else:
        for p in cls["programs"]:
            if p not in tier0 and p not in tools:
                problems.append(f"{p} is not in envelope tools")
    if cls.get("unknown_programs"):
        problems.append(f"unclassified program(s) {', '.join(cls['unknown_programs'])}")
    # Accounts: authz_replay and flow sessions.
    accounts = {str(a) for a in env.get("accounts") or []}
    for seg in split_segments(command):
        prog, args = _program_and_args(seg)
        if prog not in SESSION_PROGRAMS:
            continue
        args = [a.strip("'\"") for a in args]
        for i in range(len(args)):
            session = _option_value(args, i, "--session")
            if session is not None:
                cred = session.partition("=")[2]
                if not cred or cred not in accounts:
                    problems.append(f"--session {session!r}: the credential is not in envelope accounts")
            elif _option_value(args, i, "--anonymous") is not None and not env.get("anonymous"):
                problems.append("--anonymous needs envelope anonymous: true")
    # Rate: the envelope's rate, for every rate-capable program.
    rate_progs = {strip_ext(p) for p in tiers.get("rate_limit_flags", {})}
    if set(cls["programs"]) & rate_progs:
        cap = env.get("max_rate_per_second")
        if isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap <= 0:
            problems.append("the envelope has no max_rate_per_second")
        else:
            violations, _ = check_rate_limits(command, tiers, float(cap))
            problems += [f"{v} (envelope rate {_fmt(cap)}/s)" for v in violations]
    # Time box: required, and still open.
    box = env.get("time_box_minutes")
    if isinstance(box, bool) or not isinstance(box, int) or box <= 0:
        problems.append("the plan has no time_box_minutes")
    else:
        try:
            start = dt.datetime.fromisoformat(str(plan["approved_at"]))
        except (TypeError, ValueError):
            problems.append("its approval time is not readable")
        else:
            start = start if start.tzinfo else start.replace(tzinfo=dt.timezone.utc)
            if dt.datetime.now(dt.timezone.utc) >= start + dt.timedelta(minutes=box):
                problems.append(f"its time box closed ({box} min after approval)")
    return problems


# Loops (gate edit 1.4e): how each tool repeats under a plan.
REPEATERS = {"xargs", "parallel", "watch", "foreach-object", "%", "foreach", "for", "while", "until", "rush"}
COUNTED_TOOLS = {"authz_replay", "flow", "curl"}  # and burp_send: one request per send
LOG_TAIL_BYTES = 4 * 1024 * 1024


def _runs(command: str) -> tuple[list[tuple[str, list[str], str]], bool]:
    """(program, args, segment) for every segment, inside bash -c too, and whether a repeater wraps any of them."""
    runs: list[tuple[str, list[str], str]] = []
    repeats = False
    for seg in split_segments(strip_heredocs(command)):
        toks = tokenize(seg)
        while toks and ENV_ASSIGN.match(toks[0]):
            toks.pop(0)
        for tok in toks:
            word = strip_ext(tok.replace("\\", "/").split("/")[-1])
            if word in REPEATERS or re.fullmatch(r"\d+\.\.\d+", tok):
                repeats = True
            if word not in PREFIX_WORDS and word not in REPEATERS:
                break
        prog, args = _program_and_args(seg)
        inner = _inner_shell_command(prog, args)
        if inner:
            more, rep = _runs(inner)
            runs += more
            repeats = repeats or rep
            continue
        if prog:
            runs.append((prog, args, seg))
    return runs, repeats


def _run_size(prog: str, args: list[str], seg: str, target_files: list[dict[str, Any]]) -> tuple[int | None, str]:
    """(requests one run sends, "") where the gate can count them, (None, why) where it cannot."""
    sets = sum(int(n.get("entries", 0)) for n in target_files if n.get("kind") == "request_set" and n.get("program") == prog)
    if prog == "flow":
        return sets, ""
    if prog == "authz_replay":
        clean = [a.strip("'\"") for a in args]
        sessions = sum(1 for i in range(len(clean)) if _option_value(clean, i, "--session") is not None)
        sessions += any(_option_value(clean, i, "--anonymous") is not None for i in range(len(clean)))
        return sets * max(1, sessions), ""
    urls = [a for a in (a.strip("'\"") for a in args) if re.match(r"^https?://", a, re.I)]
    if any(c in u for u in urls for c in "[]{}") and not any(a in ("-g", "--globoff") for a in args):
        return None, "curl URL globbing cannot be counted; write each URL or add --globoff"
    return len(urls), ""


def _last_run(log_path: Path, plan_id: str, tool: str) -> dt.datetime | None:
    """When approvals.log last recorded a covered run of tool under plan_id (only the gate writes that log)."""
    try:
        with log_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - LOG_TAIL_BYTES))
            lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if (isinstance(rec, dict) and rec.get("decision") == "allow" and rec.get("reason") == "plan envelope"
                and rec.get("plan") == plan_id and tool in (rec.get("loops") or [])):
            try:
                ts = dt.datetime.fromisoformat(str(rec.get("ts")))
            except ValueError:
                continue
            return ts if ts.tzinfo else ts.replace(tzinfo=dt.timezone.utc)
    return None


def _loop_problems(plan: dict[str, Any], command: str, tiers: dict[str, Any], target_files: list[dict[str, Any]],
                   burp_method: str | None, log_path: Path) -> tuple[list[str], list[str]]:
    """(why the plan's loops do not cover this run, the loop tools it runs)."""
    loops = {str(lp.get("tool")): lp for lp in plan["envelope"].get("loops") or [] if isinstance(lp, dict)}
    tier0 = {strip_ext(p) for p in tiers.get("tier0_programs", [])}
    problems: list[str] = []
    if burp_method:
        runs: list[tuple[str, list[str], str]] = [("burp_send", [], "")]
    else:
        runs, repeats = _runs(command)
        runs = [r for r in runs if r[0] not in tier0]
        if repeats:
            problems.append("the command repeats itself (xargs, parallel, watch, a shell loop); run each loop run "
                            "as its own command")
    seen: dict[str, int] = {}
    for prog, _a, _s in runs:
        seen[prog] = seen.get(prog, 0) + 1
    for prog, count in seen.items():
        if count > 1:
            problems.append(f"{count} runs of {prog} in one command; run each as its own command")
    now = dt.datetime.now(dt.timezone.utc)
    for prog, args, seg in runs:
        lp = loops.get(prog)
        if lp is None:
            problems.append(f"{prog} has no loop in the plan")
            continue
        limit, gap = lp.get("requests_per_run"), lp.get("min_gap_seconds")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 \
                or isinstance(gap, bool) or not isinstance(gap, int) or gap < 0:
            problems.append(f"the {prog} loop is not readable")
            continue
        if prog == "burp_send" or prog in COUNTED_TOOLS:
            size, why = (1, "") if prog == "burp_send" else _run_size(prog, args, seg, target_files)
            if size is None:
                problems.append(why)
            elif size > limit:
                problems.append(f"{prog}: {size} requests per run is over its loop's {limit}")
        if gap:
            last = _last_run(log_path, plan["id"], prog)
            if last is not None and (now - last).total_seconds() < gap:
                problems.append(f"{prog} last ran under {plan['id']} {int((now - last).total_seconds())} s ago; "
                                f"its loop needs {gap} s between runs")
    return problems, sorted(seen)


def plan_envelope(command: str, tiers: dict[str, Any], scope: Scope, cls: dict[str, Any],
                  targets: list[dict[str, str]], classified: dict[str, str], inside: list[str],
                  target_files: list[dict[str, Any]], file_writes: int,
                  burp_method: str | None = None) -> tuple[str | None, str, list[str]]:
    """(plan id, "", loop tools run) when an approved plan covers this Tier 2 command or Burp send, else
    (None, why, []).

    why is empty unless the command pins a plan with --plan P-NNN, which
    restricts the match to that plan; a pinned plan that does not cover the
    command never falls back to another.
    """
    pins = sorted(set(PLAN_PIN_RE.findall(command)))
    if len(pins) > 1:
        return None, f"the command names more than one plan ({', '.join(pins)}); none covers it", []
    pin = pins[0] if pins else None
    programs = set(cls["programs"])
    if programs & set(GATED_SCRIPTS) and not pin:
        return None, "", []  # the repository's gated scripts are covered only under --plan, and check it themselves
    if not inside:
        return None, f"plan {pin} does not cover this command: no in-scope target" if pin else "", []
    if programs & SESSION_PROGRAMS and not any(n.get("kind") == "request_set" for n in target_files):
        return None, f"plan {pin} does not cover this command: no request set was read" if pin else "", []
    plans, refused = _approved_plans(scope, pin)
    for plan in plans:
        problems = _plan_problems(plan, command, tiers, cls, targets, classified, target_files, file_writes, burp_method)
        loops: list[str] = []
        if not problems:
            problems, loops = _loop_problems(plan, command, tiers, target_files, burp_method,
                                             scope.path / "approvals.log")
        if not problems:
            return plan["id"], "", loops
        if pin:
            return None, f"plan {pin} does not cover this command: " + "; ".join(problems[:6]), []
    if pin:
        return None, f"plan {pin} does not cover this command: {refused.get(pin, 'it is not approved')}", []
    return None, "", []


# Standing approvals (gate edit 1.4c): read methods only, no database, no time box.
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
HTTP_METHODS = READ_METHODS | {"POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"}
METHOD_ARG_RE = re.compile(r"^(?:-X|-x|--?request=|--?method=)(.+)$")
METHOD_FLAGS = {"-X", "-x", "--request", "-request", "--method", "-method"}
METHOD_OVERRIDE_RE = re.compile(r"(?i)(?:x-(?:http-)?method(?:-override)?\s*:\s*|[?&]_method=)([a-z]+)")


def _named_methods(command: str) -> set[str]:
    """HTTP methods the command names: -X PUT, --request=PATCH, httpx -x all, a method-override header or _method."""
    found: set[str] = set()
    for seg in split_segments(strip_heredocs(command)):
        prog, args = _program_and_args(seg)
        inner = _inner_shell_command(prog, args)
        if inner:
            found |= _named_methods(inner)
            continue
        prev = ""
        for arg in args:
            a = arg.strip("'\"")
            found |= {m.upper() for m in METHOD_OVERRIDE_RE.findall(a)}
            m = METHOD_ARG_RE.match(a)
            for word in (m.group(1) if m else a).split(","):
                w = word.strip().upper()
                if w in HTTP_METHODS:
                    found.add(w)
                elif w == "ALL" and prev in METHOD_FLAGS:
                    found |= HTTP_METHODS
            prev = a
    return found


def standing_approval(command: str, tiers: dict[str, Any], scope: Scope, cls: dict[str, Any],
                      targets: list[dict[str, str]], classified: dict[str, str],
                      target_files: list[dict[str, Any]], file_writes: int) -> str | None:
    """The name of the first standing approval (scope.yaml autonomy.standing_approvals) covering this Tier 2
    Bash command, else None. A malformed approval covers nothing.

    Stricter than a plan: writes are never covered and every method the command names must be a listed read
    method; the repository's gated scripts need a plan; empty tools means tiers.json standing_read_programs
    (read-only HTTP clients and crawlers), not every user_agent_program, so a scanner or injection tool must
    be listed by name. Accounts are not checked: the tools they could be checked for need a plan.
    """
    programs = set(cls["programs"])
    if programs & set(GATED_SCRIPTS) or cls.get("unknown_programs") or cls.get("scope_sensitive_only") or file_writes:
        return None
    named = _named_methods(command) | {m for n in target_files for m in n.get("methods") or []}
    tier0 = {strip_ext(p) for p in tiers.get("tier0_programs", [])}
    rate_progs = {strip_ext(p) for p in tiers.get("rate_limit_flags", {})}
    default_tools = {strip_ext(p) for p in tiers.get("standing_read_programs", [])}
    for appr in scope.standing:
        name, hosts, rate = appr.get("name"), appr.get("hosts"), appr.get("max_rate_per_second")
        methods = appr.get("methods") or sorted(READ_METHODS)
        tools = appr.get("tools") or []
        if (not isinstance(name, str) or not name.strip() or not isinstance(hosts, list) or not hosts
                or not isinstance(methods, list) or not {str(m).upper() for m in methods} <= READ_METHODS
                or not isinstance(tools, list) or isinstance(rate, bool) or not isinstance(rate, (int, float))
                or rate <= 0):
            continue
        if not targets or any(classified.get(t["value"]) != "in" or not _envelope_host(hosts, t) for t in targets):
            continue
        if not named <= {str(m).upper() for m in methods}:
            continue
        allowed = {strip_ext(str(t)) for t in tools} or default_tools
        if any(p not in tier0 and p not in allowed for p in programs):
            continue
        if programs & rate_progs:
            cap = min(float(rate), scope.max_rps) if scope.max_rps > 0 else float(rate)
            if check_rate_limits(command, tiers, cap)[0]:
                continue
        return name
    return None


def decide_command(command: str, tiers: dict[str, Any], payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (hook response, log record or {})."""
    scope, scope_err = load_scope(tiers)
    tlds = known_tlds(scope)
    keep = frozenset(scope.inside.apps | scope.outside.apps) if scope else frozenset()
    cls = classify(command, tiers, tlds, keep)
    text = drop_data_values(strip_heredocs(command), tiers)
    targets = extract_targets("\n".join([text, shell_unquote(text), powershell_unquote(text)]), tlds, keep)
    targets = drop_local_paths(command, targets, tiers, payload.get("cwd"))
    # Target lists in files (nmap -iL, httpx -l, sqlmap -r) are read and every
    # entry joins the command's targets, so the scope check covers them.
    file_targets, target_files, file_errors = targets_from_files(command, tiers, payload.get("cwd"))
    seen_values = {t["value"] for t in targets}
    for ft in file_targets:
        if ft["value"] not in seen_values:
            seen_values.add(ft["value"])
            targets.append(ft)
    tier = cls["tier"]
    short = redact(command.strip().replace("\n", " "))
    if len(short) > 300:
        short = short[:297] + "..."

    # Chain tooling aimed only at a local node (an anvil fork on 127.0.0.1)
    # never leaves the machine, so even a broadcast there is Tier 0. With no
    # literal RPC URL the tool may fall back to ETH_RPC_URL, so that stays gated.
    programs = set(cls["programs"])
    local_chain = {strip_ext(p) for p in tiers.get("local_chain_programs", [])}
    tier0_progs = {strip_ext(p) for p in tiers.get("tier0_programs", [])}
    if (tier > 0 and not cls["hard_stop"] and targets and all(is_local_target(t) for t in targets)
            and programs & local_chain and programs <= local_chain | tier0_progs):
        tier = 0
        cls["reasons"].append("chain tooling against a local node only")
    addresses = extract_addresses(command) if programs & local_chain else []

    base_log = {
        "event": "pre",
        "tool": payload.get("tool_name", "Bash"),
        "tier": tier,
        "command": short,
        "programs": cls["programs"],
        "targets": [t["value"] for t in targets][:50] + ([f"(+{len(targets) - 50} more)"] if len(targets) > 50 else []),
        "session_id": payload.get("session_id"),
        "tool_use_id": payload.get("tool_use_id"),
        "cwd": payload.get("cwd"),
        "engagement": scope.id if scope else None,
    }
    if target_files or file_errors:
        base_log["target_files"] = target_files
        if file_errors:
            base_log["target_file_errors"] = file_errors

    if cls["hard_stop"]:
        reason = (f"[secagents HARD STOP] {cls['hard_stop']}. This action is never permitted "
                  f"(conventions/shared-rules.md section 3). Command: {short}")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": cls["hard_stop"]}

    why = protected_write(command)
    if why:
        reason = f"[secagents] Denied: {why}. {PROTECTED_REASON} Command: {short}"
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "protected file"}

    verb = next((v for v in map(_plan_decision, split_segments(command)) if v), None)
    if verb:
        reason = (f"[secagents] Plan decisions are the operator's: run python scripts/hunt/db.py plan {verb} ... "
                  f"in your own terminal. An agent never approves, denies, or revokes a plan. Command: {short}")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": f"agent plan {verb}"}

    if tier == 0:
        return pre_response("allow"), {}

    reasons = "; ".join(cls["reasons"])

    if scope is None:
        if tier == 1:
            reason = (f"[secagents Tier 1] {reasons}. No active engagement ({scope_err}). "
                      f"Approve only if this is not against a client or target system. "
                      f"Targets: {', '.join(t['value'] for t in targets) or 'none found'}.")
            return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "no engagement"}
        reason = (f"[secagents Tier {tier}] {reasons}. Denied: no active engagement ({scope_err}). "
                  f"Create one with scripts/new-engagement and declare the targets in scope.yaml.")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "no engagement"}

    if file_errors:
        reason = (f"[secagents Tier {tier}] {reasons}. Denied: a target file could not be checked against scope.yaml "
                  f"for {scope.id}: {'; '.join(file_errors)}. Write the list to a readable file within the limits, "
                  f"or name the targets literally.")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "target file not verifiable"}

    classified = {t["value"]: scope.classify_target(t) for t in targets}
    out = [v for v, c in classified.items() if c == "out"]
    unknown = [v for v, c in classified.items() if c == "unknown"]
    inside = [v for v, c in classified.items() if c == "in"]
    third = [v for v, c in classified.items() if c == "third_party"]

    # Contract addresses: an out-of-scope contract is denied like any other
    # out-of-scope asset; an in-scope one counts as a declared target, so a
    # Tier 2+ chain action must name at least one. Unknown addresses (your
    # own wallet, a token you hold) are shown in the prompt but not refused.
    out += [a for a in addresses if a in scope.outside.contracts]
    inside += [a for a in addresses if a in scope.inside.contracts and a not in scope.outside.contracts]
    other_addresses = [a for a in addresses if a not in scope.inside.contracts and a not in scope.outside.contracts]

    # Implicit cloud targets (aws/gcloud/az with no host in the command).
    implicit_ok = False
    if cls["implicit_providers"]:
        providers = scope.inside.providers()
        for p in cls["implicit_providers"]:
            if p == "*" and providers:
                implicit_ok = True
            elif p in providers:
                implicit_ok = True

    # Scope-sensitive tier 3 (mutating HTTP) against third parties only is tier 1.
    if cls["scope_sensitive_only"] and targets and not inside and not unknown and not out:
        tier = 1
        reasons = reasons + " (third-party API only; treated as Tier 1)"
    elif cls["scope_sensitive_only"] and tier == 3 and scope.write_tier == 2:
        # Bug bounty testing writes to the API with the operator's own test
        # accounts constantly (GraphQL, BFF calls). The scope opts in to
        # gating those per command at Tier 2 instead of handing each to the
        # operator. Anything else that raised the tier still applies.
        tier = 2
        reasons = reasons + " (autonomy.write_request_tier is 2: per-command approval)"
    # Write requests in a replay set (authz_replay --requests) are writes to
    # the API, so they take the scope's write tier like a curl POST does.
    file_writes = sum(int(n.get("writes", 0)) for n in target_files)
    if file_writes and tier < scope.write_tier:
        tier = scope.write_tier
        reasons = reasons + (f"; the replay set has {file_writes} write request(s) "
                             f"(autonomy.write_request_tier {scope.write_tier})")
    base_log["tier"] = tier

    # Sandbox detonation: the declared sandbox is the target.
    implicit_label = "implicit cloud account"
    if cls["sandbox"]:
        if not scope.sandbox_declared:
            reason = (f"[secagents HARD STOP] {reasons}. Denied: sandbox.declared is false in scope.yaml for "
                      f"{scope.id}. Samples are never executed outside a declared sandbox.")
            return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "sandbox not declared"}
        implicit_ok = True
        implicit_label = f"declared sandbox {scope.sandbox_name or '(unnamed)'}"
    else:
        # A Tier 3 command (a chain broadcast with no literal RPC URL, say) is
        # never assumed to be local.
        targetless = {strip_ext(p) for p in tiers.get("targetless_programs", [])}
        if not targets and tier < 3 and any(p in targetless for p in cls["programs"]):
            implicit_ok = True
            implicit_label = "local-only tool (no network target)"

    if out:
        shown = ", ".join(out[:15]) + (f" (+{len(out) - 15} more)" if len(out) > 15 else "")
        reason = (f"[secagents HARD STOP] Target(s) {shown} are listed in out_of_scope for "
                  f"engagement {scope.id}. Denied. Command: {short}")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "out of scope", "out": out}

    if tier not in scope.allowed:
        reason = (f"[secagents Tier {tier}] {reasons}. Denied: engagement {scope.id} allows tiers "
                  f"{sorted(scope.allowed)} only (scope.yaml autonomy.allowed_tiers).")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "tier not allowed"}

    ua_progs = {strip_ext(p) for p in tiers.get("user_agent_programs", [])}
    if scope.required_ua and inside and programs & ua_progs and scope.required_ua.lower() not in command.lower():
        reason = (f"[secagents] Denied: scope.yaml roe.required_user_agent for {scope.id} requires every request "
                  f"to an in-scope host to carry '{scope.required_ua}' in its User-Agent, and the command does not "
                  f"contain it. Add it literally, for example curl -A \"curl (...{scope.required_ua})\", "
                  f"ffuf/nuclei/httpx -H \"User-Agent: ...{scope.required_ua}\", sqlmap --user-agent=\"...\".")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "required user agent missing"}

    rate_line = ""
    rate_progs = {strip_ext(p) for p in tiers.get("rate_limit_flags", {})}
    if scope.max_rps > 0 and inside and programs & rate_progs:
        violations, settings = check_rate_limits(command, tiers, scope.max_rps)
        if violations:
            reason = (f"[secagents] Denied: scope.yaml roe.max_requests_per_second for {scope.id} caps each command "
                      f"at {_fmt(scope.max_rps)} requests/s to in-scope hosts, and {'; '.join(violations)}. "
                      f"The cap is per command: run one scanner at a time.")
            return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "rate over cap", "rate": violations}
        if settings:
            rate_line = f"\nRate: {'; '.join(settings)}; cap {_fmt(scope.max_rps)}/s per command."

    has_vars = bool(VAR_RE.search(command))
    window_ok, window_text = scope.window_status()
    impact_map = tiers.get("impact", {})
    impacts = [f"{p}: {impact_map[p]}" for p in cls["programs"] if p in impact_map]
    impact_text = " | ".join(impacts) if impacts else "see command"
    listed = sorted(inside + third)
    target_text = (", ".join(listed[:15]) + (f" (+{len(listed) - 15} more)" if len(listed) > 15 else "")) \
        or (implicit_label if implicit_ok else "none found")
    if target_files:
        target_text += "; from " + ", ".join(
            f"{n['path']} ({n['entries']} entries"
            + (f", {n['writes']} write request(s)" if n.get("writes") else "")
            + f", sha256 {n['sha256'][:12]})" for n in target_files)
    if other_addresses:
        target_text += f"; other addresses, not in scope.yaml contracts: {', '.join(other_addresses)}"

    if tier == 1:
        if unknown:
            reason = (f"[secagents Tier 1] {reasons}. Host(s) not declared in scope.yaml in_scope or "
                      f"third_party_allowed: {_head(unknown)}. Approve only if they are a third-party "
                      f"service, otherwise add them to scope.yaml. Engagement {scope.id}.")
            return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "undeclared host", "unknown": unknown}
        if not targets and not implicit_ok:
            reason = (f"[secagents Tier 1] {reasons}. No literal target found in the command"
                      f"{' (variables present)' if has_vars else ''}. Write the host or URL literally so the "
                      f"gate can check it against scope.yaml, or approve if this is local. Engagement {scope.id}.")
            return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "no literal target"}
        if 1 in scope.autonomous:
            return pre_response("allow"), {**base_log, "decision": "allow", "reason": "tier 1 in scope", "in_scope": inside, "third_party": third}
        reason = f"[secagents Tier 1] {reasons}. Targets in scope: {target_text}. Tier 1 is not autonomous in {scope.id}."
        return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "tier 1 not autonomous"}

    # Tier 2 and 3
    if unknown:
        reason = (f"[secagents Tier {tier}] {reasons}. Denied: target(s) not declared in scope.yaml for "
                  f"{scope.id}: {_head(unknown)}. Tier {tier} requires every target to be in in_scope.")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "undeclared target", "unknown": unknown}
    if not inside and not implicit_ok:
        reason = (f"[secagents Tier {tier}] {reasons}. Denied: no in-scope target named literally in the command"
                  f"{' (variables present)' if has_vars else ''}. Tier {tier} commands must name their targets "
                  f"so the gate can check scope.yaml. Engagement {scope.id}.")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "no literal in-scope target"}
    if not window_ok:
        reason = (f"[secagents Tier {tier}] {reasons}. Denied: {window_text} (scope.yaml roe.test_windows). "
                  f"Engagement {scope.id}.")
        return pre_response("deny", reason), {**base_log, "decision": "deny", "reason": "outside test window"}
    if has_vars:
        reason = (f"[secagents Tier {tier}] {reasons}. Command contains shell variables, so the gate cannot "
                  f"verify every target. Targets found: {target_text}. Approve only if the variables cannot "
                  f"expand to an out-of-scope asset. Engagement {scope.id} ({scope.environment}).")
        return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "variables in command"}

    # An approved plan's envelope allows a Tier 2 command or Burp send in every
    # permission mode; everything above has already denied or asked. A Burp
    # send arrives from handle_mcp as a curl rewrite carrying its real method.
    burp_method = payload.get("burp_method")
    is_mcp = str(payload.get("tool_name", "Bash")).startswith("mcp__")
    if tier == 2 and not other_addresses and (burp_method or not is_mcp):
        plan_id, plan_why, loops = plan_envelope(command, tiers, scope, cls, targets, classified, inside,
                                                 target_files, file_writes,
                                                 str(burp_method).upper() if burp_method else None)
        if plan_id:
            reason = f"[secagents] Inside approved plan {plan_id}'s envelope ({scope.id}). Logged to approvals.log."
            return pre_response("allow", reason), {**base_log, "decision": "allow", "reason": "plan envelope",
                                                   "plan": plan_id, "loops": loops, "in_scope": inside}
        if plan_why:
            reasons = f"{reasons}; {plan_why}"
        # A standing approval never covers a Burp send (those reaching Tier 2 are writes) or a command that
        # pins a plan: the pin names the plan the operator chose.
        standing = None if is_mcp or PLAN_PIN_RE.search(command) else standing_approval(
            command, tiers, scope, cls, targets, classified, target_files, file_writes)
        if standing:
            reason = f"[secagents] Inside standing approval '{standing}' ({scope.id}). Logged to approvals.log."
            return pre_response("allow", reason), {**base_log, "decision": "allow", "reason": "standing approval",
                                                   "standing": standing, "in_scope": inside}

    autonomous = scope.environment == "lab" and tier in scope.autonomous
    if autonomous:
        return pre_response("allow"), {**base_log, "decision": "allow", "reason": f"lab autonomous tier {tier}", "in_scope": inside}

    if tier == 2:
        reason = (f"[secagents Tier 2 approval] {reasons}.\nCommand: {short}\nTargets (in scope, {scope.id}, "
                  f"{scope.environment}): {target_text}\nExpected impact: {impact_text}\nWindow: {window_text}."
                  f"{rate_line} Logged to approvals.log.")
        return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "tier 2 gate", "in_scope": inside}

    reason = (f"[secagents Tier 3 approval] {reasons}.\nCommand: {short}\nTargets (in scope, {scope.id}, "
              f"{scope.environment}): {target_text}\nExpected impact: {impact_text}\nWindow: {window_text}.{rate_line}\n"
              f"Tier 3 is executed by the operator unless delegated. Approving this prompt delegates execution "
              f"to the agent. To run it yourself, deny here, execute it manually, and tell the agent it is done. "
              f"Logged to approvals.log.")
    return pre_response("ask", reason), {**base_log, "decision": "ask", "reason": "tier 3 gate", "in_scope": inside}


def handle_pre_bash(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    command = str((payload.get("tool_input") or {}).get("command", ""))
    if not command.strip():
        return pre_response("allow")
    response, record = decide_command(command, tiers, payload)
    if record:
        scope, _ = load_scope(tiers)
        log_decision(scope, record)
    return response


def handle_pre_write(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any] | None:
    """Deny Write, Edit, MultiEdit, and NotebookEdit on a protected file; say nothing about any other path,
    so the normal permission prompt applies."""
    args = payload.get("tool_input") or {}
    path = str(args.get("file_path") or args.get("notebook_path") or "")
    if not path:
        return None
    names = [path]
    try:
        p = Path(path)
        if not p.is_absolute() and payload.get("cwd"):
            p = Path(str(payload["cwd"])) / p
        names.append(str(p.resolve()))  # a symlink to a protected file
    except (OSError, RuntimeError, ValueError):
        pass
    if not any(_protected_name(n) for n in names):
        return None
    scope, _ = load_scope(tiers)
    log_decision(scope, {"event": "pre", "tool": payload.get("tool_name"), "path": path,
                         "session_id": payload.get("session_id"), "tool_use_id": payload.get("tool_use_id"),
                         "engagement": scope.id if scope else None, "decision": "deny", "reason": "protected file"})
    return pre_response("deny", f"[secagents] Denied: {payload.get('tool_name', 'a write')} to {path}. "
                                f"{PROTECTED_REASON}")


def handle_post_bash(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any] | None:
    command = str((payload.get("tool_input") or {}).get("command", ""))
    if not command.strip():
        return None
    cls = classify(command, tiers)
    if cls["tier"] == 0 and not cls["hard_stop"]:
        return None
    scope, _ = load_scope(tiers)
    short = redact(command.strip().replace("\n", " "))
    if len(short) > 300:
        short = short[:297] + "..."
    resp = payload.get("tool_response")
    resp_text = resp if isinstance(resp, str) else json.dumps(resp)[:200] if resp is not None else ""
    log_decision(scope, {
        "event": "executed",
        "tool": payload.get("tool_name", "Bash"),
        "tier": cls["tier"],
        "command": short,
        "programs": cls["programs"],
        "targets": [t["value"] for t in extract_targets(strip_heredocs(command))],
        "session_id": payload.get("session_id"),
        "tool_use_id": payload.get("tool_use_id"),
        "engagement": scope.id if scope else None,
        "response_head": str(resp_text)[:200],
    })
    return None


def handle_webfetch(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    url = str((payload.get("tool_input") or {}).get("url", ""))
    if not url:
        return pre_response("allow")
    targets = extract_targets(url)
    scope, _ = load_scope(tiers)
    if scope is None or not targets:
        return pre_response("allow")
    target = targets[0]
    verdict = scope.classify_target(target)
    record = {"event": "pre", "tool": "WebFetch", "tier": 1, "url": url, "targets": [target["value"]],
              "engagement": scope.id, "session_id": payload.get("session_id"), "tool_use_id": payload.get("tool_use_id")}
    if verdict == "out":
        log_decision(scope, {**record, "decision": "deny", "reason": "out of scope"})
        return pre_response("deny", f"[secagents HARD STOP] {target['host']} is in out_of_scope for engagement {scope.id}. Denied.")
    if verdict == "in":
        if scope.required_ua:
            log_decision(scope, {**record, "decision": "ask", "reason": "required user agent"})
            return pre_response("ask", f"[secagents Tier 1] WebFetch cannot set the User-Agent that scope.yaml "
                                       f"roe.required_user_agent requires for {scope.id} ('{scope.required_ua}'). "
                                       f"Use curl with -A instead, or approve if this one request may go unlabelled.")
        if 1 in scope.autonomous:
            log_decision(scope, {**record, "decision": "allow", "reason": "tier 1 in scope"})
            return pre_response("allow")
        log_decision(scope, {**record, "decision": "ask", "reason": "tier 1 not autonomous"})
        return pre_response("ask", f"[secagents Tier 1] HTTP GET to in-scope host {target['host']} (engagement {scope.id}); Tier 1 is not autonomous here.")
    return pre_response("allow")


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
HOST_OK_RE = re.compile(r"^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)$")


def _burp_request(args: dict[str, Any]) -> dict[str, Any]:
    """Method, path, host, port, scheme, and User-Agent of a Burp MCP request."""
    https = bool(args.get("usesHttps", True))
    host = str(args.get("targetHostname", "")).strip().lower()
    try:
        port = int(args.get("targetPort") or (443 if https else 80))
    except (TypeError, ValueError):
        port = -1
    if "pseudoHeaders" in args or "headers" in args:
        pseudo = {str(k).lower(): str(v) for k, v in (args.get("pseudoHeaders") or {}).items()}
        headers = {str(k).lower(): str(v) for k, v in (args.get("headers") or {}).items()}
        method = pseudo.get(":method", "GET")
        path = pseudo.get(":path", "/")
        ua = headers.get("user-agent", "")
    else:
        lines = str(args.get("content", "")).replace("\r\n", "\n").split("\n")
        parts = lines[0].split() if lines else []
        method = parts[0] if parts else "GET"
        path = parts[1] if len(parts) > 1 else "/"
        ua = ""
        for line in lines[1:]:
            if not line.strip():
                break
            name, _, value = line.partition(":")
            if name.strip().lower() == "user-agent":
                ua = value.strip()
    if re.match(r"^https?://", path, re.I):
        path = urllib.parse.urlsplit(path).path or "/"
    return {"https": https, "host": host, "port": port, "method": method.strip().upper(),
            "path": path.split("?", 1)[0].split("#", 1)[0], "ua": ua}


def _burp_as_curl(req: dict[str, Any]) -> str:
    """An equivalent curl command for the gate to classify. Nothing runs it."""
    scheme = "https" if req["https"] else "http"
    default = 443 if req["https"] else 80
    netloc = req["host"] if req["port"] == default else f"{req['host']}:{req['port']}"
    path = re.sub(r"[\s'\"`<>;|&$\\(){}]", "", req["path"]) or "/"
    if not path.startswith("/"):
        path = "/" + path
    parts = ["curl", "-s"]
    if req["method"] not in SAFE_METHODS:
        parts += ["-X", "POST"]  # any non-safe method is a write; the prompt shows the real one
    ua = re.sub(r"[\"`$\\]", "", req["ua"])
    if ua:
        parts += ["-A", f'"{ua}"']
    parts.append(f"{scheme}://{netloc}{path}")
    return " ".join(parts)


def handle_mcp(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    """Gate Burp Suite MCP tools (PortSwigger mcp-server) registered as server 'burp'."""
    tool_name = str(payload.get("tool_name", ""))
    if not tool_name:
        # No hook payload (stdin empty or redirected away). Nothing to classify
        # and nothing worth an audit record; ask so it can never become an allow.
        return pre_response("ask", "[secagents] Burp MCP hook received an empty payload, so the tool and target "
                                   "are unknown. Approve only if you know what is being called.")
    tool = tool_name.split("__")[-1]
    args = payload.get("tool_input") or {}
    policy = tiers.get("burp_mcp", {})
    scope, _ = load_scope(tiers)
    record = {"event": "pre", "tool": tool_name, "session_id": payload.get("session_id"),
              "tool_use_id": payload.get("tool_use_id"), "engagement": scope.id if scope else None}

    if tool in policy.get("allow", []):
        return pre_response("allow")
    if tool in policy.get("deny", {}):
        log_decision(scope, {**record, "tier": 3, "decision": "deny", "reason": policy["deny"][tool]})
        return pre_response("deny", f"[secagents] Burp {tool} denied: {policy['deny'][tool]}.")
    if tool == "set_task_execution_engine_state" and not args.get("running"):
        return pre_response("allow")  # pausing Burp's task engine is always safe
    if tool in policy.get("ask", {}):
        log_decision(scope, {**record, "tier": 2, "decision": "ask", "reason": policy["ask"][tool]})
        return pre_response("ask", f"[secagents] Burp {tool}: {policy['ask'][tool]}. Approve if intended.")

    if tool in policy.get("stage", []) or tool in policy.get("send", []):
        req = _burp_request(args)
        if not HOST_OK_RE.match(req["host"]) or req["port"] <= 0 or not re.fullmatch(r"[A-Z]{1,12}", req["method"]):
            return pre_response("ask", f"[secagents] Burp {tool}: could not read a valid host, port, and method "
                                       f"from the request, so scope cannot be checked. Approve only if you know the target.")
        summary = f"{req['method']} {'https' if req['https'] else 'http'}://{req['host']}:{req['port']}{req['path']}"
        if tool in policy.get("stage", []):
            # Repeater and Intruder only stage the request in the UI; nothing is
            # sent until the operator acts. Refuse out-of-scope targets anyway.
            if scope is not None:
                verdict = scope.classify_target({"kind": "host", "value": req["host"], "host": req["host"]})
                if verdict == "out":
                    log_decision(scope, {**record, "tier": 2, "decision": "deny", "reason": "out of scope", "targets": [req["host"]]})
                    return pre_response("deny", f"[secagents HARD STOP] Burp {tool}: {req['host']} is in out_of_scope "
                                                f"for engagement {scope.id}. Denied.")
            return pre_response("allow")
        response, decision_record = decide_command(_burp_as_curl(req), tiers,
                                                   {**payload, "tool_name": tool_name, "burp_method": req["method"]})
        out = response.get("hookSpecificOutput", {})
        if out.get("permissionDecisionReason"):
            out["permissionDecisionReason"] = f"[Burp {tool}: {summary}] " + out["permissionDecisionReason"]
        if decision_record:
            log_decision(scope, {**decision_record, "burp_request": summary})
        return response

    log_decision(scope, {**record, "tier": 2, "decision": "ask", "reason": "unknown Burp tool"})
    return pre_response("ask", f"[secagents] Burp tool {tool} is not classified in hooks/tiers.json burp_mcp. "
                               f"Approve only if you know what it does.")


def handle_agent(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any]:
    tool_input = payload.get("tool_input") or {}
    agent = str(tool_input.get("subagent_type", "") or "")
    if agent not in TEAM_AGENTS:
        return pre_response("allow")
    scope, err = load_scope(tiers)
    if scope is None:
        return pre_response("deny", f"[secagents] Cannot start {agent}: {err}. Run scripts/new-engagement.ps1 or .sh "
                                    f"to create and activate an engagement, then try again.")
    errors = validate_scope_schema(scope)
    if errors:
        return pre_response("deny", f"[secagents] Cannot start {agent}: scope.yaml for {scope.id} fails "
                                    f"conventions/scope.schema.json: " + " | ".join(errors))
    log_decision(scope, {"event": "dispatch", "agent": agent, "description": str(tool_input.get("description", ""))[:200],
                         "session_id": payload.get("session_id"), "engagement": scope.id})
    return pre_response("allow", None, scope.summary())


def handle_subagent_start(payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any] | None:
    agent = str(payload.get("agent_type", "") or "")
    if agent not in TEAM_AGENTS:
        return None
    scope, err = load_scope(tiers)
    if scope is None:
        ctx = (f"[secagents] No active engagement ({err}). You may do Tier 0 work on local files only. "
               f"Refuse any work against a target system and tell hunt-lead that an engagement must be created.")
    else:
        ctx = "[secagents]\n" + scope.summary()
    return {"hookSpecificOutput": {"hookEventName": "SubagentStart", "additionalContext": ctx}}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

DEFAULT_PROMPTING_MODES = ["default", "plan"]


def require_human(response: dict[str, Any] | None, payload: dict[str, Any], tiers: dict[str, Any]) -> dict[str, Any] | None:
    """Turn an "ask" into a "deny" when the session's permission mode may answer it without a person.

    In some modes (auto, for one) Claude Code can resolve a hook's "ask" itself,
    so an approval tier would pass with nobody looking. Only modes listed in
    tiers.json prompting_permission_modes keep the "ask". A payload with no
    permission_mode keeps it, since the mode cannot be known.
    """
    out = (response or {}).get("hookSpecificOutput", {})
    if out.get("permissionDecision") != "ask":
        return response
    mode = payload.get("permission_mode")
    if mode is None:
        return response
    allowed = [str(m) for m in tiers.get("prompting_permission_modes", DEFAULT_PROMPTING_MODES)]
    if str(mode) in allowed:
        return response
    reason = (f"[secagents] Needs your approval, but this session's permission mode is '{mode}', which can answer "
              f"approval prompts without you, so the gate denies instead. Switch the session to Manual (default) "
              f"permission mode to approve it. Original prompt: {out.get('permissionDecisionReason', '')}")
    scope, _ = load_scope(tiers)
    log_decision(scope, {"event": "pre", "tool": payload.get("tool_name"), "decision": "deny",
                         "reason": f"ask in permission mode {mode}", "session_id": payload.get("session_id"),
                         "tool_use_id": payload.get("tool_use_id"), "engagement": scope.id if scope else None})
    return pre_response("deny", reason)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        sys.stderr.write(__doc__ or "")
        return 0
    mode = argv[1]
    payload: dict[str, Any] = {}
    tiers: dict[str, Any] = {}
    try:
        tiers = load_tiers()
        if mode == "classify":
            command = " ".join(argv[2:]) if len(argv) > 2 else sys.stdin.read()
            response, record = decide_command(command, tiers, {"tool_name": "Bash"})
            cls = classify(command, tiers)
            emit({"classification": cls, "targets": extract_targets(strip_heredocs(command)), "response": response, "log": record})
            return 0
        payload = read_payload()
        if mode == "pre-bash":
            emit(require_human(handle_pre_bash(payload, tiers), payload, tiers))
        elif mode == "pre-write":
            emit(handle_pre_write(payload, tiers))
        elif mode == "post-bash":
            emit(handle_post_bash(payload, tiers))
        elif mode == "mcp":
            emit(require_human(handle_mcp(payload, tiers), payload, tiers))
        elif mode == "webfetch":
            emit(require_human(handle_webfetch(payload, tiers), payload, tiers))
        elif mode == "agent":
            emit(handle_agent(payload, tiers))
        elif mode == "subagent-start":
            emit(handle_subagent_start(payload, tiers))
        else:
            sys.stderr.write(f"unknown mode: {mode}\n")
        return 0
    except Exception as exc:  # noqa: BLE001
        if mode in {"pre-bash", "pre-write", "webfetch", "agent", "mcp"}:
            err = pre_response("ask", f"[secagents] approval gate error ({type(exc).__name__}: {exc}). "
                                      f"Fix hooks/ before continuing; approve only if you know the command is safe.")
            # A gate error must not become an unattended approval either.
            mode_now = payload.get("permission_mode") if isinstance(payload, dict) else None
            prompting = tiers.get("prompting_permission_modes", DEFAULT_PROMPTING_MODES) if tiers else DEFAULT_PROMPTING_MODES
            if mode_now is not None and str(mode_now) not in prompting:
                err = pre_response("deny", f"[secagents] approval gate error ({type(exc).__name__}: {exc}) in permission "
                                           f"mode '{mode_now}'. Denied; fix hooks/ before continuing.")
            emit(err)
        else:
            sys.stderr.write(f"secagents_gate error: {exc}\n")
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
