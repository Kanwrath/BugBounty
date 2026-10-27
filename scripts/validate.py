#!/usr/bin/env python3
"""Validate the team definition. Exit 1 on any error.

    python scripts/validate.py [--strict] [--json]

Checks:
  agents        every .claude/agents/*.md has valid frontmatter (name == filename,
                description, tools), stays under the word budget, cites shared-rules,
                has Mission, Entry criteria, Exit criteria, Never, and Uncertainty
                sections, and the agent set matches hooks/, schemas, scripts, and docs;
                only an agent a skill forks may hold the Agent tool
  skills        every .claude/skills/*/SKILL.md has a description, and its `agent:`
                names an agent that exists
  handoffs      every agent in conventions/handoffs.md exists and every agent is routed
  playbooks     every agent named in a playbook step table exists; hunt-planner and
                triage-verifier are present; at least one playbook
  templates     scope.yaml and state.json validate against their schemas; schemas are
                valid JSON Schema (draft 2020-12); the submission template exists
  scenarios     at least one scenario, each valid against scenario.schema.json with
                known agents, playbooks, and handoff edges, routed through the lead,
                the planner, the verifier, the drafter, and an operator step
  settings      .claude/settings.json hook commands point at files that exist
  ci            every GitHub Action is pinned to a 40-hex commit SHA and the workflow
                sets permissions: contents: read
  fake-data     no public IPv4 outside RFC 5737 / private / loopback ranges, no
                domains outside .test/.example/.invalid/.localhost/example.* and the
                allowlisted vendor and tooling hosts, and no unexplained 64-hex hashes,
                in any tracked text file
  links         relative markdown links resolve
  secrets-lite  obvious credential shapes (AWS access key ids, private key headers)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "hooks"))

AGENT_WORD_LIMIT = 1200
AGENT_WORD_HARD_LIMIT = 1300
# One workflow (bug bounty) and one end-to-end scenario; the floors only catch an empty directory.
MIN_PLAYBOOKS = 1
MIN_SCENARIOS = 1
AGENT_SECTIONS = ("## Mission", "## Entry criteria", "## Exit criteria", "## Never", "## Uncertainty")
# No Tier 2 without a plan, nothing reported unverified.
PLAYBOOK_REQUIRED_AGENTS = ("hunt-planner", "triage-verifier")
SCENARIO_REQUIRED_AGENTS = ("hunt-lead", "hunt-planner", "triage-verifier", "report-drafter", "operator")
REPORT_TEMPLATES = ("hackerone-report.md",)
ENGAGEMENT_TEMPLATE_DIRS = ("findings", "evidence", "intel", "verifications", "reports", "plans")
# Kebab-case tokens with these endings in a handoff edge are agent names.
AGENT_SUFFIXES = ("-analyst", "-engineer", "-lead", "-intel", "-team", "-manager", "-writer", "-hunter", "-responder",
                  "-tester", "-mapper", "-planner", "-verifier", "-drafter")

KNOWN_TOOLS = {"Read", "Write", "Edit", "MultiEdit", "Glob", "Grep", "Bash", "WebSearch", "WebFetch",
               "Agent", "NotebookEdit", "TodoWrite", "PowerShell"}

ALLOWED_TLDS = {"test", "example", "invalid", "localhost", "local", "internal", "lan", "home", "arpa"}
ALLOWED_DOMAINS = {"example.com", "example.net", "example.org"}
ALLOWED_DOMAIN_SUFFIXES = {
    # tooling, standards, vendors, and references that agent prompts legitimately cite
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "mitre.org", "nist.gov", "cisa.gov",
    "first.org", "cve.org", "abuse.ch", "virustotal.com", "owasp.org", "json-schema.org", "schemastore.org",
    "pre-commit.com", "claude.com", "anthropic.com", "cloudflare.com", "amazon.com", "amazonaws.com",
    "microsoft.com", "google.com", "elastic.co", "splunk.com", "sigmahq.io", "readthedocs.io", "suricata.io",
    "kali.org", "python.org", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "yarnpkg.com",
    "docker.com", "docker.io", "exploit-db.com", "shodan.io", "censys.io", "greynoise.io", "abuseipdb.com",
    "rdap.org", "crt.sh", "bgpview.io", "he.net", "ipinfo.io", "ip-api.com", "iana.org", "archive.org",
    "archive.ph", "sans.org", "atomicredteam.io", "redcanary.com", "cyentia.com", "golang.org", "crates.io",
    "rubygems.org", "nuget.org", "ghcr.io", "quay.io", "osv.dev", "deps.dev", "snyk.io", "go.dev",
    "alienvault.com", "hybrid-analysis.com", "tria.ge", "any.run", "malshare.com", "malware-bazaar.com",
    "urlscan.io", "pulsedive.com", "talosintelligence.com", "lots-project.com", "cloudflare-dns.com",
    "dns.google", "sentry.io", "wikipedia.org", "w3.org", "ietf.org", "rfc-editor.org", "owasp.dev",
    "zaproxy.org", "portswigger.net", "metasploit.com", "rapid7.com", "nmap.org", "wireshark.org",
    "volatilityfoundation.org", "velociraptor.app", "kroll.com", "ericzimmerman.com", "yara-forge.com",
    "sigma-cli.io", "cvss.js.org", "schemas.openapis.org", "code.claude.com", "docs.claude.com",
    "gtfobins.github.io", "lolbas-project.github.io", "pre-commit.ci", "semgrep.dev", "trufflesecurity.com",
    "aquasec.com", "checkov.io", "hadolint.github.io", "chainsaw.rs", "expo.dev", "reactnative.dev",
    "stripe.com", "twilio.com", "slack.com", "atlassian.com", "cisecurity.org", "ssllabs.com", "testssl.sh",
    "mozilla.org", "securityheaders.com", "spec.sigmahq.io", "eicar.org", "juice-shop.herokuapp.com",
    "dvwa.co.uk", "localhost", "hackerone.com", "wearehackerone.com",
}
ALLOWED_IP_NETWORKS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",   # RFC 5737
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",       # RFC 1918 (lab networks)
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "255.255.255.255/32", "100.64.0.0/10",
    "224.0.0.0/4", "240.0.0.0/4",
)]
ALLOWED_IPS = {"1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4"}  # public resolvers named in tiers.json
ALLOWED_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",  # EICAR test file
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256 of empty input
}
TEXT_SUFFIXES = {".md", ".yaml", ".yml", ".json", ".txt", ".py", ".sh", ".ps1", ".toml", ".cfg", ".ini", ".log", ".csv"}
DOMAIN_SCAN_SUFFIXES = {".md", ".yaml", ".yml", ".json", ".txt", ".csv"}
# A dotted token is treated as a domain only when its last label is a public TLD
# people actually register under. Dotted identifiers (triage.verdict, github.ref)
# therefore do not trip the check; inline code and {{placeholders}} are skipped too.
COMMON_TLDS = {
    "com", "net", "org", "io", "dev", "sh", "ch", "gov", "edu", "mil", "co", "uk", "de", "fr", "info", "biz",
    "app", "cloud", "ai", "me", "us", "ru", "cn", "in", "jp", "it", "es", "nl", "au", "ca", "br", "se", "no",
    "fi", "dk", "pl", "eu", "xyz", "online", "site", "tech", "top", "club", "pro", "tv", "cc", "ws", "to", "ly",
    "gg", "fm", "am", "is", "at", "be", "cz", "ie", "il", "kr", "mx", "nz", "pt", "ro", "sg", "tr", "tw", "ua",
    "za", "hk", "id", "ir", "pk", "ph", "vn", "ng", "ke", "ar", "cl", "pe", "live", "store", "shop", "email",
    "network", "systems", "services", "solutions", "security", "digital", "global", "world", "zone", "host",
    "link", "click", "download", "run", "page", "space", "one", "today", "news", "agency", "group", "team",
    "icu", "cfd", "cyou", "rest", "lol", "pw", "su", "ga", "gq", "ml", "tk", "cf", "buzz", "work", "bid",
}

IPV4_RE = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])")
HASH_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-f]{64})(?![0-9a-fA-F])")
HOST_RE = re.compile(r"(?<![\w./\-\\@])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})(?![\w\-])", re.I)
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
MD_CODE_RE = re.compile(r"```.*?```|`[^`\n]*`", re.S)
FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n(.*)\Z", re.S)


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.checks: dict[str, str] = {}

    def error(self, check: str, msg: str) -> None:
        self.errors.append(f"[{check}] {msg}")

    def warn(self, check: str, msg: str) -> None:
        self.warnings.append(f"[{check}] {msg}")

    def done(self, check: str, summary: str) -> None:
        self.checks[check] = summary


def tracked_files() -> list[Path]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True).stdout
        files = [REPO_ROOT / p.decode("utf-8") for p in out.split(b"\0") if p]
    except Exception:  # noqa: BLE001  (not a git checkout, e.g. a zip)
        files = [p for p in REPO_ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]
    # Also include untracked-but-present files so validation runs before the first commit.
    extra = [p for p in REPO_ROOT.rglob("*") if p.is_file() and ".git" not in p.parts
             and "engagements" not in p.parts and p not in set(files)]
    return sorted(set(files + extra))


def parse_frontmatter(text: str) -> tuple[dict | None, str]:
    m = FRONTMATTER_RE.match(text)
    if not m:
        return None, text
    import yaml  # type: ignore
    try:
        data = yaml.safe_load(m.group(1))
    except Exception as exc:  # noqa: BLE001
        return {"__error__": str(exc)}, m.group(2)
    return data if isinstance(data, dict) else {"__error__": "frontmatter is not a mapping"}, m.group(2)


def tool_tokens(tools) -> list[str]:  # type: ignore[no-untyped-def]
    if isinstance(tools, list):
        items = [str(t) for t in tools]
    else:
        # split on commas not inside parentheses
        items, depth, cur = [], 0, ""
        for ch in str(tools):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                items.append(cur)
                cur = ""
            else:
                cur += ch
        if cur.strip():
            items.append(cur)
    return [i.strip() for i in items if i.strip()]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def skill_files() -> list[Path]:
    return sorted((REPO_ROOT / ".claude" / "skills").glob("*/SKILL.md"))


def skill_agents() -> set[str]:
    """Agents that a skill forks (`agent:` in SKILL.md frontmatter)."""
    out: set[str] = set()
    for f in skill_files():
        fm, _ = parse_frontmatter(f.read_text(encoding="utf-8"))
        if fm and "__error__" not in fm and fm.get("agent"):
            out.add(str(fm["agent"]))
    return out


def check_agents(rep: Report) -> set[str]:
    agents_dir = REPO_ROOT / ".claude" / "agents"
    names: set[str] = set()
    leads = skill_agents()
    files = sorted(agents_dir.glob("*.md"))
    if not files:
        rep.error("agents", "no agent files in .claude/agents/")
        return names
    for f in files:
        text = f.read_text(encoding="utf-8")
        fm, body = parse_frontmatter(text)
        if fm is None:
            rep.error("agents", f"{f.name}: missing YAML frontmatter")
            continue
        if "__error__" in fm:
            rep.error("agents", f"{f.name}: frontmatter error: {fm['__error__']}")
            continue
        name = str(fm.get("name", ""))
        if name != f.stem:
            rep.error("agents", f"{f.name}: name '{name}' does not match filename")
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
            rep.error("agents", f"{f.name}: name must be kebab-case")
        desc = str(fm.get("description", "")).strip()
        if len(desc) < 40:
            rep.error("agents", f"{f.name}: description missing or too short")
        if "tools" not in fm:
            rep.error("agents", f"{f.name}: tools missing")
        else:
            for t in tool_tokens(fm["tools"]):
                base = t.split("(")[0]
                if base not in KNOWN_TOOLS and not base.startswith("mcp__"):
                    rep.error("agents", f"{f.name}: unknown tool '{t}'")
                # A subagent ignores an Agent(...) allowlist, so the tool itself is the only limit.
                if base == "Agent" and name not in leads:
                    rep.error("agents", f"{f.name}: only an agent a skill forks may hold the Agent tool")
                if base == "Agent" and "(" in t:
                    for sub in t[t.index("(") + 1:-1].split(","):
                        sub = sub.strip()
                        if sub and not (agents_dir / f"{sub}.md").is_file():
                            rep.error("agents", f"{f.name}: Agent allowlist names unknown agent '{sub}'")
        words = len(body.split())
        if words > AGENT_WORD_HARD_LIMIT:
            rep.error("agents", f"{f.name}: {words} words exceeds hard limit {AGENT_WORD_HARD_LIMIT}")
        elif words > AGENT_WORD_LIMIT:
            rep.warn("agents", f"{f.name}: {words} words exceeds target {AGENT_WORD_LIMIT}")
        if "conventions/shared-rules.md" not in body:
            rep.error("agents", f"{f.name}: must reference conventions/shared-rules.md")
        for required in AGENT_SECTIONS:
            if required not in body:
                rep.error("agents", f"{f.name}: missing section '{required}'")
        names.add(name)

    # Cross-reference the agent set everywhere it is enumerated.
    try:
        import secagents_gate  # type: ignore
        gate_set = set(secagents_gate.TEAM_AGENTS)
        if gate_set != names:
            rep.error("agents", f"hooks/secagents_gate.py TEAM_AGENTS differs from .claude/agents: {sorted(gate_set ^ names)}")
    except Exception as exc:  # noqa: BLE001
        rep.error("agents", f"could not import hooks/secagents_gate.py: {exc}")
    for schema_name, path in (("finding", "$defs/agent"), ("state", "$defs/agent"), ("scenario", "properties/expected_flow/items/properties/agent")):
        schema = json.loads((REPO_ROOT / "conventions" / f"{schema_name}.schema.json").read_text(encoding="utf-8"))
        node = schema
        for part in path.split("/"):
            node = node[part]
        enum = set(node["enum"]) - {"operator"}
        if enum != names:
            rep.error("agents", f"conventions/{schema_name}.schema.json agent enum differs from .claude/agents: {sorted(enum ^ names)}")
    ev = (REPO_ROOT / "scripts" / "evidence.py").read_text(encoding="utf-8")
    for n in names:
        if f'"{n}"' not in ev:
            rep.error("agents", f"scripts/evidence.py AGENTS is missing {n}")
    for doc in ("docs/architecture.md", "README.md"):
        p = REPO_ROOT / doc
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            for n in names:
                if n not in text:
                    rep.error("agents", f"{doc} does not mention agent {n}")
    rep.done("agents", f"{len(names)} agents")
    return names


def check_skills(rep: Report, agents: set[str]) -> None:
    files = skill_files()
    for f in files:
        rel = f.relative_to(REPO_ROOT).as_posix()
        fm, body = parse_frontmatter(f.read_text(encoding="utf-8"))
        if fm is None or "__error__" in fm:
            rep.error("skills", f"{rel}: missing or invalid YAML frontmatter")
            continue
        if len(str(fm.get("description", "")).strip()) < 40:
            rep.error("skills", f"{rel}: description missing or too short")
        agent = fm.get("agent")
        if agent and str(agent) not in agents:
            rep.error("skills", f"{rel}: agent '{agent}' is not in .claude/agents/")
        if fm.get("context") == "fork" and not agent:
            rep.error("skills", f"{rel}: context: fork without an agent runs general-purpose, not a team agent")
        if "$ARGUMENTS" not in body:
            rep.warn("skills", f"{rel}: body never uses $ARGUMENTS")
    rep.done("skills", f"{len(files)} skills")


def check_handoffs(rep: Report, agents: set[str]) -> set[int]:
    p = REPO_ROOT / "conventions" / "handoffs.md"
    edges: set[int] = set()
    if not p.is_file():
        rep.error("handoffs", "conventions/handoffs.md missing")
        return edges
    text = p.read_text(encoding="utf-8")
    routed: set[str] = set()
    for line in text.splitlines():
        m = re.match(r"^\|\s*(\d+)\s*\|\s*(.+?)\s*\|", line)
        if not m:
            continue
        edges.add(int(m.group(1)))
        cell = m.group(2)
        for a in agents:
            if re.search(rf"(?<![\w-]){re.escape(a)}(?![\w-])", cell):
                routed.add(a)
        for tok in re.findall(r"[a-z]+(?:-[a-z]+)+", cell):
            if tok not in agents and tok.endswith(AGENT_SUFFIXES):
                rep.error("handoffs", f"edge {m.group(1)} names unknown agent '{tok}'")
    for a in agents:
        if a not in routed:
            rep.error("handoffs", f"agent {a} appears in no routing edge")
    for pb in re.findall(r"`(playbooks/[a-z0-9-]+\.md)`", text):
        if not (REPO_ROOT / pb).is_file():
            rep.error("handoffs", f"referenced playbook missing: {pb}")
    if not edges:
        rep.error("handoffs", "no numbered edges found in the edges table")
    rep.done("handoffs", f"{len(edges)} edges, {len(routed)} agents routed")
    return edges


def check_playbooks(rep: Report, agents: set[str]) -> None:
    files = sorted((REPO_ROOT / "playbooks").glob("*.md"))
    files = [f for f in files if f.name.lower() != "readme.md"]
    if len(files) < MIN_PLAYBOOKS:
        rep.error("playbooks", f"found {len(files)} playbooks, need at least {MIN_PLAYBOOKS}")
    for f in files:
        text = f.read_text(encoding="utf-8")
        used: set[str] = set()
        in_table = False
        for line in text.splitlines():
            if re.match(r"^\|\s*(Step|#)\s*\|\s*Agent\s*\|", line, re.I):
                in_table = True
                continue
            if in_table and line.startswith("|"):
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if len(cells) >= 2 and not set(cells[0]) <= set("-: "):
                    for tok in re.split(r"[,/ ]+", cells[1].replace("`", "")):
                        tok = tok.strip()
                        if not tok or tok == "operator":
                            continue
                        if tok in agents:
                            used.add(tok)
                        else:
                            rep.error("playbooks", f"{f.name}: step agent '{tok}' is not a known agent")
            elif in_table and not line.startswith("|"):
                in_table = False
        if not used:
            rep.error("playbooks", f"{f.name}: no step table with an Agent column found")
        for required in PLAYBOOK_REQUIRED_AGENTS:
            if required not in used:
                rep.error("playbooks", f"{f.name}: every playbook must route through {required}")
        for section in ("## Trigger", "## Steps", "## Exit criteria"):
            if section not in text:
                rep.error("playbooks", f"{f.name}: missing section '{section}'")
    rep.done("playbooks", f"{len(files)} playbooks")


def jsonable(obj):  # type: ignore[no-untyped-def]
    import datetime as dt
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [jsonable(v) for v in obj]
    if isinstance(obj, (dt.date, dt.datetime)):
        return obj.isoformat()
    return obj


def check_templates(rep: Report) -> None:
    import yaml  # type: ignore
    from jsonschema import Draft202012Validator  # type: ignore

    schemas = {}
    for f in sorted((REPO_ROOT / "conventions").glob("*.schema.json")):
        try:
            s = json.loads(f.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(s)
            schemas[f.name] = s
        except Exception as exc:  # noqa: BLE001
            rep.error("templates", f"{f.name}: invalid schema: {exc}")
    for name in ("finding.schema.json", "state.schema.json", "scope.schema.json", "verification.schema.json", "scenario.schema.json"):
        if name not in schemas:
            rep.error("templates", f"conventions/{name} missing")

    def validate(data, schema_name: str, label: str) -> None:  # type: ignore[no-untyped-def]
        if schema_name not in schemas:
            return
        v = Draft202012Validator(schemas[schema_name])
        for e in sorted(v.iter_errors(data), key=lambda e: list(e.path)):
            rep.error("templates", f"{label}: {'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}")

    scope = REPO_ROOT / "templates" / "engagement" / "scope.yaml"
    if scope.is_file():
        validate(jsonable(yaml.safe_load(scope.read_text(encoding="utf-8"))), "scope.schema.json", "templates/engagement/scope.yaml")
    else:
        rep.error("templates", "templates/engagement/scope.yaml missing")
    state = REPO_ROOT / "templates" / "engagement" / "state.json"
    if state.is_file():
        validate(json.loads(state.read_text(encoding="utf-8")), "state.schema.json", "templates/engagement/state.json")
    else:
        rep.error("templates", "templates/engagement/state.json missing")
    for d in ENGAGEMENT_TEMPLATE_DIRS:
        if not (REPO_ROOT / "templates" / "engagement" / d).is_dir():
            rep.error("templates", f"templates/engagement/{d}/ missing")
    for r in REPORT_TEMPLATES:
        if not (REPO_ROOT / "templates" / "reports" / r).is_file():
            rep.error("templates", f"templates/reports/{r} missing")
    # Example finding and verification in tests/ must validate too.
    for f in sorted((REPO_ROOT / "tests" / "examples").glob("*.json")) if (REPO_ROOT / "tests" / "examples").is_dir() else []:
        data = json.loads(f.read_text(encoding="utf-8"))
        if f.name.startswith("finding"):
            validate(data, "finding.schema.json", f"tests/examples/{f.name}")
        elif f.name.startswith("verification"):
            validate(data, "verification.schema.json", f"tests/examples/{f.name}")
    rep.done("templates", f"{len(schemas)} schemas, templates valid")


def check_scenarios(rep: Report, agents: set[str], edges: set[int]) -> None:
    import yaml  # type: ignore
    from jsonschema import Draft202012Validator  # type: ignore

    files = sorted((REPO_ROOT / "tests" / "scenarios").glob("*.yaml"))
    if len(files) < MIN_SCENARIOS:
        rep.error("scenarios", f"found {len(files)} scenarios, need at least {MIN_SCENARIOS}")
    schema = json.loads((REPO_ROOT / "conventions" / "scenario.schema.json").read_text(encoding="utf-8"))
    scope_schema = json.loads((REPO_ROOT / "conventions" / "scope.schema.json").read_text(encoding="utf-8"))
    for f in files:
        data = jsonable(yaml.safe_load(f.read_text(encoding="utf-8")))
        errs = list(Draft202012Validator(schema).iter_errors(data))
        for e in errs:
            rep.error("scenarios", f"{f.name}: {'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}")
        if errs:
            continue
        for e in Draft202012Validator(scope_schema).iter_errors(data["scope"]):
            rep.error("scenarios", f"{f.name}: scope/{'/'.join(str(p) for p in e.path)}: {e.message}")
        if not (REPO_ROOT / data["playbook"]).is_file():
            rep.error("scenarios", f"{f.name}: playbook missing: {data['playbook']}")
        for step in data["expected_flow"]:
            if step["agent"] != "operator" and step["agent"] not in agents:
                rep.error("scenarios", f"{f.name}: step {step['step']} unknown agent {step['agent']}")
            for e in step.get("handoff_edges", []):
                if e not in edges:
                    rep.error("scenarios", f"{f.name}: step {step['step']} unknown handoff edge {e}")
        flow_agents = {s["agent"] for s in data["expected_flow"]}
        for required in SCENARIO_REQUIRED_AGENTS:
            if required not in flow_agents:
                rep.error("scenarios", f"{f.name}: expected_flow must include {required}")
    rep.done("scenarios", f"{len(files)} scenarios")


def check_settings(rep: Report) -> None:
    p = REPO_ROOT / ".claude" / "settings.json"
    if not p.is_file():
        rep.error("settings", ".claude/settings.json missing")
        return
    data = json.loads(p.read_text(encoding="utf-8"))
    hooks = data.get("hooks", {})
    if not hooks:
        rep.error("settings", "no hooks configured")
    count = 0
    for event, entries in hooks.items():
        for entry in entries:
            for h in entry.get("hooks", []):
                cmd = h.get("command", "")
                count += 1
                m = re.search(r"\$CLAUDE_PROJECT_DIR/([^\s\"]+)", cmd)
                if not m:
                    rep.error("settings", f"{event}: command does not reference $CLAUDE_PROJECT_DIR: {cmd}")
                    continue
                if not (REPO_ROOT / m.group(1)).is_file():
                    rep.error("settings", f"{event}: hook script missing: {m.group(1)}")
    for required in ("PreToolUse", "PostToolUse", "SubagentStart"):
        if required not in hooks:
            rep.error("settings", f"hooks.{required} not configured")
    rep.done("settings", f"{count} hook commands")


def check_ci(rep: Report) -> None:
    wf_dir = REPO_ROOT / ".github" / "workflows"
    files = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
    if not files:
        rep.error("ci", ".github/workflows/ has no workflow")
        return
    for f in files:
        text = f.read_text(encoding="utf-8")
        for m in re.finditer(r"uses:\s*([^\s#]+)", text):
            ref = m.group(1)
            if ref.startswith("./"):
                continue
            if "@" not in ref or not re.fullmatch(r"[0-9a-f]{40}", ref.split("@", 1)[1]):
                rep.error("ci", f"{f.name}: action not pinned to a full commit SHA: {ref}")
        if not re.search(r"^permissions:\s*\n\s+contents:\s*read", text, re.M):
            rep.error("ci", f"{f.name}: top-level 'permissions: contents: read' missing")
    rep.done("ci", f"{len(files)} workflow(s) pinned")


def check_fake_data(rep: Report) -> None:
    import secagents_gate  # type: ignore
    not_tlds = secagents_gate.NOT_TLDS
    ip_hits = 0
    for f in tracked_files():
        if f.suffix.lower() not in TEXT_SUFFIXES or "engagements" in f.parts:
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = f.relative_to(REPO_ROOT).as_posix()
        in_fence = False
        for lineno, line in enumerate(text.splitlines(), 1):
            if f.suffix.lower() == ".md" and line.strip().startswith("```"):
                in_fence = not in_fence
            # Domain scan ignores inline code, fenced code, and template placeholders;
            # the IP, hash, and secret scans look at the whole line.
            prose = "" if in_fence else re.sub(r"`[^`]*`|\{\{[^}]*\}\}", " ", line)
            for m in IPV4_RE.finditer(line):
                ip = m.group(1)
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if ip in ALLOWED_IPS or any(addr in n for n in ALLOWED_IP_NETWORKS):
                    continue
                rep.error("fake-data", f"{rel}:{lineno}: public IPv4 outside RFC 5737 ranges: {ip}")
                ip_hits += 1
            for m in HASH_RE.finditer(line):
                h = m.group(1)
                if h in ALLOWED_HASHES or len(set(h)) <= 2:
                    continue
                if line[max(0, m.start() - 7):m.start()] == "sha256:":
                    continue  # a container image or artifact digest, not a sample hash
                if rel.startswith("tests/hooks/") or rel.startswith("scripts/"):
                    continue
                rep.error("fake-data", f"{rel}:{lineno}: unexplained 64-hex hash {h[:12]}... (use EICAR or a placeholder)")
            if AWS_KEY_RE.search(line):
                rep.error("secrets-lite", f"{rel}:{lineno}: AWS access key id pattern")
            if PRIVATE_KEY_RE.search(line):
                rep.error("secrets-lite", f"{rel}:{lineno}: private key header")
            if f.suffix.lower() in DOMAIN_SCAN_SUFFIXES and prose:
                for m in HOST_RE.finditer(prose):
                    host = m.group(1).lower()
                    labels = host.split(".")
                    if any(l in not_tlds for l in labels) or labels[-1] in ALLOWED_TLDS:
                        continue
                    if labels[-1] not in COMMON_TLDS:
                        continue
                    if host in ALLOWED_DOMAINS or any(host == d or host.endswith("." + d) for d in ALLOWED_DOMAINS):
                        continue
                    if any(host == s or host.endswith("." + s) for s in ALLOWED_DOMAIN_SUFFIXES):
                        continue
                    if re.fullmatch(r"[a-z]+\.[a-z]{2,3}", host) and labels[0] in {"e", "i", "vs", "etc", "eg", "ie", "cf", "al", "no", "ca"}:
                        continue
                    rep.error("fake-data", f"{rel}:{lineno}: domain outside allowed ranges: {host}")
    rep.done("fake-data", "scanned tracked text files")


def check_links(rep: Report) -> None:
    count = 0
    for f in tracked_files():
        if f.suffix.lower() != ".md" or "engagements" in f.parts:
            continue
        # Link syntax inside code (a regex such as `[= ](P-\d+)`) is not a link.
        text = MD_CODE_RE.sub(" ", f.read_text(encoding="utf-8"))
        rel = f.relative_to(REPO_ROOT).as_posix()
        for m in MD_LINK_RE.finditer(text):
            target = m.group(1)
            if re.match(r"^[a-z]+:", target) or target.startswith("#") or target.startswith("<"):
                continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            candidate = (f.parent / target).resolve()
            count += 1
            if not candidate.exists():
                rep.error("links", f"{rel}: broken relative link {m.group(1)}")
    rep.done("links", f"{count} relative links")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    rep = Report()
    try:
        agents = check_agents(rep)
        check_skills(rep, agents)
        edges = check_handoffs(rep, agents)
        check_playbooks(rep, agents)
        check_templates(rep)
        check_scenarios(rep, agents, edges)
        check_settings(rep)
        check_ci(rep)
        check_fake_data(rep)
        check_links(rep)
    except ImportError as exc:
        rep.error("deps", f"missing dependency: {exc}. Run: pip install -r requirements-dev.txt")

    failed = bool(rep.errors) or (args.strict and bool(rep.warnings))
    if args.json:
        print(json.dumps({"ok": not failed, "checks": rep.checks, "errors": rep.errors, "warnings": rep.warnings}, indent=2))
    else:
        for name, summary in rep.checks.items():
            print(f"  ok   {name:<10} {summary}")
        for w in rep.warnings:
            print(f"  warn {w}")
        for e in rep.errors:
            print(f"  FAIL {e}")
        print(f"validate: {'FAILED' if failed else 'OK'} ({len(rep.errors)} error(s), {len(rep.warnings)} warning(s))")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
