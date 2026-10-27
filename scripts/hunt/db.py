#!/usr/bin/env python3
"""The engagement database: one SQLite file per engagement, one CLI for every read and write.

    python scripts/hunt/db.py [--engagement-dir DIR] [--json] <command> ...

Commands (run `<command> --help` for arguments):

  init            create hunt.db for the active engagement (idempotent)
  import          import a legacy state.json, findings/*.json, and timeline.md
  allocate        allocate ids: F (finding), T (task), P (plan), H (hypothesis)
  meta            get or set engagement metadata (phase, operator_request)
  asset           add, bulk (JSONL on stdin), list, set
  endpoint        add, bulk (JSONL on stdin), list
  auth            set or show an asset's authentication model
  hypothesis      add, list, set
  task            add, set, list
  plan            register, approve, deny, revoke, check, sent, list, show
  test            add, list
  finding         register, set, list
  event           add, list
  note            add, list
  status          the operator console
  next            what should happen next, and who should do it
  calibration     verifier confidence against program outcome, per class
  export          write state.json, timeline.md, findings/index.json
  query           a read-only SELECT

Ids and timestamps are allocated here, inside a transaction, never by an
agent. Exports are written to a temp file and atomically replaced. The
operator approves plans with `plan approve`; nothing else writes an approval.

Engagement resolution: --engagement-dir, else SEC_ENGAGEMENT or
engagements/.current under SEC_ENGAGEMENTS_DIR or <repo>/engagements.
This script is local only (Tier 0). It never contacts a target.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 2
DB_NAME = "hunt.db"

ROLES = [
    "hunt-lead", "program-analyst", "surface-mapper", "app-mapper", "hunt-planner",
    "authz-tester", "auth-tester", "logic-tester", "injection-tester", "client-tester",
    "triage-verifier", "report-drafter",
]
ACTORS = ROLES + ["operator", "legacy", "cli"]

ID_KINDS = {"F": "finding", "T": "task", "P": "plan", "H": "hypothesis"}
PHASES = ["intake", "recon", "analysis", "testing", "containment", "verification", "reporting", "retest", "closed"]
TASK_STATUSES = ["todo", "assigned", "in_progress", "blocked", "awaiting_approval", "done", "cancelled"]
PLAN_STATUSES = ["draft", "pending", "approved", "denied", "revoked", "done"]
HYPOTHESIS_STATUSES = ["open", "planned", "testing", "confirmed", "refuted", "duplicate", "dropped"]
SCOPE_STATUSES = ["in", "out", "third_party", "undeclared"]
ELIGIBILITY = ["bounty", "submit_only", "ineligible", "unknown"]
TEST_VERDICTS = ["candidate", "enforced", "review", "inconclusive", "confirmed", "refuted"]
POSITIVE_OUTCOMES = {"triaged", "resolved", "bounty", "accepted"}
NEGATIVE_OUTCOMES = {"duplicate", "informative", "not_applicable", "spam", "closed_na"}

# Hypothesis class prefix -> tester role, for `next`.
CLASS_ROLE = {
    "authz": "authz-tester", "idor": "authz-tester", "bola": "authz-tester", "bfla": "authz-tester",
    "mass_assignment": "authz-tester",
    "auth": "auth-tester", "session": "auth-tester", "oauth": "auth-tester", "mfa": "auth-tester",
    "logic": "logic-tester", "race": "logic-tester", "payment": "logic-tester",
    "ssrf": "injection-tester", "sqli": "injection-tester", "ssti": "injection-tester",
    "rce": "injection-tester", "injection": "injection-tester", "xxe": "injection-tester",
    "deserialization": "injection-tester",
    "xss": "client-tester", "cors": "client-tester", "redirect": "client-tester",
    "client": "client-tester", "postmessage": "client-tester", "prototype": "client-tester",
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sequences (name TEXT PRIMARY KEY, next INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY, host TEXT NOT NULL UNIQUE, kind TEXT NOT NULL DEFAULT 'host',
  source TEXT, scope_status TEXT NOT NULL DEFAULT 'undeclared', eligibility TEXT NOT NULL DEFAULT 'unknown',
  max_severity TEXT, roi_score REAL, roi_breakdown TEXT, tech TEXT, status_code INTEGER, title TEXT,
  notes TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL REFERENCES assets(id), method TEXT NOT NULL,
  path TEXT NOT NULL, params TEXT, auth_required TEXT NOT NULL DEFAULT 'unknown', object_id_params TEXT,
  source TEXT, notes TEXT, first_seen TEXT NOT NULL, UNIQUE(asset_id, method, path));
CREATE TABLE IF NOT EXISTS auth_models (
  asset_id INTEGER PRIMARY KEY REFERENCES assets(id), scheme TEXT, roles TEXT, accounts TEXT,
  token_lifetime TEXT, notes TEXT, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hypotheses (
  id TEXT PRIMARY KEY, class TEXT NOT NULL, asset_id INTEGER REFERENCES assets(id),
  endpoint_id INTEGER REFERENCES endpoints(id), rationale TEXT NOT NULL, expected_payout REAL,
  likelihood REAL, cost REAL, dedupe_penalty REAL NOT NULL DEFAULT 0, score REAL,
  status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, owner TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'todo',
  tier_max INTEGER, playbook TEXT, brief TEXT, depends_on TEXT, inputs TEXT, outputs TEXT,
  finding_ids TEXT, blocker TEXT, notes TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  completed_at TEXT);
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL, title TEXT,
  status TEXT NOT NULL DEFAULT 'pending', task_id TEXT, hypotheses TEXT, envelope TEXT,
  approved_by TEXT, approved_at TEXT, decided_note TEXT, requests_sent INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tests (
  id INTEGER PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), hypothesis_id TEXT,
  request_path TEXT, response_path TEXT, verdict TEXT NOT NULL, notes TEXT, sent_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, path TEXT, title TEXT, class TEXT, severity TEXT, status TEXT,
  verification_status TEXT, asset_id INTEGER REFERENCES assets(id), hypothesis_id TEXT,
  report_id TEXT, program_outcome TEXT, verifier_confidence TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, ref TEXT NOT NULL, actor TEXT NOT NULL,
  decision TEXT NOT NULL, sha256 TEXT, at TEXT NOT NULL, note TEXT);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
  ref TEXT, artifact TEXT);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, topic TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oob_tokens (
  label TEXT PRIMARY KEY, base TEXT NOT NULL, ref TEXT NOT NULL, plan_id TEXT, actor TEXT NOT NULL,
  created_at TEXT NOT NULL, hits INTEGER NOT NULL DEFAULT 0, first_hit_at TEXT, last_hit TEXT);
"""


# --------------------------------------------------------------------------- helpers
class CliError(Exception):
    pass


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def j(value: Any) -> str | None:
    return None if value is None else json.dumps(value, ensure_ascii=False, sort_keys=True)


def uj(text: str | None, default: Any = None) -> Any:
    if text is None:
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return default


def csv_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def resolve_engagement_dir(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    base_env = os.environ.get("SEC_ENGAGEMENTS_DIR")
    project = os.environ.get("CLAUDE_PROJECT_DIR")
    candidates = []
    if base_env:
        candidates.append(Path(base_env))
    if project:
        candidates.append(Path(project) / "engagements")
    candidates.append(REPO_ROOT / "engagements")
    base = next((c for c in candidates if c.is_dir()), candidates[-1])
    eid = os.environ.get("SEC_ENGAGEMENT")
    if not eid:
        current = base / ".current"
        if not current.exists():
            raise CliError(f"no active engagement: set SEC_ENGAGEMENT, write {current}, or pass --engagement-dir")
        eid = current.read_text(encoding="utf-8").strip()
    if not eid:
        raise CliError("engagement id is empty")
    return (base / eid).resolve()


def load_plan_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise CliError("PyYAML is required to read YAML plans (pip install -r requirements-dev.txt)") from exc
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise CliError(f"{path}: plan must be a mapping")
    return data


def read_finding_file(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "id" not in data:
        raise CliError(f"{path}: not a finding (no id)")
    return data


# --------------------------------------------------------------------------- database
class HuntDB:
    def __init__(self, engagement_dir: Path, create: bool = False, readonly: bool = False) -> None:
        self.dir = engagement_dir
        self.path = engagement_dir / DB_NAME
        if not self.path.exists() and not create:
            raise CliError(f"{self.path} does not exist; run `db.py init` first")
        if readonly:
            # For callers that only check (authz_replay.py check --plan): no pragmas, no writes.
            self.conn = sqlite3.connect(f"file:{self.path.as_posix()}?mode=ro", uri=True, timeout=30)
            self.conn.row_factory = sqlite3.Row
            return
        engagement_dir.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=30000")

    # transactions ---------------------------------------------------------
    def begin(self) -> None:
        self.conn.execute("BEGIN IMMEDIATE")

    def commit(self) -> None:
        self.conn.execute("COMMIT")

    def rollback(self) -> None:
        try:
            self.conn.execute("ROLLBACK")
        except sqlite3.OperationalError:
            pass

    # setup ----------------------------------------------------------------
    def init(self, engagement_id: str | None) -> dict[str, Any]:
        self.begin()
        try:
            # executescript would COMMIT first; run each statement inside this transaction instead.
            for statement in SCHEMA_SQL.split(";"):
                if statement.strip():
                    self.conn.execute(statement)
            for kind in ID_KINDS:
                self.conn.execute("INSERT OR IGNORE INTO sequences(name, next) VALUES (?, 1)", (kind,))
            if engagement_id is None:
                engagement_id = self.meta_get("engagement_id") or self.dir.name
            self.conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('engagement_id', ?)", (engagement_id,))
            self.conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            # Every statement above is IF NOT EXISTS, so init also migrates an older hunt.db.
            self.conn.execute("UPDATE meta SET value = ? WHERE key = 'schema_version' AND CAST(value AS INTEGER) < ?",
                              (str(SCHEMA_VERSION), SCHEMA_VERSION))
            self.conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('phase', 'intake')")
            self.conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('created_at', ?)", (now_iso(),))
            self.commit()
        except Exception:
            self.rollback()
            raise
        return {"db": str(self.path), "engagement_id": self.meta_get("engagement_id")}

    # meta -----------------------------------------------------------------
    def meta_get(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def meta_set(self, key: str, value: str) -> None:
        self.conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                          (key, value))

    @property
    def engagement_id(self) -> str:
        return self.meta_get("engagement_id") or self.dir.name

    # ids ------------------------------------------------------------------
    def format_id(self, kind: str, number: int) -> str:
        if kind == "F":
            return f"F-{self.engagement_id}-{number:03d}"
        return f"{kind}-{number:03d}"

    def allocate(self, kind: str, count: int = 1) -> list[str]:
        if kind not in ID_KINDS:
            raise CliError(f"unknown id kind {kind!r}; one of {', '.join(ID_KINDS)}")
        if count < 1:
            raise CliError("count must be at least 1")
        self.begin()
        try:
            row = self.conn.execute("SELECT next FROM sequences WHERE name = ?", (kind,)).fetchone()
            start = int(row["next"])
            self.conn.execute("UPDATE sequences SET next = ? WHERE name = ?", (start + count, kind))
            self.commit()
        except Exception:
            self.rollback()
            raise
        return [self.format_id(kind, n) for n in range(start, start + count)]

    def bump_sequence(self, kind: str, at_least: int) -> None:
        self.conn.execute("UPDATE sequences SET next = MAX(next, ?) WHERE name = ?", (at_least, kind))

    # events ---------------------------------------------------------------
    def event(self, actor: str, event: str, ref: str | None = None, artifact: str | None = None) -> None:
        self.conn.execute("INSERT INTO events(at, actor, event, ref, artifact) VALUES (?, ?, ?, ?, ?)",
                          (now_iso(), actor, event, ref, artifact))

    def approvals_log(self, record: dict[str, Any]) -> None:
        log = self.dir / "approvals.log"
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    # assets ---------------------------------------------------------------
    def asset_id(self, host: str, create: bool = False, **fields: Any) -> int:
        row = self.conn.execute("SELECT id FROM assets WHERE host = ?", (host.lower(),)).fetchone()
        if row:
            return int(row["id"])
        if not create:
            raise CliError(f"unknown asset {host!r}; add it first")
        return self.asset_upsert({"host": host, **fields})["id"]

    def asset_upsert(self, rec: dict[str, Any]) -> dict[str, Any]:
        host = str(rec.get("host", "")).strip().lower()
        if not host:
            raise CliError("asset needs a host")
        scope_status = rec.get("scope_status", "undeclared")
        if scope_status not in SCOPE_STATUSES:
            raise CliError(f"scope_status must be one of {SCOPE_STATUSES}")
        eligibility = rec.get("eligibility", "unknown")
        if eligibility not in ELIGIBILITY:
            raise CliError(f"eligibility must be one of {ELIGIBILITY}")
        ts = now_iso()
        self.conn.execute(
            """INSERT INTO assets(host, kind, source, scope_status, eligibility, max_severity, roi_score, roi_breakdown,
                                  tech, status_code, title, notes, first_seen, last_seen)
               VALUES (:host, :kind, :source, :scope_status, :eligibility, :max_severity, :roi_score, :roi_breakdown,
                       :tech, :status_code, :title, :notes, :ts, :ts)
               ON CONFLICT(host) DO UPDATE SET
                 kind = COALESCE(excluded.kind, assets.kind),
                 source = COALESCE(excluded.source, assets.source),
                 scope_status = CASE WHEN :scope_given THEN excluded.scope_status ELSE assets.scope_status END,
                 eligibility = CASE WHEN :elig_given THEN excluded.eligibility ELSE assets.eligibility END,
                 max_severity = COALESCE(excluded.max_severity, assets.max_severity),
                 roi_score = COALESCE(excluded.roi_score, assets.roi_score),
                 roi_breakdown = COALESCE(excluded.roi_breakdown, assets.roi_breakdown),
                 tech = COALESCE(excluded.tech, assets.tech),
                 status_code = COALESCE(excluded.status_code, assets.status_code),
                 title = COALESCE(excluded.title, assets.title),
                 notes = COALESCE(excluded.notes, assets.notes),
                 last_seen = excluded.last_seen""",
            {
                "host": host, "kind": rec.get("kind") or "host", "source": rec.get("source"),
                "scope_status": scope_status, "eligibility": eligibility,
                "scope_given": 1 if "scope_status" in rec else 0, "elig_given": 1 if "eligibility" in rec else 0,
                "max_severity": rec.get("max_severity"), "roi_score": rec.get("roi_score"),
                "roi_breakdown": j(rec.get("roi_breakdown")), "tech": j(rec.get("tech")),
                "status_code": rec.get("status_code"), "title": rec.get("title"), "notes": rec.get("notes"), "ts": ts,
            },
        )
        row = self.conn.execute("SELECT * FROM assets WHERE host = ?", (host,)).fetchone()
        return dict(row)

    # endpoints ------------------------------------------------------------
    def endpoint_upsert(self, rec: dict[str, Any]) -> dict[str, Any]:
        host = str(rec.get("host", "")).strip().lower()
        method = str(rec.get("method", "GET")).upper()
        path = str(rec.get("path", "")).strip()
        if not host or not path:
            raise CliError("endpoint needs host and path")
        aid = self.asset_id(host, create=True, source=rec.get("source") or "endpoint")
        auth = rec.get("auth_required", "unknown")
        if auth not in ("yes", "no", "unknown"):
            raise CliError("auth_required must be yes, no, or unknown")
        self.conn.execute(
            """INSERT INTO endpoints(asset_id, method, path, params, auth_required, object_id_params, source, notes, first_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(asset_id, method, path) DO UPDATE SET
                 params = COALESCE(excluded.params, endpoints.params),
                 auth_required = CASE WHEN excluded.auth_required != 'unknown' THEN excluded.auth_required ELSE endpoints.auth_required END,
                 object_id_params = COALESCE(excluded.object_id_params, endpoints.object_id_params),
                 source = COALESCE(excluded.source, endpoints.source),
                 notes = COALESCE(excluded.notes, endpoints.notes)""",
            (aid, method, path, j(rec.get("params")), auth, j(rec.get("object_id_params")),
             rec.get("source"), rec.get("notes"), now_iso()),
        )
        row = self.conn.execute("SELECT * FROM endpoints WHERE asset_id = ? AND method = ? AND path = ?",
                                (aid, method, path)).fetchone()
        return dict(row)

    # plans ----------------------------------------------------------------
    def plan_row(self, plan_id: str) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
        if not row:
            raise CliError(f"unknown plan {plan_id}")
        return row

    def plan_path(self, row: sqlite3.Row) -> Path:
        p = Path(row["path"])
        return p if p.is_absolute() else self.dir / p

    def plan_check(self, plan_id: str) -> dict[str, Any]:
        row = self.plan_row(plan_id)
        result: dict[str, Any] = {"plan": plan_id, "status": row["status"], "ok": False}
        if row["status"] != "approved":
            result["reason"] = f"plan is {row['status']}, not approved"
            return result
        path = self.plan_path(row)
        if not path.exists():
            result["reason"] = f"plan file missing: {path}"
            return result
        current = sha256_file(path)
        if current != row["sha256"]:
            result["reason"] = "plan file changed since approval (sha256 mismatch); re-register and re-approve"
            result["approved_sha256"] = row["sha256"]
            result["current_sha256"] = current
            return result
        envelope = uj(row["envelope"], {}) or {}
        budget = envelope.get("max_requests")
        sent = int(row["requests_sent"])
        if isinstance(budget, int) and sent >= budget:
            result["reason"] = f"request budget spent ({sent}/{budget})"
            return result
        result.update({"ok": True, "envelope": envelope, "requests_sent": sent, "requests_remaining":
                       (budget - sent) if isinstance(budget, int) else None, "sha256": current})
        return result

    def plan_sent(self, plan_id: str, count: int, actor: str = "cli", event: str | None = None,
                  artifact: str | None = None, reserve: bool = False) -> int:
        """Add count to the plan's requests_sent (and log an event if given); return the new total.

        reserve: a tool about to send. Inside the same transaction the plan must still be approved and
        count must fit its max_requests, so two runs cannot both spend the last of a budget.
        """
        self.begin()
        try:
            row = self.plan_row(plan_id)
            if reserve:
                budget = (uj(row["envelope"], {}) or {}).get("max_requests")
                if row["status"] != "approved":
                    raise CliError(f"plan {plan_id} is {row['status']}, not approved")
                if isinstance(budget, int) and int(row["requests_sent"]) + count > budget:
                    raise CliError(f"{count} request(s) would exceed plan {plan_id}'s budget "
                                   f"({row['requests_sent']}/{budget} sent)")
            self.conn.execute("UPDATE plans SET requests_sent = requests_sent + ?, updated_at = ? WHERE id = ?",
                              (count, now_iso(), plan_id))
            if event:
                self.event(actor, event, ref=plan_id, artifact=artifact)
            self.commit()
        except Exception:
            self.rollback()
            raise
        return int(self.plan_row(plan_id)["requests_sent"])

    # out-of-band tokens ---------------------------------------------------
    def oob_token_add(self, base: str, ref: str, plan_id: str | None = None, actor: str = "cli") -> dict[str, Any]:
        """Allocate a unique DNS label for one payload; the callback host is <label>.<base>."""
        self.begin()
        try:
            for _ in range(20):
                label = "h" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(11))
                if not self.conn.execute("SELECT 1 FROM oob_tokens WHERE label = ?", (label,)).fetchone():
                    break
            else:  # pragma: no cover
                raise CliError("could not allocate a unique token label")
            self.conn.execute("INSERT INTO oob_tokens(label, base, ref, plan_id, actor, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                              (label, base.lower(), ref, plan_id, actor, now_iso()))
            self.event(actor, f"oob token {label} for {ref}", ref=plan_id or ref)
            self.commit()
        except Exception:
            self.rollback()
            raise
        return dict(self.conn.execute("SELECT * FROM oob_tokens WHERE label = ?", (label,)).fetchone())

    def oob_hit(self, label: str, at: str, summary: str) -> None:
        """Count one callback for a token (inside the caller's transaction) and log it as an event."""
        row = self.conn.execute("SELECT * FROM oob_tokens WHERE label = ?", (label,)).fetchone()
        if not row:
            raise CliError(f"unknown oob token {label}")
        self.conn.execute("UPDATE oob_tokens SET hits = hits + 1, first_hit_at = COALESCE(first_hit_at, ?), last_hit = ? "
                          "WHERE label = ?", (at, summary, label))
        self.event("cli", f"oob callback for {row['ref']}: {summary}", ref=row["plan_id"] or row["ref"])

    # findings -------------------------------------------------------------
    def finding_upsert(self, rec: dict[str, Any]) -> None:
        ts = now_iso()
        self.conn.execute(
            """INSERT INTO findings(id, path, title, class, severity, status, verification_status, asset_id,
                                    hypothesis_id, report_id, program_outcome, verifier_confidence, created_at, updated_at)
               VALUES (:id, :path, :title, :class, :severity, :status, :verification_status, :asset_id,
                       :hypothesis_id, :report_id, :program_outcome, :verifier_confidence, :ts, :ts)
               ON CONFLICT(id) DO UPDATE SET
                 path = COALESCE(excluded.path, findings.path), title = COALESCE(excluded.title, findings.title),
                 class = COALESCE(excluded.class, findings.class), severity = COALESCE(excluded.severity, findings.severity),
                 status = COALESCE(excluded.status, findings.status),
                 verification_status = COALESCE(excluded.verification_status, findings.verification_status),
                 asset_id = COALESCE(excluded.asset_id, findings.asset_id),
                 hypothesis_id = COALESCE(excluded.hypothesis_id, findings.hypothesis_id),
                 report_id = COALESCE(excluded.report_id, findings.report_id),
                 program_outcome = COALESCE(excluded.program_outcome, findings.program_outcome),
                 verifier_confidence = COALESCE(excluded.verifier_confidence, findings.verifier_confidence),
                 updated_at = excluded.updated_at""",
            {k: rec.get(k) for k in ("id", "path", "title", "class", "severity", "status", "verification_status",
                                     "asset_id", "hypothesis_id", "report_id", "program_outcome",
                                     "verifier_confidence")} | {"ts": ts},
        )

    # exports --------------------------------------------------------------
    def export_state(self) -> dict[str, Any]:
        tasks = []
        for row in self.conn.execute("SELECT * FROM tasks ORDER BY id"):
            t: dict[str, Any] = {"id": row["id"], "title": row["title"], "owner": row["owner"], "status": row["status"],
                                 "created_at": row["created_at"]}
            for col in ("tier_max", "playbook", "brief", "blocker", "notes", "updated_at", "completed_at"):
                if row[col] is not None:
                    t[col] = row[col]
            for col in ("depends_on", "inputs", "outputs", "finding_ids"):
                val = uj(row[col])
                if val is not None:
                    t[col] = val
            if t["status"] == "done":
                t.setdefault("outputs", [])
                t.setdefault("completed_at", row["updated_at"])
            if t["status"] == "blocked":
                t.setdefault("blocker", "unspecified")
            tasks.append(t)
        gates = []
        for row in self.conn.execute("SELECT * FROM plans WHERE task_id IS NOT NULL ORDER BY id"):
            status = {"pending": "pending", "draft": "pending", "approved": "approved", "done": "approved",
                      "denied": "denied", "revoked": "denied"}[row["status"]]
            g: dict[str, Any] = {"task_id": row["task_id"], "tier": 2, "summary": f"{row['id']}: {row['title'] or row['path']}",
                                 "status": status, "raised_at": row["created_at"]}
            if row["approved_at"]:
                g["decided_at"] = row["approved_at"]
            gates.append(g)
        gates.extend(uj(self.meta_get("legacy_gates"), []) or [])
        seq = {r["name"]: int(r["next"]) for r in self.conn.execute("SELECT name, next FROM sequences")}
        state: dict[str, Any] = {
            "engagement_id": self.engagement_id, "lead": "hunt-lead", "phase": self.meta_get("phase") or "intake",
            "next_finding_number": seq.get("F", 1), "next_task_number": seq.get("T", 1),
            "updated_at": now_iso(), "tasks": tasks, "gates": gates,
            "conflicts": uj(self.meta_get("conflicts"), []) or [],
        }
        for key in ("operator_request", "scope_confirmed_at"):
            val = self.meta_get(key)
            if val:
                state[key] = val
        return state

    def export_timeline(self) -> str:
        lines = [f"# Timeline: {self.engagement_id}", "", "Exported from hunt.db by scripts/hunt/db.py. Do not edit; add events with `db.py event add`.", ""]
        for row in self.conn.execute("SELECT * FROM events ORDER BY at, id"):
            ref = f" [{row['ref']}]" if row["ref"] else ""
            art = f" -> {row['artifact']}" if row["artifact"] else ""
            lines.append(f"- {row['at']} | {row['actor']} | {row['event']}{ref}{art}")
        return "\n".join(lines) + "\n"

    def export_index(self) -> dict[str, Any]:
        rows = [dict(r) for r in self.conn.execute("SELECT * FROM findings ORDER BY id")]
        return {"engagement_id": self.engagement_id, "generated_at": now_iso(), "count": len(rows), "findings": rows}

    # status / next -------------------------------------------------------
    def counts(self) -> dict[str, Any]:
        q = lambda sql, *a: self.conn.execute(sql, a).fetchone()[0]  # noqa: E731
        return {
            "assets": {"total": q("SELECT COUNT(*) FROM assets"),
                       "in_scope": q("SELECT COUNT(*) FROM assets WHERE scope_status = 'in'"),
                       "undeclared": q("SELECT COUNT(*) FROM assets WHERE scope_status = 'undeclared'"),
                       "scored": q("SELECT COUNT(*) FROM assets WHERE roi_score IS NOT NULL")},
            "endpoints": q("SELECT COUNT(*) FROM endpoints"),
            "hypotheses": {r["status"]: r["n"] for r in self.conn.execute("SELECT status, COUNT(*) n FROM hypotheses GROUP BY status")},
            "tasks": {r["status"]: r["n"] for r in self.conn.execute("SELECT status, COUNT(*) n FROM tasks GROUP BY status")},
            "plans": {r["status"]: r["n"] for r in self.conn.execute("SELECT status, COUNT(*) n FROM plans GROUP BY status")},
            "findings": {r["verification_status"] or "unknown": r["n"] for r in self.conn.execute(
                "SELECT verification_status, COUNT(*) n FROM findings GROUP BY verification_status")},
            "tests": q("SELECT COUNT(*) FROM tests"),
        }

    def status(self) -> dict[str, Any]:
        pending_plans = [dict(r) | {"envelope": uj(r["envelope"], {})} for r in
                         self.conn.execute("SELECT * FROM plans WHERE status IN ('pending', 'draft') ORDER BY id")]
        blocked = [dict(r) for r in self.conn.execute("SELECT id, title, owner, blocker FROM tasks WHERE status IN ('blocked', 'awaiting_approval') ORDER BY id")]
        untested = [dict(r) for r in self.conn.execute(
            """SELECT a.host, a.roi_score, a.eligibility FROM assets a
               WHERE a.scope_status = 'in' AND a.eligibility IN ('bounty', 'unknown')
                 AND NOT EXISTS (SELECT 1 FROM endpoints e WHERE e.asset_id = a.id)
               ORDER BY a.roi_score DESC NULLS LAST, a.host LIMIT 15""")]
        findings = [dict(r) for r in self.conn.execute(
            "SELECT id, title, severity, status, verification_status, report_id, program_outcome FROM findings ORDER BY id")]
        denials = [dict(r) for r in self.conn.execute(
            "SELECT * FROM approvals WHERE decision IN ('denied', 'revoked', 'deny') ORDER BY at DESC LIMIT 10")]
        return {"engagement_id": self.engagement_id, "phase": self.meta_get("phase"), "counts": self.counts(),
                "pending_plans": pending_plans, "blocked_tasks": blocked, "findings": findings,
                "untested_surface": untested, "recent_denials": denials, "next": self.next_steps()}

    def next_steps(self) -> list[dict[str, Any]]:
        c = self.counts()
        steps: list[dict[str, Any]] = []
        q = lambda sql, *a: self.conn.execute(sql, a).fetchone()[0]  # noqa: E731
        if not (self.dir / "intel" / "program.json").exists():
            steps.append({"role": "program-analyst", "action": "write intel/program.json from scope.yaml and intel/ policy", "blocker": None})
        if c["assets"]["total"] == 0:
            steps.append({"role": "surface-mapper", "action": "run scripts/hunt/recon.py to populate assets", "blocker": None})
        elif c["assets"]["in_scope"] > c["assets"]["scored"]:
            steps.append({"role": "surface-mapper", "action": "score unscored in-scope assets with scripts/hunt/roi.py", "blocker": None})
        unmapped = q("""SELECT COUNT(*) FROM assets a WHERE a.scope_status='in' AND a.eligibility IN ('bounty','unknown')
                        AND a.roi_score IS NOT NULL AND NOT EXISTS (SELECT 1 FROM endpoints e WHERE e.asset_id=a.id)""")
        if unmapped:
            steps.append({"role": "app-mapper", "action": f"map {unmapped} scored in-scope asset(s) with no endpoints (highest ROI first)", "blocker": None})
        if c["endpoints"] and not c["hypotheses"]:
            steps.append({"role": "hunt-planner", "action": "write hypotheses from endpoints and program.json", "blocker": None})
        open_h = c["hypotheses"].get("open", 0)
        if open_h:
            steps.append({"role": "hunt-planner", "action": f"write plans for {open_h} open hypothesis(es)", "blocker": None})
        pend = c["plans"].get("pending", 0) + c["plans"].get("draft", 0)
        if pend:
            steps.append({"role": "operator", "action": f"approve or deny {pend} pending plan(s): db.py plan approve P-NNN --by <name>", "blocker": "operator decision"})
        for row in self.conn.execute("SELECT id, hypotheses FROM plans WHERE status = 'approved'"):
            classes = set()
            for hid in uj(row["hypotheses"], []) or []:
                h = self.conn.execute("SELECT class FROM hypotheses WHERE id = ?", (hid,)).fetchone()
                if h:
                    classes.add(h["class"])
            roles = {CLASS_ROLE.get(cls.split("_")[0].split("-")[0].lower(), CLASS_ROLE.get(cls.lower(), "authz-tester")) for cls in classes} or {"authz-tester"}
            for role in sorted(roles):
                steps.append({"role": role, "action": f"execute {row['id']} within its envelope", "blocker": None})
        unverified = q("SELECT COUNT(*) FROM findings WHERE verification_status IN ('unverified', 'pending_verification') OR verification_status IS NULL")
        if unverified:
            steps.append({"role": "triage-verifier", "action": f"verify {unverified} finding(s) from a clean session", "blocker": None})
        unreported = q("""SELECT COUNT(*) FROM findings WHERE verification_status IN ('confirmed', 'plausible')
                          AND report_id IS NULL AND status NOT IN ('duplicate', 'closed', 'submitted')""")
        if unreported:
            steps.append({"role": "report-drafter", "action": f"draft submission(s) for {unreported} verified finding(s)", "blocker": None})
        drafted = q("SELECT COUNT(*) FROM findings WHERE status = 'report_drafted' AND report_id IS NULL")
        if drafted:
            steps.append({"role": "operator", "action": f"submit {drafted} drafted report(s) and record the report id with db.py finding set", "blocker": "operator action"})
        if not steps:
            steps.append({"role": "hunt-lead", "action": "review coverage in status and close or widen the plan set", "blocker": None})
        return steps

    def calibration(self) -> dict[str, Any]:
        rows = self.conn.execute(
            """SELECT COALESCE(class, 'unknown') class, COALESCE(verifier_confidence, 'unknown') confidence,
                      COALESCE(program_outcome, 'pending') outcome, COUNT(*) n
               FROM findings WHERE report_id IS NOT NULL GROUP BY 1, 2, 3 ORDER BY 1, 2, 3""").fetchall()
        table: dict[str, dict[str, dict[str, int]]] = {}
        for r in rows:
            table.setdefault(r["class"], {}).setdefault(r["confidence"], {})[r["outcome"]] = r["n"]
        summary = []
        for cls, by_conf in table.items():
            for conf, outcomes in by_conf.items():
                pos = sum(n for o, n in outcomes.items() if o in POSITIVE_OUTCOMES)
                neg = sum(n for o, n in outcomes.items() if o in NEGATIVE_OUTCOMES)
                pending = sum(n for o, n in outcomes.items() if o not in POSITIVE_OUTCOMES | NEGATIVE_OUTCOMES)
                rate = (pos / (pos + neg)) if (pos + neg) else None
                summary.append({"class": cls, "confidence": conf, "accepted": pos, "rejected": neg, "pending": pending,
                                "hit_rate": None if rate is None else round(rate, 2)})
        return {"engagement_id": self.engagement_id, "rows": summary}


# --------------------------------------------------------------------------- commands
def out(args: argparse.Namespace, data: Any, text: str | None = None) -> None:
    if args.json or text is None:
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
    else:
        print(text)


def cmd_init(db: HuntDB, args: argparse.Namespace) -> None:
    info = db.init(args.engagement_id)
    out(args, info, f"initialised {info['db']} for {info['engagement_id']}")


def cmd_meta(db: HuntDB, args: argparse.Namespace) -> None:
    if args.value is None:
        out(args, {args.key: db.meta_get(args.key)}, db.meta_get(args.key) or "")
        return
    if args.key == "phase" and args.value not in PHASES:
        raise CliError(f"phase must be one of {PHASES}")
    db.begin()
    try:
        db.meta_set(args.key, args.value)
        db.event(args.actor, f"meta {args.key} set", ref=args.value if args.key == "phase" else None)
        db.commit()
    except Exception:
        db.rollback()
        raise
    out(args, {args.key: args.value}, f"{args.key} = {args.value}")


def cmd_allocate(db: HuntDB, args: argparse.Namespace) -> None:
    ids = db.allocate(args.kind.upper(), args.count)
    out(args, ids, "\n".join(ids))


def read_jsonl(stream: Iterable[str]) -> list[dict[str, Any]]:
    recs = []
    for i, line in enumerate(stream, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CliError(f"stdin line {i}: {exc}") from exc
        if not isinstance(rec, dict):
            raise CliError(f"stdin line {i}: expected an object")
        recs.append(rec)
    return recs


def cmd_asset(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        rec = {"host": args.host, "kind": args.kind, "source": args.source}
        if args.scope_status:
            rec["scope_status"] = args.scope_status
        if args.eligibility:
            rec["eligibility"] = args.eligibility
        if args.max_severity:
            rec["max_severity"] = args.max_severity
        if args.notes:
            rec["notes"] = args.notes
        db.begin()
        try:
            row = db.asset_upsert(rec)
            db.event(args.actor, "asset added", ref=row["host"])
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, row, f"asset {row['id']} {row['host']} ({row['scope_status']}, {row['eligibility']})")
    elif args.sub == "bulk":
        recs = read_jsonl(sys.stdin)
        db.begin()
        try:
            n = 0
            for rec in recs:
                db.asset_upsert(rec)
                n += 1
            db.event(args.actor, f"asset bulk upsert of {n} record(s)")
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"upserted": n}, f"upserted {n} asset(s)")
    elif args.sub == "set":
        updates: dict[str, Any] = {}
        if args.roi_score is not None:
            updates["roi_score"] = args.roi_score
        if args.roi_breakdown:
            updates["roi_breakdown"] = json.loads(args.roi_breakdown)
        if args.tech:
            updates["tech"] = csv_list(args.tech)
        if args.scope_status:
            updates["scope_status"] = args.scope_status
        if args.eligibility:
            updates["eligibility"] = args.eligibility
        if args.max_severity:
            updates["max_severity"] = args.max_severity
        if args.status_code is not None:
            updates["status_code"] = args.status_code
        if args.title:
            updates["title"] = args.title
        if args.notes:
            updates["notes"] = args.notes
        if not updates:
            raise CliError("nothing to set")
        db.asset_id(args.host)
        db.begin()
        try:
            row = db.asset_upsert({"host": args.host, **updates})
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, row, f"asset {row['host']} updated: {', '.join(updates)}")
    else:  # list
        sql = "SELECT * FROM assets"
        clauses, params = [], []
        if args.scope_status:
            clauses.append("scope_status = ?")
            params.append(args.scope_status)
        if args.min_roi is not None:
            clauses.append("roi_score >= ?")
            params.append(args.min_roi)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY roi_score DESC NULLS LAST, host"
        rows = [dict(r) for r in db.conn.execute(sql, params)]
        text = "\n".join(f"{r['roi_score'] if r['roi_score'] is not None else '-':>6}  {r['scope_status']:<11} {r['eligibility']:<11} {r['host']}" for r in rows)
        out(args, rows, text or "(no assets)")


def cmd_endpoint(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        rec = {"host": args.host, "method": args.method, "path": args.path, "params": csv_list(args.params) or None,
               "auth_required": args.auth, "object_id_params": csv_list(args.object_id_params) or None,
               "source": args.source, "notes": args.notes}
        db.begin()
        try:
            row = db.endpoint_upsert(rec)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, row, f"endpoint {row['id']} {row['method']} {args.host}{row['path']}")
    elif args.sub == "bulk":
        recs = read_jsonl(sys.stdin)
        db.begin()
        try:
            for rec in recs:
                db.endpoint_upsert(rec)
            db.event(args.actor, f"endpoint bulk upsert of {len(recs)} record(s)")
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"upserted": len(recs)}, f"upserted {len(recs)} endpoint(s)")
    else:
        aid = db.asset_id(args.host)
        rows = [dict(r) for r in db.conn.execute("SELECT * FROM endpoints WHERE asset_id = ? ORDER BY path, method", (aid,))]
        text = "\n".join(f"{r['id']:>4}  {r['method']:<7} {r['auth_required']:<8} {r['path']}  {r['object_id_params'] or ''}" for r in rows)
        out(args, rows, text or "(no endpoints)")


def cmd_auth(db: HuntDB, args: argparse.Namespace) -> None:
    aid = db.asset_id(args.host)
    if args.sub == "show":
        row = db.conn.execute("SELECT * FROM auth_models WHERE asset_id = ?", (aid,)).fetchone()
        out(args, dict(row) if row else {}, json.dumps(dict(row), indent=2) if row else "(no auth model)")
        return
    db.begin()
    try:
        db.conn.execute(
            """INSERT INTO auth_models(asset_id, scheme, roles, accounts, token_lifetime, notes, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(asset_id) DO UPDATE SET scheme = COALESCE(excluded.scheme, auth_models.scheme),
                 roles = COALESCE(excluded.roles, auth_models.roles), accounts = COALESCE(excluded.accounts, auth_models.accounts),
                 token_lifetime = COALESCE(excluded.token_lifetime, auth_models.token_lifetime),
                 notes = COALESCE(excluded.notes, auth_models.notes), updated_at = excluded.updated_at""",
            (aid, args.scheme, j(csv_list(args.roles) or None), j(csv_list(args.accounts) or None),
             args.token_lifetime, args.notes, now_iso()))
        db.event(args.actor, "auth model updated", ref=args.host)
        db.commit()
    except Exception:
        db.rollback()
        raise
    out(args, {"host": args.host, "updated": True}, f"auth model for {args.host} updated")


def cmd_hypothesis(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        aid = db.asset_id(args.host) if args.host else None
        payout, likelihood, cost = args.payout, args.likelihood, args.cost
        penalty = args.dedupe_penalty or 0.0
        score = None
        if payout is not None and likelihood is not None and cost:
            score = round(payout * likelihood / cost - penalty, 2)
        hid = db.allocate("H")[0]
        db.begin()
        try:
            db.conn.execute(
                """INSERT INTO hypotheses(id, class, asset_id, endpoint_id, rationale, expected_payout, likelihood, cost,
                                          dedupe_penalty, score, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)""",
                (hid, args.cls, aid, args.endpoint, args.rationale, payout, likelihood, cost, penalty, score, now_iso(), now_iso()))
            db.event(args.actor, "hypothesis added", ref=hid)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"id": hid, "score": score}, f"{hid} ({args.cls}) score={score}")
    elif args.sub == "set":
        if args.status and args.status not in HYPOTHESIS_STATUSES:
            raise CliError(f"status must be one of {HYPOTHESIS_STATUSES}")
        row = db.conn.execute("SELECT id FROM hypotheses WHERE id = ?", (args.id,)).fetchone()
        if not row:
            raise CliError(f"unknown hypothesis {args.id}")
        db.begin()
        try:
            if args.status:
                db.conn.execute("UPDATE hypotheses SET status = ?, updated_at = ? WHERE id = ?", (args.status, now_iso(), args.id))
            if args.rationale:
                db.conn.execute("UPDATE hypotheses SET rationale = ?, updated_at = ? WHERE id = ?", (args.rationale, now_iso(), args.id))
            db.event(args.actor, f"hypothesis {args.status or 'updated'}", ref=args.id)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"id": args.id, "status": args.status}, f"{args.id} updated")
    else:
        sql = "SELECT h.*, a.host FROM hypotheses h LEFT JOIN assets a ON a.id = h.asset_id"
        params: list[Any] = []
        if args.status:
            sql += " WHERE h.status = ?"
            params.append(args.status)
        sql += " ORDER BY h.score DESC NULLS LAST, h.id"
        rows = [dict(r) for r in db.conn.execute(sql, params)]
        text = "\n".join(f"{r['id']}  {r['score'] if r['score'] is not None else '-':>7}  {r['status']:<9} {r['class']:<14} {r['host'] or '-'}  {r['rationale'][:60]}" for r in rows)
        out(args, rows, text or "(no hypotheses)")


def cmd_task(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        if args.owner not in ACTORS:
            raise CliError(f"owner must be one of {ROLES + ['operator']}")
        tid = db.allocate("T")[0]
        db.begin()
        try:
            db.conn.execute(
                """INSERT INTO tasks(id, title, owner, status, tier_max, playbook, brief, depends_on, inputs, created_at, updated_at)
                   VALUES (?, ?, ?, 'todo', ?, ?, ?, ?, ?, ?, ?)""",
                (tid, args.title, args.owner, args.tier_max, args.playbook, args.brief,
                 j(csv_list(args.depends_on) or None), j(csv_list(args.inputs) or None), now_iso(), now_iso()))
            db.event(args.actor, "task created", ref=tid)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"id": tid}, tid)
    elif args.sub == "set":
        row = db.conn.execute("SELECT * FROM tasks WHERE id = ?", (args.id,)).fetchone()
        if not row:
            raise CliError(f"unknown task {args.id}")
        if args.status and args.status not in TASK_STATUSES:
            raise CliError(f"status must be one of {TASK_STATUSES}")
        if args.status == "blocked" and not (args.blocker or row["blocker"]):
            raise CliError("a blocked task needs --blocker")
        if args.status == "done" and not (args.outputs or uj(row["outputs"])):
            raise CliError("a done task needs --outputs")
        sets, params = ["updated_at = ?"], [now_iso()]
        for col, val in (("status", args.status), ("blocker", args.blocker), ("notes", args.notes), ("brief", args.brief),
                         ("owner", args.owner)):
            if val is not None:
                sets.append(f"{col} = ?")
                params.append(val)
        for col, val in (("outputs", args.outputs), ("finding_ids", args.finding_ids), ("inputs", args.inputs),
                         ("depends_on", args.depends_on)):
            if val is not None:
                sets.append(f"{col} = ?")
                params.append(j(csv_list(val)))
        if args.status == "done":
            sets.append("completed_at = ?")
            params.append(now_iso())
        params.append(args.id)
        db.begin()
        try:
            db.conn.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id = ?", params)
            db.event(args.actor, f"task {args.status or 'updated'}", ref=args.id)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"id": args.id, "status": args.status or row["status"]}, f"{args.id} -> {args.status or row['status']}")
    else:
        sql = "SELECT * FROM tasks"
        params = []
        if args.status:
            sql += " WHERE status = ?"
            params.append(args.status)
        if args.owner:
            sql += (" AND " if params else " WHERE ") + "owner = ?"
            params.append(args.owner)
        sql += " ORDER BY id"
        rows = [dict(r) | {k: uj(r[k]) for k in ("depends_on", "inputs", "outputs", "finding_ids")} for r in db.conn.execute(sql, params)]
        text = "\n".join(f"{r['id']}  {r['status']:<17} {r['owner']:<17} {r['title']}" for r in rows)
        out(args, rows, text or "(no tasks)")


def cmd_plan(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "register":
        path = Path(args.path)
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        if not path.exists():
            raise CliError(f"{path} does not exist")
        data = load_plan_file(path)
        digest = sha256_file(path)
        pid = str(data.get("id") or "")
        existing = db.conn.execute("SELECT * FROM plans WHERE id = ?", (pid,)).fetchone() if pid else None
        try:
            rel = str(path.relative_to(db.dir))
        except ValueError:
            rel = str(path)
        hyps = data.get("hypotheses") or csv_list(args.hypotheses)
        if not pid or (not existing and not pid.startswith("P-")):
            pid = db.allocate("P")[0]
        db.begin()
        try:
            if existing:
                if existing["status"] in ("approved", "done") and existing["sha256"] != digest:
                    db.conn.execute("INSERT INTO approvals(kind, ref, actor, decision, sha256, at, note) VALUES ('plan', ?, ?, 'revoked', ?, ?, ?)",
                                    (pid, args.actor, digest, now_iso(), "file changed after approval; re-registered"))
                db.conn.execute(
                    """UPDATE plans SET path = ?, sha256 = ?, title = ?, status = 'pending', task_id = COALESCE(?, task_id),
                       hypotheses = ?, envelope = ?, approved_by = NULL, approved_at = NULL, updated_at = ? WHERE id = ?""",
                    (rel, digest, data.get("title"), args.task, j(hyps), j(data.get("envelope")), now_iso(), pid))
                verb = "re-registered"
            else:
                db.bump_sequence("P", int(pid.split("-")[-1]) + 1)
                db.conn.execute(
                    """INSERT INTO plans(id, path, sha256, title, status, task_id, hypotheses, envelope, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)""",
                    (pid, rel, digest, data.get("title"), args.task, j(hyps), j(data.get("envelope")), now_iso(), now_iso()))
                verb = "registered"
            for hid in hyps:
                db.conn.execute("UPDATE hypotheses SET status = 'planned', updated_at = ? WHERE id = ? AND status = 'open'", (now_iso(), hid))
            db.event(args.actor, f"plan {verb}", ref=pid, artifact=rel)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"id": pid, "sha256": digest, "status": "pending", "path": rel}, f"{pid} {verb} ({digest[:12]}) pending approval")
    elif args.sub in ("approve", "deny", "revoke"):
        row = db.plan_row(args.id)
        if not args.by:
            raise CliError("--by <operator name> is required; only the operator decides plans")
        path = db.plan_path(row)
        digest = sha256_file(path) if path.exists() else None
        if args.sub == "approve":
            if row["status"] not in ("pending", "draft"):
                raise CliError(f"{args.id} is {row['status']}; only a pending plan can be approved")
            if digest is None:
                raise CliError(f"plan file missing: {path}")
            if digest != row["sha256"]:
                raise CliError("plan file changed since it was registered; run `plan register` again, then approve")
            new_status, decision = "approved", "approved"
        elif args.sub == "deny":
            new_status, decision = "denied", "denied"
        else:
            new_status, decision = "revoked", "revoked"
        db.begin()
        try:
            db.conn.execute(
                "UPDATE plans SET status = ?, approved_by = ?, approved_at = ?, decided_note = ?, updated_at = ? WHERE id = ?",
                (new_status, args.by if decision == "approved" else row["approved_by"], now_iso() if decision == "approved" else row["approved_at"],
                 args.note, now_iso(), args.id))
            db.conn.execute("INSERT INTO approvals(kind, ref, actor, decision, sha256, at, note) VALUES ('plan', ?, ?, ?, ?, ?, ?)",
                            (args.id, args.by, decision, digest, now_iso(), args.note))
            db.event("operator", f"plan {decision}", ref=args.id, artifact=row["path"])
            db.commit()
        except Exception:
            db.rollback()
            raise
        db.approvals_log({"ts": now_iso(), "event": f"plan_{decision}", "plan": args.id, "sha256": digest,
                          "by": args.by, "note": args.note, "envelope": uj(row["envelope"])})
        out(args, {"id": args.id, "status": new_status, "sha256": digest}, f"{args.id} {decision} by {args.by}")
    elif args.sub == "check":
        result = db.plan_check(args.id)
        out(args, result, ("ok" if result["ok"] else f"not ok: {result.get('reason')}"))
        if not result["ok"]:
            sys.exit(1)
    elif args.sub == "sent":
        new = db.plan_sent(args.id, args.count)
        out(args, {"id": args.id, "requests_sent": new}, f"{args.id} requests_sent={new}")
    elif args.sub == "show":
        row = db.plan_row(args.id)
        data = dict(row) | {"envelope": uj(row["envelope"]), "hypotheses": uj(row["hypotheses"])}
        out(args, data, json.dumps(data, indent=2))
    else:
        rows = [dict(r) | {"envelope": uj(r["envelope"]), "hypotheses": uj(r["hypotheses"])} for r in db.conn.execute("SELECT * FROM plans ORDER BY id")]
        text = "\n".join(f"{r['id']}  {r['status']:<9} sent={r['requests_sent']:<4} {r['title'] or r['path']}" for r in rows)
        out(args, rows, text or "(no plans)")


def cmd_test(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        if args.verdict not in TEST_VERDICTS:
            raise CliError(f"verdict must be one of {TEST_VERDICTS}")
        db.plan_row(args.plan)
        db.begin()
        try:
            db.conn.execute(
                "INSERT INTO tests(plan_id, hypothesis_id, request_path, response_path, verdict, notes, sent_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (args.plan, args.hypothesis, args.request, args.response, args.verdict, args.notes, now_iso()))
            db.conn.execute("UPDATE plans SET requests_sent = requests_sent + 1, updated_at = ? WHERE id = ?", (now_iso(), args.plan))
            if args.hypothesis and args.verdict in ("confirmed", "refuted"):
                db.conn.execute("UPDATE hypotheses SET status = ?, updated_at = ? WHERE id = ?", (args.verdict, now_iso(), args.hypothesis))
            elif args.hypothesis:
                db.conn.execute("UPDATE hypotheses SET status = 'testing', updated_at = ? WHERE id = ? AND status IN ('open', 'planned')", (now_iso(), args.hypothesis))
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"plan": args.plan, "verdict": args.verdict}, f"test recorded under {args.plan}: {args.verdict}")
    else:
        sql = "SELECT * FROM tests"
        params = []
        if args.plan:
            sql += " WHERE plan_id = ?"
            params.append(args.plan)
        rows = [dict(r) for r in db.conn.execute(sql + " ORDER BY id", params)]
        text = "\n".join(f"{r['id']:>4}  {r['plan_id']}  {r['hypothesis_id'] or '-':<6} {r['verdict']:<13} {r['request_path'] or ''}" for r in rows)
        out(args, rows, text or "(no tests)")


def cmd_finding(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "register":
        path = Path(args.path)
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        data = read_finding_file(path)
        try:
            rel = str(path.relative_to(db.dir))
        except ValueError:
            rel = str(path)
        cls = args.cls or (data.get("tags") or [None])[0] or data.get("category")
        host = None
        for a in data.get("affected_assets") or []:
            if isinstance(a, dict) and a.get("value"):
                host = str(a["value"]).split("://")[-1].split("/")[0].lower()
                break
        aid = None
        if host:
            try:
                aid = db.asset_id(host)
            except CliError:
                aid = None
        db.begin()
        try:
            fid = str(data["id"])
            try:
                db.bump_sequence("F", int(fid.rsplit("-", 1)[-1]) + 1)
            except ValueError:
                pass
            db.finding_upsert({"id": fid, "path": rel, "title": data.get("title"), "class": cls,
                               "severity": data.get("severity"), "status": data.get("status"),
                               "verification_status": data.get("verification_status"), "asset_id": aid,
                               "hypothesis_id": args.hypothesis,
                               "verifier_confidence": (data.get("verification") or {}).get("confidence")})
            db.event(args.actor, "finding registered", ref=fid, artifact=rel)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"id": data["id"], "path": rel}, f"{data['id']} registered")
    elif args.sub == "set":
        row = db.conn.execute("SELECT id FROM findings WHERE id = ?", (args.id,)).fetchone()
        if not row:
            raise CliError(f"unknown finding {args.id}")
        rec = {"id": args.id, "status": args.status, "verification_status": args.verification_status,
               "report_id": args.report_id, "program_outcome": args.outcome, "verifier_confidence": args.verifier_confidence,
               "class": args.cls, "severity": args.severity}
        db.begin()
        try:
            db.finding_upsert(rec)
            db.event(args.actor, "finding updated", ref=args.id, artifact=args.report_id)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {k: v for k, v in rec.items() if v is not None}, f"{args.id} updated")
    else:
        rows = [dict(r) for r in db.conn.execute("SELECT * FROM findings ORDER BY id")]
        text = "\n".join(f"{r['id']}  {r['severity'] or '-':<9} {r['verification_status'] or '-':<20} {r['status'] or '-':<16} {r['title'] or ''}" for r in rows)
        out(args, rows, text or "(no findings)")


def cmd_event(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        if args.actor not in ACTORS:
            raise CliError(f"actor must be one of {ACTORS}")
        db.begin()
        try:
            db.event(args.actor, args.event, ref=args.ref, artifact=args.artifact)
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"recorded": True}, "event recorded")
    else:
        rows = [dict(r) for r in db.conn.execute("SELECT * FROM events ORDER BY at DESC, id DESC LIMIT ?", (args.limit,))]
        text = "\n".join(f"{r['at']}  {r['actor']:<16} {r['event']}  {r['ref'] or ''} {r['artifact'] or ''}" for r in rows)
        out(args, rows, text or "(no events)")


def cmd_note(db: HuntDB, args: argparse.Namespace) -> None:
    if args.sub == "add":
        db.begin()
        try:
            db.conn.execute("INSERT INTO notes(at, actor, topic, body) VALUES (?, ?, ?, ?)", (now_iso(), args.actor, args.topic, args.body))
            db.commit()
        except Exception:
            db.rollback()
            raise
        out(args, {"recorded": True}, "note recorded")
    else:
        sql, params = "SELECT * FROM notes", []
        if args.topic:
            sql += " WHERE topic = ?"
            params.append(args.topic)
        rows = [dict(r) for r in db.conn.execute(sql + " ORDER BY at, id", params)]
        text = "\n\n".join(f"[{r['at']} {r['actor']} / {r['topic']}]\n{r['body']}" for r in rows)
        out(args, rows, text or "(no notes)")


def cmd_status(db: HuntDB, args: argparse.Namespace) -> None:
    s = db.status()
    if args.json:
        out(args, s)
        return
    c = s["counts"]
    lines = [f"Engagement {s['engagement_id']}  phase={s['phase']}",
             f"assets: {c['assets']['total']} total, {c['assets']['in_scope']} in scope, {c['assets']['scored']} scored, {c['assets']['undeclared']} undeclared",
             f"endpoints: {c['endpoints']}   hypotheses: {c['hypotheses'] or {}}   tests: {c['tests']}",
             f"tasks: {c['tasks'] or {}}", f"plans: {c['plans'] or {}}", f"findings: {c['findings'] or {}}", ""]
    if s["pending_plans"]:
        lines.append("PENDING PLANS (operator: db.py plan approve <id> --by <name>)")
        for p in s["pending_plans"]:
            env = p["envelope"] or {}
            lines.append(f"  {p['id']}  {p['title'] or p['path']}")
            lines.append(f"      hosts={env.get('hosts')} methods={env.get('methods')} accounts={env.get('accounts')} "
                         f"rate={env.get('max_rate_per_second')}/s budget={env.get('max_requests')} tools={env.get('tools')}")
        lines.append("")
    if s["blocked_tasks"]:
        lines.append("BLOCKED / AWAITING")
        lines += [f"  {t['id']}  {t['owner']:<16} {t['title']}  :: {t['blocker'] or ''}" for t in s["blocked_tasks"]]
        lines.append("")
    if s["findings"]:
        lines.append("FINDINGS")
        lines += [f"  {f['id']}  {f['severity'] or '-':<9} {f['verification_status'] or '-':<20} {f['status'] or '-':<15} report={f['report_id'] or '-'} outcome={f['program_outcome'] or '-'}  {f['title'] or ''}" for f in s["findings"]]
        lines.append("")
    if s["untested_surface"]:
        lines.append("UNTESTED IN-SCOPE SURFACE (top by ROI)")
        lines += [f"  {a['roi_score'] if a['roi_score'] is not None else '-':>6}  {a['eligibility']:<11} {a['host']}" for a in s["untested_surface"]]
        lines.append("")
    lines.append("NEXT")
    lines += [f"  {n['role']:<16} {n['action']}" + (f"  [blocked: {n['blocker']}]" if n["blocker"] else "") for n in s["next"]]
    print("\n".join(lines))


def cmd_next(db: HuntDB, args: argparse.Namespace) -> None:
    steps = db.next_steps()
    out(args, steps, "\n".join(f"{n['role']:<16} {n['action']}" + (f"  [blocked: {n['blocker']}]" if n["blocker"] else "") for n in steps))


def cmd_calibration(db: HuntDB, args: argparse.Namespace) -> None:
    c = db.calibration()
    text = "\n".join(f"{r['class']:<16} {r['confidence']:<8} accepted={r['accepted']:<3} rejected={r['rejected']:<3} pending={r['pending']:<3} hit_rate={r['hit_rate']}" for r in c["rows"])
    out(args, c, text or "(no submitted findings yet)")


def validate_state(state: dict[str, Any]) -> list[str]:
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return []
    schema_path = REPO_ROOT / "conventions" / "state.schema.json"
    if not schema_path.exists():
        return []
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}" for e in validator.iter_errors(state)]


def cmd_export(db: HuntDB, args: argparse.Namespace) -> None:
    written: dict[str, str] = {}
    problems: list[str] = []
    what = args.what
    if what in ("state", "all"):
        state = db.export_state()
        problems = validate_state(state)
        atomic_write(db.dir / "state.json", json.dumps(state, indent=2, ensure_ascii=False) + "\n")
        written["state"] = str(db.dir / "state.json")
    if what in ("timeline", "all"):
        atomic_write(db.dir / "timeline.md", db.export_timeline())
        written["timeline"] = str(db.dir / "timeline.md")
    if what in ("index", "all"):
        atomic_write(db.dir / "findings" / "index.json", json.dumps(db.export_index(), indent=2, ensure_ascii=False, default=str) + "\n")
        written["index"] = str(db.dir / "findings" / "index.json")
    result = {"written": written, "schema_violations": problems}
    text = "\n".join(f"wrote {p}" for p in written.values())
    if problems:
        text += "\nstate.json schema violations (pre-existing data, reported not fixed):\n  " + "\n  ".join(problems)
    out(args, result, text)
    if problems and args.strict:
        sys.exit(1)


def cmd_import(db: HuntDB, args: argparse.Namespace) -> None:
    src = Path(args.source) if args.source else db.dir
    report: dict[str, Any] = {"tasks": 0, "gates": 0, "findings": 0, "events": 0, "warnings": []}
    state_path = src / "state.json"
    db.begin()
    try:
        if state_path.exists():
            state = json.loads(state_path.read_text(encoding="utf-8"))
            for key in ("operator_request", "scope_confirmed_at", "phase"):
                if state.get(key):
                    db.meta_set(key, str(state[key]))
            if state.get("gates"):
                db.meta_set("legacy_gates", j(state["gates"]) or "[]")
                report["gates"] = len(state["gates"])
                for g in state["gates"]:
                    db.conn.execute("INSERT INTO approvals(kind, ref, actor, decision, at, note) VALUES ('gate', ?, 'legacy', ?, ?, ?)",
                                    (g.get("task_id", "?"), g.get("status", "unknown"), g.get("decided_at") or g.get("raised_at") or now_iso(), g.get("summary")))
            if state.get("conflicts"):
                db.meta_set("conflicts", j(state["conflicts"]) or "[]")
            max_t = 0
            for t in state.get("tasks", []):
                try:
                    max_t = max(max_t, int(str(t.get("id", "T-0")).split("-")[-1]))
                except ValueError:
                    pass
                owner = t.get("owner", "hunt-lead")
                if owner not in ACTORS:
                    report["warnings"].append(f"{t.get('id')}: owner {owner!r} is not in the roster; kept as-is")
                db.conn.execute(
                    """INSERT OR REPLACE INTO tasks(id, title, owner, status, tier_max, playbook, brief, depends_on, inputs, outputs,
                                                    finding_ids, blocker, notes, created_at, updated_at, completed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (t.get("id"), t.get("title", "(untitled)"), owner, t.get("status", "todo"), t.get("tier_max"), t.get("playbook"),
                     t.get("brief"), j(t.get("depends_on")), j(t.get("inputs")), j(t.get("outputs")), j(t.get("finding_ids")),
                     t.get("blocker"), t.get("notes"), t.get("created_at") or now_iso(), t.get("updated_at") or t.get("created_at") or now_iso(),
                     t.get("completed_at")))
                report["tasks"] += 1
            db.bump_sequence("T", max(max_t + 1, int(state.get("next_task_number") or 1)))
            db.bump_sequence("F", int(state.get("next_finding_number") or 1))
        else:
            report["warnings"].append(f"no state.json at {state_path}")
        fdir = src / "findings"
        if fdir.is_dir():
            for fp in sorted(fdir.glob("F-*.json")):
                try:
                    data = read_finding_file(fp)
                except (CliError, json.JSONDecodeError) as exc:
                    report["warnings"].append(f"{fp.name}: {exc}")
                    continue
                fid = str(data["id"])
                try:
                    db.bump_sequence("F", int(fid.rsplit("-", 1)[-1]) + 1)
                except ValueError:
                    pass
                db.finding_upsert({"id": fid, "path": str(fp.relative_to(src)) if fp.is_relative_to(src) else str(fp),
                                   "title": data.get("title"), "class": (data.get("tags") or [None])[0] or data.get("category"),
                                   "severity": data.get("severity"), "status": data.get("status"),
                                   "verification_status": data.get("verification_status"),
                                   "verifier_confidence": (data.get("verification") or {}).get("confidence")})
                report["findings"] += 1
        tl = src / "timeline.md"
        if tl.exists():
            for line in tl.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if not s.startswith("-") and not s[:4].isdigit():
                    continue
                s = s.lstrip("- ").strip()
                at = s[:25] if len(s) >= 20 and s[4:5] == "-" else now_iso()
                db.conn.execute("INSERT INTO events(at, actor, event, ref, artifact) VALUES (?, 'legacy', ?, NULL, NULL)", (at, s))
                report["events"] += 1
        db.event("cli", "legacy import", artifact=str(src))
        db.commit()
    except Exception:
        db.rollback()
        raise
    out(args, report, f"imported {report['tasks']} task(s), {report['gates']} gate(s), {report['findings']} finding(s), {report['events']} timeline line(s)"
        + ("\nwarnings:\n  " + "\n  ".join(report["warnings"]) if report["warnings"] else ""))


def cmd_query(db: HuntDB, args: argparse.Namespace) -> None:
    sql = args.sql.strip().rstrip(";")
    if not sql.lower().startswith("select") or ";" in sql:
        raise CliError("query accepts a single SELECT statement")
    ro = sqlite3.connect(f"file:{db.path.as_posix()}?mode=ro", uri=True, timeout=30)
    ro.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in ro.execute(sql).fetchmany(args.limit)]
    finally:
        ro.close()
    text = "\n".join(json.dumps(r, ensure_ascii=False, default=str) for r in rows)
    out(args, rows, text or "(no rows)")


# --------------------------------------------------------------------------- argparse
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="db.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--engagement-dir", help="engagement directory (default: the active engagement)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--actor", default="cli", help="who is acting (an agent name or operator); recorded on events")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create hunt.db")
    s.add_argument("--engagement-id")

    s = sub.add_parser("import", help="import a legacy state.json, findings/, timeline.md")
    s.add_argument("--source", help="directory to import from (default: the engagement directory)")

    s = sub.add_parser("allocate", help="allocate ids")
    s.add_argument("kind", choices=sorted(ID_KINDS) + [k.lower() for k in ID_KINDS])
    s.add_argument("--count", type=int, default=1)

    s = sub.add_parser("meta", help="get or set engagement metadata")
    s.add_argument("key")
    s.add_argument("value", nargs="?")

    s = sub.add_parser("asset")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("host")
    a.add_argument("--kind", default="host", choices=["host", "url", "ip"])
    a.add_argument("--source")
    a.add_argument("--scope-status", choices=SCOPE_STATUSES)
    a.add_argument("--eligibility", choices=ELIGIBILITY)
    a.add_argument("--max-severity")
    a.add_argument("--notes")
    ss.add_parser("bulk", help="JSONL on stdin: host, kind, source, scope_status, eligibility, roi_score, tech, ...")
    a = ss.add_parser("list")
    a.add_argument("--scope-status", choices=SCOPE_STATUSES)
    a.add_argument("--min-roi", type=float)
    a = ss.add_parser("set")
    a.add_argument("host")
    a.add_argument("--roi-score", type=float)
    a.add_argument("--roi-breakdown", help="JSON object")
    a.add_argument("--tech", help="comma-separated")
    a.add_argument("--scope-status", choices=SCOPE_STATUSES)
    a.add_argument("--eligibility", choices=ELIGIBILITY)
    a.add_argument("--max-severity")
    a.add_argument("--status-code", type=int)
    a.add_argument("--title")
    a.add_argument("--notes")

    s = sub.add_parser("endpoint")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("host")
    a.add_argument("method")
    a.add_argument("path")
    a.add_argument("--params", help="comma-separated")
    a.add_argument("--auth", default="unknown", choices=["yes", "no", "unknown"])
    a.add_argument("--object-id-params", help="comma-separated")
    a.add_argument("--source")
    a.add_argument("--notes")
    ss.add_parser("bulk", help="JSONL on stdin: host, method, path, params, auth_required, object_id_params, source")
    a = ss.add_parser("list")
    a.add_argument("host")

    s = sub.add_parser("auth")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("set")
    a.add_argument("host")
    a.add_argument("--scheme")
    a.add_argument("--roles", help="comma-separated")
    a.add_argument("--accounts", help="comma-separated credential names from scope.yaml")
    a.add_argument("--token-lifetime")
    a.add_argument("--notes")
    a = ss.add_parser("show")
    a.add_argument("host")

    s = sub.add_parser("hypothesis")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("--class", dest="cls", required=True)
    a.add_argument("--host")
    a.add_argument("--endpoint", type=int)
    a.add_argument("--rationale", required=True)
    a.add_argument("--payout", type=float)
    a.add_argument("--likelihood", type=float)
    a.add_argument("--cost", type=float)
    a.add_argument("--dedupe-penalty", type=float)
    a = ss.add_parser("list")
    a.add_argument("--status", choices=HYPOTHESIS_STATUSES)
    a = ss.add_parser("set")
    a.add_argument("id")
    a.add_argument("--status", choices=HYPOTHESIS_STATUSES)
    a.add_argument("--rationale")

    s = sub.add_parser("task")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("--title", required=True)
    a.add_argument("--owner", required=True)
    a.add_argument("--tier-max", type=int)
    a.add_argument("--playbook")
    a.add_argument("--brief")
    a.add_argument("--depends-on", help="comma-separated task ids")
    a.add_argument("--inputs", help="comma-separated paths")
    a = ss.add_parser("set")
    a.add_argument("id")
    a.add_argument("--status", choices=TASK_STATUSES)
    a.add_argument("--owner")
    a.add_argument("--outputs", help="comma-separated paths")
    a.add_argument("--finding-ids", help="comma-separated")
    a.add_argument("--inputs")
    a.add_argument("--depends-on")
    a.add_argument("--blocker")
    a.add_argument("--notes")
    a.add_argument("--brief")
    a = ss.add_parser("list")
    a.add_argument("--status", choices=TASK_STATUSES)
    a.add_argument("--owner")

    s = sub.add_parser("plan")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("register")
    a.add_argument("path")
    a.add_argument("--hypotheses", help="comma-separated, if not in the file")
    a.add_argument("--task", help="task id this plan belongs to")
    for verb in ("approve", "deny", "revoke"):
        a = ss.add_parser(verb)
        a.add_argument("id")
        a.add_argument("--by", required=True, help="operator name")
        a.add_argument("--note")
    a = ss.add_parser("check")
    a.add_argument("id")
    a = ss.add_parser("sent")
    a.add_argument("id")
    a.add_argument("--count", type=int, default=1)
    a = ss.add_parser("show")
    a.add_argument("id")
    ss.add_parser("list")

    s = sub.add_parser("test")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("--plan", required=True)
    a.add_argument("--hypothesis")
    a.add_argument("--request")
    a.add_argument("--response")
    a.add_argument("--verdict", required=True, choices=TEST_VERDICTS)
    a.add_argument("--notes")
    a = ss.add_parser("list")
    a.add_argument("--plan")

    s = sub.add_parser("finding")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("register")
    a.add_argument("path")
    a.add_argument("--class", dest="cls")
    a.add_argument("--hypothesis")
    a = ss.add_parser("set")
    a.add_argument("id")
    a.add_argument("--status")
    a.add_argument("--verification-status")
    a.add_argument("--report-id")
    a.add_argument("--outcome", help="program outcome: triaged, resolved, bounty, duplicate, informative, not_applicable")
    a.add_argument("--verifier-confidence", choices=["high", "medium", "low"])
    a.add_argument("--class", dest="cls")
    a.add_argument("--severity")
    ss.add_parser("list")

    s = sub.add_parser("event")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("--event", required=True)
    a.add_argument("--ref")
    a.add_argument("--artifact")
    a = ss.add_parser("list")
    a.add_argument("--limit", type=int, default=50)

    s = sub.add_parser("note")
    ss = s.add_subparsers(dest="sub", required=True)
    a = ss.add_parser("add")
    a.add_argument("--topic", required=True)
    a.add_argument("--body", required=True)
    a = ss.add_parser("list")
    a.add_argument("--topic")

    sub.add_parser("status", help="the operator console")
    sub.add_parser("next", help="what should happen next")
    sub.add_parser("calibration", help="verifier confidence against program outcome")
    s = sub.add_parser("export", help="write state.json, timeline.md, findings/index.json")
    s.add_argument("what", nargs="?", default="all", choices=["state", "timeline", "index", "all"])
    s.add_argument("--strict", action="store_true", help="exit 1 on state.json schema violations")
    s = sub.add_parser("query", help="read-only SELECT")
    s.add_argument("sql")
    s.add_argument("--limit", type=int, default=500)
    return p


COMMANDS = {
    "init": cmd_init, "import": cmd_import, "allocate": cmd_allocate, "meta": cmd_meta, "asset": cmd_asset,
    "endpoint": cmd_endpoint, "auth": cmd_auth, "hypothesis": cmd_hypothesis, "task": cmd_task, "plan": cmd_plan,
    "test": cmd_test, "finding": cmd_finding, "event": cmd_event, "note": cmd_note, "status": cmd_status,
    "next": cmd_next, "calibration": cmd_calibration, "export": cmd_export, "query": cmd_query,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        eng = resolve_engagement_dir(args.engagement_dir)
        db = HuntDB(eng, create=(args.cmd == "init"))
        if args.cmd != "init" and db.meta_get("schema_version") is None:
            raise CliError(f"{db.path} is not initialised; run `db.py init`")
        COMMANDS[args.cmd](db, args)
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except sqlite3.OperationalError as exc:
        print(f"error: database: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
