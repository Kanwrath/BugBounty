"""Tests for scripts/hunt/db.py, the engagement database CLI.

Everything here is fake: .test domains, placeholder engagement EX-TEST.
Run: python -m unittest tests.scripts.test_hunt_db -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DB = REPO / "scripts" / "hunt" / "db.py"


def run(eng: Path, *args: str, stdin: str | None = None, expect: int = 0) -> tuple[int, str, str]:
    cmd = [sys.executable, str(DB), "--engagement-dir", str(eng), *args]
    proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, encoding="utf-8",
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if expect is not None and proc.returncode != expect:
        raise AssertionError(f"{' '.join(args)} exited {proc.returncode} (expected {expect})\nstdout: {proc.stdout}\nstderr: {proc.stderr}")
    return proc.returncode, proc.stdout, proc.stderr


def run_json(eng: Path, *args: str, stdin: str | None = None, expect: int = 0):
    _, out, _ = run(eng, "--json", *args, stdin=stdin, expect=expect)
    return json.loads(out)


class DbBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hunt-db-")
        self.eng = Path(self.tmp.name) / "EX-TEST"
        self.eng.mkdir()
        run(self.eng, "init", "--engagement-id", "EX-TEST")

    def tearDown(self) -> None:
        self.tmp.cleanup()


class TestInitAndIds(DbBase):
    def test_init_is_idempotent(self) -> None:
        info = run_json(self.eng, "init")
        self.assertEqual(info["engagement_id"], "EX-TEST")
        self.assertTrue((self.eng / "hunt.db").exists())

    def test_init_migrates_schema_1(self) -> None:
        import sqlite3
        con = sqlite3.connect(self.eng / "hunt.db")
        con.execute("DROP TABLE oob_tokens")
        con.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
        con.commit()
        con.close()
        run(self.eng, "init")
        rows = run_json(self.eng, "query", "SELECT value FROM meta WHERE key = 'schema_version'")
        self.assertEqual(rows, [{"value": "2"}])
        self.assertEqual(run_json(self.eng, "query", "SELECT COUNT(*) AS n FROM oob_tokens"), [{"n": 0}])

    def test_commands_refuse_uninitialised_db(self) -> None:
        other = Path(self.tmp.name) / "EX-NONE"
        other.mkdir()
        rc, _, err = run(other, "status", expect=2)
        self.assertIn("init", err)

    def test_id_formats_and_sequences(self) -> None:
        self.assertEqual(run_json(self.eng, "allocate", "F"), ["F-EX-TEST-001"])
        self.assertEqual(run_json(self.eng, "allocate", "F", "--count", "2"), ["F-EX-TEST-002", "F-EX-TEST-003"])
        self.assertEqual(run_json(self.eng, "allocate", "T"), ["T-001"])
        self.assertEqual(run_json(self.eng, "allocate", "P"), ["P-001"])
        self.assertEqual(run_json(self.eng, "allocate", "H"), ["H-001"])

    def test_concurrent_allocation_never_collides(self) -> None:
        workers, per = 8, 12

        def alloc(_: int) -> list[str]:
            return run_json(self.eng, "allocate", "F", "--count", str(per))

        with ThreadPoolExecutor(max_workers=workers) as pool:
            batches = list(pool.map(alloc, range(workers)))
        ids = [i for b in batches for i in b]
        self.assertEqual(len(ids), workers * per)
        self.assertEqual(len(set(ids)), workers * per, "duplicate ids allocated under concurrency")
        numbers = sorted(int(i.rsplit("-", 1)[1]) for i in ids)
        self.assertEqual(numbers, list(range(1, workers * per + 1)))


class TestAssetsEndpointsHypotheses(DbBase):
    def test_asset_add_set_list(self) -> None:
        a = run_json(self.eng, "asset", "add", "API.shop.test", "--scope-status", "in", "--eligibility", "bounty", "--source", "subfinder")
        self.assertEqual(a["host"], "api.shop.test")
        run(self.eng, "asset", "set", "api.shop.test", "--roi-score", "120", "--tech", "nginx,react", "--roi-breakdown", '{"tls": 25}')
        rows = run_json(self.eng, "asset", "list", "--scope-status", "in")
        self.assertEqual(rows[0]["roi_score"], 120.0)
        self.assertEqual(json.loads(rows[0]["tech"]), ["nginx", "react"])
        # a later upsert without scope_status keeps the classification
        run(self.eng, "asset", "add", "api.shop.test", "--source", "httpx")
        rows = run_json(self.eng, "asset", "list")
        self.assertEqual(rows[0]["scope_status"], "in")
        self.assertEqual(rows[0]["source"], "httpx")

    def test_asset_bulk_and_validation(self) -> None:
        jsonl = "\n".join(json.dumps(r) for r in [
            {"host": "www.shop.test", "scope_status": "in", "eligibility": "submit_only"},
            {"host": "help.shop.test", "scope_status": "out"},
            {"host": "cdn.example.com", "scope_status": "third_party"},
        ])
        res = run_json(self.eng, "asset", "bulk", stdin=jsonl)
        self.assertEqual(res["upserted"], 3)
        rc, _, err = run(self.eng, "asset", "bulk", stdin='{"host": "x.test", "scope_status": "maybe"}', expect=2)
        self.assertIn("scope_status", err)

    def test_endpoints_and_hypotheses(self) -> None:
        run(self.eng, "asset", "add", "api.shop.test", "--scope-status", "in", "--eligibility", "bounty")
        e = run_json(self.eng, "endpoint", "add", "api.shop.test", "get", "/v1/orders/{id}", "--params", "id", "--auth", "yes",
                     "--object-id-params", "id", "--source", "bundle")
        self.assertEqual(e["method"], "GET")
        run_json(self.eng, "endpoint", "bulk", stdin=json.dumps({"host": "api.shop.test", "method": "PATCH", "path": "/v1/orders/{id}", "auth_required": "yes"}))
        eps = run_json(self.eng, "endpoint", "list", "api.shop.test")
        self.assertEqual(len(eps), 2)
        h = run_json(self.eng, "hypothesis", "add", "--class", "authz", "--host", "api.shop.test", "--endpoint", str(e["id"]),
                     "--rationale", "order id is sequential and owned", "--payout", "1500", "--likelihood", "0.3", "--cost", "2")
        self.assertEqual(h["id"], "H-001")
        self.assertEqual(h["score"], 225.0)
        run(self.eng, "hypothesis", "set", "H-001", "--status", "dropped")
        self.assertEqual(run_json(self.eng, "hypothesis", "list")[0]["status"], "dropped")


class TestTasksAndExport(DbBase):
    def test_task_lifecycle_and_state_export_validates(self) -> None:
        run(self.eng, "meta", "operator_request", "Test the shop API with two accounts")
        run(self.eng, "meta", "phase", "testing")
        t = run_json(self.eng, "task", "add", "--title", "Map the orders API", "--owner", "app-mapper", "--tier-max", "1", "--inputs", "scope.yaml")
        self.assertEqual(t["id"], "T-001")
        rc, _, err = run(self.eng, "task", "set", "T-001", "--status", "blocked", expect=2)
        self.assertIn("blocker", err)
        run(self.eng, "task", "set", "T-001", "--status", "blocked", "--blocker", "no test account yet")
        rc, _, err = run(self.eng, "task", "set", "T-001", "--status", "done", expect=2)
        self.assertIn("outputs", err)
        run(self.eng, "task", "set", "T-001", "--status", "done", "--outputs", "evidence/map.json")
        rc, _, err = run(self.eng, "task", "add", "--title", "x", "--owner", "red-team", expect=2)
        self.assertIn("owner", err)
        res = run_json(self.eng, "export", "all", "--strict")
        self.assertEqual(res["schema_violations"], [])
        state = json.loads((self.eng / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["lead"], "hunt-lead")
        self.assertEqual(state["phase"], "testing")
        self.assertEqual(state["tasks"][0]["status"], "done")
        self.assertIn("completed_at", state["tasks"][0])
        self.assertEqual(state["next_task_number"], 2)
        try:
            import jsonschema  # type: ignore
        except ImportError:
            self.skipTest("jsonschema not installed")
        schema = json.loads((REPO / "conventions" / "state.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator(schema).validate(state)
        self.assertTrue((self.eng / "timeline.md").exists())
        self.assertTrue((self.eng / "findings" / "index.json").exists())

    def test_meta_rejects_unknown_phase(self) -> None:
        rc, _, err = run(self.eng, "meta", "phase", "sleeping", expect=2)
        self.assertIn("phase", err)


class TestPlans(DbBase):
    def write_plan(self, pid: str = "P-001", budget: int = 10) -> Path:
        plans = self.eng / "plans"
        plans.mkdir(exist_ok=True)
        p = plans / f"{pid}.json"
        p.write_text(json.dumps({
            "id": pid, "title": "Orders authz", "hypotheses": ["H-001"],
            "envelope": {"hosts": ["api.shop.test"], "methods": ["GET"], "accounts": ["account-a", "account-b"],
                         "max_rate_per_second": 2, "max_requests": budget, "tools": ["authz_replay"]},
        }), encoding="utf-8")
        return p

    def setUp(self) -> None:
        super().setUp()
        run(self.eng, "asset", "add", "api.shop.test", "--scope-status", "in", "--eligibility", "bounty")
        run(self.eng, "hypothesis", "add", "--class", "authz", "--host", "api.shop.test", "--rationale", "sequential ids")

    def test_register_approve_check_budget(self) -> None:
        p = self.write_plan(budget=2)
        r = run_json(self.eng, "plan", "register", str(p))
        self.assertEqual(r["id"], "P-001")
        self.assertEqual(r["status"], "pending")
        self.assertEqual(run_json(self.eng, "hypothesis", "list")[0]["status"], "planned")
        rc, _, _ = run(self.eng, "plan", "check", "P-001", expect=1)
        chk = run_json(self.eng, "plan", "check", "P-001", expect=1)
        self.assertIn("not approved", chk["reason"])
        run(self.eng, "plan", "approve", "P-001", "--by", "operator-x")
        chk = run_json(self.eng, "plan", "check", "P-001")
        self.assertTrue(chk["ok"])
        self.assertEqual(chk["requests_remaining"], 2)
        log = (self.eng / "approvals.log").read_text(encoding="utf-8").strip().splitlines()
        rec = json.loads(log[-1])
        self.assertEqual(rec["event"], "plan_approved")
        self.assertEqual(rec["by"], "operator-x")
        self.assertEqual(rec["envelope"]["hosts"], ["api.shop.test"])
        run(self.eng, "test", "add", "--plan", "P-001", "--hypothesis", "H-001", "--verdict", "candidate")
        run(self.eng, "plan", "sent", "P-001")
        chk = run_json(self.eng, "plan", "check", "P-001", expect=1)
        self.assertIn("budget", chk["reason"])

    def test_edit_after_approval_unapproves(self) -> None:
        p = self.write_plan()
        run(self.eng, "plan", "register", str(p))
        run(self.eng, "plan", "approve", "P-001", "--by", "operator-x")
        data = json.loads(p.read_text(encoding="utf-8"))
        data["envelope"]["hosts"].append("admin.shop.test")
        p.write_text(json.dumps(data), encoding="utf-8")
        chk = run_json(self.eng, "plan", "check", "P-001", expect=1)
        self.assertIn("sha256", chk["reason"])
        # re-register resets to pending and records the revocation
        r = run_json(self.eng, "plan", "register", str(p))
        self.assertEqual(r["status"], "pending")
        approvals = run_json(self.eng, "query", "SELECT decision FROM approvals ORDER BY id")
        self.assertEqual([a["decision"] for a in approvals], ["approved", "revoked"])

    def test_approve_requires_registered_hash_and_operator(self) -> None:
        p = self.write_plan()
        run(self.eng, "plan", "register", str(p))
        p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        rc, _, err = run(self.eng, "plan", "approve", "P-001", "--by", "operator-x", expect=2)
        self.assertIn("changed since", err)
        rc, _, err = run(self.eng, "plan", "approve", "P-001", expect=2)
        self.assertIn("--by", err)

    def test_deny_and_gates_export(self) -> None:
        p = self.write_plan()
        t = run_json(self.eng, "task", "add", "--title", "authz replay", "--owner", "authz-tester", "--tier-max", "2")
        run(self.eng, "plan", "register", str(p), "--task", t["id"])
        run(self.eng, "plan", "deny", "P-001", "--by", "operator-x", "--note", "too broad")
        self.assertEqual(run_json(self.eng, "plan", "show", "P-001")["status"], "denied")
        run(self.eng, "export", "state", "--strict")
        state = json.loads((self.eng / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["gates"][0]["status"], "denied")
        self.assertEqual(state["gates"][0]["task_id"], "T-001")


class TestFindingsNextAndImport(DbBase):
    def write_finding(self, fid: str, **extra) -> Path:
        fdir = self.eng / "findings"
        fdir.mkdir(exist_ok=True)
        f = fdir / f"{fid}.json"
        f.write_text(json.dumps({"id": fid, "title": "IDOR on orders", "severity": "high", "status": "open",
                                 "verification_status": "unverified", "category": "vulnerability", "tags": ["authz"],
                                 "affected_assets": [{"type": "url", "value": "https://api.shop.test/v1/orders/1001"}], **extra}),
                     encoding="utf-8")
        return f

    def test_finding_register_set_calibration(self) -> None:
        run(self.eng, "asset", "add", "api.shop.test", "--scope-status", "in", "--eligibility", "bounty")
        f = self.write_finding("F-EX-TEST-007")
        run(self.eng, "finding", "register", str(f))
        self.assertEqual(run_json(self.eng, "allocate", "F"), ["F-EX-TEST-008"])
        rows = run_json(self.eng, "finding", "list")
        self.assertEqual(rows[0]["class"], "authz")
        self.assertIsNotNone(rows[0]["asset_id"])
        run(self.eng, "finding", "set", "F-EX-TEST-007", "--verification-status", "confirmed", "--verifier-confidence", "high")
        run(self.eng, "finding", "set", "F-EX-TEST-007", "--status", "submitted", "--report-id", "1234567", "--outcome", "triaged")
        cal = run_json(self.eng, "calibration")
        self.assertEqual(cal["rows"][0]["class"], "authz")
        self.assertEqual(cal["rows"][0]["accepted"], 1)
        self.assertEqual(cal["rows"][0]["hit_rate"], 1.0)

    def test_next_walks_the_pipeline(self) -> None:
        roles = [n["role"] for n in run_json(self.eng, "next")]
        self.assertIn("program-analyst", roles)
        self.assertIn("surface-mapper", roles)
        (self.eng / "program.json").write_text("{}", encoding="utf-8")  # the root is the wrong place
        self.assertIn("program-analyst", [n["role"] for n in run_json(self.eng, "next")])
        (self.eng / "intel").mkdir(exist_ok=True)
        (self.eng / "intel" / "program.json").write_text("{}", encoding="utf-8")
        run(self.eng, "asset", "add", "api.shop.test", "--scope-status", "in", "--eligibility", "bounty")
        self.assertEqual(run_json(self.eng, "next")[0]["action"].split()[0], "score")
        run(self.eng, "asset", "set", "api.shop.test", "--roi-score", "150")
        self.assertEqual(run_json(self.eng, "next")[0]["role"], "app-mapper")
        run(self.eng, "endpoint", "add", "api.shop.test", "GET", "/v1/orders/{id}")
        self.assertEqual(run_json(self.eng, "next")[0]["role"], "hunt-planner")
        run(self.eng, "hypothesis", "add", "--class", "ssrf", "--host", "api.shop.test", "--rationale", "url param")
        self.assertIn("plans", run_json(self.eng, "next")[0]["action"])
        plans = self.eng / "plans"
        plans.mkdir()
        p = plans / "P-001.json"
        p.write_text(json.dumps({"id": "P-001", "title": "ssrf", "hypotheses": ["H-001"], "envelope": {"hosts": ["api.shop.test"], "max_requests": 5}}), encoding="utf-8")
        run(self.eng, "plan", "register", str(p))
        step = run_json(self.eng, "next")[0]
        self.assertEqual(step["role"], "operator")
        self.assertEqual(step["blocker"], "operator decision")
        run(self.eng, "plan", "approve", "P-001", "--by", "operator-x")
        self.assertEqual(run_json(self.eng, "next")[0]["role"], "injection-tester")
        f = self.write_finding("F-EX-TEST-001")
        run(self.eng, "finding", "register", str(f), "--hypothesis", "H-001")
        roles = [n["role"] for n in run_json(self.eng, "next")]
        self.assertIn("triage-verifier", roles)
        run(self.eng, "finding", "set", "F-EX-TEST-001", "--verification-status", "confirmed")
        self.assertIn("report-drafter", [n["role"] for n in run_json(self.eng, "next")])
        status = run_json(self.eng, "status")
        self.assertEqual(status["counts"]["findings"]["confirmed"], 1)
        _, text, _ = run(self.eng, "status")
        self.assertIn("NEXT", text)

    def test_import_legacy_engagement(self) -> None:
        legacy = Path(self.tmp.name) / "LEGACY"
        (legacy / "findings").mkdir(parents=True)
        state = {
            "engagement_id": "LEGACY", "lead": "secops-lead", "phase": "testing", "operator_request": "old request",
            "next_finding_number": 3, "next_task_number": 3, "updated_at": "2026-01-01T00:00:00+00:00",
            "tasks": [
                {"id": "T-001", "title": "recon", "owner": "threat-intel", "status": "done", "created_at": "2026-01-01T00:00:00+00:00",
                 "outputs": ["intel/attack-surface.md"], "completed_at": "2026-01-01T01:00:00+00:00"},
                {"id": "T-002", "title": "authz", "owner": "bounty-hunter", "status": "blocked", "created_at": "2026-01-01T00:00:00+00:00",
                 "blocker": "no account B"},
            ],
            "gates": [{"task_id": "T-002", "tier": 2, "summary": "replay", "status": "approved", "notes": "disallowed key"}],
        }
        (legacy / "state.json").write_text(json.dumps(state), encoding="utf-8")
        (legacy / "findings" / "F-LEGACY-002.json").write_text(json.dumps({"id": "F-LEGACY-002", "title": "x", "severity": "medium",
                                                                           "status": "open", "verification_status": "unverified"}), encoding="utf-8")
        (legacy / "timeline.md").write_text("# Timeline\n\n- 2026-01-01T00:00:00+00:00 | threat-intel | recon done\n", encoding="utf-8")
        rep = run_json(self.eng, "import", "--source", str(legacy))
        self.assertEqual(rep["tasks"], 2)
        self.assertEqual(rep["gates"], 1)
        self.assertEqual(rep["findings"], 1)
        self.assertEqual(rep["events"], 1)
        self.assertTrue(any("threat-intel" in w for w in rep["warnings"]))
        self.assertEqual(run_json(self.eng, "allocate", "T"), ["T-003"])
        self.assertEqual(run_json(self.eng, "allocate", "F"), ["F-EX-TEST-003"])
        res = run_json(self.eng, "export", "state")
        # the legacy owner and the legacy gate's extra key are reported, not silently accepted
        self.assertTrue(any("threat-intel" in v or "notes" in v for v in res["schema_violations"]))
        rc, _, _ = run(self.eng, "export", "state", "--strict", expect=1)


class TestQuery(DbBase):
    def test_query_is_select_only(self) -> None:
        rc, _, err = run(self.eng, "query", "DELETE FROM meta", expect=2)
        self.assertIn("SELECT", err)
        rc, _, err = run(self.eng, "query", "SELECT 1; DROP TABLE meta", expect=2)
        rows = run_json(self.eng, "query", "SELECT key FROM meta ORDER BY key")
        self.assertIn({"key": "engagement_id"}, rows)


if __name__ == "__main__":
    unittest.main()
