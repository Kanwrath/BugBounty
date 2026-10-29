"""Tests for scripts/hunt/plan.py. Fake data only (.test domains, placeholder program)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PLAN = REPO / "scripts" / "hunt" / "plan.py"
DB = REPO / "scripts" / "hunt" / "db.py"

SCOPE = """\
engagement:
  id: EX-PLAN
  name: Plan test
  environment: prod
  type: bug-bounty
roe:
  document_ref: program policy (placeholder)
  required_user_agent: "HackerOne research: tester"
  max_requests_per_second: 10
  oob_domains: ["oob.example.test"]
  prohibited:
    - Automated scanners where the program policy forbids them
in_scope:
  domains: ["*.shop.test"]
out_of_scope:
  hosts: ["help.shop.test"]
autonomy:
  allowed_tiers: [0, 1, 2]
  autonomous_tiers: [0, 1]
  write_request_tier: 2
sandbox:
  declared: false
credentials:
  - name: account-a
    purpose: test account A
    location: env:SHOP_A
  - name: account-b
    purpose: test account B
    location: env:SHOP_B
"""

SET = """\
### own-order
# @owner A
GET https://api.shop.test/v1/orders/1001
Accept: application/json

### own-order-items
# @owner A
GET /v1/orders/1001/items HTTP/2
Host: api.shop.test
"""


def run(script: Path, eng: Path, *args: str, expect: int | None = 0) -> tuple[int, str, str]:
    proc = subprocess.run([sys.executable, str(script), "--engagement-dir", str(eng), *args], capture_output=True,
                          text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"}, cwd=str(REPO))
    if expect is not None and proc.returncode != expect:
        raise AssertionError(f"{script.name} {' '.join(args)} exited {proc.returncode} (expected {expect})\n{proc.stdout}\n{proc.stderr}")
    return proc.returncode, proc.stdout, proc.stderr


class PlanBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hunt-plan-")
        self.eng = Path(self.tmp.name) / "EX-PLAN"
        (self.eng / "evidence" / "sets").mkdir(parents=True)
        (self.eng / "scope.yaml").write_text(SCOPE, encoding="utf-8")
        (self.eng / "evidence" / "sets" / "orders.http").write_text(SET, encoding="utf-8")
        run(DB, self.eng, "init", "--engagement-id", "EX-PLAN")
        run(DB, self.eng, "asset", "add", "api.shop.test", "--scope-status", "in", "--eligibility", "bounty")
        run(DB, self.eng, "hypothesis", "add", "--class", "authz", "--host", "api.shop.test", "--rationale", "sequential order ids")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def new(self, **over: str) -> Path:
        args = {"--title": "Orders authorization", "--hypotheses": "H-001", "--hosts": "api.shop.test",
                "--methods": "GET,HEAD", "--accounts": "account-a,account-b", "--rate": "2",
                "--classes": "authz_replay", "--tools": "authz_replay,burp_send", "--sets": "evidence/sets/orders.http",
                "--loop": "authz_replay:6:3:600"}
        args.update(over)
        flat = [x for kv in args.items() for x in kv]
        _, out, _ = run(PLAN, self.eng, "--json", "new", *flat, "--anonymous")
        return Path(json.loads(out)["path"])

    def plan_json(self, path: Path) -> dict:
        import yaml  # type: ignore
        return yaml.safe_load(path.read_text(encoding="utf-8"))

    def write(self, path: Path, data: dict) -> None:
        import yaml  # type: ignore
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    def problems(self, path: Path) -> list[str]:
        _, out, _ = run(PLAN, self.eng, "--json", "validate", str(path), expect=None)
        return json.loads(out)["problems"]


class TestLifecycle(PlanBase):
    def test_new_dry_run_validate_register_approve_check(self) -> None:
        path = self.new()
        self.assertEqual(path.name, "P-001.yaml")
        probs = self.problems(path)
        self.assertTrue(any("run `plan.py dry-run`" in p for p in probs))
        _, out, _ = run(PLAN, self.eng, "dry-run", str(path))
        self.assertIn("filled 1", out)
        data = self.plan_json(path)
        self.assertEqual(data["dry_run"][0]["requests"], 2)
        self.assertEqual(data["dry_run"][0]["sessions"], 3)
        self.assertEqual(data["dry_run"][0]["hosts"], ["api.shop.test"])
        self.assertEqual(self.problems(path), [])
        _, out, _ = run(PLAN, self.eng, "card", str(path))
        self.assertIn("WILL SEND", out)
        self.assertIn("total 6 request(s)", out)
        self.assertIn("LOOPS", out)
        self.assertIn("authz_replay  6 request(s)/run x 3 run(s), at least 600 s (10 min) apart = up to 18 request(s)", out)
        self.assertIn("burp_send     1 request(s)/run x 1 run(s), no minimum gap = up to 1 request(s)", out)
        self.assertIn("approve with", out)
        run(DB, self.eng, "plan", "register", str(path))
        rc, out, _ = run(PLAN, self.eng, "check", "P-001", expect=1)
        self.assertIn("not approved", out)
        run(DB, self.eng, "plan", "approve", "P-001", "--by", "operator-x")
        run(PLAN, self.eng, "check", "P-001")
        # editing the approved file breaks the check through the hash
        data["envelope"]["hosts"].append("www.shop.test")
        self.write(path, data)
        rc, out, _ = run(PLAN, self.eng, "check", "P-001", expect=1)
        self.assertIn("sha256", out)

    def test_diff(self) -> None:
        a = self.new()
        b = self.new(**{"--rate": "5"})
        _, out, _ = run(PLAN, self.eng, "diff", str(a), str(b))
        self.assertIn("max_rate_per_second: 2.0 -> 5.0", out)


class TestRefusals(PlanBase):
    def filled(self, **over: str) -> tuple[Path, dict]:
        path = self.new(**over)
        run(PLAN, self.eng, "dry-run", str(path))
        return path, self.plan_json(path)

    def test_out_of_scope_and_undeclared_hosts(self) -> None:
        path, data = self.filled()
        data["envelope"]["hosts"] = ["help.shop.test"]
        self.write(path, data)
        self.assertTrue(any("help.shop.test is out" in p for p in self.problems(path)))
        data["envelope"]["hosts"] = ["api.other.test"]
        self.write(path, data)
        self.assertTrue(any("api.other.test is unknown" in p for p in self.problems(path)))

    def test_wildcard_host_rejected_by_schema(self) -> None:
        path, data = self.filled()
        data["envelope"]["hosts"] = ["*.shop.test"]
        self.write(path, data)
        self.assertTrue(any(p.startswith("schema: envelope/hosts") for p in self.problems(path)))

    def test_unknown_account(self) -> None:
        path, data = self.filled()
        data["envelope"]["accounts"] = ["account-c"]
        self.write(path, data)
        self.assertTrue(any("account-c" in p for p in self.problems(path)))

    def test_rate_over_cap(self) -> None:
        path, data = self.filled()
        data["envelope"]["max_rate_per_second"] = 25
        self.write(path, data)
        self.assertTrue(any("over roe.max_requests_per_second" in p for p in self.problems(path)))

    def test_delete_rejected_by_schema(self) -> None:
        path, data = self.filled()
        data["envelope"]["methods"] = ["GET", "DELETE"]
        self.write(path, data)
        self.assertTrue(any("DELETE" in p and p.startswith("schema") for p in self.problems(path)))

    def test_writes_need_write_tier(self) -> None:
        path, data = self.filled()
        data["envelope"]["methods"] = ["GET", "PATCH"]
        self.write(path, data)
        self.assertEqual([p for p in self.problems(path) if "write" in p], [])
        scope = (self.eng / "scope.yaml").read_text(encoding="utf-8").replace("write_request_tier: 2", "write_request_tier: 3")
        (self.eng / "scope.yaml").write_text(scope, encoding="utf-8")
        self.assertTrue(any("write_request_tier" in p for p in self.problems(path)))

    def test_oob_requires_domains_and_class_requires_oob(self) -> None:
        path, data = self.filled()
        data["envelope"]["payload_classes"] = ["ssrf_oob"]
        self.write(path, data)
        self.assertTrue(any("needs envelope.oob" in p for p in self.problems(path)))
        data["envelope"]["oob"] = True
        self.write(path, data)
        self.assertEqual([p for p in self.problems(path) if "oob" in p], [])
        scope = (self.eng / "scope.yaml").read_text(encoding="utf-8").replace('oob_domains: ["oob.example.test"]', "oob_domains: []")
        (self.eng / "scope.yaml").write_text(scope, encoding="utf-8")
        self.assertTrue(any("roe.oob_domains is empty" in p for p in self.problems(path)))

    def test_prohibited_scanner_and_unknown_tool(self) -> None:
        path, data = self.filled()
        data["envelope"]["tools"] = ["authz_replay", "nuclei", "mystery-tool"]
        self.write(path, data)
        probs = self.problems(path)
        self.assertTrue(any("nuclei" in p and "roe.prohibited" in p for p in probs))
        self.assertTrue(any("mystery-tool" in p and "not classified" in p for p in probs))

    def test_request_set_outside_envelope(self) -> None:
        path, data = self.filled()
        (self.eng / "evidence" / "sets" / "orders.http").write_text(SET.replace("api.shop.test", "www.shop.test"), encoding="utf-8")
        probs = self.problems(path)
        self.assertTrue(any("outside the envelope hosts" in p for p in probs))
        self.assertTrue(any("sha256 mismatch" in p for p in probs))

    def test_time_box_required_and_hypothesis_state(self) -> None:
        path, data = self.filled()
        box = data["envelope"].pop("time_box_minutes")
        self.write(path, data)
        self.assertTrue(any("time_box_minutes" in p for p in self.problems(path)))
        data["envelope"]["time_box_minutes"] = box
        data["hypotheses"] = ["H-009"]
        self.write(path, data)
        self.assertTrue(any("H-009 is not in hunt.db" in p for p in self.problems(path)))
        run(DB, self.eng, "hypothesis", "set", "H-001", "--status", "refuted")
        data["hypotheses"] = ["H-001"]
        self.write(path, data)
        self.assertTrue(any("already refuted" in p for p in self.problems(path)))

    def test_loops(self) -> None:
        """Gate edit 1.4e: loops are required, one per envelope tool and none for another tool; the declared runs
        must fit the time box at the declared gap; a request-set loop must hold the dry run's requests per run."""
        path, data = self.filled()
        self.assertEqual(self.problems(path), [])
        loops = data["envelope"].pop("loops")
        self.write(path, data)
        self.assertTrue(any(p.startswith("schema:") and "loops" in p for p in self.problems(path)))
        data["envelope"]["loops"] = loops
        data["envelope"]["tools"] = ["authz_replay", "burp_send", "curl"]
        data["envelope"]["loops"] = loops + [{"tool": "nuclei", "requests_per_run": 1, "runs": 1, "min_gap_seconds": 0}]
        self.write(path, data)
        probs = self.problems(path)
        self.assertTrue(any("tool curl has no loop" in p for p in probs), probs)
        self.assertTrue(any("loop nuclei is not in envelope tools" in p for p in probs), probs)
        data["envelope"]["tools"] = ["authz_replay", "burp_send"]
        data["envelope"]["loops"] = [{**loops[0], "runs": 20}, loops[1]]
        self.write(path, data)
        self.assertTrue(any("20 runs at least 600 s apart do not fit" in p for p in self.problems(path)))
        data["envelope"]["loops"] = [{**loops[0], "requests_per_run": 5}, loops[1]]
        self.write(path, data)
        self.assertTrue(any("6 request(s) per run is over loop authz_replay's requests_per_run 5" in p
                            for p in self.problems(path)))

    def test_wrong_engagement_and_filename(self) -> None:
        path, data = self.filled()
        data["engagement"] = "OTHER"
        self.write(path, data)
        self.assertTrue(any("the active scope is EX-PLAN" in p for p in self.problems(path)))
        renamed = path.with_name("P-077.yaml")
        path.rename(renamed)
        self.assertTrue(any("name the file after the id" in p for p in self.problems(renamed)))


if __name__ == "__main__":
    unittest.main()
