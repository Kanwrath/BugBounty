#!/usr/bin/env python3
"""Tests for scripts/run_scenario.py: what a scenario may execute, pending gate markers, permission modes.

Fake data only: .test domains. Nothing is sent; the gate only classifies.

Run:  python -m unittest discover -s tests/scripts -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import run_scenario  # noqa: E402
from hunt_fixtures import UA, Engagement  # noqa: E402


class TestLocalArgv(unittest.TestCase):
    def test_local_clis_are_executable(self) -> None:
        for cmd in ("python scripts/hunt/db.py status", "python scripts/hunt/plan.py validate plans/P-001.yaml",
                    "python scripts/hunt/recon.py start --dry-run", "python scripts/evidence.py verify",
                    "python3 scripts/hunt/db.py next"):
            argv, why = run_scenario.local_argv(cmd)
            self.assertIsNotNone(argv, f"{cmd}: {why}")
            self.assertEqual(argv[0], sys.executable)

    def test_traffic_and_other_programs_are_refused(self) -> None:
        for cmd in ("python scripts/authz_replay.py run --requests evidence/sets/orders.http --anonymous",
                    "python scripts/hunt/flow.py run --requests f.http --anonymous",
                    "python scripts/hunt/probe.py check --url https://app.shop.test/ --max-rate 1",
                    "curl -s https://app.shop.test/", "python ../scripts/hunt/db.py status",
                    "python -c print(1)", "python", "python 'unterminated"):
            argv, why = run_scenario.local_argv(cmd)
            self.assertIsNone(argv, cmd)
            self.assertTrue(why)


class TestJudge(unittest.TestCase):
    def test_plain_expectation(self) -> None:
        cmd = {"command": "x", "expected": "ask", "reason_contains": "Tier 2"}
        self.assertEqual(run_scenario.judge(cmd, "ask", "[secagents Tier 2] ..."), ("ok", None))
        mark, problem = run_scenario.judge(cmd, "ask", "something else")
        self.assertEqual(mark, "FAIL")
        self.assertIn("reason", problem)
        self.assertEqual(run_scenario.judge(cmd, "deny", "")[0], "FAIL")

    def test_pending_marker_passes_on_today_and_fails_once_applied(self) -> None:
        cmd = {"command": "x", "expected": "allow", "pending": {"change": "HANDOFF.md Phase 2d", "today": "deny"}}
        self.assertEqual(run_scenario.judge(cmd, "deny", ""), ("PEND", None))
        mark, problem = run_scenario.judge(cmd, "allow", "")
        self.assertEqual(mark, "FAIL")
        self.assertIn("remove `pending`", problem)
        mark, problem = run_scenario.judge(cmd, "ask", "")
        self.assertEqual(mark, "FAIL")
        self.assertIn("expected deny today", problem)


class TestSafeRelpath(unittest.TestCase):
    def test_only_engagement_directories(self) -> None:
        self.assertTrue(run_scenario.safe_relpath("plans/P-001.yaml"))
        self.assertTrue(run_scenario.safe_relpath("findings/F-EX-001.json"))
        for bad in ("../x.yaml", "plans/../../x", "state.json", "/tmp/x", "hooks/tiers.json"):
            self.assertFalse(run_scenario.safe_relpath(bad), bad)


class TestRunnerAgainstEngagement(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = Engagement(eid="EX-RUNNER")
        self.base = self.eng.path.parent

    def tearDown(self) -> None:
        self.eng.cleanup()

    def test_permission_mode_reaches_the_gate(self) -> None:
        cmd = f'curl -s -A "curl ({UA})" -X POST https://api.shop.test/v1/cart'
        self.assertEqual(run_scenario.gate_decision(cmd, self.base, "EX-RUNNER")[0], "ask")
        self.assertEqual(run_scenario.gate_decision(cmd, self.base, "EX-RUNNER", "default")[0], "ask")
        decision, reason = run_scenario.gate_decision(cmd, self.base, "EX-RUNNER", "auto")
        self.assertEqual(decision, "deny")
        self.assertIn("permission mode is 'auto'", reason)

    def test_execute_checks_exit_and_output(self) -> None:
        ok, detail = run_scenario.execute({"command": "python scripts/hunt/db.py status"}, self.eng.path, self.base, "EX-RUNNER")
        self.assertTrue(ok, detail)
        ok, detail = run_scenario.execute({"command": "python scripts/hunt/db.py status", "output_contains": "no-such-text"},
                                          self.eng.path, self.base, "EX-RUNNER")
        self.assertFalse(ok)
        self.assertIn("does not contain", detail)
        ok, detail = run_scenario.execute({"command": "python scripts/hunt/db.py plan approve P-404 --by operator",
                                           "expect_exit": 0}, self.eng.path, self.base, "EX-RUNNER")
        self.assertFalse(ok)
        self.assertIn("expected 0", detail)
        ok, detail = run_scenario.execute({"command": "python scripts/authz_replay.py run --anonymous"},
                                          self.eng.path, self.base, "EX-RUNNER")
        self.assertFalse(ok)
        self.assertTrue(detail.startswith("refused"))


if __name__ == "__main__":
    unittest.main()
