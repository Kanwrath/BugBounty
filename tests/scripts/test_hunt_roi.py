"""Tests for scripts/hunt/roi.py. Fake data only (.test domains, placeholder program)."""
from __future__ import annotations

import json
import unittest

from hunt_fixtures import Engagement

ASSETS = [
    {"host": "admin.shop.test", "scope_status": "in", "eligibility": "bounty", "status_code": 403,
     "title": "Admin login", "tech": ["nginx", "React", "signal:tls-self-signed", "signal:no-csp"]},
    {"host": "api.shop.test", "scope_status": "in", "eligibility": "bounty", "status_code": 200,
     "tech": ["Express"]},
    {"host": "www.shop.test", "scope_status": "in", "eligibility": "submit_only", "status_code": 200},
    {"host": "help.shop.test", "scope_status": "in", "eligibility": "bounty", "status_code": 200},
    {"host": "cdn.vendor.test", "scope_status": "third_party", "status_code": 200},
]
ENDPOINTS = [
    {"host": "api.shop.test", "method": "GET", "path": "/v1/orders/{id}", "auth_required": "yes",
     "object_id_params": ["id"]},
    {"host": "api.shop.test", "method": "GET", "path": "/v1/users/{id}", "auth_required": "yes",
     "object_id_params": ["id"]},
]


class RoiBase(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = Engagement()
        self.eng.db("asset", "bulk", stdin="\n".join(json.dumps(a) for a in ASSETS))
        self.eng.db("endpoint", "bulk", stdin="\n".join(json.dumps(e) for e in ENDPOINTS))

    def tearDown(self) -> None:
        self.eng.cleanup()

    def scores(self) -> dict[str, float | None]:
        return {r["host"]: r["roi_score"] for r in self.eng.query("SELECT host, roi_score FROM assets")}


class TestScore(RoiBase):
    def test_dry_run_writes_nothing(self) -> None:
        proc = self.eng.tool("roi", "--json", "score", "--dry-run")
        data = json.loads(proc.stdout)
        self.assertFalse(data["written"])
        self.assertTrue(all(v is None for v in self.scores().values()))

    def test_score_writes_and_orders(self) -> None:
        proc = self.eng.tool("roi", "--json", "score")
        results = json.loads(proc.stdout)["results"]
        scores = self.scores()
        # admin: tls 25 + no-csp 10 + tech 2x3 + auth 10 + keywords (admin, login) 30 = 81, x1 x0.8 = 64.8
        self.assertEqual(scores["admin.shop.test"], 64.8)
        # api: tech 3 + endpoints 2x2 + auth 10 + object ids 2x5 + keyword api 15 = 42, x0.8 = 33.6
        self.assertEqual(scores["api.shop.test"], 33.6)
        self.assertEqual(results[0]["host"], "admin.shop.test")
        events = self.eng.query("SELECT event FROM events WHERE event LIKE 'roi.py%'")
        self.assertEqual(len(events), 1)

    def test_out_of_scope_and_third_party_score_zero(self) -> None:
        self.eng.tool("roi", "score")
        scores = self.scores()
        self.assertEqual(scores["cdn.vendor.test"], 0.0)
        # hunt.db says in, but scope.yaml lists help.shop.test as out of scope.
        self.assertEqual(scores["help.shop.test"], 0.0)
        proc = self.eng.tool("roi", "score", "--dry-run")
        self.assertIn("scope disagreement", proc.stdout)
        self.assertIn("help.shop.test", proc.stdout)

    def test_eligibility_multiplier(self) -> None:
        self.eng.tool("roi", "score")
        # www: no points at all; submit_only would scale anything it had.
        self.assertEqual(self.scores()["www.shop.test"], 0.0)
        r = json.loads(self.eng.tool("roi", "--json", "explain", "www.shop.test").stdout)
        self.assertEqual(r["breakdown"]["eligibility"], ["submit_only", 0.3])

    def test_program_payout_and_dedupe(self) -> None:
        intel = self.eng.path / "intel"
        intel.mkdir()
        (intel / "program.json").write_text(json.dumps({
            "assets": {"api.shop.test": {"payout_max": 4000, "max_severity": "critical"}},
            "disclosed": [{"asset": "api.shop.test", "title": "IDOR on orders"}],
        }), encoding="utf-8")
        r = json.loads(self.eng.tool("roi", "--json", "explain", "api.shop.test").stdout)
        # (42 - 10) x 1.0 (bounty) x 1.0 (critical) x 1.5 (sqrt(4000/1000) capped at 1.5) = 48.0
        self.assertEqual(r["score"], 48.0)
        self.assertEqual(r["breakdown"]["disclosed_reports"], 1)

    def test_host_filter_and_unknown_host(self) -> None:
        self.eng.tool("roi", "score", "--host", "api.shop.test")
        scores = self.scores()
        self.assertIsNotNone(scores["api.shop.test"])
        self.assertIsNone(scores["admin.shop.test"])
        proc = self.eng.tool("roi", "score", "--host", "nope.shop.test", expect=2)
        self.assertIn("not in hunt.db assets", proc.stderr)


class TestRefusals(unittest.TestCase):
    def test_bad_weights_and_outside_program(self) -> None:
        eng = Engagement()
        try:
            bad = eng.path / "w.json"
            bad.write_text(json.dumps({"points": {"tls_issue": 25}}), encoding="utf-8")
            proc = eng.tool("roi", "score", "--weights", str(bad), expect=2)
            self.assertIn("points is missing", proc.stderr)
            proc = eng.tool("roi", "score", "--program", str(eng.path.parent / "program.json"), expect=2)
            self.assertIn("outside the engagement directory", proc.stderr)
        finally:
            eng.cleanup()

    def test_missing_db(self) -> None:
        eng = Engagement(init_db=False)
        try:
            proc = eng.tool("roi", "score", expect=2)
            self.assertIn("db.py init", proc.stderr)
        finally:
            eng.cleanup()

    def test_help(self) -> None:
        eng = Engagement(init_db=False)
        try:
            proc = eng.tool("roi", "--help")
            self.assertIn("Tier 0", proc.stdout)
        finally:
            eng.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
