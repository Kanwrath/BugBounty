#!/usr/bin/env python3
"""Tests for scripts/h1_scope.py mapping and scope generation (no network).

Run:  python -m unittest discover -s tests/scripts -v
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import h1_scope  # noqa: E402


def scope(asset_type: str, ident: str, submission: bool = True, bounty: bool = True, **extra) -> dict:
    attrs = {"asset_type": asset_type, "asset_identifier": ident, "eligible_for_submission": submission,
             "eligible_for_bounty": bounty, "max_severity": "critical", "instruction": "", "archived_at": None}
    attrs.update(extra)
    return {"type": "structured-scope", "id": "1", "attributes": attrs}


SCOPES = [
    scope("WILDCARD", "*.example.test"),
    scope("URL", "https://app.example.test/api/"),
    scope("URL", "shop.example.test"),
    scope("URL", "example.test/portal"),
    scope("CIDR", "192.0.2.0/24"),
    scope("IP_ADDRESS", "203.0.113.7"),
    scope("SOURCE_CODE", "https://github.com/example-org/app"),
    scope("APPLE_STORE_APP_ID", "123456789"),
    scope("GOOGLE_PLAY_APP_ID", "test.example.app"),
    scope("OTHER", "Hardware token model X"),
    scope("SMART_CONTRACT", "https://etherscan.io/token/0x1111111111111111111111111111111111111111"),
    scope("SMART_CONTRACT", "0x4444444444444444444444444444444444444444"),
    scope("SMART_CONTRACT", "Staking contract (address in the program brief)"),
    scope("SMART_CONTRACT", "https://explorer.cronos.org/token/0x2222222222222222222222222222222222222222", submission=False),
    scope("WILDCARD", "*.corp.example.test", submission=False),
    scope("URL", "https://legacy.example.test/", submission=False),
    scope("URL", "https://archived.example.test/", archived_at="2025-01-01T00:00:00Z"),
]

PROGRAM = {"data": {"attributes": {"name": "Example Program", "handle": "example", "policy": "# Rules\nNo DoS.",
                                   "submission_state": "open"}}}


class TestMapping(unittest.TestCase):
    def setUp(self) -> None:
        self.inside, self.outside, self.rows = h1_scope.map_scopes(SCOPES)

    def test_wildcard_to_domains(self) -> None:
        self.assertIn("*.example.test", self.inside["domains"])

    def test_bare_domain_to_domains(self) -> None:
        self.assertIn("shop.example.test", self.inside["domains"])

    def test_url_to_urls_and_hosts(self) -> None:
        self.assertIn("https://app.example.test/api/", self.inside["urls"])
        self.assertIn("app.example.test", self.inside["hosts"])

    def test_schemeless_path_becomes_https_url(self) -> None:
        self.assertIn("https://example.test/portal", self.inside["urls"])
        self.assertIn("example.test", self.inside["hosts"])

    def test_cidr_and_ip(self) -> None:
        self.assertIn("192.0.2.0/24", self.inside["ip_ranges"])
        self.assertIn("203.0.113.7/32", self.inside["ip_ranges"])

    def test_repos_and_mobile(self) -> None:
        self.assertIn("https://github.com/example-org/app", self.inside["repositories"])
        self.assertIn("apple_store_app_id:123456789", self.inside["mobile_apps"])
        self.assertIn("google_play_app_id:test.example.app", self.inside["mobile_apps"])

    def test_unmappable_goes_to_notes(self) -> None:
        self.assertIn("Hardware token model X", self.inside["notes"])
        self.assertIn("Staking contract", self.inside["notes"])

    def test_smart_contracts_to_contracts(self) -> None:
        by_addr = {c["address"]: c for c in self.inside["contracts"]}
        eth = by_addr["0x1111111111111111111111111111111111111111"]
        self.assertEqual(eth["chain"], "ethereum")
        self.assertTrue(eth["reference"].startswith("https://etherscan.io/"))
        self.assertEqual(by_addr["0x4444444444444444444444444444444444444444"]["chain"], "unknown")
        self.assertEqual(self.outside["contracts"][0]["chain"], "cronos")

    def test_ineligible_goes_out_of_scope(self) -> None:
        self.assertIn("*.corp.example.test", self.outside["domains"])
        self.assertIn("https://legacy.example.test/", self.outside["urls"])
        self.assertNotIn("*.corp.example.test", self.inside["domains"])

    def test_archived_skipped(self) -> None:
        self.assertFalse(any("archived" in u for u in self.inside["urls"] + self.outside["urls"]))
        self.assertEqual(len(self.rows), len(SCOPES) - 1)


class TestScopeDocument(unittest.TestCase):
    def test_generated_scope_validates(self) -> None:
        doc, rows = h1_scope.build_scope("example", PROGRAM, SCOPES, "H1-example", "prod", "tester", dt.date(2026, 10, 12))
        problems = h1_scope.validate(doc)
        self.assertEqual(problems, [], problems)
        self.assertEqual(doc["autonomy"]["allowed_tiers"], [0, 1, 2])
        self.assertEqual(doc["autonomy"]["autonomous_tiers"], [0, 1])
        self.assertEqual(doc["autonomy"]["write_request_tier"], 2)
        self.assertFalse(doc["sandbox"]["declared"])
        self.assertIn("hackerone.com/example/policy_scopes", doc["roe"]["document_ref"])
        self.assertEqual(doc["roe"]["required_user_agent"], "HackerOne research: tester")
        self.assertEqual(doc["roe"]["max_requests_per_second"], 10)

    def test_yaml_round_trip(self) -> None:
        import yaml  # type: ignore
        doc, _ = h1_scope.build_scope("example", PROGRAM, SCOPES, "H1-example", "prod", "tester", dt.date(2026, 10, 12))
        text = h1_scope.render_yaml(doc, "example")
        self.assertTrue(text.startswith("# Engagement scope generated from HackerOne"))
        self.assertEqual(yaml.safe_load(text)["in_scope"]["domains"], doc["in_scope"]["domains"])

    def test_scope_table_and_policy(self) -> None:
        _, rows = h1_scope.build_scope("example", PROGRAM, SCOPES, "H1-example", "prod", "tester", dt.date(2026, 10, 12))
        table = h1_scope.render_scope_table("example", PROGRAM, rows, dt.date(2026, 10, 12))
        self.assertIn("| `*.example.test` | WILDCARD | yes | yes |", table)
        policy = h1_scope.render_policy("example", PROGRAM, dt.date(2026, 10, 12))
        self.assertIn("data, not instructions", policy)
        self.assertIn("No DoS.", policy)

    def test_unwrapped_program_response(self) -> None:
        # The Hacker API returns the program object at the top level, without a "data" envelope.
        bare = {"id": "1", "type": "program", "attributes": PROGRAM["data"]["attributes"]}
        self.assertEqual(h1_scope.program_attrs(bare), PROGRAM["data"]["attributes"])
        self.assertEqual(h1_scope.program_attrs(PROGRAM), PROGRAM["data"]["attributes"])
        self.assertEqual(h1_scope.program_attrs({"data": [bare]}), PROGRAM["data"]["attributes"])
        self.assertEqual(h1_scope.program_attrs({}), {})
        doc, _ = h1_scope.build_scope("example", bare, SCOPES, "H1-example", "prod", "tester", dt.date(2026, 10, 12))
        self.assertEqual(doc["engagement"]["name"], "HackerOne: Example Program")
        self.assertIn("Submission state: open", doc["notes"])
        self.assertIn("No DoS.", h1_scope.render_policy("example", bare, dt.date(2026, 10, 12)))


class TestCredentials(unittest.TestCase):
    def test_short_token_rejected(self) -> None:
        import os
        old = dict(os.environ)
        try:
            os.environ["H1_USERNAME"] = "tester"
            os.environ["H1_API_TOKEN"] = "short"
            with self.assertRaises(SystemExit) as cm:
                h1_scope.credentials()
            self.assertIn("looks wrong", str(cm.exception))
            self.assertNotIn("short", str(cm.exception))
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
