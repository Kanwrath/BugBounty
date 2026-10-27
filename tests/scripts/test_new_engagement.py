#!/usr/bin/env python3
"""Tests for scripts/new_engagement.py (no network)."""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import new_engagement  # noqa: E402


class TestNewEngagement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="secagents-ne-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_name_with_colon_and_quotes_stays_valid_yaml(self) -> None:
        import yaml  # type: ignore
        rc = new_engagement.main(["T-001", "--name", 'HackerOne: "crypto" #1', "--engagements-dir", str(self.tmp), "--no-activate"])
        self.assertEqual(rc, 0)
        data = yaml.safe_load((self.tmp / "T-001" / "scope.yaml").read_text(encoding="utf-8"))
        self.assertEqual(data["engagement"]["name"], 'HackerOne: "crypto" #1')
        self.assertEqual(new_engagement.validate_scope(self.tmp / "T-001" / "scope.yaml"), [])

    def test_lab_sets_autonomous_tiers(self) -> None:
        import yaml  # type: ignore
        new_engagement.main(["T-002", "--environment", "lab", "--engagements-dir", str(self.tmp)])
        data = yaml.safe_load((self.tmp / "T-002" / "scope.yaml").read_text(encoding="utf-8"))
        self.assertEqual(data["autonomy"]["autonomous_tiers"], [0, 1, 2, 3])
        self.assertEqual((self.tmp / ".current").read_text(encoding="utf-8").strip(), "T-002")

    def test_duplicate_id_refused(self) -> None:
        new_engagement.main(["T-003", "--engagements-dir", str(self.tmp), "--no-activate"])
        with self.assertRaises(SystemExit):
            new_engagement.main(["T-003", "--engagements-dir", str(self.tmp), "--no-activate"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
