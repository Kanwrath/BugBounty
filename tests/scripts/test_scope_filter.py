#!/usr/bin/env python3
"""Tests for scripts/scope_filter.py (local files only, fake data).

Run:  python -m unittest discover -s tests/scripts -v
"""
from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import scope_filter  # noqa: E402

SCOPE = """\
engagement: {id: EX-FILTER, name: Filter test, environment: prod, type: web-pentest}
roe: {document_ref: placeholder, oob_domains: [oob.callback.test]}
in_scope: {domains: ["*.example.test"], ip_ranges: ["192.0.2.0/24"]}
out_of_scope: {domains: [corp.example.test], ip_ranges: [192.0.2.250/32]}
third_party_allowed: [crt.sh]
autonomy: {allowed_tiers: [0, 1, 2], autonomous_tiers: [0, 1]}
sandbox: {declared: false}
"""

RECON = """\
# subfinder plus archive output
app.example.test
APP.example.test
app.example.test
https://shop.example.test/login
192.0.2.10
192.0.2.250
vpn.corp.example.test
crt.sh
x1.oob.callback.test
partner.example.org

"""


class TestScopeFilter(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="secagents-filter-"))
        (self.tmp / "EX-FILTER").mkdir()
        (self.tmp / "EX-FILTER" / "scope.yaml").write_text(SCOPE, encoding="utf-8")
        self.src = self.tmp / "subs.txt"
        self.src.write_text(RECON, encoding="utf-8")
        self.old_env = dict(os.environ)
        os.environ["SEC_ENGAGEMENTS_DIR"] = str(self.tmp)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_filter(self, *extra: str) -> str:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = scope_filter.main([str(self.src), "--engagement", "EX-FILTER", *extra])
        self.assertEqual(rc, 0)
        return buf.getvalue()

    def read(self, bucket: str) -> list[str]:
        return (self.tmp / f"subs.{bucket}.txt").read_text(encoding="utf-8").splitlines()

    def test_buckets(self) -> None:
        self.run_filter()
        self.assertEqual(self.read("in-scope"), ["app.example.test", "https://shop.example.test/login", "192.0.2.10"])
        self.assertEqual(self.read("out-of-scope"), ["192.0.2.250", "vpn.corp.example.test"])
        self.assertEqual(self.read("third-party"), ["crt.sh", "x1.oob.callback.test"])
        self.assertEqual(self.read("undeclared"), ["partner.example.org"])

    def test_case_insensitive_dedupe(self) -> None:
        self.run_filter()
        self.assertNotIn("APP.example.test", self.read("in-scope"))

    def test_custom_output_path(self) -> None:
        dest = self.tmp / "hosts-for-httpx.txt"
        out = self.run_filter("-o", str(dest))
        self.assertTrue(dest.is_file())
        self.assertIn("engagement EX-FILTER: 8 unique entries", out)

    def test_missing_engagement(self) -> None:
        with redirect_stdout(io.StringIO()):
            rc = scope_filter.main([str(self.src), "--engagement", "EX-NONE"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
