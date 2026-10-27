"""Tests for scripts/hunt/recon.py. Fake data only: .test domains, RFC 5737 addresses, made-up scanner output."""
from __future__ import annotations

import json
import unittest

from hunt_fixtures import UA, Engagement

SUBFINDER = [
    {"host": "api.shop.test", "input": "shop.test", "source": "crtsh"},
    {"host": "admin.shop.test", "input": "shop.test", "source": "crtsh"},
    {"host": "legacy.shop.test", "input": "shop.test", "source": "alienvault"},
    {"host": "help.shop.test", "input": "shop.test", "source": "crtsh"},
]
DNSX = [
    {"host": "api.shop.test", "a": ["192.0.2.10"], "status_code": "NOERROR"},
    {"host": "admin.shop.test", "a": ["192.0.2.11"], "status_code": "NOERROR"},
    {"host": "legacy.shop.test", "status_code": "NXDOMAIN"},
]
HTTPX = [
    {"url": "https://api.shop.test", "input": "api.shop.test", "host": "192.0.2.10", "status_code": 200,
     "title": "API", "tech": ["Express"], "webserver": "nginx", "tls": {"self_signed": True},
     "header": {"content_type": "application/json", "set_cookie": "sid=x"}},
    {"url": "https://admin.shop.test", "input": "admin.shop.test", "status_code": 403, "title": "Admin login",
     "tech": [], "header": {"content_security_policy": "default-src 'self'", "strict_transport_security": "max-age=1"}},
    {"url": "https://sso.vendor.test", "input": "sso.vendor.test", "status_code": 200},
]
KATANA = [
    {"request": {"method": "GET", "endpoint": "https://api.shop.test/v1/orders/1001?expand=items"}},
    {"request": {"method": "POST", "endpoint": "https://api.shop.test/v1/cart"}},
    {"request": {"method": "GET", "endpoint": "https://api.shop.test/static/app.js"}},
    {"request": {"method": "GET", "endpoint": "https://help.shop.test/kb/reset"}},
]


def jsonl(rows: list[dict]) -> str:
    return "".join(json.dumps(r) + "\n" for r in rows)


class ReconBase(unittest.TestCase):
    prohibited = "[]"
    windows = "[]"
    allowed = "[0, 1, 2]"

    def setUp(self) -> None:
        self.eng = Engagement(prohibited=self.prohibited, windows=self.windows, allowed=self.allowed)

    def tearDown(self) -> None:
        self.eng.cleanup()

    def recon(self, *args: str, expect: int | None = 0) -> dict:
        proc = self.eng.tool("recon", "--json", *args, expect=expect)
        return json.loads(proc.stdout) if expect == 0 else {"stderr": proc.stderr}

    def output(self, name: str, rows: list[dict]) -> None:
        (self.eng.path / "recon" / "R1" / f"{name}.jsonl").write_text(jsonl(rows), encoding="utf-8")

    def lines(self, name: str) -> list[str]:
        return (self.eng.path / "recon" / "R1" / name).read_text(encoding="utf-8").split()


class TestPipeline(ReconBase):
    def test_dry_run_writes_nothing(self) -> None:
        r = self.recon("start", "--name", "R1", "--dry-run")
        self.assertFalse(r["written"])
        self.assertEqual(r["domains"], ["shop.test"])
        self.assertTrue(r["next"]["command"].startswith("subfinder -dL "))
        self.assertFalse((self.eng.path / "recon").exists())

    def test_full_run(self) -> None:
        r = self.recon("start", "--name", "R1")
        self.assertEqual(r["next"]["step"], "subfinder")
        self.assertEqual(r["next"]["gate"], "ask")  # Tier 2, in scope, Manual mode
        self.assertEqual(self.lines("seeds.txt"), ["shop.test"])

        self.output("subfinder", SUBFINDER)
        r = self.recon("ingest", "--run", "R1", "--step", "subfinder")
        self.assertEqual(r["counts"]["out"], 1)
        self.assertEqual(self.lines("names.txt"), ["shop.test", "api.shop.test", "admin.shop.test", "legacy.shop.test"])
        self.assertTrue(r["next"]["command"].startswith("dnsx -l "))
        self.assertIn("-rl 2", r["next"]["command"])

        self.output("dnsx", DNSX)
        r = self.recon("ingest", "--run", "R1", "--step", "dnsx")
        self.assertEqual(self.lines("resolved.txt"), ["api.shop.test", "admin.shop.test"])
        cmd = r["next"]["command"]
        self.assertTrue(cmd.startswith("httpx -l "))
        self.assertIn(f"-H 'User-Agent: {UA}'", cmd)
        self.assertEqual(r["next"]["gate"], "ask")

        self.output("httpx", HTTPX)
        r = self.recon("ingest", "--run", "R1", "--step", "httpx")
        self.assertEqual(r["counts"]["undeclared"], 1)
        self.assertEqual(self.lines("live.txt"), ["https://api.shop.test", "https://admin.shop.test"])
        self.assertIn("-fs fqdn", r["next"]["command"])

        self.output("katana", KATANA)
        r = self.recon("ingest", "--run", "R1", "--step", "katana")
        self.assertTrue(r["next"]["done"])

        assets = {a["host"]: a for a in self.eng.query("SELECT * FROM assets")}
        self.assertEqual(assets["help.shop.test"]["scope_status"], "out")
        self.assertEqual(assets["sso.vendor.test"]["scope_status"], "undeclared")
        api_tech = json.loads(assets["api.shop.test"]["tech"])
        self.assertTrue({"Express", "nginx", "signal:tls-self-signed", "signal:no-csp", "signal:no-hsts",
                         "signal:dynamic"} <= set(api_tech))
        self.assertEqual(assets["admin.shop.test"]["status_code"], 403)
        self.assertNotIn("signal:no-csp", json.loads(assets["admin.shop.test"]["tech"]))
        eps = self.eng.query("SELECT a.host, e.method, e.path, e.params FROM endpoints e JOIN assets a ON a.id = e.asset_id")
        self.assertEqual(sorted((e["method"], e["path"]) for e in eps), [("GET", "/v1/orders/{id}"), ("POST", "/v1/cart")])
        self.assertEqual({e["host"] for e in eps}, {"api.shop.test"})
        events = self.eng.query("SELECT event FROM events WHERE ref = 'R1'")
        self.assertEqual(len(events), 5)

    def test_ingest_refuses_unprinted_step(self) -> None:
        self.recon("start", "--name", "R1")
        self.output("httpx", HTTPX)
        r = self.recon("ingest", "--run", "R1", "--step", "httpx", expect=2)
        self.assertIn("only a step whose command recon.py printed", r["stderr"])


class TestRefusals(ReconBase):
    def test_domain_not_in_scope(self) -> None:
        r = self.recon("start", "--domain", "help.shop.test", expect=2)
        self.assertIn("help.shop.test (out)", r["stderr"])
        r = self.recon("start", "--domain", "other.test", expect=2)
        self.assertIn("other.test (undeclared)", r["stderr"])

    def test_rate_over_cap(self) -> None:
        r = self.recon("start", "--rate", "50", expect=2)
        self.assertIn("over roe.max_requests_per_second", r["stderr"])

    def test_bad_run_name(self) -> None:
        r = self.recon("status", "--run", "../x", expect=2)
        self.assertIn("letters, digits", r["stderr"])


class TestScannerPolicy(ReconBase):
    prohibited = '["Automated scanners where the program policy forbids them"]'

    def test_scanners_skipped(self) -> None:
        r = self.recon("start", "--name", "R1")
        self.assertEqual(r["steps"]["httpx"]["status"], "skipped")
        self.assertIn("roe.prohibited", r["steps"]["httpx"]["reason"])
        self.assertEqual(r["steps"]["katana"]["status"], "skipped")
        self.output("subfinder", SUBFINDER)
        self.recon("ingest", "--run", "R1", "--step", "subfinder")
        self.output("dnsx", DNSX)
        r = self.recon("ingest", "--run", "R1", "--step", "dnsx")
        self.assertTrue(r["next"]["done"])


class TestSubdomainPolicy(ReconBase):
    prohibited = '["No subdomain enumeration of the main domain"]'

    def test_subfinder_skipped_seeds_go_to_dnsx(self) -> None:
        r = self.recon("start", "--name", "R1")
        self.assertEqual(r["steps"]["subfinder"]["status"], "skipped")
        self.assertTrue(r["next"]["command"].startswith("dnsx -l "))
        self.assertEqual(self.lines("names.txt"), ["shop.test"])


class TestClosedWindow(ReconBase):
    windows = '[{start: "2020-01-01T00:00:00+00:00", end: "2020-01-02T00:00:00+00:00"}]'

    def test_gate_denial_blocks_the_step(self) -> None:
        r = self.recon("start", "--name", "R1")
        self.assertIsNone(r["next"]["command"])
        self.assertEqual(r["next"]["gate"], "deny")
        self.assertEqual(r["steps"]["subfinder"]["status"], "blocked")


class TestTierNotAllowed(ReconBase):
    allowed = "[0, 1]"

    def test_all_steps_skipped(self) -> None:
        r = self.recon("start", "--name", "R1")
        self.assertEqual({s["status"] for s in r["steps"].values()}, {"skipped"})
        self.assertTrue(r["next"]["done"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
