"""Tests for scripts/hunt/probe.py. Fake data only: .test domains, RFC 5737 addresses, and a local
server on 127.0.0.1 that plays a host with a rate limiter or a WAF."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hunt_fixtures import HUNT, REPO, UA, Engagement, InProcess

sys.path.insert(0, str(HUNT))
sys.path.insert(0, str(REPO / "hooks"))

import probe  # noqa: E402
import secagents_gate as gate  # noqa: E402


class Host(BaseHTTPRequestHandler):
    """/ok always 200; /limited 429 from the 4th request; /waf a Cloudflare challenge from the 3rd;
    /flaky 503 every time; /stern 403 from the 2nd."""
    counts: dict[str, int] = {}
    agents: list[str] = []

    def log_message(self, *args) -> None:  # noqa: D102
        pass

    def _reply(self, status: int, body: bytes = b"ok", headers: dict | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        n = Host.counts[self.path] = Host.counts.get(self.path, 0) + 1
        Host.agents.append(self.headers.get("User-Agent", ""))
        if self.path == "/limited" and n >= 4:
            return self._reply(429, b"slow down", {"Retry-After": "30", "X-RateLimit-Remaining": "0"})
        if self.path == "/waf" and n >= 3:
            return self._reply(403, b"<title>Just a moment...</title>", {"cf-mitigated": "challenge", "Server": "cloudflare"})
        if self.path == "/flaky":
            return self._reply(503, b"busy")
        if self.path == "/stern" and n >= 2:
            return self._reply(403, b"denied")
        return self._reply(200)


class ProbeBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Host)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.eng = Engagement(rps=100)
        self.env = InProcess()
        Host.counts, Host.agents = {}, []

    def tearDown(self) -> None:
        self.env.restore()
        self.eng.cleanup()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def probe(self, command: str, path: str, *extra: str, gated: bool = True) -> tuple[int, dict | str]:
        args = [command, "--url", self.url(path), "--max-rate", "100", "--steps", "50,100", "--per-step", "3",
                *extra, "--engagement-dir", str(self.eng.path), "--json"]
        if gated:
            with InProcess.gated("probe"):
                rc, out, err = InProcess.call(probe.main, args)
        else:
            rc, out, err = InProcess.call(probe.main, args)
        return rc, (json.loads(out) if rc == 0 else err)


class TestCheck(ProbeBase):
    def test_check_sends_nothing(self) -> None:
        rc, r = self.probe("check", "/ok", gated=False)
        self.assertEqual(rc, 0)
        self.assertEqual((r["rates"], r["max_requests"], r["sent"]), ([50.0, 100.0], 6, False))
        self.assertIn(UA, r["user_agent"])
        self.assertEqual(Host.counts, {})

    def test_default_ramp(self) -> None:
        self.assertEqual(probe.ramp(2, None), [0.5, 1, 2])
        self.assertEqual(probe.ramp(3, None), [0.5, 1, 2, 3])
        self.assertEqual(probe.ramp(0.5, None), [0.5])


class TestRun(ProbeBase):
    def test_clean_ramp(self) -> None:
        rc, r = self.probe("run", "/ok")
        self.assertEqual(rc, 0, r)
        self.assertIsNone(r["stop"])
        self.assertEqual((r["highest_clean_rate"], r["recommended_rate"]), (100.0, 100.0))
        self.assertEqual(Host.counts["/ok"], 6)
        self.assertTrue(all(UA in a for a in Host.agents))
        self.assertTrue((self.eng.path / r["evidence"] / "results.json").is_file())
        notes = self.eng.query("SELECT body FROM notes WHERE topic = 'rate-probe'")
        self.assertEqual(json.loads(notes[0]["body"])["highest_clean_rate"], 100.0)

    def test_stops_at_429(self) -> None:
        rc, r = self.probe("run", "/limited")
        self.assertEqual(rc, 0, r)
        self.assertEqual(r["stop"]["request"], 4)
        self.assertIn("Retry-After 30", r["stop"]["reason"])
        self.assertEqual((r["highest_clean_rate"], r["recommended_rate"]), (50.0, 25.0))
        self.assertEqual(Host.counts["/limited"], 4)  # nothing after the stop
        self.assertEqual(r["requests"][-1]["headers"].get("X-RateLimit-Remaining"), "0")

    def test_stops_at_challenge(self) -> None:
        rc, r = self.probe("run", "/waf")
        self.assertEqual(rc, 0, r)
        self.assertIn("cloudflare", r["stop"]["reason"])
        self.assertEqual(r["stop"]["request"], 3)
        self.assertIsNone(r["highest_clean_rate"])
        self.assertIsNone(r["recommended_rate"])

    def test_stops_at_5xx_and_new_403(self) -> None:
        rc, r = self.probe("run", "/flaky")
        self.assertIn("two 5xx", r["stop"]["reason"])
        self.assertEqual(Host.counts["/flaky"], 2)
        rc, r = self.probe("run", "/stern")
        self.assertIn("403 after a 200 baseline", r["stop"]["reason"])


class TestRefusals(ProbeBase):
    def test_gate_interlock_refuses_without_gated_scripts(self) -> None:
        if "probe" in gate.GATED_SCRIPTS:
            self.skipTest("hooks/secagents_gate.py GATED_SCRIPTS already lists probe")
        rc, err = self.probe("run", "/ok", gated=False)
        self.assertEqual(rc, 2)
        self.assertIn("does not see this command as probe", err)
        self.assertEqual(Host.counts, {})

    def test_out_of_scope_and_undeclared(self) -> None:
        for url, label in (("https://help.shop.test/", "out of scope"), ("https://www.other.test/", "not declared")):
            with InProcess.gated("probe"):
                rc, _out, err = InProcess.call(probe.main, ["run", "--url", url, "--max-rate", "1",
                                                            "--engagement-dir", str(self.eng.path)])
            self.assertEqual(rc, 2)
            self.assertIn(label, err)

    def test_rate_and_volume_limits(self) -> None:
        rc, err = self.probe("check", "/ok", "--max-rate", "500", gated=False)
        self.assertIn("over roe.max_requests_per_second", err)
        rc, err = InProcess.call(probe.main, ["check", "--url", self.url("/ok"), "--max-rate", "100", "--per-step",
                                              "20", "--engagement-dir", str(self.eng.path)])[0:3:2]
        self.assertIn("over the probe limit", err)


class TestGateSees(unittest.TestCase):
    """How the real gate classifies the probe today, with no patching."""

    def classify(self, command: str) -> dict:
        tiers = gate.load_tiers()
        return gate.classify(command, tiers)

    def test_check_is_tier_0(self) -> None:
        self.assertEqual(self.classify("python scripts/hunt/probe.py check --url https://app.shop.test/ --max-rate 2")["tier"], 0)

    def test_help_runs_without_engagement(self) -> None:
        proc = subprocess.run([sys.executable, str(HUNT / "probe.py"), "--help"], capture_output=True, text=True,
                              encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("check prints the exact schedule", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
