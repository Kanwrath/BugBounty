"""Tests for scripts/hunt/flow.py. Fake data only: .test domains, made-up tokens, and a local server on
127.0.0.1 that plays a cart API with a CSRF token."""
from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hunt_fixtures import HUNT, REPO, UA, Engagement, InProcess

sys.path.insert(0, str(HUNT))
sys.path.insert(0, str(REPO / "hooks"))

import flow  # noqa: E402
import secagents_gate as gate  # noqa: E402

# Fake values, built from parts so secret scanners do not flag them.
TOKEN_A = "tok" + "-flow-" + "1111"
CSRF = "csrf" + "-abc-" + "98765"
CART = "c-777"

FLOW = """\
### create-cart
# @capture cart = json:data.cart.id
# @capture csrf = header:X-CSRF-Token
POST {base}/v1/carts
Content-Type: application/json

{{"currency": "EUR"}}

### add-item
POST {base}/v1/carts/[[cart]]/items
X-CSRF-Token: [[csrf]]
Content-Type: application/json

{{"sku": "TEST-1", "cart": "[[cart]]"}}

### read-cart
GET {base}/v1/carts/[[cart]]
"""

PLAN = """\
id: P-001
engagement: EX-HUNT
title: Cart flow plan test
hypotheses: []
envelope:
  hosts: [127.0.0.1]
  methods: [GET, POST]
  accounts: [account-a]
  anonymous: false
  max_rate_per_second: 50
  payload_classes: [logic_sequence]
  tools: [flow]
  oob: false
  time_box_minutes: 120
"""


class Cart(BaseHTTPRequestHandler):
    seen: list[dict] = []

    def log_message(self, *args) -> None:  # noqa: D102
        pass

    def _reply(self, status: int, body: dict, headers: dict | None = None) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode() if length else ""
        Cart.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body})
        if self.headers.get("Authorization") != f"Bearer {TOKEN_A}":
            return self._reply(401, {"error": "login"})
        if self.command == "POST" and self.path == "/v1/carts":
            return self._reply(201, {"data": {"cart": {"id": CART}}}, {"X-CSRF-Token": CSRF})
        if self.command == "POST" and self.path == f"/v1/carts/{CART}/items":
            if self.headers.get("X-CSRF-Token") != CSRF:
                return self._reply(403, {"error": "csrf"})
            return self._reply(200, {"ok": True, "cart": CART})
        if self.command == "GET" and self.path == f"/v1/carts/{CART}":
            return self._reply(200, {"id": CART, "items": 1})
        if self.path == "/v1/nothing":
            return self._reply(200, {})
        return self._reply(404, {"error": "not found"})

    do_GET = do_POST = _handle


class FlowBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Cart)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.eng = Engagement(rps=100)
        self.env = InProcess({"HUNT_TEST_A": TOKEN_A})
        Cart.seen = []

    def tearDown(self) -> None:
        self.env.restore()
        self.eng.cleanup()

    def write_flow(self, text: str = FLOW, name: str = "cart.http") -> str:
        p = self.eng.path / "evidence" / "sets" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.format(base=f"http://127.0.0.1:{self.port}"), encoding="utf-8")
        return str(p)

    def flow(self, command: str, *extra: str, text: str = FLOW, gated: bool = True,
             session: tuple[str, ...] = ("--session", "A=account-a")) -> tuple[int, dict | str]:
        rate = () if command == "history" else ("--rate", "50")
        args = [command, "--requests", self.write_flow(text), *session, *rate, *extra,
                "--engagement-dir", str(self.eng.path), "--json"]
        if gated:
            with InProcess.gated("flow"):
                rc, out, err = InProcess.call(flow.main, args)
        else:
            rc, out, err = InProcess.call(flow.main, args)
        return rc, (json.loads(out) if rc == 0 else err)


class TestCheck(FlowBase):
    def test_check_sends_nothing(self) -> None:
        rc, r = self.flow("check", "--allow-writes", gated=False)
        self.assertEqual(rc, 0, r)
        self.assertEqual((r["requests"], r["writes"], r["sent"]), (3, 2, False))
        self.assertEqual(Cart.seen, [])

    def test_refusals(self) -> None:
        cases = [
            ((), FLOW, "--allow-writes"),
            (("--allow-writes",), "### x\nGET {base}/v1/carts/[[nope]]\n", "[[nope]] is not captured"),
            (("--allow-writes",), "### x\nGET https://[[h]].shop.test/v1\n", "placeholder in the scheme or host"),
            (("--allow-writes",), "### x\nGET https://help.shop.test/v1\n", "help.shop.test is out_of_scope"),
            (("--allow-writes",), "### x\nDELETE {base}/v1/carts/1\n", "DELETE is never replayed"),
            (("--allow-writes", "--rate", "500"), FLOW, "over roe.max_requests_per_second"),
            (("--allow-writes", "--plan", "P-001"), FLOW, "unknown plan P-001"),
        ]
        for extra, text, needle in cases:
            with self.subTest(needle=needle):
                rc, err = self.flow("check", *extra, text=text, gated=False)
                self.assertEqual(rc, 2)
                self.assertIn(needle, err)
        self.assertEqual(Cart.seen, [])

    def test_var_supplies_a_placeholder(self) -> None:
        rc, r = self.flow("check", "--var", "nope=123", text="### x\nGET {base}/v1/carts/[[nope]]\n", gated=False)
        self.assertEqual(rc, 0, r)

    def test_one_actor(self) -> None:
        rc, err = self.flow("check", "--allow-writes", gated=False,
                            session=("--session", "A=account-a", "--session", "B=account-b"))
        self.assertIn("one actor", err)
        rc, err = self.flow("check", "--allow-writes", gated=False, session=())
        self.assertIn("one actor", err)


class TestRun(FlowBase):
    def test_run_captures_substitutes_and_versions(self) -> None:
        rc, r = self.flow("run", "--allow-writes")
        self.assertEqual(rc, 0, r)
        self.assertTrue(r["completed"], r)
        self.assertEqual([s["status"] for s in r["steps"]], [201, 200, 200])
        add = Cart.seen[1]
        sent = {k.lower(): v for k, v in add["headers"].items()}
        self.assertEqual((add["path"], sent["x-csrf-token"]), (f"/v1/carts/{CART}/items", CSRF))
        self.assertIn(CART, add["body"])
        self.assertTrue(all(UA in s["headers"]["User-Agent"] for s in Cart.seen))
        self.assertEqual(r["steps"][0]["captured"]["csrf"]["length"], len(CSRF))

        run_dir = self.eng.path / r["evidence"]
        self.assertTrue(run_dir.name.startswith("v001-"))
        saved = "".join(p.read_text(encoding="utf-8") for p in run_dir.glob("*.txt"))
        saved += (run_dir / "results.json").read_text(encoding="utf-8")
        for secret in (TOKEN_A, CSRF, CART):
            self.assertNotIn(secret, saved)
        self.assertIn("<captured:cart>", saved)
        self.assertIn("X-CSRF-Token: <redacted>", saved)
        self.assertTrue(all(s["headers"]["User-Agent"].startswith("hunt-flow/1.0") for s in Cart.seen))

        rc, r2 = self.flow("run", "--allow-writes")
        self.assertTrue((self.eng.path / r2["evidence"]).name.startswith("v002-"))
        self.assertEqual(r["recording"], r2["recording"])
        rc, h = self.flow("history", session=(), gated=False)
        self.assertEqual(len(h["runs"]), 2)
        self.assertTrue(h["current_recorded"])

    def test_capture_failure_stops(self) -> None:
        text = "### nothing\n# @capture id = json:data.id\nGET {base}/v1/nothing\n\n### next\nGET {base}/v1/carts/[[id]]\n"
        rc, r = self.flow("run", text=text)
        self.assertEqual(rc, 0, r)
        self.assertFalse(r["completed"])
        self.assertIn("capture failed: id (json:data.id)", r["stop"])
        self.assertEqual(len(Cart.seen), 1)

    def test_gate_interlock_refuses_without_gated_scripts(self) -> None:
        if "flow" in gate.GATED_SCRIPTS:
            self.skipTest("hooks/secagents_gate.py GATED_SCRIPTS already lists flow")
        rc, err = self.flow("run", "--allow-writes", gated=False)
        self.assertEqual(rc, 2)
        self.assertIn("does not see this command as flow", err)
        self.assertEqual(Cart.seen, [])


class TestPlan(FlowBase):
    def setUp(self) -> None:
        super().setUp()
        path = self.eng.path / "plans" / "P-001.yaml"
        path.parent.mkdir()
        path.write_text(PLAN, encoding="utf-8")
        self.eng.db("plan", "register", str(path))
        self.eng.db("plan", "approve", "P-001", "--by", "operator-x")

    def test_run_records_the_run_and_tests(self) -> None:
        rc, r = self.flow("run", "--allow-writes", "--plan", "P-001")
        self.assertEqual(rc, 0, r)
        self.assertEqual(len(self.eng.query("SELECT * FROM events WHERE event = 'flow run: 3 request(s) under the plan'")), 1)
        self.assertEqual(len(self.eng.query("SELECT * FROM tests WHERE plan_id = 'P-001'")), 3)
        self.eng.db("plan", "revoke", "P-001", "--by", "operator-x")
        rc, err = self.flow("run", "--allow-writes", "--plan", "P-001")
        self.assertEqual(rc, 2)
        self.assertIn("not approved", err)
        self.assertEqual(len(Cart.seen), 3)

    def test_envelope_refuses_other_account(self) -> None:
        self.env.old["HUNT_TEST_B"] = "x"  # restored on tearDown
        import os
        os.environ["HUNT_TEST_B"] = "tok" + "-b"
        rc, err = self.flow("check", "--allow-writes", "--plan", "P-001", gated=False, session=("--session", "B=account-b"))
        self.assertEqual(rc, 2)
        self.assertIn("credential 'account-b' is not in envelope accounts", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
