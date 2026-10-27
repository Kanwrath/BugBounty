#!/usr/bin/env python3
"""Tests for scripts/authz_replay.py and the request-set parser it shares with the gate.

Fake data only: .test domains, RFC 5737 addresses, and a local HTTP server on
127.0.0.1 that plays a vulnerable API for the end-to-end run.

Run:  python -m unittest discover -s tests/scripts -v
"""
from __future__ import annotations

import datetime as dt
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DB = REPO / "scripts" / "hunt" / "db.py"
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "hooks"))

import authz_replay  # noqa: E402
import secagents_gate as gate  # noqa: E402

UA = "HackerOne research: tester"
# Fake session values, built from parts so secret scanners do not flag them.
TOKEN_A = "tok" + "-a-" + "1111"
TOKEN_B = "tok" + "-b-" + "2222"

SCOPE = """\
engagement: {{id: {eid}, name: Replay test, environment: prod, type: web-pentest}}
roe:
  document_ref: placeholder
  required_user_agent: "{ua}"
  max_requests_per_second: 100
  test_windows: {windows}
in_scope: {{domains: ["*.example.test"], ip_ranges: ["127.0.0.1/32", "192.0.2.0/24"]}}
out_of_scope: {{domains: [corp.example.test], ip_ranges: [192.0.2.250/32]}}
autonomy: {{allowed_tiers: [0, 1, 2], autonomous_tiers: [0, 1], write_request_tier: 2}}
sandbox: {{declared: false}}
credentials:
  - {{name: account-a, purpose: test account A, location: "env:REPLAY_TEST_A"}}
  - {{name: account-b, purpose: test account B, location: "env:REPLAY_TEST_B"}}
  - {{name: account-c, purpose: vaulted, location: "vault:secret/c"}}
"""


class TestParseRequestSet(unittest.TestCase):
    def test_absolute_and_raw_requests(self) -> None:
        text = (
            "# leading comment\n"
            "### get-account\n"
            "# @owner A\n"
            "GET https://api.example.test/v1/accounts/1001 HTTP/1.1\n"
            "Accept: application/json\n"
            "\n"
            "### from-burp\n"
            "POST /v1/profile HTTP/2\r\n"
            "Host: api.example.test\r\n"
            ":authority: api.example.test\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"nickname": "x"}\r\n'
            "\r\n"
        )
        reqs, errors = gate.parse_request_set(text)
        self.assertEqual(errors, [])
        self.assertEqual([r["name"] for r in reqs], ["get-account", "from-burp"])
        self.assertEqual(reqs[0]["owner"], "A")
        self.assertEqual(reqs[0]["headers"], [("Accept", "application/json")])
        self.assertEqual(reqs[1]["url"], "https://api.example.test/v1/profile")
        self.assertEqual(reqs[1]["method"], "POST")
        self.assertEqual(reqs[1]["body"], '{"nickname": "x"}')
        self.assertNotIn(":authority", [n for n, _ in reqs[1]["headers"]])

    def test_single_request_without_separator(self) -> None:
        reqs, errors = gate.parse_request_set("GET https://192.0.2.10/health\n")
        self.assertEqual(errors, [])
        self.assertEqual(reqs[0]["host"], "192.0.2.10")
        self.assertEqual(reqs[0]["name"], "request-1")

    def test_errors(self) -> None:
        cases = {
            "### d\nDELETE https://api.example.test/v1/accounts/1\n": "DELETE is never replayed",
            "### t\nTRACE https://api.example.test/\n": "method TRACE is not replayed",
            "### r\nGET /v1/me HTTP/1.1\nAccept: */*\n": "must be absolute",
            "### h\nGET https://api.example.test/ HTTP/1.1\nHost: corp.example.test\n": "does not match",
            "### v\nGET https://{{host}}/v1\n": "no literal host",
            "### m\nGET https://api.example.test/\nnot a header\n": "malformed header",
            "### x\nfetch it please\n": "expected METHOD URL",
            "\n\n": "no requests",
        }
        for text, expected in cases.items():
            with self.subTest(expected=expected):
                _, errors = gate.parse_request_set(text)
                self.assertTrue(any(expected in e for e in errors), errors)

    def test_request_limit(self) -> None:
        text = "".join(f"### r{i}\nGET https://api.example.test/{i}\n\n" for i in range(gate.REPLAY_MAX_REQUESTS + 1))
        _, errors = gate.parse_request_set(text)
        self.assertTrue(any("over the limit" in e for e in errors))


class TestSessionHeaders(unittest.TestCase):
    def test_forms(self) -> None:
        self.assertEqual(authz_replay.session_headers("abc.def.ghi", authz_replay.DEFAULT_TEMPLATE),
                         [("Authorization", "Bearer abc.def.ghi")])
        self.assertEqual(authz_replay.session_headers("Cookie: sid=1\\nX-CSRF-Token: t", authz_replay.DEFAULT_TEMPLATE),
                         [("Cookie", "sid=1"), ("X-CSRF-Token", "t")])
        self.assertEqual(authz_replay.session_headers("sid=1; theme=dark", "Cookie: {token}"),
                         [("Cookie", "sid=1; theme=dark")])
        with self.assertRaises(ValueError):
            authz_replay.session_headers("Cookie: sid=1\nbare-token", authz_replay.DEFAULT_TEMPLATE)
        with self.assertRaises(ValueError):
            authz_replay.session_headers("  ", authz_replay.DEFAULT_TEMPLATE)


class Api(BaseHTTPRequestHandler):
    """A fake API: /v1/accounts/<id> leaks to any account; /v1/secure/<id> checks the owner."""
    seen: list[dict] = []

    def log_message(self, *args) -> None:  # noqa: D102
        pass

    def _user(self) -> str:
        auth = self.headers.get("Authorization", "")
        return {f"Bearer {TOKEN_A}": "1001", f"Bearer {TOKEN_B}": "2002"}.get(auth, "")

    def _reply(self, status: int, body: dict | None = None, extra: dict | None = None) -> None:
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "server-session=" + "s" * 12)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        Api.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body})
        user = self._user()
        if self.path == "/v1/moved":
            return self._reply(302, None, {"Location": "http://203.0.113.9/elsewhere"})
        if not user:
            return self._reply(401, {"error": "login required"})
        obj = self.path.rsplit("/", 1)[-1]
        if self.path.startswith("/v1/accounts/"):
            return self._reply(200, {"id": obj, "email": f"user{obj}@example.test", "balance": 10})
        if self.path.startswith("/v1/secure/"):
            if obj != user:
                return self._reply(403, {"error": "forbidden"})
            return self._reply(200, {"id": obj, "plan": "basic"})
        if self.path == "/v1/me":
            return self._reply(200, {"id": user, "nickname": "me"})
        return self._reply(404, {"error": "not found"})

    do_GET = do_POST = do_PATCH = do_PUT = _handle


class ReplayBase(unittest.TestCase):
    eid = "EX-REPLAY"
    windows = "[]"

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="secagents-replay-"))
        eng = self.tmp / self.eid
        eng.mkdir()
        (eng / "scope.yaml").write_text(SCOPE.format(eid=self.eid, ua=UA, windows=self.windows), encoding="utf-8")
        self.eng = eng
        self.old_env = dict(os.environ)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            os.environ.pop(k, None)
        os.environ.update({"SEC_ENGAGEMENTS_DIR": str(self.tmp), "SEC_ENGAGEMENT": self.eid,
                           "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
                           "REPLAY_TEST_A": TOKEN_A, "REPLAY_TEST_B": TOKEN_B})
        Api.seen = []

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_set(self, text: str, name: str = "set.http") -> Path:
        p = self.tmp / name
        p.write_text(text.replace("{base}", f"http://127.0.0.1:{self.port}"), encoding="utf-8")
        return p

    def main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = authz_replay.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def sessions(self) -> list[str]:
        return ["--session", "A=account-a", "--session", "B=account-b"]


class TestRefusals(ReplayBase):
    GET_SET = "### get\nGET https://api.example.test/v1/accounts/1001\n"

    def refused(self, text: str, *extra: str, sessions: list[str] | None = None) -> str:
        p = self.write_set(text)
        rc, _, err = self.main("check", "--requests", str(p), *(self.sessions() if sessions is None else sessions), *extra)
        self.assertEqual(rc, 2, err)
        self.assertIn("refused:", err)
        return err

    def test_check_passes_and_sends_nothing(self) -> None:
        p = self.write_set(self.GET_SET)
        rc, out, err = self.main("check", "--requests", str(p), *self.sessions(), "--anonymous")
        self.assertEqual(rc, 0, err)
        self.assertIn("all hosts in scope: api.example.test", out)
        self.assertIn("3 sends at 1/s", out)
        self.assertIn("A (account-a: Authorization)", out)
        self.assertNotIn(TOKEN_A, out)
        self.assertIn("nothing was sent", out)
        self.assertEqual(Api.seen, [])

    def test_out_of_scope_and_undeclared_hosts(self) -> None:
        err = self.refused(self.GET_SET + "### corp\nGET https://vpn.corp.example.test/\n"
                           "### other\nGET https://api.example.org/\n")
        self.assertIn("vpn.corp.example.test is out_of_scope", err)
        self.assertIn("api.example.org is not declared", err)
        self.assertIn("Nothing was sent", err)

    def test_writes_need_flag(self) -> None:
        text = "### patch\nPATCH https://api.example.test/v1/accounts/1001\nContent-Type: application/json\n\n{}\n"
        self.assertIn("--allow-writes", self.refused(text))

    def test_rate_over_cap(self) -> None:
        self.assertIn("over roe.max_requests_per_second", self.refused(self.GET_SET, "--rate", "150"))
        self.assertIn("above 0", self.refused(self.GET_SET, "--rate", "0"))

    def test_session_problems(self) -> None:
        self.assertIn("at least two sessions", self.refused(self.GET_SET, sessions=["--session", "A=account-a"]))
        self.assertIn("not env:VAR", self.refused(self.GET_SET, sessions=["--session", "A=account-a", "--session", "C=account-c"]))
        self.assertIn("no credential named", self.refused(self.GET_SET, sessions=["--session", "A=account-a", "--session", "B=nope"]))
        del os.environ["REPLAY_TEST_B"]
        err = self.refused(self.GET_SET)
        self.assertIn("REPLAY_TEST_B (credential 'account-b') is not set", err)

    def test_owner_and_marker_must_name_sessions(self) -> None:
        self.assertIn("# @owner Z is not a session", self.refused("### g\n# @owner Z\nGET https://api.example.test/\n"))
        self.assertIn("--marker", self.refused(self.GET_SET, "--marker", "Q=1001"))

    def test_out_dir_must_be_in_engagement(self) -> None:
        p = self.write_set("### me\nGET {base}/v1/me\n")
        rc, _, err = self.main("run", "--requests", str(p), *self.sessions(), "--out", str(self.tmp / "outside"))
        self.assertEqual(rc, 2)
        self.assertIn("outside the engagement directory", err)
        self.assertEqual(Api.seen, [])


class TestClosedWindow(ReplayBase):
    eid = "EX-REPLAY-WIN"
    windows = "[{start: '2001-01-01T09:00:00+00:00', end: '2001-01-01T17:00:00+00:00'}]"

    def test_outside_window_refused(self) -> None:
        p = self.write_set("### g\nGET https://api.example.test/\n")
        rc, _, err = self.main("check", "--requests", str(p), *self.sessions())
        self.assertEqual(rc, 2)
        self.assertIn("outside every declared test window", err)


class TestRun(ReplayBase):
    SET = (
        "### leaky-account\n# @owner A\nGET {base}/v1/accounts/1001\nAuthorization: Bearer stale-from-burp\n"
        "Cookie: old=1\nUser-Agent: wallet-app/4.2\n\n"
        "### secure-account\n# @owner A\nGET {base}/v1/secure/1001\n\n"
        "### moved\nGET {base}/v1/moved\n\n"
        "### rename\n# @owner B\nPATCH {base}/v1/accounts/2002\nContent-Type: application/json\n\n{\"nickname\": \"r\"}\n"
    )

    def test_end_to_end(self) -> None:
        p = self.write_set(self.SET)
        rc, out, err = self.main("run", "--requests", str(p), *self.sessions(), "--anonymous", "--rate", "50",
                                 "--allow-writes", "--marker", "A=1001", "--out", "evidence/authz/t1")
        self.assertEqual(rc, 0, err)
        outdir = self.eng / "evidence" / "authz" / "t1"
        results = json.loads((outdir / "results.json").read_text(encoding="utf-8"))
        v = {(r["name"], s): x["verdict"] for r in results["results"] for s, x in r["verdicts"].items()}
        self.assertEqual(v[("leaky-account", "B")], "candidate")
        self.assertEqual(v[("leaky-account", "anonymous")], "enforced")
        self.assertEqual(v[("secure-account", "B")], "enforced")
        self.assertEqual(v[("moved", "B")], "inconclusive")  # the owner's own request was a redirect
        self.assertEqual(v[("rename", "A")], "candidate")
        self.assertIn("owner's marker", results["results"][0]["verdicts"]["B"]["reason"])
        self.assertIn("candidate 2", out)

        # 4 requests x 3 sessions, owner first, redirect not followed.
        self.assertEqual(len(Api.seen), 12)
        self.assertFalse(any("elsewhere" in s["path"] for s in Api.seen))
        self.assertEqual(Api.seen[-3]["method"], "PATCH")
        self.assertEqual(Api.seen[-3]["headers"].get("Authorization"), f"Bearer {TOKEN_B}")
        for s in Api.seen:
            self.assertIn(UA, s["headers"].get("User-Agent", ""))
            self.assertNotIn("stale-from-burp", s["headers"].get("Authorization", ""))
            self.assertNotIn("Cookie", s["headers"])
        self.assertTrue(Api.seen[0]["headers"]["User-Agent"].startswith("wallet-app/4.2"))
        self.assertNotIn("Authorization", Api.seen[2]["headers"])  # anonymous

        # Evidence: every exchange saved, credentials and cookies redacted.
        files = sorted(x.relative_to(outdir).as_posix() for x in outdir.rglob("*.txt"))
        self.assertEqual(len(files), 12)
        self.assertIn("01-leaky-account/B.txt", files)
        for f in outdir.rglob("*"):
            if f.is_file():
                text = f.read_text(encoding="utf-8")
                self.assertNotIn(TOKEN_A, text)
                self.assertNotIn(TOKEN_B, text)
                self.assertNotIn("server-session=", text)
        b = (outdir / "01-leaky-account" / "B.txt").read_text(encoding="utf-8")
        self.assertIn("Authorization: <redacted: session B>", b)
        self.assertIn("HTTP 200", b)
        self.assertIn('"id": "1001"', b)
        self.assertEqual(results["requests_sha256"], gate.hashlib.sha256(p.read_bytes()).hexdigest())
        self.assertTrue((outdir / "summary.md").is_file())

    def test_default_out_dir_and_no_reuse(self) -> None:
        p = self.write_set("### me\nGET {base}/v1/me\n")
        rc, out, err = self.main("run", "--requests", str(p), *self.sessions(), "--rate", "50")
        self.assertEqual(rc, 0, err)
        dirs = list((self.eng / "evidence" / "authz-replay").iterdir())
        self.assertEqual(len(dirs), 1)
        self.assertTrue(dirs[0].name.endswith("-set"))
        rc, _, err = self.main("run", "--requests", str(p), *self.sessions(), "--rate", "50",
                               "--out", str(dirs[0]))
        self.assertEqual(rc, 2)
        self.assertIn("not empty", err)

    def test_judge(self) -> None:
        ok = {"status": 200, "body": b'{"id": 1, "a": [1, 2, 3]}', "error": ""}
        self.assertEqual(authz_replay.judge(ok, {**ok})[0], "candidate")
        self.assertEqual(authz_replay.judge(ok, {**ok, "body": b'{"error": "nope, different entirely here"}'})[0], "review")
        self.assertEqual(authz_replay.judge(ok, {**ok, "status": 500})[0], "review")
        self.assertEqual(authz_replay.judge(ok, {**ok, "status": 0, "error": "timed out"})[0], "inconclusive")
        self.assertEqual(authz_replay.judge({**ok, "status": 403}, ok)[0], "inconclusive")


PLAN = """\
id: {pid}
engagement: EX-REPLAY
title: Replay plan test
hypotheses: []
envelope:
  hosts: {hosts}
  methods: {methods}
  accounts: [account-a, account-b]
  anonymous: {anonymous}
  max_rate_per_second: 50
  max_requests: {budget}
  payload_classes: [authz_replay]
  tools: {tools}
  oob: false
{extra}"""


class TestPlanFlag(ReplayBase):
    """--plan P-NNN: approved and unchanged in hunt.db, envelope covers the run, budget charged by run."""
    GET_SET = "### me\nGET {base}/v1/me\n\n### leaky\n# @owner A\nGET {base}/v1/accounts/1001\n"

    def setUp(self) -> None:
        super().setUp()
        self.db("init", "--engagement-id", self.eid)

    def db(self, *args: str, expect: int = 0) -> str:
        proc = subprocess.run([sys.executable, str(DB), "--engagement-dir", str(self.eng), *args], capture_output=True,
                              text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"}, cwd=str(REPO))
        self.assertEqual(proc.returncode, expect, proc.stdout + proc.stderr)
        return proc.stdout

    def plan(self, pid: str = "P-001", approve: bool = True, hosts: str = "[127.0.0.1]", methods: str = "[GET, HEAD]",
             anonymous: str = "true", budget: int = 40, tools: str = "[authz_replay, burp_send]", extra: str = "") -> Path:
        path = self.eng / "plans" / f"{pid}.yaml"
        path.parent.mkdir(exist_ok=True)
        path.write_text(PLAN.format(pid=pid, hosts=hosts, methods=methods, anonymous=anonymous, budget=budget,
                                    tools=tools, extra=extra), encoding="utf-8")
        self.db("plan", "register", str(path))
        if approve:
            self.db("plan", "approve", pid, "--by", "operator-x")
        return path

    def sent(self, pid: str = "P-001") -> int:
        return json.loads(self.db("--json", "plan", "show", pid))["requests_sent"]

    def replay(self, command: str, *extra: str, text: str | None = None) -> tuple[int, str, str]:
        p = self.write_set(text or self.GET_SET)
        return self.main(command, "--requests", str(p), *self.sessions(), "--rate", "50", "--plan", "P-001", *extra)

    def refused(self, *extra: str, text: str | None = None, command: str = "check") -> str:
        rc, _, err = self.replay(command, *extra, text=text)
        self.assertEqual(rc, 2, err)
        self.assertIn("refused:", err)
        self.assertEqual(Api.seen, [])
        return err

    def test_check_passes_charges_nothing(self) -> None:
        self.plan()
        rc, out, err = self.replay("check", "--anonymous")
        self.assertEqual(rc, 0, err)
        self.assertIn("plan P-001: approved, unchanged, envelope covers this run; 34 request(s)", out)
        self.assertIn("nothing was sent", out)
        self.assertEqual(Api.seen, [])
        self.assertEqual(self.sent(), 0)

    def test_run_records_plan_and_charges_budget(self) -> None:
        self.plan()
        rc, out, err = self.replay("run", "--anonymous", "--out", "evidence/authz/plan")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(Api.seen), 6)  # 2 requests x 3 sessions
        self.assertEqual(self.sent(), 6)
        outdir = self.eng / "evidence" / "authz" / "plan"
        self.assertEqual(json.loads((outdir / "results.json").read_text(encoding="utf-8"))["plan"], "P-001")
        self.assertIn("under plan P-001", (outdir / "summary.md").read_text(encoding="utf-8"))
        events = sqlite3.connect(self.eng / "hunt.db").execute("SELECT event, ref, artifact FROM events").fetchall()
        self.assertIn(("authz_replay run: 6 request(s) charged to the plan", "P-001", "evidence/authz/plan"), events)

    def test_run_without_plan_records_none(self) -> None:
        p = self.write_set("### me\nGET {base}/v1/me\n")
        rc, _, err = self.main("run", "--requests", str(p), *self.sessions(), "--rate", "50", "--out", "evidence/np")
        self.assertEqual(rc, 0, err)
        self.assertIsNone(json.loads((self.eng / "evidence" / "np" / "results.json").read_text(encoding="utf-8"))["plan"])

    def test_plan_state_refusals(self) -> None:
        self.assertIn("expected a plan id", self.refused("--plan", "P-1"))
        self.assertIn("unknown plan P-001", self.refused())
        self.plan(approve=False)
        self.assertIn("not approved", self.refused())
        self.db("plan", "approve", "P-001", "--by", "operator-x")
        path = self.eng / "plans" / "P-001.yaml"
        path.write_text(path.read_text(encoding="utf-8").replace("max_requests: 40", "max_requests: 400"), encoding="utf-8")
        self.assertIn("sha256 mismatch", self.refused(command="run"))
        self.assertEqual(self.sent(), 0)

    def test_no_hunt_db(self) -> None:
        (self.eng / "hunt.db").unlink()
        self.assertIn("does not exist", self.refused())

    def test_envelope_refusals(self) -> None:
        cases = [
            ({"hosts": "[api.example.test]"}, (), "outside envelope hosts"),
            ({"methods": "[GET]"}, ("--allow-writes",), "PATCH is not in envelope methods"),
            ({"anonymous": "false"}, ("--anonymous",), "--anonymous needs envelope anonymous: true"),
            ({"tools": "[burp_send]"}, (), "authz_replay is not in envelope tools"),
            ({"budget": 3}, (), "4 sends are over the budget left (3 of max_requests 3)"),
        ]
        write_set = self.GET_SET + "\n### rename\n# @owner B\nPATCH {base}/v1/accounts/2002\n\n{}\n"
        for i, (over, extra, expected) in enumerate(cases, 1):
            with self.subTest(expected=expected):
                pid = f"P-{i:03d}"
                self.plan(pid=pid, **over)
                text = write_set if "--allow-writes" in extra else None
                p = self.write_set(text or self.GET_SET, name=f"set-{i}.http")
                rc, _, err = self.main("check", "--requests", str(p), *self.sessions(), "--rate", "50", "--plan", pid, *extra)
                self.assertEqual(rc, 2, err)
                self.assertIn(f"plan {pid} does not cover this run", err)
                self.assertIn(expected, err)

    def test_account_and_rate_outside_envelope(self) -> None:
        self.plan()
        self.assertIn("--rate 60 is over envelope max_rate_per_second 50", self.refused("--rate", "60"))
        # account-c exists in scope.yaml (made env: here) but not in the envelope's accounts.
        os.environ["REPLAY_TEST_C"] = TOKEN_B
        scope = self.eng / "scope.yaml"
        scope.write_text(scope.read_text(encoding="utf-8").replace('"vault:secret/c"', '"env:REPLAY_TEST_C"'),
                         encoding="utf-8")
        p = self.write_set(self.GET_SET)
        rc, _, err = self.main("check", "--requests", str(p), "--session", "A=account-a", "--session", "C=account-c",
                               "--rate", "50", "--plan", "P-001")
        self.assertEqual(rc, 2, err)
        self.assertIn("--session C: credential 'account-c' is not in envelope accounts", err)

    def test_budget_spent_and_time_box(self) -> None:
        self.plan(extra="  time_box_minutes: 5\n")
        self.db("plan", "sent", "P-001", "--count", "40")
        self.assertIn("request budget spent (40/40)", self.refused())
        self.plan(pid="P-002", extra="  time_box_minutes: 5\n")
        past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=6)).replace(microsecond=0).isoformat()
        con = sqlite3.connect(self.eng / "hunt.db")
        con.execute("UPDATE plans SET approved_at = ? WHERE id = 'P-002'", (past,))
        con.commit()
        con.close()
        p = self.write_set(self.GET_SET)
        rc, _, err = self.main("check", "--requests", str(p), *self.sessions(), "--rate", "50", "--plan", "P-002")
        self.assertEqual(rc, 2, err)
        self.assertIn("the time box closed", err)

    def test_reserve_is_atomic_with_budget(self) -> None:
        # Another run spends the budget between check and run: the reservation refuses before any send.
        self.plan(budget=6)
        hunt_db = authz_replay._load_hunt_module("db")
        db = hunt_db.HuntDB(self.eng)
        try:
            with self.assertRaises(hunt_db.CliError):
                db.plan_sent("P-001", 7, reserve=True)
            self.assertEqual(db.plan_sent("P-001", 6, reserve=True), 6)
            with self.assertRaises(hunt_db.CliError):
                db.plan_sent("P-001", 1, reserve=True)
            self.assertEqual(db.plan_sent("P-001", 1), 7)  # the operator's manual `plan sent` is not capped
        finally:
            db.conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
