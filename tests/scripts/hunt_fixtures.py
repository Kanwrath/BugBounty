"""Shared fixtures for the scripts/hunt tool tests. Fake data only: .test domains and RFC 5737 addresses.

Not a test module (no test_ prefix); unittest discovery puts tests/scripts on
sys.path, so the test files import it by name.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HUNT = REPO / "scripts" / "hunt"
DB = HUNT / "db.py"
UA = "HackerOne research: tester"

SCOPE = """\
engagement:
  id: {eid}
  name: Hunt tool test
  environment: prod
  type: bug-bounty
roe:
  document_ref: program policy (placeholder)
  required_user_agent: "{ua}"
  max_requests_per_second: {rps}
  oob_domains: ["oob.example.test"]
  test_windows: {windows}
  prohibited: {prohibited}
in_scope:
  domains: ["*.shop.test"]
  ip_ranges: ["127.0.0.1/32", "192.0.2.0/24"]
out_of_scope:
  hosts: ["help.shop.test"]
  ip_ranges: ["192.0.2.250/32"]
autonomy:
  allowed_tiers: {allowed}
  autonomous_tiers: [0, 1]
  write_request_tier: 2
sandbox:
  declared: false
credentials:
  - name: account-a
    purpose: test account A
    location: env:HUNT_TEST_A
  - name: account-b
    purpose: test account B
    location: env:HUNT_TEST_B
"""


class Engagement:
    """A throwaway engagement directory with scope.yaml and an initialised hunt.db."""

    def __init__(self, eid: str = "EX-HUNT", rps: float = 10, windows: str = "[]", prohibited: str = "[]",
                 allowed: str = "[0, 1, 2]", init_db: bool = True) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hunt-tool-")
        self.path = Path(self.tmp.name) / eid
        self.path.mkdir()
        (self.path / "scope.yaml").write_text(
            SCOPE.format(eid=eid, ua=UA, rps=rps, windows=windows, prohibited=prohibited, allowed=allowed),
            encoding="utf-8")
        self.eid = eid
        if init_db:
            self.db("init", "--engagement-id", eid)

    def cleanup(self) -> None:
        self.tmp.cleanup()

    def db(self, *args: str, expect: int | None = 0, stdin: str | None = None) -> subprocess.CompletedProcess:
        return run(DB, self.path, *args, expect=expect, stdin=stdin)

    def tool(self, name: str, *args: str, expect: int | None = 0, stdin: str | None = None,
             env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        return run(HUNT / f"{name}.py", self.path, *args, expect=expect, stdin=stdin, env=env)

    def query(self, sql: str) -> list[dict]:
        import json
        proc = self.db("--json", "query", sql)
        return json.loads(proc.stdout)


class InProcess:
    """Call a tool's main() in this process with a clean environment, and optionally let the gate see it.

    The traffic-sending tools refuse to send until hooks/secagents_gate.py
    GATED_SCRIPTS lists them (an operator change). gated() adds them for the
    duration of a test only, so the sending path can be tested before that.
    """

    PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy")

    def __init__(self, env: dict[str, str] | None = None) -> None:
        self.old = dict(os.environ)
        for k in self.PROXY_VARS:
            os.environ.pop(k, None)
        os.environ.update({"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost", **(env or {})})

    def restore(self) -> None:
        os.environ.clear()
        os.environ.update(self.old)

    @staticmethod
    def call(main, args: list[str]) -> tuple[int, str, str]:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(list(args))
        return rc, out.getvalue(), err.getvalue()

    @staticmethod
    def gated(*names: str):
        from unittest import mock
        sys.path.insert(0, str(REPO / "hooks"))
        import secagents_gate as gate
        return mock.patch.dict(gate.GATED_SCRIPTS, {n: {"check", "-h", "--help"} for n in names})


def run(script: Path, eng: Path, *args: str, expect: int | None = 0, stdin: str | None = None,
        env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run([sys.executable, str(script), "--engagement-dir", str(eng), *args], capture_output=True,
                          text=True, encoding="utf-8", input=stdin, cwd=str(REPO),
                          env={**os.environ, "PYTHONIOENCODING": "utf-8", **(env or {})}, timeout=120)
    if expect is not None and proc.returncode != expect:
        raise AssertionError(f"{script.name} {' '.join(args)} exited {proc.returncode} (expected {expect})\n"
                             f"{proc.stdout}\n{proc.stderr}")
    return proc
