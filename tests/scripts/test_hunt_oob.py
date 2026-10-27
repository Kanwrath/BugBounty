"""Tests for scripts/hunt/oob.py. Fake data only: .test domains, RFC 5737 addresses, made-up interactions."""
from __future__ import annotations

import json
import unittest

from hunt_fixtures import Engagement

BASE = "c59e3crp82ke7bcnedq0.oob.example.test"


def interaction(full_id: str, protocol: str = "dns", remote: str = "192.0.2.53", raw: str = "") -> str:
    return json.dumps({"protocol": protocol, "unique-id": "c59e3crp82ke7bcnedq0", "full-id": full_id,
                       "q-type": "A" if protocol == "dns" else None, "raw-request": raw,
                       "remote-address": remote, "timestamp": "2026-10-27T10:00:00Z"}) + "\n"


class OobBase(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = Engagement()

    def tearDown(self) -> None:
        self.eng.cleanup()

    def oob(self, *args: str, expect: int = 0):
        proc = self.eng.tool("oob", "--json", *args, expect=expect)
        return json.loads(proc.stdout) if expect == 0 else proc.stderr

    def token(self) -> str:
        return self.oob("token", "--base", BASE, "--ref", "T-012/orders-3")["tokens"][0]["label"]


class TestToken(OobBase):
    def test_allocates_unique_labels(self) -> None:
        r = self.oob("token", "--base", BASE, "--ref", "T-012/orders-3", "--count", "3")
        labels = [t["label"] for t in r["tokens"]]
        self.assertEqual(len(set(labels)), 3)
        self.assertTrue(all(t["host"] == f"{t['label']}.{BASE}" for t in r["tokens"]))
        rows = self.eng.query("SELECT label, ref FROM oob_tokens")
        self.assertEqual({x["label"] for x in rows}, set(labels))

    def test_dry_run_allocates_nothing(self) -> None:
        r = self.oob("token", "--base", BASE, "--ref", "T-1", "--dry-run")
        self.assertFalse(r["written"])
        self.assertEqual(self.eng.query("SELECT COUNT(*) AS n FROM oob_tokens"), [{"n": 0}])

    def test_refuses_foreign_callback_host(self) -> None:
        err = self.oob("token", "--base", "abc.oob.vendor.test", "--ref", "T-1", expect=2)
        self.assertIn("not under roe.oob_domains", err)

    def test_refuses_without_oob_domains(self) -> None:
        scope = self.eng.path / "scope.yaml"
        scope.write_text(scope.read_text(encoding="utf-8").replace('  oob_domains: ["oob.example.test"]\n', ""),
                         encoding="utf-8")
        err = self.oob("token", "--base", BASE, "--ref", "T-1", expect=2)
        self.assertIn("roe.oob_domains is empty", err)

    def test_refuses_unknown_plan_and_bad_ref(self) -> None:
        err = self.oob("token", "--base", BASE, "--ref", "T-1", "--plan", "P-009", expect=2)
        self.assertIn("unknown plan P-009", err)
        err = self.oob("token", "--base", BASE, "--ref", "T-1; rm x", expect=2)
        self.assertIn("--ref", err)


class TestCommand(OobBase):
    def test_prints_polling_command_the_gate_allows(self) -> None:
        r = self.oob("command", "--server", "oob.example.test")
        self.assertTrue(r["command"].startswith("interactsh-client -server https://oob.example.test -json -o "))
        self.assertTrue(r["command"].endswith("-poll-interval 5"))
        self.assertEqual(r["gate"], "allow")  # Tier 1, own callback server, tier 1 autonomous

    def test_refuses_out_path_outside_engagement(self) -> None:
        err = self.oob("command", "--server", "oob.example.test", "--out", str(self.eng.path.parent / "x.jsonl"),
                       expect=2)
        self.assertIn("outside the engagement directory", err)


class TestIngest(OobBase):
    def test_correlates_and_reads_only_new_lines(self) -> None:
        label = self.token()
        f = self.eng.path / "oob" / "interactions.jsonl"
        f.parent.mkdir()
        f.write_text(interaction(f"{label}.c59e3crp82ke7bcnedq0")
                     + interaction(f"{label}.c59e3crp82ke7bcnedq0", "http", "198.51.100.7",
                                   f"GET / HTTP/1.1\r\nHost: {label}.{BASE}\r\n\r\n")
                     + interaction("unrelated.c59e3crp82ke7bcnedq0", remote="203.0.113.9"), encoding="utf-8")

        dry = self.oob("ingest", "--dry-run")
        self.assertEqual(len(dry["correlated"]), 2)
        self.assertEqual(self.eng.query(f"SELECT hits FROM oob_tokens WHERE label = '{label}'"), [{"hits": 0}])

        r = self.oob("ingest")
        self.assertEqual(r["new_lines"], 3)
        self.assertEqual([c["ref"] for c in r["correlated"]], ["T-012/orders-3", "T-012/orders-3"])
        self.assertEqual(len(r["uncorrelated"]), 1)
        self.assertEqual(self.eng.query(f"SELECT hits FROM oob_tokens WHERE label = '{label}'"), [{"hits": 2}])
        lines = (self.eng.path / "oob" / "correlations.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        events = self.eng.query("SELECT event FROM events WHERE event LIKE 'oob callback%'")
        self.assertEqual(len(events), 2)

        self.assertEqual(self.oob("ingest")["new_lines"], 0)
        with f.open("a", encoding="utf-8") as fh:
            fh.write(interaction(f"{label}.c59e3crp82ke7bcnedq0", remote="192.0.2.54"))
        r = self.oob("ingest")
        self.assertEqual((r["new_lines"], len(r["correlated"])), (1, 1))

    def test_missing_file(self) -> None:
        err = self.oob("ingest", expect=2)
        self.assertIn("not found", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
