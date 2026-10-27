"""Tests for scripts/hunt/jsmap.py. Fake data only (.test domains, made-up credential shapes)."""
from __future__ import annotations

import json
import unittest

from hunt_fixtures import Engagement

# Credential-shaped values built from parts so secret scanners do not flag this file.
FAKE_GOOGLE = "AI" + "za" + "Sy" + "F" * 33
FAKE_AWS = "AK" + "IA" + "EXAMPLEFAKE12345"

BUNDLE = """\
const API_BASE = "https://api.shop.test";
function load(order) {
  return fetch(`/api/v1/orders/${order.id}`, {method: "PATCH", body: JSON.stringify(order)});
}
axios.post("https://api.shop.test/v1/cart?coupon=1&ref=home");
xhr.open("PUT", "/v1/profile/:userId");
const addr = `${API_BASE}/v1/users/${userId}/addresses`;
params.append("include_deleted", "1");
const q = gql`query GetOrder($id: ID!) { order(id: $id) { id } }`;
fetch("https://help.shop.test/v1/tickets");
fetch("https://cdn.vendor.test/v1/assets");
const logo = "/static/logo.png";
const config = {apiKey: "%s", region: "us-east-1"};
const aws = "%s";
""" % (FAKE_GOOGLE, FAKE_AWS)

SOURCE_MAP = {
    "version": 3,
    "sources": ["src/api/invoices.ts"],
    "sourcesContent": ["export const getInvoice = (id: string) => http.get(`/v2/invoices/${id}`);\n"],
    "mappings": "",
}


class JsmapBase(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = Engagement()
        b = self.eng.path / "evidence" / "bundles"
        b.mkdir(parents=True)
        (b / "main.js").write_text(BUNDLE, encoding="utf-8")
        (b / "app.js.map").write_text(json.dumps(SOURCE_MAP), encoding="utf-8")

    def tearDown(self) -> None:
        self.eng.cleanup()

    def extract(self, *extra: str) -> dict:
        return json.loads(self.eng.tool("jsmap", "--json", "extract", "evidence/bundles", *extra).stdout)

    @staticmethod
    def route(result: dict, method: str, path: str) -> dict:
        found = [e for e in result["endpoints"] if e["method"] == method and e["path"] == path]
        if len(found) != 1:
            raise AssertionError(f"{method} {path} not found once in {[(e['method'], e['path']) for e in result['endpoints']]}")
        return found[0]


class TestExtract(JsmapBase):
    def test_routes_methods_and_object_ids(self) -> None:
        r = self.extract("--base-url", "https://www.shop.test")
        patch = self.route(r, "PATCH", "/api/v1/orders/{id}")
        self.assertEqual(patch["host"], "www.shop.test")
        self.assertEqual(patch["object_id_params"], ["id"])
        self.assertTrue(patch["sources"][0].startswith("evidence/bundles/main.js:3"))
        cart = self.route(r, "POST", "/v1/cart")
        self.assertEqual((cart["host"], cart["params"]), ("api.shop.test", ["coupon", "ref"]))
        self.assertEqual(self.route(r, "PUT", "/v1/profile/{userId}")["object_id_params"], ["userId"])
        self.assertEqual(self.route(r, "", "/v1/users/{userId}/addresses")["host"], "www.shop.test")
        self.assertIn("include_deleted", r["params"])
        self.assertIn({"kind": "query", "name": "GetOrder"}, r["graphql"])
        self.assertFalse(any("logo" in e["path"] for e in r["endpoints"]))

    def test_source_map_contents(self) -> None:
        r = self.extract("--base-url", "https://api.shop.test")
        inv = self.route(r, "GET", "/v2/invoices/{id}")
        self.assertIn("app.js.map:src/api/invoices.ts:1", inv["sources"][0])

    def test_relative_routes_need_base(self) -> None:
        r = self.extract()
        self.assertIsNone(self.route(r, "PATCH", "/api/v1/orders/{id}")["host"])
        self.assertGreater(r["unhosted_routes"], 0)

    def test_scope_classification(self) -> None:
        r = self.extract()
        self.assertEqual(r["hosts"]["api.shop.test"], "in")
        self.assertEqual(r["hosts"]["help.shop.test"], "out")
        self.assertEqual(r["hosts"]["cdn.vendor.test"], "undeclared")

    def test_secret_locations_never_values(self) -> None:
        proc = self.eng.tool("jsmap", "--json", "extract", "evidence/bundles")
        self.assertNotIn(FAKE_GOOGLE, proc.stdout)
        self.assertNotIn(FAKE_AWS, proc.stdout)
        secrets = json.loads(proc.stdout)["secrets"]
        types = {s["type"] for s in secrets}
        self.assertTrue({"google-api-key", "aws-access-key-id"} <= types)
        g = next(s for s in secrets if s["type"] == "google-api-key")
        self.assertEqual(g["length"], len(FAKE_GOOGLE))
        self.assertTrue(g["source"].startswith("evidence/bundles/main.js:"))


class TestWrite(JsmapBase):
    def test_write_in_scope_only(self) -> None:
        self.extract("--base-url", "https://www.shop.test", "--write")
        eps = self.eng.query("SELECT a.host, e.method, e.path, e.object_id_params, e.notes FROM endpoints e "
                             "JOIN assets a ON a.id = e.asset_id")
        hosts = {e["host"] for e in eps}
        self.assertEqual(hosts, {"api.shop.test", "www.shop.test"})
        assumed = [e for e in eps if e["path"] == "/v1/users/{userId}/addresses"][0]
        self.assertEqual(assumed["method"], "GET")
        self.assertIn("GET assumed", assumed["notes"])
        assets = {a["host"]: a["scope_status"] for a in self.eng.query("SELECT host, scope_status FROM assets")}
        self.assertEqual(assets["help.shop.test"], "out")
        self.assertEqual(assets["cdn.vendor.test"], "undeclared")
        notes = self.eng.query("SELECT body FROM notes WHERE topic = 'secret-location'")
        self.assertGreaterEqual(len(notes), 2)
        self.assertFalse(any(FAKE_GOOGLE in n["body"] or FAKE_AWS in n["body"] for n in notes))

    def test_dry_run_by_default(self) -> None:
        self.extract("--base-url", "https://www.shop.test")
        self.assertEqual(self.eng.query("SELECT COUNT(*) AS n FROM endpoints")[0]["n"], 0)


class TestRefusals(JsmapBase):
    def test_path_outside_engagement(self) -> None:
        proc = self.eng.tool("jsmap", "extract", str(self.eng.path.parent), expect=2)
        self.assertIn("outside the engagement directory", proc.stderr)

    def test_bad_base_url(self) -> None:
        proc = self.eng.tool("jsmap", "extract", "evidence/bundles", "--base-url", "api.shop.test", expect=2)
        self.assertIn("expected https://host", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
