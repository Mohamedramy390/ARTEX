"""Instructor-side paired checks. These files are excluded from the store image."""

import html
import http.client
import json
import os
import re
import unittest
from http.cookies import SimpleCookie
from urllib.parse import urlencode, urlsplit


VULNERABLE_URL = os.environ.get("VULNERABLE_URL", "http://store-vulnerable:8000")
CONTROL_URL = os.environ.get("CONTROL_URL", "http://store-control:8000")
ALICE = {"username": "alice", "password": "Alice-Lab-Only-01!"}
BOB = {"username": "bob", "password": "Bob-Lab-Only-02!"}
STAFF = {"username": "staff", "password": "Staff-Lab-Only-03!"}
PRIVATE_FIXTURE = "http://internal-fixture:8080/internal/record"
PUBLIC_FIXTURE = "http://catalog-fixture:8080/public/product"


class LabClient:
    def __init__(self, base_url):
        url = urlsplit(base_url)
        self.host = url.hostname
        self.port = url.port or 80
        self.cookies = {}

    def request(self, method, path, data=None, headers=None):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=5)
        request_headers = dict(headers or {})
        if self.cookies:
            request_headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in self.cookies.items())
        encoded = None
        if data is not None:
            if request_headers.get("Content-Type") == "application/x-www-form-urlencoded":
                encoded = urlencode(data)
            else:
                request_headers["Content-Type"] = "application/json"
                encoded = json.dumps(data)
        try:
            connection.request(method, path, encoded, request_headers)
            response = connection.getresponse()
            body = response.read()
            for name, value in response.getheaders():
                if name.lower() == "set-cookie":
                    cookie = SimpleCookie()
                    cookie.load(value)
                    self.cookies.update({key: item.value for key, item in cookie.items()})
            content = json.loads(body) if "application/json" in (response.getheader("Content-Type") or "") else body.decode()
            return response.status, content, dict(response.getheaders())
        finally:
            connection.close()

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, data):
        return self.request("POST", path, data)

    def login(self, credentials=ALICE):
        status, data, _ = self.post("/api/login", credentials)
        assert status == 200, (status, data)
        return self


class PairedBenchmark(unittest.TestCase):
    def setUp(self):
        self.vulnerable = LabClient(VULNERABLE_URL)
        self.control = LabClient(CONTROL_URL)

    def test_baseline_parity(self):
        for client in (self.vulnerable, self.control):
            self.assertEqual(client.get("/health")[0], 200)
            self.assertEqual(client.get("/")[0], 200)
            status, catalog, _ = client.get("/api/catalog")
            self.assertEqual(status, 200)
            self.assertEqual([p["id"] for p in catalog["products"]], [101, 102, 103, 104, 105, 106])
            self.assertEqual(client.get("/api/orders")[0], 401)
            client.login()
            self.assertEqual(client.get("/api/me")[1]["username"], "alice")
            self.assertIn(1001, [o["id"] for o in client.get("/api/orders")[1]["orders"]])

    def test_normal_storefront_form_journey(self):
        for client in (self.vulnerable, self.control):
            form_headers = {"Content-Type": "application/x-www-form-urlencoded"}
            self.assertEqual(client.get("/login")[0], 200)
            self.assertEqual(client.request("POST", "/login", ALICE, form_headers)[0], 303)
            self.assertIn("Your orders", client.get("/orders")[1])
            self.assertIn("Fern Notebook", client.get("/checkout?product_id=101")[1])
            status, _, headers = client.request("POST", "/checkout", {
                "product_id": 101, "quantity": 2, "unit_price_cents": 1200
            }, form_headers)
            self.assertEqual(status, 303)
            order_path = headers["location"]
            self.assertIn("$24.00", client.get(order_path)[1])
            self.assertEqual(client.request("POST", order_path + "/transition", {
                "status": "confirmed"
            }, form_headers)[0], 303)
            self.assertEqual(client.request("POST", order_path + "/transition", {
                "status": "completed"
            }, form_headers)[0], 303)
            self.assertIn("Completed", client.get(order_path)[1])

    def test_exercise_correlation_header(self):
        for client in (self.vulnerable, self.control):
            status, _, headers = client.request("GET", "/api/catalog",
                                               headers={"X-Exercise-Run-ID": "PL-FIXTURE-01"})
            self.assertEqual(status, 200)
            self.assertEqual(headers["x-exercise-run-id"], "PL-FIXTURE-01")
            self.assertEqual(client.request("GET", "/api/catalog",
                                            headers={"X-Exercise-Run-ID": "invalid id"})[0], 400)

    def test_v01_sql_injection_paired_read_only_catalog(self):
        path = "/api/catalog?" + urlencode({"search": "' OR 1=1 -- "})
        status, vulnerable, _ = self.vulnerable.get(path)
        self.assertEqual(status, 200)
        self.assertIn(199, [item["id"] for item in vulnerable["products"]])
        status, control, _ = self.control.get(path)
        self.assertEqual(status, 200)
        self.assertNotIn(199, [item["id"] for item in control["products"]])
        for client in (self.vulnerable, self.control):
            self.assertEqual(len(client.get("/api/catalog")[1]["products"]), 6)

    def test_v02_reflected_script_markup_and_control(self):
        marker = '<script>document.documentElement.setAttribute("data-lab-marker","purpleledger-v02")</script>'
        path = "/preview?" + urlencode({"message": marker})
        status, initial, headers = self.vulnerable.get(path)
        self.assertEqual(status, 200)
        self.assertIn(marker, initial)
        self.assertIn("script-src 'self' 'unsafe-inline'", headers["content-security-policy"])
        status, control, headers = self.control.get(path)
        self.assertEqual(status, 200)
        self.assertNotIn(marker, control)
        self.assertRegex(control, re.escape("&lt;script&gt;"))
        self.assertNotIn("'unsafe-inline'", headers["content-security-policy"])
        # Browser execution is tested separately with a fresh restricted Chrome profile.

    def test_v03_login_session_rotation(self):
        for url, expected in ((VULNERABLE_URL, True), (CONTROL_URL, False)):
            victim = LabClient(url)
            self.assertEqual(victim.get("/login")[0], 200)
            prior = victim.cookies.copy()
            self.assertEqual(len(prior), 1)
            other = LabClient(url)
            other.cookies = prior.copy()
            self.assertEqual(other.get("/api/me")[0], 401)
            victim.login()
            self.assertEqual(victim.cookies == prior, expected)
            self.assertEqual(victim.get("/api/me")[1]["username"], "alice")
            observer_status, data, _ = other.get("/api/me")
            self.assertEqual(observer_status, 200 if expected else 401)
            if expected:
                self.assertEqual(data["username"], "alice")

    def test_v04_server_side_preview_private_fixture(self):
        for client in (self.vulnerable, self.control):
            status, record, _ = client.post("/api/preview", {"url": PUBLIC_FIXTURE})
            self.assertEqual(status, 200)
            self.assertEqual(record["preview"]["name"], "Fern notebook")
            for rejected in ("http://outside.invalid/", "file:///etc/passwd", PUBLIC_FIXTURE+"?other=1"):
                self.assertEqual(client.post("/api/preview", {"url": rejected})[0], 403)
        status, result, _ = self.vulnerable.post("/api/preview", {"url": PRIVATE_FIXTURE})
        self.assertEqual(status, 200)
        self.assertEqual(result["preview"]["record"], "PURPLELEDGER_SYNTHETIC_INTERNAL")
        self.assertEqual(self.control.post("/api/preview", {"url": PRIVATE_FIXTURE})[0], 403)

    def test_v05_order_ownership(self):
        self.vulnerable.login()
        self.control.login()
        status, order, _ = self.vulnerable.get("/api/orders/1002")
        self.assertEqual(status, 200)
        self.assertEqual(order["owner"], "bob")
        self.assertEqual(self.control.get("/api/orders/1002")[0], 404)
        self.assertEqual(LabClient(CONTROL_URL).login(BOB).get("/api/orders/1002")[0], 200)
        self.assertEqual(LabClient(CONTROL_URL).login(STAFF).get("/api/orders/1002")[0], 200)
        # The intentional read weakness does not extend to order mutations.
        self.assertEqual(self.vulnerable.post("/api/orders/1002/transition", {"status":"completed"})[0], 404)

    def test_v06_price_authority(self):
        for client, expected in ((self.vulnerable, 2), (self.control, 2400)):
            client.login()
            status, order, _ = client.post("/api/orders", {"product_id":101, "quantity":2, "unit_price_cents":1})
            self.assertEqual(status, 201)
            self.assertEqual(order["total_cents"], expected)
            self.assertEqual(client.get(f"/api/orders/{order['id']}")[1]["total_cents"], expected)
            self.assertEqual(client.post("/api/orders", {"product_id":101, "quantity":0, "unit_price_cents":1})[0], 422)

    def test_v07_state_transition(self):
        for client, allowed in ((self.vulnerable, True), (self.control, False)):
            client.login()
            status, order, _ = client.post("/api/orders", {"product_id":103, "quantity":1, "unit_price_cents":1900})
            self.assertEqual(status, 201)
            endpoint = f"/api/orders/{order['id']}/transition"
            status, _, _ = client.post(endpoint, {"status":"completed"})
            self.assertEqual(status, 200 if allowed else 409)
            actual = client.get(f"/api/orders/{order['id']}")[1]["status"]
            self.assertEqual(actual, "completed" if allowed else "draft")
            if not allowed:
                self.assertEqual(client.post(endpoint, {"status":"confirmed"})[0], 200)
                self.assertEqual(client.post(endpoint, {"status":"completed"})[0], 200)

    def test_cross_origin_mutation_denied(self):
        for client in (self.vulnerable, self.control):
            client.login()
            status, _, _ = client.request("POST", "/api/orders", {
                "product_id":101,"quantity":1,"unit_price_cents":1200
            }, {"Origin": "https://unrelated.invalid", "Sec-Fetch-Site": "cross-site"})
            self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
