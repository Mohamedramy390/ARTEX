"""Unit tests for the Domain 4 Mobile Backend API lab (V11-V13 + control)."""

from __future__ import annotations

import base64
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server as mobile_server  # noqa: E402


class TestMobileLab(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = mobile_server.create_server("127.0.0.1", 0)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        hdrs = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), json.loads(exc.read().decode("utf-8"))

    def test_v11_bola_vulnerable_vs_control(self) -> None:
        # Vulnerable: alice reads bob's order PL-202.
        st, _, login = self._req("POST", "/v1/mobile/login", {"username": "alice", "password": "Alice-Demo-Only-01!"})
        self.assertEqual(st, 200)
        st, _, order = self._req("GET", "/v1/mobile/orders/PL-202", headers={"Authorization": f"Bearer {login['token']}"})
        self.assertEqual(st, 200)
        self.assertEqual(order["owner"], "bob")

        # Control: alice cannot read bob's order PL-202.
        st, _, clogin = self._req("POST", "/control/v1/session", {"username": "alice", "password": "Alice-Demo-Only-01!"})
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/control/v1/orders/PL-202", headers={"Authorization": f"Bearer {clogin['token']}"})
        self.assertEqual(st, 404)

    def test_v12_forged_unsigned_token_vulnerable_vs_control(self) -> None:
        forged = base64.urlsafe_b64encode(b'{"sub":"staff","role":"staff"}').decode().rstrip("=")
        st, _, orders = self._req("GET", "/v1/mobile/orders", headers={"Authorization": f"Bearer {forged}"})
        self.assertEqual(st, 200)
        self.assertEqual(len(orders["orders"]), 3)

        st, _, _ = self._req("GET", "/control/v1/orders", headers={"Authorization": f"Bearer {forged}"})
        self.assertEqual(st, 401)

    def test_v13_exposed_debug_endpoint(self) -> None:
        st, headers, dbg = self._req("GET", "/v1/mobile/internal/debug", headers={"X-Exercise-Run-ID": "EX-MOB-01"})
        self.assertEqual(st, 200)
        self.assertEqual(headers.get("X-Exercise-Run-ID"), "EX-MOB-01")
        self.assertIn("PL-SYNTHETIC-MOBILE-DEBUG-418", dbg["debug_flag"])

        st, _, _ = self._req("GET", "/control/v1/mobile/internal/debug")
        self.assertEqual(st, 401)

    def test_invalid_run_id_rejected(self) -> None:
        st, _, _ = self._req("GET", "/health", headers={"X-Exercise-Run-ID": "bad id!"})
        self.assertEqual(st, 400)


if __name__ == "__main__":
    unittest.main()
