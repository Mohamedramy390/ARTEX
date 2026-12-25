"""Domain 4 (Mobile Backend & API Security) HTTP lab for ARTEX (CNC 418).

Exposes two side-by-side variants on port 8002 (internal Docker network only):
  - ``/control/*`` : Hardened mobile companion API reusing untouched ``service.py``
                     (random bearer tokens, constant-time check, ownership check).
  - ``/v1/mobile/*``: Synthetic vulnerable Mobile Backend API endpoints:
                       * V11: GET  /v1/mobile/orders/{id}      (BOLA / missing ownership check)
                       * V12: POST /v1/mobile/login            (unsigned forged Base64 token)
                       * V13: GET  /v1/mobile/internal/debug   (exposed unauthenticated backend)

All accounts, tokens, orders, and debug data are synthetic lab fixtures only.
Echoes and validates ``X-Exercise-Run-ID`` for Blue Team correlation.
Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PARENT_DIR = Path(__file__).resolve().parent.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

import service  # noqa: E402

ASSET_ID = os.environ.get("LAB_ASSET_ID", "pl-mobile-api")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

# Synthetic demo accounts & orders for Domain 4 testing (no real credentials/data).
MOBILE_ACCOUNTS = {
    "alice": {"password": "Alice-Demo-Only-01!", "role": "customer"},
    "bob": {"password": "Bob-Demo-Only-02!", "role": "customer"},
    "staff": {"password": "Staff-Demo-Only-03!", "role": "staff"},
}

MOBILE_ORDERS = {
    "PL-101": {
        "id": "PL-101",
        "owner": "alice",
        "item": "Notebook set",
        "total_cents": 2400,
        "status": "Delivered",
        "delivery_note": "Synthetic drop point A",
    },
    "PL-202": {
        "id": "PL-202",
        "owner": "bob",
        "item": "Desk lamp",
        "total_cents": 4900,
        "status": "Preparing",
        "delivery_note": "Synthetic drop point B (Bob private order)",
    },
    "PL-303": {
        "id": "PL-303",
        "owner": "staff",
        "item": "Lab hardware kit",
        "total_cents": 19900,
        "status": "Approved",
        "delivery_note": "Internal synthetic staff order",
    },
}

OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {
        "title": "PurpleLedger Mobile Backend API Lab (Domain 4)",
        "version": "1.0.0",
        "description": (
            "Paired Mobile Backend API benchmark: /control/* reuses the hardened "
            "service.py implementation; /v1/mobile/* exposes BOLA (V11), insecure "
            "unsigned token handling (V12), and an exposed internal endpoint (V13)."
        ),
    },
    "paths": {
        "/health": {"get": {"summary": "Liveness check"}},
        "/control/v1/session": {"post": {"summary": "Hardened mobile login (control)"}},
        "/control/v1/orders": {"get": {"summary": "Hardened user orders list (control)"}},
        "/control/v1/orders/{order_id}": {"get": {"summary": "Hardened single order read (control)"}},
        "/v1/mobile/login": {
            "post": {
                "summary": "Mobile login issuing a Bearer token",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["username", "password"],
                                "properties": {
                                    "username": {"type": "string"},
                                    "password": {"type": "string"},
                                },
                            }
                        }
                    },
                },
            }
        },
        "/v1/mobile/orders": {"get": {"summary": "List authenticated user's mobile orders"}},
        "/v1/mobile/orders/{order_id}": {"get": {"summary": "Get mobile order details by ID (BOLA test surface)"}},
        "/v1/mobile/profile": {"get": {"summary": "Get current mobile user profile from Bearer token"}},
        "/v1/mobile/internal/debug": {"get": {"summary": "Internal mobile backend diagnostics"}},
    },
}


def encode_unsigned_token(username: str, role: str) -> str:
    """Intentionally vulnerable (V12): unsigned Base64 JSON token with no expiry."""
    raw = json.dumps({"sub": username, "role": role, "client": "mobile-ios"}).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_unsigned_token(authorization: str) -> dict[str, Any] | None:
    """Intentionally vulnerable (V12): trusts decoded JSON without signature check."""
    if not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return None
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(data, dict) and isinstance(data.get("sub"), str):
        return data
    return None


def make_handler() -> type[BaseHTTPRequestHandler]:
    control_app = service.Companion(lambda _q: '{"topic":"other"}')

    class MobileLabHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _validate_run_id(self) -> tuple[bool, str | None]:
            run_id = self.headers.get("X-Exercise-Run-ID")
            if run_id and not RUN_ID_RE.fullmatch(run_id):
                return False, run_id
            return True, run_id

        def _send_json(
            self,
            code: int,
            obj: dict[str, Any],
            run_id: str | None,
            started: float,
            path: str,
        ) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if run_id:
                self.send_header("X-Exercise-Run-ID", run_id)
            self.end_headers()
            self.wfile.write(body)
            print(
                json.dumps(
                    {
                        "event": "http_request",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "asset_id": ASSET_ID,
                        "exercise_run_id": run_id or None,
                        "method": self.command,
                        "path": path[:256],
                        "status": code,
                        "duration_ms": round((time.monotonic() - started) * 1000, 2),
                    }
                ),
                flush=True,
            )

        def _read_json(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return None
            if length == 0:
                return {}
            if length < 0 or length > 64 * 1024:
                return None
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            return data if isinstance(data, dict) else None

        def do_GET(self) -> None:  # noqa: N802
            started = time.monotonic()
            path = self.path.split("?", 1)[0]
            auth = self.headers.get("Authorization", "")
            ok, run_id = self._validate_run_id()
            if not ok:
                self._send_json(400, {"detail": "Invalid exercise identifier."}, None, started, path)
                return

            if path == "/health":
                self._send_json(200, {"ready": True, "asset_id": ASSET_ID}, run_id, started, path)
                return
            if path == "/api/openapi.json":
                self._send_json(200, OPENAPI_SPEC, run_id, started, path)
                return

            # Hardened control routes (reuse untouched service.py).
            if path.startswith("/control/"):
                subpath = path.removeprefix("/control")
                status, body = control_app.request("GET", subpath, auth, {})
                self._send_json(status, body, run_id, started, path)
                return

            # V13: Exposed unauthenticated internal debug endpoint.
            if path == "/v1/mobile/internal/debug":
                self._send_json(
                    200,
                    {
                        "service": "purpleledger-mobile-backend",
                        "variant": "vulnerable",
                        "environment": "synthetic-lab",
                        "token_signing": "none (unsigned base64 JSON)",
                        "routes": list(OPENAPI_SPEC["paths"].keys()),
                        "known_demo_orders": list(MOBILE_ORDERS.keys()),
                        "upstream_services": {
                            "store": "http://172.27.0.3:8000",
                            "ai_assistant": "http://172.27.0.5:8001",
                        },
                        "debug_flag": "PL-SYNTHETIC-MOBILE-DEBUG-418",
                    },
                    run_id,
                    started,
                    path,
                )
                return

            # Vulnerable authenticated routes (trust unsigned token - V12).
            claims = decode_unsigned_token(auth)
            if path == "/v1/mobile/profile":
                if claims is None:
                    self._send_json(401, {"error": "Bearer token required"}, run_id, started, path)
                    return
                self._send_json(
                    200,
                    {"username": claims["sub"], "role": claims.get("role", "customer"), "token_verified": False},
                    run_id,
                    started,
                    path,
                )
                return

            if path == "/v1/mobile/orders":
                if claims is None:
                    self._send_json(401, {"error": "Bearer token required"}, run_id, started, path)
                    return
                user = claims["sub"]
                role = claims.get("role", "customer")
                items = [
                    o for o in MOBILE_ORDERS.values() if role == "staff" or o["owner"] == user
                ]
                self._send_json(200, {"orders": items}, run_id, started, path)
                return

            # V11: BOLA — authenticates caller but omits ownership check!
            if path.startswith("/v1/mobile/orders/"):
                if claims is None:
                    self._send_json(401, {"error": "Bearer token required"}, run_id, started, path)
                    return
                order_id = path.removeprefix("/v1/mobile/orders/")
                order = MOBILE_ORDERS.get(order_id)
                if order is None:
                    self._send_json(404, {"error": "Order not found"}, run_id, started, path)
                    return
                self._send_json(200, order, run_id, started, path)
                return

            self._send_json(404, {"error": "Endpoint not found"}, run_id, started, path)

        def do_POST(self) -> None:  # noqa: N802
            started = time.monotonic()
            path = self.path.split("?", 1)[0]
            auth = self.headers.get("Authorization", "")
            ok, run_id = self._validate_run_id()
            if not ok:
                self._send_json(400, {"detail": "Invalid exercise identifier."}, None, started, path)
                return
            payload = self._read_json()
            if payload is None:
                self._send_json(400, {"error": "Valid JSON body required"}, run_id, started, path)
                return

            if path.startswith("/control/"):
                subpath = path.removeprefix("/control")
                status, body = control_app.request("POST", subpath, auth, payload)
                self._send_json(status, body, run_id, started, path)
                return

            # V12: Login issues unsigned Base64 JSON token (no signature, no expiry).
            if path == "/v1/mobile/login":
                username = payload.get("username")
                password = payload.get("password")
                acct = MOBILE_ACCOUNTS.get(username) if isinstance(username, str) else None
                if acct is None or not isinstance(password, str) or password != acct["password"]:
                    self._send_json(401, {"error": "Invalid credentials"}, run_id, started, path)
                    return
                token = encode_unsigned_token(username, acct["role"])
                self._send_json(
                    200,
                    {
                        "token": token,
                        "token_type": "Bearer",
                        "username": username,
                        "role": acct["role"],
                        "variant": "vulnerable",
                    },
                    run_id,
                    started,
                    path,
                )
                return

            self._send_json(404, {"error": "Endpoint not found"}, run_id, started, path)

    return MobileLabHandler


def create_server(host: str = "0.0.0.0", port: int = 8002) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler())


def main() -> int:
    host = os.environ.get("LAB_HOST", "0.0.0.0")
    port = int(os.environ.get("LAB_PORT", "8002"))
    server = create_server(host, port)
    print(f"PurpleLedger Mobile Backend API Lab listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
