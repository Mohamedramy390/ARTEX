#!/usr/bin/env python3
"""Lightweight mock CNC 419 GRC server for testing and demos.

Implements:
  - ``GET  /api/v1/health``         -> liveness probe
  - ``GET  /api/v1/assets/profile`` -> serves synthetic asset criticality profiles
  - ``POST /api/v1/findings``       -> validates & ingests CNC 418 findings idempotently
  - ``GET  /api/v1/findings``       -> returns stored findings + per-asset risk summary

Duplicate ``finding_id`` submissions return HTTP 200 with ``"duplicate": true``
so repeated retries never corrupt the enterprise risk register.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from capstone.grc_client import validate_finding_payload

SEVERITY_SCORE = {
    "critical": 10.0,
    "high": 8.0,
    "medium": 5.0,
    "low": 2.5,
    "info": 1.0,
}


class MockGRCState:
    """Thread-safe in-memory store with optional JSONL audit persistence."""

    def __init__(self, assets_path: Path, audit_log: Path | None = None) -> None:
        self.assets_data = json.loads(assets_path.read_text(encoding="utf-8"))
        self.audit_log = audit_log
        self.lock = threading.Lock()
        self.findings_by_id: dict[str, dict[str, Any]] = {}

    def ingest_finding(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        validate_finding_payload(payload)
        fid = str(payload["finding_id"])
        with self.lock:
            if fid in self.findings_by_id:
                return 200, {
                    "status": "ok",
                    "duplicate": True,
                    "finding_id": fid,
                    "total_findings": len(self.findings_by_id),
                }
            record = dict(payload)
            record["ingested_at"] = datetime.now(timezone.utc).isoformat()
            self.findings_by_id[fid] = record
            if self.audit_log:
                self.audit_log.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            total = len(self.findings_by_id)
        return 201, {
            "status": "accepted",
            "duplicate": False,
            "finding_id": fid,
            "total_findings": total,
        }

    def list_findings(self) -> dict[str, Any]:
        with self.lock:
            items = list(self.findings_by_id.values())
        risk_by_asset: dict[str, float] = {}
        chain_count = 0
        for item in items:
            asset = str(item.get("target_asset", "unknown"))
            sev = str(item.get("severity", "medium")).lower()
            score = SEVERITY_SCORE.get(sev, 5.0)
            if item.get("chain", {}).get("parent_finding_id"):
                score += 2.0  # escalated multi-step chain raises inherent risk
            risk_by_asset[asset] = round(risk_by_asset.get(asset, 0.0) + score, 2)
            if item.get("chain", {}).get("is_multi_step"):
                chain_count += 1
        return {
            "total_findings": len(items),
            "multi_step_chains": chain_count,
            "risk_score_by_asset": risk_by_asset,
            "findings": items,
        }


def make_handler(state: MockGRCState) -> type[BaseHTTPRequestHandler]:
    class MockGRCHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep server output concise and structured during demos/tests.
            sys.stderr.write(f"[mock-grc] {self.address_string()} - {fmt % args}\n")

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/v1/health":
                self._send_json(200, {"ok": True, "service": "mock-cnc419-grc"})
                return
            if path == "/api/v1/assets/profile":
                self._send_json(200, state.assets_data)
                return
            if path == "/api/v1/findings":
                self._send_json(200, state.list_findings())
                return
            self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/api/v1/findings":
                self._send_json(404, {"error": f"Unknown endpoint: {path}"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > 2 * 1024 * 1024:
                self._send_json(400, {"error": "Invalid Content-Length (1..2MB required)"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": f"Invalid JSON body: {exc}"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "JSON object expected"})
                return
            try:
                code, resp = state.ingest_finding(payload)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(code, resp)

    return MockGRCHandler


def create_server(
    host: str,
    port: int,
    assets_path: Path,
    audit_log: Path | None = None,
) -> tuple[ThreadingHTTPServer, MockGRCState]:
    state = MockGRCState(assets_path=assets_path, audit_log=audit_log)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    return server, state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the mock CNC 419 GRC API server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument(
        "--assets",
        type=Path,
        default=Path("capstone/mocks/assets_profile.json"),
    )
    parser.add_argument("--audit-log", type=Path, help="Optional JSONL log for ingested findings")
    args = parser.parse_args(argv)

    server, _ = create_server(args.host, args.port, args.assets, args.audit_log)
    print(f"Mock CNC 419 GRC server listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
