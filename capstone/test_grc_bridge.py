"""Integration tests for the CNC 418 <-> CNC 419 GRC bridge."""

from __future__ import annotations

import json
import threading
import unittest
from pathlib import Path

from capstone.grc_client import (
    _http_json,
    build_task_priority_brief,
    fetch_asset_profiles,
    post_findings,
    prioritize_assets,
)
from capstone.mock_grc_server import create_server

ASSETS_PATH = Path(__file__).parent / "mocks" / "assets_profile.json"
TASK2_BUNDLE_PATH = Path(__file__).parent / "exports" / "task2-findings.json"


class TestGRCBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.state = create_server("127.0.0.1", 0, ASSETS_PATH)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_fetch_and_prioritize_assets(self) -> None:
        assets = fetch_asset_profiles(self.base_url, exercise_run_id="EX-2026-PL-001")
        self.assertEqual(len(assets), 4)
        self.assertEqual(assets[0]["asset_id"], "pl-store-vulnerable")
        self.assertEqual(assets[0]["criticality_tier"], "critical")
        self.assertEqual(assets[-1]["asset_id"], "pl-docs-portal-low")

        brief = build_task_priority_brief(assets, "EX-2026-PL-001")
        self.assertIn("[CRITICAL] pl-store-vulnerable", brief)
        self.assertIn("MTD: 30m", brief)
        self.assertIn("Egypt PDPL", brief)

    def test_post_findings_and_idempotency(self) -> None:
        bundle = json.loads(TASK2_BUNDLE_PATH.read_text(encoding="utf-8"))
        first = post_findings(self.base_url, bundle)
        self.assertEqual(first["total"], 6)
        self.assertEqual(first["counts"]["accepted"], 6)
        self.assertEqual(first["counts"]["duplicate"], 0)
        self.assertEqual(first["counts"]["rejected"], 0)

        # Sending the exact same bundle a second time must be idempotent.
        second = post_findings(self.base_url, bundle)
        self.assertEqual(second["counts"]["accepted"], 0)
        self.assertEqual(second["counts"]["duplicate"], 6)
        self.assertEqual(second["counts"]["rejected"], 0)

        status, summary = _http_json("GET", f"{self.base_url}/api/v1/findings")
        self.assertEqual(status, 200)
        self.assertEqual(summary["total_findings"], 6)
        self.assertEqual(summary["multi_step_chains"], 6)
        self.assertIn("pl-store-vulnerable", summary["risk_score_by_asset"])
        self.assertGreater(summary["risk_score_by_asset"]["pl-store-vulnerable"], 40.0)

    def test_reject_malformed_finding_payload(self) -> None:
        code, body = _http_json(
            "POST",
            f"{self.base_url}/api/v1/findings",
            payload={"finding_id": "BAD-1"},
        )
        self.assertEqual(code, 400)
        self.assertIn("missing required field", body["error"])

    def test_prioritize_tie_break_on_mtd(self) -> None:
        sample = [
            {
                "asset_id": "slow-high",
                "ip_or_url": "http://172.27.0.2:8000",
                "criticality_tier": "high",
                "mtd_minutes": 180,
                "rpo_minutes": 10,
                "applicable_standards": ["ISO/IEC 27001"],
            },
            {
                "asset_id": "fast-high",
                "ip_or_url": "http://172.27.0.3:8000",
                "criticality_tier": "high",
                "mtd_minutes": 15,
                "rpo_minutes": 5,
                "applicable_standards": ["ISO/IEC 27001"],
            },
        ]
        ordered = prioritize_assets(sample)
        self.assertEqual([a["asset_id"] for a in ordered], ["fast-high", "slow-high"])


if __name__ == "__main__":
    unittest.main()
