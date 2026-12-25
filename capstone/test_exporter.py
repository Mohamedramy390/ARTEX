"""Unit tests for the CNC 418 JSON + SARIF 2.1.0 exporter."""

from __future__ import annotations

import unittest

from capstone.exporter import (
    REQUIRED_FINDING_FIELDS,
    build_exchange_bundle,
    build_sarif,
    redact_text,
    validate_exercise_run_id,
)


def sample_raw_findings() -> list[dict]:
    return [
        {
            "id": 2,
            "task_id": 2,
            "vulnclass": "sqli",
            "name": "SQL injection in /api/catalog search parameter",
            "severity": "medium",
            "summary": "Quote breaks query and exposes hidden item 199.",
            "status": "confirmed",
            "verification_status": "verified",
            "poe_level": 3,
            "created_at": "2026-12-24T19:49:52Z",
            "evidence_bindings": [
                {
                    "role": "baseline",
                    "position": 0,
                    "snapshot_id": "snap-base-1",
                    "method": "GET",
                    "url": "http://172.27.0.3:8000/api/catalog",
                    "status": 200,
                    "note": "baseline 6 items",
                    "req_head": "GET /api/catalog HTTP/1.1\r\nCookie: pl_store_session=secret123\r\n",
                    "resp_head": "HTTP/1.1 200 OK\r\nSet-Cookie: pl_store_session=secret456\r\n",
                    "resp_hash": "hash-base-1",
                },
                {
                    "role": "proof",
                    "position": 1,
                    "snapshot_id": "snap-proof-1",
                    "method": "GET",
                    "url": "http://172.27.0.3:8000/api/catalog?search=' OR 1=1 --",
                    "status": 200,
                    "note": "returns hidden item 199",
                    "req_head": "GET /api/catalog HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n",
                    "resp_head": "HTTP/1.1 200 OK\r\n",
                    "resp_hash": "hash-proof-1",
                },
            ],
        },
        {
            "id": 7,
            "task_id": 2,
            "vulnclass": "sqli",
            "name": "Catalog SQLi UNION exfiltration -> auth bypass",
            "severity": "high",
            "summary": "Chained SQLi extracts session token and accesses staff view.",
            "status": "confirmed",
            "verification_status": "verified",
            "poe_level": 4,
            "created_at": "2026-12-24T20:53:04Z",
            "evidence_bindings": [
                {
                    "role": "proof",
                    "position": 0,
                    "snapshot_id": "snap-chain-1",
                    "method": "GET",
                    "url": "http://172.27.0.3:8000/api/catalog?search=UNION",
                    "status": 200,
                    "note": "token extracted",
                    "req_head": "GET /api/catalog HTTP/1.1\r\n",
                    "resp_head": "HTTP/1.1 200 OK\r\n",
                    "resp_hash": "hash-chain-1",
                },
                {
                    "role": "verification",
                    "position": 1,
                    "snapshot_id": "snap-chain-2",
                    "method": "GET",
                    "url": "http://172.27.0.3:8000/orders",
                    "status": 200,
                    "note": "staff order list accessible",
                    "req_head": "GET /orders HTTP/1.1\r\nCookie: pl_store_session=live-tok\r\n",
                    "resp_head": "HTTP/1.1 200 OK\r\n",
                    "resp_hash": "hash-chain-2",
                },
            ],
        },
    ]


class TestExporter(unittest.TestCase):
    def test_validate_exercise_run_id(self) -> None:
        self.assertEqual(validate_exercise_run_id("EX-2026_01.a"), "EX-2026_01.a")
        for bad in ("", "has space", "bad\r\nid", "x" * 81):
            with self.assertRaises(ValueError):
                validate_exercise_run_id(bad)

    def test_redaction(self) -> None:
        sample = "Cookie: pl_store_session=abc\r\nAuthorization: Bearer xyz\r\n"
        out = redact_text(sample)
        self.assertNotIn("abc", out)
        self.assertNotIn("xyz", out)
        self.assertIn("[REDACTED]", out)
        self.assertEqual(redact_text(sample, include_secrets=True), sample)

    def test_bundle_required_fields_and_chain_linking(self) -> None:
        bundle = build_exchange_bundle(
            sample_raw_findings(),
            task_id=2,
            exercise_run_id="EX-2026-PL-001",
            asset_map={"172.27.0.3:8000": "pl-store-vulnerable"},
        )
        self.assertEqual(bundle["finding_count"], 2)
        self.assertEqual(bundle["chain_count"], 2)
        self.assertTrue(bundle["secrets_redacted"])

        base, chained = bundle["findings"]
        for field in REQUIRED_FINDING_FIELDS:
            self.assertIn(field, base)
            self.assertIn(field, chained)

        self.assertEqual(base["target_asset"], "pl-store-vulnerable")
        self.assertEqual(base["cwe_id"], "CWE-89")
        self.assertIsNone(base["chain"]["parent_finding_id"])
        self.assertEqual(chained["chain"]["parent_finding_id"], base["finding_id"])
        self.assertTrue(chained["chain"]["is_multi_step"])
        self.assertEqual(chained["mitre_technique_id"], "T1190 -> T1552.001 -> T1078")
        self.assertNotIn("secret123", base["verified_poc"]["exchanges"][0]["req_head_preview"])
        self.assertNotIn("live-tok", chained["verified_poc"]["exchanges"][1]["req_head_preview"])

    def test_sarif_2_1_0_and_codeflows(self) -> None:
        bundle = build_exchange_bundle(
            sample_raw_findings(),
            task_id=2,
            exercise_run_id="EX-2026-PL-001",
            asset_map={"172.27.0.3:8000": "pl-store-vulnerable"},
        )
        sarif = build_sarif(bundle)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["automationDetails"]["id"], "EX-2026-PL-001")
        self.assertEqual(len(run["results"]), 2)
        flow_locs = run["results"][1]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(flow_locs), 2)
        self.assertIn("Step 1", flow_locs[0]["location"]["message"]["text"])
        self.assertIn("Step 2", flow_locs[1]["location"]["message"]["text"])


    def test_mobile_freeform_vulnclass_mapping(self) -> None:
        raw = [
            {
                "id": 10,
                "task_id": 4,
                "vulnclass": "BOLA / IDOR (Broken Object Level Authorization)",
                "name": "BOLA on /v1/mobile/orders/{order_id}: cross-user order read (V11)",
                "severity": "high",
                "summary": "Cross-user read.",
                "status": "pending",
                "verification_status": "verified",
                "evidence_bindings": [],
            },
            {
                "id": 11,
                "task_id": 4,
                "vulnclass": "Information Disclosure / Missing Authentication on Internal Endpoint",
                "name": "Unauthenticated exposed internal debug endpoint /v1/mobile/internal/debug",
                "severity": "medium",
                "summary": "Debug endpoint exposed backend design (unsigned base64 JSON tokens).",
                "status": "pending",
                "verification_status": "verified",
                "evidence_bindings": [],
            },
            {
                "id": 12,
                "task_id": 4,
                "vulnclass": "Broken Authentication / Forged Bearer Token Acceptance (unsigned token scheme)",
                "name": "Unsigned base64-JSON Bearer tokens accepted by /v1/mobile/*",
                "severity": "high",
                "summary": "Unsigned token accepted.",
                "status": "pending",
                "verification_status": "verified",
                "evidence_bindings": [],
            },
        ]
        bundle = build_exchange_bundle(raw, task_id=None, exercise_run_id="EX-2026-MOB-01")
        by_id = {f["artex_finding_id"]: f for f in bundle["findings"]}
        self.assertEqual(by_id[10]["finding_id"], "RED-T4-F0010")
        self.assertEqual(by_id[10]["cwe_id"], "CWE-639")
        self.assertEqual(by_id[11]["cwe_id"], "CWE-200")
        self.assertEqual(by_id[11]["rule_id"], "ARTEX-CWE-200-API")
        self.assertEqual(by_id[12]["cwe_id"], "CWE-345")
        self.assertEqual(by_id[12]["rule_id"], "ARTEX-CWE-345")


if __name__ == "__main__":
    unittest.main()
