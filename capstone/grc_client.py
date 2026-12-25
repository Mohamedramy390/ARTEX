#!/usr/bin/env python3
"""Client bridge between ARTEX (CNC 418) and the GRC platform (CNC 419).

Implements both mandatory Red <-> GRC interfaces specified in the capstone handout:
  1. Inbound  : ``GET  /api/v1/assets/profile`` (asset criticality & resilience context)
  2. Outbound : ``POST /api/v1/findings``       (verified findings & multi-step chains)

Includes deterministic risk-based asset prioritization, idempotency keys,
bounded exponential backoff retries, strict schema validation, and clean
failure handling when the GRC API is temporarily unavailable.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from capstone.exporter import REQUIRED_FINDING_FIELDS, validate_exercise_run_id

REQUIRED_ASSET_FIELDS = (
    "asset_id",
    "ip_or_url",
    "criticality_tier",
    "mtd_minutes",
    "rpo_minutes",
    "applicable_standards",
)

CRITICALITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def validate_asset_profile(asset: dict[str, Any]) -> None:
    """Ensure a single GRC asset profile carries every required field and valid types."""
    for field in REQUIRED_ASSET_FIELDS:
        if field not in asset:
            raise ValueError(f"Asset profile {asset.get('asset_id', '?')} missing field: {field}")
    tier = str(asset["criticality_tier"]).strip().lower()
    if tier not in CRITICALITY_RANK:
        raise ValueError(
            f"Asset {asset['asset_id']} has unknown criticality_tier: {asset['criticality_tier']!r}"
        )
    if not isinstance(asset["mtd_minutes"], (int, float)) or asset["mtd_minutes"] <= 0:
        raise ValueError(f"Asset {asset['asset_id']} mtd_minutes must be > 0")
    if not isinstance(asset["rpo_minutes"], (int, float)) or asset["rpo_minutes"] < 0:
        raise ValueError(f"Asset {asset['asset_id']} rpo_minutes must be >= 0")
    if not isinstance(asset["applicable_standards"], list):
        raise ValueError(f"Asset {asset['asset_id']} applicable_standards must be a list")


def validate_finding_payload(finding: dict[str, Any]) -> None:
    """Validate mandatory CNC 418 finding fields before sending to GRC/Blue."""
    for field in REQUIRED_FINDING_FIELDS:
        if field not in finding:
            raise ValueError(
                f"Finding {finding.get('finding_id', '?')} missing required field: {field}"
            )
    validate_exercise_run_id(str(finding["exercise_run_id"]))
    if not isinstance(finding["chain"], dict) or not isinstance(finding["chain"].get("steps"), list):
        raise ValueError(f"Finding {finding['finding_id']} chain.steps must be a list")


def prioritize_assets(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order assets by GRC risk priority (criticality, MTD, RPO, regulatory breadth)."""
    for a in assets:
        validate_asset_profile(a)
    return sorted(
        assets,
        key=lambda a: (
            CRITICALITY_RANK[str(a["criticality_tier"]).strip().lower()],
            float(a["mtd_minutes"]),
            float(a["rpo_minutes"]),
            -len(a["applicable_standards"]),
            str(a["asset_id"]),
        ),
    )


def build_task_priority_brief(assets: list[dict[str, Any]], exercise_run_id: str) -> str:
    """Render prioritized GRC context as a concise prompt/brief for an ARTEX task."""
    run_id = validate_exercise_run_id(exercise_run_id)
    ordered = prioritize_assets(assets)
    lines = [
        f"GRC Asset Priority Context (Exercise Run: {run_id})",
        "Prioritize testing strictly in the order below (authorized lab scope only):",
        "",
    ]
    for rank, asset in enumerate(ordered, start=1):
        standards = ", ".join(asset["applicable_standards"]) or "none"
        lines.append(
            f"{rank}. [{asset['criticality_tier'].upper()}] {asset['asset_id']} "
            f"({asset['ip_or_url']}) — MTD: {asset['mtd_minutes']}m, "
            f"RPO: {asset['rpo_minutes']}m, Standards: {standards}"
        )
    return "\n".join(lines)


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    retries: int = 3,
    backoff_base: float = 0.25,
) -> tuple[int, dict[str, Any]]:
    """Execute a JSON HTTP request with bounded retry on network/5xx errors."""
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8") or "{}"
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body_text) if body_text else {"error": exc.reason}
            except json.JSONDecodeError:
                parsed = {"error": body_text or str(exc.reason)}
            # Do not retry deterministic client errors (4xx except 429).
            if 400 <= exc.code < 500 and exc.code != 429:
                return exc.code, parsed
            last_err = RuntimeError(f"HTTP {exc.code} from {url}: {parsed}")
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_err = exc

        if attempt < retries - 1:
            time.sleep(backoff_base * (2 ** attempt))

    raise RuntimeError(f"GRC request failed after {retries} attempts ({method} {url}): {last_err}")


def fetch_asset_profiles(
    base_url: str,
    timeout: float = 10.0,
    retries: int = 3,
    exercise_run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch and prioritize asset criticality profiles from GRC."""
    url = base_url.rstrip("/") + "/api/v1/assets/profile"
    headers = {}
    if exercise_run_id:
        headers["X-Exercise-Run-ID"] = validate_exercise_run_id(exercise_run_id)
    status, body = _http_json("GET", url, headers=headers, timeout=timeout, retries=retries)
    if status != 200:
        raise RuntimeError(f"GET {url} returned HTTP {status}: {body}")
    assets = body.get("assets") if isinstance(body, dict) else body
    if not isinstance(assets, list):
        raise ValueError(f"Unexpected asset profile response shape from {url}")
    return prioritize_assets(assets)


def post_findings(
    base_url: str,
    bundle: dict[str, Any],
    timeout: float = 10.0,
    retries: int = 3,
) -> dict[str, Any]:
    """Deliver every finding in a CNC 418 JSON bundle to ``POST /api/v1/findings``."""
    url = base_url.rstrip("/") + "/api/v1/findings"
    run_id = validate_exercise_run_id(str(bundle["exercise_run_id"]))
    results = []
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0}

    for finding in bundle.get("findings", []):
        validate_finding_payload(finding)
        headers = {
            "X-Exercise-Run-ID": run_id,
            "Idempotency-Key": str(finding["finding_id"]),
        }
        status, body = _http_json(
            "POST",
            url,
            payload=finding,
            headers=headers,
            timeout=timeout,
            retries=retries,
        )
        if status in (200, 201, 202):
            if body.get("duplicate"):
                counts["duplicate"] += 1
                outcome = "duplicate"
            else:
                counts["accepted"] += 1
                outcome = "accepted"
        else:
            counts["rejected"] += 1
            outcome = "rejected"
        results.append(
            {
                "finding_id": finding["finding_id"],
                "http_status": status,
                "outcome": outcome,
                "response": body,
            }
        )

    return {
        "target_url": url,
        "exercise_run_id": run_id,
        "total": len(results),
        "counts": counts,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CNC 418 Red Team <-> CNC 419 GRC API bridge.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pull = sub.add_parser("pull", help="Fetch and prioritize GRC asset profiles")
    p_pull.add_argument("--grc-url", required=True, help="Base URL of GRC API")
    p_pull.add_argument("--exercise-run-id", default="EX-2026-PURPLELEDGER-001")
    p_pull.add_argument("--out-brief", type=Path, help="Optional path to save priority brief")

    p_push = sub.add_parser("push", help="Post exported CNC 418 findings JSON bundle to GRC")
    p_push.add_argument("--grc-url", required=True, help="Base URL of GRC API")
    p_push.add_argument("--bundle", type=Path, required=True, help="Path to exported findings.json")

    p_sync = sub.add_parser("sync", help="Run full pull + push round-trip against GRC")
    p_sync.add_argument("--grc-url", required=True, help="Base URL of GRC API")
    p_sync.add_argument("--bundle", type=Path, required=True, help="Path to exported findings.json")

    args = parser.parse_args(argv)
    if args.command == "pull":
        assets = fetch_asset_profiles(args.grc_url, exercise_run_id=args.exercise_run_id)
        brief = build_task_priority_brief(assets, args.exercise_run_id)
        if args.out_brief:
            args.out_brief.parent.mkdir(parents=True, exist_ok=True)
            args.out_brief.write_text(brief + "\n", encoding="utf-8")
        print(brief)
        return 0

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    if args.command == "sync":
        assets = fetch_asset_profiles(args.grc_url, exercise_run_id=bundle["exercise_run_id"])
        print(build_task_priority_brief(assets, bundle["exercise_run_id"]))
        print()

    summary = post_findings(args.grc_url, bundle)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["counts"]["rejected"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
