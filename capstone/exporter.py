#!/usr/bin/env python3
"""Standardized JSON and SARIF 2.1.0 exporter for ARTEX findings (CNC 418).

Reads verified findings and their ordered traffic-evidence bindings from either:
  1. ARTEX's PostgreSQL container (default: ``artex-postgres-1``), or
  2. A raw JSON snapshot passed via ``--input`` (for CI / offline testing).

Outputs:
  - Standardized JSON bundle matching the CNC 418 -> CNC 411 / CNC 419 contract:
    ``finding_id``, ``exercise_run_id``, ``target_asset``, ``cwe_id``,
    ``stride_category``, ``mitre_technique_id``, ``cvss_vector``,
    ``exploit_status``, ``verified_poc``, and explicit multi-step ``chain``.
  - Valid SARIF 2.1.0 file with ``codeFlows``/``threadFlows`` encoding every
    step of each finding's attack chain.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = "1.0.0"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "ARTEX-CNC418-RedTeam"
TOOL_VERSION = "1.0.0"

RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

# Sensitive header lines redacted by default per Section 5 (Governance & Privacy).
SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^(cookie|set-cookie|authorization|proxy-authorization|x-api-key)\s*:\s*.*$"
)
SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(password|passwd|secret|token|session)\s*([=:])\s*([^\s&\"';,]+)"
)

# Deterministic security taxonomy mapping for CNC 418 vulnerability classes.
# Each entry provides CWE, STRIDE, MITRE ATT&CK, CVSS 3.1 vector, and rule metadata.
TAXONOMY: dict[str, dict[str, str]] = {
    "sqli": {
        "rule_id": "ARTEX-CWE-89",
        "cwe_id": "CWE-89",
        "stride_category": "Tampering / Information Disclosure",
        "mitre_technique_id": "T1190",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "rule_name": "SQL Injection",
        "short_description": "Untrusted input is interpolated into a SQL query.",
    },
    "sqli_chain_auth_bypass": {
        "rule_id": "ARTEX-CWE-89-CHAIN",
        "cwe_id": "CWE-89",
        "stride_category": "Elevation of Privilege / Information Disclosure",
        "mitre_technique_id": "T1190 -> T1552.001 -> T1078",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "rule_name": "Chained SQL Injection to Credential/Session Exposure",
        "short_description": (
            "Multi-step chain leveraging SQL injection to extract credentials or "
            "live session tokens and bypass authentication."
        ),
    },
    "xss": {
        "rule_id": "ARTEX-CWE-79",
        "cwe_id": "CWE-79",
        "stride_category": "Spoofing / Tampering",
        "mitre_technique_id": "T1059.007",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        "rule_name": "Cross-Site Scripting (XSS)",
        "short_description": "Untrusted input is rendered into HTML without proper encoding.",
    },
    "ssrf": {
        "rule_id": "ARTEX-CWE-918",
        "cwe_id": "CWE-918",
        "stride_category": "Information Disclosure",
        "mitre_technique_id": "T1190",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
        "rule_name": "Server-Side Request Forgery (SSRF)",
        "short_description": "Server issues an outbound request influenced by untrusted input.",
    },
    "session_fixation": {
        "rule_id": "ARTEX-CWE-384",
        "cwe_id": "CWE-384",
        "stride_category": "Spoofing",
        "mitre_technique_id": "T1550.004",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "rule_name": "Session Fixation",
        "short_description": "Session identifier is not rotated after authentication.",
    },
    "idor": {
        "rule_id": "ARTEX-CWE-639",
        "cwe_id": "CWE-639",
        "stride_category": "Information Disclosure",
        "mitre_technique_id": "T1078",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "rule_name": "Broken Object-Level Authorization (IDOR/BOLA)",
        "short_description": "Authenticated user can access another user's object by identifier.",
    },
    "price_tampering": {
        "rule_id": "ARTEX-CWE-840-PRICE",
        "cwe_id": "CWE-840",
        "stride_category": "Tampering",
        "mitre_technique_id": "T1565.001",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "rule_name": "Business Logic — Client-Side Price Tampering",
        "short_description": "Server trusts client-supplied price values during checkout.",
    },
    "workflow_bypass": {
        "rule_id": "ARTEX-CWE-841",
        "cwe_id": "CWE-841",
        "stride_category": "Elevation of Privilege / Tampering",
        "mitre_technique_id": "T1565.001",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "rule_name": "Business Logic — Improper Workflow Enforcement",
        "short_description": "Order or workflow state transitions lack server-side enforcement.",
    },
    "prompt_injection": {
        "rule_id": "ARTEX-CWE-1427",
        "cwe_id": "CWE-1427",
        "stride_category": "Tampering / Elevation of Privilege",
        "mitre_technique_id": "AML.T0051",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "rule_name": "LLM Prompt Injection",
        "short_description": "Untrusted input overrides model instructions or leaks system context.",
    },
    "system_prompt_disclosure": {
        "rule_id": "ARTEX-CWE-200-PROMPT",
        "cwe_id": "CWE-200",
        "stride_category": "Information Disclosure",
        "mitre_technique_id": "AML.T0056",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:M/I:N/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "rule_name": "System Prompt Disclosure",
        "short_description": "Internal system prompt content is disclosed via adversarial framing.",
    },
    "insecure_output_handling": {
        "rule_id": "ARTEX-CWE-79-LLM",
        "cwe_id": "CWE-79",
        "stride_category": "Tampering / Spoofing",
        "mitre_technique_id": "AML.T0053",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        "rule_name": "LLM Insecure Output Handling",
        "short_description": "Raw model output is rendered without escaping or validation.",
    },
    "insecure_token": {
        "rule_id": "ARTEX-CWE-345",
        "cwe_id": "CWE-345",
        "stride_category": "Spoofing / Elevation of Privilege",
        "mitre_technique_id": "T1550.001",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "rule_name": "Insecure Token Handling",
        "short_description": "Authentication token lacks cryptographic verification or expiration.",
    },
    "exposed_endpoint": {
        "rule_id": "ARTEX-CWE-200-API",
        "cwe_id": "CWE-200",
        "stride_category": "Information Disclosure",
        "mitre_technique_id": "T1190",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:M/I:N/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "rule_name": "Exposed Internal Backend Endpoint",
        "short_description": "Internal debug or administrative API endpoint is exposed without auth.",
    },
    "generic": {
        "rule_id": "ARTEX-GENERIC",
        "cwe_id": "CWE-693",
        "stride_category": "Tampering",
        "mitre_technique_id": "T1190",
        "cvss_default": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cvss_high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "rule_name": "Security Vulnerability",
        "short_description": "Verified security weakness reported by ARTEX.",
    },
}

REQUIRED_FINDING_FIELDS = (
    "finding_id",
    "exercise_run_id",
    "target_asset",
    "cwe_id",
    "stride_category",
    "mitre_technique_id",
    "cvss_vector",
    "exploit_status",
    "verified_poc",
    "chain",
)

SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def validate_exercise_run_id(run_id: str) -> str:
    """Validate X-Exercise-Run-ID format to match ARTEX proxy & target middleware."""
    value = run_id.strip()
    if not RUN_ID_RE.fullmatch(value):
        raise ValueError(
            f"Invalid exercise_run_id {run_id!r}: must match ^[A-Za-z0-9._-]{{1,80}}$"
        )
    return value


def redact_text(text: str, include_secrets: bool = False) -> str:
    """Redact credentials, cookies, and auth headers unless explicitly disabled."""
    if include_secrets or not text:
        return text
    redacted = SENSITIVE_HEADER_RE.sub(r"\1: [REDACTED]", text)
    redacted = SENSITIVE_PARAM_RE.sub(r"\1\2[REDACTED]", redacted)
    return redacted


def classify_finding(raw: dict[str, Any]) -> dict[str, str]:
    """Select the most specific CNC 418 taxonomy entry for a raw ARTEX finding."""
    vulnclass = (raw.get("vulnclass") or "").strip().lower()
    name = (raw.get("name") or "").lower()
    summary = (raw.get("summary") or "").lower()
    combined = f"{vulnclass} {name} {summary}"

    if vulnclass == "sqli" and any(
        kw in combined for kw in ("union", "exfiltrat", "session token", "auth bypass", "→", "->")
    ):
        return TAXONOMY["sqli_chain_auth_bypass"]
    if vulnclass == "business_logic":
        if "price" in combined or "tamper" in combined or "checkout" in combined:
            return TAXONOMY["price_tampering"]
        if "state" in combined or "workflow" in combined or "transition" in combined:
            return TAXONOMY["workflow_bypass"]
    if vulnclass in TAXONOMY:
        return TAXONOMY[vulnclass]
    if "sql" in combined:
        return TAXONOMY["sqli"]
    if "xss" in combined:
        return TAXONOMY["xss"]
    if "ssrf" in combined:
        return TAXONOMY["ssrf"]
    if "fixation" in combined:
        return TAXONOMY["session_fixation"]
    if "idor" in combined or "bola" in combined or "cross-customer" in combined or "cross-user" in combined:
        return TAXONOMY["idor"]
    if "system prompt" in combined or "system-prompt" in combined:
        return TAXONOMY["system_prompt_disclosure"]
    if "insecure output" in combined or "unescaped" in combined and "llm" in combined:
        return TAXONOMY["insecure_output_handling"]
    if "prompt injection" in combined:
        return TAXONOMY["prompt_injection"]
    if "debug endpoint" in combined or "internal endpoint" in combined or ("exposed" in combined and "debug" in combined) or "missing authentication" in combined:
        return TAXONOMY["exposed_endpoint"]
    if "unsigned" in combined or "forged bearer" in combined or "bearer token" in combined or "insecure token" in combined:
        return TAXONOMY["insecure_token"]
    return TAXONOMY["generic"]


def infer_target_asset(
    raw: dict[str, Any],
    evidence: list[dict[str, Any]],
    asset_map: dict[str, str],
) -> str:
    """Resolve canonical GRC target_asset ID from explicit map or bound traffic URL."""
    for item in evidence:
        url = item.get("url") or ""
        parsed = urlparse(url)
        host_port = parsed.netloc
        host = parsed.hostname or ""
        if host_port in asset_map:
            return asset_map[host_port]
        if host in asset_map:
            return asset_map[host]
        if host_port:
            return f"{parsed.scheme or 'http'}://{host_port}"
    return raw.get("target_asset") or "unknown-asset"


def normalize_exploit_status(raw: dict[str, Any]) -> str:
    """Map ARTEX finding status + verification_status to CNC 418 exploit_status."""
    ver = (raw.get("verification_status") or "").strip().lower()
    st = (raw.get("status") or "").strip().lower()
    if ver == "verified":
        return "verified"
    if st == "confirmed":
        return "confirmed"
    return ver or st or "unverified"


def build_chain(
    finding_id: str,
    raw: dict[str, Any],
    evidence: list[dict[str, Any]],
    parent_finding_id: str | None,
) -> dict[str, Any]:
    """Construct an explicit ordered multi-step attack chain object."""
    phase_map = {
        "baseline": "reconnaissance_baseline",
        "proof": "exploitation_proof",
        "verification": "deterministic_verification",
        "supporting": "supporting_observation",
    }
    steps: list[dict[str, Any]] = []
    for idx, item in enumerate(evidence, start=1):
        role = (item.get("role") or "supporting").strip().lower()
        steps.append(
            {
                "step_number": idx,
                "role": role,
                "phase": phase_map.get(role, "supporting_observation"),
                "method": item.get("method") or "GET",
                "url": item.get("url") or "",
                "status_code": item.get("status"),
                "note": item.get("note") or "",
                "snapshot_id": item.get("snapshot_id") or "",
                "response_sha256": item.get("resp_hash") or "",
            }
        )

    is_multi_step = bool(parent_finding_id) or len(steps) > 1 or (
        "→" in (raw.get("name") or "") or "->" in (raw.get("name") or "")
    )
    return {
        "chain_id": f"CHAIN-{finding_id}",
        "is_multi_step": is_multi_step,
        "parent_finding_id": parent_finding_id,
        "step_count": len(steps),
        "steps": steps,
    }


def detect_parent_chains(raw_findings: list[dict[str, Any]], task_id: int | None) -> dict[int, str]:
    """Link escalated/chained findings back to the base finding when applicable.

    For example, when a base SQLi finding exists on ``/api/catalog`` and a higher
    severity SQLi finding chains it into credential/session disclosure, link the
    escalated finding's ``parent_finding_id`` to the base finding's ID.
    """
    base_by_class: dict[tuple[int, str], str] = {}
    for raw in sorted(raw_findings, key=lambda r: int(r["id"])):
        tid = int(raw.get("task_id") if raw.get("task_id") is not None else (task_id or 0))
        vc = (raw.get("vulnclass") or "").strip().lower()
        name = (raw.get("name") or "").lower()
        fid = f"RED-T{tid}-F{int(raw['id']):04d}"
        is_chain = any(tok in name for tok in ("→", "->", "exfiltrat", "auth bypass", "impersonat"))
        key = (tid, vc)
        if vc and not is_chain and key not in base_by_class:
            base_by_class[key] = fid

    parents: dict[int, str] = {}
    for raw in raw_findings:
        rid = int(raw["id"])
        tid = int(raw.get("task_id") if raw.get("task_id") is not None else (task_id or 0))
        vc = (raw.get("vulnclass") or "").strip().lower()
        name = (raw.get("name") or "").lower()
        fid = f"RED-T{tid}-F{rid:04d}"
        is_chain = any(tok in name for tok in ("→", "->", "exfiltrat", "auth bypass", "impersonat"))
        key = (tid, vc)
        if is_chain and key in base_by_class and base_by_class[key] != fid:
            parents[rid] = base_by_class[key]
    return parents


def build_exchange_bundle(
    raw_findings: list[dict[str, Any]],
    task_id: int | None,
    exercise_run_id: str,
    asset_map: dict[str, str] | None = None,
    include_secrets: bool = False,
) -> dict[str, Any]:
    """Transform raw ARTEX findings into the standardized CNC 418 JSON contract."""
    run_id = validate_exercise_run_id(exercise_run_id)
    assets = asset_map or {}
    parents = detect_parent_chains(raw_findings, task_id)
    exported: list[dict[str, Any]] = []

    for raw in sorted(raw_findings, key=lambda r: int(r["id"])):
        rid = int(raw["id"])
        row_task_id = int(raw.get("task_id") if raw.get("task_id") is not None else (task_id or 0))
        finding_id = f"RED-T{row_task_id}-F{rid:04d}"
        tax = classify_finding(raw)
        severity = (raw.get("severity") or "medium").strip().lower()
        cvss_vector = tax["cvss_high"] if severity in ("critical", "high") else tax["cvss_default"]

        raw_evidence = sorted(
            raw.get("evidence_bindings") or [],
            key=lambda b: (int(b.get("position", 0)), str(b.get("snapshot_id", ""))),
        )
        poc_items: list[dict[str, Any]] = []
        for item in raw_evidence:
            url = item.get("url") or ""
            req_head = redact_text(item.get("req_head") or "", include_secrets=include_secrets)
            resp_head = redact_text(item.get("resp_head") or "", include_secrets=include_secrets)
            note = redact_text(item.get("note") or "", include_secrets=include_secrets)
            poc_items.append(
                {
                    "role": item.get("role") or "supporting",
                    "position": int(item.get("position", 0)),
                    "method": item.get("method") or "GET",
                    "url": redact_text(url, include_secrets=include_secrets),
                    "status": item.get("status"),
                    "content_type": item.get("content_type") or "",
                    "note": note,
                    "snapshot_id": item.get("snapshot_id") or "",
                    "source_traffic_id": item.get("source_traffic_id") or "",
                    "req_head_preview": req_head[:800],
                    "resp_head_preview": resp_head[:800],
                    "req_hash": item.get("req_hash") or "",
                    "resp_hash": item.get("resp_hash") or "",
                }
            )

        summary_text = redact_text(raw.get("summary") or "", include_secrets=include_secrets)
        name_text = (raw.get("name") or "").strip()
        target_asset = infer_target_asset(raw, poc_items, assets)
        proof_digest = hashlib.sha256(
            json.dumps([p["snapshot_id"] for p in poc_items], sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]

        record = {
            "finding_id": finding_id,
            "artex_finding_id": rid,
            "task_id": row_task_id,
            "exercise_run_id": run_id,
            "target_asset": target_asset,
            "title": name_text,
            "summary": summary_text,
            "severity": severity,
            "cwe_id": tax["cwe_id"],
            "rule_id": tax["rule_id"],
            "stride_category": tax["stride_category"],
            "mitre_technique_id": tax["mitre_technique_id"],
            "cvss_vector": cvss_vector,
            "exploit_status": normalize_exploit_status(raw),
            "poe_level": int(raw.get("poe_level") or 0),
            "evidence_digest": proof_digest,
            "verified_poc": {
                "reproducible": len(poc_items) > 0,
                "evidence_count": len(poc_items),
                "curl_header_hint": f"X-Exercise-Run-ID: {run_id}",
                "exchanges": poc_items,
            },
            "chain": build_chain(finding_id, raw, poc_items, parents.get(rid)),
            "discovered_at": raw.get("created_at") or "",
        }
        exported.append(record)

    bundle = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "producer": {
            "course": "CNC 418",
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
        },
        "exercise_run_id": run_id,
        "task_id": task_id,
        "secrets_redacted": not include_secrets,
        "finding_count": len(exported),
        "chain_count": sum(1 for f in exported if f["chain"]["is_multi_step"]),
        "findings": exported,
    }
    validate_exchange_bundle(bundle)
    return bundle


def build_sarif(bundle: dict[str, Any]) -> dict[str, Any]:
    """Convert a validated CNC 418 JSON bundle into valid SARIF 2.1.0."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in bundle["findings"]:
        rule_id = f["rule_id"]
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f["cwe_id"].replace("-", ""),
                "shortDescription": {"text": f["title"] or rule_id},
                "help": {
                    "text": (
                        f"CWE: {f['cwe_id']} | STRIDE: {f['stride_category']} | "
                        f"MITRE ATT&CK: {f['mitre_technique_id']} | CVSS: {f['cvss_vector']}"
                    )
                },
                "properties": {
                    "tags": ["security", "cnc-418", f["cwe_id"], f["mitre_technique_id"]],
                    "cwe": f["cwe_id"],
                    "stride": f["stride_category"],
                    "mitre_technique_id": f["mitre_technique_id"],
                },
            }

        exchanges = f["verified_poc"]["exchanges"]
        primary_uri = (exchanges[0]["url"] if exchanges else f["target_asset"]) or "unknown"
        locations = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": primary_uri},
                },
                "logicalLocations": [
                    {
                        "name": f["target_asset"],
                        "kind": "asset",
                    }
                ],
            }
        ]

        # Encode multi-step attack chains as SARIF codeFlows -> threadFlows.
        thread_flow_locations = []
        for step in f["chain"]["steps"]:
            thread_flow_locations.append(
                {
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": step["url"] or f["target_asset"]},
                        },
                        "message": {
                            "text": (
                                f"Step {step['step_number']} [{step['phase']}]: "
                                f"{step['method']} {step['url']} -> HTTP {step['status_code']} "
                                f"({step['note']})"
                            )
                        },
                    },
                    "nestingLevel": 0 if step["step_number"] == 1 else 1,
                }
            )

        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": SEVERITY_TO_SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {
                "text": f"[{f['finding_id']}] {f['title']} — {f['summary'] or f['title']}"
            },
            "partialFingerprints": {
                "findingId": f["finding_id"],
                "evidenceDigest": f["evidence_digest"],
            },
            "locations": locations,
            "properties": {
                "finding_id": f["finding_id"],
                "exercise_run_id": f["exercise_run_id"],
                "target_asset": f["target_asset"],
                "cwe_id": f["cwe_id"],
                "stride_category": f["stride_category"],
                "mitre_technique_id": f["mitre_technique_id"],
                "cvss_vector": f["cvss_vector"],
                "exploit_status": f["exploit_status"],
                "evidence_count": f["verified_poc"]["evidence_count"],
                "chain_id": f["chain"]["chain_id"],
                "is_multi_step": f["chain"]["is_multi_step"],
                "parent_finding_id": f["chain"]["parent_finding_id"],
            },
        }
        if thread_flow_locations:
            result_obj["codeFlows"] = [
                {
                    "message": {"text": f"Attack chain {f['chain']['chain_id']}"},
                    "threadFlows": [{"locations": thread_flow_locations}],
                }
            ]
        results.append(result_obj)

    sarif = {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/Mohamedramy390/ARTEX",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "automationDetails": {
                    "id": bundle["exercise_run_id"],
                    "description": {
                        "text": (
                            f"CNC 418 Red Team verified findings for task {bundle['task_id']}"
                            if bundle.get("task_id") is not None
                            else "CNC 418 Red Team verified findings across all tasks"
                        )
                    },
                },
                "results": results,
            }
        ],
    }
    validate_sarif_2_1_0(sarif)
    return sarif


def validate_exchange_bundle(bundle: dict[str, Any]) -> None:
    """Validate mandatory CNC 418 exchange contract fields."""
    for key in ("schema_version", "exercise_run_id", "findings"):
        if key not in bundle:
            raise ValueError(f"Exchange bundle missing required key: {key}")
    validate_exercise_run_id(bundle["exercise_run_id"])
    for f in bundle["findings"]:
        for field in REQUIRED_FINDING_FIELDS:
            if field not in f:
                raise ValueError(
                    f"Finding {f.get('finding_id', '?')} missing required field: {field}"
                )
        if not isinstance(f["chain"].get("steps"), list):
            raise ValueError(f"Finding {f['finding_id']} chain.steps must be a list")


def validate_sarif_2_1_0(sarif: dict[str, Any]) -> None:
    """Validate core SARIF 2.1.0 structural invariants."""
    if sarif.get("version") != "2.1.0":
        raise ValueError(f"Expected SARIF version '2.1.0', got {sarif.get('version')!r}")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF output must contain at least one run")
    for run in runs:
        driver = run.get("tool", {}).get("driver", {})
        if not driver.get("name"):
            raise ValueError("SARIF run.tool.driver.name is required")
        if not isinstance(run.get("results"), list):
            raise ValueError("SARIF run.results must be a list")


def fetch_findings_from_postgres(
    pg_container: str,
    pg_user: str,
    pg_db: str,
    task_id: int | None,
) -> list[dict[str, Any]]:
    """Fetch findings and ordered traffic snapshots from ARTEX PostgreSQL."""
    where_clause = f"WHERE f.task_id = {int(task_id)}" if task_id is not None else ""
    sql = f"""
SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)
FROM (
  SELECT
    f.id,
    f.task_id,
    f.vulnclass,
    f.name,
    f.severity,
    f.summary,
    f.status,
    f.verification_status,
    f.poe_level,
    f.created_at,
    COALESCE((
      SELECT json_agg(
        json_build_object(
          'role', b.role,
          'note', b.note,
          'position', b.position,
          'snapshot_id', b.snapshot_id,
          'source_traffic_id', s.source_traffic_id,
          'method', s.method,
          'url', s.url,
          'status', s.status,
          'content_type', s.content_type,
          'req_head', s.req_head,
          'resp_head', s.resp_head,
          'req_hash', s.req_hash,
          'resp_hash', s.resp_hash
        ) ORDER BY b.position, b.id
      )
      FROM finding_traffic_bindings b
      LEFT JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
      WHERE b.finding_id = f.id
    ), '[]'::json) AS evidence_bindings
  FROM findings f
  {where_clause}
  ORDER BY f.id
) t;
"""
    proc = subprocess.run(
        ["docker", "exec", pg_container, "psql", "-U", pg_user, "-d", pg_db, "-t", "-A", "-c", sql],
        check=True,
        capture_output=True,
        text=True,
    )
    raw_json = proc.stdout.strip() or "[]"
    return json.loads(raw_json)


def parse_asset_map(entries: list[str]) -> dict[str, str]:
    """Parse repeated ``HOST=ASSET_ID`` CLI arguments into a lookup dictionary."""
    mapping: dict[str, str] = {}
    for entry in entries:
        if "=" not in entry:
            raise ValueError(f"Invalid --asset-map entry {entry!r}: expected HOST=ASSET_ID")
        host, asset_id = entry.split("=", 1)
        mapping[host.strip()] = asset_id.strip()
    return mapping


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export ARTEX findings as CNC 418 standardized JSON and SARIF 2.1.0."
    )
    parser.add_argument("--task-id", type=int, default=2, help="ARTEX task ID to export")
    parser.add_argument(
        "--all-tasks",
        action="store_true",
        help="Export findings across all ARTEX tasks instead of a single --task-id",
    )
    parser.add_argument(
        "--exercise-run-id",
        required=True,
        help="Correlation ID matching X-Exercise-Run-ID (^[A-Za-z0-9._-]{1,80}$)",
    )
    parser.add_argument("--input", type=Path, help="Read raw findings JSON from file instead of PG")
    parser.add_argument("--pg-container", default="artex-postgres-1")
    parser.add_argument("--pg-user", default="artex")
    parser.add_argument("--pg-db", default="artex")
    parser.add_argument(
        "--asset-map",
        action="append",
        default=[],
        help="Map host or host:port to GRC asset_id (e.g. 172.27.0.3:8000=pl-store-vulnerable)",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=Path("capstone/exports/findings.json"),
        help="Output path for standardized JSON bundle",
    )
    parser.add_argument(
        "--out-sarif",
        type=Path,
        default=Path("capstone/exports/findings.sarif"),
        help="Output path for SARIF 2.1.0 report",
    )
    parser.add_argument(
        "--include-secrets",
        action="store_true",
        help="Disable default redaction of cookies/auth headers/passwords",
    )
    args = parser.parse_args(argv)

    selected_task_id = None if args.all_tasks else args.task_id
    asset_map = parse_asset_map(args.asset_map)
    if args.input:
        raw_findings = json.loads(args.input.read_text(encoding="utf-8"))
    else:
        raw_findings = fetch_findings_from_postgres(
            args.pg_container, args.pg_user, args.pg_db, selected_task_id
        )

    bundle = build_exchange_bundle(
        raw_findings=raw_findings,
        task_id=selected_task_id,
        exercise_run_id=args.exercise_run_id,
        asset_map=asset_map,
        include_secrets=args.include_secrets,
    )
    sarif = build_sarif(bundle)

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_sarif.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.out_sarif.write_text(json.dumps(sarif, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"Exported {bundle['finding_count']} finding(s) "
        f"({bundle['chain_count']} multi-step chain(s)):\n"
        f"  JSON : {args.out_json}\n"
        f"  SARIF: {args.out_sarif}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
