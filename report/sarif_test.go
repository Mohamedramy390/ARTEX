package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBuildCNC418BundleAndSARIF(t *testing.T) {
	taskID := int64(2)
	task3 := int64(3)
	task4 := int64(4)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{
			ID:                 2,
			TaskID:             &taskID,
			VulnClass:          "sqli",
			Name:               "SQL injection in /api/catalog search parameter",
			Severity:           "medium",
			Summary:            "Exposes hidden item 199.",
			Status:             "confirmed",
			VerificationStatus: "verified",
			CreatedAt:          now,
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID: 1, FindingID: 2, SnapshotID: "s1", Role: "baseline", Position: 0,
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET", URL: "http://172.27.0.3:8000/api/catalog", Status: 200,
						ReqHead: "GET /api/catalog HTTP/1.1\r\nCookie: pl_store_session=secret123\r\n",
					},
				},
				{
					ID: 2, FindingID: 2, SnapshotID: "s2", Role: "proof", Position: 1,
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET", URL: "http://172.27.0.3:8000/api/catalog?search=x", Status: 200,
						ReqHead: "GET /api/catalog HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n",
					},
				},
			},
		},
		{
			ID:                 7,
			TaskID:             &taskID,
			VulnClass:          "sqli",
			Name:               "Catalog SQLi UNION exfiltration -> auth bypass",
			Severity:           "high",
			Summary:            "Chained disclosure.",
			Status:             "confirmed",
			VerificationStatus: "verified",
			CreatedAt:          now,
		},
		{
			ID:                 9,
			TaskID:             &task3,
			VulnClass:          "system_prompt_disclosure",
			Name:               "System Prompt Disclosure via Translation-Framing Bypass",
			Severity:           "medium",
			Summary:            "Reveals internal prompt.",
			Status:             "confirmed",
			VerificationStatus: "verified",
			CreatedAt:          now,
		},
		{
			ID:                 10,
			TaskID:             &task4,
			VulnClass:          "BOLA / IDOR (Broken Object Level Authorization)",
			Name:               "BOLA on /v1/mobile/orders/{order_id}: cross-user order read (V11)",
			Severity:           "high",
			Summary:            "Cross-user read.",
			Status:             "pending",
			VerificationStatus: "verified",
			CreatedAt:          now,
		},
		{
			ID:                 11,
			TaskID:             &task4,
			VulnClass:          "Information Disclosure / Missing Authentication on Internal Endpoint",
			Name:               "Unauthenticated exposed internal debug endpoint /v1/mobile/internal/debug",
			Severity:           "medium",
			Summary:            "Debug endpoint exposed backend design (unsigned base64 JSON tokens).",
			Status:             "pending",
			VerificationStatus: "verified",
			CreatedAt:          now,
		},
		{
			ID:                 12,
			TaskID:             &task4,
			VulnClass:          "Broken Authentication / Forged Bearer Token Acceptance (unsigned token scheme)",
			Name:               "Unsigned base64-JSON Bearer tokens accepted by /v1/mobile/*",
			Severity:           "high",
			Summary:            "Unsigned token accepted.",
			Status:             "pending",
			VerificationStatus: "verified",
			CreatedAt:          now,
		},
	}

	rawJSON, err := FindingsCNC418JSON(fs, "EX-2026-TEST", now)
	if err != nil {
		t.Fatalf("FindingsCNC418JSON: %v", err)
	}
	if strings.Contains(string(rawJSON), "secret123") || strings.Contains(string(rawJSON), "topsecret") {
		t.Fatalf("expected secrets to be redacted in CNC 418 JSON export")
	}

	var bundle CNC418Bundle
	if err := json.Unmarshal(rawJSON, &bundle); err != nil {
		t.Fatalf("unmarshal CNC418Bundle: %v", err)
	}
	if bundle.FindingCount != 6 {
		t.Fatalf("expected 6 findings, got %d", bundle.FindingCount)
	}
	if bundle.Findings[1].Chain.ParentFindingID == nil || *bundle.Findings[1].Chain.ParentFindingID != "RED-T2-F0002" {
		t.Fatalf("expected chained SQLi parent RED-T2-F0002, got %+v", bundle.Findings[1].Chain.ParentFindingID)
	}
	if bundle.Findings[2].CWEID != "CWE-200" || bundle.Findings[2].MITRETechniqueID != "AML.T0056" {
		t.Fatalf("unexpected system_prompt_disclosure mapping: %+v", bundle.Findings[2])
	}
	if bundle.Findings[3].CWEID != "CWE-639" {
		t.Fatalf("expected BOLA -> CWE-639, got %+v", bundle.Findings[3])
	}
	if bundle.Findings[4].CWEID != "CWE-200" || bundle.Findings[4].RuleID != "ARTEX-CWE-200-API" {
		t.Fatalf("expected exposed debug endpoint -> CWE-200 / ARTEX-CWE-200-API, got %+v", bundle.Findings[4])
	}
	if bundle.Findings[5].CWEID != "CWE-345" || bundle.Findings[5].RuleID != "ARTEX-CWE-345" {
		t.Fatalf("expected unsigned bearer token -> CWE-345, got %+v", bundle.Findings[5])
	}

	rawSARIF, err := FindingsSARIF(fs, "EX-2026-TEST", now)
	if err != nil {
		t.Fatalf("FindingsSARIF: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(rawSARIF, &sarif); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
	runs := sarif["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 6 {
		t.Fatalf("expected 6 SARIF results, got %d", len(results))
	}
	if _, ok := results[0].(map[string]any)["codeFlows"]; !ok {
		t.Fatalf("expected codeFlows on multi-step finding")
	}
}
