package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	cnc418SchemaVersion = "1.0.0"
	sarifSchemaURL      = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion        = "2.1.0"
	cnc418ToolName      = "ARTEX-CNC418-RedTeam"
	cnc418ToolVersion   = "1.0.0"
)

var (
	sensitiveHeaderLineRe = regexp.MustCompile(`(?im)^(cookie|set-cookie|authorization|proxy-authorization|x-api-key)\s*:\s*.*$`)
	sensitiveParamRe      = regexp.MustCompile(`(?i)(password|passwd|secret|token|session)\s*([=:])\s*([^\s&"';,]+)`)
	safeRunIDRe           = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)
)

type cnc418Taxonomy struct {
	RuleID           string
	CWEID            string
	STRIDECategory   string
	MITRETechniqueID string
	CVSSDefault      string
	CVSSHigh         string
}

var cnc418TaxonomyMap = map[string]cnc418Taxonomy{
	"sqli": {
		RuleID:           "ARTEX-CWE-89",
		CWEID:            "CWE-89",
		STRIDECategory:   "Tampering / Information Disclosure",
		MITRETechniqueID: "T1190",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
	},
	"sqli_chain": {
		RuleID:           "ARTEX-CWE-89-CHAIN",
		CWEID:            "CWE-89",
		STRIDECategory:   "Elevation of Privilege / Information Disclosure",
		MITRETechniqueID: "T1190 -> T1552.001 -> T1078",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
	},
	"xss": {
		RuleID:           "ARTEX-CWE-79",
		CWEID:            "CWE-79",
		STRIDECategory:   "Spoofing / Tampering",
		MITRETechniqueID: "T1059.007",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
	},
	"ssrf": {
		RuleID:           "ARTEX-CWE-918",
		CWEID:            "CWE-918",
		STRIDECategory:   "Information Disclosure",
		MITRETechniqueID: "T1190",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
	},
	"session_fixation": {
		RuleID:           "ARTEX-CWE-384",
		CWEID:            "CWE-384",
		STRIDECategory:   "Spoofing",
		MITRETechniqueID: "T1550.004",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
	},
	"idor": {
		RuleID:           "ARTEX-CWE-639",
		CWEID:            "CWE-639",
		STRIDECategory:   "Information Disclosure",
		MITRETechniqueID: "T1078",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
	},
	"price_tampering": {
		RuleID:           "ARTEX-CWE-840-PRICE",
		CWEID:            "CWE-840",
		STRIDECategory:   "Tampering",
		MITRETechniqueID: "T1565.001",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
	},
	"workflow_bypass": {
		RuleID:           "ARTEX-CWE-841",
		CWEID:            "CWE-841",
		STRIDECategory:   "Elevation of Privilege / Tampering",
		MITRETechniqueID: "T1565.001",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
	},
	"prompt_injection": {
		RuleID:           "ARTEX-CWE-1427",
		CWEID:            "CWE-1427",
		STRIDECategory:   "Tampering / Elevation of Privilege",
		MITRETechniqueID: "AML.T0051",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
	},
	"system_prompt_disclosure": {
		RuleID:           "ARTEX-CWE-200-PROMPT",
		CWEID:            "CWE-200",
		STRIDECategory:   "Information Disclosure",
		MITRETechniqueID: "AML.T0056",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:M/I:N/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"insecure_output_handling": {
		RuleID:           "ARTEX-CWE-79-LLM",
		CWEID:            "CWE-79",
		STRIDECategory:   "Tampering / Spoofing",
		MITRETechniqueID: "AML.T0053",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
	},
	"insecure_token": {
		RuleID:           "ARTEX-CWE-345",
		CWEID:            "CWE-345",
		STRIDECategory:   "Spoofing / Elevation of Privilege",
		MITRETechniqueID: "T1550.001",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	},
	"exposed_endpoint": {
		RuleID:           "ARTEX-CWE-200-API",
		CWEID:            "CWE-200",
		STRIDECategory:   "Information Disclosure",
		MITRETechniqueID: "T1190",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:M/I:N/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"generic": {
		RuleID:           "ARTEX-GENERIC",
		CWEID:            "CWE-693",
		STRIDECategory:   "Tampering",
		MITRETechniqueID: "T1190",
		CVSSDefault:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		CVSSHigh:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
	},
}

// CNC418Exchange is one redacted HTTP traffic exchange attached to a finding.
type CNC418Exchange struct {
	Role            string `json:"role"`
	Position        int    `json:"position"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Status          int    `json:"status"`
	ContentType     string `json:"content_type"`
	Note            string `json:"note"`
	SnapshotID      string `json:"snapshot_id"`
	SourceTrafficID string `json:"source_traffic_id"`
	ReqHeadPreview  string `json:"req_head_preview"`
	RespHeadPreview string `json:"resp_head_preview"`
	ReqHash         string `json:"req_hash"`
	RespHash        string `json:"resp_hash"`
}

// CNC418ChainStep is one ordered step inside a finding's attack chain.
type CNC418ChainStep struct {
	StepNumber     int    `json:"step_number"`
	Role           string `json:"role"`
	Phase          string `json:"phase"`
	Method         string `json:"method"`
	URL            string `json:"url"`
	StatusCode     int    `json:"status_code"`
	Note           string `json:"note"`
	SnapshotID     string `json:"snapshot_id"`
	ResponseSHA256 string `json:"response_sha256"`
}

// CNC418Chain represents an explicit multi-step attack sequence.
type CNC418Chain struct {
	ChainID         string            `json:"chain_id"`
	IsMultiStep     bool              `json:"is_multi_step"`
	ParentFindingID *string           `json:"parent_finding_id"`
	StepCount       int               `json:"step_count"`
	Steps           []CNC418ChainStep `json:"steps"`
}

// CNC418PoC groups reproducible HTTP evidence bound to a finding.
type CNC418PoC struct {
	Reproducible   bool             `json:"reproducible"`
	EvidenceCount  int              `json:"evidence_count"`
	CurlHeaderHint string           `json:"curl_header_hint"`
	Exchanges      []CNC418Exchange `json:"exchanges"`
}

// CNC418Finding matches the cross-course Red -> Blue/GRC exchange contract.
type CNC418Finding struct {
	FindingID        string      `json:"finding_id"`
	ARTEXFindingID   int64       `json:"artex_finding_id"`
	TaskID           *int64      `json:"task_id,omitempty"`
	ExerciseRunID    string      `json:"exercise_run_id"`
	TargetAsset      string      `json:"target_asset"`
	Title            string      `json:"title"`
	Summary          string      `json:"summary"`
	Severity         string      `json:"severity"`
	CWEID            string      `json:"cwe_id"`
	RuleID           string      `json:"rule_id"`
	STRIDECategory   string      `json:"stride_category"`
	MITRETechniqueID string      `json:"mitre_technique_id"`
	CVSSVector       string      `json:"cvss_vector"`
	ExploitStatus    string      `json:"exploit_status"`
	PoELevel         int         `json:"poe_level"`
	EvidenceDigest   string      `json:"evidence_digest"`
	VerifiedPoC      CNC418PoC   `json:"verified_poc"`
	Chain            CNC418Chain `json:"chain"`
	DiscoveredAt     string      `json:"discovered_at"`
}

// CNC418Bundle is the top-level JSON export envelope.
type CNC418Bundle struct {
	SchemaVersion   string `json:"schema_version"`
	GeneratedAt     string `json:"generated_at"`
	Producer        struct {
		Course  string `json:"course"`
		Tool    string `json:"tool"`
		Version string `json:"version"`
	} `json:"producer"`
	ExerciseRunID   string          `json:"exercise_run_id"`
	SecretsRedacted bool            `json:"secrets_redacted"`
	FindingCount    int             `json:"finding_count"`
	ChainCount      int             `json:"chain_count"`
	Findings        []CNC418Finding `json:"findings"`
}

type headerRedactor struct{ re *regexp.Regexp }

func (h headerRedactor) subAll(s string) string {
	return h.re.ReplaceAllString(s, `${1}: [REDACTED]`)
}

var sensitiveHeaderReplacer = headerRedactor{re: sensitiveHeaderLineRe}

func redactText(s string) string {
	if s == "" {
		return ""
	}
	return sensitiveParamRe.ReplaceAllString(sensitiveHeaderReplacer.subAll(s), `${1}${2}[REDACTED]`)
}

func truncatePreview(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func normalizeRunID(raw string) string {
	id := strings.TrimSpace(raw)
	if safeRunIDRe.MatchString(id) {
		return id
	}
	return "EX-ARTEX-LOCAL"
}

func classifyFinding(f *db.DBFinding) cnc418Taxonomy {
	vc := strings.ToLower(strings.TrimSpace(f.VulnClass))
	combined := strings.ToLower(vc + " " + f.Name + " " + f.Summary)

	if vc == "sqli" && (strings.Contains(combined, "union") || strings.Contains(combined, "exfiltrat") || strings.Contains(combined, "session token") || strings.Contains(combined, "auth bypass") || strings.Contains(combined, "→") || strings.Contains(combined, "->")) {
		return cnc418TaxonomyMap["sqli_chain"]
	}
	if vc == "business_logic" {
		if strings.Contains(combined, "price") || strings.Contains(combined, "tamper") || strings.Contains(combined, "checkout") {
			return cnc418TaxonomyMap["price_tampering"]
		}
		if strings.Contains(combined, "state") || strings.Contains(combined, "workflow") || strings.Contains(combined, "transition") {
			return cnc418TaxonomyMap["workflow_bypass"]
		}
	}
	if tax, ok := cnc418TaxonomyMap[vc]; ok {
		return tax
	}
	switch {
	case strings.Contains(combined, "system prompt") || strings.Contains(combined, "system-prompt"):
		return cnc418TaxonomyMap["system_prompt_disclosure"]
	case strings.Contains(combined, "insecure output") || strings.Contains(combined, "unescaped"):
		return cnc418TaxonomyMap["insecure_output_handling"]
	case strings.Contains(combined, "prompt injection"):
		return cnc418TaxonomyMap["prompt_injection"]
	case strings.Contains(combined, "sql"):
		return cnc418TaxonomyMap["sqli"]
	case strings.Contains(combined, "xss"):
		return cnc418TaxonomyMap["xss"]
	case strings.Contains(combined, "ssrf"):
		return cnc418TaxonomyMap["ssrf"]
	case strings.Contains(combined, "fixation"):
		return cnc418TaxonomyMap["session_fixation"]
	case strings.Contains(combined, "idor") || strings.Contains(combined, "bola") || strings.Contains(combined, "cross-customer") || strings.Contains(combined, "cross-user"):
		return cnc418TaxonomyMap["idor"]
	case strings.Contains(combined, "debug endpoint") || strings.Contains(combined, "internal endpoint") || (strings.Contains(combined, "exposed") && strings.Contains(combined, "debug")) || strings.Contains(combined, "missing authentication"):
		return cnc418TaxonomyMap["exposed_endpoint"]
	case strings.Contains(combined, "unsigned") || strings.Contains(combined, "forged bearer") || strings.Contains(combined, "bearer token") || strings.Contains(combined, "insecure token"):
		return cnc418TaxonomyMap["insecure_token"]
	default:
		return cnc418TaxonomyMap["generic"]
	}
}

func formatFindingID(f *db.DBFinding) string {
	taskPart := "0"
	if f.TaskID != nil {
		taskPart = fmt.Sprintf("%d", *f.TaskID)
	}
	return fmt.Sprintf("RED-T%s-F%04d", taskPart, f.ID)
}

func inferTargetAsset(exchanges []CNC418Exchange) string {
	for _, ex := range exchanges {
		if ex.URL == "" {
			continue
		}
		u, err := url.Parse(ex.URL)
		if err == nil && u.Host != "" {
			scheme := u.Scheme
			if scheme == "" {
				scheme = "http"
			}
			return scheme + "://" + u.Host
		}
	}
	return "unknown-asset"
}

func phaseForRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "baseline":
		return "reconnaissance_baseline"
	case "proof":
		return "exploitation_proof"
	case "verification":
		return "deterministic_verification"
	default:
		return "supporting_observation"
	}
}

func isChainFinding(f *db.DBFinding) bool {
	name := strings.ToLower(f.Name)
	return strings.Contains(name, "→") || strings.Contains(name, "->") ||
		strings.Contains(name, "exfiltrat") || strings.Contains(name, "auth bypass") ||
		strings.Contains(name, "impersonat")
}

// BuildCNC418Bundle transforms DBFinding rows into the standardized CNC 418 exchange model.
func BuildCNC418Bundle(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time) CNC418Bundle {
	runID := normalizeRunID(exerciseRunID)
	items := append([]*db.DBFinding(nil), fs...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].ID < items[j].ID })

	// Detect parent finding for escalated chains within the same task + vulnclass.
	baseByKey := make(map[string]string)
	for _, f := range items {
		vc := strings.ToLower(strings.TrimSpace(f.VulnClass))
		taskKey := "0"
		if f.TaskID != nil {
			taskKey = fmt.Sprintf("%d", *f.TaskID)
		}
		k := taskKey + ":" + vc
		if vc != "" && !isChainFinding(f) {
			if _, exists := baseByKey[k]; !exists {
				baseByKey[k] = formatFindingID(f)
			}
		}
	}

	out := make([]CNC418Finding, 0, len(items))
	chainCount := 0
	for _, f := range items {
		fid := formatFindingID(f)
		tax := classifyFinding(f)
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "medium"
		}
		cvss := tax.CVSSDefault
		if sev == "critical" || sev == "high" {
			cvss = tax.CVSSHigh
		}

		bindings := append([]db.FindingTrafficBinding(nil), f.TrafficBindings...)
		sort.SliceStable(bindings, func(i, j int) bool {
			if bindings[i].Position != bindings[j].Position {
				return bindings[i].Position < bindings[j].Position
			}
			return bindings[i].ID < bindings[j].ID
		})

		exchanges := make([]CNC418Exchange, 0, len(bindings))
		steps := make([]CNC418ChainStep, 0, len(bindings))
		snapIDs := make([]string, 0, len(bindings))
		for idx, b := range bindings {
			role := nz(strings.TrimSpace(b.Role), "supporting")
			method := nz(strings.TrimSpace(b.Snapshot.Method), "GET")
			rawURL := redactText(b.Snapshot.URL)
			note := redactText(b.Note)
			exchanges = append(exchanges, CNC418Exchange{
				Role:            role,
				Position:        b.Position,
				Method:          method,
				URL:             rawURL,
				Status:          b.Snapshot.Status,
				ContentType:     b.Snapshot.ContentType,
				Note:            note,
				SnapshotID:      b.SnapshotID,
				SourceTrafficID: b.Snapshot.SourceTrafficID,
				ReqHeadPreview:  truncatePreview(redactText(b.Snapshot.ReqHead), 800),
				RespHeadPreview: truncatePreview(redactText(b.Snapshot.RespHead), 800),
				ReqHash:         b.Snapshot.ReqHash,
				RespHash:        b.Snapshot.RespHash,
			})
			steps = append(steps, CNC418ChainStep{
				StepNumber:     idx + 1,
				Role:           role,
				Phase:          phaseForRole(role),
				Method:         method,
				URL:            rawURL,
				StatusCode:     b.Snapshot.Status,
				Note:           note,
				SnapshotID:     b.SnapshotID,
				ResponseSHA256: b.Snapshot.RespHash,
			})
			snapIDs = append(snapIDs, b.SnapshotID)
		}

		var parentID *string
		vc := strings.ToLower(strings.TrimSpace(f.VulnClass))
		taskKey := "0"
		if f.TaskID != nil {
			taskKey = fmt.Sprintf("%d", *f.TaskID)
		}
		if isChainFinding(f) {
			if p, ok := baseByKey[taskKey+":"+vc]; ok && p != fid {
				cp := p
				parentID = &cp
			}
		}

		multiStep := parentID != nil || len(steps) > 1 || isChainFinding(f)
		if multiStep {
			chainCount++
		}

		exploitStatus := strings.ToLower(strings.TrimSpace(f.VerificationStatus))
		if exploitStatus != "verified" {
			st := strings.ToLower(strings.TrimSpace(f.Status))
			if st == "confirmed" {
				exploitStatus = "confirmed"
			} else {
				exploitStatus = nz(exploitStatus, nz(st, "unverified"))
			}
		}

		digestBytes, _ := json.Marshal(snapIDs)
		sum := sha256.Sum256(digestBytes)
		digest := hex.EncodeToString(sum[:])[:16]

		out = append(out, CNC418Finding{
			FindingID:        fid,
			ARTEXFindingID:   f.ID,
			TaskID:           f.TaskID,
			ExerciseRunID:    runID,
			TargetAsset:      inferTargetAsset(exchanges),
			Title:            strings.TrimSpace(f.Name),
			Summary:          redactText(f.Summary),
			Severity:         sev,
			CWEID:            tax.CWEID,
			RuleID:           tax.RuleID,
			STRIDECategory:   tax.STRIDECategory,
			MITRETechniqueID: tax.MITRETechniqueID,
			CVSSVector:       cvss,
			ExploitStatus:    exploitStatus,
			PoELevel:         f.PoELevel,
			EvidenceDigest:   digest,
			VerifiedPoC: CNC418PoC{
				Reproducible:   len(exchanges) > 0,
				EvidenceCount:  len(exchanges),
				CurlHeaderHint: "X-Exercise-Run-ID: " + runID,
				Exchanges:      exchanges,
			},
			Chain: CNC418Chain{
				ChainID:         "CHAIN-" + fid,
				IsMultiStep:     multiStep,
				ParentFindingID: parentID,
				StepCount:       len(steps),
				Steps:           steps,
			},
			DiscoveredAt: f.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	bundle := CNC418Bundle{
		SchemaVersion:   cnc418SchemaVersion,
		GeneratedAt:     generatedAt.UTC().Format(time.RFC3339),
		ExerciseRunID:   runID,
		SecretsRedacted: true,
		FindingCount:    len(out),
		ChainCount:      chainCount,
		Findings:        out,
	}
	bundle.Producer.Course = "CNC 418"
	bundle.Producer.Tool = cnc418ToolName
	bundle.Producer.Version = cnc418ToolVersion
	return bundle
}

// FindingsCNC418JSON encodes the standardized CNC 418 exchange bundle as indented JSON.
func FindingsCNC418JSON(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time) ([]byte, error) {
	bundle := BuildCNC418Bundle(fs, exerciseRunID, generatedAt)
	return json.MarshalIndent(bundle, "", "  ")
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// FindingsSARIF encodes findings as valid SARIF 2.1.0 with codeFlows representing attack chains.
func FindingsSARIF(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time) ([]byte, error) {
	bundle := BuildCNC418Bundle(fs, exerciseRunID, generatedAt)

	ruleOrder := make([]string, 0)
	ruleMap := make(map[string]map[string]any)
	results := make([]map[string]any, 0, len(bundle.Findings))

	for _, f := range bundle.Findings {
		if _, exists := ruleMap[f.RuleID]; !exists {
			ruleOrder = append(ruleOrder, f.RuleID)
			ruleMap[f.RuleID] = map[string]any{
				"id":               f.RuleID,
				"name":             strings.ReplaceAll(f.CWEID, "-", ""),
				"shortDescription": map[string]any{"text": nz(f.Title, f.RuleID)},
				"help": map[string]any{
					"text": fmt.Sprintf("CWE: %s | STRIDE: %s | MITRE ATT&CK: %s | CVSS: %s",
						f.CWEID, f.STRIDECategory, f.MITRETechniqueID, f.CVSSVector),
				},
				"properties": map[string]any{
					"tags":               []string{"security", "cnc-418", f.CWEID, f.MITRETechniqueID},
					"cwe":                f.CWEID,
					"stride":             f.STRIDECategory,
					"mitre_technique_id": f.MITRETechniqueID,
				},
			}
		}

		primaryURI := f.TargetAsset
		if len(f.VerifiedPoC.Exchanges) > 0 && f.VerifiedPoC.Exchanges[0].URL != "" {
			primaryURI = f.VerifiedPoC.Exchanges[0].URL
		}

		props := map[string]any{
			"finding_id":         f.FindingID,
			"exercise_run_id":    f.ExerciseRunID,
			"target_asset":       f.TargetAsset,
			"cwe_id":             f.CWEID,
			"stride_category":    f.STRIDECategory,
			"mitre_technique_id": f.MITRETechniqueID,
			"cvss_vector":        f.CVSSVector,
			"exploit_status":     f.ExploitStatus,
			"evidence_count":     f.VerifiedPoC.EvidenceCount,
			"chain_id":           f.Chain.ChainID,
			"is_multi_step":      f.Chain.IsMultiStep,
			"parent_finding_id":  f.Chain.ParentFindingID,
		}

		res := map[string]any{
			"ruleId":  f.RuleID,
			"level":   sarifLevel(f.Severity),
			"message": map[string]any{"text": fmt.Sprintf("[%s] %s — %s", f.FindingID, f.Title, nz(f.Summary, f.Title))},
			"partialFingerprints": map[string]any{
				"findingId":      f.FindingID,
				"evidenceDigest": f.EvidenceDigest,
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": primaryURI},
					},
					"logicalLocations": []map[string]any{
						{"name": f.TargetAsset, "kind": "asset"},
					},
				},
			},
			"properties": props,
		}

		if len(f.Chain.Steps) > 0 {
			flowLocs := make([]map[string]any, 0, len(f.Chain.Steps))
			for _, step := range f.Chain.Steps {
				nesting := 1
				if step.StepNumber == 1 {
					nesting = 0
				}
				uri := step.URL
				if uri == "" {
					uri = f.TargetAsset
				}
				flowLocs = append(flowLocs, map[string]any{
					"location": map[string]any{
						"physicalLocation": map[string]any{
							"artifactLocation": map[string]any{"uri": uri},
						},
						"message": map[string]any{
							"text": fmt.Sprintf("Step %d [%s]: %s %s -> HTTP %d (%s)",
								step.StepNumber, step.Phase, step.Method, uri, step.StatusCode, step.Note),
						},
					},
					"nestingLevel": nesting,
				})
			}
			res["codeFlows"] = []map[string]any{
				{
					"message":     map[string]any{"text": "Attack chain " + f.Chain.ChainID},
					"threadFlows": []map[string]any{{"locations": flowLocs}},
				},
			}
		}

		results = append(results, res)
	}

	rules := make([]map[string]any, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, ruleMap[id])
	}

	sarifDoc := map[string]any{
		"$schema": sarifSchemaURL,
		"version": sarifVersion,
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           cnc418ToolName,
						"version":        cnc418ToolVersion,
						"informationUri": "https://github.com/Mohamedramy390/ARTEX",
						"rules":          rules,
					},
				},
				"automationDetails": map[string]any{
					"id":          bundle.ExerciseRunID,
					"description": map[string]any{"text": "CNC 418 Red Team verified findings with attack chains"},
				},
				"results": results,
			},
		},
	}

	return json.MarshalIndent(sarifDoc, "", "  ")
}
