// Package sarif renders SignalLedger detection, tamper, and compliance results as SARIF 2.1.0.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cuhawk/SignalLedger/internal/compliance"
	"github.com/cuhawk/SignalLedger/internal/detect"
)

const (
	SchemaURI   = "https://json.schemastore.org/sarif-2.1.0.json"
	Version     = "2.1.0"
	ToolName    = "SignalLedger"
	ToolVersion = "1.1.0"
	ToolInfoURI = "https://github.com/cuhawk/SignalLedger"

	TamperRuleID = "SL-TAMPER-001"
)

type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     Message        `json:"shortDescription"`
	FullDescription      *Message       `json:"fullDescription,omitempty"`
	DefaultConfiguration Configuration  `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type Configuration struct {
	Level string `json:"level"`
}

type Message struct {
	Text string `json:"text"`
}

type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type Location struct {
	PhysicalLocation PhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []LogicalLocation `json:"logicalLocations,omitempty"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int `json:"startLine"`
}

type LogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type ruleSpec struct {
	name             string
	shortDesc        string
	fullDesc         string
	level            string
	securitySeverity string
	tags             []string
}

var catalog = map[string]ruleSpec{
	TamperRuleID: {
		name:             "MerkleWindowVerificationFailed",
		shortDesc:        "Signed Merkle evidence window verification failed",
		fullDesc:         "The Ed25519 signature or canonical Merkle tree root did not verify against the supplied records and trusted log key.",
		level:            "error",
		securitySeverity: "9.8",
		tags:             []string{"security", "integrity", "merkle", "tamper"},
	},
	"mcp_tool_schema_drift": {
		name:             "MCPToolSchemaDrift",
		shortDesc:        "MCP tool schema hash drift (rug-pull / tool poisoning)",
		fullDesc:         "An MCP server mutated a registered tool's schema digest within the correlation window, indicating a potential rug-pull or tool-poisoning attack.",
		level:            "error",
		securitySeverity: "9.1",
		tags:             []string{"security", "mcp", "ai-agent", "supply-chain", "OWASP-ASI04"},
	},
	"mcp_cross_tenant_exfil": {
		name:             "MCPCrossTenantExfiltration",
		shortDesc:        "MCP cross-tenant data exfiltration attempt",
		fullDesc:         "An AI agent invoked a tool or attempted egress targeting a tenant outside its own tenant boundary and allowlisted shared tenants.",
		level:            "error",
		securitySeverity: "9.0",
		tags:             []string{"security", "mcp", "ai-agent", "exfiltration", "OWASP-LLM02"},
	},
	"mcp_privilege_escalation_burst": {
		name:             "MCPPrivilegeEscalationBurst",
		shortDesc:        "MCP unauthorized high-privilege tool escalation burst",
		fullDesc:         "A single AI agent triggered repeated denied high-privilege MCP tool calls, scope escalations, or sandbox denials within a short window.",
		level:            "error",
		securitySeverity: "8.2",
		tags:             []string{"security", "mcp", "ai-agent", "privilege-escalation", "OWASP-ASI03"},
	},
	"cloudtrail_root_access_key": {
		name:             "AWSRootAccessKeyCreated",
		shortDesc:        "AWS root access key created",
		fullDesc:         "CloudTrail recorded a successful CreateAccessKey API call by the AWS account root identity.",
		level:            "error",
		securitySeverity: "9.2",
		tags:             []string{"security", "aws", "cloudtrail", "iam"},
	},
	"token_replay": {
		name:             "SessionTokenReplay",
		shortDesc:        "Session token replayed across distinct networks and devices",
		fullDesc:         "The same hashed session token was observed across different ASNs and devices within the correlation window.",
		level:            "error",
		securitySeverity: "8.8",
		tags:             []string{"security", "identity", "session-hijack"},
	},
	"okta_proxy_login": {
		name:             "OktaProxyLogin",
		shortDesc:        "Successful Okta session from an anonymized proxy",
		fullDesc:         "Okta System Log recorded a successful authentication whose source was classified as a proxy.",
		level:            "error",
		securitySeverity: "7.5",
		tags:             []string{"security", "okta", "identity"},
	},
	"scope_escalation": {
		name:             "SensitiveScopeEscalation",
		shortDesc:        "Sensitive OAuth or connector scope granted",
		fullDesc:         "An OAuth grant, share, or export matched a high-risk scope pattern.",
		level:            "error",
		securitySeverity: "7.8",
		tags:             []string{"security", "oauth", "privilege-escalation"},
	},
	"mfa_fatigue": {
		name:             "MFAFatigueAccepted",
		shortDesc:        "MFA push accepted after repeated denials from another network",
		fullDesc:         "Multiple denied MFA pushes were followed by an acceptance from a distinct IP and ASN.",
		level:            "error",
		securitySeverity: "8.0",
		tags:             []string{"security", "mfa", "identity"},
	},
	"impossible_travel": {
		name:             "ImpossibleTravel",
		shortDesc:        "Authentication from geographically implausible locations",
		fullDesc:         "Consecutive sign-ins for the same user exceeded the configured travel speed threshold.",
		level:            "warning",
		securitySeverity: "6.8",
		tags:             []string{"security", "identity", "anomaly"},
	},
	"password_spray": {
		name:             "PasswordSpray",
		shortDesc:        "Password spray from a single source IP",
		fullDesc:         "Failed authentications across distinct accounts from a single IP exceeded the configured threshold.",
		level:            "warning",
		securitySeverity: "6.5",
		tags:             []string{"security", "identity", "credential-access"},
	},
	"distributed_password_spray": {
		name:             "DistributedPasswordSpray",
		shortDesc:        "Distributed slow password spray across multiple source IPs",
		fullDesc:         "Low-and-slow authentication failures across distinct accounts and source IPs exceeded the sliding-window threshold.",
		level:            "warning",
		securitySeverity: "7.0",
		tags:             []string{"security", "identity", "credential-access"},
	},
}

func sanitizeURI(uri string) string {
	clean := strings.ReplaceAll(strings.TrimSpace(uri), "\\", "/")
	clean = strings.TrimLeft(clean, "/")
	clean = path.Clean(clean)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "signalledger-evidence.json"
	}
	return clean
}

func fingerprint(parts ...string) string {
	var b strings.Builder
	for _, part := range parts {
		b.WriteString(strconv.Itoa(len(part)))
		b.WriteByte(':')
		b.WriteString(part)
		b.WriteByte('|')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func ruleFromCatalog(id string) Rule {
	if spec, ok := catalog[id]; ok {
		return Rule{
			ID:                   id,
			Name:                 spec.name,
			ShortDescription:     Message{Text: spec.shortDesc},
			FullDescription:      &Message{Text: spec.fullDesc},
			DefaultConfiguration: Configuration{Level: spec.level},
			Properties: map[string]any{
				"security-severity": spec.securitySeverity,
				"tags":              slices.Clone(spec.tags),
			},
		}
	}
	return Rule{
		ID:                   id,
		ShortDescription:     Message{Text: "SignalLedger detection rule " + id},
		DefaultConfiguration: Configuration{Level: "warning"},
		Properties: map[string]any{
			"security-severity": "5.5",
			"tags":              []string{"security", "ocsf", "detection"},
		},
	}
}

func complianceRuleID(framework, id string) string {
	raw := strings.ToUpper(framework + "-" + id)
	var b strings.Builder
	b.WriteString("SL-COMPLIANCE-")
	prevDash := false
	for _, r := range raw {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func complianceLevelAndSeverity(c compliance.Result) (string, string) {
	if c.MerkleVerification != "PASS" {
		for _, reason := range c.Reasons {
			switch reason {
			case "signed_window_verification_failed", "detection_missing_from_signed_window", "unverified_or_unapproved_write":
				return "error", "8.8"
			}
		}
	}
	for _, reason := range c.Reasons {
		if reason == "unverified_or_unapproved_write" {
			return "error", "8.5"
		}
	}
	if len(c.Reasons) == 1 && c.Reasons[0] == "no_mapped_evidence" {
		return "note", "3.0"
	}
	return "warning", "6.0"
}

// FromDetections renders DuckDB OCSF detection findings as a deterministic SARIF 2.1.0 log.
func FromDetections(findings []detect.Finding, artifactURI string) Log {
	return Build(findings, nil, artifactURI)
}

// FromCompliance renders detection findings together with failed compliance and tamper checks as SARIF 2.1.0.
func FromCompliance(report compliance.Report, findings []detect.Finding, artifactURI string) Log {
	return Build(findings, &report, artifactURI)
}

// Build creates a deterministic SARIF 2.1.0 log from detections and an optional compliance report.
func Build(findings []detect.Finding, report *compliance.Report, artifactURI string) Log {
	uri := sanitizeURI(artifactURI)
	ruleMap := make(map[string]Rule)
	type pendingResult struct {
		sortKey string
		result  Result
	}
	var pending []pendingResult

	sortedFindings := slices.Clone(findings)
	slices.SortFunc(sortedFindings, func(a, b detect.Finding) int {
		if c := strings.Compare(a.Rule, b.Rule); c != 0 {
			return c
		}
		if a.TimeMS != b.TimeMS {
			if a.TimeMS < b.TimeMS {
				return -1
			}
			return 1
		}
		return strings.Compare(a.EventID, b.EventID)
	})

	for _, f := range sortedFindings {
		r := ruleFromCatalog(f.Rule)
		ruleMap[r.ID] = r
		ts := time.UnixMilli(f.TimeMS).UTC().Format(time.RFC3339Nano)
		pending = append(pending, pendingResult{
			sortKey: fmt.Sprintf("1|%s|%020d|%s", r.ID, f.TimeMS, f.EventID),
			result: Result{
				RuleID: r.ID,
				Level:  r.DefaultConfiguration.Level,
				Message: Message{
					Text: fmt.Sprintf("%s triggered on event %s at %s.", r.ShortDescription.Text, f.EventID, ts),
				},
				Locations: []Location{{
					PhysicalLocation: PhysicalLocation{
						ArtifactLocation: ArtifactLocation{URI: uri},
						Region:           Region{StartLine: 1},
					},
					LogicalLocations: []LogicalLocation{{
						Name:               f.EventID,
						FullyQualifiedName: fmt.Sprintf("ocsf/%s/%s", f.Rule, f.EventID),
						Kind:               "event",
					}},
				}},
				PartialFingerprints: map[string]string{
					"primaryLocationLineHash/v1": fingerprint("detection", f.Rule, f.EventID, strconv.FormatInt(f.TimeMS, 10)),
				},
				Properties: map[string]any{
					"event_id":  f.EventID,
					"time_ms":   f.TimeMS,
					"timestamp": ts,
					"category":  "ocsf_detection",
				},
			},
		})
	}

	if report != nil {
		if report.WindowVerification != "PASS" {
			r := ruleFromCatalog(TamperRuleID)
			ruleMap[r.ID] = r
			rootHex := hex.EncodeToString(report.Window.Root[:])
			pending = append(pending, pendingResult{
				sortKey: "0|" + r.ID,
				result: Result{
					RuleID: r.ID,
					Level:  "error",
					Message: Message{
						Text: fmt.Sprintf("Signed evidence window (%s to %s) failed Merkle/Ed25519 verification.",
							report.Window.Start.UTC().Format(time.RFC3339Nano),
							report.Window.End.UTC().Format(time.RFC3339Nano)),
					},
					Locations: []Location{{
						PhysicalLocation: PhysicalLocation{
							ArtifactLocation: ArtifactLocation{URI: uri},
							Region:           Region{StartLine: 1},
						},
						LogicalLocations: []LogicalLocation{{
							Name:               "evidence-window",
							FullyQualifiedName: "merkle/window/" + rootHex,
							Kind:               "window",
						}},
					}},
					PartialFingerprints: map[string]string{
						"primaryLocationLineHash/v1": fingerprint("tamper", rootHex, report.Window.Start.UTC().Format(time.RFC3339Nano), report.Window.End.UTC().Format(time.RFC3339Nano)),
					},
					Properties: map[string]any{
						"window_verification": report.WindowVerification,
						"verified_records":    report.VerifiedRecords,
						"signed_root":         rootHex,
						"category":            "merkle_tamper",
					},
				},
			})
		}

		for _, c := range report.Controls {
			if c.Posture == "PASS" {
				continue
			}
			rid := complianceRuleID(c.Framework, c.ID)
			level, sev := complianceLevelAndSeverity(c)
			ruleMap[rid] = Rule{
				ID:               rid,
				Name:             strings.ReplaceAll(c.ID, " ", ""),
				ShortDescription: Message{Text: fmt.Sprintf("%s %s: %s", c.Framework, c.ID, c.Title)},
				FullDescription: &Message{
					Text: fmt.Sprintf("Control alignment check for %s %s (%s). PASS reflects mapped evidence checks only.", c.Framework, c.ID, c.Title),
				},
				DefaultConfiguration: Configuration{Level: level},
				Properties: map[string]any{
					"security-severity": sev,
					"framework":         c.Framework,
					"control_id":        c.ID,
					"tags":              []string{"compliance", "governance", "evidence-check"},
				},
			}
			reasons := slices.Clone(c.Reasons)
			slices.Sort(reasons)
			reasonText := strings.Join(reasons, ", ")
			pending = append(pending, pendingResult{
				sortKey: fmt.Sprintf("2|%s|%s", rid, c.ID),
				result: Result{
					RuleID: rid,
					Level:  level,
					Message: Message{
						Text: fmt.Sprintf("%s %s (%s) control check failed (merkle=%s, reasons: %s).",
							c.Framework, c.ID, c.Title, c.MerkleVerification, reasonText),
					},
					Locations: []Location{{
						PhysicalLocation: PhysicalLocation{
							ArtifactLocation: ArtifactLocation{URI: uri},
							Region:           Region{StartLine: 1},
						},
						LogicalLocations: []LogicalLocation{{
							Name:               c.ID,
							FullyQualifiedName: c.Framework + "/" + c.ID,
							Kind:               "control",
						}},
					}},
					PartialFingerprints: map[string]string{
						"primaryLocationLineHash/v1": fingerprint("compliance", c.Framework, c.ID, c.MerkleVerification, reasonText),
					},
					Properties: map[string]any{
						"framework":           c.Framework,
						"control_id":          c.ID,
						"merkle_verification": c.MerkleVerification,
						"verified_detections": c.VerifiedDetections,
						"verified_approvals":  c.VerifiedApprovals,
						"reasons":             reasons,
						"category":            "compliance_control",
					},
				},
			})
		}
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	slices.Sort(ruleIDs)

	rules := make([]Rule, len(ruleIDs))
	ruleIndex := make(map[string]int, len(ruleIDs))
	for i, id := range ruleIDs {
		rules[i] = ruleMap[id]
		ruleIndex[id] = i
	}

	slices.SortFunc(pending, func(a, b pendingResult) int {
		return strings.Compare(a.sortKey, b.sortKey)
	})
	results := make([]Result, len(pending))
	for i, item := range pending {
		item.result.RuleIndex = ruleIndex[item.result.RuleID]
		results[i] = item.result
	}

	return Log{
		Schema:  SchemaURI,
		Version: Version,
		Runs: []Run{{
			Tool: Tool{
				Driver: Driver{
					Name:           ToolName,
					Version:        ToolVersion,
					InformationURI: ToolInfoURI,
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}

func (l Log) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(l)
}
