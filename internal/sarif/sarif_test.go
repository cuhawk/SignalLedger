package sarif

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cuhawk/SignalLedger/internal/compliance"
	"github.com/cuhawk/SignalLedger/internal/detect"
	"github.com/cuhawk/SignalLedger/internal/merkle"
)

func TestFromDetectionsDeterministicAndSchemaValid(t *testing.T) {
	findingsA := []detect.Finding{
		{Rule: "mcp_cross_tenant_exfil", EventID: "evt-2", TimeMS: 1754128800000},
		{Rule: "mcp_tool_schema_drift", EventID: "evt-1", TimeMS: 1754128500000},
		{Rule: "mcp_privilege_escalation_burst", EventID: "evt-3", TimeMS: 1754129100000},
	}
	findingsB := []detect.Finding{findingsA[2], findingsA[0], findingsA[1]}

	var outA, outB bytes.Buffer
	if err := FromDetections(findingsA, "/abs/../evidence/mcp.json").WriteJSON(&outA); err != nil {
		t.Fatal(err)
	}
	if err := FromDetections(findingsB, "/abs/../evidence/mcp.json").WriteJSON(&outB); err != nil {
		t.Fatal(err)
	}
	if outA.String() != outB.String() {
		t.Fatalf("SARIF output is not deterministic across input orderings")
	}

	var parsed Log
	if err := json.Unmarshal(outA.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Version != "2.1.0" || parsed.Schema != SchemaURI || len(parsed.Runs) != 1 {
		t.Fatalf("invalid SARIF header: %+v", parsed)
	}
	run := parsed.Runs[0]
	if len(run.Tool.Driver.Rules) != 3 || len(run.Results) != 3 {
		t.Fatalf("expected 3 rules and 3 results, got %d / %d", len(run.Tool.Driver.Rules), len(run.Results))
	}
	for _, res := range run.Results {
		if res.RuleIndex < 0 || res.RuleIndex >= len(run.Tool.Driver.Rules) || run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Fatalf("ruleIndex mismatch for %s", res.RuleID)
		}
		fp := res.PartialFingerprints["primaryLocationLineHash/v1"]
		if len(fp) != 64 {
			t.Fatalf("expected 64-hex fingerprint, got %q", fp)
		}
		uri := res.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if strings.HasPrefix(uri, "/") || strings.Contains(uri, "..") {
			t.Fatalf("unsafe artifact URI: %q", uri)
		}
	}
}

func TestFromComplianceIncludesTamperAndFailedControls(t *testing.T) {
	stamp := time.Unix(1700000000, 0).UTC()
	logKey := ed25519.NewKeyFromSeed(make([]byte, 32))
	finding := detect.Finding{Rule: "mcp_tool_schema_drift", EventID: "mcp-drift-1", TimeMS: stamp.UnixMilli()}
	rawRecord, err := merkle.Canonical(compliance.FindingRecord(finding))
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := merkle.Collect([]json.RawMessage{rawRecord}, stamp, stamp.Add(time.Second), stamp.Add(time.Second), logKey)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt signature to trigger tamper detection.
	root.Signature[0] ^= 0xff

	report := compliance.Evaluate(root, []json.RawMessage{rawRecord}, logKey.Public().(ed25519.PublicKey), nil, []detect.Finding{finding})
	doc := FromCompliance(report, []detect.Finding{finding}, "evidence/bundle.json")

	run := doc.Runs[0]
	if len(run.Results) == 0 {
		t.Fatal("expected tamper, detection, and failed control results")
	}
	if run.Results[0].RuleID != TamperRuleID || run.Results[0].Level != "error" {
		t.Fatalf("expected leading %s error result, got %+v", TamperRuleID, run.Results[0])
	}
	seenDetection := false
	seenComplianceError := false
	for _, res := range run.Results {
		if res.RuleID == "mcp_tool_schema_drift" {
			seenDetection = true
		}
		if strings.HasPrefix(res.RuleID, "SL-COMPLIANCE-") && res.Level == "error" {
			seenComplianceError = true
		}
	}
	if !seenDetection || !seenComplianceError {
		t.Fatalf("expected detection (%v) and compliance error (%v) results", seenDetection, seenComplianceError)
	}
}
