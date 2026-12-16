package ingest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMCPAuditNormalizationAndJSONLIngest(t *testing.T) {
	lines := []string{
		`{"event_id":"mcp-1","timestamp":"2025-08-02T10:00:00.123Z","event_type":"tool_register","agent_id":"agent-alpha","session_id":"sess-1","tenant_id":"tenant-a","server_name":"mcp-docs","tool_name":"search_kb","tool_schema_hash":"sha256:aaa111","privilege_level":"read","outcome":"allow","src_ip":"198.51.100.10"}`,
		`{"event_id":"mcp-2","timestamp":"2025-08-02T10:01:00.000Z","event_type":"tool_call","agent_id":"agent-alpha","tenant_id":"tenant-a","server_name":"mcp-docs","tool_name":"search_kb","tool_schema_hash":"sha256:aaa111","privilege_level":"read","outcome":"success","src_ip":"2001:db8::5"}`,
		`{"event_id":"mcp-3","timestamp":"2025-08-02T10:02:00.000Z","event_type":"policy_block","agent_id":"agent-beta","tenant_id":"tenant-a","server_name":"mcp-shell","tool_name":"exec_cmd","privilege_level":"admin","outcome":"deny","scope":"mcp:exec","reason":"policy_denied"}`,
		`{"event_id":"mcp-4","timestamp":"2025-08-02T10:03:00.000Z","event_type":"scope_escalation","agent_id":"agent-beta","tenant_id":"tenant-a","server_name":"mcp-iam","tool_name":"grant_admin","privilege_level":"high","outcome":"block","scope":"mcp:admin:*"}`,
		`{"event_id":"mcp-5","timestamp":"2025-08-02T10:04:00.000Z","event_type":"sandbox_denial","agent_id":"agent-beta","tenant_id":"tenant-a","server_name":"mcp-fs","tool_name":"read_host","privilege_level":"high","outcome":"deny","reason":"bwrap_ro_violation"}`,
		`{"event_id":"mcp-6","timestamp":"2025-08-02T10:05:00.000Z","event_type":"egress_block","agent_id":"agent-gamma","tenant_id":"tenant-a","target_tenant_id":"tenant-b","server_name":"mcp-http","tool_name":"fetch_url","dest_host":"evil.example.test","outcome":"block","reason":"egress_policy"}`,
		`{"event_id":"mcp-7","timestamp":"2025-08-02T10:06:00.000Z","event_type":"prompt_injection","agent_id":"agent-gamma","tenant_id":"tenant-a","target_tenant_id":"tenant-b","server_name":"mcp-docs","tool_name":"summarize","reason":"indirect_injection_canary"}`,
		`{"event_id":"bad-type","timestamp":"2025-08-02T10:07:00.000Z","event_type":"unknown_event"}`,
		`not-valid-json`,
	}

	tmp := t.TempDir()
	input := filepath.Join(tmp, "mcp.jsonl")
	content := ""
	for _, line := range lines {
		content += line + "\n"
	}
	if err := os.WriteFile(input, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	journal := filepath.Join(tmp, "journal")
	since := time.Date(2025, 8, 2, 0, 0, 0, 0, time.UTC)
	feed := JSONLFeed{Vendor: MCPAudit, Path: input}
	if err := Poll(context.Background(), journal, feed, since, 1); err != nil {
		t.Fatal(err)
	}
	// Polling the same file again must deduplicate all 7 valid records.
	if err := Poll(context.Background(), journal, feed, since, 1); err != nil {
		t.Fatal(err)
	}

	b1Data, err := os.ReadFile(filepath.Join(journal, batchName(1)))
	if err != nil {
		t.Fatal(err)
	}
	var b1 Batch
	if err := json.Unmarshal(b1Data, &b1); err != nil {
		t.Fatal(err)
	}
	if len(b1.Events) != 7 || b1.Rejected != 2 || b1.Duplicates != 0 {
		t.Fatalf("batch 1 unexpected counts: events=%d rejected=%d dup=%d", len(b1.Events), b1.Rejected, b1.Duplicates)
	}

	wantClass := []int{6003, 6003, 3003, 3003, 6003, 4001, 2004}
	wantActivity := []int{2, 1, 99, 1, 99, 5, 1}
	wantStatus := []int{1, 1, 2, 2, 2, 2, 2}
	for i, ev := range b1.Events {
		if ev.Metadata.Version != "1.1.0" || ev.Metadata.Product.Name != "MCP Audit" || ev.Metadata.Product.Vendor != "MCP Runtime" {
			t.Fatalf("event %d metadata = %+v", i, ev.Metadata)
		}
		if ev.Class != wantClass[i] || ev.Activity != wantActivity[i] || ev.Status != wantStatus[i] {
			t.Fatalf("event %d class/activity/status = %d/%d/%d, want %d/%d/%d",
				i, ev.Class, ev.Activity, ev.Status, wantClass[i], wantActivity[i], wantStatus[i])
		}
		if len(ev.PayloadHash) != 64 {
			t.Fatalf("event %d missing payload hash", i)
		}
	}
	if b1.Events[0].API == nil || b1.Events[0].API.Operation != "search_kb" || b1.Events[0].API.Service == nil || b1.Events[0].API.Service.Name != "mcp-docs" {
		t.Fatalf("event 0 api = %+v", b1.Events[0].API)
	}
	if b1.Events[0].Actor.User.Name != "sess-1" {
		t.Fatalf("event 0 session name = %q", b1.Events[0].Actor.User.Name)
	}
	if b1.Events[5].Details.TargetTenantID != "tenant-b" || b1.Events[5].Details.DestHost != "evil.example.test" {
		t.Fatalf("event 5 details = %+v", b1.Events[5].Details)
	}

	b2Data, err := os.ReadFile(filepath.Join(journal, batchName(2)))
	if err != nil {
		t.Fatal(err)
	}
	var b2 Batch
	if err := json.Unmarshal(b2Data, &b2); err != nil {
		t.Fatal(err)
	}
	if len(b2.Events) != 0 || b2.Duplicates != 7 || b2.Rejected != 2 {
		t.Fatalf("batch 2 unexpected counts: events=%d rejected=%d dup=%d", len(b2.Events), b2.Rejected, b2.Duplicates)
	}
}
