# SignalLedger

[![Architecture & Case Study](https://img.shields.io/badge/Case%20Study-sourald.com-0ea5e9?style=flat-square)](https://sourald.com/demos/) [![Interactive Demos](https://img.shields.io/badge/Live%20Demos-sourald.com%2Fdemos-6366f1?style=flat-square)](https://sourald.com/demos/)

![SignalLedger verified terminal benchmark](assets/demo-terminal.svg)


SignalLedger collects SaaS, cloud, and MCP/AI agent runtime audit telemetry into OCSF events, runs parameterized Sigma-YAML detections over date-partitioned Parquet, gates narrowly scoped connector mutations, signs evidence windows for offline verification, and exports SARIF 2.1.0 for CI code scanning.

## Build and test

Use Go 1.25, a C compiler, and Python 3.12. Install the Python dependencies with `python -m pip install -r analytics/requirements.txt`. The Go DuckDB driver supports its default bundled build or the DuckDB 1.5.4 shared library. CI uses the shared library. On Linux, unpack the release into an absolute directory and set the following variables.

```sh
export GOFLAGS=-tags=duckdb_use_lib
export CGO_LDFLAGS="-L$DUCKDB_LIB_DIR"
export LD_LIBRARY_PATH="$DUCKDB_LIB_DIR"
go vet ./...
go build -o /tmp/signalledger ./cmd/signalledger
go test -race -v ./...
SIGNALLEDGER_BIN=/tmp/signalledger python -m pytest -v analytics
```

To regenerate [measured results](benchmarks/RESULTS.md), run `go test -race -v -count=1 -json ./... > /tmp/signalledger-go.jsonl`, then `python -m analytics.benchmark --go-report /tmp/signalledger-go.jsonl --cli /tmp/signalledger`.

On the synthetic benchmark, distributed slow-spray recall rose from 0/3 with the single-source rule to 3/3 with the distributed rule. Median detection latency was 70 minutes of event time. DuckDB evaluation took 73.3 ms across 1,539 events. The benign baseline produced 0 false positives across 1,452 events. The Merkle suite rejected 6/6 signed-window tamper cases and 10/10 consistency tamper, truncation, and rollback cases. The consistency prefix matrix and RFC 6962 proof-vector test passed.

The signed auditor fixture passed 8 of 27 control checks aligned to ISO/IEC 42001:2023, the EU AI Act, and OWASP LLM/Agentic mappings, verified 4 Merkle records and 1 oversight receipt, and took 50.6 ms end to end (10 of 27 control checks pass when verified MCP detections cover OWASP ASI04 and LLM02). Missing, unapproved, and invalid-signature receipt fixtures each passed 3 of 27 checks with 0 verified oversight receipts. The tampered window passed 0 of 27 checks with 0 verified Merkle records.

On the native CloudTrail and Okta synthetic fixtures, each rule detected its labeled event with 0 ms of event-time latency. DuckDB evaluated the 12-event mixed fixture in 46.2 ms. The 10-event benign baseline produced 0 false positives across all 11 rules. On the MCP and AI agent runtime fixtures, DuckDB evaluated 19 mixed events in 38.8 ms with 100% recall across all three agentic rules (`2/2` cross-tenant exfiltration, `1/1` privilege-escalation burst, `1/1` tool schema drift), 0 ms median latency, and 0 false positives across the 12-event benign baseline. `signalledger export-sarif` emitted valid SARIF 2.1.0 with 3 rules and 4 fingerprinted results in 47.8 ms (deterministic repeat verified).

The test suite runs 16 top-level Go tests (36 subtests, 52 passed test cases under `-race`) and 19 Python pytest integration and adversarial cases.

## Collect and detect

Provide a read-scoped bearer in `SIGNALLEDGER_AUDIT_TOKEN` and keep a separate journal per tenant and feed. Run `ingest` on a schedule. `--since` sets the earliest timestamp eligible for collection. The collector resumes a persisted page cursor and overlaps completed scans by up to 24 hours. Each immutable JSONL batch stores accepted events, the next cursor, and counts for schema rejects, duplicates and events outside the scan window.

| Feed | Endpoint and event shape |
| --- | --- |
| `entra-signin` | Microsoft Graph `/v1.0/auditLogs/signIns` |
| `entra-audit` | Microsoft Graph `/v1.0/auditLogs/directoryAudits` |
| `workspace` | Admin Reports `/admin/reports/v1/activity/users/all/applications/{login,token,admin}`, one journal per application |
| `calendar` | Admin Reports Calendar application, with ACL change events. Connector OAuth grants are collected from the token application. Public ACL changes are flagged when the audit payload identifies a public or default audience |
| `notion` | A trusted Notion audit export relay exposing cursor-paginated `results` with `id`, `timestamp`, `action`, `actor.id`, and optional `details.scopes`, `details.visibility`, and `details.public` |
| `mcp-audit` | MCP and AI agent runtime audit logs (local JSONL via `--file` or cursor-paginated HTTP relay via `--url`) covering `tool_call`, `tool_register`, `policy_block`, `scope_escalation`, `sandbox_denial`, `egress_block`, and `prompt_injection`, normalized to OCSF 1.1 (`6003`, `3003`, `4001`, `2004`) |

```sh
/tmp/signalledger ingest --vendor entra-signin \
  --url https://graph.microsoft.com/v1.0/auditLogs/signIns \
  --journal data/entra-signin --since 2025-01-01T00:00:00Z

/tmp/signalledger ingest --vendor mcp-audit \
  --file analytics/testdata/mcp/mcp-positive.jsonl \
  --journal data/mcp-audit --since 2025-08-02T00:00:00Z

python -m analytics.engine export data/entra-signin --journal data/mcp-audit --output data/snapshot-001
python -m analytics.engine compile 'data/snapshot-001/day=*/*.parquet' > /tmp/queries.json
/tmp/signalledger detect --queries /tmp/queries.json
python -m analytics.engine run 'data/snapshot-001/day=*/*.parquet'
```

Add `--journal` once per additional feed directory to include multiple feeds from the same tenant. The Parquet exporter publishes a new snapshot directory atomically. The partition rows retain the normalized OCSF record and expose typed detection fields. The rule compiler supports the selection and correlation forms used in `rules/`. It binds Parquet paths, selection values, thresholds, patterns and allowlists as SQL parameters. Treat compiled SQL bundles as trusted deployment artifacts. Geo, ASN, device and token correlations require corresponding source fields or upstream enrichment. Review the sample corporate egress allowlist before use. The synthetic suite covers public and private shares, reissued event IDs for the same token observation, and distributed slow spray.

## Import CloudTrail, Okta, and MCP audit exports

Run these commands from the repository root with the Python analytics dependencies installed. Native imports accept a JSON event object, a JSON array, or line-delimited JSON with a `.jsonl` or `.ndjson` extension. CloudTrail JSON also supports the `Records` envelope. The exporter skips unsupported CloudTrail/Okta event names and reports malformed records with their input location.

```sh
python -m analytics.engine export-native cloudtrail.json --vendor cloudtrail --output data/aws-001
python -m analytics.engine export-native okta.jsonl --vendor okta --output data/okta-001
python -m analytics.engine export-native mcp.jsonl --vendor mcp-audit --output data/mcp-001
python -m analytics.engine run 'data/mcp-001/day=*/*.parquet'
```

CloudTrail `AssumeRole` and `CreateAccessKey` map to OCSF 1.1 API Activity. CloudTrail `ConsoleLogin` and Okta `user.session.start` map to Authentication. Okta `policy.evaluate_sign_on` maps to Authorize Session. MCP runtime `tool_call`, `tool_register`, and `sandbox_denial` map to OCSF 1.1 API Activity (`6003`); `policy_block` and `scope_escalation` map to Authorize Session (`3003`); `egress_block` maps to Network Activity (`4001`); and `prompt_injection` maps to Detection Finding (`2004`).

The Sigma-YAML agentic detection rules cover:

- `mcp_tool_schema_drift` (`rules/mcp_tool_schema_drift.yaml`): detects tool-poisoning / rug-pull schema hash mutations for the same `(server_name, tool_name)` within a sliding window.
- `mcp_privilege_escalation_burst` (`rules/mcp_privilege_escalation_burst.yaml`): detects rising-edge bursts of denied high/admin-privilege `policy_block`, `scope_escalation`, and `sandbox_denial` events per agent within a sliding window.
- `mcp_cross_tenant_exfil` (`rules/mcp_cross_tenant_exfil.yaml`): detects cross-tenant tool access, egress blocks, and prompt-injection exfiltration attempts outside allowlisted shared target tenants.

## Validate rules and fixtures

```sh
/tmp/signalledger rule check
/tmp/signalledger rule check --fixture analytics/testdata/wave4/mixed.fixture.json
/tmp/signalledger rule check --fixture analytics/testdata/wave4/benign.fixture.json
/tmp/signalledger rule check --fixture analytics/testdata/mcp/mixed.fixture.json
/tmp/signalledger rule check --fixture analytics/testdata/mcp/benign.fixture.json
```

Pass `--rules DIR` to validate a custom rule directory. The fixture JSON lists native inputs by `path` and `vendor`, plus exact expected `[rule_id, event_id, time_ms]` findings. Relative input paths resolve from the fixture directory. Invalid rules and missing or unexpected findings return a nonzero exit code. The command uses the Python analytics environment through `python3` on PATH or the interpreter set in `SIGNALLEDGER_PYTHON`.

## Export SARIF 2.1.0 for CI and code scanning

Export DuckDB detection findings, Merkle tamper verification failures (`SL-TAMPER-001`), and failed compliance control checks as deterministic SARIF 2.1.0 JSON with stable SHA-256 `partialFingerprints`, rule metadata, and severity levels.

```sh
# Detection findings only
/tmp/signalledger detect --queries /tmp/queries.json --format sarif
/tmp/signalledger export-sarif --queries /tmp/queries.json --out signalledger.sarif

# Combined detections, Merkle window verification, and compliance control checks
/tmp/signalledger compliance report --bundle bundle.json --queries /tmp/queries.json \
  --pubkey trusted-public-key.json --approver-keys approvers.json --format sarif
/tmp/signalledger export-sarif --bundle bundle.json --queries /tmp/queries.json \
  --pubkey trusted-public-key.json --approver-keys approvers.json --out posture.sarif
```

## Gate writes and verify evidence

Applications can wire the Go write-gate to a durable `DirectoryReplay` store and `merkle.Journal`. The gate is read-only unless explicitly enabled. A mutation connector must offer provider-side conditional writes against a strong revision. The included `ConditionalHTTP` adapter uses a trusted conditional mutation service with a caller-supplied scoped credential issuer. Each provider remains read-only until an endpoint satisfies that contract. See the [RFC](rfcs/001-merkle-and-writegate.md).

Collect an evidence window from the journal or a JSON array. The signing key file holds a JSON base64-encoded Ed25519 private key. Store it separately from the exported artifacts.

```sh
/tmp/signalledger collect --journal data/evidence --private-key signing-key.json \
  --start 2025-01-01T00:00:00Z --end 2025-01-02T00:00:00Z > bundle.json
jq '.root' bundle.json > root.json
jq '.proofs[0]' bundle.json > proof.json
jq '.records[0]' bundle.json > leaf.json
/tmp/signalledger verify --root root.json --proof proof.json --leaf leaf.json \
  --pubkey trusted-public-key.json
```

For complete-window verification, pass `--window` with the extracted `.records` array in place of `--proof` and `--leaf`. Distribute the public key independently of the evidence bundle. A verification failure returns exit code 1. An empty window yields `FAIL_EMPTY_WINDOW`.
