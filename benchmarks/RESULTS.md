# Observed detection and tamper metrics

Synthetic events evaluated: 1539. DuckDB query wall time: 73.3 ms.

Distributed slow-spray recall on the same labeled incidents: 0/3 with the single-source rule, 3/3 with the distributed rule.
Benign baseline false positives: 0/1452 events (0.000 alerts per 1,000 events).

| Rule | Recall | Median event-time latency | FP/1k events |
| --- | ---: | ---: | ---: |
| distributed_password_spray | 100.0% | 4200.0 s | 0.000 |
| impossible_travel | 100.0% | 900.0 s | 0.000 |
| mfa_fatigue | 100.0% | 180.0 s | 0.000 |
| password_spray | 100.0% | 420.0 s | 0.000 |
| scope_escalation | 100.0% | 0.0 s | 0.000 |
| token_replay | 100.0% | 60.0 s | 0.000 |

Signed-window tamper attempts rejected: 6/6.
Consistency tamper, truncation and rollback cases rejected: 10/10.
Consistency prefix matrix and RFC 6962 proof-vector test passed.

## Native CloudTrail and Okta fixtures

DuckDB query wall time across 12 mixed events: 46.2 ms.
Benign-only false positives across all rules: 0/10 events (0.000 alerts per 1,000 events).

| Rule | Recall | Median event-time latency | Baseline FP rate |
| --- | ---: | ---: | ---: |
| cloudtrail_root_access_key | 1/1 | 0 ms | 0/10 (0.0%) |
| okta_proxy_login | 1/1 | 0 ms | 0/10 (0.0%) |

`signalledger rule check` with `mixed.fixture.json` reported 11 rules, 12 fixture events, 2 findings and exited 0.
`signalledger rule check` with `benign.fixture.json` reported 11 rules, 10 fixture events, 0 findings and exited 0.

## MCP and AI agent runtime fixtures

DuckDB query wall time across 19 mixed MCP audit events: 38.8 ms.
Benign-only false positives across all 11 rules: 0/12 events (0.000 alerts per 1,000 events).

| Rule | Recall | Median event-time latency | Baseline FP rate |
| --- | ---: | ---: | ---: |
| mcp_cross_tenant_exfil | 2/2 | 0 ms | 0/12 (0.0%) |
| mcp_privilege_escalation_burst | 1/1 | 0 ms | 0/12 (0.0%) |
| mcp_tool_schema_drift | 1/1 | 0 ms | 0/12 (0.0%) |

`signalledger rule check` with `mcp/mixed.fixture.json` reported 11 rules, 19 fixture events, 4 findings and exited 0.
`signalledger rule check` with `mcp/benign.fixture.json` reported 11 rules, 12 fixture events, 0 findings and exited 0.
`signalledger export-sarif` emitted SARIF 2.1.0 with 3 rules and 4 fingerprinted results in 47.8 ms (deterministic repeat verified).

## Auditor posture fixture

| Case | Passing controls | Verified Merkle records | Verified oversight receipts | Report wall time |
| --- | ---: | ---: | ---: | ---: |
| verified | 8/27 | 4 | 1 | 50.6 ms |
| missing | 3/27 | 2 | 0 | 49.4 ms |
| unapproved | 3/27 | 4 | 0 | 58.4 ms |
| invalid_approval_signature | 3/27 | 4 | 0 | 49.0 ms |
| invalid_window | 0/27 | 0 | 0 | 51.4 ms |
| unsigned_detection | 4/27 | 2 | 1 | 60.6 ms |
