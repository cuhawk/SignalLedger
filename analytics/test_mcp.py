"""End-to-end tests for MCP audit OCSF ingest, agentic rules, compliance, and SARIF 2.1.0 export."""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from analytics.engine import ROOT, compile_rules, evaluate, export_parquet
from analytics.native import read_events
from analytics.rulecheck import read_fixture


def _run_cli(cli, *args):
    return subprocess.run(
        [str(cli), *map(str, args)],
        cwd=ROOT,
        env=dict(os.environ, SIGNALLEDGER_PYTHON=sys.executable),
        capture_output=True,
        text=True,
    )


def _ed25519_key(directory, name):
    pem = directory / f"{name}.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(pem)],
                   check=True, capture_output=True)
    pub = subprocess.check_output(["openssl", "pkey", "-in", str(pem), "-pubout", "-outform", "DER"])[-32:]
    seed = subprocess.check_output(["openssl", "pkey", "-in", str(pem), "-outform", "DER"])[-32:]
    return pem, pub, seed


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def test_mcp_native_ocsf_fields_and_malformed_rejection(tmp_path):
    fixtures = ROOT / "analytics" / "testdata" / "mcp"
    events = list(read_events(fixtures / "mcp-positive.jsonl", "mcp-audit"))
    parquet = export_parquet(events, tmp_path / "mcp-native")
    with duckdb.connect() as db:
        rows = db.execute("""
            SELECT metadata.uid, class_uid, activity_id, type_uid, status_id,
                   metadata.version, metadata.product.name, actor.user.uid,
                   api.operation, api.service.name
            FROM read_parquet(?)
        """, [parquet]).fetchall()
    by_id = {uid: rest for uid, *rest in rows}
    assert len(by_id) == 7
    assert by_id["mcp-rugpull-01"] == [6003, 2, 600302, 1, "1.1.0", "MCP Audit", "agent-planner", "list_invoices", "mcp-payments"]
    assert by_id["mcp-burst-01"][:4] == [3003, 99, 300399, 2]
    assert by_id["mcp-burst-02"][:4] == [3003, 1, 300301, 2]
    assert by_id["mcp-burst-03"][:4] == [6003, 99, 600399, 2]
    assert by_id["mcp-exfil-01"][:4] == [4001, 5, 400105, 2]
    assert by_id["mcp-exfil-02"][:4] == [2004, 1, 200401, 2]

    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({"event_id": "x", "timestamp": "2025-08-02T10:00:00Z", "event_type": "invalid"}) + "\n")
    with pytest.raises(ValueError, match="unsupported mcp-audit event_type"):
        list(read_events(bad, "mcp-audit"))


def test_mcp_rule_check_and_go_jsonl_pipeline(cli, tmp_path):
    fixture_dir = ROOT / "analytics" / "testdata" / "mcp"
    mixed = _run_cli(cli, "rule", "check", "--fixture", fixture_dir / "mixed.fixture.json")
    assert mixed.returncode == 0, mixed.stderr
    assert "19 fixture events, 4 findings" in mixed.stdout

    benign = _run_cli(cli, "rule", "check", "--fixture", fixture_dir / "benign.fixture.json")
    assert benign.returncode == 0, benign.stderr
    assert "12 fixture events, 0 findings" in benign.stdout

    # Exercise Go CLI ingest --vendor mcp-audit --file -> Python export -> Go detect.
    combined = tmp_path / "combined.jsonl"
    combined.write_text(
        (fixture_dir / "mcp-benign.jsonl").read_text()
        + (fixture_dir / "mcp-positive.jsonl").read_text()
    )
    journal = tmp_path / "mcp-journal"
    ing = _run_cli(cli, "ingest", "--vendor", "mcp-audit", "--file", combined,
                   "--journal", journal, "--since", "2025-08-02T00:00:00Z")
    assert ing.returncode == 0, ing.stderr

    snap = tmp_path / "snapshot"
    exp = subprocess.run(
        [sys.executable, "-m", "analytics.engine", "export", str(journal), "--output", str(snap)],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    parquet_glob = exp.stdout.strip()
    queries_path = tmp_path / "queries.json"
    queries = compile_rules(parquet_glob)
    queries_path.write_text(json.dumps(queries))

    py_findings = evaluate(queries)
    go_res = _run_cli(cli, "detect", "--queries", queries_path)
    assert go_res.returncode == 0, go_res.stderr
    go_findings = [(r["Rule"], r["EventID"], r["TimeMS"]) for r in json.loads(go_res.stdout)]
    assert go_findings == py_findings
    _, expected = read_fixture(fixture_dir / "mixed.fixture.json")
    assert sorted(go_findings) == sorted(map(tuple, expected))


def test_sarif_export_detections_compliance_and_tamper(cli, tmp_path):
    fixture_dir = ROOT / "analytics" / "testdata" / "mcp"
    events, _ = read_fixture(fixture_dir / "mixed.fixture.json")
    parquet = export_parquet(events, tmp_path / "parquet")
    queries_path = tmp_path / "queries.json"
    queries_path.write_text(json.dumps(compile_rules(parquet)))

    # 1. detect --format sarif & export-sarif (detections only) must match and be deterministic.
    det_sarif = _run_cli(cli, "detect", "--queries", queries_path, "--format", "sarif",
                         "--artifact-uri", "telemetry/mcp.jsonl")
    assert det_sarif.returncode == 0, det_sarif.stderr
    exp_sarif = _run_cli(cli, "export-sarif", "--queries", queries_path,
                         "--artifact-uri", "telemetry/mcp.jsonl")
    assert exp_sarif.returncode == 0, exp_sarif.stderr
    assert det_sarif.stdout == exp_sarif.stdout

    doc = json.loads(exp_sarif.stdout)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "SignalLedger"
    assert len(run["tool"]["driver"]["rules"]) == 3
    assert len(run["results"]) == 4
    fingerprints = [r["partialFingerprints"]["primaryLocationLineHash/v1"] for r in run["results"]]
    assert len(set(fingerprints)) == 4
    assert all(len(fp) == 64 for fp in fingerprints)

    # 2. Signed Merkle evidence bundle + two-person oversight + compliance report --format sarif.
    ev_res = _run_cli(cli, "detect", "--queries", queries_path, "--evidence")
    assert ev_res.returncode == 0, ev_res.stderr
    detections = json.loads(ev_res.stdout)
    assert len(detections) == 4

    _, log_pub, log_seed = _ed25519_key(tmp_path, "log")
    priv_path = tmp_path / "priv.json"
    pub_path = tmp_path / "pub.json"
    priv_path.write_text(json.dumps(_b64(log_seed + log_pub)))
    pub_path.write_text(json.dumps(_b64(log_pub)))

    request = {"connector": "mcp-gateway", "action": "disable_user", "target_id": "agent-rogue"}
    claims = {
        "Request": request,
        "StateHash": "b" * 64,
        "Approvers": ["alice", "bob"],
        "Expiry": "2025-08-02T11:01:00Z",
        "ID": "mcp-approval-1",
    }
    claims_path = tmp_path / "claims.json"
    claims_path.write_text(json.dumps(claims, separators=(",", ":"), sort_keys=True))
    approver_pubs, sigs = {}, []
    for person in claims["Approvers"]:
        pem, pub, _ = _ed25519_key(tmp_path, person)
        approver_pubs[person] = _b64(pub)
        sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                       "-inkey", str(pem), "-in", str(claims_path)])
        sigs.append(_b64(sig))
    approvers_path = tmp_path / "approvers.json"
    approvers_path.write_text(json.dumps(approver_pubs))

    stamp = "2025-08-02T11:00:00Z"
    records = detections + [
        {"time": stamp, "kind": "connector_write_authorized", "data": dict(claims, Signatures=sigs)},
        {"time": stamp, "kind": "connector_write", "data": {
            "request": request, "approval_id": claims["ID"], "result": "verified",
        }},
    ]
    rec_path = tmp_path / "records.json"
    rec_path.write_text(json.dumps(records))
    bundle_res = _run_cli(
        cli, "collect", "--window", rec_path, "--private-key", priv_path,
        "--start", "2025-08-02T00:00:00Z", "--end", "2025-08-03T00:00:00Z",
    )
    assert bundle_res.returncode == 0, bundle_res.stderr
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(bundle_res.stdout)

    rep_json = _run_cli(
        cli, "compliance", "report", "--bundle", bundle_path, "--queries", queries_path,
        "--pubkey", pub_path, "--approver-keys", approvers_path,
    )
    assert rep_json.returncode == 0, rep_json.stderr
    report = json.loads(rep_json.stdout)
    assert report["window_verification"] == "PASS"
    passing = {c["id"] for c in report["controls"] if c["posture"] == "PASS"}
    assert len(passing) == 10
    assert {"ASI04", "LLM02", "ASI03", "Article 12", "Article 14", "Article 15"} <= passing

    comp_sarif = _run_cli(
        cli, "compliance", "report", "--bundle", bundle_path, "--queries", queries_path,
        "--pubkey", pub_path, "--approver-keys", approvers_path, "--format", "sarif",
    )
    assert comp_sarif.returncode == 0, comp_sarif.stderr
    out_file = tmp_path / "out.sarif"
    exp_full = _run_cli(
        cli, "export-sarif", "--bundle", bundle_path, "--queries", queries_path,
        "--pubkey", pub_path, "--approver-keys", approvers_path, "--out", out_file,
    )
    assert exp_full.returncode == 0, exp_full.stderr
    assert out_file.read_text() == comp_sarif.stdout

    full_doc = json.loads(comp_sarif.stdout)
    rule_ids = [r["ruleId"] for r in full_doc["runs"][0]["results"]]
    assert "SL-TAMPER-001" not in rule_ids
    # 4 detections + 17 failed controls out of 27 = 21 SARIF results.
    assert len(rule_ids) == 21

    # 3. Tampered bundle must emit SL-TAMPER-001 error in SARIF output.
    tampered = json.loads(bundle_res.stdout)
    tampered["records"][0]["data"]["EventID"] += "-tampered"
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered))
    tamper_sarif = _run_cli(
        cli, "export-sarif", "--bundle", tampered_path, "--queries", queries_path,
        "--pubkey", pub_path, "--approver-keys", approvers_path,
    )
    assert tamper_sarif.returncode == 0, tamper_sarif.stderr
    t_doc = json.loads(tamper_sarif.stdout)
    assert t_doc["runs"][0]["results"][0]["ruleId"] == "SL-TAMPER-001"
    assert t_doc["runs"][0]["results"][0]["level"] == "error"
