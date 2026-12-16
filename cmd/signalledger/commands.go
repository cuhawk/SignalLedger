package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"time"

	_ "github.com/duckdb/duckdb-go/v2"

	"github.com/cuhawk/SignalLedger/internal/compliance"
	"github.com/cuhawk/SignalLedger/internal/detect"
	"github.com/cuhawk/SignalLedger/internal/ingest"
	"github.com/cuhawk/SignalLedger/internal/merkle"
	"github.com/cuhawk/SignalLedger/internal/sarif"
)

func ingestCommand(args []string) error {
	f := flag.NewFlagSet("ingest", flag.ContinueOnError)
	vendor := f.String("vendor", "", "entra-signin, entra-audit, workspace, calendar, notion or mcp-audit")
	endpoint := f.String("url", "", "trusted vendor audit endpoint")
	file := f.String("file", "", "local JSONL audit file (for mcp-audit)")
	dir := f.String("journal", "", "tenant/feed journal directory")
	since := f.String("since", "", "initial RFC3339 timestamp")
	pages := f.Int("pages", 50, "maximum pages per poll")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *vendor == "" || (*endpoint == "") == (*file == "") || *dir == "" || *since == "" || f.NArg() != 0 {
		return errors.New("provide vendor, journal, since and exactly one of url or file")
	}
	initial, err := time.Parse(time.RFC3339Nano, *since)
	if err != nil {
		return err
	}
	var connector ingest.Connector
	if *file != "" {
		connector = ingest.JSONLFeed{Vendor: ingest.Vendor(*vendor), Path: *file}
	} else {
		connector = ingest.Feed{Vendor: ingest.Vendor(*vendor), URL: *endpoint, HTTP: ingest.HTTP{Token: os.Getenv("SIGNALLEDGER_AUDIT_TOKEN")}}
	}
	return ingest.Poll(context.Background(), *dir, connector, initial, *pages)
}

func detectCommand(args []string) error {
	f := flag.NewFlagSet("detect", flag.ContinueOnError)
	bundle := f.String("queries", "", "trusted compiled SQL bundle")
	evidence := f.Bool("evidence", false, "emit detection records for collect")
	format := f.String("format", "json", "json or sarif")
	artifactURI := f.String("artifact-uri", "", "relative artifact URI for SARIF output")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *bundle == "" || f.NArg() != 0 || (*format != "json" && *format != "sarif") {
		return errors.New("provide queries with format json or sarif")
	}
	if *evidence && *format == "sarif" {
		return errors.New("--evidence cannot be combined with --format sarif")
	}
	findings, err := runDetections(context.Background(), *bundle)
	if err != nil {
		return err
	}
	if *format == "sarif" {
		uri := *artifactURI
		if uri == "" {
			uri = filepath.Base(*bundle)
		}
		return sarif.FromDetections(findings, uri).WriteJSON(os.Stdout)
	}
	encoder := json.NewEncoder(os.Stdout)
	if *evidence {
		records := make([]merkle.Record, 0, len(findings))
		for _, finding := range findings {
			records = append(records, compliance.FindingRecord(finding))
		}
		return encoder.Encode(records)
	}
	return encoder.Encode(findings)
}

func runDetections(ctx context.Context, bundle string) ([]detect.Finding, error) {
	input, err := os.Open(bundle)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	queries, err := detect.ReadQueries(input)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("duckdb", "")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return detect.Run(ctx, db, queries)
}

func collectCommand(args []string) error {
	f := flag.NewFlagSet("collect", flag.ContinueOnError)
	window := f.String("window", "", "evidence records as a JSON array")
	journal := f.String("journal", "", "evidence journal directory")
	private := f.String("private-key", "", "Ed25519 private key as a JSON base64 string")
	begin := f.String("start", "", "inclusive RFC3339 window start")
	finish := f.String("end", "", "exclusive RFC3339 window end")
	if err := f.Parse(args); err != nil {
		return err
	}
	if (*window == "") == (*journal == "") || *private == "" || f.NArg() != 0 {
		return errors.New("provide exactly one of window or journal, and private-key, start and end")
	}
	start, err := time.Parse(time.RFC3339Nano, *begin)
	if err != nil {
		return err
	}
	end, err := time.Parse(time.RFC3339Nano, *finish)
	if err != nil {
		return err
	}
	var records []json.RawMessage
	if *window != "" {
		if err = read(*window, &records); err != nil {
			return err
		}
	} else {
		records, err = merkle.Journal(*journal).Window(start, end)
		if err != nil {
			return err
		}
	}
	var key []byte
	if err = read(*private, &key); err != nil {
		return err
	}
	root, proofs, err := merkle.Collect(records, start, end, time.Now(), key)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Root    merkle.SignedRoot `json:"root"`
		Proofs  []merkle.Proof    `json:"proofs"`
		Records []json.RawMessage `json:"records"`
	}{root, proofs, records})
}
