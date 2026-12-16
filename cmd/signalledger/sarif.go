package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"

	"github.com/cuhawk/SignalLedger/internal/compliance"
	"github.com/cuhawk/SignalLedger/internal/detect"
	"github.com/cuhawk/SignalLedger/internal/sarif"
)

func exportSARIFCommand(args []string) error {
	f := flag.NewFlagSet("export-sarif", flag.ContinueOnError)
	queries := f.String("queries", "", "trusted compiled Parquet detection queries")
	bundle := f.String("bundle", "", "optional signed evidence bundle from collect")
	pubkey := f.String("pubkey", "", "trusted Ed25519 log public key (required with --bundle)")
	approvers := f.String("approver-keys", "", "optional JSON mapping of trusted approver IDs to base64 Ed25519 public keys")
	artifactURI := f.String("artifact-uri", "", "relative artifact URI in SARIF locations")
	out := f.String("out", "", "optional output file path (defaults to stdout)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *queries == "" {
		return errors.New("provide --queries (and optionally --bundle with --pubkey)")
	}
	if (*bundle != "" && *pubkey == "") || (*bundle == "" && (*pubkey != "" || *approvers != "")) {
		return errors.New("--bundle and --pubkey must be provided together")
	}

	var (
		findings []detect.Finding
		report   *compliance.Report
		uri      = *artifactURI
		err      error
	)
	if *bundle != "" {
		var rep compliance.Report
		rep, findings, err = evaluateCompliance(context.Background(), *bundle, *queries, *pubkey, *approvers)
		if err != nil {
			return err
		}
		report = &rep
		if uri == "" {
			uri = filepath.Base(*bundle)
		}
	} else {
		findings, err = runDetections(context.Background(), *queries)
		if err != nil {
			return err
		}
		if uri == "" {
			uri = filepath.Base(*queries)
		}
	}

	doc := sarif.Build(findings, report, uri)
	if *out == "" {
		return doc.WriteJSON(os.Stdout)
	}
	file, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	writeErr := doc.WriteJSON(file)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
