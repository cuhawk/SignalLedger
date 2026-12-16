package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"

	"github.com/cuhawk/SignalLedger/internal/compliance"
	"github.com/cuhawk/SignalLedger/internal/detect"
	"github.com/cuhawk/SignalLedger/internal/merkle"
	"github.com/cuhawk/SignalLedger/internal/sarif"
)

func evaluateCompliance(ctx context.Context, bundlePath, queriesPath, pubkeyPath, approversPath string) (compliance.Report, []detect.Finding, error) {
	var evidence struct {
		Root    merkle.SignedRoot
		Records []json.RawMessage
	}
	if err := read(bundlePath, &evidence); err != nil {
		return compliance.Report{}, nil, err
	}
	var key []byte
	if err := read(pubkeyPath, &key); err != nil {
		return compliance.Report{}, nil, err
	}
	var people map[string]ed25519.PublicKey
	if approversPath != "" {
		if err := read(approversPath, &people); err != nil {
			return compliance.Report{}, nil, err
		}
	}
	findings, err := runDetections(ctx, queriesPath)
	if err != nil {
		return compliance.Report{}, nil, err
	}
	report := compliance.Evaluate(evidence.Root, evidence.Records, key, people, findings)
	return report, findings, nil
}

func complianceCommand(args []string) error {
	if len(args) == 0 || args[0] != "report" {
		return errors.New("usage: signalledger compliance report")
	}
	f := flag.NewFlagSet("compliance report", flag.ContinueOnError)
	bundle := f.String("bundle", "", "signed evidence bundle from collect")
	queries := f.String("queries", "", "trusted compiled Parquet detection queries")
	pubkey := f.String("pubkey", "", "trusted Ed25519 log public key as a JSON base64 string")
	approvers := f.String("approver-keys", "", "JSON mapping of trusted approver IDs to base64 Ed25519 public keys")
	format := f.String("format", "json", "json, markdown or sarif")
	artifactURI := f.String("artifact-uri", "", "relative artifact URI for SARIF output")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || *bundle == "" || *queries == "" || *pubkey == "" ||
		(*format != "json" && *format != "markdown" && *format != "sarif") {
		return errors.New("provide bundle, queries and pubkey, with format json, markdown or sarif")
	}
	report, findings, err := evaluateCompliance(context.Background(), *bundle, *queries, *pubkey, *approvers)
	if err != nil {
		return err
	}
	switch *format {
	case "markdown":
		return report.WriteMarkdown(os.Stdout)
	case "sarif":
		uri := *artifactURI
		if uri == "" {
			uri = filepath.Base(*bundle)
		}
		return sarif.FromCompliance(report, findings, uri).WriteJSON(os.Stdout)
	default:
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
}
