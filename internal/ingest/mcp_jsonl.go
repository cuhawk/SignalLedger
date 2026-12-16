package ingest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"
)

const maxJSONLLineBytes = 4 << 20

// JSONLFeed reads newline-delimited audit records from a local file for Poll.
type JSONLFeed struct {
	Vendor Vendor
	Path   string
}

func (f JSONLFeed) Fetch(ctx context.Context, _ time.Time, _ string) (Page, error) {
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	if f.Vendor != MCPAudit {
		return Page{}, errors.New("JSONL file ingest is supported only for mcp-audit")
	}
	file, err := os.Open(f.Path)
	if err != nil {
		return Page{}, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), maxJSONLLineBytes)
	var page Page
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return Page{}, err
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		raw := append(json.RawMessage(nil), line...)
		events, err := normalize(f.Vendor, raw)
		if err != nil {
			page.Rejected++
			continue
		}
		page.Events = append(page.Events, events...)
	}
	if err := scanner.Err(); err != nil {
		return Page{}, err
	}
	return page, nil
}
