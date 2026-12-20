// Package store reads the proof results written by the prove stage.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

const proofsFile = ".redgreen/proofs.json"

// Record pairs a proof result with the finding it belongs to. The prove
// stage writes one result per finding; the finding itself may be omitted
// because the reproducer already carries the file and pattern to inspect.
type Record struct {
	Finding finding.Finding `json:"finding,omitempty"`
	Result  proof.Result    `json:"result"`
}

type envelope struct {
	Results []Record `json:"results"`
}

// Load reads and parses <dir>/.redgreen/proofs.json.
func Load(dir string) ([]Record, error) {
	b, err := os.ReadFile(filepath.Join(dir, proofsFile))
	if err != nil {
		return nil, fmt.Errorf("read proofs: %w", err)
	}
	return Parse(b)
}

// Parse accepts both a record envelope and a bare array of results.
func Parse(b []byte) ([]Record, error) {
	var env envelope
	if err := json.Unmarshal(b, &env); err == nil && env.Results != nil {
		return normalize(env.Results), nil
	}

	var results []proof.Result
	if err := json.Unmarshal(b, &results); err != nil {
		return nil, fmt.Errorf("parse proofs: %w", err)
	}
	out := make([]Record, 0, len(results))
	for _, res := range results {
		out = append(out, Record{Result: res})
	}
	return normalize(out), nil
}

func normalize(recs []Record) []Record {
	out := make([]Record, 0, len(recs))
	for _, rec := range recs {
		if rec.Result.FindingID == "" {
			rec.Result.FindingID = rec.Finding.ID
		}
		if rec.Finding.ID == "" {
			rec.Finding.ID = rec.Result.FindingID
		}
		out = append(out, rec)
	}
	return out
}
