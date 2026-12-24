package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Target is one suspected finding to replay.
type Target struct {
	FindingID string
	Path      string
	Line      int
	RuleID    string
}

// Candidates returns the findings the prove stage left as suspected: the
// auth rules, which no oracle can confirm statically.
func Candidates(dir string) ([]Target, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".redgreen", "proofs.json"))
	if err != nil {
		return nil, fmt.Errorf("read proofs (run prove first): %w", err)
	}
	var doc struct {
		Results []struct {
			Finding struct {
				ID       string `json:"id"`
				RuleID   string `json:"ruleId"`
				Location struct {
					Path      string `json:"path"`
					StartLine int    `json:"startLine"`
				} `json:"location"`
			} `json:"finding"`
			Result struct {
				Oracle string `json:"oracle"`
			} `json:"result"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse proofs: %w", err)
	}
	var out []Target
	for _, r := range doc.Results {
		if r.Result.Oracle != "suspect" {
			continue
		}
		out = append(out, Target{
			FindingID: r.Finding.ID,
			Path:      r.Finding.Location.Path,
			Line:      r.Finding.Location.StartLine,
			RuleID:    r.Finding.RuleID,
		})
	}
	return out, nil
}
