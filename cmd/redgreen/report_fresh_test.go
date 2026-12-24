package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

// A report starts from the latest scan: older triage and proofs apply only to
// findings still in it, and only a proof can confirm one.
func TestReportUsesLatestScanAndOnlyProofsConfirm(t *testing.T) {
	dir := t.TempDir()
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(rule string, line int) finding.Finding {
		return finding.Finding{Tool: "opengrep", RuleID: rule, Message: rule, Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "a.js", StartLine: line}}
	}
	scanned, err := sarif.Write([]finding.Finding{mk("kept", 1), mk("new", 2)})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sarif.Parse(scanned)
	if err != nil {
		t.Fatal(err)
	}
	kept := parsed[0]
	if kept.RuleID != "kept" {
		kept = parsed[1]
	}
	kept.ID = stage1.Fingerprint(kept)
	kept.Status = finding.StatusConfirmed // as written by an older version from an AI verdict
	kept.Triage = &finding.Triage{Exploitable: true, Rationale: "looks real"}
	gone := mk("gone", 9)
	gone.ID, gone.Status = "gone-id", finding.StatusDismissed

	triaged, _ := json.Marshal(triagedDoc{Findings: []finding.Finding{kept, gone}})
	proofs := `{"results":[{"finding":{"id":"gone-id"},"result":{"findingId":"gone-id","verdict":"confirmed"}}]}`
	for name, data := range map[string][]byte{"findings.sarif": scanned, "triaged.json": triaged, "proofs.json": []byte(proofs)} {
		if err := os.WriteFile(filepath.Join(rg, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 2 || s.Confirmed != 0 || s.Dismissed != 0 || s.Untriaged != 1 {
		t.Fatalf("total=%d confirmed=%d dismissed=%d untriaged=%d, want 2 0 0 1", s.Total, s.Confirmed, s.Dismissed, s.Untriaged)
	}
}
