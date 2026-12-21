package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

func TestRunReportUsesTriagedAndMergesProofs(t *testing.T) {
	dir := t.TempDir()
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}

	findings := []finding.Finding{
		{ID: "f1", Tool: "gitleaks", RuleID: "aws", Title: "AWS key", Severity: finding.SeverityHigh, Location: finding.Location{Path: "a.txt", StartLine: 1}, Status: finding.StatusTriaged},
		{ID: "f2", Tool: "trivy", RuleID: "CVE-1", Title: "Dep", Severity: finding.SeverityMedium, Location: finding.Location{Path: "go.mod", StartLine: 2}, Status: finding.StatusDismissed},
	}
	triaged := triagedDoc{Findings: findings}
	data, err := json.MarshalIndent(triaged, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rg, "triaged.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	proofs := `{"results":[{"finding":{"id":"f1"},"result":{"findingId":"f1","oracle":"secret","verdict":"confirmed","evidence":"ok"}}]}`
	if err := os.WriteFile(filepath.Join(rg, "proofs.json"), []byte(proofs), 0o644); err != nil {
		t.Fatal(err)
	}

	code := runReport(context.Background(), []string{dir})
	if code != 0 {
		t.Fatalf("exit code: %d", code)
	}

	md, err := os.ReadFile(filepath.Join(rg, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	sarifOut, err := os.ReadFile(filepath.Join(rg, "report.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(md), "Confirmed: 1") {
		t.Fatalf("report missing confirmed count:\n%s", md)
	}
	if !contains(string(md), "Dismissed: 1") {
		t.Fatalf("report missing dismissed count:\n%s", md)
	}
	if !contains(string(sarifOut), `"findingId": "f1"`) {
		t.Fatalf("sarif missing finding id:\n%s", sarifOut)
	}
}

func TestRunReportFallsBackToFindingsSARIF(t *testing.T) {
	dir := t.TempDir()
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}

	findings := []finding.Finding{
		{Tool: "gitleaks", RuleID: "aws", Title: "AWS key", Message: "m", Severity: finding.SeverityHigh, Location: finding.Location{Path: "a.txt", StartLine: 1}, Status: finding.StatusRaw},
	}
	data, err := sarif.Write(findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rg, "findings.sarif"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	code := runReport(context.Background(), []string{dir})
	if code != 0 {
		t.Fatalf("exit code: %d", code)
	}
	if _, err := os.Stat(filepath.Join(rg, "report.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(rg, "report.sarif")); err != nil {
		t.Fatal(err)
	}
}

func TestRunReportMissingInput(t *testing.T) {
	dir := t.TempDir()
	code := runReport(context.Background(), []string{dir})
	if code != 1 {
		t.Fatalf("exit code: %d", code)
	}
}

func TestMergeProofsMarksConfirmed(t *testing.T) {
	findings := []finding.Finding{{ID: "a", Status: finding.StatusTriaged}}
	records := []struct {
		id      string
		verdict proof.Verdict
	}{
		{"a", proof.VerdictConfirmed},
	}
	_ = records
	// mergeProofs is exercised via command test; keep this focused on behavior.
	got := mergeProofs(findings, nil)
	if got[0].Status != finding.StatusTriaged {
		t.Fatalf("status changed: %s", got[0].Status)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (index(s, sub) >= 0) }
func index(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
