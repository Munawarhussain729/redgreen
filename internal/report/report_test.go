package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func sampleFindings() []finding.Finding {
	return []finding.Finding{
		{
			ID:       "f-1",
			Tool:     "gitleaks",
			RuleID:   "aws-access-key",
			Title:    "AWS access key",
			Message:  "Potential AWS access key found",
			Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "config/aws.yml", StartLine: 12, EndLine: 12},
			Status:   finding.StatusConfirmed,
			Triage: &finding.Triage{
				Exploitable: true,
				Reachable:   true,
				Severity:    finding.SeverityHigh,
				Rationale:   "Key is loaded at startup.",
			},
		},
		{
			ID:       "f-2",
			Tool:     "trivy",
			RuleID:   "CVE-2024-0001",
			Title:    "Vulnerable dependency",
			Message:  "Outdated package with known issue",
			Severity: finding.SeverityMedium,
			Location: finding.Location{Path: "go.mod", StartLine: 5},
			Status:   finding.StatusDismissed,
			Triage: &finding.Triage{
				Exploitable: false,
				Reachable:   false,
				Severity:    finding.SeverityLow,
				Rationale:   "Dependency is not used in reachable code.",
			},
		},
		{
			ID:       "f-3",
			Tool:     "semgrep",
			RuleID:   "go.sql.string-concat",
			Title:    "SQL string concatenation",
			Message:  "Query built from user input",
			Severity: finding.SeverityCritical,
			Location: finding.Location{Path: "internal/db/query.go", StartLine: 44, EndLine: 48},
			Status:   finding.StatusRaw,
		},
	}
}

func TestMarkdownGolden(t *testing.T) {
	got := Markdown(sampleFindings())
	want := readGolden(t, "report.md")
	if got != want {
		t.Fatalf("markdown mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestSARIFGolden(t *testing.T) {
	gotBytes, err := SARIF(sampleFindings())
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}

	var got any
	if err := json.Unmarshal(gotBytes, &got); err != nil {
		t.Fatalf("unmarshal generated sarif: %v", err)
	}

	wantBytes := readGoldenBytes(t, "report.sarif.json")
	var want any
	if err := json.Unmarshal(wantBytes, &want); err != nil {
		t.Fatalf("unmarshal golden sarif: %v", err)
	}

	gotNorm, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("marshal got: %v", err)
	}
	wantNorm, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatalf("marshal want: %v", err)
	}

	if string(gotNorm) != string(wantNorm) {
		t.Fatalf("sarif mismatch\n--- got ---\n%s\n--- want ---\n%s", gotNorm, wantNorm)
	}
}

func TestSummarize(t *testing.T) {
	s := Summarize(sampleFindings())
	if s.Total != 3 {
		t.Fatalf("total: %d", s.Total)
	}
	if s.Confirmed != 1 || s.Dismissed != 1 || s.Untriaged != 1 || s.Triaged != 2 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if s.BySeverity[finding.SeverityHigh] != 1 {
		t.Fatalf("high count: %d", s.BySeverity[finding.SeverityHigh])
	}
}

func readGolden(t *testing.T, name string) string {
	t.Helper()
	return string(readGoldenBytes(t, name))
}

func readGoldenBytes(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return b
}
