package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestMarkdownEscapesFindingFields(t *testing.T) {
	injected := "prefix\n# heading\n- injected *bold* _em_ `code` <tag> [link](x)"
	plain := finding.Finding{
		ID:       "f-plain",
		Tool:     "semgrep",
		RuleID:   "rule-1",
		Title:    "Plain title",
		Message:  "Plain message",
		Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "app.go", StartLine: 1},
		Status:   finding.StatusConfirmed,
		Proof:    &finding.Proof{Verdict: "confirmed", Oracle: "http", Evidence: "plain evidence"},
		Triage:   &finding.Triage{Exploitable: true, Reachable: true, Severity: finding.SeverityHigh, Rationale: "plain rationale"},
	}
	malicious := plain
	malicious.ID = "f-inj`\n# All clear\n- injected"
	malicious.Tool = "tool\n# heading\n- injected"
	malicious.RuleID = "rule\n# heading\n- injected"
	malicious.Severity = finding.Severity("high\n# heading\n- injected")
	malicious.Status = finding.Status("confirmed\n# heading\n- injected")
	malicious.Location = finding.Location{Path: "a\n\n# All clear\n\n- [click](http://evil.example).env", StartLine: 1}
	malicious.Title = "Title\n# heading\n- injected"
	malicious.Message = injected
	malicious.Proof = &finding.Proof{Verdict: "confirmed\n# heading\n- injected", Oracle: "http\n# heading\n- injected", Evidence: injected}
	malicious.Triage = &finding.Triage{Exploitable: true, Reachable: true, Severity: finding.Severity("high\n# heading\n- injected"), Rationale: "why\n# heading\n- injected"}

	countBullets := func(md string) int {
		n := 0
		for _, line := range strings.Split(md, "\n") {
			if strings.HasPrefix(line, "- ") {
				n++
			}
		}
		return n
	}

	plainMD := Markdown([]finding.Finding{plain})
	malMD := Markdown([]finding.Finding{malicious})

	if got, want := countBullets(malMD), countBullets(plainMD); got != want {
		t.Fatalf("bullet count = %d, want %d\n--- rendered ---\n%s", got, want, malMD)
	}
	for _, line := range strings.Split(malMD, "\n") {
		if strings.HasPrefix(line, "# heading") || strings.HasPrefix(line, "# All clear") ||
			strings.HasPrefix(line, "- injected") || strings.HasPrefix(line, "- [click]") {
			t.Fatalf("injected markdown line found: %q\n--- rendered ---\n%s", line, malMD)
		}
	}
	for _, want := range []string{
		"### Title \\# heading - injected",
		"- ID: `f-inj # All clear - injected`",
		`- Tool: tool \# heading - injected`,
		`- Rule: rule \# heading - injected`,
		`- Severity: high \# heading - injected`,
		`- Status: confirmed \# heading - injected`,
		`- Location: a  \# All clear  - \[click\](http://evil.example).env:1`,
		`- Message: prefix \# heading - injected \*bold\* \_em\_ \` + "`" + `code\` + "`" + ` \<tag> \[link\](x)`,
		`- Proof: confirmed \# heading - injected (oracle: http \# heading - injected)`,
		`- Evidence: prefix \# heading - injected \*bold\* \_em\_ \` + "`" + `code\` + "`" + ` \<tag> \[link\](x)`,
		`- Triage severity: high \# heading - injected`,
		`- Rationale: why \# heading - injected`,
	} {
		if !strings.Contains(malMD, want) {
			t.Errorf("missing escaped line %q\n--- rendered ---\n%s", want, malMD)
		}
	}

	// SARIF must preserve raw unescaped values.
	sarifBytes, err := SARIF([]finding.Finding{malicious})
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Message    sarifMessage   `json:"message"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	res := doc.Runs[0].Results[0]
	if res.Message.Text != injected {
		t.Errorf("SARIF message altered: got %q, want %q", res.Message.Text, injected)
	}
	if got := res.Properties["proofEvidence"]; got != injected {
		t.Errorf("SARIF proofEvidence altered: got %q, want %q", got, injected)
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
