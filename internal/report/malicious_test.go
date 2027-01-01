package report

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestMarkdownListsMaliciousPackagesFirst(t *testing.T) {
	findings := []finding.Finding{
		{ID: "a", Tool: "osv-scanner", RuleID: "CVE-1", Message: "plain advisory", Location: finding.Location{Path: "package-lock.json"}},
		{ID: "b", Tool: "osv-scanner", RuleID: "MAL-2025-47141", Message: "Package 'bad@4.1.1' is vulnerable", Location: finding.Location{Path: "package-lock.json"}},
		{ID: "c", Tool: "osv-scanner", RuleID: "MAL-2025-1", Message: "removed", Location: finding.Location{Path: "package-lock.json"},
			Proof: &finding.Proof{Verdict: "refuted"}},
	}
	md := Markdown(findings)
	start := strings.Index(md, "## Malicious packages\n")
	if start < 0 || start > strings.Index(md, "## Confirmed") {
		t.Fatalf("no malicious package section ahead of the findings:\n%s", md)
	}
	section := md[start:strings.Index(md, "## Confirmed")]
	if !strings.Contains(section, "MAL-2025-47141") || strings.Contains(section, "CVE-1") || strings.Contains(section, "MAL-2025-1\n") || strings.Contains(section, "removed") {
		t.Fatalf("wrong entries in the section:\n%s", section)
	}
}

func TestMarkdownOmitsMaliciousSectionWithoutOne(t *testing.T) {
	findings := []finding.Finding{{ID: "a", Tool: "trivy", RuleID: "CVE-1", Message: "x"}}
	if md := Markdown(findings); strings.Contains(md, "Malicious packages") {
		t.Fatalf("section shown with no malicious package:\n%s", md)
	}
}
