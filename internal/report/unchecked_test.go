package report

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestMarkdownNamesUncheckedManifests(t *testing.T) {
	findings := []finding.Finding{
		{ID: "a", Tool: "osv-scanner", RuleID: "GHSA-1", Message: "x", Location: finding.Location{Path: "Gemfile.lock"}},
		{ID: "b", Tool: "trivy", RuleID: "CVE-2", Message: "x", Location: finding.Location{Path: "services/api/composer.lock"}},
		{ID: "c", Tool: "trivy", RuleID: "CVE-3", Message: "x", Location: finding.Location{Path: "poetry.lock"}},
		{ID: "d", Tool: "trivy", RuleID: "DS001", Message: "x", Location: finding.Location{Path: "Dockerfile"}},
	}
	md := Markdown(findings)
	if !strings.Contains(md, "## Dependency manifests not checked\n") ||
		!strings.Contains(md, "\n- Gemfile.lock\n- services/api/composer.lock\n") {
		t.Fatalf("report does not name the unchecked manifests:\n%s", md)
	}
	if strings.Contains(md, "- poetry.lock") || strings.Contains(md, "- Dockerfile") {
		t.Fatalf("report names a manifest that is checked or not a dependency file:\n%s", md)
	}
}

func TestMarkdownOmitsUncheckedSectionWhenAllChecked(t *testing.T) {
	findings := []finding.Finding{
		{ID: "c", Tool: "trivy", RuleID: "CVE-3", Message: "x", Location: finding.Location{Path: "poetry.lock"}},
	}
	if md := Markdown(findings); strings.Contains(md, "Dependency manifests not checked") {
		t.Fatalf("section shown with nothing unchecked:\n%s", md)
	}
}
