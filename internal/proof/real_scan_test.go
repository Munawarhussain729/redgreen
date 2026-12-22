package proof

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// Cases taken from trial scans of real projects.

func TestPatternRepeatedLine(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "nginx.conf", "add_header X-Frame-Options DENY;", "location / {", "  add_header X-Frame-Options DENY;", "}")
	f := finding.Finding{Tool: "opengrep", RuleID: "header-redefinition",
		Location:   finding.Location{Path: "nginx.conf", StartLine: 3, EndLine: 3},
		Properties: map[string]string{"snippet": "  add_header X-Frame-Options DENY;"}}
	res, err := patternOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictConfirmed || res.Reproducer.Files["line"] != "3" {
		t.Fatalf("verdict = %s (%s)", res.Verdict, res.Evidence)
	}
}

func TestPatternMissingRuleStaysInconclusive(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "dependabot.yml", "- package-ecosystem: npm")
	f := finding.Finding{Tool: "opengrep", RuleID: "dependabot.dependabot-missing-cooldown",
		Location:   finding.Location{Path: "dependabot.yml", StartLine: 1, EndLine: 1},
		Properties: map[string]string{"snippet": "- package-ecosystem: npm"}}
	res, err := patternOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictInconclusive || res.Reproducer != nil {
		t.Fatalf("verdict = %s (%s)", res.Verdict, res.Evidence)
	}
}

func TestDepOSVFindings(t *testing.T) {
	// a nested copy is the flagged one; the top-level copy is already fixed
	lock := `{"packages": {"node_modules/@grpc/grpc-js": {"version": "1.14.4"},
"node_modules/a/node_modules/@grpc/grpc-js": {"version": "1.9.16"}}}`
	for _, c := range []struct {
		installed, fixed, wantRange, wantFixed string
		verdict                                Verdict
	}{
		{"1.9.16", "1.14.5,1.9.17", "1.9.16..1.9.16", "1.9.17", VerdictConfirmed},
		{"1.14.4", "1.9.17,1.14.5", "1.14.4..1.14.4", "1.14.5", VerdictConfirmed},
		{"1.9.10", "1.9.11", "", "", VerdictRefuted},
		{"1.9.16", "", "1.9.16..1.9.16", "", VerdictConfirmed},
	} {
		dir := t.TempDir()
		writeSource(t, dir, "package-lock.json", lock)
		f := depFinding("osv-scanner", "package-lock.json",
			"Package '@grpc/grpc-js@"+c.installed+"' is vulnerable to 'CVE-1' (also known as 'GHSA-1').")
		if c.fixed != "" {
			f.Properties = map[string]string{"fixedVersions": c.fixed}
		}
		res, err := depOracle{}.Prove(context.Background(), dir, f)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != c.verdict {
			t.Fatalf("%s: verdict = %s (%s)", c.installed, res.Verdict, res.Evidence)
		}
		if c.wantRange == "" {
			continue
		}
		if got := res.Reproducer.Files; got["range"] != c.wantRange || got["fixed"] != c.wantFixed {
			t.Fatalf("%s: reproducer = %v", c.installed, got)
		}
	}
}
