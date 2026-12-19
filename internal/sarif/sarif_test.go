package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func load(t *testing.T, name string) []finding.Finding {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse(%s): %v", name, err)
	}
	return fs
}

func TestParse(t *testing.T) {
	tests := []struct {
		fixture  string
		findings []finding.Finding
	}{
		{
			fixture: "gitleaks.sarif",
			findings: []finding.Finding{
				{
					Tool:     "gitleaks",
					RuleID:   "aws-access-token",
					Title:    "AWS Access Key",
					Message:  "AWS Access Key detected in app/config.go line 12",
					Severity: finding.SeverityHigh, // rule defaultConfiguration level
					Location: finding.Location{Path: "app/config.go", StartLine: 12, EndLine: 12},
					Status:   finding.StatusRaw,
				},
				{
					Tool:     "gitleaks",
					RuleID:   "generic-api-key",
					Title:    "Generic API Key",
					Message:  "Generic API Key detected in scripts/deploy.sh line 4",
					Severity: finding.SeverityMedium,
					Location: finding.Location{Path: "scripts/deploy.sh", StartLine: 4, EndLine: 4},
					Status:   finding.StatusRaw,
				},
			},
		},
		{
			fixture: "trivy.sarif",
			findings: []finding.Finding{
				{
					Tool:     "trivy",
					RuleID:   "CVE-2024-0001",
					Message:  "openssl: denial of service via malformed certificate",
					Severity: finding.SeverityCritical, // security-severity 9.8
					Location: finding.Location{Path: "go.sum", StartLine: 40, EndLine: 40},
					Status:   finding.StatusRaw,
					Properties: map[string]string{
						"precision": "high",
						"tags":      "vulnerability",
					},
				},
				{
					Tool:     "trivy",
					RuleID:   "CVE-2024-0002",
					Message:  "zlib: integer overflow leads to crash",
					Severity: finding.SeverityMedium, // security-severity 5.3
					Location: finding.Location{Path: "go.sum", StartLine: 77, EndLine: 77},
					Status:   finding.StatusRaw,
				},
			},
		},
		{
			fixture: "osv.sarif",
			findings: []finding.Finding{
				{
					Tool:     "osv-scanner",
					RuleID:   "GHSA-xxxx-yyyy-zzzz",
					Message:  "yaml.v3 has a stack exhaustion vulnerability",
					Severity: finding.SeverityLow,
					Location: finding.Location{Path: "go.mod", StartLine: 8, EndLine: 8},
					Status:   finding.StatusRaw,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			got := load(t, tt.fixture)
			if len(got) != len(tt.findings) {
				t.Fatalf("got %d findings, want %d", len(got), len(tt.findings))
			}
			for i, want := range tt.findings {
				if !equalFinding(got[i], want) {
					t.Errorf("finding %d:\n got %+v\nwant %+v", i, got[i], want)
				}
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	if _, err := Parse([]byte("{not sarif")); err == nil {
		t.Fatal("expected error for malformed input")
	}
}

// equalFinding compares everything except ID (assigned later) and
// Properties keys produced by Write rather than the scanner.
func equalFinding(got, want finding.Finding) bool {
	if got.Tool != want.Tool || got.RuleID != want.RuleID ||
		got.Title != want.Title || got.Message != want.Message ||
		got.Severity != want.Severity || got.Location != want.Location ||
		got.Status != want.Status {
		return false
	}
	if len(got.Properties) != len(want.Properties) {
		return false
	}
	for k, v := range want.Properties {
		if got.Properties[k] != v {
			return false
		}
	}
	return true
}

func TestWriteRoundTrip(t *testing.T) {
	for _, name := range []string{"gitleaks.sarif", "trivy.sarif", "osv.sarif"} {
		t.Run(name, func(t *testing.T) {
			before := load(t, name)
			data, err := Write(before)
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			after, err := Parse(data)
			if err != nil {
				t.Fatalf("Parse(Write output): %v", err)
			}
			if len(after) != len(before) {
				t.Fatalf("round trip changed count: %d -> %d", len(before), len(after))
			}
			for i := range before {
				if !equalFinding(after[i], before[i]) {
					t.Errorf("finding %d changed:\nbefore %+v\nafter  %+v", i, before[i], after[i])
				}
			}
		})
	}
}

func TestWriteGroupsByTool(t *testing.T) {
	fs := []finding.Finding{
		{Tool: "b", RuleID: "r1", Message: "m1", Severity: finding.SeverityLow},
		{Tool: "a", RuleID: "r2", Message: "m2", Severity: finding.SeverityHigh},
		{Tool: "b", RuleID: "r3", Message: "m3", Severity: finding.SeverityMedium},
	}
	data, err := Write(fs)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	var rep struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Runs) != 2 {
		t.Fatalf("got %d runs, want 2", len(rep.Runs))
	}
	if rep.Runs[0].Tool.Driver.Name != "b" || rep.Runs[1].Tool.Driver.Name != "a" {
		t.Fatalf("run order not preserved: %s, %s",
			rep.Runs[0].Tool.Driver.Name, rep.Runs[1].Tool.Driver.Name)
	}
	if len(rep.Runs[0].Results) != 2 || rep.Runs[0].Results[1].RuleID != "r3" {
		t.Fatal("tool b results not kept in one run")
	}
	if len(rep.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatal("rules not emitted for both ruleIds")
	}
}
