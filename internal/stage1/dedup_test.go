package stage1

import (
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestFingerprint(t *testing.T) {
	base := finding.Finding{
		Tool:     "t",
		RuleID:   "r",
		Message:  "m",
		Location: finding.Location{Path: "a/b.go", StartLine: 3},
	}
	if Fingerprint(base) != Fingerprint(base) {
		t.Fatal("fingerprint not stable")
	}
	tests := []struct {
		name  string
		mut   func(f *finding.Finding)
		equal bool
	}{
		{"same", func(*finding.Finding) {}, true},
		{"different tool", func(f *finding.Finding) { f.Tool = "x" }, false},
		{"different rule", func(f *finding.Finding) { f.RuleID = "x" }, false},
		{"different path", func(f *finding.Finding) { f.Location.Path = "x" }, false},
		{"different line", func(f *finding.Finding) { f.Location.StartLine = 4 }, false},
		{"different message", func(f *finding.Finding) { f.Message = "x" }, false},
		{"severity ignored", func(f *finding.Finding) { f.Severity = finding.SeverityCritical }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := base
			tt.mut(&f)
			if got := Fingerprint(f) == Fingerprint(base); got != tt.equal {
				t.Errorf("equality = %v, want %v", got, tt.equal)
			}
		})
	}
}

func mkf(tool, rule, path string, line int, msg string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		Tool:     tool,
		RuleID:   rule,
		Message:  msg,
		Severity: sev,
		Location: finding.Location{Path: path, StartLine: line},
	}
}

func TestDedup(t *testing.T) {
	tests := []struct {
		name string
		in   []finding.Finding
		want []finding.Finding // in expected output order
	}{
		{
			name: "no duplicates",
			in: []finding.Finding{
				mkf("a", "R1", "x.go", 1, "m1", finding.SeverityLow),
				mkf("a", "R1", "x.go", 2, "m1", finding.SeverityLow),
			},
			want: []finding.Finding{
				mkf("a", "R1", "x.go", 1, "m1", finding.SeverityLow),
				mkf("a", "R1", "x.go", 2, "m1", finding.SeverityLow),
			},
		},
		{
			name: "same tool same issue",
			in: []finding.Finding{
				mkf("a", "R1", "x.go", 1, "m1", finding.SeverityLow),
				mkf("a", "r1", "./x.go", 1, "m1", finding.SeverityLow),
			},
			want: []finding.Finding{
				mkf("a", "R1", "x.go", 1, "m1", finding.SeverityLow),
			},
		},
		{
			name: "cross tool keeps highest severity",
			in: []finding.Finding{
				mkf("lowsev", "R1", "x.go", 1, "m1", finding.SeverityLow),
				mkf("hisev", "R1", "/src/x.go", 1, "m1", finding.SeverityCritical),
			},
			want: []finding.Finding{
				mkf("lowsev", "R1", "x.go", 1, "m1", finding.SeverityCritical),
			},
		},
		{
			name: "different message stays separate",
			in: []finding.Finding{
				mkf("a", "R1", "x.go", 1, "m1", finding.SeverityLow),
				mkf("b", "R1", "x.go", 1, "m2", finding.SeverityLow),
			},
			want: []finding.Finding{
				mkf("a", "R1", "x.go", 1, "m1", finding.SeverityLow),
				mkf("b", "R1", "x.go", 1, "m2", finding.SeverityLow),
			},
		},
		{
			name: "sorted output",
			in: []finding.Finding{
				mkf("a", "R2", "z.go", 1, "m", finding.SeverityLow),
				mkf("a", "R1", "a.go", 5, "m", finding.SeverityLow),
				mkf("a", "R3", "a.go", 1, "m", finding.SeverityLow),
			},
			want: []finding.Finding{
				mkf("a", "R3", "a.go", 1, "m", finding.SeverityLow),
				mkf("a", "R1", "a.go", 5, "m", finding.SeverityLow),
				mkf("a", "R2", "z.go", 1, "m", finding.SeverityLow),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Dedup(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tt.want), got)
			}
			for i := range got {
				if got[i].Severity != tt.want[i].Severity ||
					got[i].Location != tt.want[i].Location ||
					got[i].RuleID != tt.want[i].RuleID {
					t.Errorf("finding %d = %+v, want %+v", i, got[i], tt.want[i])
				}
				if got[i].ID == "" {
					t.Errorf("finding %d has no fingerprint", i)
				}
			}
		})
	}
}
