package proof

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func patFinding(tool, path, msg string, line int) finding.Finding {
	return finding.Finding{
		ID:       "f-1",
		Tool:     tool,
		RuleID:   "RULE-1",
		Message:  msg,
		Location: finding.Location{Path: path, StartLine: line},
	}
}

func TestPatternSupports(t *testing.T) {
	o := patternOracle{}
	if !o.Supports(patFinding("opengrep", "a.go", "", 1)) {
		t.Fatal("opengrep finding not supported")
	}
	if !o.Supports(patFinding("checkov", "a.tf", "", 1)) {
		t.Fatal("checkov finding not supported")
	}
	if o.Supports(patFinding("gitleaks", "a.go", "", 1)) {
		t.Fatal("gitleaks finding supported")
	}
}

func TestPatternProve(t *testing.T) {
	file := []string{
		`package db`,
		``,
		`func run(u string) {`,
		`	q := fmt.Sprintf("SELECT * FROM t WHERE u = '%s'", u)`,
		`	db.Exec(q)`,
		`}`,
	}

	tests := []struct {
		name    string
		path    string
		msg     string
		line    int
		verdict Verdict
		repro   bool
	}{
		{
			name: "construct still there",
			path: "internal/db/q.go", line: 4,
			msg:     `Detected dynamic query built with fmt.Sprintf in "fmt.Sprintf" call`,
			verdict: VerdictConfirmed, repro: true,
		},
		{
			name: "construct removed",
			path: "internal/db/q.go", line: 4,
			msg:     `Detected use of "crypto/md5" hashing`,
			verdict: VerdictRefuted,
		},
		{
			name: "construct moved",
			path: "internal/db/q.go", line: 2,
			msg:     `Detected dynamic query built with fmt.Sprintf`,
			verdict: VerdictInconclusive,
		},
		{
			name: "no anchors in message",
			path: "internal/db/q.go", line: 4,
			msg:     "Detected dangerous function usage",
			verdict: VerdictInconclusive,
		},
		{
			name: "file gone",
			path: "other/file.go", line: 1,
			msg:     `Detected "fmt.Sprintf" usage`,
			verdict: VerdictRefuted,
		},
		{
			name: "line past end",
			path: "internal/db/q.go", line: 40,
			msg:     `Detected "fmt.Sprintf" usage`,
			verdict: VerdictRefuted,
		},
		{
			name: "partial match only",
			path: "internal/db/q.go", line: 4,
			msg:     `Detected "fmt.Sprintf" feeding "os.Exec" call`,
			verdict: VerdictInconclusive,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, "internal/db/q.go", file...)
			f := patFinding("opengrep", tt.path, tt.msg, tt.line)
			res, err := patternOracle{}.Prove(context.Background(), dir, f)
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}
			if res.Verdict != tt.verdict {
				t.Fatalf("verdict = %s, want %s (evidence: %s)", res.Verdict, tt.verdict, res.Evidence)
			}
			if res.Reproducer != nil != tt.repro {
				t.Fatalf("reproducer present = %t, want %t", res.Reproducer != nil, tt.repro)
			}
			if tt.repro && res.Reproducer.Files["line"] != "4" {
				t.Fatalf("reproducer line = %s, want 4", res.Reproducer.Files["line"])
			}
		})
	}
}

func TestPatternAnchors(t *testing.T) {
	got := patternAnchors(`Detected dynamic query built with fmt.Sprintf in "db.Exec(q)"`)
	want := []string{"db.Exec(q)", "db.Exec", "fmt.Sprintf"}
	if len(got) != len(want) {
		t.Fatalf("anchors = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("anchor %d = %q, want %q", i, got[i], want[i])
		}
	}
	if n := len(patternAnchors("no code in this message")); n != 0 {
		t.Fatalf("got %d anchors from prose", n)
	}
}
