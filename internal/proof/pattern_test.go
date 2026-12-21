package proof

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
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

func withSnippet(f finding.Finding, snippet string) finding.Finding {
	f.Properties = map[string]string{"snippet": snippet}
	return f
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
			name: "construct anchors are rule advice",
			path: "internal/db/q.go", line: 4,
			// the message quotes the rule's example, not the flagged
			// code; matching nothing is not proof of absence
			msg:     `Detected use of "crypto/md5" hashing`,
			verdict: VerdictInconclusive,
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

// When the SARIF carries the flagged code as a snippet, the snippet is
// what may clear a finding: refuted only when none of it is left.
func TestPatternProveSnippet(t *testing.T) {
	file := []string{
		`package db`,
		``,
		`func run(u string) {`,
		`	q := fmt.Sprintf("SELECT * FROM t WHERE u = '%s'", u)`,
		`	db.Exec(q)`,
		`}`,
	}
	snippet := `	q := fmt.Sprintf("SELECT * FROM t WHERE u = '%s'", u)`

	tests := []struct {
		name    string
		line    int
		snippet string
		verdict Verdict
		repro   bool
	}{
		{
			name: "snippet still at location",
			line: 4, snippet: snippet,
			verdict: VerdictConfirmed, repro: true,
		},
		{
			name: "snippet gone entirely",
			line: 4, snippet: `	db.Exec(os.Args[0])`,
			verdict: VerdictRefuted,
		},
		{
			name: "snippet moved",
			line: 1, snippet: snippet,
			verdict: VerdictInconclusive,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, "internal/db/q.go", file...)
			f := withSnippet(patFinding("opengrep", "internal/db/q.go", "rule advice about %s", 0), tt.snippet)
			f.Location.StartLine = tt.line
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
		})
	}
}

// checkov reports paths as src/<path> — the container mount without the
// leading slash. The oracle must strip it to find the file, and the
// reproducer must carry the stripped path or the generated test greps a
// path that does not exist.
func TestPatternProveCheckovSrcPrefix(t *testing.T) {
	var sarifReport = []byte(`{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "Checkov"}},
    "results": [{
      "ruleId": "CKV_GHA_7",
      "message": {"text": "The build output cannot be affected by user parameters other than the build entry point and the top-level source location. GitHub Actions workflow_dispatch inputs MUST NOT be used."},
      "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "src/.github/workflows/ci.yml"},
        "region": {"startLine": 12}
      }}]
    }]
  }]
}`)
	fs, err := sarif.Parse(sarifReport)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	dir := t.TempDir()
	writeSource(t, dir, ".github/workflows/ci.yml",
		"name: ci", "", "jobs:", "  test:",
		"    runs-on: ubuntu-latest", "    steps:",
		"", "", "", "", "",
		"      - uses: actions/checkout@v6")
	res, err := patternOracle{}.Prove(context.Background(), dir, fs[0])
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	// the file resolves, so the verdict is the message's own
	// inconclusive — not a refuted "no longer exists"
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %s, want inconclusive (evidence: %s)", res.Verdict, res.Evidence)
	}
}

// The same src/ fallback applies to the reproducer path: a confirmed
// finding under src/ must emit the stripped path or the generated test
// greps a path that does not exist.
func TestPatternProveSrcPrefixReproducer(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, ".github/workflows/ci.yml",
		"name: ci", "steps:", "  - uses: actions/checkout@v6")
	f := patFinding("checkov", "src/.github/workflows/ci.yml", `Detected "actions/checkout@v6" usage`, 3)
	res, err := patternOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
	if got := res.Reproducer.Files["path"]; got != ".github/workflows/ci.yml" {
		t.Fatalf("reproducer path = %q, want .github/workflows/ci.yml", got)
	}
}

// A real src/ tree must not have its prefix stripped: the finding only
// resolves once the file exists where the report put it.
func TestPatternProveRealSrcDir(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "src/app/main.go",
		`package main`, `func main() { db.Exec(q) }`)
	f := patFinding("checkov", "src/app/main.go", `Detected "db.Exec(q)" call`, 2)
	res, err := patternOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
	if got := res.Reproducer.Files["path"]; got != "src/app/main.go" {
		t.Fatalf("reproducer path = %q, want src/app/main.go", got)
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
