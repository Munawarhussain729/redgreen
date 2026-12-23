package proof

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// writeSource drops lines into a file under dir and returns nothing; the
// finding then points at rel:line.
func writeSource(t *testing.T, dir, rel string, lines ...string) {
	t.Helper()
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func leakFinding(tool, rule, path string, line int) finding.Finding {
	return finding.Finding{
		ID:       "f-1",
		Tool:     tool,
		RuleID:   rule,
		Location: finding.Location{Path: path, StartLine: line, EndLine: line},
	}
}

func TestSecretSupports(t *testing.T) {
	o := secretOracle{}
	if !o.Supports(leakFinding("gitleaks", "aws-access-token", "a.go", 1)) {
		t.Fatal("gitleaks finding not supported")
	}
	if o.Supports(leakFinding("trivy", "aws-access-token", "a.go", 1)) {
		t.Fatal("non-gitleaks finding supported")
	}
}

func TestSecretProve(t *testing.T) {
	tests := []struct {
		name    string
		rule    string
		line    int
		file    []string
		path    string
		verdict Verdict
		repro   bool
	}{
		{
			name: "aws key still present",
			rule: "aws-access-token",
			path: "app/config.go", line: 2,
			file:    []string{`package app`, `var key = "AKIAQZ5X6W7V8U9T0S1R"`},
			verdict: VerdictConfirmed, repro: true,
		},
		{
			name: "documented example key",
			rule: "aws-access-token",
			path: "README.md", line: 1,
			file:    []string{`aws_access_key_id = AKIAIOSFODNN7EXAMPLE`},
			verdict: VerdictRefuted,
		},
		{
			name: "padded dummy key",
			rule: "aws-access-token",
			path: "a.go", line: 1,
			file:    []string{`key = "AKIAAAAAAAAAAAAAAAAA"`},
			verdict: VerdictRefuted,
		},
		{
			name: "env var reference",
			rule: "generic-api-key",
			path: "cfg.yml", line: 1,
			file:    []string{`password: "${SECRET_KEY}"`},
			verdict: VerdictRefuted,
		},
		{
			name: "generic high entropy value",
			rule: "generic-api-key",
			path: "deploy.sh", line: 1,
			file:    []string{`api_key = "k9Xv2mQ8pL4nT7wY3zB6cR1sF5hJ"`},
			verdict: VerdictConfirmed, repro: true,
		},
		{
			name: "file deleted",
			rule: "aws-access-token",
			path: "gone.txt", line: 1,
			file:    nil,
			verdict: VerdictRefuted,
		},
		{
			name: "line past end",
			rule: "aws-access-token",
			path: "a.go", line: 9,
			file:    []string{`package a`},
			verdict: VerdictRefuted,
		},
		{
			name: "rule shape gone, nothing remains",
			rule: "aws-access-token",
			path: "a.go", line: 1,
			file:    []string{`region = "us-east-1"`},
			verdict: VerdictRefuted,
		},
		{
			name: "rule shape gone, other credential remains",
			rule: "aws-access-token",
			path: "a.sh", line: 1,
			file:    []string{`token = "k9Xv2mQ8pL4nT7wY3zB6cR1sF5hJ"`},
			verdict: VerdictInconclusive,
		},
		{
			name: "unknown rule, plain line",
			rule: "some-custom-rule",
			path: "a.go", line: 1,
			file:    []string{`x := 1`},
			verdict: VerdictInconclusive,
		},
		{
			name: "private key header",
			rule: "private-key",
			path: "key.pem", line: 1,
			file:    []string{`-----BEGIN RSA PRIVATE KEY-----`, `MIIE...`},
			verdict: VerdictConfirmed, repro: true,
		},
		{
			name: "placeholder only",
			rule: "generic-api-key",
			path: "cfg.yml", line: 1,
			file:    []string{`token: "dummydummydummy1"`},
			verdict: VerdictRefuted,
		},
		{
			name: "assigned credential under 20 chars",
			rule: "generic-api-key",
			path: "apps/api/vitest.config.ts", line: 1,
			// the value is shorter than the bare-token floor; only the
			// assignment shape carries it
			file:    []string{`apiKey: "x9Kp2mQ8vL4nT7wYz",`},
			verdict: VerdictConfirmed, repro: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.file != nil {
				writeSource(t, dir, tt.path, tt.file...)
			}
			f := leakFinding("gitleaks", tt.rule, tt.path, tt.line)
			res, err := secretOracle{}.Prove(context.Background(), dir, f)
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

// The reproducer pattern must match the line the verdict was based on —
// a lock test that cannot see the finding it was generated for proves
// nothing. A fixed {20,} floor, for example, misses every shorter value.
func TestSecretReproducerMatchesLine(t *testing.T) {
	line := `apiKey: "x9Kp2mQ8vL4nT7wYz",`
	dir := t.TempDir()
	writeSource(t, dir, "apps/api/vitest.config.ts", line)
	f := leakFinding("gitleaks", "generic-api-key", "apps/api/vitest.config.ts", 1)
	res, err := secretOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
	pattern, ok := res.Reproducer.Files["pattern"]
	if !ok {
		t.Fatal("reproducer has no pattern")
	}
	if !regexp.MustCompile(pattern).MatchString(line) {
		t.Fatalf("reproducer pattern %q does not match %q", pattern, line)
	}
	if strings.Contains(pattern, "x9Kp2mQ8vL4nT7wYz") {
		t.Fatalf("secret leaked into pattern: %s", pattern)
	}
}

// TestSecretRedaction makes sure evidence and the reproducer never carry
// the credential itself.
func TestSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	secret := "AKIAQZ5X6W7V8U9T0S1R"
	writeSource(t, dir, "app/config.go", `package app`, `var key = "`+secret+`"`)
	f := leakFinding("gitleaks", "aws-access-token", "app/config.go", 2)
	res, err := secretOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s", res.Verdict)
	}
	blob := res.Evidence + res.Reproducer.Expect + strings.Join(res.Reproducer.Command, " ")
	for _, v := range res.Reproducer.Files {
		blob += v
	}
	if strings.Contains(blob, secret) {
		t.Fatalf("secret leaked into result: %s", blob)
	}
}

func TestLooksPlaceholder(t *testing.T) {
	for _, v := range []string{
		"AKIAIOSFODNN7EXAMPLE", "your-api-key-here", "xxxxxxxxxx",
		"CHANGEME123", "${API_KEY}", "$TOKEN", "<INSERT_KEY>",
		"1234567890", "abcdefghij", "sample_secret_9", "FAKEFAKE9",
	} {
		if !looksPlaceholder(v, false) {
			t.Errorf("%q not flagged as placeholder", v)
		}
	}
	for _, v := range []string{
		"AKIAQZ5X6W7V8U9T0S1R", "k9Xv2mQ8pL4nT7wY3zB6cR1sF5hJ",
	} {
		if looksPlaceholder(v, false) {
			t.Errorf("%q wrongly flagged as placeholder", v)
		}
	}
}
