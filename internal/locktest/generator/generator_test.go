package generator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func sample() (finding.Finding, proof.Result) {
	f := finding.Finding{
		ID:       "sec-1",
		RuleID:   "generic-api-key",
		Location: finding.Location{Path: "config/app.yml", StartLine: 7},
		Status:   finding.StatusConfirmed,
	}
	r := proof.Result{
		FindingID: "sec-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "secret-regex",
			Command: []string{"grep", "-E", "[A-Z0-9]{20}", "config/app.yml"},
			Files: map[string]string{
				"path":    "config/app.yml",
				"pattern": "[A-Z0-9]{20}",
				"line":    "7",
			},
		},
	}
	return f, r
}

func TestGolden(t *testing.T) {
	f, r := sample()
	cases := []struct {
		name string
		f    finding.Finding
		r    proof.Result
	}{
		{"secret-regex", f, r},
	}

	f2 := f
	f2.ID = "dep-1"
	r2 := proof.Result{
		FindingID: "dep-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind: "dep-version",
			Files: map[string]string{
				"path":    "go.mod",
				"package": "golang.org/x/text",
				"range":   "v0.3.0..v0.3.5",
			},
		},
	}
	cases = append(cases, struct {
		name string
		f    finding.Finding
		r    proof.Result
	}{"dep-version", f2, r2})

	f3 := f
	f3.ID = "pat-1"
	f3.Location = finding.Location{Path: "internal/db/query.go", StartLine: 42}
	r3 := proof.Result{
		FindingID: "pat-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "pattern",
			Command: []string{"grep", "-E", "fmt.Sprintf", "internal/db/query.go"},
			Files: map[string]string{
				"pattern": "fmt\\.Sprintf",
				"line":    "42",
			},
		},
	}
	cases = append(cases, struct {
		name string
		f    finding.Finding
		r    proof.Result
	}{"pattern", f3, r3})

	reg := New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := reg.Generate(context.Background(), t.TempDir(), tc.f, tc.r)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			want := readGolden(t, tc.name+".sh")
			if string(got.Content) != want {
				t.Fatalf("content mismatch\n--- got ---\n%s\n--- want ---\n%s", got.Content, want)
			}
			wantPath := ".redgreen/tests/" + tc.f.ID + "-" + tc.name + ".sh"
			if got.Path != wantPath {
				t.Fatalf("path = %q, want %q", got.Path, wantPath)
			}
			wantCmd := []string{"sh", wantPath}
			if len(got.RunCmd) != len(wantCmd) {
				t.Fatalf("runcmd = %v, want %v", got.RunCmd, wantCmd)
			}
			for i := range wantCmd {
				if got.RunCmd[i] != wantCmd[i] {
					t.Fatalf("runcmd = %v, want %v", got.RunCmd, wantCmd)
				}
			}
		})
	}
}

func TestDeterministic(t *testing.T) {
	f, r := sample()
	reg := New()
	a, err := reg.Generate(context.Background(), t.TempDir(), f, r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := reg.Generate(context.Background(), t.TempDir(), f, r)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Content) != string(b.Content) || a.Path != b.Path {
		t.Fatalf("output not deterministic:\n%s\n---\n%s", a.Content, b.Content)
	}
}

func readGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return string(b)
}
