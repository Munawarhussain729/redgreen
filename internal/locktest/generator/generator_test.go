package generator

import (
	"context"
	"os"
	"os/exec"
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

func TestDepVersionStaysRedBelowFixed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fixed string
		cases []struct {
			name    string
			content string
			red     bool
		}
	}{
		{
			name:  "fixed 2.0",
			fixed: "2.0",
			cases: []struct {
				name    string
				content string
				red     bool
			}{
				{"vulnerable pinned", "requests==1.0\n", true},
				{"partial upgrade below fixed", "requests==1.5\n", true},
				{"fixed version", "requests==2.0\n", false},
				{"above fixed", "requests==2.1\n", false},
			},
		},
		{
			name:  "fixed 2.5",
			fixed: "2.5",
			cases: []struct {
				name    string
				content string
				red     bool
			}{
				{"patch below fixed", "requests==2.4.1\n", true},
				{"fixed version", "requests==2.5\n", false},
			},
		},
	} {
		test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f-1"}, proof.Result{
			Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
				"path": "requirements.txt", "package": "requests", "range": "0..1.0", "fixed": tc.fixed,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range tc.cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(c.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "t.sh")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if (err != nil) != c.red {
				t.Fatalf("%s/%s: red=%t want %t: %s", tc.name, c.name, err != nil, c.red, out)
			}
		}
	}
}

func TestDepVersionReadsExactPackage(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f-2"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "requirements.txt", "package": "flask", "range": "0..1.0", "fixed": "2.1",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		content string
		red     bool
	}{
		{"vulnerable with similar package before", "flask-cors==4.0.1\nflask==1.0\n", true},
		{"comment mentions package", "# flask is great\nflask-cors==4.0.1\nflask==1.0\n", true},
		{"fixed with similar package in range", "flask-cors==1.5\nflask==2.5\n", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Fatalf("%s: red=%t want %t: %s", c.name, err != nil, c.red, out)
		}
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
