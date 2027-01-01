package locktest_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

// TestScannerToLock shares the raw scanner fixture format with the SARIF
// tests and exercises the real prove and lock runners, not canned proofs.
// The dependency fixtures use synthetic packages and advisories. The secret
// values are fabricated locally and no scanner, network call, or Docker is used.
func TestScannerToLock(t *testing.T) {
	type source struct {
		path, before, after string
	}
	// Join fake values to avoid putting credential-shaped literals in tests.
	fakeAWSKey := "AKIA" + "QZ5X6W7V" + "8U9T0S1R"
	fakeAPIKey := "k9Xv2mQ8" + "pL4nT7wY" + "3zB6cR1s"
	tests := []struct {
		name, fixture, oracle, kind string
		sources                     []source
	}{
		{
			name: "gitleaks", fixture: "gitleaks.sarif", oracle: "secret", kind: "secret-regex",
			sources: []source{
				{"app/config.go", strings.Repeat("// fixture\n", 11) + `var key = "` + fakeAWSKey + `"` + "\n", strings.Repeat("// fixture\n", 11) + `var key = os.Getenv("AWS_ACCESS_KEY_ID")` + "\n"},
				{"scripts/deploy.sh", strings.Repeat("# fixture\n", 3) + `api_key="` + fakeAPIKey + `"` + "\n", strings.Repeat("# fixture\n", 3) + `: "${API_KEY:?must be set}"` + "\n"},
			},
		},
		{
			name: "osv-scanner", fixture: "osv-lock.sarif", oracle: "dependency", kind: "dep-version",
			sources: []source{{"go.mod", "module example.invalid/app\n\ngo 1.23\n\nrequire example.invalid/widget v1.2.3\n", "module example.invalid/app\n\ngo 1.23\n\nrequire example.invalid/widget v1.2.4\n"}},
		},
		{
			name: "trivy", fixture: "trivy-lock.sarif", oracle: "dependency", kind: "dep-version",
			sources: []source{{"requirements.txt", "demo-widget==2.1.4\n", "demo-widget==2.1.5\n"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Each fixture shares one deadline across proof, lock, verification
			// and repeated shell runs on the original and fixed sources.
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			dir := t.TempDir()
			raw, err := os.ReadFile(filepath.Join("..", "sarif", "testdata", tt.fixture))
			if err != nil {
				t.Fatal(err)
			}
			findings, err := sarif.Parse(raw)
			if err != nil || len(findings) != len(tt.sources) {
				t.Fatalf("scanner findings = %d, want %d; error = %v", len(findings), len(tt.sources), err)
			}
			expected := make(map[string]string, len(findings))
			for i, f := range findings {
				if f.Tool != tt.name || f.Location.Path != tt.sources[i].path || f.ID == "" {
					t.Fatalf("unexpected scanner finding: %+v", f)
				}
				expected[f.ID] = f.Location.Path
			}
			// Stage 1 stores normalized findings; reproduce that round-trip.
			normalized, err := sarif.Write(findings)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, ".redgreen", "findings.sarif"), string(normalized))
			for _, src := range tt.sources {
				writeFile(t, filepath.Join(dir, src.path), src.before)
			}
			proven, err := proof.NewRunner(proof.Oracles()).Run(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			if proven.Confirmed != len(expected) || proven.Refuted != 0 || proven.Inconclusive != 0 || len(proven.Results) != len(expected) {
				t.Fatalf("unexpected proof results: %+v", proven.Results)
			}
			for _, res := range proven.Results {
				path, ok := expected[res.FindingID]
				if !ok || res.Oracle != tt.oracle || res.Verdict != proof.VerdictConfirmed || res.Reproducer == nil || res.Reproducer.Kind != tt.kind || res.Reproducer.Files["path"] != path {
					t.Fatalf("unexpected proof: %+v", res)
				}
			}
			runner := locktest.NewRunner(generator.New())
			locked, err := runner.Lock(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(locked.Saved) != len(expected) || len(locked.Rejected) != 0 || len(locked.Failed) != 0 {
				t.Fatalf("unexpected lock report: %+v", locked)
			}
			seen := make(map[string]bool, len(expected))
			for _, saved := range locked.Saved {
				if _, ok := expected[saved.FindingID]; !ok || seen[saved.FindingID] || saved.State != locktest.StateRed {
					t.Fatalf("unexpected saved test: %+v", saved)
				}
				seen[saved.FindingID] = true
				assertPipelineScript(t, ctx, dir, saved.Path, 1)
			}
			for _, src := range tt.sources {
				writeFile(t, filepath.Join(dir, src.path), src.after)
			}
			for _, saved := range locked.Saved {
				assertPipelineScript(t, ctx, dir, saved.Path, 0)
			}
			verified, err := runner.Verify(ctx, dir)
			if err != nil || len(verified.Saved) != len(expected) {
				t.Fatalf("verify = %+v, error = %v", verified, err)
			}
			for _, saved := range verified.Saved {
				if !seen[saved.FindingID] || saved.State != locktest.StateGreen {
					t.Fatalf("expected saved test to turn green: %+v", saved)
				}
			}
			// Restoring the original source must turn the same scripts red again.
			for _, src := range tt.sources {
				writeFile(t, filepath.Join(dir, src.path), src.before)
			}
			for _, saved := range locked.Saved {
				assertPipelineScript(t, ctx, dir, saved.Path, 1)
			}
		})
	}
}

func assertPipelineScript(t *testing.T, ctx context.Context, dir, path string, want int) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "sh", path)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	got := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("run %s: %v", path, err)
		}
		got = exit.ExitCode()
	}
	if got != want {
		t.Fatalf("%s exit = %d, want %d (%s)", path, got, want, out)
	}
}
