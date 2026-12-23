package proof_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// trivy lists one fixed version per release line. The one that counts is
// the fix for the installed line, not the first in the list.
func TestSeveralFixedVersions(t *testing.T) {
	manifests := map[string]func(v string) string{
		"package-lock.json": func(v string) string {
			return "{\n  \"packages\": {\n    \"node_modules/minimist\": {\n      \"version\": \"" + v + "\"\n    }\n  }\n}\n"
		},
		"requirements.txt": func(v string) string { return "minimist==" + v + "\n" },
		"go.mod":           func(v string) string { return "require minimist v" + v + "\n" },
	}
	for file, manifest := range manifests {
		for _, list := range []string{"0.2.1, 1.2.3", "1.2.3, 0.2.1"} {
			dir := t.TempDir()
			path := filepath.Join(dir, file)
			put(t, path, manifest("1.2.0"))
			f := finding.Finding{Tool: "trivy", RuleID: "CVE-1",
				Message:  "Package: minimist\nInstalled Version: 1.2.0\nFixed Version: " + list,
				Location: finding.Location{Path: file}}
			res := judge(t, dir, f)
			if res.Verdict != proof.VerdictConfirmed {
				t.Errorf("%s [%s] at 1.2.0: %s (%s)", file, list, res.Verdict, res.Evidence)
				continue
			}
			test, err := generator.New().Generate(context.Background(), dir, f, res)
			if err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(t.TempDir(), "lock.sh")
			put(t, script, string(test.Content))
			for _, c := range []struct {
				version    string
				vulnerable bool
			}{{"1.2.0", true}, {"1.2.2", true}, {"1.2.3", false}, {"1.3.0", false}} {
				if err := os.WriteFile(path, []byte(manifest(c.version)), 0o644); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command("sh", script)
				cmd.Dir = dir
				if red := cmd.Run() != nil; red != c.vulnerable {
					t.Errorf("%s [%s] at %s: test red=%t", file, list, c.version, red)
				}
				want := proof.VerdictRefuted
				if c.vulnerable {
					want = proof.VerdictConfirmed
				}
				if got := judge(t, dir, f); got.Verdict != want {
					t.Errorf("%s [%s] at %s: oracle %s, want %s", file, list, c.version, got.Verdict, want)
				}
			}
		}
	}
}

// A version already at its own line's fix is not vulnerable because a
// newer line has a higher one.
func TestFixedOnAnOlderLine(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "requirements.txt"), "minimist==0.2.4\n")
	res := judge(t, dir, finding.Finding{Tool: "trivy", RuleID: "CVE-2",
		Message:  "Package: minimist\nInstalled Version: 0.2.4\nFixed Version: 1.2.6, 0.2.4",
		Location: finding.Location{Path: "requirements.txt"}})
	if res.Verdict != proof.VerdictRefuted {
		t.Fatalf("%s (%s)", res.Verdict, res.Evidence)
	}
}
