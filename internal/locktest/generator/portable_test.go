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

// runWithStub runs script in dir with a stand-in for one tool first in PATH.
func runWithStub(t *testing.T, dir string, script []byte, tool, stub string) (int, string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", string(script))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

// A failing awk says nothing about the pin, so the test must not go green.
func TestDepScriptFailingAwkIsNotFixed(t *testing.T) {
	for file, content := range map[string]string{
		"requirements.txt":  "a==1.0.0\n",
		"package-lock.json": `{"packages":{"node_modules/a":{"version":"1.0.0"}}}` + "\n",
	} {
		t.Run(file, func(t *testing.T) {
			test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"},
				proof.Result{Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
					"path": file, "package": "a", "range": "0..1.0.0", "fixed": "2.0.2"}}})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, out := runWithStub(t, dir, test.Content, "awk", "echo 'awk: bad regex' >&2\nexit 1\n"); code == 0 {
				t.Fatalf("passed although awk failed: %s", out)
			}
		})
	}
}

// BusyBox grep knows neither --exclude-dir nor -I. Flagged code that moved to
// another file must keep the test red there too.
func TestMovedCodeStaysRedWithLimitedGrep(t *testing.T) {
	realGrep, err := exec.LookPath("grep")
	if err != nil {
		t.Skip("grep is not installed")
	}
	stub := `for a in "$@"; do
  case "$a" in
    --) break ;;
    --?*|-*I*) echo "grep: unrecognized option: $a" >&2; exit 2 ;;
  esac
done
exec '` + realGrep + `' "$@"
`
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"},
		proof.Result{Reproducer: &proof.Reproducer{Kind: "pattern", Files: map[string]string{
			"path": "old.go", "pattern": `fmt\.Sprintf`}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "dep.go"), []byte("fmt.Sprintf(q)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWithStub(t, dir, test.Content, "grep", stub); code != 0 {
		t.Fatalf("red although the code is gone: exit %d: %s", code, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte("fmt.Sprintf(q)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWithStub(t, dir, test.Content, "grep", stub); code == 0 {
		t.Fatalf("passed although the code only moved: %s", out)
	}
}

// An unreadable lockfile is not an empty one.
func TestUnreadableLockfileIsNotFixed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"},
		proof.Result{Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "package-lock.json", "package": "a", "range": "0..1.0.0", "fixed": "2.0.2"}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"packages":{"node_modules/a":{"version":"1.0.0"}}}`), 0o000); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", string(test.Content))
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("passed on an unreadable lockfile: %s", out)
	}
}
