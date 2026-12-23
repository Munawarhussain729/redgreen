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

// The generated package-lock test must judge every copy of the package,
// and must not mistake another package's dependency range for a version.
func TestPackageLockScript(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "package-lock.json", "package": "ms", "range": "2.0.0..2.0.0", "fixed": "2.1.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	lock := func(top, nested string) string {
		return `{
  "packages": {
    "node_modules/debug": {
      "version": "4.0.0",
      "dependencies": {
        "ms": "2.0.0"
      }
    },
    "node_modules/ms": {
      "version": "` + top + `"
    },
    "node_modules/debug/node_modules/ms": {
      "version": "` + nested + `"
    },
    "node_modules/pretty-ms": {
      "version": "2.0.0"
    }
  }
}
`
	}
	for _, c := range []struct {
		name, content string
		red           bool
	}{
		{"top copy vulnerable", lock("2.0.0", "2.1.3"), true},
		{"nested copy vulnerable", lock("2.1.3", "2.0.0"), true},
		{"later patch still below fix", lock("2.0.5", "2.1.3"), true},
		{"downgrade below range stays vulnerable", lock("0.9.0", "2.1.3"), true},
		{"all fixed", lock("2.1.0", "2.1.3"), false},
	} {
		dir := t.TempDir()
		for name, content := range map[string]string{"package-lock.json": c.content, "t.sh": string(test.Content)} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Errorf("%s: red = %t, want %t: %s", c.name, err != nil, c.red, out)
		}
	}
}

func TestPackageLockScriptSameMajorFixedVersions(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "package-lock.json", "package": "a", "range": "0..2.0.0", "fixed": "2.0.2", "fixedVersions": "1.1.12,2.0.2",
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
		{
			name: "same-major vulnerable copy is red",
			content: `{
  "packages": {
    "node_modules/a": {"version": "2.0.0"},
    "node_modules/b/node_modules/a": {"version": "1.1.12"}
  }
}`,
			red: true,
		},
		{
			name: "other release line already fixed is green",
			content: `{
  "packages": {
    "node_modules/a": {"version": "1.1.12"}
  }
}`,
			red: false,
		},
	} {
		dir := t.TempDir()
		for name, content := range map[string]string{"package-lock.json": c.content, "t.sh": string(test.Content)} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Errorf("%s: red = %t, want %t: %s", c.name, err != nil, c.red, out)
		}
	}
}

// Escaped metacharacters must reach awk intact, or a test for a line with
// ( $ . in it passes while the code is still there.
func TestLinePatternKeepsEscapes(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "pattern", Files: map[string]string{
			"path": "a.js", "pattern": `run\("\$\{x\}"\)\.sync`, "line": "1",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, content := range map[string]string{"a.js": "run(\"${x}\").sync\n", "t.sh": string(test.Content)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "t.sh")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("test passed on vulnerable code: %s", out)
	}
}
