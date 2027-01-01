package generator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func TestDepVersionReadsCRLFLockfiles(t *testing.T) {
	for file, content := range map[string]string{
		"package-lock.json": "{\n  \"packages\": {\n    \"node_modules/a\": {\n      \"version\": \"1.9.0\"\n    }\n  }\n}\n",
		"pnpm-lock.yaml":    "packages:\n\n  a@1.9.0:\n    resolution: {x}\n",
		"yarn.lock":         "a@^1.0.0:\n  version \"1.9.0\"\n",
		"poetry.lock":       "[[package]]\nname = \"a\"\nversion = \"1.9.0\"\n",
		"uv.lock":           "[[package]]\nname = \"a\"\nversion = \"1.9.0\"\n",
		"Cargo.lock":        "[[package]]\nname = \"a\"\nversion = \"1.9.0\"\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(strings.ReplaceAll(content, "\n", "\r\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"},
			proof.Result{Reproducer: &proof.Reproducer{Kind: "dep-version",
				Files: map[string]string{"path": file, "package": "a", "range": "0..1.9.0", "fixed": "2.0.2"}}})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", string(test.Content))
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Errorf("%s: green on a vulnerable tree: %s", file, out)
		}
	}
}
