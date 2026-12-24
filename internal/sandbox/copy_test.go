package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyTreeSkipsSecretsAndLinks(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "out")
	write := func(rel, body string) {
		p := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("server.js", "app.get('/', h)")
	write("routes/orders.js", "router.post('/orders', h)")
	write(".env", "TOKEN=secret")
	write(".git/config", "x")
	write(".redgreen/findings.sarif", "x")
	write("node_modules/a/index.js", "x")
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "leak")); err != nil {
		t.Fatal(err)
	}

	if err := CopyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "routes", "orders.js")); err != nil {
		t.Fatalf("regular file not copied: %v", err)
	}
	for _, skipped := range []string{".git", ".redgreen", "node_modules", "leak"} {
		if _, err := os.Lstat(filepath.Join(dst, skipped)); err == nil {
			t.Fatalf("%s was copied", skipped)
		}
	}
	if _, err := os.Lstat(filepath.Join(dst, ".env")); err == nil {
		t.Fatal(".env was copied into the sandbox")
	}
}
