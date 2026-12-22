package stage1

import (
	"os"
	"path/filepath"
	"testing"
)

// An uncommitted edit must change the cache key, or a rescan after a fix
// returns the old findings.
func TestTreeStateFollowsEdits(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".env", "KEY=abc")
	first := treeState(dir)

	write(".redgreen/cache/x.sarif", "{}")
	if treeState(dir) != first {
		t.Fatal("redgreen's own output changed the key")
	}
	write(".env", "KEY=")
	if treeState(dir) == first {
		t.Fatal("an edit did not change the key")
	}
}
