package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckSourcesReadsNestedManifests(t *testing.T) {
	dir := t.TempDir()
	member := filepath.Join(dir, "packages", "a")
	if err := os.MkdirAll(member, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(member, "package.json"), []byte(`{"dependencies":{"x":"http://10.0.0.5/x.tgz"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkSources(dir, []byte(`{"workspaces":["packages/*"]}`)); err == nil {
		t.Fatal("a member manifest naming a URL was accepted")
	}
}
