package stage1

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

// Results are stored in the user cache, never in the scanned project.
func TestScanCacheStaysOutOfProject(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("REDGREEN_CACHE_DIR", cacheHome)

	f := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	r, project := newTestRunner(t, f, []toolSpec{{name: "toola", image: "img/a:v1"}})
	if _, err := r.Run(context.Background(), project); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(project, ".redgreen", "cache")); !os.IsNotExist(err) {
		t.Fatalf("scan cache written inside the project: stat err=%v", err)
	}
	entries, err := os.ReadDir(r.cache.dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one entry in the user cache %q: %v (%v)", r.cache.dir, entries, err)
	}
	if !strings.HasPrefix(r.cache.dir, cacheHome+string(filepath.Separator)) {
		t.Fatalf("cache dir %q is outside the user cache %q", r.cache.dir, cacheHome)
	}
}

// A file planted in the project must not seed a cache hit, even when it
// carries the exact name the cache would use.
func TestPlantedProjectCacheEntryIsIgnored(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())

	f := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	r, project := newTestRunner(t, f, []toolSpec{{name: "toola", image: "img/a:v1"}})
	commit := r.commitHash(project) + "\x00" + treeState(project)
	empty, err := sarif.Write(nil)
	if err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(project, ".redgreen", "cache",
		fmt.Sprintf("toola-%s.sarif", Key(commit, "toola", "v1+r4", "sha256:a")))
	if err := os.MkdirAll(filepath.Dir(planted), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted, empty, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := r.Run(context.Background(), project)
	if err != nil {
		t.Fatal(err)
	}
	if f.runsFor("img/a:v1") != 1 {
		t.Fatalf("planted entry served instead of a scan (runs=%d)", f.runsFor("img/a:v1"))
	}
	if len(res.Findings) != 1 {
		t.Fatalf("scanner findings lost to a planted cache: %+v", res.Findings)
	}
}
