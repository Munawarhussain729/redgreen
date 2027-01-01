package stage1

import (
	"os"
	"testing"
)

// Tests that do not choose a user cache directory still write scan results
// somewhere, so they get a scratch one rather than the real cache.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "redgreen-stage1-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("REDGREEN_CACHE_DIR", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
