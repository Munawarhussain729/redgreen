package stage1

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

// Cache stores each scanner's normalized findings under
// <project>/.redgreen/cache, keyed by commit and file state + tool name/version +
// image digest. Any change to the code under scan or to the scanner
// itself produces a different key, so entries never go stale.
type Cache struct {
	dir string
}

func NewCache(projectDir string) *Cache {
	// docker bind mounts need an absolute path, and the trivy db dir
	// under here is mounted
	if abs, err := filepath.Abs(projectDir); err == nil {
		projectDir = abs
	}
	return &Cache{dir: filepath.Join(projectDir, ".redgreen", "cache")}
}

// Key is exported for tests and for callers that want to inspect or
// prune cache entries.
func Key(commit, tool, version, digest string) string {
	sum := sha256.Sum256([]byte(commit + "\x00" + tool + "\x00" + version + "\x00" + digest))
	return hex.EncodeToString(sum[:16])
}

// Load returns cached findings for one tool, or nil,false on a miss.
func (c *Cache) Load(commit, tool, version, digest string) ([]finding.Finding, bool) {
	data, err := os.ReadFile(c.path(commit, tool, version, digest))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	found, err := sarif.Parse(data)
	if err != nil {
		return nil, false
	}
	for i := range found {
		found[i].Tool = tool
	}
	return found, true
}

// Store writes findings as SARIF so the cache round-trips through the
// same parser as live output.
func (c *Cache) Store(commit, tool, version, digest string, found []finding.Finding) error {
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return err
	}
	data, err := sarif.Write(found)
	if err != nil {
		return err
	}
	return os.WriteFile(c.path(commit, tool, version, digest), data, 0o644)
}

func (c *Cache) path(commit, tool, version, digest string) string {
	return filepath.Join(c.dir, fmt.Sprintf("%s-%s.sarif", tool, Key(commit, tool, version, digest)))
}
