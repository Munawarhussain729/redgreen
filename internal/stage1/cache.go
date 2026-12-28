package stage1

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

// Cache stores each scanner's normalized findings under
// <project>/.redgreen/cache, keyed by commit and file state + tool name/version +
// image digest. Any change to the code under scan or to the scanner
// itself produces a different key; advisory tools additionally expire
// after a maximum age.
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
	return c.LoadFresh(commit, tool, version, digest, time.Time{}, 0)
}

// LoadFresh returns cached findings for one tool, or nil,false on a miss or
// when maxAge > 0 and the entry is at least that old relative to now.
func (c *Cache) LoadFresh(commit, tool, version, digest string, now time.Time, maxAge time.Duration) ([]finding.Finding, bool) {
	p := c.path(commit, tool, version, digest)
	if maxAge > 0 {
		info, err := os.Stat(p)
		if err != nil || now.Sub(info.ModTime()) >= maxAge {
			return nil, false
		}
	}
	data, err := os.ReadFile(p)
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

// Match only names produced by path, including tools with hyphens in their names.
var cacheEntryName = regexp.MustCompile(`^(.+)-[0-9a-f]{32}\.sarif$`)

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
	// Snapshot first so concurrent stores of new keys cannot prune each other.
	// Cleanup is best-effort and only follows a successful write.
	entries, _ := os.ReadDir(c.dir)
	path := c.path(commit, tool, version, digest)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || entry.Name() == filepath.Base(path) {
			continue
		}
		if match := cacheEntryName.FindStringSubmatch(entry.Name()); match != nil && match[1] == tool {
			_ = os.Remove(filepath.Join(c.dir, entry.Name()))
		}
	}
	return nil
}

func (c *Cache) path(commit, tool, version, digest string) string {
	return filepath.Join(c.dir, fmt.Sprintf("%s-%s.sarif", tool, Key(commit, tool, version, digest)))
}
