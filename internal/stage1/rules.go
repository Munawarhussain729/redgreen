package stage1

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"os"
	"path/filepath"
)

// redgreenRules is redgreen's own opengrep ruleset. It ships inside the
// binary and is mounted read-only into the opengrep container next to the
// registry rules.
//
//go:embed rules/redgreen.yaml
var redgreenRules []byte

// rulesFile is the name the rules have inside the mounted directory.
const rulesFile = "redgreen.yaml"

// rulesVersion is a short digest of the embedded rules. It joins the
// tool version in the cache key, so a rules change never reuses results
// produced by older rules.
func rulesVersion() string {
	sum := sha256.Sum256(redgreenRules)
	return hex.EncodeToString(sum[:])[:12]
}

// writeRules stages the embedded rules in dir, the directory the runner
// mounts read-only into the scanner.
func writeRules(dir string) error {
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, rulesFile), redgreenRules, 0o644)
}
