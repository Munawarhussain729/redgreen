// Package locktest turns a confirmed proof into a regression test that
// fails while the bug exists and passes once it is fixed (red to green).
package locktest

import (
	"context"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// Test is a generated regression test, not yet written to disk.
type Test struct {
	Path    string   // relative to the project root, under .redgreen/tests
	Content []byte   // self-contained; runs without redgreen installed
	RunCmd  []string // argv that exits non-zero while vulnerable, zero when fixed
}

// Generator builds a Test from a confirmed proof result.
type Generator interface {
	// Supports reports whether this generator handles the reproducer kind.
	Supports(r proof.Reproducer) bool
	// Generate must be deterministic: same finding and proof, same bytes.
	Generate(ctx context.Context, dir string, f finding.Finding, r proof.Result) (Test, error)
}
