package stage1

import (
	"strings"
	"testing"
)

// Every scanner image must be pinned to an explicit tag. A mutable
// :latest makes runs non-reproducible and silently defeats the
// image-digest cache key whenever the tag moves.
func TestToolImagesArePinned(t *testing.T) {
	for _, tool := range tools {
		if tool.version() == "latest" {
			t.Errorf("%s image %q is not pinned to a version tag", tool.name, tool.image)
		}
	}
}

// opengrep has no official image, so the pipeline depends on the one
// built from docker/opengrep — checksum-pinned and multi-arch. Falling
// back to a community build silently reintroduces the arm64 gap and an
// unvetted binary.
func TestOpengrepImageIsOurs(t *testing.T) {
	for _, tool := range tools {
		if tool.name != "opengrep" {
			continue
		}
		if !strings.HasPrefix(tool.image, "ghcr.io/munawarhussain729/redgreen-opengrep:") {
			t.Errorf("opengrep image %q is not the image built from docker/opengrep", tool.image)
		}
	}
}
