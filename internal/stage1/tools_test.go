package stage1

import "testing"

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
