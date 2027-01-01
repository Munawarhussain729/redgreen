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

func TestCheckovWritesIntoOutDir(t *testing.T) {
	for _, tl := range tools {
		if tl.name != "checkov" {
			continue
		}
		for i, a := range tl.args {
			if a == "--output-file-path" && tl.args[i+1] != "/out" {
				t.Errorf("checkov output path = %q, want the /out directory", tl.args[i+1])
			}
		}
	}
}

func TestLastLinesDropsProgressRedraws(t *testing.T) {
	got := lastLines([]byte("a\nb\r1%\r50%\r100%\nFATAL boom\n"), 2)
	if got != "100%\nFATAL boom" {
		t.Errorf("lastLines = %q", got)
	}
}

// checkov honours its inline skip annotations and downgrades the finding
// to a warning, so both spellings must be broken in project files.
func TestCheckovSkipMarkersAreNeutralized(t *testing.T) {
	for _, tl := range tools {
		if tl.name != "checkov" {
			continue
		}
		for _, want := range []string{"checkov:skip", "checkov.io/skip"} {
			found := false
			for _, m := range tl.neutralize {
				found = found || m == want
			}
			if !found {
				t.Errorf("checkov does not neutralize %q: %v", want, tl.neutralize)
			}
		}
	}
}

// The digest pin follows the tag; it must not leak into the tool version.
func TestToolVersionIgnoresDigest(t *testing.T) {
	spec := toolSpec{image: "aquasec/trivy:0.77.0@sha256:abc"}
	if got := spec.version(); got != "0.77.0" {
		t.Errorf("version() = %q, want 0.77.0", got)
	}
}
