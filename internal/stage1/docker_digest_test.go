package stage1

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// A digest-pinned image names its content, so resolving it needs no daemon.
func TestPinnedImageNeedsNoDaemon(t *testing.T) {
	d := &cliDocker{bin: filepath.Join(t.TempDir(), "no-docker"), user: "1:1"}
	ref := "ghcr.io/example/tool@sha256:" + strings.Repeat("a", 64)
	got, err := d.ImageDigest(context.Background(), ref)
	if err != nil {
		t.Fatalf("pinned image needed the daemon: %v", err)
	}
	if got != ref {
		t.Fatalf("digest = %q, want the pinned reference %q", got, ref)
	}
	if DaemonErr(d) != nil {
		t.Fatal("daemon checked for a pinned image")
	}
}

// A tag can move to another image, so it must be resolved through the daemon.
// A missing daemon is reported, and the check is not repeated for each scanner.
func TestTagImageReportsMissingDaemon(t *testing.T) {
	d := &cliDocker{bin: filepath.Join(t.TempDir(), "no-docker"), user: "1:1"}
	for i := 0; i < 2; i++ {
		if _, err := d.ImageDigest(context.Background(), "img/tool:v1"); err == nil {
			t.Fatal("tag resolved without a daemon")
		}
	}
	if DaemonErr(d) == nil {
		t.Fatal("daemon failure not recorded")
	}
}
