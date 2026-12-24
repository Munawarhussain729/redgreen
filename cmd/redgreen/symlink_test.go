package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

func TestCommandsRefuseSymlinkedState(t *testing.T) {
	for _, link := range []string{".redgreen", ".redgreen/report.md", ".redgreen/tests"} {
		dir, outside := t.TempDir(), t.TempDir()
		path := filepath.Join(dir, link)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		// dangling target: writing through the link would create it
		if err := os.Symlink(filepath.Join(outside, "target"), path); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		for name, run := range map[string]func() error{
			"scan":   func() error { _, err := scanDir(ctx, dir); return err },
			"prove":  func() error { _, err := proveDir(ctx, dir); return err },
			"lock":   func() error { _, err := lockDir(ctx, dir, false); return err },
			"verify": func() error { _, err := lockDir(ctx, dir, true); return err },
			"report": func() error { _, err := reportDir(dir); return err },
			"triage": func() error { _, err := triageDir(ctx, dir, 0, 0, nil); return err },
		} {
			if err := run(); err == nil || !isSymlinkRefusal(err) {
				t.Errorf("%s with %s symlinked: err = %v", name, link, err)
			}
		}
		if entries, _ := os.ReadDir(outside); len(entries) != 0 {
			t.Errorf("%s: wrote outside the project", link)
		}
	}
}

func isSymlinkRefusal(err error) bool { return errors.Is(err, statedir.ErrSymlink) }
