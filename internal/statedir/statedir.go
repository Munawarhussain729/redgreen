// Package statedir guards a project's .redgreen directory. The project may
// be untrusted, and a symlink in there would redirect redgreen's writes.
package statedir

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
)

// ErrSymlink reports a symlink at or under .redgreen.
var ErrSymlink = errors.New("symlinks are not allowed under .redgreen")

// Check refuses a project whose .redgreen is, or contains, a symlink.
func Check(projectDir string) error {
	root := filepath.Join(projectDir, ".redgreen")
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == root {
			return nil
		}
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		return nil
	})
}
