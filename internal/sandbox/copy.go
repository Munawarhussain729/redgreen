package sandbox

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// skipDirs are never copied into the staging area: VCS data, redgreen's own
// state, and dependencies that the install step rebuilds.
var skipDirs = map[string]bool{".git": true, ".redgreen": true, "node_modules": true}

// CopyTree copies the regular files under src into dst. Symlinks are
// skipped, so nothing outside the project can be pulled in through a link.
func CopyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() || isEnvFile(d.Name()) {
			return nil
		}
		return copyFile(path, filepath.Join(dst, rel))
	})
}

// isEnvFile keeps .env files out of the staged copy: they hold the project's
// secrets, and the sandbox must not carry them into a container.
func isEnvFile(name string) bool {
	return name == ".env" || strings.HasPrefix(name, ".env.")
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
