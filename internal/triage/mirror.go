package triage

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// maxMirrorBytes bounds the redacted copy; files past it are left out.
const maxMirrorBytes = 64 << 20

// RedactedCopy writes a redacted copy of projectDir to a temporary directory,
// so an AI CLI with file tools never opens the original files. Sensitive
// files, symlinks, binaries, large files and dependency or tool folders are
// left out, and lines the scanners flagged as secrets are masked. The returned
// cleanup removes the copy.
func RedactedCopy(projectDir string, findings []finding.Finding) (string, func(), error) {
	root, err := filepath.EvalSymlinks(projectDir)
	if err != nil {
		return "", nil, err
	}
	dst, err := os.MkdirTemp("", "redgreen-triage-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dst) }
	total := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are left out
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".redgreen", ".claude", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxSourceBytes {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || isSensitivePath(rel) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(data, 0) >= 0 || total+len(data) > maxMirrorBytes {
			return nil
		}
		total += len(data)
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		return os.WriteFile(out, []byte(redactSource(string(data), rel, findings)), 0o600)
	})
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return dst, cleanup, nil
}

// redactSource applies the slice redaction to a whole file, keeping line numbers.
func redactSource(text, rel string, findings []finding.Finding) string {
	lines := strings.Split(Redact(strings.ReplaceAll(text, "\r\n", "\n")), "\n")
	maskSecretFindingLines(lines, filepath.ToSlash(rel), finding.Finding{}, findings)
	maskHighEntropyLiterals(lines)
	return strings.Join(lines, "\n")
}
