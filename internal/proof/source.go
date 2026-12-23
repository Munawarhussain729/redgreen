package proof

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// maxSourceRead caps how much of a reported file an oracle loads. Source
// and manifest files are small; anything bigger is almost certainly not
// something a scanner finding needs in full.
const maxSourceRead = 32 << 20

// resolvePath turns a finding location (which may carry scanner-flavoured
// prefixes like /src/ or ./) into a path inside dir. Paths that would
// escape the project are rejected.
func resolvePath(dir, rel string) (string, error) {
	p := strings.TrimPrefix(rel, "file://")
	p = strings.TrimPrefix(p, "/src/")
	p = strings.TrimPrefix(p, "./")
	p = filepath.Clean(strings.TrimLeft(p, "/"))
	if p == "." || p == ".." || strings.HasPrefix(p, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("location %q resolves outside the project", rel)
	}
	return filepath.Join(dir, p), nil
}

// findLocation maps a finding location to the project-relative path of
// the file on disk, since the generated test runs on the host and cannot
// see a container path such as /src/app.py. checkov leaks its mount as
// "src/<path>" without the leading slash, so when the reported path is
// missing but the stripped one exists, the stripped path wins. A real
// src/ directory is untouched because it resolves on the first try.
func findLocation(dir, rel string) string {
	candidates := []string{rel}
	if strings.HasPrefix(rel, "src/") {
		candidates = append(candidates, strings.TrimPrefix(rel, "src/"))
	}
	for _, c := range candidates {
		p, err := resolvePath(dir, c)
		if err != nil {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if local, err := filepath.Rel(dir, p); err == nil {
			return filepath.ToSlash(local)
		}
	}
	return rel
}

// readFile loads the file a finding points at.
func readFile(dir, rel string) ([]byte, error) {
	full, err := resolvePath(dir, rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	if info.IsDir() || info.Size() > maxSourceRead {
		return nil, fmt.Errorf("%s is not a readable source file", rel)
	}
	return os.ReadFile(full)
}

// readLines loads the file a finding points at and splits it into lines.
func readLines(dir, rel string) ([]string, error) {
	data, err := readFile(dir, rel)
	if err != nil {
		return nil, err
	}
	return strings.Split(string(data), "\n"), nil
}

// regionSlice returns the 1-based inclusive line range a finding reports,
// clamped to the file. A zero end means the start line alone.
func regionSlice(lines []string, start, end int) []string {
	if start < 1 || start > len(lines) {
		return nil
	}
	if end < start {
		end = start
	}
	if end > len(lines) {
		end = len(lines)
	}
	return lines[start-1 : end]
}

// shannon is the per-character entropy of s in bits. Secret rules use it
// the same way the scanners do: real keys sit well above 3, words and
// padded dummy values below it.
func shannon(s string) float64 {
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
