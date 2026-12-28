package stage1

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// keyToken is a run of characters a credential is typically written with.
var keyToken = regexp.MustCompile(`[A-Za-z0-9/+=_-]{16,}`)

// publishedExample matches the placeholder keys vendors print in their docs,
// such as AKIAIOSFODNN7EXAMPLE and wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY.
var publishedExample = regexp.MustCompile(`EXAMPLE(KEY)?$`)

// assignedValue and quotedValue find what else a line could be holding. A short
// password is under keyToken's length, so it shows up only by its position.
// The length matches the shortest secret a bundled rule reports. The second
// group of quotedValue is set when the string names what follows it.
var (
	assignedValue = regexp.MustCompile("[=:]\\s*[\"'`]?[^\\s\"'`,;]{8,}")
	quotedValue   = regexp.MustCompile("(\"[^\"]{8,}\"|'[^']{8,}'|`[^`]{8,}`)(\\s*[:=])?")
)

// isExampleKeyLine reports whether a line holds only published example keys.
// Every long token must be one, and nothing else may be assigned or quoted:
// any other value keeps the line in scope, so a secret next to a docs key is
// still reported.
func isExampleKeyLine(line string) bool {
	found := false
	for _, tok := range keyToken.FindAllString(line, -1) {
		if publishedExample.MatchString(tok) {
			found = true
			continue
		}
		return false
	}
	if !found {
		return false
	}
	rest := keyToken.ReplaceAllString(line, "")
	if assignedValue.MatchString(rest) {
		return false
	}
	for _, m := range quotedValue.FindAllStringSubmatch(rest, -1) {
		if m[2] == "" {
			return false
		}
	}
	return true
}

// dropExampleKeyFindings removes secret findings whose flagged line holds
// only published example keys. Documentation pages quote those keys on
// purpose. Any finding whose line cannot be read is kept.
func dropExampleKeyFindings(src string, found []finding.Finding) []finding.Finding {
	lines := map[string][]string{}
	out := found[:0]
	for _, f := range found {
		if !isSecretScanFinding(f) || f.Location.StartLine < 1 || !filepath.IsLocal(f.Location.Path) {
			out = append(out, f)
			continue
		}
		ls, ok := lines[f.Location.Path]
		if !ok {
			data, err := readInside(src, f.Location.Path)
			if err == nil {
				ls = strings.Split(string(data), "\n")
			}
			lines[f.Location.Path] = ls
		}
		if f.Location.StartLine <= len(ls) && isExampleKeyLine(ls[f.Location.StartLine-1]) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// readInside reads a project file, refusing any symlink on the way so a
// scanner-reported path cannot reach outside the project.
func readInside(root, rel string) ([]byte, error) {
	p := root
	for _, part := range strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/") {
		p = filepath.Join(p, part)
		info, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symlink", rel)
		}
	}
	return os.ReadFile(p)
}

// isSecretScanFinding limits the example-key rule to credential findings.
func isSecretScanFinding(f finding.Finding) bool {
	return strings.EqualFold(f.Tool, "gitleaks") || strings.Contains(strings.ToLower(f.RuleID), "secret")
}
