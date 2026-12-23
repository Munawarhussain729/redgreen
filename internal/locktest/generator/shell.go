package generator

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// recipe is the set of values a generated script needs. Reproducers carry
// them in Files under these reserved keys; any other key is the project
// relative path of the file to inspect:
//
//	path    - overrides the file to inspect
//	pattern - value regex (secret-regex) or construct regex (pattern)
//	package - dependency name (dep-version)
//	range   - affected versions as "lo..hi", inclusive (dep-version)
//	line    - 1-based line that was flagged (secret-regex, pattern)
//	rank    - which of the flagged identical lines this is, from 1
//
// Command is reproduced in the script header for provenance only.
type recipe struct {
	path    string
	pattern string
	pkg     string
	between string
	line    int
	rank    int
}

var reserved = map[string]bool{
	"path": true, "pattern": true, "package": true, "range": true, "line": true, "rank": true,
}

func parseRecipe(r proof.Reproducer) recipe {
	out := recipe{
		path:    r.Files["path"],
		pattern: r.Files["pattern"],
		pkg:     r.Files["package"],
		between: r.Files["range"],
	}
	if n, err := strconv.Atoi(r.Files["line"]); err == nil {
		out.line = n
	}
	out.rank = 1
	if n, err := strconv.Atoi(r.Files["rank"]); err == nil && n > 0 {
		out.rank = n
	}
	if out.path == "" {
		keys := make([]string, 0, len(r.Files))
		for k := range r.Files {
			if !reserved[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) > 0 {
			out.path = keys[0]
		}
	}
	if out.path == "" && len(r.Command) > 0 {
		out.path = r.Command[len(r.Command)-1]
	}
	if out.pattern == "" {
		out.pattern = patternFromCommand(r.Command)
	}
	if out.pattern == "" {
		out.pattern = r.Expect
	}
	if out.between == "" {
		out.between = rangeFromCommand(r.Command)
	}
	return out
}

// patternFromCommand recovers a regex from a grep-style command that does
// not carry it in Files. It takes the argument after an -E/-e flag, then
// falls back to the last argument before the file path.
func patternFromCommand(cmd []string) string {
	flags := map[string]bool{"-E": true, "-e": true, "--regexp": true}
	for i, a := range cmd {
		if flags[a] && i+1 < len(cmd) {
			return cmd[i+1]
		}
	}
	if len(cmd) >= 2 {
		return cmd[len(cmd)-2]
	}
	return ""
}

// rangeFromCommand finds a "lo..hi" token in a reproducer command.
func rangeFromCommand(cmd []string) string {
	for _, a := range cmd {
		if rangePattern.MatchString(strings.TrimPrefix(a, "range=")) {
			return strings.TrimPrefix(a, "range=")
		}
	}
	return ""
}

// shellQuote writes s as a POSIX shell single-quoted word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// oneLine keeps a value inside its comment line; a line break would turn
// the rest of it into shell code.
func oneLine(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}

func header(id, kind string, cmd []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: %s\n", kind, oneLine(id))
	if len(cmd) > 0 {
		fmt.Fprintf(&b, "# reproducer: %s\n", oneLine(strings.Join(cmd, " ")))
	}
	b.WriteString("set -eu\n")
	return b.String()
}

// allowedMatches is how many matching lines may remain once this finding
// is fixed: the number there now, less this finding's rank among the
// flagged ones. Fixing one of several identical lines so turns exactly
// one of their tests green.
func allowedMatches(dir, path, pattern string, rank int) int {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return 0
	}
	data, err := os.ReadFile(filepath.Join(dir, path))
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if re.MatchString(line) {
			n++
		}
	}
	return max(n-rank, 0)
}

// skippedDirs are left out when looking for a renamed file's content.
const skippedDirs = "--exclude-dir=.git --exclude-dir=.redgreen --exclude-dir=node_modules"

// matchesElsewhere counts the lines outside path that already match
// pattern, with the same grep the script runs.
func matchesElsewhere(dir, path, pattern string) int {
	data, err := os.ReadFile(filepath.Join(dir, path))
	if err != nil {
		return 0
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return 0
	}
	args := append([]string{"-rhEI"}, strings.Fields(skippedDirs)...)
	cmd := exec.Command("grep", append(args, "--", pattern, ".")...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, _ := cmd.Output() // grep exits 1 when nothing matches
	here := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if re.MatchString(line) {
			here++
		}
	}
	return max(strings.Count(string(out), "\n")-here, 0)
}

// presentScript exits non-zero while more than allowed lines of path match
// pattern. It counts over the whole file, so lines added or moved around
// the flagged one do not turn it green. When the file is gone it may have
// been renamed, so matches beyond the elsewhere already there keep it red.
func presentScript(id, kind, path, pattern string, allowed, elsewhere int, cmd []string, found string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(header(id, kind, cmd))
	fmt.Fprintf(&b, "file=%s\n", shellQuote(path))
	fmt.Fprintf(&b, "pattern=%s\n", shellQuote(pattern))
	b.WriteString(`if [ ! -f "$file" ]; then
  count=$(($(LC_ALL=C grep -rhEI ` + skippedDirs + ` -- "$pattern" . 2>/dev/null | wc -l)))
`)
	fmt.Fprintf(&b, "  if [ \"$count\" -gt %d ]; then\n", allowed+elsewhere)
	fmt.Fprintf(&b, "    echo %s >&2\n", shellQuote("file moved, "+found))
	b.WriteString(`    exit 1
  fi
  echo fixed
  exit 0
fi
status=0
count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
if [ "$status" -gt 1 ]; then
  exit "$status"
fi
`)
	fmt.Fprintf(&b, "if [ \"$count\" -gt %d ]; then\n", allowed)
	fmt.Fprintf(&b, "  echo %s >&2\n", shellQuote(found))
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("echo fixed\n")
	return b.String()
}
