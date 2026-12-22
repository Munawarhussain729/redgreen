package generator

import (
	"fmt"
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
//	line    - 1-based line to inspect (secret-regex, pattern)
//
// Command is reproduced in the script header for provenance only.
type recipe struct {
	path    string
	pattern string
	pkg     string
	between string
	line    int
}

var reserved = map[string]bool{
	"path": true, "pattern": true, "package": true, "range": true, "line": true,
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

// presentScript exits non-zero while pattern is found in path. When line is
// positive only that line is inspected.
func presentScript(id, kind, path, pattern string, line int, cmd []string, found string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(header(id, kind, cmd))
	fmt.Fprintf(&b, "file=%s\n", shellQuote(path))
	fmt.Fprintf(&b, "pattern=%s\n", shellQuote(pattern))
	if line > 0 {
		fmt.Fprintf(&b, "if re=\"$pattern\" awk -v n=%d 'NR==n && $0 ~ ENVIRON[\"re\"] {found=1} END {exit found ? 0 : 1}' \"$file\"; then\n", line)
	} else {
		b.WriteString("if grep -Eq -- \"$pattern\" \"$file\"; then\n")
	}
	fmt.Fprintf(&b, "  echo %s >&2\n", shellQuote(found))
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("echo fixed\n")
	return b.String()
}
