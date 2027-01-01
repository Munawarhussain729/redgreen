package generator

import (
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Munawarhussain729/redgreen/internal/projectfile"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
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
	data, err := projectfile.ReadRegular(dir, path)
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

// spaceRun matches the white space that flatten collapses.
var spaceRun = regexp.MustCompile(`[[:space:]]+`)

// flatten joins a file the way flatAwk does: a trailing backslash is
// dropped, every line ends in a space, and each run of white space becomes
// one space. A construct split over lines then reads as it did on one line.
func flatten(data string) string {
	if data == "" {
		return ""
	}
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(data, "\n"), "\n") {
		l := strings.TrimRightFunc(line, unicode.IsSpace)
		b.WriteString(strings.TrimSuffix(l, `\`))
		b.WriteByte(' ')
	}
	return spaceRun.ReplaceAllString(b.String(), " ")
}

// flatCount counts the matches of pattern in flatten(data), taking them
// left to right the way flatAwk does, so the baseline and the script agree.
func flatCount(data, pattern string) int {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return 0
	}
	buf := flatten(data)
	n := 0
	for len(buf) > 0 {
		loc := re.FindStringIndex(buf)
		if loc == nil || loc[0] >= len(buf) {
			break
		}
		if loc[1] == loc[0] {
			buf = buf[loc[0]+1:]
			continue
		}
		n++
		buf = buf[loc[1]:]
	}
	return n
}

// allowedFlat is allowedMatches for the flattened file: the matches there
// now, less this finding's rank among the flagged ones.
func allowedFlat(dir, path, pattern string, rank int) int {
	data, err := projectfile.ReadRegular(dir, path)
	if err != nil {
		return 0
	}
	return max(flatCount(string(data), pattern)-rank, 0)
}

// flatAwk prints how many matches of $PATTERN the flattened file holds. It
// reads the whole file, so POSIX awk is enough on macOS and Linux, and the
// pattern comes from the environment so no escape processing touches it.
const flatAwk = `{ l = $0; sub(/\\[[:space:]]*$/, "", l); buf = buf l " " }
END {
  gsub(/[[:space:]]+/, " ", buf); n = 0
  while (length(buf) > 0 && match(buf, ENVIRON["PATTERN"])) {
    if (RLENGTH > 0) { n++; buf = substr(buf, RSTART + RLENGTH) }
    else { buf = substr(buf, RSTART + 1) }
  }
  print n
}`

// treeCountFunc defines tree_count, which prints how many lines under the
// current folder match a pattern; the first argument is E for a regex or F
// for fixed text. It uses find because BusyBox grep has no --exclude-dir. A
// tool that is missing or rejects the pattern is an error, never a count of 0.
const treeCountFunc = `tree_count() {
  command -v find >/dev/null || { echo "find is not installed" >&2; exit 2; }
  rc=0
  LC_ALL=C grep "-$1" -- "$2" /dev/null || rc=$?
  if [ "$rc" -gt 1 ]; then
    exit "$rc"
  fi
  # BusyBox grep cannot skip binary files, so there they are searched too
  text=""
  if echo x | grep -qI x 2>/dev/null; then
    text="-I"
  fi
  echo $(($(LC_ALL=C find . -type d \( -name .git -o -name .redgreen -o -name node_modules \) -prune -o -type f -exec grep "-h$1" $text -- "$2" {} + 2>/dev/null | wc -l)))
}
`

// flaggedLine returns the trimmed text of the 1-based line in dir/path for
// exact-line moved checks, or "" when unavailable or containing a secret.
func flaggedLine(dir, path string, line int) string {
	if line < 1 {
		return ""
	}
	data, err := projectfile.ReadRegular(dir, path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if line > len(lines) {
		return ""
	}
	text := strings.TrimSpace(lines[line-1])
	if text == "" || scrub.Contains(text) {
		return ""
	}
	return text
}

// matchesElsewhere counts the lines outside path that already match
// pattern, with the same shell function the script runs.
func matchesElsewhere(dir, path, pattern string, fixed bool) int {
	data, err := projectfile.ReadRegular(dir, path)
	if err != nil {
		return 0
	}
	var re *regexp.Regexp
	mode := "E"
	if fixed {
		mode = "F"
	} else {
		var err error
		re, err = regexp.Compile(pattern)
		if err != nil {
			return 0
		}
	}
	cmd := exec.Command("sh", "-c", treeCountFunc+`tree_count "$1" "$2"`, "sh", mode, pattern)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	total, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0
	}
	here := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if fixed && strings.Contains(line, pattern) || !fixed && re.MatchString(line) {
			here++
		}
	}
	return max(total-here, 0)
}

// presentScript exits non-zero while more than allowed lines of path match
// pattern, while more than flat matches remain once the file is flattened,
// or while matches outside path exceed elsewhere (or allowedMoved+elsewhere
// when path is gone).
func presentScript(id, kind, path, pattern, movedPattern string, movedFixed bool, allowed, flat, elsewhere int, cmd []string, found string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(header(id, kind, cmd))
	fmt.Fprintf(&b, "file=%s\n", shellQuote(path))
	fmt.Fprintf(&b, "pattern=%s\n", shellQuote(pattern))
	mode := "E"
	movedRef := `"$pattern"`
	if movedFixed {
		mode = "F"
		fmt.Fprintf(&b, "moved=%s\n", shellQuote(movedPattern))
		movedRef = `"$moved"`
	}
	b.WriteString(treeCountFunc)
	b.WriteString(`if [ -f "$file" ]; then
  status=0
  count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
  if [ "$status" -gt 1 ]; then
    exit "$status"
  fi
`)
	fmt.Fprintf(&b, "  if [ \"$count\" -gt %d ]; then\n", allowed)
	fmt.Fprintf(&b, "    echo %s >&2\n", shellQuote(found))
	b.WriteString("    exit 1\n")
	b.WriteString("  fi\n")
	fmt.Fprintf(&b, "  flat=$(PATTERN=\"$pattern\" awk %s \"$file\")\n", shellQuote(flatAwk))
	fmt.Fprintf(&b, "  if [ \"$flat\" -gt %d ]; then\n", flat)
	fmt.Fprintf(&b, "    echo %s >&2\n", shellQuote(found+" (across lines)"))
	b.WriteString("    exit 1\n")
	b.WriteString("  fi\n")
	fmt.Fprintf(&b, "  status=0\n  here=$(LC_ALL=C grep -%sc -- %s \"$file\") || status=$?\n", mode, movedRef)
	b.WriteString("  if [ \"$status\" -gt 1 ]; then\n    exit \"$status\"\n  fi\n")
	fmt.Fprintf(&b, "  tree=$(tree_count %s %s)\n", mode, movedRef)
	b.WriteString("  outside=$((tree - here))\n")
	fmt.Fprintf(&b, "  if [ \"$outside\" -gt %d ]; then\n", elsewhere)
	fmt.Fprintf(&b, "    echo %s >&2\n", shellQuote("file moved, "+found))
	b.WriteString("    exit 1\n  fi\nelse\n")
	fmt.Fprintf(&b, "  count=$(tree_count %s %s)\n", mode, movedRef)
	// the file is gone, so the allowance counted in it no longer applies:
	// any copy beyond the ones already outside it is the flagged code moved
	fmt.Fprintf(&b, "  if [ \"$count\" -gt %d ]; then\n", elsewhere)
	fmt.Fprintf(&b, "    echo %s >&2\n", shellQuote("file moved, "+found))
	b.WriteString("    exit 1\n  fi\nfi\necho fixed\n")
	return b.String()
}
