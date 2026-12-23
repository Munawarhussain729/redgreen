package proof

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// patternOracle re-checks opengrep and checkov findings. When the SARIF
// carries the flagged code as a region snippet the oracle anchors on it
// verbatim; otherwise it works from the anchors the message does carry —
// quoted fragments, call sites and dotted identifiers — and checks they
// still sit at the reported location. Message anchors are rule advice,
// not the flagged code, so they can confirm presence but never prove
// absence.
type patternOracle struct{}

func (patternOracle) Name() string { return "pattern" }

func (patternOracle) Supports(f finding.Finding) bool {
	return f.Tool == "opengrep" || f.Tool == "checkov"
}

var (
	// anchorQuoted lifts code the message quotes: `eval(user)`, "cmd /c".
	anchorQuoted = regexp.MustCompile("[\"'`]([^\"'`\n]{4,80})[\"'`]")
	// anchorCall lifts call-shaped tokens: fmt.Sprintf(, eval(.
	anchorCall = regexp.MustCompile(`[A-Za-z_][0-9A-Za-z_]*(\.[A-Za-z_][0-9A-Za-z_-]*)*\(`)
	// anchorDotted lifts qualified names: crypto/md5, aws_s3_bucket.logs.
	anchorDotted = regexp.MustCompile(`[A-Za-z_][0-9A-Za-z_-]*\.[A-Za-z0-9_./-]+`)
)

const maxAnchors = 8

// patternAnchors extracts the distinctive strings a finding's message
// carries about the construct it flagged. Anchors must look like code —
// quoting alone is not enough, prose gets quoted too.
func patternAnchors(msg string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 4 || len(s) > 80 || seen[s] || !codeLike(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, m := range anchorQuoted.FindAllStringSubmatch(msg, -1) {
		add(m[1])
	}
	for _, m := range anchorCall.FindAllString(msg, -1) {
		add(strings.TrimSuffix(m, "("))
	}
	for _, m := range anchorDotted.FindAllString(msg, -1) {
		add(m)
	}
	if len(out) > maxAnchors {
		out = out[:maxAnchors]
	}
	return out
}

// codeLike filters anchors down to strings plausibly found verbatim in
// source: a code character or digit, and at most one space.
func codeLike(s string) bool {
	if strings.Count(s, " ") > 1 {
		return false
	}
	return strings.ContainsAny(s, "._=()/:-") ||
		strings.IndexFunc(s, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0
}

func (o patternOracle) Prove(ctx context.Context, dir string, f finding.Finding) (Result, error) {
	res := Result{FindingID: f.ID, Oracle: o.Name()}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	// A "missing X" rule flags the block that lacks X. That block is still
	// there after the fix, so checking presence would never turn green.
	if strings.Contains(f.RuleID, "missing") {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s flags something absent; re-checking the flagged code cannot test it", f.RuleID)
		return res, nil
	}

	path := findLocation(dir, f.Location.Path)
	lines, err := readLines(dir, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s no longer exists", path)
		return res, nil
	case err != nil:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("cannot read %s: %v", path, err)
		return res, nil
	}
	if f.Location.StartLine < 1 {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("finding has no line location in %s", path)
		return res, nil
	}
	region := regionSlice(lines, f.Location.StartLine, f.Location.EndLine)
	if region == nil {
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s:%d is past the end of the file", path, f.Location.StartLine)
		return res, nil
	}

	end := f.Location.EndLine
	if end < f.Location.StartLine {
		end = f.Location.StartLine
	}
	if end > len(lines) {
		end = len(lines)
	}

	// Anchors are stronger when they name the flagged code itself: the
	// SARIF snippet when the scanner provides one, else whatever code the
	// message quotes. Only snippet anchors may refute — message prose
	// matching nothing proves the anchors were wrong, not that the
	// construct is gone.
	anchors := patternAnchors(f.Message)
	fromSnippet := false
	if snippet := strings.TrimSpace(f.Properties["snippet"]); snippet != "" {
		anchors = snippetLines(snippet)
		fromSnippet = true
	}
	if len(anchors) == 0 {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("the %s report carries no construct to re-check", f.RuleID)
		return res, nil
	}

	inRegion := 0
	inFile := 0
	var firstOut int // lowest line outside the region holding an anchor
	for _, a := range anchors {
		re := spacedPattern(a)
		line := 0
		for i, ln := range lines {
			if !re.MatchString(ln) {
				continue
			}
			// The same line can repeat in a file; a copy inside the
			// flagged region wins over an earlier one.
			inside := i+1 >= f.Location.StartLine && i+1 <= end
			if line == 0 || inside {
				line = i + 1
			}
			if inside {
				break
			}
		}
		switch {
		case line == 0:
			// gone entirely
		case line >= f.Location.StartLine && line <= end:
			inRegion++
			inFile++
		default:
			inFile++
			if firstOut == 0 || line < firstOut {
				firstOut = line
			}
		}
	}

	switch {
	case inRegion == len(anchors):
		res.Verdict = VerdictConfirmed
		res.Evidence = fmt.Sprintf("flagged construct still present at %s:%d-%d",
			path, f.Location.StartLine, end)
		anchor, line := strongestAnchor(anchors, patternAnchors(f.Message), lines, f.Location.StartLine, end)
		res.Reproducer = &Reproducer{
			Kind:    "pattern",
			Command: []string{"grep", "-nE", spacedPattern(anchor).String(), path},
			Files: map[string]string{
				"path":    path,
				"pattern": spacedPattern(anchor).String(),
				"line":    strconv.Itoa(line),
			},
			Expect: fmt.Sprintf("the flagged construct still appears at %s:%d", path, line),
		}
	case inFile == 0 && fromSnippet && spansLines(anchors, lines):
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("the flagged code is now split across lines in %s", path)
	case inFile == 0 && fromSnippet:
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("the flagged code no longer appears in %s", path)
	case inFile == 0:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("the anchors come from the rule's message, not the flagged code, and none appear in %s", path)
	case inRegion == 0:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("the construct moved from %s:%d (found near line %d)",
			path, f.Location.StartLine, firstOut)
	default:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("only %d of %d construct anchors still sit at %s:%d-%d",
			inRegion, len(anchors), path, f.Location.StartLine, end)
	}
	return res, nil
}

// snippetLines splits a SARIF region snippet into the trimmed non-empty
// lines the oracle searches for verbatim.
func snippetLines(snippet string) []string {
	var out []string
	for _, ln := range strings.Split(snippet, "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			out = append(out, ln)
		}
	}
	return out
}

// definitionLine matches the header of a function or class, which
// survives the fix of whatever is inside it.
var definitionLine = regexp.MustCompile(`^(export\s+)?(async\s+)?(def|class|func|function)\b`)

// strongestAnchor picks the anchor the lock test checks and the line it
// sits on: one naming what the message flags, else one that is not a
// definition header, and among equals the longest.
func strongestAnchor(anchors, named, lines []string, start, end int) (string, int) {
	score := func(a string) int {
		for _, n := range named {
			if strings.Contains(a, n) {
				return 2
			}
		}
		if definitionLine.MatchString(a) {
			return 0
		}
		return 1
	}
	best, bestLine, bestScore := "", start, -1
	for _, a := range anchors {
		s := score(a)
		if s < bestScore || (s == bestScore && len(a) <= len(best)) {
			continue
		}
		for i := start - 1; i < end && i < len(lines); i++ {
			if spacedPattern(a).MatchString(lines[i]) {
				best, bestLine, bestScore = a, i+1, s
				break
			}
		}
	}
	return best, bestLine
}

// anchorTokens splits code into words and single symbols.
var anchorTokens = regexp.MustCompile(`[\p{L}\p{N}_]+|[^\p{L}\p{N}_\s]`)

// spacedPattern matches the anchor however a formatter spaces it. Words
// that were separate stay separate. The result is POSIX ERE, so the
// generated shell test can use it too.
func spacedPattern(anchor string) *regexp.Regexp {
	var b strings.Builder
	prevWord := false
	for i, tok := range anchorTokens.FindAllString(anchor, -1) {
		r, _ := utf8.DecodeRuneInString(tok)
		word := r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r)
		switch {
		case i == 0:
		case word && prevWord:
			b.WriteString("[[:space:]]+")
		default:
			b.WriteString("[[:space:]]*")
		}
		b.WriteString(ereLiteral(tok))
		prevWord = word
	}
	return regexp.MustCompile(b.String())
}

// spansLines reports whether any anchor still matches once line breaks
// count as spacing.
func spansLines(anchors, lines []string) bool {
	text := strings.Join(lines, "\n")
	for _, a := range anchors {
		if spacedPattern(a).MatchString(text) {
			return true
		}
	}
	return false
}

// ereLiteral escapes the POSIX-ERE metacharacters in s so the emitted
// pattern matches it literally, in Go and in the generated shell test.
func ereLiteral(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\.^$*+?()[]{}|`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
