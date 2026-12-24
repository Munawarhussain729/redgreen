package proof

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// secretOracle re-checks gitleaks findings. The scan runs with --redact,
// so the SARIF carries the rule and the line but not the value; the
// oracle re-reads the reported line, finds the credential-shaped values
// on it, and decides from the rule's pattern and the value's entropy.
// Evidence records shape and metrics only — never the value itself.
type secretOracle struct{}

func (secretOracle) Name() string { return "secret" }

func (secretOracle) Supports(f finding.Finding) bool {
	if f.Tool == "opengrep" {
		return redgreenRule(f.RuleID) == "secrets.hardcoded-credential"
	}
	return f.Tool == "gitleaks"
}

// secretRulePatterns approximates the shapes behind common gitleaks rule
// ids. They use only POSIX-ERE constructs because the same expression is
// copied into the reproducer, where it ends up in a shell script.
var secretRulePatterns = map[string]*regexp.Regexp{
	"aws-access-token":        regexp.MustCompile(`(ABIA|ACCA|AGPA|AIDA|AIPA|AKIA|ANPA|ANVA|AROA|ASCA|ASIA)[0-9A-Z]{16}`),
	"aws-secret-key":          regexp.MustCompile(`[0-9a-zA-Z/+]{40}`),
	"github-pat":              regexp.MustCompile(`ghp_[0-9a-zA-Z]{36}`),
	"github-fine-grained-pat": regexp.MustCompile(`github_pat_[0-9a-zA-Z_]{22,60}`),
	"github-oauth2":           regexp.MustCompile(`gho_[0-9a-zA-Z]{36}`),
	"github-app-token":        regexp.MustCompile(`(ghu|ghs)_[0-9a-zA-Z]{36}`),
	"github-refresh-token":    regexp.MustCompile(`ghr_[0-9a-zA-Z]{36}`),
	"gitlab-pat":              regexp.MustCompile(`glpat-[0-9a-zA-Z_-]{20}`),
	"gitlab-pt":               regexp.MustCompile(`glpat-[0-9a-zA-Z_-]{20}`),
	"gitlab-rrt":              regexp.MustCompile(`glrt-[0-9a-zA-Z_-]{20}`),
	"slack-access-token":      regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z-]{10,48}`),
	"slack-web-hook":          regexp.MustCompile(`hooks\.slack\.com/services/[0-9A-Za-z/]{20,}`),
	"openai-api-key":          regexp.MustCompile(`sk-[0-9A-Za-z_-]{20,}`),
	"stripe-access-token":     regexp.MustCompile(`[sr]k_live_[0-9a-zA-Z]{16,}`),
	"google-api-key":          regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
	"gcp-api-key":             regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
	"jwt":                     regexp.MustCompile(`eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}`),
	"private-key":             regexp.MustCompile(`-----BEGIN [0-9A-Z ]*PRIVATE KEY`),
}

// Entropy floors, in bits per character. A value that already matches a
// credential shape only needs to clear the low bar; a bare token must
// look genuinely random before it counts.
const (
	secretRuleEntropy   = 3.0
	secretAssignEntropy = 3.0
	secretTokenEntropy  = 3.7
)

var (
	// secretAssignPattern captures values assigned to secret-sounding
	// names: password = "x", api_key: x, --token=x.
	secretAssignPattern = regexp.MustCompile(`(?i)[A-Za-z0-9_.-]*(key|token|secret|password|passwd|pwd|credential)[A-Za-z0-9_.-]*\s*[:=]\s*["']?([^\s"';,)}\]]+)`)
	// secretTokenPattern is the bare long-token fallback for rules with
	// no fixed shape.
	secretTokenPattern = regexp.MustCompile(`[0-9A-Za-z+/=_-]{20,}`)
)

type secretCandidate struct {
	value    string
	line     int // 1-based
	floor    float64
	assigned bool // found via a key = value assignment, not a bare token
	shaped   bool // matches the rule's own credential shape
}

func (o secretOracle) Prove(ctx context.Context, dir string, f finding.Finding) (Result, error) {
	res := Result{FindingID: f.ID, Oracle: o.Name()}
	if err := ctx.Err(); err != nil {
		return res, err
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
	ruleRe := secretRulePatterns[f.RuleID]
	if region == nil {
		if n := secretLine(lines, ruleRe); n > 0 {
			return movedSecret(res, path, f.Location.StartLine, n), nil
		}
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s:%d is past the end of the file", path, f.Location.StartLine)
		return res, nil
	}

	var cands []secretCandidate
	if ruleRe != nil {
		for i, ln := range region {
			for _, m := range ruleRe.FindAllString(ln, -1) {
				cands = append(cands, secretCandidate{value: m, line: f.Location.StartLine + i, floor: secretRuleEntropy, shaped: true})
			}
		}
		if len(cands) == 0 {
			// The rule's shape is gone from the line. Only refute when
			// nothing credential-like remains; a rotated value in a
			// different shape is not ours to clear.
			if hasLiveCandidate(genericSecretCandidates(region, f.Location.StartLine)) {
				res.Verdict = VerdictInconclusive
				res.Evidence = fmt.Sprintf("no %s-shaped value at %s:%d, but a credential-looking value remains",
					f.RuleID, path, f.Location.StartLine)
				return res, nil
			}
			if n := secretLine(lines, ruleRe); n > 0 {
				return movedSecret(res, path, f.Location.StartLine, n), nil
			}
			res.Verdict = VerdictRefuted
			res.Evidence = fmt.Sprintf("no %s-shaped value remains at %s:%d", f.RuleID, path, f.Location.StartLine)
			return res, nil
		}
	} else {
		cands = genericSecretCandidates(region, f.Location.StartLine)
		if len(cands) == 0 {
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("cannot re-derive the reported value at %s:%d", path, f.Location.StartLine)
			return res, nil
		}
	}

	var best *secretCandidate
	var sawPlaceholder, sawWeak bool
	for i := range cands {
		c := &cands[i]
		switch {
		case looksPlaceholder(c.value, c.shaped):
			sawPlaceholder = true
		case shannon(c.value) < c.floor:
			sawWeak = true
		default:
			if best == nil || shannon(c.value) > shannon(best.value) {
				best = c
			}
		}
	}

	switch {
	case best != nil:
		pattern := reproducerPattern(*best, ruleRe, lines[best.line-1])
		if !regexp.MustCompile(pattern).MatchString(lines[best.line-1]) {
			// a reproducer that cannot see the finding it was built for
			// proves nothing; do not confirm what the test cannot show
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("no reproducer pattern matches the value at %s:%d", path, best.line)
			return res, nil
		}
		res.Verdict = VerdictConfirmed
		res.Evidence = fmt.Sprintf("%s-shaped value still present at %s:%d (%d chars, entropy %.1f)",
			f.RuleID, path, best.line, len(best.value), shannon(best.value))
		res.Reproducer = &Reproducer{
			Kind:    "secret-regex",
			Command: []string{"grep", "-nE", pattern, path},
			Files: map[string]string{
				"path":    path,
				"pattern": pattern,
				"line":    strconv.Itoa(best.line),
			},
			Expect: fmt.Sprintf("a %s-shaped value is still present at %s:%d", f.RuleID, path, best.line),
		}
	case sawPlaceholder:
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("only placeholder or example values remain at %s:%d", path, f.Location.StartLine)
	case ruleRe != nil && sawWeak:
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("value at %s:%d matches the %s shape but not its entropy floor",
			path, f.Location.StartLine, f.RuleID)
	default:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("no value at %s:%d is strong enough to confirm", path, f.Location.StartLine)
	}
	return res, nil
}

// secretLine returns the first line of the file holding a live value of
// the rule's shape, or of any credential shape when the rule has none.
// Scan line numbers go stale as soon as the file is edited, so a finding
// is only refuted when this returns 0.
func secretLine(lines []string, ruleRe *regexp.Regexp) int {
	for i, ln := range lines {
		var cands []secretCandidate
		if ruleRe == nil {
			cands = genericSecretCandidates([]string{ln}, i+1)
		} else {
			for _, m := range ruleRe.FindAllString(ln, -1) {
				cands = append(cands, secretCandidate{value: m, floor: secretRuleEntropy, shaped: true})
			}
		}
		if hasLiveCandidate(cands) {
			return i + 1
		}
	}
	return 0
}

func movedSecret(res Result, path string, from, to int) Result {
	res.Verdict = VerdictInconclusive
	res.Evidence = fmt.Sprintf("moved: nothing at %s:%d, but line %d holds a credential-looking value", path, from, to)
	return res
}

// reproducerPattern builds the regex the lock test greps the flagged
// line with. It must match the value the oracle actually confirmed, so
// for rules with no fixed shape the class and the length window come
// from the value itself — never a fixed floor, and never the value in
// the clear.
func reproducerPattern(c secretCandidate, ruleRe *regexp.Regexp, line string) string {
	if ruleRe != nil {
		return ruleRe.String()
	}
	if p := quotedAssignPattern(c.value, line); p != "" {
		return p
	}
	lo, hi := len(c.value)-4, len(c.value)+4
	if lo < 8 {
		lo = 8
	}
	class := `[0-9A-Za-z+/=_-]`
	if !tokenCharset(c.value) {
		// dots and parens split runs deliberately: code that replaces the
		// value (os.environ.get(...) and friends) must not re-match
		class = `[^[:space:]"'.(]`
	}
	n := fmt.Sprintf("{%d,%d}", lo, hi)
	if c.assigned {
		// anchor on the assignment so the key name alone cannot re-match
		return `[=:][[:space:]]*["']?` + class + n
	}
	return class + n
}

// quotedAssignPattern matches any quoted literal assigned to the name
// holding value, so swapping one hardcoded secret for another, of any
// length or alphabet, stays red. It returns "" when value is not a quoted
// assignment.
func quotedAssignPattern(value, line string) string {
	m := regexp.MustCompile(`([A-Za-z0-9_.-]+)["']?\s*[:=]+\s*["']` + regexp.QuoteMeta(value) + `["']`).FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	p := ereLiteral(m[1]) + `["']?[[:space:]]*[:=]+[[:space:]]*["'][^"']{8,}["']`
	if !regexp.MustCompile(p).MatchString(line) {
		return ""
	}
	return p
}

// tokenCharset reports whether every byte of v fits the base64-ish class
// the token fallback scans for.
func tokenCharset(v string) bool {
	for i := 0; i < len(v); i++ {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/=_-", rune(v[i])) {
			return false
		}
	}
	return true
}

// genericSecretCandidates finds credential-looking values on the region
// lines without a rule to match against: values assigned to
// secret-sounding names, and bare long tokens that mix character classes.
func genericSecretCandidates(region []string, startLine int) []secretCandidate {
	var out []secretCandidate
	for i, ln := range region {
		for _, m := range secretAssignPattern.FindAllStringSubmatch(ln, -1) {
			v := strings.Trim(m[2], `"'`)
			if len(v) >= 8 {
				out = append(out, secretCandidate{value: v, line: startLine + i, floor: secretAssignEntropy, assigned: true})
			}
		}
		for _, m := range secretTokenPattern.FindAllString(ln, -1) {
			if mixedClasses(m) {
				out = append(out, secretCandidate{value: m, line: startLine + i, floor: secretTokenEntropy})
			}
		}
	}
	return out
}

// hasLiveCandidate reports whether any candidate looks like a real value
// rather than a placeholder or padding.
func hasLiveCandidate(cands []secretCandidate) bool {
	for _, c := range cands {
		if !looksPlaceholder(c.value, c.shaped) && shannon(c.value) >= c.floor {
			return true
		}
	}
	return false
}

// placeholderMarks are words that give away a value nobody issued.
var placeholderMarks = []string{
	"example", "sample", "dummy", "fake", "changeme", "change-me",
	"replace", "your_", "your-", "insert", "placeholder", "redacted",
	"notasecret", "not-a-secret", "xxxxx", "abcde", "asdf", "qwerty",
	"foobar", "****",
}

// standaloneMark matches a placeholder word that is not buried inside a
// longer run of letters and digits.
var standaloneMark = func() *regexp.Regexp {
	quoted := make([]string, len(placeholderMarks))
	for i, m := range placeholderMarks {
		quoted[i] = regexp.QuoteMeta(m)
		if c := m[len(m)-1]; c >= 'a' && c <= 'z' {
			quoted[i] += `(?:[^a-z0-9]|$)`
		}
	}
	return regexp.MustCompile(`(?:^|[^a-z0-9])(?:` + strings.Join(quoted, "|") + `)`)
}()

// looksPlaceholder spots the values scanners flag that were never real:
// documented examples, templates, variable references and padding. A
// random key can spell a mark by chance, so a value with a credential's
// own shape needs the mark to stand alone, "example" aside.
func looksPlaceholder(v string, shaped bool) bool {
	l := strings.ToLower(v)
	if shaped {
		if strings.Contains(l, "example") || standaloneMark.MatchString(l) {
			return true
		}
	} else {
		for _, mark := range placeholderMarks {
			if strings.Contains(l, mark) {
				return true
			}
		}
	}
	// variable references and templates are not literal credentials
	if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "%") ||
		strings.HasPrefix(v, "<") || strings.HasPrefix(v, "{") ||
		strings.Contains(v, "${") {
		return true
	}
	return isRepeat(v) || isSequence(v)
}

func isRepeat(v string) bool {
	for i := 1; i < len(v); i++ {
		if v[i] != v[0] {
			return false
		}
	}
	return len(v) > 1
}

// isSequence spots keyboard-order padding like "1234567890" or "abcdef".
func isSequence(v string) bool {
	if len(v) < 4 {
		return false
	}
	asc, desc := true, true
	for i := 1; i < len(v); i++ {
		if v[i] != v[i-1]+1 && !(v[i-1] == '9' && v[i] == '0') {
			asc = false
		}
		if v[i] != v[i-1]-1 {
			desc = false
		}
	}
	return asc || desc
}

// mixedClasses keeps words and identifiers out of the token fallback: a
// candidate needs letters plus digits or symbols to look credential-like.
func mixedClasses(s string) bool {
	var letter, other bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letter = true
		default:
			other = true
		}
	}
	return letter && other
}
