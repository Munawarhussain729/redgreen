// Package scrub replaces secret values in scanner text with Placeholder.
// Findings pass through it on every SARIF read and write, so proofs,
// triage state, generated tests and reports never hold a credential.
// The placeholder keeps the code around a value, so a proof can still
// match the construct ("api_key = <redacted>") without the value.
package scrub

import (
	"math"
	"regexp"
	"strings"
	"unicode"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// Placeholder stands in for a removed value.
const Placeholder = "<redacted>"

// entropyFloor is the bits-per-character a bare token needs before it is
// treated as a credential. Identifiers and words sit below it.
const entropyFloor = 3.7

var (
	// vendor matches the shapes of common credentials on their own.
	vendor = regexp.MustCompile(`\b(?:` + strings.Join([]string{
		`(?:AKIA|ASIA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|ASCA)[0-9A-Z]{16}`,
		`gh[pousr]_[0-9A-Za-z]{20,}`,
		`github_pat_[0-9A-Za-z_]{22,}`,
		`glpat-[0-9A-Za-z_-]{20,}`,
		`glrt-[0-9A-Za-z_-]{20,}`,
		`xox[abposr]-[0-9A-Za-z-]{10,}`,
		`[sr]k_(?:live|test)_[0-9A-Za-z]{8,}`,
		`sk-[0-9A-Za-z_-]{20,}`,
		`AIza[0-9A-Za-z_-]{35}`,
		`npm_[0-9A-Za-z]{20,}`,
		`eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}`,
	}, "|") + `)\b`)
	webhook    = regexp.MustCompile(`((?:^|[^A-Za-z0-9.-])hooks\.slack\.com/services/)[0-9A-Za-z/]{20,}`)
	privateKey = regexp.MustCompile(`-----BEGIN [0-9A-Z ]*PRIVATE KEY-----`)
	urlCred    = regexp.MustCompile(`(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^\s]+)(@)`)
	urlScheme  = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://`)
	// portPath is a password that starts like "8080/v1": a port and a path,
	// not a credential, as in http://host:8080/users/@me.
	portPath = regexp.MustCompile(`^[0-9]+/`)
	// wordSegment is a path segment a person wrote: lower case, digits, or
	// one capital at the start. Random base64 rarely matches it.
	wordSegment = regexp.MustCompile(`^[A-Za-z]?[a-z0-9]+(?:[-_][a-z0-9]+)*$`)
	// base64 is a run of standard base64 characters with optional padding.
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)
	// assigned matches a value given to a secret-sounding name, quoted or
	// bare: password = "x", api_key: x, "token": 'x', --secret=x.
	assigned = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:key|token|secret|password|passwd|pwd|credential)[A-Za-z0-9_.-]*["']?\s*[:=]+\s*)("[^"\n]*"|'[^'\n]*'|[^\s"'` + "`" + `;,)}\]]+)`)
	// bare is a long unlabelled token, only looked for in code snippets.
	bare = regexp.MustCompile(`[0-9A-Za-z+/=_-]{20,}`)
)

// Text removes credential values from free text such as a finding
// message or property. Labelled values and vendor token shapes are
// removed. Unlabelled tokens are left alone so dependency and rule
// prose keeps its meaning.
func Text(s string) string {
	if s == "" {
		return s
	}
	s = redactURLPasswords(s)
	s = vendor.ReplaceAllString(s, Placeholder)
	s = webhook.ReplaceAllString(s, "${1}"+Placeholder)
	s = privateKey.ReplaceAllString(s, Placeholder)
	s = assigned.ReplaceAllStringFunc(s, keepQuotes)
	return base64Run.ReplaceAllStringFunc(s, redactBase64)
}

// redactURLPasswords handles each URL on its own, so that the password of one
// cannot run into the next.
func redactURLPasswords(s string) string {
	var b strings.Builder
	last := 0
	for _, loc := range urlScheme.FindAllStringIndex(s, -1) {
		b.WriteString(urlCred.ReplaceAllStringFunc(s[last:loc[0]], redactURLPassword))
		last = loc[0]
	}
	b.WriteString(urlCred.ReplaceAllStringFunc(s[last:], redactURLPassword))
	return b.String()
}

// redactURLPassword replaces the password of a URL. The password may hold
// '/' and '@', so it runs to the last '@' before whitespace.
func redactURLPassword(m string) string {
	sub := urlCred.FindStringSubmatch(m)
	if portPath.MatchString(sub[2]) {
		return m
	}
	return sub[1] + Placeholder + sub[3]
}

// redactBase64 removes a base64-looking run. Only runs with '+', '=' or '/'
// count: hex hashes use none of them and stay. isCredentialLike keeps paths.
func redactBase64(tok string) string {
	if strings.ContainsAny(tok, "+=/") && isCredentialLike(tok) {
		return Placeholder
	}
	return tok
}

// Snippet is Text plus the unlabelled tokens. Scanners quote the flagged
// code here, so a bare secret can appear with no label beside it.
func Snippet(s string) string {
	s = Text(s)
	return bare.ReplaceAllStringFunc(s, func(tok string) string {
		if isCredentialLike(tok) {
			return Placeholder
		}
		return tok
	})
}

// Message scrubs a finding message. Dependency messages name a package
// and version that other stages parse, so they get the labelled pass only.
func Message(s string) string {
	m := depPrefix.FindString(s)
	if m == "" {
		return Snippet(s)
	}
	// keep the package as written; the rest gets the unlabelled pass,
	// except links, whose paths look like tokens
	words := strings.Split(Text(s[len(m):]), " ")
	for i, w := range words {
		if !strings.Contains(w, "://") {
			words[i] = Snippet(w)
		}
	}
	return m + strings.Join(words, " ")
}

// depPrefix is the package and version that open a dependency message.
var depPrefix = regexp.MustCompile(`^Package '[^'\s]+@[^'\s]+'`)

// keepQuotes replaces a matched value and keeps its surrounding quotes, so
// the construct still reads as a quoted literal.
func keepQuotes(m string) string {
	sub := assigned.FindStringSubmatch(m)
	v := sub[2]
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		return sub[1] + v[:1] + Placeholder + v[len(v)-1:]
	}
	return sub[1] + Placeholder
}

// isCredentialLike reports whether a bare token has both letters and
// digits and enough entropy to be random rather than a word. A token that is
// mostly word-like path segments is a path or package name, not a secret.
func isCredentialLike(tok string) bool {
	if looksLikePath(tok) {
		return false
	}
	var letter, digit bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return letter && digit && entropy(tok) >= entropyFloor
}

// looksLikePath reports whether at least half of a '/'-separated token is
// made of word-like parts. A token with '+' or '=' is encoded data, not a path.
func looksLikePath(tok string) bool {
	if !strings.Contains(tok, "/") || strings.ContainsAny(tok, "+=") {
		return false
	}
	words, total := 0, 0
	for _, seg := range strings.Split(tok, "/") {
		total += len(seg)
		if len(seg) >= 3 && wordSegment.MatchString(seg) {
			words += len(seg)
		}
	}
	return words*2 >= total
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	h := 0.0
	for _, n := range counts {
		p := float64(n) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// Finding scrubs the free-text fields of f in place: message, title and
// properties. The snippet property gets the unlabelled-token pass too.
func Finding(f *finding.Finding) {
	f.Message = Message(f.Message)
	f.Title = Snippet(f.Title)
	// model and oracle output can echo a value back; fresh copies so a
	// caller's finding keeps its own
	if f.Triage != nil {
		t := *f.Triage
		t.Rationale = Snippet(t.Rationale)
		f.Triage = &t
	}
	if f.Proof != nil {
		p := *f.Proof
		p.Evidence = Text(p.Evidence)
		f.Proof = &p
	}
	if f.Properties == nil {
		return
	}
	// a fresh map: a caller's finding must keep its own values
	clean := make(map[string]string, len(f.Properties))
	for k, v := range f.Properties {
		if k == "snippet" || k == "lines" {
			clean[k] = Snippet(v)
		} else {
			clean[k] = Text(v)
		}
	}
	f.Properties = clean
}

// Contains reports whether s holds a value that Snippet would remove.
func Contains(s string) bool {
	return Snippet(s) != s
}

// Line keeps project text on one output line. A file name can hold line breaks,
// and a CI runner reads "::" at the start of a line, or "##[" anywhere, as a
// command. Other control characters can rewrite a terminal.
func Line(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "##[", "## [")
}
