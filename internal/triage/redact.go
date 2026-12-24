package triage

import (
	"regexp"
	"strings"
)

var (
	secretWord             = `(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential|credentials|stripe|db[_-]?password|connection[_-]?string|passphrase)`
	secretAssignPattern    = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_$.]*` + secretWord + `[A-Za-z0-9_$.]*\b\s*(?::=|[:=])\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`(?:[^`\\\\]|\\\\.)*`" + `|[^\s,;=][^\s,;]*)`)
	secretQuotedKeyPattern = regexp.MustCompile(`(?i)("(?:[^"\\]|\\.)*` + secretWord + `(?:[^"\\]|\\.)*"\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,}\]"'=][^\s,}\]]*)`)
	longTokenPattern       = regexp.MustCompile(`\b[A-Za-z0-9_\-]{32,}\b`)
	awsKeyPattern          = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	ghTokenPattern         = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)
	bearerPattern          = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-]+`)
	vendorTokenPattern     = regexp.MustCompile(`\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_\-]{16,}|xox[abeoprs]-[A-Za-z0-9\-]{10,}|eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*|AIza[A-Za-z0-9_\-]{30,}|npm_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_\-]{16,}|github_pat_[A-Za-z0-9_]{20,})`)
	webhookPattern         = regexp.MustCompile(`(/services/)T[A-Z0-9]{2,}/B[A-Z0-9]{2,}/[A-Za-z0-9_\-]+`)
	privateKeyPattern      = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	urlCredPattern         = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s/]+)(@)`)
)

const redacted = "[REDACTED]"

// Redact removes obvious secret-like values from text before it is sent to an
// adapter. It is intentionally conservative and may over-redact.
func Redact(s string) string {
	if s == "" {
		return s
	}
	out := privateKeyPattern.ReplaceAllStringFunc(s, preserveLines)
	out = urlCredPattern.ReplaceAllString(out, "${1}"+redacted+"${3}")
	out = bearerPattern.ReplaceAllString(out, "Bearer "+redacted)
	out = awsKeyPattern.ReplaceAllString(out, redacted)
	out = vendorTokenPattern.ReplaceAllString(out, redacted)
	out = webhookPattern.ReplaceAllString(out, "${1}"+redacted)
	out = ghTokenPattern.ReplaceAllString(out, redacted)
	out = secretQuotedKeyPattern.ReplaceAllStringFunc(out, func(m string) string {
		loc := secretQuotedKeyPattern.FindStringSubmatchIndex(m)
		if len(loc) < 6 {
			return preserveLines(m)
		}
		valStart, valEnd := loc[len(loc)-2], loc[len(loc)-1]
		if valStart < 0 || valEnd < 0 {
			return preserveLines(m)
		}
		return m[:valStart-loc[0]] + redacted
	})
	out = secretAssignPattern.ReplaceAllStringFunc(out, func(m string) string {
		loc := secretAssignPattern.FindStringSubmatchIndex(m)
		if len(loc) < 4 {
			return preserveLines(m)
		}
		valStart, valEnd := loc[len(loc)-2], loc[len(loc)-1]
		if valStart < 0 || valEnd < 0 {
			return preserveLines(m)
		}
		return m[:valStart-loc[0]] + redacted
	})
	out = longTokenPattern.ReplaceAllStringFunc(out, func(m string) string {
		if looksLikeIdentifier(m) {
			return m
		}
		return redacted
	})
	return out
}

func preserveLines(s string) string {
	if !strings.Contains(s, "\n") {
		return redacted
	}
	parts := strings.Split(s, "\n")
	for i := range parts {
		if strings.TrimSpace(parts[i]) != "" {
			parts[i] = redacted
		}
	}
	return strings.Join(parts, "\n")
}

func looksLikeIdentifier(s string) bool {
	// Keep ordinary-looking identifiers (mostly letters with underscores) to
	// avoid mangling code. Tokens that triggered redaction usually have mixed
	// character classes or high entropy-like variety; as a cheap heuristic we
	// keep strings that contain no digits.
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			break
		}
	}
	return !hasDigit
}
