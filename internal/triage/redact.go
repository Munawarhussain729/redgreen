package triage

import "regexp"

var (
	// Common secret-shaped tokens: long hex/base64-ish blobs, API key prefixes,
	// and key=value pairs for secret-looking names.
	secretValuePattern = regexp.MustCompile(`(?i)\b(?:api[_-]?key|token|secret|password|passwd|pwd|private[_-]?key|access[_-]?key|client[_-]?secret)\b\s*[:=]\s*("([^"\\]|\\.)*"|'([^'\\]|\\.)*'|` + "`" + `([^` + "`" + `\\]|\\.)*` + "`" + `|[^\s"'` + "`" + `]+)`)
	longTokenPattern   = regexp.MustCompile(`\b(?:[A-Za-z0-9_\-]{32,})\b`)
	awsKeyPattern      = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	ghTokenPattern     = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)
	bearerPattern      = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-]+`)
	privateKeyPattern  = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

const redacted = "[REDACTED]"

// Redact removes obvious secret-like values from text before it is sent to an
// adapter. It is intentionally conservative and may over-redact.
func Redact(s string) string {
	if s == "" {
		return s
	}
	out := privateKeyPattern.ReplaceAllString(s, redacted)
	out = bearerPattern.ReplaceAllString(out, "Bearer "+redacted)
	out = awsKeyPattern.ReplaceAllString(out, redacted)
	out = ghTokenPattern.ReplaceAllString(out, redacted)
	out = secretValuePattern.ReplaceAllStringFunc(out, func(m string) string {
		loc := secretValuePattern.FindStringSubmatchIndex(m)
		if len(loc) < 4 || loc[2] < 0 {
			return redacted
		}
		// Replace just the value capture.
		return m[:loc[2]-loc[0]] + redacted
	})
	out = longTokenPattern.ReplaceAllStringFunc(out, func(m string) string {
		if looksLikeIdentifier(m) {
			return m
		}
		return redacted
	})
	return out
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
