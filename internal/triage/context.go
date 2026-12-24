package triage

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

const (
	maxContextBytes = 4096
	maxContextLines = 160
	windowBefore    = 20
	windowAfter     = 40
	maxSourceBytes  = 256 * 1024
)

// SourceContext returns a redacted source slice for a finding. It prefers the
// enclosing function for supported languages and falls back to a line window.
// The returned text is untrusted project data and must be treated as data only.
func SourceContext(projectDir string, f finding.Finding) string {
	return SourceContextWithFindings(projectDir, f, nil)
}

// SourceContextWithFindings returns a redacted source slice for a finding.
// It skips sensitive files and secret-class findings, redacts the full file
// before slicing, and masks lines flagged by other secret findings in the same file.
func SourceContextWithFindings(projectDir string, f finding.Finding, all []finding.Finding) string {
	rel := strings.TrimSpace(f.Location.Path)
	if rel == "" || projectDir == "" {
		return ""
	}
	if isSensitivePath(rel) || isSecretFinding(f) {
		return ""
	}
	path, ok := safeJoin(projectDir, rel)
	if !ok {
		return ""
	}
	data, err := readSourceFile(path)
	if err != nil {
		return ""
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = Redact(text)
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return ""
	}
	maskSecretFindingLines(lines, rel, f, all)
	maskHighEntropyLiterals(lines)
	start := f.Location.StartLine
	if start < 1 {
		start = 1
	}
	if start > len(lines) {
		start = len(lines)
	}

	s, e, ok := enclosingBlock(lines, start, filepath.Ext(path))
	if !ok {
		s, e = window(lines, start)
	}
	s, e = clampRange(s, e, start, len(lines))
	out := formatSlice(lines, s, e, path)
	if len(out) > maxContextBytes {
		out = out[:maxContextBytes] + "\n...[truncated]"
	}
	return out
}

func isSensitivePath(rel string) bool {
	base := strings.ToLower(filepath.Base(filepath.Clean(rel)))
	switch base {
	case ".npmrc", ".pypirc", "credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".pgpass":
		return true
	}
	switch {
	case strings.HasPrefix(base, ".env"):
		return true
	case strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.Contains(base, ".tfstate") || strings.HasSuffix(base, ".tfvars"):
		return true
	case strings.Contains(base, "credential") || strings.Contains(base, "secret"):
		if strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".toml") || strings.HasSuffix(base, ".ini") || strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".env") {
			return true
		}
	}
	return false
}

func isSecretFinding(f finding.Finding) bool {
	tool := strings.ToLower(strings.TrimSpace(f.Tool))
	rule := strings.ToLower(strings.TrimSpace(f.RuleID))
	title := strings.ToLower(strings.TrimSpace(f.Title))
	msg := strings.ToLower(strings.TrimSpace(f.Message))
	if tool == "gitleaks" || strings.Contains(tool, "secret") {
		return true
	}
	for _, s := range []string{rule, title, msg} {
		if strings.Contains(s, "secret") || strings.Contains(s, "credential") || strings.Contains(s, "password") || strings.Contains(s, "private key") || strings.Contains(s, "token") || strings.Contains(s, "api key") {
			return true
		}
	}
	return false
}

func maskSecretFindingLines(lines []string, rel string, current finding.Finding, all []finding.Finding) {
	if len(all) == 0 {
		return
	}
	curPath := filepath.ToSlash(filepath.Clean(rel))
	for _, other := range all {
		if other.ID != "" && current.ID != "" && other.ID == current.ID {
			continue
		}
		if !isSecretFinding(other) {
			continue
		}
		otherPath := filepath.ToSlash(filepath.Clean(strings.TrimSpace(other.Location.Path)))
		if otherPath == "" || otherPath != curPath {
			continue
		}
		start := other.Location.StartLine
		end := other.Location.EndLine
		if start < 1 {
			continue
		}
		if end < start {
			end = start
		}
		for i := start; i <= end && i <= len(lines); i++ {
			if strings.TrimSpace(lines[i-1]) != "" {
				lines[i-1] = "[REDACTED]"
			}
		}
	}
}

func maskHighEntropyLiterals(lines []string) {
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines[i] = maskLiteralsInLine(line)
	}
}

func maskLiteralsInLine(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		q := line[i]
		if q != '"' && q != '\'' && q != '`' {
			b.WriteByte(q)
			i++
			continue
		}
		j := i + 1
		for j < len(line) {
			if line[j] == '\\' && j+1 < len(line) {
				j += 2
				continue
			}
			if line[j] == q {
				j++
				break
			}
			j++
		}
		literal := line[i:j]
		content := literal
		if len(literal) >= 2 && literal[0] == literal[len(literal)-1] {
			content = literal[1 : len(literal)-1]
		}
		if shouldMaskLiteral(content) {
			b.WriteByte(q)
			b.WriteString(redacted)
			if j > i+1 {
				b.WriteByte(q)
			}
		} else {
			b.WriteString(literal)
		}
		i = j
	}
	return b.String()
}

func shouldMaskLiteral(s string) bool {
	if len(s) < 20 || looksLikeSQLOrMessage(s) {
		return false
	}
	if len(s) >= 40 {
		return true
	}
	classes := 0
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	for _, v := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if v {
			classes++
		}
	}
	if classes >= 3 && len(s) >= 24 {
		return true
	}
	if hasDigit && (hasUpper || hasSymbol) && len(s) >= 32 {
		return true
	}
	return shannon(s) >= 4.0 && len(s) >= 20
}

func looksLikeSQLOrMessage(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "select ") || strings.Contains(lower, "insert ") || strings.Contains(lower, "update ") || strings.Contains(lower, "delete ") || strings.Contains(lower, " from ") || strings.Contains(lower, " where ") {
		return true
	}
	// Ordinary prose: several words, and no long word that looks random.
	if strings.Count(s, " ") < 2 {
		return false
	}
	for _, tok := range strings.Fields(s) {
		if len(tok) >= 16 && shannon(tok) >= 3.5 {
			return false
		}
	}
	return true
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[byte]int{}
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var ent float64
	ln2 := 0.6931471805599453
	n := float64(len(s))
	for _, c := range freq {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	_ = ln2
	return ent
}

func safeJoin(root, rel string) (string, bool) {
	if filepath.IsAbs(rel) {
		return "", false
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		rootReal = filepath.Clean(rootAbs)
	}
	full := filepath.Join(rootReal, clean)
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", false
	}
	relToRoot, err := filepath.Rel(rootReal, fullAbs)
	if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
		return "", false
	}
	// Reject any symlink component in the target path.
	cur := rootReal
	parts := strings.Split(relToRoot, string(filepath.Separator))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if err != nil {
			// Missing file: allow resolution failure later.
			if os.IsNotExist(err) {
				return fullAbs, true
			}
			return "", false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
	}
	resolved, err := filepath.EvalSymlinks(fullAbs)
	if err != nil {
		return "", false
	}
	relResolved, err := filepath.Rel(rootReal, resolved)
	if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
		return "", false
	}
	return fullAbs, true
}

func readSourceFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("not a regular file")
	}
	if fi.Size() > maxSourceBytes {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		buf := make([]byte, maxSourceBytes)
		n, err := bufio.NewReader(f).Read(buf)
		if err != nil && n == 0 {
			return nil, err
		}
		return buf[:n], nil
	}
	return os.ReadFile(path)
}

func window(lines []string, start int) (int, int) {
	s := start - windowBefore
	if s < 1 {
		s = 1
	}
	e := start + windowAfter
	if e > len(lines) {
		e = len(lines)
	}
	return s, e
}

func clampRange(s, e, start, total int) (int, int) {
	if s < 1 {
		s = 1
	}
	if e < s {
		e = s
	}
	if e > total {
		e = total
	}
	// Ensure the finding line is included.
	if start < s {
		s = start
	}
	if start > e {
		e = start
	}
	// Cap total lines.
	if e-s+1 > maxContextLines {
		// Prefer keeping start near middle.
		before := start - s
		after := e - start
		if before > windowBefore {
			s = start - windowBefore
		}
		maxAfter := maxContextLines - (start - s) - 1
		if maxAfter < 0 {
			maxAfter = 0
		}
		if after > maxAfter {
			e = start + maxAfter
		}
		if e-s+1 > maxContextLines {
			e = s + maxContextLines - 1
		}
	}
	if e > total {
		e = total
	}
	return s, e
}

func formatSlice(lines []string, start, end int, path string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "file: %s (lines %d-%d)\n", filepath.ToSlash(filepath.Base(path)), start, end)
	for i := start; i <= end && i <= len(lines); i++ {
		fmt.Fprintf(&b, "%d: %s\n", i, lines[i-1])
	}
	return b.String()
}

func enclosingBlock(lines []string, start int, ext string) (int, int, bool) {
	switch strings.ToLower(ext) {
	case ".go":
		return enclosingGoFunc(lines, start)
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return enclosingJSFunc(lines, start)
	case ".py":
		return enclosingPythonFunc(lines, start)
	default:
		return 0, 0, false
	}
}

func enclosingGoFunc(lines []string, start int) (int, int, bool) {
	idx := start - 1
	startIdx := -1
	for i := idx; i >= 0; i-- {
		trim := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trim, "func ") {
			startIdx = i
			break
		}
	}
	if startIdx < 0 {
		return 0, 0, false
	}
	depth := 0
	sawBrace := false
	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		depth += strings.Count(line, "{")
		depth -= strings.Count(line, "}")
		if strings.Contains(line, "{") {
			sawBrace = true
		}
		if sawBrace && depth <= 0 {
			return startIdx + 1, i + 1, true
		}
		// Safety cap.
		if i-startIdx > maxContextLines*2 {
			break
		}
	}
	// No closing brace found; return from func start to a window end.
	end := startIdx + maxContextLines
	if end > len(lines) {
		end = len(lines)
	}
	return startIdx + 1, end, true
}

func enclosingJSFunc(lines []string, start int) (int, int, bool) {
	idx := start - 1
	startIdx := -1
	for i := idx; i >= 0; i-- {
		trim := strings.TrimSpace(lines[i])
		if isJSFuncStart(trim) {
			startIdx = i
			break
		}
		// Avoid scanning too far up.
		if idx-i > 200 {
			break
		}
	}
	if startIdx < 0 {
		return 0, 0, false
	}
	depth := 0
	sawBrace := false
	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		depth += strings.Count(line, "{")
		depth -= strings.Count(line, "}")
		if strings.Contains(line, "{") {
			sawBrace = true
		}
		if sawBrace && depth <= 0 {
			return startIdx + 1, i + 1, true
		}
		if i-startIdx > maxContextLines*2 {
			break
		}
	}
	// Arrow/function without braces or unterminated: window-ish fallback from start.
	end := startIdx + maxContextLines
	if end > len(lines) {
		end = len(lines)
	}
	if sawBrace {
		return startIdx + 1, end, true
	}
	// No brace-based block detected.
	return 0, 0, false
}

func isJSFuncStart(trim string) bool {
	if trim == "" {
		return false
	}
	prefixes := []string{
		"function ",
		"async function ",
		"export function ",
		"export async function ",
		"export default function ",
		"export default async function ",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(trim, p) {
			return true
		}
	}
	// Common forms: const x = (...) => { / const x = async (...) => { / x(...) {
	if strings.Contains(trim, "=>") && (strings.HasPrefix(trim, "const ") || strings.HasPrefix(trim, "let ") || strings.HasPrefix(trim, "var ") || strings.HasPrefix(trim, "export const ")) {
		return true
	}
	// method-ish: name(args) {  but avoid control flow
	if strings.Contains(trim, "(") && strings.HasSuffix(trim, "{") {
		switch {
		case strings.HasPrefix(trim, "if "), strings.HasPrefix(trim, "for "), strings.HasPrefix(trim, "while "), strings.HasPrefix(trim, "switch "), strings.HasPrefix(trim, "catch "), strings.HasPrefix(trim, "with "):
			return false
		}
		// likely method or function declaration
		if strings.Contains(trim, "function") || strings.HasPrefix(trim, "async ") || strings.HasPrefix(trim, "static ") || strings.HasPrefix(trim, "get ") || strings.HasPrefix(trim, "set ") || strings.Contains(trim, ") {") {
			return true
		}
	}
	return false
}

func enclosingPythonFunc(lines []string, start int) (int, int, bool) {
	idx := start - 1
	startIdx := -1
	defIndent := 0
	for i := idx; i >= 0; i-- {
		trim := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trim, "def ") || strings.HasPrefix(trim, "async def ") {
			startIdx = i
			defIndent = leadingSpaces(lines[i])
			break
		}
		if idx-i > 300 {
			break
		}
	}
	if startIdx < 0 {
		return 0, 0, false
	}
	end := startIdx
	for i := startIdx + 1; i < len(lines); i++ {
		raw := lines[i]
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			end = i
			continue
		}
		ind := leadingSpaces(raw)
		if ind <= defIndent {
			// Another top-level/peer block starts.
			break
		}
		end = i
		if i-startIdx > maxContextLines*2 {
			break
		}
	}
	return startIdx + 1, end + 1, true
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		switch r {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}
