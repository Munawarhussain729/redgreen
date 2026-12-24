package triage

import (
	"bufio"
	"fmt"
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
	rel := strings.TrimSpace(f.Location.Path)
	if rel == "" || projectDir == "" {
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
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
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
	out = Redact(out)
	if len(out) > maxContextBytes {
		out = out[:maxContextBytes] + "\n...[truncated]"
	}
	return out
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
