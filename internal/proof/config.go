package proof

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// configOracle re-checks Dockerfile and GitHub workflow configuration
// findings where the file alone decides the answer. It reports
// inconclusive when the file cannot be read or parsed confidently.
type configOracle struct{}

func (configOracle) Name() string { return "config" }

func (configOracle) Supports(f finding.Finding) bool {
	switch {
	case isDockerfileUserRule(f):
		return isDockerfilePath(f.Location.Path) && isConfigTool(f.Tool)
	case isDockerfileHealthcheckRule(f):
		return isDockerfilePath(f.Location.Path) && isConfigTool(f.Tool)
	case isWorkflowPermRule(f):
		return isWorkflowPath(f.Location.Path) && isConfigTool(f.Tool)
	default:
		return false
	}
}

func isConfigTool(tool string) bool {
	switch tool {
	case "checkov", "trivy", "opengrep", "semgrep":
		return true
	default:
		return false
	}
}

func isDockerfileUserRule(f finding.Finding) bool {
	switch f.RuleID {
	case "CKV_DOCKER_3", "DS002", "CKV_DOCKER_8",
		"dockerfile.security.last-user-is-root.last-user-is-root":
		return true
	}
	// opengrep missing-user rule for Dockerfiles (real rule names include
	// "missing-user"; only accept on Dockerfile paths).
	return strings.Contains(f.RuleID, "missing-user") && (f.Tool == "opengrep" || f.Tool == "semgrep")
}

func isDockerfileHealthcheckRule(f finding.Finding) bool {
	return f.RuleID == "CKV_DOCKER_2" || f.RuleID == "DS026"
}

func isWorkflowPermRule(f finding.Finding) bool {
	// CKV2_GHA_1: "Ensure top-level permissions are not set to write-all".
	return f.RuleID == "CKV2_GHA_1"
}

func isDockerfilePath(path string) bool {
	base := filepath.Base(path)
	return base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.")
}

func isWorkflowPath(path string) bool {
	clean := filepath.ToSlash(path)
	if !strings.HasSuffix(clean, ".yml") && !strings.HasSuffix(clean, ".yaml") {
		return false
	}
	return strings.Contains(clean, ".github/workflows/")
}

func configReproducer(kind, path string) *Reproducer {
	return &Reproducer{
		Kind: "config",
		Files: map[string]string{
			"kind": kind,
			"path": path,
		},
		Expect: fmt.Sprintf("config issue %s is still present in %s", kind, path),
	}
}

func (o configOracle) Prove(ctx context.Context, dir string, f finding.Finding) (Result, error) {
	res := Result{FindingID: f.ID, Oracle: o.Name()}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	path := findLocation(dir, f.Location.Path)
	data, err := readFile(dir, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if alt, ok := o.findRenamed(dir, f); ok {
			res.Verdict = VerdictConfirmed
			res.Evidence = fmt.Sprintf("%s no longer exists but %s still has the issue", path, alt.path)
			res.Reproducer = configReproducer(alt.kind, f.Location.Path)
			return res, nil
		}
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s no longer exists", path)
		return res, nil
	case err != nil:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("cannot read %s: %v", path, err)
		return res, nil
	}

	switch {
	case isDockerfileUserRule(f):
		return o.proveDockerfileUser(res, path, string(data)), nil
	case isDockerfileHealthcheckRule(f):
		return o.proveDockerfileHealthcheck(res, path, string(data)), nil
	case isWorkflowPermRule(f):
		return o.proveWorkflowPerms(res, path, string(data)), nil
	default:
		res.Verdict = VerdictInconclusive
		res.Evidence = "config oracle does not support this rule"
		return res, nil
	}
}

type renamedHit struct {
	path string
	kind string
}

func (o configOracle) findRenamed(dir string, f finding.Finding) (renamedHit, bool) {
	globs := []string{}
	switch {
	case isDockerfileUserRule(f), isDockerfileHealthcheckRule(f):
		globs = []string{"Dockerfile", "Dockerfile.*"}
	case isWorkflowPermRule(f):
		globs = []string{".github/workflows/*.yml", ".github/workflows/*.yaml"}
	default:
		return renamedHit{}, false
	}
	orig := filepath.Clean(f.Location.Path)
	seen := map[string]bool{}
	for _, g := range globs {
		matches, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(g)))
		for _, m := range matches {
			rel, err := filepath.Rel(dir, m)
			if err != nil {
				continue
			}
			rel = filepath.ToSlash(rel)
			if filepath.Clean(rel) == orig || seen[rel] {
				continue
			}
			seen[rel] = true
			data, err := readFile(dir, rel)
			if err != nil {
				continue
			}
			res := Result{FindingID: f.ID, Oracle: o.Name()}
			switch {
			case isDockerfileUserRule(f):
				res = o.proveDockerfileUser(res, rel, string(data))
			case isDockerfileHealthcheckRule(f):
				res = o.proveDockerfileHealthcheck(res, rel, string(data))
			case isWorkflowPermRule(f):
				res = o.proveWorkflowPerms(res, rel, string(data))
			}
			if res.Verdict == VerdictConfirmed && res.Reproducer != nil {
				return renamedHit{path: rel, kind: res.Reproducer.Files["kind"]}, true
			}
		}
	}
	return renamedHit{}, false
}

type dockerInstruction struct {
	keyword string
	value   string
}

var (
	dockerInstructionRe = regexp.MustCompile(`^[A-Z]+$`)
	yamlTopLevelKeyRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	yamlJobKeyRe        = regexp.MustCompile(`^[A-Za-z0-9_.-]+:\s*(#.*)?$`)
	yamlPermissionsRe   = regexp.MustCompile(`^permissions:\s*(.*)$`)
)

func parseDockerfile(s string) []dockerInstruction {
	lines := strings.Split(s, "\n")
	var logical []string
	var cur string
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r")
		if cur != "" {
			cur += " " + strings.TrimSpace(trimmed)
		} else {
			cur = trimmed
		}
		if strings.HasSuffix(strings.TrimRight(cur, " \t"), "\\") {
			cur = strings.TrimSuffix(strings.TrimRight(cur, " \t"), "\\")
			continue
		}
		logical = append(logical, cur)
		cur = ""
	}
	if cur != "" {
		logical = append(logical, cur)
	}

	out := make([]dockerInstruction, 0, len(logical))
	for _, line := range logical {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		kw := strings.ToUpper(fields[0])
		if !dockerInstructionRe.MatchString(kw) {
			continue
		}
		value := strings.TrimSpace(line[len(fields[0]):])
		out = append(out, dockerInstruction{keyword: kw, value: value})
	}
	return out
}

// finalStageInstructions returns instructions after the last FROM.
func finalStageInstructions(instructions []dockerInstruction) []dockerInstruction {
	lastFrom := -1
	for i, ins := range instructions {
		if ins.keyword == "FROM" {
			lastFrom = i
		}
	}
	if lastFrom == -1 {
		return instructions
	}
	return instructions[lastFrom+1:]
}

func lastInstruction(ins []dockerInstruction, keyword string) *dockerInstruction {
	for i := len(ins) - 1; i >= 0; i-- {
		if ins[i].keyword == keyword {
			return &ins[i]
		}
	}
	return nil
}

func (o configOracle) proveDockerfileUser(res Result, path, content string) Result {
	last := lastInstruction(finalStageInstructions(parseDockerfile(content)), "USER")
	if last == nil {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s has no USER in final stage; base image may set one", path)
		return res
	}
	user := strings.TrimSpace(last.value)
	if strings.Contains(user, "$") {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s sets USER via variable (%s); cannot prove non-root", path, user)
		return res
	}
	name := user
	if i := strings.IndexAny(name, ": \t"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSpace(name)
	if name == "" {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s has USER instruction but user name is empty/unparseable", path)
		return res
	}
	if name == "root" || name == "0" {
		res.Verdict = VerdictConfirmed
		res.Evidence = fmt.Sprintf("%s final stage runs as %s", path, name)
		res.Reproducer = configReproducer("dockerfile-user-root", path)
		return res
	}
	res.Verdict = VerdictRefuted
	res.Evidence = fmt.Sprintf("%s final stage sets non-root USER %s", path, name)
	return res
}

func (o configOracle) proveDockerfileHealthcheck(res Result, path, content string) Result {
	last := lastInstruction(finalStageInstructions(parseDockerfile(content)), "HEALTHCHECK")
	if last == nil {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s has no HEALTHCHECK in final stage; base image may define one", path)
		return res
	}
	fields := strings.Fields(last.value)
	if len(fields) > 0 && strings.EqualFold(fields[0], "NONE") {
		res.Verdict = VerdictConfirmed
		res.Evidence = fmt.Sprintf("%s final stage disables healthchecks with HEALTHCHECK NONE", path)
		res.Reproducer = configReproducer("dockerfile-healthcheck-none", path)
		return res
	}
	res.Verdict = VerdictRefuted
	res.Evidence = fmt.Sprintf("%s final stage defines HEALTHCHECK", path)
	return res
}

type yamlEntry struct {
	rest  string
	block []string
}

func isYAMLBlank(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

func yamlIndent(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

func workflowTopLevel(lines []string) map[string]yamlEntry {
	out := map[string]yamlEntry{}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		if isYAMLBlank(line) || yamlIndent(line) > 0 {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		if !yamlTopLevelKeyRe.MatchString(key) {
			continue
		}
		e := yamlEntry{rest: strings.TrimSpace(line[idx+1:])}
		for j := i + 1; j < len(lines); j++ {
			b := strings.TrimRight(lines[j], "\r")
			if isYAMLBlank(b) {
				continue
			}
			if yamlIndent(b) > 0 {
				e.block = append(e.block, b)
				continue
			}
			break
		}
		out[key] = e
	}
	return out
}

func workflowJobBlocks(block []string) [][]string {
	minIndent := -1
	for _, line := range block {
		if isYAMLBlank(line) {
			continue
		}
		if n := yamlIndent(line); minIndent == -1 || n < minIndent {
			minIndent = n
		}
	}
	if minIndent <= 0 {
		return nil
	}
	var out [][]string
	for i := 0; i < len(block); i++ {
		line := block[i]
		if isYAMLBlank(line) || yamlIndent(line) != minIndent || !yamlJobKeyRe.MatchString(strings.TrimSpace(line)) {
			continue
		}
		var jobBlock []string
		for j := i + 1; j < len(block); j++ {
			b := block[j]
			if isYAMLBlank(b) {
				jobBlock = append(jobBlock, b)
				continue
			}
			if yamlIndent(b) <= minIndent {
				break
			}
			jobBlock = append(jobBlock, b)
		}
		out = append(out, jobBlock)
	}
	return out
}

func jobHasPermissions(block []string) bool {
	for _, line := range block {
		if yamlPermissionsRe.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func (o configOracle) proveWorkflowPerms(res Result, path, content string) Result {
	top := workflowTopLevel(strings.Split(content, "\n"))
	if p, ok := top["permissions"]; ok {
		value := trimYAMLQuotes(stripYAMLInlineComment(strings.TrimSpace(p.rest)))
		switch value {
		case "write-all":
			res.Verdict = VerdictConfirmed
			res.Evidence = fmt.Sprintf("%s sets top-level permissions to write-all", path)
			res.Reproducer = configReproducer("workflow-permissions-write-all", path)
		case "read-all", "{}":
			res.Verdict = VerdictRefuted
			res.Evidence = fmt.Sprintf("%s sets top-level permissions to %s", path, value)
		case "":
			if len(p.block) == 0 {
				res.Verdict = VerdictInconclusive
				res.Evidence = fmt.Sprintf("%s has top-level permissions but value is empty/unparseable", path)
				return res
			}
			res.Verdict = VerdictRefuted
			res.Evidence = fmt.Sprintf("%s sets scoped top-level permissions", path)
		default:
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("%s sets top-level permissions to %q; cannot classify safely", path, value)
		}
		return res
	}

	jobs := workflowJobBlocks(top["jobs"].block)
	if len(jobs) == 0 {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s has no top-level permissions or parseable jobs", path)
		return res
	}
	for _, job := range jobs {
		if !jobHasPermissions(job) {
			res.Verdict = VerdictConfirmed
			res.Evidence = fmt.Sprintf("%s has no top-level permissions and a job without its own", path)
			res.Reproducer = configReproducer("workflow-permissions-missing", path)
			return res
		}
	}
	res.Verdict = VerdictInconclusive
	res.Evidence = fmt.Sprintf("%s has no top-level permissions but every job sets its own", path)
	return res
}

func stripYAMLInlineComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func trimYAMLQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
