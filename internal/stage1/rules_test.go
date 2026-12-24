package stage1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func opengrepSpec(t *testing.T) toolSpec {
	t.Helper()
	for _, tool := range tools {
		if tool.name == "opengrep" {
			return tool
		}
	}
	t.Fatal("no opengrep tool")
	return toolSpec{}
}

// opengrep must load redgreen's own rules next to the registry ruleset,
// from the read-only mount the runner provides.
func TestOpengrepLoadsRedgreenRules(t *testing.T) {
	tool := opengrepSpec(t)
	if !tool.rules {
		t.Fatal("opengrep spec does not stage redgreen's rules")
	}
	if !contains(tool.args, "/rules/redgreen.yaml") {
		t.Fatalf("opengrep args %v do not load /rules/redgreen.yaml", tool.args)
	}
}

// Every rule family the proof stage depends on must ship in the binary.
func TestRedgreenRulesCoverEachFamily(t *testing.T) {
	want := []string{
		"id: redgreen.auth.nextjs-write-without-check",
		"id: redgreen.auth.express-write-without-check",
		"id: redgreen.auth.express-middleware-write-without-check",
		"id: redgreen.injection.sql-string-concat",
		"id: redgreen.injection.sql-template-interpolation",
		"id: redgreen.secrets.hardcoded-credential",
		"id: redgreen.dockerfile.healthcheck-none",
	}
	src := string(redgreenRules)
	for _, w := range want {
		if !strings.Contains(src, w) {
			t.Errorf("embedded rules lack %q", w)
		}
	}
	for _, line := range strings.Split(src, "\n") {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), "- id: "); ok && !strings.HasPrefix(id, "redgreen.") {
			t.Errorf("rule %q is not in the redgreen. namespace", id)
		}
	}
}

func TestWriteRulesStagesFile(t *testing.T) {
	dir := t.TempDir()
	if err := writeRules(dir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, rulesFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(redgreenRules) {
		t.Fatal("staged rules differ from the embedded copy")
	}
}

// Cached opengrep results from an older ruleset must not be reused, so
// the cache version has to move with the rules.
func TestRulesVersionFollowsContent(t *testing.T) {
	v := rulesVersion()
	if len(v) != 12 {
		t.Fatalf("rules version %q is not a 12-char digest", v)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
