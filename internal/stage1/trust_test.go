package stage1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func specByName(t *testing.T, name string) toolSpec {
	t.Helper()
	for _, tool := range tools {
		if tool.name == name {
			return tool
		}
	}
	t.Fatalf("no tool %q", name)
	return toolSpec{}
}

// A project's own config files must not change what a scanner reports, so
// every scanner that honours them is pointed at redgreen's copy instead.
func TestScannersUseRedgreenConfigs(t *testing.T) {
	cases := []struct {
		tool string
		want []string // consecutive argument pairs or single flags that must appear
	}{
		{"gitleaks", []string{"--config", "/rules/gitleaks.toml", "--ignore-gitleaks-allow"}},
		{"osv-scanner", []string{"--config", "/rules/osv.toml"}},
		{"checkov", []string{"--config-file", "/rules/checkov.yaml"}},
	}
	for _, c := range cases {
		spec := specByName(t, c.tool)
		if !spec.rules {
			t.Errorf("%s: rules not mounted, so its config is not reachable", c.tool)
		}
		joined := " " + strings.Join(spec.args, " ") + " "
		for _, w := range c.want {
			if !strings.Contains(joined, " "+w+" ") {
				t.Errorf("%s args %v lack %q", c.tool, spec.args, w)
			}
		}
	}
}

// The embedded configs must say what the scanners need: gitleaks keeps its
// default rules, and checkov stays soft-fail.
func TestEmbeddedConfigContents(t *testing.T) {
	if got := string(gitleaksConfig); got != "[extend]\nuseDefault = true\n" {
		t.Errorf("gitleaks config = %q", got)
	}
	if len(osvConfig) != 0 {
		t.Errorf("osv config should be empty, got %q", osvConfig)
	}
	if !strings.Contains(string(checkovConfig), "soft-fail: true") {
		t.Errorf("checkov config = %q, want soft-fail", checkovConfig)
	}
}

// Configs are part of the cache key: changing one must move rulesVersion.
func TestRulesVersionCoversConfigs(t *testing.T) {
	before := rulesVersion()
	saved := gitleaksConfig
	defer func() { gitleaksConfig = saved }()

	gitleaksConfig = []byte("[extend]\nuseDefault = false\n")
	if after := rulesVersion(); after == before {
		t.Fatal("rulesVersion did not change when a scanner config changed")
	}
}

func TestWriteRulesStagesAllConfigs(t *testing.T) {
	dir := t.TempDir()
	if err := writeRules(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{rulesFile, gitleaksFile, osvFile, checkovFile, emptyFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s not staged: %v", name, err)
		}
	}
}

// gitleaks reads .gitleaksignore from the scanned tree, so when the project
// has one it is masked with an empty read-only file, and only then.
func TestGitleaksIgnoreFileIsMasked(t *testing.T) {
	const target = "/src/.gitleaksignore"
	for _, tc := range []struct {
		name    string
		present bool
	}{{"present", true}, {"absent", false}} {
		t.Run(tc.name, func(t *testing.T) {
			src := t.TempDir()
			if tc.present {
				if err := os.WriteFile(filepath.Join(src, ".gitleaksignore"), []byte("abc\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			fake := &fakeDocker{digests: map[string]string{"img/g:v1": "sha256:g"}}
			r, _ := newTestRunner(t, fake, []toolSpec{specByName(t, "gitleaks")})
			r.tools[0].image = "img/g:v1"

			if _, err := r.Run(context.Background(), src); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(fake.runs) != 1 {
				t.Fatalf("runs = %d, want 1", len(fake.runs))
			}
			var masked *Mount
			var rules *Mount
			for i, m := range fake.runs[0].Mounts {
				if m.Target == target {
					masked = &fake.runs[0].Mounts[i]
				}
				if m.Target == "/rules" {
					rules = &fake.runs[0].Mounts[i]
				}
			}
			if rules == nil || !rules.ReadOnly {
				t.Fatalf("gitleaks has no read-only /rules mount: %+v", fake.runs[0].Mounts)
			}
			if tc.present && (masked == nil || !masked.ReadOnly) {
				t.Fatalf("%s not masked: %+v", target, fake.runs[0].Mounts)
			}
			if !tc.present && masked != nil {
				t.Fatalf("%s masked although the project has none: %+v", target, masked)
			}
		})
	}
}

// Secret findings survive inside .redgreen/ (a committed credential is still
// a credential), but redgreen's own cache and everything else there is dropped.
func TestDropStateFindingsKeepsSecretsInState(t *testing.T) {
	found := []finding.Finding{
		{Tool: "gitleaks", RuleID: "generic-api-key", Location: finding.Location{Path: ".redgreen/tests/lock.sh", StartLine: 3}},
		{Tool: "opengrep", RuleID: "redgreen.injection.sql", Location: finding.Location{Path: ".redgreen/tests/lock.sh", StartLine: 4}},
		{Tool: "gitleaks", RuleID: "generic-api-key", Location: finding.Location{Path: ".redgreen/cache/gitleaks-abc.sarif", StartLine: 1}},
		{Tool: "gitleaks", RuleID: "generic-api-key", Location: finding.Location{Path: "/src/.redgreen/cache/x.sarif", StartLine: 1}},
		{Tool: "gitleaks", RuleID: "generic-api-key", Location: finding.Location{Path: ".redgreen-notes/todo.txt", StartLine: 1}},
		{Tool: "opengrep", RuleID: "redgreen.injection.sql", Location: finding.Location{Path: "app/db.go", StartLine: 9}},
	}
	got := dropStateFindings(t.TempDir(), found)
	var paths []string
	for _, f := range got {
		paths = append(paths, f.Tool+":"+f.Location.Path)
	}
	want := []string{
		"gitleaks:.redgreen/tests/lock.sh",
		"gitleaks:.redgreen-notes/todo.txt",
		"opengrep:app/db.go",
	}
	if strings.Join(paths, "|") != strings.Join(want, "|") {
		t.Fatalf("kept %v, want %v", paths, want)
	}
}

// A saved secret test names its finding ID in the header, which gitleaks reads
// as an API key. Only that exact line is redgreen's own; anything else in the
// folder is still reported.
func TestDropStateFindingsSkipsOwnSecretTestHeader(t *testing.T) {
	const id = "8635132a76341eab8cdbc549539ba5bb"
	own := ".redgreen/tests/" + id + "-secret-regex.sh"
	header := "#!/bin/sh\n# secret-regex: " + id + "\nset -eu\n"
	for _, tc := range []struct {
		name, path, content string
		line                int
		kept                bool
	}{
		{"own header", own, header, 2, false},
		{"own header, CRLF", own, strings.ReplaceAll(header, "\n", "\r\n"), 2, false},
		{"another line of the same file", own, header + "KEY=abc\n", 4, true},
		{"text after the ID", own, "#!/bin/sh\n# secret-regex: " + id + " KEY=abc\n", 2, true},
		{"ID differs from file name", own, "#!/bin/sh\n# secret-regex: 0123456789abcdef0123456789abcdef\n", 2, true},
		{"name is not an ID", ".redgreen/tests/sk_live_abc-secret-regex.sh", "#!/bin/sh\n# secret-regex: sk_live_abc\n", 2, true},
		{"same file outside the tests folder", ".redgreen/" + id + "-secret-regex.sh", header, 2, true},
		{"file missing", own, "", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.content != "" {
				full := filepath.Join(dir, filepath.FromSlash(tc.path))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got := dropStateFindings(dir, []finding.Finding{
				{Tool: "gitleaks", RuleID: "generic-api-key", Location: finding.Location{Path: tc.path, StartLine: tc.line}},
			})
			if kept := len(got) == 1; kept != tc.kept {
				t.Fatalf("kept = %v, want %v", kept, tc.kept)
			}
		})
	}
}
