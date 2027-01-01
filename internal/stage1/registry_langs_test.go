package stage1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// ruleIDs returns the ids of the rules in a filtered bundle, sorted.
func ruleIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var doc struct {
		Rules []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("filtered bundle does not parse: %v\n%s", err, body)
	}
	ids := make([]string, 0, len(doc.Rules))
	for _, r := range doc.Rules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

func writeLangTree(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const langsBundle = `{"rules":[
 {"id":"js-rule","languages":["javascript"]},
 {"id":"ts-rule","languages":["typescript"]},
 {"id":"py-rule","languages":["python"]},
 {"id":"alias-rule","languages":["js"]},
 {"id":"tf-rule","languages":["terraform"]},
 {"id":"docker-rule","languages":["dockerfile"]},
 {"id":"yaml-rule","languages":["yaml"]},
 {"id":"sh-rule","languages":["sh"]},
 {"id":"generic-rule","languages":["generic"]},
 {"id":"regex-rule","languages":["regex"]},
 {"id":"unknown-rule","languages":["brainfuck"]},
 {"id":"nolang-rule"}
]}`

// Only rules for languages present in the tree are kept. Generic, regex,
// unknown and language-less rules always stay.
func TestRegistryFilterKeepsOnlyTreeLanguages(t *testing.T) {
	dir := writeLangTree(t, "app/index.js", "README.md")
	out, _ := filterRegistryRules([]byte(langsBundle), scanLanguages(dir))
	got := strings.Join(ruleIDs(t, out), ",")
	want := "alias-rule,generic-rule,js-rule,nolang-rule,regex-rule,unknown-rule"
	if got != want {
		t.Fatalf("kept %s, want %s", got, want)
	}
}

// A TypeScript file is analysed by both the javascript and typescript rules.
func TestRegistryFilterTypeScriptCountsAsJavaScript(t *testing.T) {
	dir := writeLangTree(t, "src/app.ts")
	out, _ := filterRegistryRules([]byte(langsBundle), scanLanguages(dir))
	got := strings.Join(ruleIDs(t, out), ",")
	if !strings.Contains(got, "js-rule") || !strings.Contains(got, "ts-rule") || strings.Contains(got, "py-rule") {
		t.Fatalf("kept %s", got)
	}
}

// Infrastructure and shell languages named by the registry are mapped too.
func TestRegistryFilterMapsInfrastructureLanguages(t *testing.T) {
	cases := map[string]string{
		"Dockerfile":         "docker-rule",
		"deploy/app.yml":     "yaml-rule",
		"infra/main.tf":      "tf-rule",
		"scripts/release.sh": "sh-rule",
	}
	for file, rule := range cases {
		dir := writeLangTree(t, file)
		out, _ := filterRegistryRules([]byte(langsBundle), scanLanguages(dir))
		if !strings.Contains(strings.Join(ruleIDs(t, out), ","), rule) {
			t.Errorf("%s did not keep %s", file, rule)
		}
	}
}

// One file of a type redgreen does not recognise means every rule is kept:
// that file could be code for any language.
func TestRegistryFilterKeepsEverythingForUnknownFile(t *testing.T) {
	dir := writeLangTree(t, "app/index.js", "tools/helper.weird")
	out, _ := filterRegistryRules([]byte(langsBundle), scanLanguages(dir))
	if got := len(ruleIDs(t, out)); got != 12 {
		t.Fatalf("kept %d of 12 rules", got)
	}
}

// Git's own files are not analysed and must not count as unknown.
func TestRegistryFilterIgnoresGitDirectory(t *testing.T) {
	dir := writeLangTree(t, "app/index.js", ".git/objects/ab/cdef", ".git/HEAD")
	out, _ := filterRegistryRules([]byte(langsBundle), scanLanguages(dir))
	if got := len(ruleIDs(t, out)); got == 12 {
		t.Fatal("git internals were treated as an unknown file type")
	}
}

// A YAML bundle is not parsed, so it is returned unchanged.
func TestRegistryFilterLeavesYAMLUnchanged(t *testing.T) {
	yaml := []byte("rules:\n  - id: a\n    languages: [python]\n")
	dir := writeLangTree(t, "app/index.js")
	out, digest := filterRegistryRules(yaml, scanLanguages(dir))
	if string(out) != string(yaml) || digest != sha256Hex(yaml) {
		t.Fatalf("YAML bundle changed: %q", out)
	}
}

// Dropping every language-specific rule would leave opengrep with nothing to
// load at all, so the full bundle is kept instead.
func TestRegistryFilterNeverEmptiesBundle(t *testing.T) {
	bundle := []byte(`{"rules":[{"id":"py-rule","languages":["python"]}]}`)
	dir := writeLangTree(t, "app/index.js")
	out, _ := filterRegistryRules(bundle, scanLanguages(dir))
	if string(out) != string(bundle) {
		t.Fatalf("bundle emptied: %s", out)
	}
}

// The filtered ruleset is part of the cache key: a new language in the tree
// runs the scanner again rather than reusing results for the old rules.
func TestRegistryFilterChangesCacheKey(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	f := &fakeDocker{
		digests: map[string]string{"img/o:v1": "sha256:o"},
		reports: map[string]string{"img/o:v1": cleanReport},
	}
	reg := &countingFetch{body: `{"rules":[{"id":"js-rule","languages":["javascript"]},{"id":"py-rule","languages":["python"]}]}`}
	r, project := newTestRunner(t, f, []toolSpec{{name: "opengrep", image: "img/o:v1", rules: true, registry: true}})
	r.fetchRegistry = reg.fetch
	var mounted []string
	r.docker = deadlineDocker{
		fakeDocker: f,
		onDigest:   f.ImageDigest,
		onRun: func(ctx context.Context, opts RunOptions) error {
			for _, m := range opts.Mounts {
				if m.Target == registryMount {
					body, err := os.ReadFile(m.Source)
					if err != nil {
						return err
					}
					mounted = append(mounted, string(body))
				}
			}
			return f.Run(ctx, opts)
		},
	}

	if err := os.WriteFile(filepath.Join(project, "app.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), project); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "tool.py"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), project); err != nil {
		t.Fatal(err)
	}
	if n := f.runsFor("img/o:v1"); n != 2 {
		t.Fatalf("new language reused the old ruleset (ran %d times)", n)
	}
	if len(mounted) != 2 {
		t.Fatalf("expected two mounted rulesets, got %d", len(mounted))
	}
	if strings.Contains(mounted[0], "py-rule") || !strings.Contains(mounted[0], "js-rule") {
		t.Fatalf("first ruleset should hold only the javascript rule: %s", mounted[0])
	}
	if !strings.Contains(mounted[1], "py-rule") || !strings.Contains(mounted[1], "js-rule") {
		t.Fatalf("second ruleset lacks a rule for a language in the tree: %s", mounted[1])
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
