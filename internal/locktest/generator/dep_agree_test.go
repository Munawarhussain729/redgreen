package generator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// The test must judge a manifest the way the oracle does.
func TestDepVersionAgreesWithOracle(t *testing.T) {
	lock := "{\n  \"packages\": {\n    \"node_modules/a\": {\n      \"version\": \"2.0.2\"\n    },\n    \"node_modules/b/node_modules/a\": {\n      \"version\": \"3.0.0\"\n    }\n  }\n}\n"
	for _, c := range []struct {
		name, file, content string
		extra               map[string]string
		red                 bool
	}{
		{"newer line short of its own fix", "package-lock.json", lock,
			map[string]string{"fixedVersions": "2.0.2,3.0.1"}, true},
		{"go.mod exclude is not the pin", "go.mod", "require a v2.0.2\nexclude a v1.0.0\nexclude a v0.1.0\n", nil, false},
		{"go.mod reads the require line", "go.mod", "require a v2.0.2\nexclude a v1.0.0\n", nil, false},
		{"loosened to a vulnerable floor", "requirements.txt", "a>=1.0\n", nil, true},
		{"unpinned", "requirements.txt", "a\n", nil, true},
		{"only an upper bound", "requirements.txt", "a<3\n", nil, true},
		{"floor at the fix", "requirements.txt", "a[x]>=2.0.2,<3 ; python_version > \"3\"\n", nil, false},
		{"removed", "requirements.txt", "ab==1.0\n", nil, false},
		{"pin on a second release line still short", "requirements.txt", "a==2.0.0\n", map[string]string{"fixed": "2.0.1"}, true},
		{"pin on a second release line at its fix", "requirements.txt", "a==2.0.1\n", map[string]string{"fixed": "2.0.1"}, false},
		{"pre-release below its release", "requirements.txt", "a==1.2.3-beta\n", map[string]string{"fixed": "1.2.3"}, true},
		{"lock pre-release below its release", "package-lock.json", "{\n  \"packages\": {\n    \"node_modules/a\": {\n      \"version\": \"2.0.2-rc.1\"\n    }\n  }\n}\n", nil, true},
		{"exact package.json pin", "package.json", "{\n  \"dependencies\": {\n    \"a\": \"1.0.0\"\n  }\n}\n", nil, true},
		{"package.json caret range is unproven", "package.json", "{\n  \"dependencies\": {\n    \"a\": \"^1.0.0\"\n  }\n}\n", nil, true},
		{"single-line package.json", "package.json", `{"name":"x","dependencies":{"b":"2.0.0","a":"1.0.0"}}` + "\n", nil, true},
		{"single-line package.json range", "package.json", `{"dependencies":{"a":"^1.0.0"}}` + "\n", nil, true},
		{"pnpm copy below its fix", "pnpm-lock.yaml", "packages:\n\n  a@2.0.1:\n    resolution: {x}\n\n  a@2.0.2:\n    resolution: {x}\n", nil, true},
		{"pnpm every copy at its fix", "pnpm-lock.yaml", "packages:\n\n  /a@2.0.2(b@1.0.0):\n    resolution: {x}\n\n  a@3.0.0:\n    resolution: {x}\n", nil, false},
		{"yarn classic copy below its fix", "yarn.lock", "a@^2.0.0:\n  version \"2.0.1\"\n\na@^3.0.0:\n  version \"3.0.0\"\n", nil, true},
		{"yarn classic every copy fixed", "yarn.lock", "\"a@^2.0.2\", a@^2.1.0:\n  version \"2.1.0\"\n\na@^3.0.0:\n  version \"3.0.0\"\n", nil, false},
		{"yarn berry copy below its fix", "yarn.lock", "__metadata:\n  version: 6\n\n\"a@npm:^2.0.0\":\n  version: 2.0.1\n", nil, true},
		{"yarn berry fixed", "yarn.lock", "__metadata:\n  version: 6\n\n\"a@npm:^2.0.2\":\n  version: 2.0.2\n", nil, false},
		{"poetry copy below its fix", "poetry.lock", "[[package]]\nname = \"A\"\nversion = \"1.0.0\"\n", nil, true},
		{"poetry fixed", "poetry.lock", "[[package]]\nname = \"a\"\nversion = \"2.0.2\"\n\n[package.dependencies]\nb = \"*\"\n", nil, false},
		{"uv second copy below its fix", "uv.lock", "[[package]]\nname = \"a\"\nversion = \"2.0.2\"\n\n[[package]]\nname = \"a\"\nversion = \"1.9.0\"\n", nil, true},
		{"uv fixed copies", "uv.lock", "[[package]]\nname = \"a\"\nversion = \"2.0.2\"\n\n[[package.wheels]]\nurl = \"x\"\n", nil, false},
		{"cargo copy below its fix", "Cargo.lock", "[[package]]\nname = \"a\"\nversion = \"2.0.2\"\n\n[[package]]\nname = \"a\"\nversion = \"1.9.0\"\n", nil, true},
		{"cargo removed", "Cargo.lock", "[[package]]\nname = \"b\"\nversion = \"1.0.0\"\n", nil, false},
		{"composer pin below its fix", "composer.lock", "{\n  \"packages\": [\n    {\n      \"name\": \"a\",\n      \"version\": \"2.0.1\"\n    }\n  ]\n}\n", nil, true},
		{"composer pin at its fix", "composer.lock", "{\n  \"packages\": [\n    {\n      \"name\": \"a\",\n      \"version\": \"2.0.2\"\n    }\n  ]\n}\n", nil, false},
		{"composer leading v at its fix", "composer.lock", "{\n  \"packages-dev\": [\n    {\n      \"name\": \"a\",\n      \"version\": \"v2.0.2\"\n    }\n  ]\n}\n", nil, false},
		{"composer branch alias is unproven", "composer.lock", "{\n  \"packages\": [\n    {\n      \"name\": \"a\",\n      \"version\": \"dev-main\"\n    }\n  ]\n}\n", nil, true},
		{"composer removed", "composer.lock", "{\n  \"packages\": []\n}\n", nil, false},
	} {
		files := map[string]string{"path": c.file, "package": "a", "range": "0..1.0.0", "fixed": "2.0.2"}
		for k, v := range c.extra {
			files[k] = v
		}
		test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"},
			proof.Result{Reproducer: &proof.Reproducer{Kind: "dep-version", Files: files}})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Errorf("%s: red=%t want %t: %s", c.name, err != nil, c.red, out)
		}
	}
}
