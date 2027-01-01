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

func TestDepVersionPerFileType(t *testing.T) {
	for _, c := range []struct {
		file, pkg, neighbour string
		content              func(version string) string
	}{
		{"go.mod", "golang.org/x/text", "golang.org/x/text-extra", func(v string) string {
			return "module m\n\n// golang.org/x/text is pinned\nrequire (\n\tgolang.org/x/text-extra v9.0.0\n\tgolang.org/x/text v" + v + "\n)\n"
		}},
		{"go.sum", "golang.org/x/text", "golang.org/x/text-extra", func(v string) string {
			return "golang.org/x/text-extra v9.0.0 h1:a=\ngolang.org/x/text v" + v + " h1:b=\n"
		}},
		{"package.json", "lodash", "lodash-es", func(v string) string {
			return "{\n  \"dependencies\": {\n    \"lodash-es\": \"^9.0.0\",\n    \"lodash\": \"" + v + "\"\n  }\n}\n"
		}},
		{"Pipfile.lock", "flask", "flask-cors", func(v string) string {
			return "{\n  \"default\": {\n    \"flask-cors\": {\n      \"version\": \"==9.0.0\"\n    },\n    \"flask\": {\n      \"hashes\": [],\n      \"version\": \"==" + v + "\"\n    }\n  }\n}\n"
		}},
		{"composer.lock", "acme/http", "acme/http-client", func(v string) string {
			return "{\n  \"packages\": [\n    {\n      \"name\": \"acme/http-client\",\n      \"version\": \"9.0.0\"\n    },\n    {\n      \"name\": \"acme/http\",\n      \"version\": \"" + v + "\"\n    }\n  ]\n}\n"
		}},
	} {
		test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"}, proof.Result{
			Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
				"path": c.file, "package": c.pkg, "range": "0..1.0.0", "fixed": "2.0.0",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for version, red := range map[string]bool{"1.0.0": true, "1.5.0": true, "2.0.0": false} {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.content(version)), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "t.sh")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if (err != nil) != red {
				t.Errorf("%s at %s (beside %s): red=%t want %t: %s", c.file, version, c.neighbour, err != nil, red, out)
			}
		}
	}
}
