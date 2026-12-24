package triage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactVendorTokens(t *testing.T) {
	body := "Zq8fk2LmN4pR7tVw"
	for name, v := range map[string]string{
		"stripe":        "sk_" + "live_" + body,
		"restricted":    "rk_" + "test_" + body,
		"slack":         "xox" + "b-1234567890-" + body,
		"jwt":           "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxIn0." + body,
		"google":        "AIza" + "SyA1234567890abcdefghijklmnopqrstu",
		"npm":           "npm_" + body + body,
		"gitlab":        "glpat-" + body + "abcd",
		"github pat":    "github_pat_" + "11ABCDE_" + body,
		"provider":      "sk-" + "proj-" + body,
		"slack webhook": "https://hooks.slack.com/services/" + "T000/B000/" + body,
	} {
		if out := Redact("send(" + v + ")"); strings.Contains(out, body) || strings.Contains(out, v) {
			t.Errorf("%s leaked: %s", name, out)
		}
	}
}

func TestRedactedCopy(t *testing.T) {
	secret := "Zq8" + "fakeValue"
	src := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app/db.js", "const a = 1\nconst dbPassword = \""+secret+"\"\n")
	for _, rel := range []string{".env", "certs/server.key", ".git/config", ".redgreen/findings.json", "node_modules/x/index.js", ".claude/settings.json"} {
		write(rel, secret)
	}
	write("blob.bin", "a\x00"+secret)
	outside := filepath.Join(t.TempDir(), "o.txt")
	if err := os.WriteFile(outside, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}

	dst, cleanup, err := RedactedCopy(src, nil)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dst, p)
		files = append(files, filepath.ToSlash(rel))
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), secret) {
			t.Errorf("%s holds the secret", rel)
		}
		return nil
	})
	if len(files) != 1 || files[0] != "app/db.js" {
		t.Fatalf("copied %v, want only app/db.js", files)
	}
	b, _ := os.ReadFile(filepath.Join(dst, "app/db.js"))
	if !strings.HasPrefix(string(b), "const a = 1\n") || strings.Count(string(b), "\n") != 2 {
		t.Fatalf("lines not preserved: %q", b)
	}
	cleanup()
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("copy not removed")
	}
}
