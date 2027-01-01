package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBenchAnswersMatchTemplates checks that every labelled item points at a
// real template line, so a renamed or shifted file fails here rather than
// quietly scoring as a miss.
func TestBenchAnswersMatchTemplates(t *testing.T) {
	appsDir := filepath.Join("..", "apps")
	apps, err := discoverApps(appsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) == 0 {
		t.Fatal("no bench apps found")
	}
	for _, app := range apps {
		dir := filepath.Join(appsDir, app)
		ans, err := readAnswers(filepath.Join(dir, "answers.json"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "fixed")); err != nil {
			t.Errorf("%s: no fixed overlay: %v", app, err)
		}
		seen := map[string]bool{}
		for _, it := range ans.Items {
			if seen[it.ID] {
				t.Errorf("%s: duplicate item id %q", app, it.ID)
			}
			seen[it.ID] = true
			src := filepath.Join(dir, "src", it.File+".tmpl")
			b, err := os.ReadFile(src)
			if err != nil {
				t.Errorf("%s/%s: %v", app, it.ID, err)
				continue
			}
			if it.Line == 0 {
				continue
			}
			lines := strings.Split(string(b), "\n")
			if it.Line < 1 || it.Line > len(lines) {
				t.Errorf("%s/%s: line %d outside %s", app, it.ID, it.Line, it.File)
			}
		}
	}
}
