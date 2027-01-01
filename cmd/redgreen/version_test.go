package main

import (
	"os"
	"strings"
	"testing"
)

// The release workflow looks for this exact line and stops without it, and a
// pushed tag cannot be moved, so the line's form matters.
func TestVersionLineMatchesReleaseCheck(t *testing.T) {
	src, err := os.ReadFile("version.go")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\nconst version = \"" + version + "\"\n"; !strings.Contains(strings.ReplaceAll(string(src), "\r\n", "\n"), want) {
		t.Fatalf("version.go has no line %q", strings.TrimSpace(want))
	}
}
