package main

import (
	"bytes"
	"strings"
	"testing"
)

// File names come from the scanned project. One with line breaks must not start
// a line of its own, where CI would read it as a runner command.
func TestPrintCheckKeepsProjectTextOnItsLine(t *testing.T) {
	const bad = "a\n::error::forged\r\n::stop-commands::x\x1b[2K##[error]y"
	var out bytes.Buffer
	printCheck(&out, &checkSummary{
		Failures: []Issue{{Reason: "new finding", File: bad, Line: 1, Rule: bad, Verdict: bad, Test: bad, Evidence: bad}},
	})
	if got := strings.Count(out.String(), "\n"); got != 3 {
		t.Errorf("got %d lines, want 3:\n%q", got, out.String())
	}
	for _, s := range []string{"\r", "\x1b", "##["} {
		if strings.Contains(out.String(), s) {
			t.Errorf("output still holds %q:\n%q", s, out.String())
		}
	}
}
