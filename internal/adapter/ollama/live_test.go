package ollama

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/triage"
)

// TestLiveOllama talks to a real local Ollama server. It is skipped unless
// REDGREEN_LIVE_OLLAMA=1, and REDGREEN_LIVE_OLLAMA_MODEL picks the model
// (default qwen3:8b). The remote tier is nil, so it cannot reach Claude.
func TestLiveOllama(t *testing.T) {
	if os.Getenv("REDGREEN_LIVE_OLLAMA") != "1" {
		t.Skip("set REDGREEN_LIVE_OLLAMA=1 to run against a local Ollama server")
	}
	model := os.Getenv("REDGREEN_LIVE_OLLAMA_MODEL")
	if model == "" {
		model = "qwen3:8b"
	}
	a, err := New(Config{Model: model})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := a.Available(ctx); err != nil {
		t.Fatalf("Available: %v", err)
	}

	// A fake key built from parts, so no real secret is in the repo.
	fakeKey := "AKIA" + strings.Repeat("Q", 16)
	findings := []finding.Finding{
		{ID: "live-1", Tool: "gitleaks", RuleID: "aws-access-token", Title: "AWS Access Key",
			Message: "AWS access key detected", Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "config.py", StartLine: 2}, Status: finding.StatusRaw},
		{ID: "live-2", Tool: "trivy", RuleID: "CVE-0000-0000", Title: "Vulnerable dependency",
			Message: "example package at an old version", Severity: finding.SeverityLow,
			Location: finding.Location{Path: "requirements.txt", StartLine: 1}, Status: finding.StatusRaw},
	}
	snippet := map[string]string{
		"live-1": "1: import os\n2: AWS_KEY = \"" + fakeKey + "\"\n3: print(AWS_KEY)",
		"live-2": "1: requests==0.0.1",
	}
	res, err := triage.RunTiered(ctx, a, nil, findings, triage.Options{
		BatchSize: 5, MaxCalls: 2, MaxTurns: 1, Timeout: 4 * time.Minute,
		Context: func(f finding.Finding) string { return snippet[f.ID] },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Errors {
		t.Errorf("batch error: %v", e)
	}
	for _, f := range res.Findings {
		t.Logf("%s: status=%s severity=%s triage=%+v", f.ID, f.Status, f.Severity, f.Triage)
		if f.Status == finding.StatusDismissed || f.Status == finding.StatusConfirmed {
			t.Errorf("%s: local model set status %s", f.ID, f.Status)
		}
	}
}
