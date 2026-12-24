package main

import (
	"context"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func useAdapters(t *testing.T, local, claude adapter.CliAdapter) {
	t.Helper()
	oldLocal, oldClaude := newLocalAdapter, newClaudeAdapter
	newLocalAdapter = func(string, string, bool) (adapter.CliAdapter, error) { return local, nil }
	newClaudeAdapter = func() adapter.CliAdapter { return claude }
	t.Cleanup(func() { newLocalAdapter, newClaudeAdapter = oldLocal, oldClaude })
}

func TestLocalTierRefusesRemoteHostWithoutOptIn(t *testing.T) {
	dir := t.TempDir()
	writeFindingsSARIF(t, dir, sampleScanFindings())
	claude := &fakeCli{}
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return claude }
	t.Cleanup(func() { newClaudeAdapter = old })

	_, err := triageDir(context.Background(), dir, 0, 0, &localTier{
		Model: "qwen3:8b",
		Host:  "http://10.0.0.5:11434",
	})
	if err == nil || !strings.Contains(err.Error(), "allow-remote-ollama") {
		t.Fatalf("expected opt-in refusal, got %v", err)
	}
	if len(claude.requests) != 0 {
		t.Fatal("a refused local tier must not fall back to sending findings elsewhere")
	}
}

func TestLocalTierUnavailableIsAnErrorNotAFallback(t *testing.T) {
	dir := t.TempDir()
	writeFindingsSARIF(t, dir, sampleScanFindings())
	local := &fakeCli{availableErr: errString("ollama: model qwen3:8b is not installed")}
	claude := &fakeCli{}
	useAdapters(t, local, claude)

	_, err := triageDir(context.Background(), dir, 0, 0, &localTier{Model: "qwen3:8b", Host: "http://127.0.0.1:11434"})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("expected local availability error, got %v", err)
	}
	if len(claude.requests) != 0 || len(local.requests) != 0 {
		t.Fatal("no model call should run when the local tier is unavailable")
	}
}

func TestLocalTierEscalatesOnlyWhatItIsUncertainAbout(t *testing.T) {
	dir := t.TempDir()
	findings := sampleScanFindings() // [0] high severity, [1] medium
	writeFindingsSARIF(t, dir, findings)

	// Local: finding 0 is high severity, so it escalates; finding 1 is medium
	// and not exploitable, so it stays with the local verdict.
	local := &fakeCli{responses: []adapter.Response{{Text: `{"findings":[` +
		`{"id":"` + mustID(findings[0]) + `","exploitable":true,"reachable":true,"severity":"high","rationale":"looks real"},` +
		`{"id":"` + mustID(findings[1]) + `","exploitable":false,"reachable":false,"severity":"medium","rationale":"not used"}` +
		`]}`}}}
	// Claude is the only tier allowed to dismiss; it dismisses finding 0 here.
	claude := &fakeCli{responses: []adapter.Response{{Text: `{"findings":[` +
		`{"id":"` + mustID(findings[0]) + `","exploitable":false,"reachable":false,"severity":"low","rationale":"test fixture"}` +
		`]}`}}}
	useAdapters(t, local, claude)

	s, err := triageDir(context.Background(), dir, 0, 0, &localTier{Model: "qwen3:8b", Host: "http://127.0.0.1:11434"})
	if err != nil {
		t.Fatalf("triageDir: %v", err)
	}
	if len(claude.requests) != 1 {
		t.Fatalf("claude calls: got %d want 1", len(claude.requests))
	}
	if s.Escalated != 1 {
		t.Fatalf("escalated: got %d want 1", s.Escalated)
	}

	doc := readTriaged(t, dir)
	if doc.Findings[0].Status != finding.StatusDismissed {
		t.Fatalf("remote tier should dismiss finding 0, got %s", doc.Findings[0].Status)
	}
	if doc.Findings[1].Status != finding.StatusTriaged {
		t.Fatalf("local tier must not dismiss finding 1, got %s", doc.Findings[1].Status)
	}
}

func TestLocalTierWithoutClaudeNeverDismisses(t *testing.T) {
	dir := t.TempDir()
	findings := sampleScanFindings()
	writeFindingsSARIF(t, dir, findings)

	local := &fakeCli{responses: []adapter.Response{{Text: `{"findings":[` +
		`{"id":"` + mustID(findings[0]) + `","exploitable":false,"reachable":false,"severity":"high","rationale":"no"},` +
		`{"id":"` + mustID(findings[1]) + `","exploitable":false,"reachable":false,"severity":"low","rationale":"no"}` +
		`]}`}}}
	claude := &fakeCli{availableErr: errString("claude: binary not found")}
	useAdapters(t, local, claude)

	if _, err := triageDir(context.Background(), dir, 0, 0, &localTier{Model: "qwen3:8b", Host: "http://127.0.0.1:11434"}); err != nil {
		t.Fatalf("triageDir: %v", err)
	}
	doc := readTriaged(t, dir)
	for _, f := range doc.Findings {
		if f.Status == finding.StatusDismissed || f.Status == finding.StatusConfirmed {
			t.Fatalf("local-only run changed status to %s", f.Status)
		}
	}
}

type errString string

func (e errString) Error() string { return string(e) }
