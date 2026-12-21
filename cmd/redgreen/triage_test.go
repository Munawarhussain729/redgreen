package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

type fakeCli struct {
	availableErr error
	responses    []adapter.Response
	errs         []error
	requests     []adapter.Request
}

func (f *fakeCli) Name() string                    { return "fake" }
func (f *fakeCli) Available(context.Context) error { return f.availableErr }
func (f *fakeCli) Run(_ context.Context, req adapter.Request) (adapter.Response, error) {
	f.requests = append(f.requests, req)
	idx := len(f.requests) - 1
	var resp adapter.Response
	var err error
	if idx < len(f.responses) {
		resp = f.responses[idx]
	}
	if idx < len(f.errs) {
		err = f.errs[idx]
	}
	return resp, err
}

func writeFindingsSARIF(t *testing.T, dir string, findings []finding.Finding) {
	t.Helper()
	data, err := sarif.Write(findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "findings.sarif"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTriaged(t *testing.T, dir string) triagedDoc {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".redgreen", "triaged.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc triagedDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func sampleScanFindings() []finding.Finding {
	return []finding.Finding{
		{
			Tool:     "gitleaks",
			RuleID:   "aws-access-token",
			Title:    "AWS Access Key",
			Message:  "key found",
			Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "config.yml", StartLine: 3},
			Status:   finding.StatusRaw,
		},
		{
			Tool:     "trivy",
			RuleID:   "CVE-2024-0001",
			Title:    "Vulnerable dep",
			Message:  "bad dep",
			Severity: finding.SeverityMedium,
			Location: finding.Location{Path: "go.mod", StartLine: 5},
			Status:   finding.StatusRaw,
		},
	}
}

func mustID(f finding.Finding) string {
	f.ID = ""
	return stage1.Fingerprint(f)
}

func TestRunTriageHappyPath(t *testing.T) {
	dir := t.TempDir()
	writeFindingsSARIF(t, dir, sampleScanFindings())

	fc := &fakeCli{
		responses: []adapter.Response{
			{Text: `{"findings":[` +
				`{"id":"` + mustID(sampleScanFindings()[0]) + `","exploitable":true,"reachable":true,"severity":"high","rationale":"real"},` +
				`{"id":"` + mustID(sampleScanFindings()[1]) + `","exploitable":false,"reachable":false,"severity":"low","rationale":"not used"}` +
				`]}`},
		},
	}
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return fc }
	t.Cleanup(func() { newClaudeAdapter = old })

	code := runTriage(context.Background(), []string{"--batch-size", "10", "--max-calls", "5", dir})
	if code != 0 {
		t.Fatalf("exit code: %d", code)
	}
	if len(fc.requests) != 1 {
		t.Fatalf("calls: %d", len(fc.requests))
	}

	doc := readTriaged(t, dir)
	if len(doc.Findings) != 2 {
		t.Fatalf("findings: %d", len(doc.Findings))
	}
	if doc.Findings[0].Status != finding.StatusConfirmed {
		t.Fatalf("first status: %s", doc.Findings[0].Status)
	}
	if doc.Findings[1].Status != finding.StatusDismissed {
		t.Fatalf("second status: %s", doc.Findings[1].Status)
	}
}

func TestRunTriageMissingInput(t *testing.T) {
	dir := t.TempDir()
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return &fakeCli{} }
	t.Cleanup(func() { newClaudeAdapter = old })

	code := runTriage(context.Background(), []string{dir})
	if code != 1 {
		t.Fatalf("exit code: %d", code)
	}
}

func TestRunTriageQuotaStopsWithPartialOutput(t *testing.T) {
	dir := t.TempDir()
	writeFindingsSARIF(t, dir, sampleScanFindings())

	fc := &fakeCli{
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"` + mustID(sampleScanFindings()[0]) + `","exploitable":true,"reachable":true,"severity":"high","rationale":"real"}]}`},
			{},
		},
		errs: []error{nil, adapter.ErrQuota},
	}
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return fc }
	t.Cleanup(func() { newClaudeAdapter = old })

	code := runTriage(context.Background(), []string{"--batch-size", "1", "--max-calls", "5", dir})
	if code != 0 {
		t.Fatalf("exit code: %d", code)
	}

	doc := readTriaged(t, dir)
	if len(doc.Findings) != 2 {
		t.Fatalf("findings: %d", len(doc.Findings))
	}
	if doc.Findings[0].Triage == nil {
		t.Fatal("first finding should be triaged")
	}
	if doc.Findings[1].Triage != nil {
		t.Fatal("second finding should remain untriaged")
	}
	if doc.Findings[1].Status != finding.StatusRaw {
		t.Fatalf("second status: %s", doc.Findings[1].Status)
	}
}

func TestRunTriageUnavailableAdapterSavesPartial(t *testing.T) {
	dir := t.TempDir()
	writeFindingsSARIF(t, dir, sampleScanFindings())

	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter {
		return &fakeCli{availableErr: errors.New("claude: binary not found")}
	}
	t.Cleanup(func() { newClaudeAdapter = old })

	code := runTriage(context.Background(), []string{dir})
	if code != 0 {
		t.Fatalf("exit code: %d", code)
	}

	doc := readTriaged(t, dir)
	if len(doc.Findings) != 2 {
		t.Fatalf("findings: %d", len(doc.Findings))
	}
	for _, f := range doc.Findings {
		if f.Triage != nil {
			t.Fatalf("unexpected triage: %+v", f.Triage)
		}
		if f.Status != finding.StatusRaw {
			t.Fatalf("status: %s", f.Status)
		}
	}
}

func TestRunTriageBatchErrorContinuesAndSaves(t *testing.T) {
	dir := t.TempDir()
	writeFindingsSARIF(t, dir, sampleScanFindings())

	fc := &fakeCli{
		errs: []error{
			errors.New("claude: stopped after 4 turns without an answer"),
			nil,
		},
		responses: []adapter.Response{
			{},
			{Text: `{"findings":[{"id":"` + mustID(sampleScanFindings()[1]) + `","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`},
		},
	}
	old := newClaudeAdapter
	newClaudeAdapter = func() adapter.CliAdapter { return fc }
	t.Cleanup(func() { newClaudeAdapter = old })

	code := runTriage(context.Background(), []string{"--batch-size", "1", "--max-calls", "5", dir})
	if code != 0 {
		t.Fatalf("exit code: %d", code)
	}

	doc := readTriaged(t, dir)
	if doc.Findings[0].Triage != nil {
		t.Fatalf("first finding should be untriaged: %+v", doc.Findings[0].Triage)
	}
	if doc.Findings[1].Triage == nil {
		t.Fatal("second finding should be triaged")
	}
}
