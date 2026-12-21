package triage

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
)

type fakeAdapter struct {
	name      string
	responses []adapter.Response
	errs      []error
	requests  []adapter.Request
}

func (f *fakeAdapter) Name() string                    { return f.name }
func (f *fakeAdapter) Available(context.Context) error { return nil }
func (f *fakeAdapter) Run(_ context.Context, req adapter.Request) (adapter.Response, error) {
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

func sampleFindings(n int) []finding.Finding {
	out := make([]finding.Finding, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, finding.Finding{
			ID:       "f-" + string(rune('a'+i)),
			Tool:     "gitleaks",
			RuleID:   "rule-" + string(rune('a'+i)),
			Title:    "title",
			Message:  "message",
			Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "main.go", StartLine: i + 1},
			Status:   finding.StatusRaw,
		})
	}
	return out
}

func TestRunBatchesAndFillsVerdicts(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"f-a","exploitable":true,"reachable":true,"severity":"high","rationale":"real issue"},{"id":"f-b","exploitable":false,"reachable":false,"severity":"low","rationale":"not reachable"}]}`},
			{Text: `{"findings":[{"id":"f-c","exploitable":false,"reachable":true,"severity":"medium","rationale":"needs auth"}]}`},
		},
	}

	got, err := Run(context.Background(), fa, sampleFindings(3), Options{
		BatchSize: 2,
		MaxCalls:  10,
		MaxTurns:  1,
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 2 {
		t.Fatalf("calls: got %d want 2", len(fa.requests))
	}
	if got[0].Status != finding.StatusConfirmed || got[0].Triage == nil || !got[0].Triage.Exploitable {
		t.Fatalf("finding 0 not confirmed: %+v", got[0])
	}
	if got[1].Status != finding.StatusDismissed || got[1].Triage == nil || got[1].Triage.Exploitable {
		t.Fatalf("finding 1 not dismissed: %+v", got[1])
	}
	if got[2].Status != finding.StatusDismissed {
		t.Fatalf("finding 2 status: %s", got[2].Status)
	}
}

func TestRunStopsOnMaxCalls(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"f-a","exploitable":true,"reachable":true,"severity":"high","rationale":"ok"}]}`},
		},
	}

	got, err := Run(context.Background(), fa, sampleFindings(3), Options{
		BatchSize: 1,
		MaxCalls:  1,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 1 {
		t.Fatalf("calls: got %d want 1", len(fa.requests))
	}
	if got[0].Triage == nil {
		t.Fatal("first finding should be triaged")
	}
	if got[1].Triage != nil || got[2].Triage != nil {
		t.Fatalf("remaining findings should be untriaged: %+v %+v", got[1].Triage, got[2].Triage)
	}
}

func TestRunRetriesMalformedJSONOnce(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: "not json at all"},
			{Text: `{"findings":[{"id":"f-a","exploitable":true,"reachable":true,"severity":"high","rationale":"ok"}]}`},
		},
	}

	got, err := Run(context.Background(), fa, sampleFindings(1), Options{BatchSize: 1, MaxCalls: 2})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 2 {
		t.Fatalf("expected retry, got %d calls", len(fa.requests))
	}
	if got[0].Triage == nil {
		t.Fatal("expected triage after retry")
	}
}

func TestRunMalformedJSONAfterRetryLeavesUntriaged(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: "nope"},
			{Text: "still nope"},
		},
	}

	got, err := Run(context.Background(), fa, sampleFindings(1), Options{BatchSize: 1, MaxCalls: 2})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 2 {
		t.Fatalf("calls: got %d want 2", len(fa.requests))
	}
	if got[0].Triage != nil {
		t.Fatalf("expected untriaged, got %+v", got[0].Triage)
	}
	if got[0].Status != finding.StatusRaw {
		t.Fatalf("status changed: %s", got[0].Status)
	}
}

func TestRunStopsCleanlyOnQuota(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"f-a","exploitable":true,"reachable":true,"severity":"high","rationale":"ok"}]}`},
			{},
		},
		errs: []error{
			nil,
			adapter.ErrQuota,
		},
	}

	got, err := Run(context.Background(), fa, sampleFindings(3), Options{BatchSize: 1, MaxCalls: 10})
	if err != nil {
		t.Fatalf("Run should return partial results on quota: %v", err)
	}
	if len(fa.requests) != 2 {
		t.Fatalf("calls: got %d want 2", len(fa.requests))
	}
	if got[0].Triage == nil {
		t.Fatal("first finding should be triaged")
	}
	if got[1].Triage != nil {
		t.Fatal("second finding should be untriaged after quota stop")
	}
}

func TestRunRedactsPrompt(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`},
		},
	}
	findings := []finding.Finding{{
		ID:       "f-a",
		Tool:     "gitleaks",
		RuleID:   "aws",
		Title:    "secret",
		Message:  "found token=AKIAIOSFODNN7EXAMPLE and password=hunter2",
		Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "config.yml", StartLine: 3},
		Status:   finding.StatusRaw,
	}}

	_, err := Run(context.Background(), fa, findings, Options{
		BatchSize: 1,
		MaxCalls:  1,
		Context: func(f finding.Finding) string {
			return "api_key=supersecretvalue1234567890"
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 1 {
		t.Fatalf("calls: %d", len(fa.requests))
	}
	prompt := fa.requests[0].Prompt
	if strings.Contains(prompt, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("prompt leaked aws key: %s", prompt)
	}
	if strings.Contains(prompt, "supersecretvalue1234567890") {
		t.Fatalf("prompt leaked context secret: %s", prompt)
	}
	if strings.Contains(prompt, "hunter2") {
		t.Fatalf("prompt leaked password value: %s", prompt)
	}
	if !strings.Contains(prompt, "[REDACTED]") {
		t.Fatalf("expected redaction marker in prompt: %s", prompt)
	}
}

func TestParseVerdictsUnwrapsCLIEnvelope(t *testing.T) {
	text := `{"type":"result","result":"{\"findings\":[{\"id\":\"a1\",\"exploitable\":true,\"reachable\":true,\"severity\":\"high\",\"rationale\":\"reachable from the handler\"}]}"}`
	got, err := parseVerdicts(text)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := got["a1"]
	if !ok || !v.Exploitable || v.Severity != "high" {
		t.Fatalf("unexpected verdicts: %+v", got)
	}
}
