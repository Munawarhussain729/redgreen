package triage

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func tieredOpts() Options {
	return Options{BatchSize: 10, MaxCalls: 10, MaxTurns: 1, Timeout: time.Second}
}

func findingWith(id string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		ID: id, Tool: "gitleaks", RuleID: "rule-" + id, Title: "t", Message: "m",
		Severity: sev, Location: finding.Location{Path: "main.go", StartLine: 1},
		Status: finding.StatusRaw,
	}
}

func TestLocalTierNeverDismissesOrConfirms(t *testing.T) {
	local := &fakeAdapter{name: "ollama", responses: []adapter.Response{{Text: `{"findings":[
		{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"looks fine"},
		{"id":"f-b","exploitable":true,"reachable":true,"severity":"low","rationale":"looks real"}]}`}}}

	res, err := RunTiered(context.Background(), local, nil,
		[]finding.Finding{findingWith("f-a", finding.SeverityLow), findingWith("f-b", finding.SeverityLow)},
		tieredOpts())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Status == finding.StatusDismissed || f.Status == finding.StatusConfirmed {
			t.Fatalf("local verdict moved %s to %s; only the remote tier may dismiss or confirm", f.ID, f.Status)
		}
		if f.Status != finding.StatusTriaged {
			t.Fatalf("%s: status %s, want triaged", f.ID, f.Status)
		}
		if f.Triage == nil {
			t.Fatalf("%s: local verdict not recorded", f.ID)
		}
	}
}

func TestLocalTierCanRaiseButNotLowerSeverity(t *testing.T) {
	local := &fakeAdapter{name: "ollama", responses: []adapter.Response{{Text: `{"findings":[
		{"id":"f-a","exploitable":true,"reachable":true,"severity":"low","rationale":"x"},
		{"id":"f-b","exploitable":true,"reachable":true,"severity":"critical","rationale":"x"}]}`}}}

	res, err := RunTiered(context.Background(), local, nil,
		[]finding.Finding{findingWith("f-a", finding.SeverityHigh), findingWith("f-b", finding.SeverityLow)},
		tieredOpts())
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Findings[0].Severity; got != finding.SeverityHigh {
		t.Fatalf("local model lowered severity to %s", got)
	}
	if got := res.Findings[0].Triage.Severity; got != finding.SeverityLow {
		t.Fatalf("triage record should keep the local judgement, got %s", got)
	}
	if got := res.Findings[1].Severity; got != finding.SeverityCritical {
		t.Fatalf("local model should raise severity, got %s", got)
	}
}

func TestLocalTierKeepsFinalStatesSet(t *testing.T) {
	local := &fakeAdapter{name: "ollama", responses: []adapter.Response{{Text: `{"findings":[
		{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"x"}]}`}}}
	in := findingWith("f-a", finding.SeverityLow)
	in.Status = finding.StatusConfirmed

	res, err := RunTiered(context.Background(), local, nil, []finding.Finding{in}, tieredOpts())
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Status != finding.StatusConfirmed {
		t.Fatalf("local verdict changed an already confirmed finding to %s", res.Findings[0].Status)
	}
}

func TestEscalatesOnlyUncertainOrHighSeverity(t *testing.T) {
	local := &fakeAdapter{name: "ollama", responses: []adapter.Response{{Text: `{"findings":[
		{"id":"f-b","exploitable":true,"reachable":true,"severity":"high","rationale":"serious"},
		{"id":"f-c","exploitable":false,"reachable":false,"severity":"low","rationale":"not reachable"},
		{"id":"f-d","exploitable":true,"reachable":true,"severity":"medium","rationale":"reachable from login"}]}`}}}
	remote := &fakeAdapter{name: "claude", responses: []adapter.Response{{Text: `{"findings":[
		{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"test fixture"},
		{"id":"f-b","exploitable":true,"reachable":true,"severity":"critical","rationale":"confirmed"}]}`}}}

	// f-a: no local verdict (uncertain). f-b: high severity. f-c and f-d stay local.
	in := []finding.Finding{
		findingWith("f-a", finding.SeverityMedium),
		findingWith("f-b", finding.SeverityMedium),
		findingWith("f-c", finding.SeverityLow),
		findingWith("f-d", finding.SeverityLow),
	}
	res, err := RunTiered(context.Background(), local, remote, in, tieredOpts())
	if err != nil {
		t.Fatal(err)
	}
	if len(remote.requests) != 1 {
		t.Fatalf("remote calls: got %d want 1", len(remote.requests))
	}
	prompt := remote.requests[0].Prompt
	if !strings.Contains(prompt, `"id":"f-a"`) || !strings.Contains(prompt, `"id":"f-b"`) {
		t.Fatalf("escalated batch missing uncertain or high-severity finding: %s", prompt)
	}
	if strings.Contains(prompt, `"id":"f-c"`) || strings.Contains(prompt, `"id":"f-d"`) {
		t.Fatalf("finding was escalated but should stay local: %s", prompt)
	}
	if res.Escalated != 2 {
		t.Fatalf("escalated: got %d want 2", res.Escalated)
	}
	if res.Findings[0].Status != finding.StatusDismissed {
		t.Fatalf("remote tier should be able to dismiss f-a, got %s", res.Findings[0].Status)
	}
	if res.Findings[1].Status != finding.StatusConfirmed || res.Findings[1].Severity != finding.SeverityCritical {
		t.Fatalf("remote verdict not applied to f-b: %+v", res.Findings[1])
	}
	if res.Findings[2].Status != finding.StatusTriaged || res.Findings[3].Status != finding.StatusTriaged {
		t.Fatalf("local-only findings must stay triaged, not dismissed: %+v %+v", res.Findings[2], res.Findings[3])
	}
}

func TestNoRemoteLeavesEscalationsLocal(t *testing.T) {
	local := &fakeAdapter{name: "ollama", responses: []adapter.Response{{Text: `{"findings":[]}`}}}
	res, err := RunTiered(context.Background(), local, nil,
		[]finding.Finding{findingWith("f-a", finding.SeverityHigh)}, tieredOpts())
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Status == finding.StatusDismissed || res.Findings[0].Status == finding.StatusConfirmed {
		t.Fatalf("without a remote tier the finding must stay open, got %s", res.Findings[0].Status)
	}
	if res.Escalated != 0 {
		t.Fatalf("escalated: got %d want 0 without remote", res.Escalated)
	}
}

func TestFailedLocalBatchEscalates(t *testing.T) {
	// A failed local batch leaves its findings uncertain, so they are escalated.
	local := &fakeAdapter{name: "ollama",
		responses: []adapter.Response{{}, {}},
		errs:      []error{errString("ollama: request failed"), errString("ollama: request failed")}}
	remote := &fakeAdapter{name: "claude", responses: []adapter.Response{{Text: `{"findings":[]}`}}}
	res, err := RunTiered(context.Background(), local, remote,
		[]finding.Finding{findingWith("f-a", finding.SeverityLow)}, tieredOpts())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("local batch error not recorded: %v", res.Errors)
	}
	if res.Escalated != 1 || len(remote.requests) != 1 {
		t.Fatalf("uncertain finding should escalate, escalated=%d remote calls=%d", res.Escalated, len(remote.requests))
	}
}

type errString string

func (e errString) Error() string { return string(e) }
