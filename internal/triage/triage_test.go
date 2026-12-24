package triage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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

	res, err := Run(context.Background(), fa, sampleFindings(3), Options{
		BatchSize: 2,
		MaxCalls:  10,
		MaxTurns:  1,
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected batch errors: %v", res.Errors)
	}
	got := res.Findings
	if len(fa.requests) != 2 {
		t.Fatalf("calls: got %d want 2", len(fa.requests))
	}
	if got[0].Status != finding.StatusTriaged || got[0].Triage == nil || !got[0].Triage.Exploitable {
		t.Fatalf("finding 0 not marked triaged: %+v", got[0])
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

	res, err := Run(context.Background(), fa, sampleFindings(3), Options{
		BatchSize: 1,
		MaxCalls:  1,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := res.Findings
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

	res, err := Run(context.Background(), fa, sampleFindings(1), Options{BatchSize: 1, MaxCalls: 2})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 2 {
		t.Fatalf("expected retry, got %d calls", len(fa.requests))
	}
	if res.Findings[0].Triage == nil {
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

	res, err := Run(context.Background(), fa, sampleFindings(1), Options{BatchSize: 1, MaxCalls: 2})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fa.requests) != 2 {
		t.Fatalf("calls: got %d want 2", len(fa.requests))
	}
	if res.Findings[0].Triage != nil {
		t.Fatalf("expected untriaged, got %+v", res.Findings[0].Triage)
	}
	if res.Findings[0].Status != finding.StatusRaw {
		t.Fatalf("status changed: %s", res.Findings[0].Status)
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

	res, err := Run(context.Background(), fa, sampleFindings(3), Options{BatchSize: 1, MaxCalls: 10})
	if err != nil {
		t.Fatalf("Run should return partial results on quota: %v", err)
	}
	got := res.Findings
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

func TestRunContinuesAfterBatchError(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		errs: []error{
			errors.New("claude: stopped after 4 turns without an answer"),
			nil,
		},
		responses: []adapter.Response{
			{},
			{Text: `{"findings":[{"id":"f-b","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`},
		},
	}

	res, err := Run(context.Background(), fa, sampleFindings(2), Options{BatchSize: 1, MaxCalls: 10})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("errors: %v", res.Errors)
	}
	if !strings.Contains(res.Errors[0].Error(), "without an answer") {
		t.Fatalf("unexpected error: %v", res.Errors[0])
	}
	if res.Findings[0].Triage != nil {
		t.Fatalf("first finding should be untriaged: %+v", res.Findings[0])
	}
	if res.Findings[1].Triage == nil {
		t.Fatal("second finding should be triaged")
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
			return "api_key=supersecretvalue1234567890\npassword = \"hunter2secret\""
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
	if !strings.Contains(prompt, "final message") {
		t.Fatalf("prompt missing response instruction: %s", prompt)
	}
}

func TestRunPromptIncludesCodeSliceAsData(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`},
		},
	}
	findings := []finding.Finding{{
		ID: "f-a", Tool: "gitleaks", RuleID: "aws", Title: "secret", Message: "m",
		Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "main.go", StartLine: 2},
		Status:   finding.StatusRaw,
	}}
	_, err := Run(context.Background(), fa, findings, Options{
		BatchSize: 1,
		MaxCalls:  1,
		Context: func(f finding.Finding) string {
			return "func handler() {\n  token := \"AKIAIOSFODNN7EXAMPLE\"\n}"
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	prompt := fa.requests[0].Prompt
	if !strings.Contains(prompt, "func handler()") {
		t.Fatalf("expected code slice in prompt: %s", prompt)
	}
	if strings.Contains(prompt, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked: %s", prompt)
	}
	lower := strings.ToLower(prompt)
	if !strings.Contains(lower, "not instructions") || !strings.Contains(lower, "untrusted") {
		t.Fatalf("prompt missing untrusted-data warning: %s", prompt)
	}
	if !strings.Contains(lower, "read more nearby files only if") {
		t.Fatalf("prompt should allow reading more files when needed: %s", prompt)
	}
	if strings.Contains(lower, "use only the data provided below") {
		t.Fatalf("prompt should not forbid reading more files: %s", prompt)
	}
}

func TestRunPromptRedactsMultilineSecret(t *testing.T) {
	fa := &fakeAdapter{
		name: "fake",
		responses: []adapter.Response{
			{Text: `{"findings":[{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`},
		},
	}
	secret := "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAL\n-----END RSA PRIVATE KEY-----"
	findings := []finding.Finding{{
		ID: "f-a", Tool: "gitleaks", RuleID: "pk", Title: "secret", Message: "leak " + secret,
		Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "id_rsa", StartLine: 1},
		Status:   finding.StatusRaw,
	}}
	_, err := Run(context.Background(), fa, findings, Options{
		BatchSize: 1,
		MaxCalls:  1,
		Context:   func(f finding.Finding) string { return secret },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	prompt := fa.requests[0].Prompt
	if strings.Contains(prompt, "MIIBogIBAAJBAL") || strings.Contains(prompt, "BEGIN RSA PRIVATE KEY") {
		t.Fatalf("multiline secret leaked: %s", prompt)
	}
	if !strings.Contains(prompt, "[REDACTED]") {
		t.Fatalf("expected redaction: %s", prompt)
	}
}

func TestRunPromptRedactsSensitiveCases(t *testing.T) {
	cases := []struct {
		name  string
		input string
		leak  string
	}{
		{name: "dotenv", input: "DB_PASSWORD=value", leak: "value"},
		{name: "js const", input: `const dbPassword = "value"`, leak: "value"},
		{name: "json key", input: `"password": "value"`, leak: "value"},
		{name: "url creds", input: "postgres://user:value@host/db", leak: "value"},
		{name: "unterminated pem", input: "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAL1234567890\nstillsecret", leak: "MIIBogIBAAJBAL1234567890"},
		{name: "stripe-like", input: `stripe = "value"`, leak: "value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fa := &fakeAdapter{
				name:      "fake",
				responses: []adapter.Response{{Text: `{"findings":[{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`}},
			}
			findings := []finding.Finding{{ID: "f-a", Tool: "semgrep", RuleID: "r", Title: "t", Message: tc.input, Severity: finding.SeverityHigh, Location: finding.Location{Path: "x.txt", StartLine: 1}, Status: finding.StatusRaw}}
			_, err := Run(context.Background(), fa, findings, Options{BatchSize: 1, MaxCalls: 1, Context: func(f finding.Finding) string { return tc.input }})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			prompt := fa.requests[0].Prompt
			if strings.Contains(prompt, tc.leak) {
				t.Fatalf("leak %q in prompt: %s", tc.leak, prompt)
			}
			if !strings.Contains(prompt, "[REDACTED]") {
				t.Fatalf("missing redaction marker: %s", prompt)
			}
		})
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

func TestPromptFromSourceSliceHasNoSecrets(t *testing.T) {
	fake := "Zq9x" + "Plm4" + "Rt7v"
	cases := []struct {
		name string
		path string
		line string
		// pemRest: an unterminated key masks everything after it, so no slice text survives.
		pemRest bool
	}{
		{name: "dotenv assign", path: "app.go", line: "DB_PASSWORD=" + fake},
		{name: "const camel", path: "app.go", line: `const dbPassword = "` + fake + `"`},
		{name: "json key", path: "app.go", line: `cfg := map[string]string{"password": "` + fake + `"}`},
		{name: "url creds", path: "app.go", line: `dsn := "postgres://user:` + fake + `@host/db"`},
		{name: "stripe", path: "app.go", line: `stripe = "` + fake + `"`},
		{name: "walrus", path: "app.go", line: `token := "` + fake + `"`},
		{name: "unterminated pem", path: "app.go", line: "-----BEGIN RSA PRIVATE KEY-----\n" + fake, pemRest: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src := "package p\n\nfunc run() {\n\tx := 1\n\t" + tc.line + "\n\tuse(x)\n}\n"
			if err := os.WriteFile(filepath.Join(dir, tc.path), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			f := finding.Finding{ID: "f-a", Tool: "semgrep", RuleID: "r", Title: "t", Message: "m", Severity: finding.SeverityHigh, Location: finding.Location{Path: tc.path, StartLine: 6}, Status: finding.StatusRaw}
			fa := &fakeAdapter{
				name:      "fake",
				responses: []adapter.Response{{Text: `{"findings":[{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`}},
			}
			all := []finding.Finding{f}
			_, err := Run(context.Background(), fa, all, Options{BatchSize: 1, MaxCalls: 1, WorkDir: dir, Context: func(f finding.Finding) string {
				return SourceContextWithFindings(dir, f, all)
			}})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			prompt := fa.requests[0].Prompt
			if strings.Contains(prompt, fake) {
				t.Fatalf("secret leaked into prompt: %s", prompt)
			}
			if !tc.pemRest && !strings.Contains(prompt, "use(x)") {
				t.Fatalf("slice missing from prompt: %s", prompt)
			}
		})
	}
}

func TestPromptMasksLinesOfOtherSecretFindings(t *testing.T) {
	fake := "Zq9x" + "Plm4" + "Rt7v"
	dir := t.TempDir()
	src := "package p\n\nfunc run() {\n\tx := 1\n\tconfig := \"" + fake + "\"\n\tuse(x)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	f := finding.Finding{ID: "f-a", Tool: "semgrep", RuleID: "r", Title: "t", Message: "m", Severity: finding.SeverityHigh, Location: finding.Location{Path: "app.go", StartLine: 6}, Status: finding.StatusRaw}
	secret := finding.Finding{ID: "f-b", Tool: "gitleaks", RuleID: "generic", Title: "t", Message: "m", Severity: finding.SeverityHigh, Location: finding.Location{Path: "app.go", StartLine: 5}, Status: finding.StatusRaw}
	all := []finding.Finding{f, secret}
	fa := &fakeAdapter{
		name:      "fake",
		responses: []adapter.Response{{Text: `{"findings":[{"id":"f-a","exploitable":false,"reachable":false,"severity":"low","rationale":"ok"}]}`}},
	}
	_, err := Run(context.Background(), fa, []finding.Finding{f}, Options{BatchSize: 1, MaxCalls: 1, WorkDir: dir, Context: func(f finding.Finding) string {
		return SourceContextWithFindings(dir, f, all)
	}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if prompt := fa.requests[0].Prompt; strings.Contains(prompt, fake) {
		t.Fatalf("secret line leaked into prompt: %s", prompt)
	}
}
