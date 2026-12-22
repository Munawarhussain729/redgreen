package claude

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
)

type fakeRunner struct {
	stdout []byte
	stderr []byte
	err    error

	name string
	args []string
	dir  string
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, dir string) ([]byte, []byte, error) {
	f.name = name
	f.args = args
	f.dir = dir
	return f.stdout, f.stderr, f.err
}

func TestRunBuildsReadOnlyCommand(t *testing.T) {
	fr := &fakeRunner{stdout: []byte(`{"ok":true}`)}
	a := &Adapter{bin: "claude", run: fr}

	resp, err := a.Run(context.Background(), adapter.Request{
		Prompt:   "check this",
		WorkDir:  "/tmp/project",
		MaxTurns: 3,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Text != `{"ok":true}` {
		t.Fatalf("unexpected response: %q", resp.Text)
	}
	if fr.name != "claude" {
		t.Fatalf("name: %q", fr.name)
	}
	if fr.dir != "/tmp/project" {
		t.Fatalf("dir: %q", fr.dir)
	}

	joined := strings.Join(fr.args, " ")
	for _, want := range []string{"-p", "--output-format json", "--tools Read,Grep,Glob", "--setting-sources user", "--strict-mcp-config", "--permission-mode default", "--max-turns 3", "-- check this"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args missing %q: %v", want, fr.args)
		}
	}
	for _, blocked := range []string{"--allowedTools", "--disallowedTools", "Bash", "Edit", "Write", "NotebookEdit", "MultiEdit"} {
		if strings.Contains(joined, blocked) {
			t.Fatalf("unexpected %q in args: %v", blocked, fr.args)
		}
	}
}

func TestRunQuotaFromOutput(t *testing.T) {
	fr := &fakeRunner{
		stdout: []byte(""),
		stderr: []byte("Error: rate limit exceeded, try again later"),
		err:    errors.New("exit status 1"),
	}
	a := &Adapter{bin: "claude", run: fr}

	_, err := a.Run(context.Background(), adapter.Request{Prompt: "hi"})
	if !errors.Is(err, adapter.ErrQuota) {
		t.Fatalf("expected ErrQuota, got %v", err)
	}
}

func TestRunQuotaFromStdout(t *testing.T) {
	fr := &fakeRunner{
		stdout: []byte(`{"error":"usage limit reached"}`),
	}
	a := &Adapter{bin: "claude", run: fr}

	_, err := a.Run(context.Background(), adapter.Request{Prompt: "hi"})
	if !errors.Is(err, adapter.ErrQuota) {
		t.Fatalf("expected ErrQuota, got %v", err)
	}
}

func TestRunNonQuotaError(t *testing.T) {
	fr := &fakeRunner{
		stderr: []byte("something broke"),
		err:    errors.New("exit status 2"),
	}
	a := &Adapter{bin: "claude", run: fr}

	_, err := a.Run(context.Background(), adapter.Request{Prompt: "hi"})
	if err == nil {
		t.Fatal("expected error")
	}
	if errors.Is(err, adapter.ErrQuota) {
		t.Fatalf("should not be quota: %v", err)
	}
	if !strings.Contains(err.Error(), "something broke") {
		t.Fatalf("error should include stderr: %v", err)
	}
}

func TestRunMaxTurnsEnvelopeError(t *testing.T) {
	fr := &fakeRunner{
		stdout: []byte(`{"type":"result","subtype":"error_max_turns","is_error":true,"num_turns":4,"duration_api_ms":3867,"stop_reason":"tool_use"}`),
		err:    errors.New("exit status 1"),
	}
	a := &Adapter{bin: "claude", run: fr}

	_, err := a.Run(context.Background(), adapter.Request{Prompt: "hi"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "duration_api_ms") || strings.Contains(err.Error(), "{") {
		t.Fatalf("raw envelope leaked: %v", err)
	}
	if !strings.Contains(err.Error(), "4 turns") {
		t.Fatalf("missing turn count: %v", err)
	}
}

func TestRunErrorEnvelopeWithoutExitError(t *testing.T) {
	fr := &fakeRunner{
		stdout: []byte(`{"type":"result","subtype":"error_max_turns","is_error":true,"num_turns":2}`),
	}
	a := &Adapter{bin: "claude", run: fr}

	_, err := a.Run(context.Background(), adapter.Request{Prompt: "hi"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "subtype") || strings.Contains(err.Error(), "{") {
		t.Fatalf("raw envelope leaked: %v", err)
	}
}

func TestName(t *testing.T) {
	a := New()
	if a.Name() != "claude" {
		t.Fatalf("name: %q", a.Name())
	}
}

func TestSuccessfulAnswerMentioningQuotaIsNotAQuotaError(t *testing.T) {
	out := `{"is_error":false,"subtype":"success","result":"{\"findings\":[{\"id\":\"a\",\"rationale\":\"no rate limit and no billing quota on the endpoint\"}]}"}`
	a := &Adapter{bin: "claude", run: &fakeRunner{stdout: []byte(out)}}
	resp, err := a.Run(context.Background(), adapter.Request{Prompt: "x"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Text != out {
		t.Errorf("Text = %q", resp.Text)
	}
}
