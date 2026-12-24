package ollama

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
)

func TestNewRejectsNonLoopbackWithoutOptIn(t *testing.T) {
	for _, host := range []string{"http://10.0.0.5:11434", "http://ollama.example.com:11434", "http://[2001:db8::1]:11434"} {
		_, err := New(Config{Host: host, Model: "qwen3:8b"})
		if err == nil {
			t.Fatalf("%s: expected refusal without AllowRemote", host)
		}
		if !strings.Contains(err.Error(), "allow-remote-ollama") {
			t.Fatalf("%s: error should name the opt-in flag: %v", host, err)
		}
	}
}

func TestNewAcceptsNonLoopbackWithOptIn(t *testing.T) {
	if _, err := New(Config{Host: "http://10.0.0.5:11434", Model: "qwen3:8b", AllowRemote: true}); err != nil {
		t.Fatalf("opt-in should allow remote host: %v", err)
	}
}

func TestNewAcceptsLoopbackHosts(t *testing.T) {
	for _, host := range []string{"", "http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434"} {
		if _, err := New(Config{Host: host, Model: "qwen3:8b"}); err != nil {
			t.Fatalf("%q: loopback should be accepted: %v", host, err)
		}
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	cases := []Config{
		{Host: "ftp://127.0.0.1:11434", Model: "qwen3:8b"},
		{Host: "127.0.0.1:11434", Model: "qwen3:8b"},
		{Host: "http://127.0.0.1:11434", Model: ""},
	}
	for _, c := range cases {
		if _, err := New(c); err == nil {
			t.Fatalf("expected error for %+v", c)
		}
	}
}

func TestNameIsOllama(t *testing.T) {
	a, err := New(Config{Model: "qwen3:8b"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Name() != "ollama" {
		t.Fatalf("name: got %q", a.Name())
	}
}

func newTestAdapter(t *testing.T, h http.HandlerFunc) *Adapter {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	a, err := New(Config{Host: srv.URL, Model: "qwen3:8b"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRunPostsChatRequestAndReturnsContent(t *testing.T) {
	var gotBody chatRequest
	var gotPath, gotMethod string
	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		data, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(data, &gotBody); err != nil {
			t.Errorf("request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen3:8b","message":{"role":"assistant","content":"{\"findings\":[]}"},"done":true}`))
	})

	resp, err := a.Run(context.Background(), adapter.Request{Prompt: "review this", Timeout: time.Second})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Text != `{"findings":[]}` {
		t.Fatalf("text: got %q", resp.Text)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/chat" {
		t.Fatalf("request: %s %s", gotMethod, gotPath)
	}
	if gotBody.Model != "qwen3:8b" || gotBody.Stream || gotBody.Think || gotBody.Format != "json" {
		t.Fatalf("body: %+v", gotBody)
	}
	if len(gotBody.Messages) != 1 || gotBody.Messages[0].Role != "user" || gotBody.Messages[0].Content != "review this" {
		t.Fatalf("messages: %+v", gotBody.Messages)
	}
}

func TestRunReturnsErrorOnHTTPStatus(t *testing.T) {
	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"model requires more memory"}`, http.StatusInternalServerError)
	})
	if _, err := a.Run(context.Background(), adapter.Request{Prompt: "x"}); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}

func TestRunReturnsErrorOnOllamaErrorBody(t *testing.T) {
	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"error":"model not found"}`))
	})
	if _, err := a.Run(context.Background(), adapter.Request{Prompt: "x"}); err == nil {
		t.Fatal("expected error for error body")
	}
}

func TestRunRefusesRedirects(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"message":{"content":"x"}}`))
	}))
	defer target.Close()

	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/api/chat", http.StatusTemporaryRedirect)
	})
	if _, err := a.Run(context.Background(), adapter.Request{Prompt: "x"}); err == nil {
		t.Fatal("expected error on redirect")
	}
	if hits.Load() != 0 {
		t.Fatal("redirect target must not receive the prompt")
	}
}

func TestRunHonoursTimeout(t *testing.T) {
	release := make(chan struct{})
	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	t.Cleanup(func() { close(release) })
	start := time.Now()
	if _, err := a.Run(context.Background(), adapter.Request{Prompt: "x", Timeout: 50 * time.Millisecond}); err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout was not applied")
	}
}

func TestAvailableFindsInstalledModel(t *testing.T) {
	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" {
			t.Errorf("path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"models":[{"name":"qwen3:8b","model":"qwen3:8b"},{"name":"llama3.1:latest","model":"llama3.1:latest"}]}`))
	})
	if err := a.Available(context.Background()); err != nil {
		t.Fatalf("Available: %v", err)
	}
}

func TestAvailableResolvesLatestTag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[{"name":"llama3.1:latest","model":"llama3.1:latest"}]}`))
	}))
	defer srv.Close()
	a, err := New(Config{Host: srv.URL, Model: "llama3.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Available(context.Background()); err != nil {
		t.Fatalf("untagged name should match :latest: %v", err)
	}
}

func TestAvailableReportsMissingModel(t *testing.T) {
	a := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[{"name":"llama3.1:latest","model":"llama3.1:latest"}]}`))
	})
	err := a.Available(context.Background())
	if err == nil || !strings.Contains(err.Error(), "ollama pull qwen3:8b") {
		t.Fatalf("expected pull hint, got %v", err)
	}
}

func TestAvailableReportsUnreachableServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	a, err := New(Config{Host: url, Model: "qwen3:8b"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Available(context.Background()); err == nil {
		t.Fatal("expected error when nothing listens")
	}
}
