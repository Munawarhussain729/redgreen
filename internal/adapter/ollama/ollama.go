// Package ollama implements adapter.CliAdapter on top of a local Ollama
// server. It talks to the HTTP API with the standard library only.
//
// The adapter cannot open files. Whatever the caller puts in the prompt is
// all the model sees, so a prompt with no code in it judges no code.
//
// Requests go to loopback by default. A non-loopback host is refused unless
// the caller sets AllowRemote, because the prompt, which holds redacted
// findings and any code the caller includes, then leaves this machine.
package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
)

// DefaultHost is where Ollama listens after a standard install.
const DefaultHost = "http://127.0.0.1:11434"

const (
	maxResponseBytes = 8 << 20
	// numCtx is set explicitly because Ollama's default window can be
	// smaller than a batch of findings with code context.
	numCtx = 8192
)

// Config selects the server and model.
type Config struct {
	Host        string // empty means DefaultHost
	Model       string // required, for example "qwen3:8b"
	AllowRemote bool   // must be true for a non-loopback Host
}

type Adapter struct {
	base   string
	model  string
	client *http.Client
}

// New validates the config. It does not contact the server.
func New(cfg Config) (*Adapter, error) {
	host := cfg.Host
	if host == "" {
		host = DefaultHost
	}
	base, err := validateHost(host, cfg.AllowRemote)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, fmt.Errorf("ollama: model name is required")
	}
	return &Adapter{
		base:  base,
		model: cfg.Model,
		client: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			// A redirect could move the prompt to another host, so none is followed.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func validateHost(raw string, allowRemote bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("ollama: host %q must be an http:// or https:// URL", raw)
	}
	if !allowRemote && !isLoopback(u.Hostname()) {
		return "", fmt.Errorf("ollama: host %s is not on this machine; findings would leave it. "+
			"Pass --allow-remote-ollama to send them there", u.Host)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *Adapter) Name() string { return "ollama" }

// Available reports whether the server answers and the model is installed.
func (a *Adapter) Available(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/api/tags", nil)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("ollama: server not reachable at %s: %w", a.base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ollama: listing models failed: HTTP %d", resp.StatusCode)
	}
	var tags struct {
		Models []struct {
			Name  string `json:"name"`
			Model string `json:"model"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&tags); err != nil {
		return fmt.Errorf("ollama: unexpected model list: %w", err)
	}
	want := a.model
	if !strings.Contains(want, ":") {
		want += ":latest"
	}
	for _, m := range tags.Models {
		if m.Name == want || m.Model == want {
			return nil
		}
	}
	return fmt.Errorf("ollama: model %s is not installed; run: ollama pull %s", a.model, a.model)
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatOptions struct {
	Temperature float64 `json:"temperature"`
	NumCtx      int     `json:"num_ctx"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	Stream   bool          `json:"stream"`
	Format   string        `json:"format"`
	Think    bool          `json:"think"`
	Options  chatOptions   `json:"options"`
}

// Run sends one non-streaming chat request. WorkDir and MaxTurns are unused:
// the model has no tools and cannot read the project.
func (a *Adapter) Run(ctx context.Context, req adapter.Request) (adapter.Response, error) {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	body, err := json.Marshal(chatRequest{
		Model:    a.model,
		Messages: []chatMessage{{Role: "user", Content: req.Prompt}},
		Stream:   false,
		// Ask for JSON. Triage still validates the answer and retries once.
		Format:  "json",
		Think:   false,
		Options: chatOptions{Temperature: 0, NumCtx: numCtx},
	})
	if err != nil {
		return adapter.Response{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return adapter.Response{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(httpReq)
	if err != nil {
		return adapter.Response{}, fmt.Errorf("ollama: request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return adapter.Response{}, fmt.Errorf("ollama: reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return adapter.Response{}, fmt.Errorf("ollama: HTTP %d: %s", resp.StatusCode, shortMessage(data))
	}

	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return adapter.Response{}, fmt.Errorf("ollama: unexpected response: %w", err)
	}
	if out.Error != "" {
		return adapter.Response{}, fmt.Errorf("ollama: %s", shortMessage([]byte(out.Error)))
	}
	return adapter.Response{Text: out.Message.Content}, nil
}

func shortMessage(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
