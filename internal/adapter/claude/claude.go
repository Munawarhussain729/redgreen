package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
)

const defaultBinary = "claude"

type runner interface {
	Run(ctx context.Context, name string, args []string, dir string) (stdout []byte, stderr []byte, err error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args []string, dir string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return out.Bytes(), errBuf.Bytes(), err
}

type Adapter struct {
	bin string
	run runner
}

func New() *Adapter {
	return &Adapter{bin: defaultBinary, run: execRunner{}}
}

func (a *Adapter) Name() string {
	return "claude"
}

func (a *Adapter) Available(ctx context.Context) error {
	if _, err := exec.LookPath(a.bin); err != nil {
		return fmt.Errorf("claude: binary not found: %w", err)
	}
	return nil
}

type cliEnvelope struct {
	IsError  bool   `json:"is_error"`
	Subtype  string `json:"subtype"`
	Result   string `json:"result"`
	NumTurns int    `json:"num_turns"`
}

func (a *Adapter) Run(ctx context.Context, req adapter.Request) (adapter.Response, error) {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	// The working directory is the project being scanned, which may be
	// untrusted. Load only the user's own settings, so the project's
	// hooks and MCP servers never run. Read tools are deliberately not
	// pre-approved: the default mode keeps them inside the project.
	args := []string{
		"-p",
		"--output-format", "json",
		"--tools", "Read,Grep,Glob",
		"--setting-sources", "user",
		"--strict-mcp-config",
		"--permission-mode", "default",
	}
	if req.MaxTurns > 0 {
		args = append(args, "--max-turns", fmt.Sprintf("%d", req.MaxTurns))
	}
	args = append(args, "--", req.Prompt)

	stdout, stderr, err := a.run.Run(ctx, a.bin, args, req.WorkDir)
	// A successful answer is the model's own text, which can mention
	// rate limits or billing when the finding is about them. Only look
	// for quota markers when the run actually failed.
	if err != nil || isErrorEnvelope(stdout) || !hasAnswer(stdout) {
		if isQuota(stdout, stderr, err) {
			return adapter.Response{}, adapter.ErrQuota
		}
		if err != nil {
			return adapter.Response{}, runError(stdout, stderr, err)
		}
		if msg, ok := envelopeError(stdout); ok {
			return adapter.Response{}, msg
		}
	}
	return adapter.Response{Text: string(stdout)}, nil
}

func runError(stdout, stderr []byte, err error) error {
	if msg, ok := envelopeError(stdout); ok {
		return msg
	}
	if s := strings.TrimSpace(string(stderr)); s != "" {
		return fmt.Errorf("claude: %s", shortMessage(s))
	}
	var env cliEnvelope
	if json.Unmarshal(stdout, &env) == nil {
		if env.Subtype != "" {
			return fmt.Errorf("claude: request failed (%s)", env.Subtype)
		}
		return fmt.Errorf("claude: request failed")
	}
	if s := strings.TrimSpace(string(stdout)); s != "" {
		return fmt.Errorf("claude: %s", shortMessage(s))
	}
	return fmt.Errorf("claude: %v", err)
}

func envelopeError(stdout []byte) (error, bool) {
	var env cliEnvelope
	if err := json.Unmarshal(stdout, &env); err != nil {
		return nil, false
	}
	if !env.IsError && !isErrorSubtype(env.Subtype) {
		return nil, false
	}
	return fmt.Errorf("claude: %s", envelopeMessage(env)), true
}

func isErrorSubtype(subtype string) bool {
	s := strings.ToLower(strings.TrimSpace(subtype))
	if s == "" {
		return false
	}
	return strings.Contains(s, "error")
}

func envelopeMessage(env cliEnvelope) string {
	sub := strings.ToLower(env.Subtype)
	switch {
	case strings.Contains(sub, "max_turns"):
		if env.NumTurns > 0 {
			return fmt.Sprintf("stopped after %d turns without an answer", env.NumTurns)
		}
		return "stopped after reaching the turn limit without an answer"
	case strings.Contains(sub, "rate_limit") || strings.Contains(sub, "quota"):
		return "quota or rate limit reached"
	default:
		if env.Subtype != "" {
			return "request failed (" + env.Subtype + ")"
		}
		if msg := strings.TrimSpace(env.Result); msg != "" {
			return shortMessage(msg)
		}
		return "request failed"
	}
}

func shortMessage(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		return "request failed"
	}
	return s
}

func isQuota(stdout, stderr []byte, err error) bool {
	combined := strings.ToLower(string(stdout) + "\n" + string(stderr))
	if err != nil {
		combined += "\n" + strings.ToLower(err.Error())
	}
	var env cliEnvelope
	if json.Unmarshal(stdout, &env) == nil {
		combined += "\n" + strings.ToLower(env.Subtype) + "\n" + strings.ToLower(env.Result)
		if strings.Contains(strings.ToLower(env.Subtype), "rate_limit") {
			return true
		}
	}

	markers := []string{
		"rate limit",
		"rate_limit",
		"quota",
		"too many requests",
		"429",
		"plan limit",
		"usage limit",
		"exceeded your",
		"billing",
	}
	for _, m := range markers {
		if strings.Contains(combined, m) {
			return true
		}
	}
	return false
}

func isErrorEnvelope(stdout []byte) bool {
	_, ok := envelopeError(stdout)
	return ok
}

// hasAnswer reports whether stdout is a CLI envelope carrying the
// model's answer, as opposed to an error body or unstructured output.
func hasAnswer(stdout []byte) bool {
	var env struct {
		Result *string `json:"result"`
	}
	return json.Unmarshal(stdout, &env) == nil && env.Result != nil
}
