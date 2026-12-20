package claude

import (
	"bytes"
	"context"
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

func (a *Adapter) Run(ctx context.Context, req adapter.Request) (adapter.Response, error) {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	args := []string{
		"-p",
		"--output-format", "json",
		"--allowedTools", "Read,Grep,Glob",
		"--tools", "Read,Grep,Glob",
	}
	if req.MaxTurns > 0 {
		args = append(args, "--max-turns", fmt.Sprintf("%d", req.MaxTurns))
	}
	args = append(args, "--", req.Prompt)

	stdout, stderr, err := a.run.Run(ctx, a.bin, args, req.WorkDir)
	if err != nil {
		if isQuota(stdout, stderr, err) {
			return adapter.Response{}, adapter.ErrQuota
		}
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		if msg == "" {
			msg = err.Error()
		}
		return adapter.Response{}, fmt.Errorf("claude: %s", msg)
	}

	if isQuota(stdout, stderr, nil) {
		return adapter.Response{}, adapter.ErrQuota
	}

	return adapter.Response{Text: string(stdout)}, nil
}

func isQuota(stdout, stderr []byte, err error) bool {
	combined := strings.ToLower(string(stdout) + "\n" + string(stderr))
	if err != nil {
		combined += "\n" + strings.ToLower(err.Error())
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
