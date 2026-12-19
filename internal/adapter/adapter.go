// Package adapter defines how redgreen talks to an AI CLI.
// Implementations must spawn the official binary on the user's own login.
// They must never read, copy or forward OAuth tokens.
package adapter

import (
	"context"
	"errors"
	"time"
)

// ErrQuota is returned when the CLI reports a plan or rate limit.
// Callers back off and stop cleanly instead of retrying.
var ErrQuota = errors.New("adapter: quota or rate limit reached")

type Request struct {
	Prompt     string        // already redacted by the caller
	WorkDir    string        // read-only view of the project
	MaxTurns   int           // hard turn budget
	Timeout    time.Duration // per-call wall clock limit
}

type Response struct {
	Text string // raw model text, JSON when the prompt asked for it
}

// CliAdapter is the single seam between the pipeline and any AI CLI.
type CliAdapter interface {
	// Name is a short stable id: "claude", "codex", "agy", "opencode", "ollama".
	Name() string
	// Available reports whether the binary is installed and logged in.
	Available(ctx context.Context) error
	// Run executes one bounded, read-only call.
	Run(ctx context.Context, req Request) (Response, error)
}
