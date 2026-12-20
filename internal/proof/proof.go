// Package proof defines the non-AI oracle stage. An oracle decides, with
// ordinary code and no model call, whether a triaged finding is real.
package proof

import (
	"context"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

type Verdict string

const (
	VerdictConfirmed    Verdict = "confirmed"    // the oracle reproduced the issue
	VerdictRefuted      Verdict = "refuted"      // the oracle ran and the issue is not there
	VerdictInconclusive Verdict = "inconclusive" // no oracle applies, or it could not decide
)

// Reproducer is a replayable recipe. The lock stage turns it into a
// regression test, so it must be deterministic and runnable offline.
type Reproducer struct {
	Kind    string            `json:"kind"`              // e.g. "secret-regex", "dep-version", "http-probe"
	Command []string          `json:"command,omitempty"` // argv run from the project root
	Files   map[string]string `json:"files,omitempty"`   // relative path -> content needed by the command
	Expect  string            `json:"expect"`            // what a vulnerable run shows, in plain words
}

type Result struct {
	FindingID  string      `json:"findingId"`
	Oracle     string      `json:"oracle"`
	Verdict    Verdict     `json:"verdict"`
	Evidence   string      `json:"evidence"` // short, redacted proof text
	Reproducer *Reproducer `json:"reproducer,omitempty"`
}

// Oracle is one non-AI proof strategy. Implementations must not call an
// AI adapter, must not reach the network unless Reproducer says so, and
// must treat dir as read-only.
type Oracle interface {
	Name() string
	// Supports reports whether this oracle can judge the finding at all.
	Supports(f finding.Finding) bool
	// Prove returns a verdict. An error means the oracle itself broke,
	// not that the finding is false; use VerdictInconclusive for that.
	Prove(ctx context.Context, dir string, f finding.Finding) (Result, error)
}
