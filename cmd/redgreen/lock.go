package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

// lockSummary is the result of a lock or verify run; it doubles as the
// MCP tools' structured output.
type lockSummary struct {
	Verify   bool                `json:"verify"`
	Saved    []locktest.Saved    `json:"saved"`
	Rejected []locktest.Rejected `json:"rejected,omitempty"`
}

func (s *lockSummary) text() string {
	var b strings.Builder
	for _, sv := range s.Saved {
		fmt.Fprintf(&b, "%s %s %s\n", sv.State, sv.FindingID, sv.Path)
	}
	for _, r := range s.Rejected {
		fmt.Fprintf(&b, "rejected %s %s: %s\n", r.FindingID, r.Path, r.Reason)
	}
	if b.Len() == 0 {
		return "no tests saved"
	}
	return strings.TrimRight(b.String(), "\n")
}

func runLock(ctx context.Context, args []string) int {
	verify := false
	dir := ""
	for _, a := range args {
		switch a {
		case "--verify":
			verify = true
		default:
			if len(a) > 0 && a[0] == '-' {
				fmt.Fprintf(os.Stderr, "lock: unknown flag %s\n", a)
				return 2
			}
			if dir != "" {
				fmt.Fprintln(os.Stderr, "usage: redgreen lock [--verify] <dir>")
				return 2
			}
			dir = a
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, "usage: redgreen lock [--verify] <dir>")
		return 2
	}

	s, err := lockDir(ctx, dir, verify)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lock:", err)
		return 1
	}

	for _, sv := range s.Saved {
		fmt.Printf("%s %s %s\n", sv.State, sv.FindingID, sv.Path)
	}
	for _, r := range s.Rejected {
		fmt.Fprintf(os.Stderr, "rejected %s %s: %s\n", r.FindingID, r.Path, r.Reason)
	}
	if len(s.Rejected) > 0 && !verify {
		return 1
	}
	return 0
}

// lockDir generates regression tests for confirmed proofs, or re-runs
// the saved ones when verify is set.
func lockDir(ctx context.Context, dir string, verify bool) (*lockSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	runner := locktest.NewRunner(generator.New())
	var rep *locktest.Report
	var err error
	if verify {
		rep, err = runner.Verify(ctx, dir)
	} else {
		rep, err = runner.Lock(ctx, dir)
	}
	if err != nil {
		return nil, err
	}
	return &lockSummary{Verify: verify, Saved: rep.Saved, Rejected: rep.Rejected}, nil
}
