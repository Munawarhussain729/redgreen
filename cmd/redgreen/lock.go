package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

const lockUsage = "usage: redgreen lock [--verify] [--test-timeout duration] <dir>"

// lockSummary is the result of a lock or verify run; it doubles as the
// MCP tools' structured output. Red lists the verified tests still failing,
// with the file and evidence of each finding, so an agent knows what is left.
type lockSummary struct {
	Verify   bool                `json:"verify"`
	Saved    []locktest.Saved    `json:"saved"`
	Rejected []locktest.Rejected `json:"rejected,omitempty"`
	Failed   []locktest.Failure  `json:"failed,omitempty"`
	Red      []Issue             `json:"red,omitempty"`
}

func (s *lockSummary) text() string {
	var b strings.Builder
	for _, sv := range s.Saved {
		fmt.Fprintf(&b, "%s %s %s\n", sv.State, scrub.Line(sv.FindingID), scrub.Line(sv.Path))
	}
	for _, r := range s.Rejected {
		fmt.Fprintf(&b, "rejected %s %s: %s\n", scrub.Line(r.FindingID), scrub.Line(r.Path), scrub.Line(r.Reason))
	}
	for _, f := range s.Failed {
		fmt.Fprintf(&b, "failed %s %s: %s\n", scrub.Line(f.FindingID), scrub.Line(f.Path), scrub.Line(f.Reason))
	}
	if b.Len() == 0 {
		return "no tests saved"
	}
	return strings.TrimRight(b.String(), "\n")
}

func runLock(ctx context.Context, args []string) int {
	verify := false
	testTimeout := locktest.DefaultTestTimeout
	dir := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--verify":
			verify = true
		case a == "--test-timeout" || strings.HasPrefix(a, "--test-timeout="):
			value, ok := strings.CutPrefix(a, "--test-timeout=")
			if !ok && i+1 < len(args) {
				i++
				value = args[i]
			}
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 {
				fmt.Fprintln(os.Stderr, "lock: --test-timeout needs a positive duration such as 30s")
				return 2
			}
			testTimeout = d
		default:
			if len(a) > 0 && a[0] == '-' {
				fmt.Fprintf(os.Stderr, "lock: unknown flag %s\n", a)
				return 2
			}
			if dir != "" {
				fmt.Fprintln(os.Stderr, lockUsage)
				return 2
			}
			dir = a
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, lockUsage)
		return 2
	}

	if verify {
		warnSavedTests(os.Stderr, dir, "run without --verify")
	}
	s, err := lockDirWithTimeout(ctx, dir, verify, testTimeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lock:", scrub.Line(err.Error()))
		return 1
	}

	for _, sv := range s.Saved {
		fmt.Printf("%s %s %s\n", sv.State, scrub.Line(sv.FindingID), scrub.Line(sv.Path))
	}
	for _, r := range s.Rejected {
		fmt.Fprintf(os.Stderr, "rejected %s %s: %s\n", scrub.Line(r.FindingID), scrub.Line(r.Path), scrub.Line(r.Reason))
	}
	for _, f := range s.Failed {
		fmt.Fprintf(os.Stderr, "failed %s %s: %s\n", scrub.Line(f.FindingID), scrub.Line(f.Path), scrub.Line(f.Reason))
	}
	if len(s.Failed) > 0 {
		fmt.Fprintf(os.Stderr, "lock: %d finding(s) could not be locked\n", len(s.Failed))
		return 1
	}
	if len(s.Rejected) > 0 && !verify {
		return 1
	}
	if verify && s.red() > 0 {
		fmt.Fprintf(os.Stderr, "lock: %d test(s) still red\n", s.red())
		return 1
	}
	return 0
}

// red counts the saved tests that are still failing.
func (s *lockSummary) red() int {
	n := 0
	for _, sv := range s.Saved {
		if sv.State == locktest.StateRed {
			n++
		}
	}
	return n
}

// lockDir generates regression tests for confirmed proofs, or re-runs
// the saved ones when verify is set.
func lockDir(ctx context.Context, dir string, verify bool) (*lockSummary, error) {
	return lockDirWithTimeout(ctx, dir, verify, locktest.DefaultTestTimeout)
}

// lockDirWithTimeout is lockDir with a time limit for each saved test.
func lockDirWithTimeout(ctx context.Context, dir string, verify bool, testTimeout time.Duration) (*lockSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	runner := locktest.NewRunnerWithTimeout(generator.New(), testTimeout)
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
	s := &lockSummary{Verify: verify, Saved: rep.Saved, Rejected: rep.Rejected, Failed: rep.Failed}
	if verify {
		findings, _ := loadFindings(dir)
		s.Red = redIssues(findings, rep.Saved)
	}
	return s, nil
}
