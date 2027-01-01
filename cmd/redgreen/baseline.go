package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/baseline"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

const baselineUsage = "usage: redgreen baseline [--scanner-timeout duration] <dir>"

// baselineSummary is the result of one baseline run.
type baselineSummary struct {
	Findings   int    `json:"findings"`
	Suppressed int    `json:"suppressed"`
	Path       string `json:"path"`
}

func (s *baselineSummary) text() string {
	return fmt.Sprintf("baseline: %d findings, %d suppressed -> %s", s.Findings, s.Suppressed, s.Path)
}

func runBaseline(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	timeout := fs.Duration("scanner-timeout", stage1.DefaultToolTimeout, "time limit for each scanner (default 10m)")
	if code, done := parseFlags(fs, baselineUsage, args); done {
		return code
	}
	if fs.NArg() != 1 || *timeout <= 0 {
		fmt.Fprintln(os.Stderr, baselineUsage)
		return 2
	}
	s, err := baselineDirWithTimeout(ctx, fs.Arg(0), *timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "baseline:", scrub.Line(err.Error()))
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// baselineDir scans dir and writes dir/.redgreen-baseline.json with every
// finding the proof step does not refute. Suppressions in the existing file
// are kept. An unreadable existing file, or a scan that did not complete,
// writes nothing. The proof step reads each finding's manifest once, so it
// adds little time to the scan.
func baselineDir(ctx context.Context, dir string) (*baselineSummary, error) {
	return baselineDirWithTimeout(ctx, dir, stage1.DefaultToolTimeout)
}

func baselineDirWithTimeout(ctx context.Context, dir string, timeout time.Duration) (*baselineSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	prev, err := baseline.Load(dir)
	if err != nil {
		return nil, err
	}
	if _, err := scanDirWithTimeout(ctx, dir, timeout); err != nil {
		return nil, err
	}
	rep, err := proof.NewRunner(proof.Oracles()).Run(ctx, dir)
	if err != nil {
		return nil, err
	}
	f := baseline.Build(unrefuted(rep), prev)
	if err := baseline.Save(dir, f); err != nil {
		return nil, err
	}
	return &baselineSummary{
		Findings:   len(f.Findings),
		Suppressed: len(f.Suppress),
		Path:       baseline.Path(dir),
	}, nil
}

// unrefuted drops the findings the proof step refuted: the baseline accepts
// what is really there, so a finding the oracle shows is not real stays out.
func unrefuted(rep *proof.Report) []finding.Finding {
	out := make([]finding.Finding, 0, len(rep.Findings))
	for i, f := range rep.Findings {
		if rep.Results[i].Verdict != proof.VerdictRefuted {
			out = append(out, f)
		}
	}
	return out
}
