package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/baseline"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

const baselineUsage = "usage: redgreen baseline <dir>"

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
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, baselineUsage)
		return 2
	}
	s, err := baselineDir(ctx, args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "baseline:", scrub.Line(err.Error()))
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// baselineDir scans dir and writes dir/.redgreen-baseline.json with every
// finding it reports. Suppressions in the existing file are kept. An
// unreadable existing file, or a scan that did not complete, writes nothing.
func baselineDir(ctx context.Context, dir string) (*baselineSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	prev, err := baseline.Load(dir)
	if err != nil {
		return nil, err
	}
	if _, err := scanDir(ctx, dir); err != nil {
		return nil, err
	}
	findings, err := loadFindings(dir)
	if err != nil {
		return nil, err
	}
	f := baseline.Build(findings, prev)
	if err := baseline.Save(dir, f); err != nil {
		return nil, err
	}
	return &baselineSummary{
		Findings:   len(f.Findings),
		Suppressed: len(f.Suppress),
		Path:       baseline.Path(dir),
	}, nil
}
