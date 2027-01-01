package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

// proveSummary is the result of one prove run; it doubles as the MCP
// tool's structured output.
type proveSummary struct {
	Total        int    `json:"total"`
	Confirmed    int    `json:"confirmed"`
	Refuted      int    `json:"refuted"`
	Inconclusive int    `json:"inconclusive"`
	Path         string `json:"path"`
}

func (s *proveSummary) text() string {
	return fmt.Sprintf("%d findings: %d confirmed, %d refuted, %d inconclusive -> %s",
		s.Total, s.Confirmed, s.Refuted, s.Inconclusive, s.Path)
}

const proveUsage = "usage: redgreen prove <dir>"

func runProve(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, proveUsage)
		return 2
	}
	s, err := proveDir(ctx, args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "prove:", scrub.Line(err.Error()))
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// proveDir runs the oracles; the runner writes dir/.redgreen/proofs.json.
func proveDir(ctx context.Context, dir string) (*proveSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	rep, err := proof.NewRunner(proof.Oracles()).Run(ctx, dir)
	if err != nil {
		return nil, err
	}
	return &proveSummary{
		Total:        len(rep.Results),
		Confirmed:    rep.Confirmed,
		Refuted:      rep.Refuted,
		Inconclusive: rep.Inconclusive,
		Path:         filepath.Join(dir, ".redgreen", "proofs.json"),
	}, nil
}
