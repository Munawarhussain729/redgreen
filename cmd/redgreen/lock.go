package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
)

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

	runner := locktest.NewRunner(generator.New())
	report, err := func() (*locktest.Report, error) {
		if verify {
			return runner.Verify(ctx, dir)
		}
		return runner.Lock(ctx, dir)
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "lock:", err)
		return 1
	}

	for _, s := range report.Saved {
		fmt.Printf("%s %s %s\n", s.State, s.FindingID, s.Path)
	}
	for _, r := range report.Rejected {
		fmt.Fprintf(os.Stderr, "rejected %s %s: %s\n", r.FindingID, r.Path, r.Reason)
	}
	if len(report.Rejected) > 0 && !verify {
		return 1
	}
	return 0
}
