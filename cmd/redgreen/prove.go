package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func runProve(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: redgreen prove <dir>")
		return 2
	}
	dir := args[0]

	rep, err := proof.NewRunner(proof.Oracles()).Run(ctx, dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "prove:", err)
		return 1
	}

	out := filepath.Join(dir, ".redgreen", "proofs.json")
	fmt.Printf("%d findings: %d confirmed, %d refuted, %d inconclusive -> %s\n",
		len(rep.Results), rep.Confirmed, rep.Refuted, rep.Inconclusive, out)
	return 0
}
