// redgreen runs the local security pipeline. Stage 1: free scanners in
// Docker, merged into one deduplicated SARIF report.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

const usage = "usage: redgreen scan <dir> | triage <dir> | prove <dir> | lock [--verify] <dir> | report <dir>"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	commands := map[string]func(context.Context, []string) int{
		"triage": runTriage,
		"prove":  runProve,
		"lock":   runLock,
		"report": runReport,
	}
	if run, ok := commands[os.Args[1]]; ok {
		if code := run(ctx, os.Args[2:]); code != 0 {
			os.Exit(code)
		}
		return
	}
	if len(os.Args) < 3 || os.Args[1] != "scan" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	dir := os.Args[2]

	res, err := stage1.NewRunner(
		stage1.NewDocker(),
		stage1.NewCache(dir),
	).Run(ctx, dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}

	out := filepath.Join(dir, ".redgreen", "findings.sarif")
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
	data, err := sarif.Write(res.Findings)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}

	fmt.Printf("%d findings (%d tools ran) -> %s\n", len(res.Findings), len(res.Ran), out)
	for _, s := range res.Skipped {
		fmt.Printf("skipped %s: %s\n", s.Tool, s.Reason)
	}
}
