// redgreen runs the local security pipeline. Stage 1: free scanners in
// Docker, merged into one deduplicated SARIF report.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const usage = "usage: redgreen scan <dir> | triage <dir> | prove <dir> | lock [--verify] <dir> | report <dir> | sandbox install|run <dir> | mcp [--root dir] [--allow-triage] [--allow-verify] | version"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	commands := map[string]func(context.Context, []string) int{
		"scan":    runScan,
		"triage":  runTriage,
		"prove":   runProve,
		"lock":    runLock,
		"report":  runReport,
		"sandbox": runSandbox,
		"mcp":     runMCP,
		"version": runVersion,
	}
	if run, ok := commands[os.Args[1]]; ok {
		if code := run(ctx, os.Args[2:]); code != 0 {
			os.Exit(code)
		}
		return
	}
	fmt.Fprintln(os.Stderr, usage)
	os.Exit(2)
}
