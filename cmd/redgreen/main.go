// redgreen runs the local security pipeline. Stage 1: free scanners in
// Docker, merged into one deduplicated SARIF report.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Munawarhussain729/redgreen/internal/progress"
)

const usage = "usage: redgreen scan [--scanner-timeout duration] <dir> | triage <dir> | prove <dir> | lock [--verify] [--test-timeout duration] <dir> | report <dir> | baseline [--scanner-timeout duration] <dir> | check [--no-verify] [--scanner-timeout duration] [--test-timeout duration] <dir> | sandbox install [--allow-url-dependencies] <dir> | sandbox run <dir> | mcp [--root dir] [--allow-triage] [--allow-verify] [--scanner-timeout duration] [--test-timeout duration] | version"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Println(usage)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	commands := map[string]func(context.Context, []string) int{
		"scan":     runScan,
		"triage":   runTriage,
		"prove":    runProve,
		"lock":     runLock,
		"report":   runReport,
		"baseline": runBaseline,
		"check":    runCheck,
		"sandbox":  runSandbox,
		"mcp":      runMCP,
		"version":  runVersion,
	}
	if run, ok := commands[os.Args[1]]; ok {
		// mcp speaks a protocol to another program, so it stays quiet
		if os.Args[1] != "mcp" {
			ctx = progress.With(ctx, os.Stderr)
		}
		// scan and triage report their own steps; these have one each
		done := func(string) {}
		switch os.Args[1] {
		case "prove", "lock", "report", "sandbox":
			done = progress.Start(ctx, os.Args[1])
		}
		code := run(ctx, os.Args[2:])
		if code == 0 {
			done("done")
		} else {
			done("failed")
		}
		if code != 0 {
			os.Exit(code)
		}
		return
	}
	fmt.Fprintln(os.Stderr, usage)
	os.Exit(2)
}
