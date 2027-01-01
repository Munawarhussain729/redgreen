// redgreen runs the local security pipeline. Stage 1: free scanners in
// Docker, merged into one deduplicated SARIF report.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Munawarhussain729/redgreen/internal/progress"
)

const usage = "usage: redgreen scan [--scanner-timeout duration] <dir> | triage <dir> | prove <dir> | lock [--verify] [--test-timeout duration] <dir> | report <dir> | baseline [--scanner-timeout duration] <dir> | check [--no-verify] [--scanner-timeout duration] [--test-timeout duration] <dir> | sandbox install [--allow-url-dependencies] <dir> | sandbox run <dir> | mcp [--root dir] [--allow-triage] [--allow-verify] [--scanner-timeout duration] [--test-timeout duration] | version"

// commandUsage is what each command prints when it is asked for help.
var commandUsage = map[string]string{
	"scan":     scanUsage,
	"triage":   triageUsage,
	"prove":    proveUsage,
	"lock":     lockUsage,
	"report":   reportUsage,
	"baseline": baselineUsage,
	"check":    checkUsage,
	"sandbox":  sandboxUsage,
	"mcp":      mcpUsage,
	"version":  versionUsage,
}

// explainsOptions lists the commands that answer a help request themselves,
// through parseFlags, because their options have descriptions to print.
var explainsOptions = map[string]bool{"scan": true, "triage": true, "baseline": true, "mcp": true}

// parseFlags parses a command's options. done means the command should return
// code: help was asked for and printed to stdout, or an option was wrong.
func parseFlags(fs *flag.FlagSet, usage string, args []string) (code int, done bool) {
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if helpWanted(args) {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return 0, true
	}
	if err := fs.Parse(args); err != nil {
		return 2, true
	}
	return 0, false
}

// helpWanted reports a -h, -help or --help anywhere in the command's arguments.
func helpWanted(args []string) bool {
	for _, arg := range args {
		if arg == "-h" || arg == "-help" || arg == "--help" {
			return true
		}
	}
	return false
}

// helpText returns the usage of the command that was asked about, or of the
// sandbox step when one is named, so `sandbox install --help` stays exact.
func helpText(command string, args []string) string {
	if command == "sandbox" {
		for _, arg := range args {
			if arg == "install" {
				return sandboxInstallUsage
			}
			if arg == "run" {
				return sandboxRunUsage
			}
		}
	}
	return commandUsage[command]
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	// Asking for help is a request, not a mistake: it goes to stdout and exits 0.
	if arg := os.Args[1]; arg == "-h" || arg == "--help" || arg == "help" {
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
		if !explainsOptions[os.Args[1]] && helpWanted(os.Args[2:]) {
			fmt.Println(helpText(os.Args[1], os.Args[2:]))
			return
		}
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
