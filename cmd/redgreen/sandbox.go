package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/sandbox"
)

const (
	sandboxUsage        = "usage: redgreen sandbox install [--allow-url-dependencies] <dir> | redgreen sandbox run <dir>"
	sandboxInstallUsage = "usage: redgreen sandbox install [--allow-url-dependencies] <dir>"
	sandboxRunUsage     = "usage: redgreen sandbox run <dir>"
	allowURLDepFlag     = "--allow-url-dependencies"
)

// runSandbox is opt-in: scan, prove and lock never reach it.
func runSandbox(ctx context.Context, args []string) int {
	var allowURL bool
	var rest []string
	for _, a := range args {
		switch {
		case a == allowURLDepFlag:
			allowURL = true
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "sandbox: unknown flag %s\n", a)
			return 2
		default:
			rest = append(rest, a)
		}
	}
	if len(rest) != 2 || (allowURL && rest[0] != "install") {
		fmt.Fprintln(os.Stderr, sandboxUsage)
		return 2
	}
	dir := rest[1]
	switch rest[0] {
	case "install":
		opts := sandbox.InstallOptions{AllowURLDependencies: allowURL}
		if err := sandbox.InstallWithOptions(ctx, dir, sandbox.NewDocker(), opts); err != nil {
			fmt.Fprintln(os.Stderr, "sandbox install:", scrub.Line(err.Error()))
			return 1
		}
		fmt.Println("installed dependencies with install scripts disabled; run `redgreen sandbox run` next")
		return 0
	case "run":
		return sandboxRun(ctx, dir)
	}
	fmt.Fprintln(os.Stderr, sandboxUsage)
	return 2
}

func sandboxRun(ctx context.Context, dir string) int {
	targets, err := sandbox.Candidates(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox run:", scrub.Line(err.Error()))
		return 1
	}
	if len(targets) == 0 {
		fmt.Println("no suspected findings to replay")
		return 0
	}
	outs, runErr := sandbox.Run(ctx, dir, sandbox.NewDocker(), targets)
	if err := writeOutcomes(dir, outs); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox run:", scrub.Line(err.Error()))
		return 1
	}
	for _, o := range outs {
		fmt.Printf("%s %s:%d %s %s: %s\n", o.Verdict, scrub.Line(o.Path), o.Line, o.Method, scrub.Line(o.Route), scrub.Line(o.Evidence))
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "sandbox run:", scrub.Line(runErr.Error()))
		return 1
	}
	return 0
}

func writeOutcomes(dir string, outs []sandbox.Outcome) error {
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(struct {
		Results []sandbox.Outcome `json:"results"`
	}{outs}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ".redgreen", "sandbox.json"), append(data, '\n'), 0o644)
}
