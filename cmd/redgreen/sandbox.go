package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/sandbox"
)

const sandboxUsage = "usage: redgreen sandbox install <dir> | redgreen sandbox run <dir>"

// runSandbox is opt-in: scan, prove and lock never reach it.
func runSandbox(ctx context.Context, args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, sandboxUsage)
		return 2
	}
	dir := args[1]
	switch args[0] {
	case "install":
		if err := sandbox.Install(ctx, dir, sandbox.NewDocker()); err != nil {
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
