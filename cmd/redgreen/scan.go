package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

// scanSummary is the result of one scan; it doubles as the MCP tool's
// structured output. A scan with a skipped tool is an error, so a summary
// always describes a complete run.
type scanSummary struct {
	Findings int    `json:"findings"`
	ToolsRan int    `json:"toolsRan"`
	Path     string `json:"path"`
	// Unchecked lists manifests whose dependencies no scanner could read.
	Unchecked []string `json:"unchecked,omitempty"`
	// NotRun lists tools left out because the project has nothing they check.
	// That is not a failure; the summary says so.
	NotRun []string `json:"notRun,omitempty"`
}

func (s *scanSummary) text() string {
	line := fmt.Sprintf("%d findings (%d tools ran) -> %s", s.Findings, s.ToolsRan, s.Path)
	for _, name := range s.NotRun {
		line += fmt.Sprintf("; %s not run: %s", name, notRunReason(name))
	}
	return line
}

// notRunReason says why a tool with nothing to check was left out.
func notRunReason(tool string) string {
	if tool == "checkov" {
		return "no infrastructure files"
	}
	return "no matching files"
}

func runScan(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	timeout := fs.Duration("scanner-timeout", stage1.DefaultToolTimeout, "time limit for each scanner (default 10m)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "usage: redgreen scan [--scanner-timeout duration] <dir>")
		return 2
	}
	s, err := scanDirWithTimeout(ctx, fs.Arg(0), *timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", scrub.Line(err.Error()))
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// scanDir runs the scanners and writes dir/.redgreen/findings.sarif. If any
// tool that should have run was skipped, it returns an error and leaves the
// previous report untouched; both the CLI and the MCP tool go through here.
func scanDir(ctx context.Context, dir string) (*scanSummary, error) {
	return scanDirWithTimeout(ctx, dir, stage1.DefaultToolTimeout)
}

func scanDirWithTimeout(ctx context.Context, dir string, timeout time.Duration) (*scanSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("scan dir: %w", err)
	}
	out := filepath.Join(dir, ".redgreen", "findings.sarif")
	// Check the daemon once rather than attempting and failing every
	// scanner's image pull when Docker itself is unavailable.
	if err := exec.CommandContext(ctx, "docker", "info").Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s: Docker is required and must be running; check with `docker info`", incompletePrefix(out))
	}
	runner := stage1.NewRunner(
		stage1.NewDocker(),
		stage1.NewCache(dir),
	)
	runner.SetToolTimeout(timeout)
	res, err := runner.Run(ctx, dir)
	if err != nil {
		return nil, err
	}
	if len(res.Skipped) > 0 {
		return nil, incompleteError(out, res.Skipped)
	}

	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return nil, err
	}
	data, err := sarif.Write(res.Findings)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		return nil, err
	}

	unchecked := unlockedManifests(dir)
	for _, m := range unchecked {
		fmt.Fprintf(os.Stderr, "warning: %s has no lockfile, so its dependencies were not checked\n", scrub.Line(m))
	}

	return &scanSummary{
		Findings:  len(res.Findings),
		ToolsRan:  len(res.Ran),
		Path:      out,
		Unchecked: unchecked,
		NotRun:    res.NotApplicable,
	}, nil
}

// incompletePrefix mentions preservation only for an existing report.
func incompletePrefix(out string) string {
	if info, err := os.Stat(out); err == nil && info.Mode().IsRegular() {
		return "scan incomplete, previous report kept"
	}
	return "scan incomplete"
}

// incompleteError names every tool that did not run and why.
func incompleteError(out string, skips []stage1.Skip) error {
	parts := make([]string, 0, len(skips))
	for _, sk := range skips {
		parts = append(parts, fmt.Sprintf("%s did not run: %s", sk.Tool, sk.Reason))
	}
	return fmt.Errorf("%s: %s", incompletePrefix(out), strings.Join(parts, "; "))
}
