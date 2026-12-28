package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: redgreen scan <dir>")
		return 2
	}
	s, err := scanDir(ctx, args[0])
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
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	res, err := stage1.NewRunner(
		stage1.NewDocker(),
		stage1.NewCache(dir),
	).Run(ctx, dir)
	if err != nil {
		return nil, err
	}
	if len(res.Skipped) > 0 {
		return nil, incompleteError(res.Skipped)
	}

	out := filepath.Join(dir, ".redgreen", "findings.sarif")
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

// incompleteError names every tool that did not run and why.
func incompleteError(skips []stage1.Skip) error {
	parts := make([]string, 0, len(skips))
	for _, sk := range skips {
		parts = append(parts, fmt.Sprintf("%s did not run: %s", sk.Tool, sk.Reason))
	}
	return fmt.Errorf("scan incomplete, previous report kept: %s", strings.Join(parts, "; "))
}
