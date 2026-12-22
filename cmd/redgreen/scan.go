package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

// skipInfo is one scanner that produced no findings, with the reason.
type skipInfo struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
}

// scanSummary is the result of one scan; it doubles as the MCP tool's
// structured output.
type scanSummary struct {
	Findings int        `json:"findings"`
	ToolsRan int        `json:"toolsRan"`
	Skipped  []skipInfo `json:"skipped,omitempty"`
	Path     string     `json:"path"`
}

func (s *scanSummary) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d findings (%d tools ran) -> %s", s.Findings, s.ToolsRan, s.Path)
	for _, sk := range s.Skipped {
		fmt.Fprintf(&b, "\nskipped %s: %s", sk.Tool, sk.Reason)
	}
	return b.String()
}

func runScan(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: redgreen scan <dir>")
		return 2
	}
	s, err := scanDir(ctx, args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// scanDir runs the scanners and writes dir/.redgreen/findings.sarif.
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

	s := &scanSummary{
		Findings: len(res.Findings),
		ToolsRan: len(res.Ran),
		Path:     out,
	}
	for _, sk := range res.Skipped {
		s.Skipped = append(s.Skipped, skipInfo{Tool: sk.Tool, Reason: sk.Reason})
	}
	return s, nil
}
