package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/adapter/claude"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/triage"
)

const triagedFile = ".redgreen/triaged.json"

type triagedDoc struct {
	Findings []finding.Finding `json:"findings"`
}

var newClaudeAdapter = func() adapter.CliAdapter { return claude.New() }

func runTriage(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	batchSize := fs.Int("batch-size", 5, "number of findings per model call")
	maxCalls := fs.Int("max-calls", 20, "maximum number of model calls")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: redgreen triage [--batch-size N] [--max-calls N] <dir>")
		return 2
	}
	dir := fs.Arg(0)

	findings, err := loadFindings(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "triage:", err)
		return 1
	}

	a := newClaudeAdapter()
	aw := &quotaWatch{CliAdapter: a}
	if err := a.Available(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "triage: %v\n", err)
		if err := saveTriaged(dir, findings); err != nil {
			fmt.Fprintln(os.Stderr, "triage:", err)
			return 1
		}
		fmt.Printf("0/%d findings triaged (adapter unavailable) -> %s\n", len(findings), filepath.Join(dir, triagedFile))
		return 0
	}

	res, err := triage.Run(ctx, aw, findings, triage.Options{
		BatchSize: *batchSize,
		MaxCalls:  *maxCalls,
		WorkDir:   dir,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "triage:", err)
		return 1
	}

	if err := saveTriaged(dir, res.Findings); err != nil {
		fmt.Fprintln(os.Stderr, "triage:", err)
		return 1
	}

	for _, batchErr := range res.Errors {
		fmt.Fprintf(os.Stderr, "triage: batch %d failed: %v\n", batchErr.Batch, batchErr.Err)
	}
	counts := countByStatus(res.Findings)
	out := filepath.Join(dir, triagedFile)
	if aw.hit {
		fmt.Fprintln(os.Stderr, "triage: quota or rate limit reached, saved partial results")
	}
	fmt.Printf("%d findings: %d triaged, %d confirmed, %d dismissed, %d untriaged -> %s\n",
		len(res.Findings), counts.triaged, counts.confirmed, counts.dismissed, counts.untriaged, out)
	return 0
}

type quotaWatch struct {
	adapter.CliAdapter
	hit bool
}

func (w *quotaWatch) Run(ctx context.Context, req adapter.Request) (adapter.Response, error) {
	resp, err := w.CliAdapter.Run(ctx, req)
	if errors.Is(err, adapter.ErrQuota) {
		w.hit = true
	}
	return resp, err
}

func loadFindings(dir string) ([]finding.Finding, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".redgreen", "findings.sarif"))
	if err != nil {
		return nil, err
	}
	findings, err := sarif.Parse(data)
	if err != nil {
		return nil, err
	}
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = stage1.Fingerprint(findings[i])
		}
	}
	return findings, nil
}

func saveTriaged(dir string, findings []finding.Finding) error {
	out := filepath.Join(dir, triagedFile)
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(triagedDoc{Findings: findings}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(data, '\n'), 0o644)
}

type statusCounts struct {
	triaged   int
	confirmed int
	dismissed int
	untriaged int
}

func countByStatus(findings []finding.Finding) statusCounts {
	var c statusCounts
	for _, f := range findings {
		switch f.Status {
		case finding.StatusDismissed:
			c.dismissed++
			c.triaged++
		case finding.StatusConfirmed:
			c.confirmed++
			c.triaged++
		case finding.StatusTriaged:
			c.triaged++
		default:
			c.untriaged++
		}
	}
	return c
}
