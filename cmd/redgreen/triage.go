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
	"github.com/Munawarhussain729/redgreen/internal/statedir"
	"github.com/Munawarhussain729/redgreen/internal/triage"
)

const triagedFile = ".redgreen/triaged.json"

type triagedDoc struct {
	Findings []finding.Finding `json:"findings"`
}

var newClaudeAdapter = func() adapter.CliAdapter { return claude.New() }

// triageSummary is the result of one triage run; it doubles as the MCP
// tool's structured output.
type triageSummary struct {
	Total              int      `json:"total"`
	Triaged            int      `json:"triaged"`
	Confirmed          int      `json:"confirmed"`
	Dismissed          int      `json:"dismissed"`
	Untriaged          int      `json:"untriaged"`
	AdapterUnavailable bool     `json:"adapterUnavailable,omitempty"`
	AdapterError       string   `json:"adapterError,omitempty"`
	QuotaHit           bool     `json:"quotaHit,omitempty"`
	Errors             []string `json:"errors,omitempty"`
	Path               string   `json:"path"`
}

func (s *triageSummary) text() string {
	if s.AdapterUnavailable {
		return fmt.Sprintf("0/%d findings triaged (adapter unavailable) -> %s", s.Total, s.Path)
	}
	return fmt.Sprintf("%d findings: %d triaged, %d confirmed, %d dismissed, %d untriaged -> %s",
		s.Total, s.Triaged, s.Confirmed, s.Dismissed, s.Untriaged, s.Path)
}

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

	s, err := triageDir(ctx, fs.Arg(0), *batchSize, *maxCalls)
	if err != nil {
		fmt.Fprintln(os.Stderr, "triage:", err)
		return 1
	}
	for _, e := range s.Errors {
		fmt.Fprintf(os.Stderr, "triage: %s\n", e)
	}
	if s.AdapterError != "" {
		fmt.Fprintf(os.Stderr, "triage: %s\n", s.AdapterError)
	}
	if s.QuotaHit {
		fmt.Fprintln(os.Stderr, "triage: quota or rate limit reached, saved partial results")
	}
	fmt.Println(s.text())
	return 0
}

// triageDir judges dir's findings with the AI adapter and writes
// dir/.redgreen/triaged.json.
func triageDir(ctx context.Context, dir string, batchSize, maxCalls int) (*triageSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	findings, err := loadFindings(dir)
	if err != nil {
		return nil, err
	}
	out := filepath.Join(dir, triagedFile)

	a := newClaudeAdapter()
	aw := &quotaWatch{CliAdapter: a}
	if err := a.Available(ctx); err != nil {
		if err := saveTriaged(dir, findings); err != nil {
			return nil, err
		}
		return &triageSummary{
			Total:              len(findings),
			Untriaged:          len(findings),
			AdapterUnavailable: true,
			AdapterError:       err.Error(),
			Path:               out,
		}, nil
	}

	res, err := triage.Run(ctx, aw, findings, triage.Options{
		BatchSize: batchSize,
		MaxCalls:  maxCalls,
		WorkDir:   dir,
		Context: func(f finding.Finding) string {
			return triage.SourceContextWithFindings(dir, f, findings)
		},
	})
	if err != nil {
		return nil, err
	}
	if err := saveTriaged(dir, res.Findings); err != nil {
		return nil, err
	}

	counts := countByStatus(res.Findings)
	s := &triageSummary{
		Total:     len(res.Findings),
		Triaged:   counts.triaged,
		Confirmed: counts.confirmed,
		Dismissed: counts.dismissed,
		Untriaged: counts.untriaged,
		QuotaHit:  aw.hit,
		Path:      out,
	}
	for _, be := range res.Errors {
		s.Errors = append(s.Errors, fmt.Sprintf("batch %d failed: %v", be.Batch, be.Err))
	}
	return s, nil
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
