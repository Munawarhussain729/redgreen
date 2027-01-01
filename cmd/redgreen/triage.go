package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/adapter/claude"
	"github.com/Munawarhussain729/redgreen/internal/adapter/ollama"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest/store"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
	"github.com/Munawarhussain729/redgreen/internal/triage"
	"github.com/Munawarhussain729/redgreen/internal/usercache"
)

const triagedFile = ".redgreen/triaged.json"

type triagedDoc struct {
	Findings []finding.Finding `json:"findings"`
}

var newClaudeAdapter = func() adapter.CliAdapter { return claude.New() }

var newLocalAdapter = func(host, model string, allowRemote bool) (adapter.CliAdapter, error) {
	return ollama.New(ollama.Config{Host: host, Model: model, AllowRemote: allowRemote})
}

// localTier configures the optional local model that runs before Claude.
type localTier struct {
	Model       string
	Host        string
	AllowRemote bool
}

// triageSummary is the result of one triage run; it doubles as the MCP
// tool's structured output.
type triageSummary struct {
	Total              int      `json:"total"`
	Triaged            int      `json:"triaged"`
	Exploitable        int      `json:"likelyExploitable"`
	Dismissed          int      `json:"dismissed"`
	Untriaged          int      `json:"untriaged"`
	Proven             int      `json:"provenSkipped,omitempty"`
	Escalated          int      `json:"escalated,omitempty"`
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
	proven := ""
	if s.Proven > 0 {
		proven = fmt.Sprintf(" %d already proven and not sent,", s.Proven)
	}
	return fmt.Sprintf("%d findings:%s %d triaged (%d likely exploitable), %d dismissed, %d untriaged -> %s",
		s.Total, proven, s.Triaged, s.Exploitable, s.Dismissed, s.Untriaged, s.Path)
}

const triageUsage = "usage: redgreen triage [--batch-size N] [--max-calls N] [--local-model M [--ollama-host URL] [--allow-remote-ollama]] <dir>"

func runTriage(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	batchSize := fs.Int("batch-size", 5, "number of findings per model call")
	maxCalls := fs.Int("max-calls", 20, "maximum number of model calls")
	localModel := fs.String("local-model", "", "run this Ollama model first; only uncertain or high-severity findings go to Claude")
	ollamaHost := fs.String("ollama-host", ollama.DefaultHost, "Ollama server URL for --local-model")
	allowRemote := fs.Bool("allow-remote-ollama", false, "allow --ollama-host to be a non-loopback address; findings then leave this machine")
	if code, done := parseFlags(fs, triageUsage, args); done {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, triageUsage)
		return 2
	}

	var local *localTier
	if *localModel != "" {
		local = &localTier{Model: *localModel, Host: *ollamaHost, AllowRemote: *allowRemote}
	}
	s, err := triageDir(ctx, fs.Arg(0), *batchSize, *maxCalls, local)
	if err != nil {
		fmt.Fprintln(os.Stderr, "triage:", scrub.Line(err.Error()))
		return 1
	}
	for _, e := range s.Errors {
		fmt.Fprintf(os.Stderr, "triage: %s\n", scrub.Line(e))
	}
	if s.AdapterError != "" {
		fmt.Fprintf(os.Stderr, "triage: %s\n", scrub.Line(s.AdapterError))
	}
	if s.QuotaHit {
		fmt.Fprintln(os.Stderr, "triage: quota or rate limit reached, saved partial results")
	}
	fmt.Println(s.text())
	return 0
}

// triageDir judges dir's findings with the AI adapter and writes
// dir/.redgreen/triaged.json. A non-nil local runs a local model first.
func triageDir(ctx context.Context, dir string, batchSize, maxCalls int, local *localTier) (*triageSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	findings, err := loadFindings(dir)
	if err != nil {
		return nil, err
	}
	if err := markProven(dir, findings); err != nil {
		return nil, err
	}
	if local != nil {
		return triageTiered(ctx, dir, findings, batchSize, maxCalls, local)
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

	workDir, cleanup, err := triage.RedactedCopy(dir, findings)
	if err != nil {
		return nil, fmt.Errorf("redacted copy: %w", err)
	}
	defer cleanup()

	res, err := triage.Run(ctx, aw, findings, triage.Options{
		BatchSize: batchSize,
		MaxCalls:  maxCalls,
		WorkDir:   workDir,
		Verdicts:  verdictCache(),
		Tree:      stage1.TreeKey(dir),
		Model:     "claude",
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

	return summarizeTriage(res, out, aw.hit), nil
}

// triageTiered runs the local model on every finding, then sends the ones it
// is uncertain about, or rates high, to Claude when Claude is available.
// If the local model is unavailable, it fails rather than sending the
// findings to Claude unfiltered.
func triageTiered(ctx context.Context, dir string, findings []finding.Finding, batchSize, maxCalls int, local *localTier) (*triageSummary, error) {
	out := filepath.Join(dir, triagedFile)
	l, err := newLocalAdapter(local.Host, local.Model, local.AllowRemote)
	if err != nil {
		return nil, err
	}
	if err := l.Available(ctx); err != nil {
		return nil, fmt.Errorf("local tier: %w", err)
	}

	claudeCLI := newClaudeAdapter()
	aw := &quotaWatch{CliAdapter: claudeCLI}
	var remote adapter.CliAdapter = aw
	var remoteNote string
	if err := claudeCLI.Available(ctx); err != nil {
		remote = nil
		remoteNote = "escalations skipped, claude unavailable: " + err.Error()
	}

	workDir, cleanup, err := triage.RedactedCopy(dir, findings)
	if err != nil {
		return nil, fmt.Errorf("redacted copy: %w", err)
	}
	defer cleanup()

	res, err := triage.RunTiered(ctx, l, remote, findings, triage.Options{
		BatchSize:   batchSize,
		MaxCalls:    maxCalls,
		WorkDir:     workDir,
		Verdicts:    verdictCache(),
		Tree:        stage1.TreeKey(dir),
		Model:       "ollama:" + local.Model,
		RemoteModel: "claude",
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
	s := summarizeTriage(res, out, aw.hit)
	s.AdapterError = remoteNote
	return s, nil
}

func summarizeTriage(res triage.Result, out string, quotaHit bool) *triageSummary {
	counts := countByStatus(res.Findings)
	s := &triageSummary{
		Total:       len(res.Findings),
		Triaged:     counts.triaged,
		Exploitable: counts.exploitable,
		Dismissed:   counts.dismissed,
		Untriaged:   counts.untriaged,
		Proven:      counts.proven,
		Escalated:   res.Escalated,
		QuotaHit:    quotaHit,
		Path:        out,
	}
	for _, be := range res.Errors {
		s.Errors = append(s.Errors, fmt.Sprintf("batch %d failed: %v", be.Batch, be.Err))
	}
	return s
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

// verdictCache keeps AI verdicts in redgreen's user cache. It is never read
// from the scanned project, where a committed file could dismiss a finding.
// Without a user cache directory, verdicts are simply not reused.
func verdictCache() *triage.VerdictCache {
	root, err := usercache.Root()
	if err != nil {
		return nil
	}
	return triage.NewVerdictCache(filepath.Join(root, "triage-verdicts"))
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

// markProven marks the findings the proof step confirmed, so triage leaves
// them alone.
func markProven(dir string, findings []finding.Finding) error {
	records, err := store.Load(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	confirmed := map[string]bool{}
	for _, rec := range records {
		if rec.Result.Verdict == proof.VerdictConfirmed {
			confirmed[rec.Result.FindingID] = true
		}
	}
	for i := range findings {
		if confirmed[findings[i].ID] {
			findings[i].Status = finding.StatusConfirmed
			findings[i].Proof = &finding.Proof{Verdict: string(proof.VerdictConfirmed)}
		}
	}
	return nil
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
	data = append(data, '\n')
	if err := os.WriteFile(out, data, 0o644); err != nil {
		return err
	}
	return recordTriage(dir, data)
}

type statusCounts struct {
	triaged     int
	exploitable int
	dismissed   int
	untriaged   int
	proven      int
}

func countByStatus(findings []finding.Finding) statusCounts {
	var c statusCounts
	for _, f := range findings {
		if f.Proof != nil && f.Proof.Verdict == string(proof.VerdictConfirmed) {
			c.proven++
			continue
		}
		switch f.Status {
		case finding.StatusDismissed:
			c.dismissed++
			c.triaged++
		default:
			// a proof alone is not a triage verdict
			if f.Status != finding.StatusTriaged && f.Triage == nil {
				c.untriaged++
				continue
			}
			c.triaged++
			if f.Triage != nil && f.Triage.Exploitable {
				c.exploitable++
			}
		}
	}
	return c
}
