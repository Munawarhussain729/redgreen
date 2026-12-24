package proof

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

const (
	findingsFile = ".redgreen/findings.sarif"
	proofsFile   = ".redgreen/proofs.json"

	// defaultWorkers bounds how many oracles read project files at once.
	// Oracle work is a handful of file reads, so a small fixed pool is
	// enough and keeps behaviour predictable on huge finding lists.
	defaultWorkers = 4
)

// Report is the outcome of one prove run.
type Report struct {
	Results      []Result          // one per finding, same order as the input
	Findings     []finding.Finding // with Status updated to confirmed where proven
	Confirmed    int
	Refuted      int
	Inconclusive int
}

// proofRecord pairs a result with the finding it judged so downstream
// stages see the confirmed status without re-reading findings.sarif.
type proofRecord struct {
	Finding finding.Finding `json:"finding"`
	Result  Result          `json:"result"`
}

type proofsDoc struct {
	Results []proofRecord `json:"results"`
}

// Runner applies oracles to a stage-1 report. Findings are tried against
// the oracles in order and the first one that supports a finding judges
// it; findings nobody supports stay inconclusive and are never marked
// confirmed.
type Runner struct {
	oracles []Oracle
	workers int
}

// Oracles returns the built-in oracles in the order they are tried.
func Oracles() []Oracle {
	return []Oracle{secretOracle{}, depOracle{}, configOracle{}, suspectOracle{}, patternOracle{}}
}

func NewRunner(oracles []Oracle) *Runner {
	return &Runner{oracles: oracles, workers: defaultWorkers}
}

// Run loads dir/.redgreen/findings.sarif, proves every finding and
// writes dir/.redgreen/proofs.json.
func (r *Runner) Run(ctx context.Context, dir string) (*Report, error) {
	data, err := os.ReadFile(filepath.Join(dir, findingsFile))
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	fs, err := sarif.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse findings: %w", err)
	}
	// The SARIF does not carry finding IDs; recompute the fingerprints
	// stage 1 assigned so results correlate with the report.
	for i := range fs {
		if fs[i].ID == "" {
			fs[i].ID = stage1.Fingerprint(fs[i])
		}
	}

	results := make([]Result, len(fs))
	workers := r.workers
	if workers < 1 {
		workers = defaultWorkers
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range fs {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return nil, ctx.Err()
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = r.proveOne(ctx, dir, fs[i])
		}(i)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rep := &Report{Results: results, Findings: fs}
	records := make([]proofRecord, len(fs))
	for i := range fs {
		switch results[i].Verdict {
		case VerdictConfirmed:
			fs[i].Status = finding.StatusConfirmed
			rep.Confirmed++
		case VerdictRefuted:
			rep.Refuted++
		default:
			rep.Inconclusive++
		}
		records[i] = proofRecord{Finding: fs[i], Result: results[i]}
	}

	if err := writeProofs(dir, records); err != nil {
		return nil, err
	}
	return rep, nil
}

// proveOne runs the first oracle that supports the finding. An oracle
// error means it broke, so the finding is marked inconclusive with the
// failure as evidence rather than silently confirmed or refuted.
func (r *Runner) proveOne(ctx context.Context, dir string, f finding.Finding) Result {
	for _, o := range r.oracles {
		if !o.Supports(f) {
			continue
		}
		res, err := o.Prove(ctx, dir, f)
		if err != nil {
			return Result{
				FindingID: f.ID,
				Oracle:    o.Name(),
				Verdict:   VerdictInconclusive,
				Evidence:  fmt.Sprintf("oracle %s failed: %v", o.Name(), err),
			}
		}
		if res.FindingID == "" {
			res.FindingID = f.ID
		}
		if res.Oracle == "" {
			res.Oracle = o.Name()
		}
		return res
	}
	return Result{
		FindingID: f.ID,
		Verdict:   VerdictInconclusive,
		Evidence:  "no oracle supports this finding",
	}
}

func writeProofs(dir string, records []proofRecord) error {
	out := filepath.Join(dir, proofsFile)
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(proofsDoc{Results: records}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal proofs: %w", err)
	}
	return os.WriteFile(out, append(data, '\n'), 0o644)
}
