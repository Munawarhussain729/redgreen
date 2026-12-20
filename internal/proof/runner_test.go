package proof

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

// fakeOracle supports findings whose rule carries its marker and returns
// a fixed verdict.
type fakeOracle struct {
	name    string
	support string
	verdict Verdict
	err     error
}

func (o fakeOracle) Name() string { return o.name }
func (o fakeOracle) Supports(f finding.Finding) bool {
	return strings.Contains(f.RuleID, o.support)
}
func (o fakeOracle) Prove(_ context.Context, _ string, f finding.Finding) (Result, error) {
	if o.err != nil {
		return Result{}, o.err
	}
	return Result{FindingID: f.ID, Oracle: o.name, Verdict: o.verdict, Evidence: "fake"}, nil
}

// concOracle tracks peak parallelism to prove the worker bound holds.
type concOracle struct {
	cur, peak *atomic.Int32
}

func (o concOracle) Name() string                    { return "conc" }
func (o concOracle) Supports(f finding.Finding) bool { return true }
func (o concOracle) Prove(_ context.Context, _ string, f finding.Finding) (Result, error) {
	n := o.cur.Add(1)
	for {
		p := o.peak.Load()
		if n <= p || o.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(2 * time.Millisecond)
	o.cur.Add(-1)
	return Result{FindingID: f.ID, Oracle: o.Name(), Verdict: VerdictConfirmed}, nil
}

func writeFindings(t *testing.T, dir string, fs []finding.Finding) {
	t.Helper()
	data, err := sarif.Write(fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, findingsFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readProofs(t *testing.T, dir string) proofsDoc {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, proofsFile))
	if err != nil {
		t.Fatal(err)
	}
	var doc proofsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestRunnerVerdicts(t *testing.T) {
	dir := t.TempDir()
	fs := []finding.Finding{
		{Tool: "a", RuleID: "CONFIRM-1", Message: "m", Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "x", StartLine: 1}},
		{Tool: "a", RuleID: "REFUTE-1", Message: "m", Severity: finding.SeverityLow,
			Location: finding.Location{Path: "y", StartLine: 2}},
		{Tool: "a", RuleID: "OTHER", Message: "m", Severity: finding.SeverityMedium,
			Location: finding.Location{Path: "z", StartLine: 3}},
	}
	writeFindings(t, dir, fs)

	r := NewRunner([]Oracle{
		fakeOracle{name: "c", support: "CONFIRM", verdict: VerdictConfirmed},
		fakeOracle{name: "r", support: "REFUTE", verdict: VerdictRefuted},
	})
	rep, err := r.Run(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Confirmed != 1 || rep.Refuted != 1 || rep.Inconclusive != 1 {
		t.Fatalf("counts = %d/%d/%d", rep.Confirmed, rep.Refuted, rep.Inconclusive)
	}

	doc := readProofs(t, dir)
	if len(doc.Results) != 3 {
		t.Fatalf("proofs.json has %d results", len(doc.Results))
	}
	got := map[Verdict]int{}
	for _, rec := range doc.Results {
		got[rec.Result.Verdict]++
		if rec.Result.FindingID != stage1.Fingerprint(rec.Finding) {
			t.Errorf("result id %q does not match the finding fingerprint", rec.Result.FindingID)
		}
	}
	if got[VerdictConfirmed] != 1 || got[VerdictRefuted] != 1 || got[VerdictInconclusive] != 1 {
		t.Fatalf("verdicts = %v", got)
	}
	// the confirmed finding is marked; the others are untouched
	if doc.Results[0].Finding.Status != finding.StatusConfirmed {
		t.Fatalf("confirmed finding status = %s", doc.Results[0].Finding.Status)
	}
	if doc.Results[2].Finding.Status == finding.StatusConfirmed {
		t.Fatal("unsupported finding was marked confirmed")
	}
}

func TestRunnerFirstOracleWins(t *testing.T) {
	dir := t.TempDir()
	fs := []finding.Finding{{Tool: "a", RuleID: "X", Message: "m",
		Location: finding.Location{Path: "x", StartLine: 1}}}
	writeFindings(t, dir, fs)

	r := NewRunner([]Oracle{
		fakeOracle{name: "first", support: "X", verdict: VerdictConfirmed},
		fakeOracle{name: "second", support: "X", verdict: VerdictRefuted},
	})
	rep, err := r.Run(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Oracle != "first" || rep.Results[0].Verdict != VerdictConfirmed {
		t.Fatalf("result = %+v", rep.Results[0])
	}
}

func TestRunnerOracleErrorIsInconclusive(t *testing.T) {
	dir := t.TempDir()
	fs := []finding.Finding{{Tool: "a", RuleID: "X", Message: "m",
		Location: finding.Location{Path: "x", StartLine: 1}}}
	writeFindings(t, dir, fs)

	r := NewRunner([]Oracle{
		fakeOracle{name: "bad", support: "X", err: errors.New("boom")},
	})
	rep, err := r.Run(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.Verdict != VerdictInconclusive || res.Oracle != "bad" || !strings.Contains(res.Evidence, "boom") {
		t.Fatalf("result = %+v", res)
	}
	if rep.Findings[0].Status == finding.StatusConfirmed {
		t.Fatal("errored finding marked confirmed")
	}
}

func TestRunnerBoundedConcurrency(t *testing.T) {
	dir := t.TempDir()
	fs := make([]finding.Finding, 12)
	for i := range fs {
		fs[i] = finding.Finding{Tool: "a", RuleID: "X", Message: "m",
			Location: finding.Location{Path: "x", StartLine: i + 1}}
	}
	writeFindings(t, dir, fs)

	var cur, peak atomic.Int32
	r := NewRunner([]Oracle{concOracle{cur: &cur, peak: &peak}})
	if _, err := r.Run(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if got := peak.Load(); got > int32(r.workers) {
		t.Fatalf("peak concurrency %d exceeded worker bound %d", got, r.workers)
	}
}

func TestRunnerCancelled(t *testing.T) {
	dir := t.TempDir()
	fs := []finding.Finding{{Tool: "a", RuleID: "X", Message: "m",
		Location: finding.Location{Path: "x", StartLine: 1}}}
	writeFindings(t, dir, fs)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := NewRunner([]Oracle{fakeOracle{name: "c", support: "X", verdict: VerdictConfirmed}})
	if _, err := r.Run(ctx, dir); err == nil {
		t.Fatal("expected cancellation error")
	}
	if _, err := os.Stat(filepath.Join(dir, proofsFile)); !os.IsNotExist(err) {
		t.Fatal("proofs.json written despite cancellation")
	}
}

func TestRunnerMissingFindings(t *testing.T) {
	r := NewRunner(Oracles())
	if _, err := r.Run(context.Background(), t.TempDir()); err == nil {
		t.Fatal("expected error for missing findings.sarif")
	}
}
