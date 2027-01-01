package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/baseline"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

const (
	idA = "0123456789abcdef0123456789abcdef"
	idB = "1123456789abcdef0123456789abcdef"
	idC = "2123456789abcdef0123456789abcdef"
	idD = "3123456789abcdef0123456789abcdef"
)

func mkFinding(id, path string, line int, verdict string) finding.Finding {
	f := finding.Finding{
		ID:       id,
		RuleID:   "rule." + id[:4],
		Message:  "message for " + id[:4],
		Location: finding.Location{Path: path, StartLine: line},
	}
	if verdict != "" {
		f.Proof = &finding.Proof{Verdict: verdict, Oracle: "pattern", Evidence: "evidence " + id[:4]}
	}
	return f
}

func TestDecideWithoutBaselineEveryUnrefutedFindingIsNew(t *testing.T) {
	findings := []finding.Finding{
		mkFinding(idA, "a.env", 1, ""),
		mkFinding(idB, "b.env", 2, string(proof.VerdictRefuted)),
		mkFinding(idC, "c.env", 3, string(proof.VerdictConfirmed)),
	}
	s := decide(findings, nil, nil, false)
	if s.Pass {
		t.Fatal("check passed with new findings")
	}
	if s.New != 2 || s.Refuted != 1 || s.Baselined != 0 {
		t.Fatalf("counts new=%d refuted=%d baselined=%d", s.New, s.Refuted, s.Baselined)
	}
	got := map[string]bool{}
	for _, f := range s.Failures {
		got[f.FindingID] = true
		if f.Reason != "new finding" {
			t.Errorf("reason = %q", f.Reason)
		}
	}
	if !got[idA] || !got[idC] || got[idB] {
		t.Errorf("failures = %v, want A and C only", got)
	}
}

func TestDecideBaselinedAndSuppressedPass(t *testing.T) {
	base := &baseline.File{
		Version:  baseline.Version,
		Findings: []baseline.Finding{{ID: idA, Rule: "r", Path: "a.env"}},
		Suppress: []baseline.Suppression{{ID: idB, Reason: "accepted"}},
	}
	findings := []finding.Finding{mkFinding(idA, "a.env", 1, ""), mkFinding(idB, "b.env", 2, "")}
	s := decide(findings, base, nil, false)
	if !s.Pass || s.Baselined != 1 || s.Suppressed != 1 || len(s.Failures) != 0 {
		t.Fatalf("summary = %+v", s)
	}
}

func TestDecideRedTestOutsideBaselineFails(t *testing.T) {
	base := &baseline.File{
		Version:  baseline.Version,
		Findings: []baseline.Finding{{ID: idA, Rule: "r", Path: "a.env"}},
	}
	states := []locktest.Saved{
		{FindingID: idA, Path: ".redgreen/tests/a.sh", State: locktest.StateRed},
		{FindingID: idD, Path: ".redgreen/tests/d.sh", State: locktest.StateRed},
		{FindingID: idC, Path: ".redgreen/tests/c.sh", State: locktest.StateGreen},
	}
	s := decide(nil, base, states, true)
	if s.Pass {
		t.Fatal("check passed with a red test for an unaccepted finding")
	}
	if len(s.Failures) != 1 {
		t.Fatalf("failures = %+v, want only the uncovered red test", s.Failures)
	}
	f := s.Failures[0]
	if f.FindingID != idD || f.Test != ".redgreen/tests/d.sh" || f.Reason != "saved test still red" {
		t.Errorf("failure = %+v", f)
	}
	if s.Red != 1 || !s.Verified {
		t.Errorf("red=%d verified=%v", s.Red, s.Verified)
	}
}

func TestDecideRedTestForNewFindingIsOneFailure(t *testing.T) {
	findings := []finding.Finding{mkFinding(idB, "b.env", 7, string(proof.VerdictConfirmed))}
	states := []locktest.Saved{{FindingID: idB, Path: ".redgreen/tests/b.sh", State: locktest.StateRed}}
	s := decide(findings, nil, states, true)
	if len(s.Failures) != 1 {
		t.Fatalf("failures = %+v, want one", s.Failures)
	}
	f := s.Failures[0]
	if f.File != "b.env" || f.Line != 7 || f.Verdict != "confirmed" || f.Test != ".redgreen/tests/b.sh" {
		t.Errorf("failure lacks location, verdict or test: %+v", f)
	}
	if f.Evidence == "" {
		t.Error("failure has no evidence")
	}
}

func TestDecideGreenOrUnverifiedTestsDoNotFail(t *testing.T) {
	states := []locktest.Saved{{FindingID: idD, Path: ".redgreen/tests/d.sh", State: locktest.StateGreen}}
	if s := decide(nil, nil, states, true); !s.Pass {
		t.Fatalf("green test failed the check: %+v", s.Failures)
	}
	// with --no-verify the red states are not consulted at all
	red := []locktest.Saved{{FindingID: idD, Path: ".redgreen/tests/d.sh", State: locktest.StateRed}}
	if s := decide(nil, nil, red, false); !s.Pass || s.Verified {
		t.Fatalf("unverified run used test states: %+v", s)
	}
}

func TestVerifyForCheckRefusesTestsWithoutState(t *testing.T) {
	dir := t.TempDir()
	tests := filepath.Join(dir, ".redgreen", "tests")
	if err := os.MkdirAll(tests, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tests, "a.sh"), []byte("exit 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := verifyForCheck(context.Background(), dir, true)
	if err == nil || !strings.Contains(err.Error(), "status.json") {
		t.Fatalf("tests without status.json: err = %v", err)
	}
	if _, err := verifyForCheck(context.Background(), dir, false); err != nil {
		t.Errorf("--no-verify still read the tests: %v", err)
	}
}

func TestVerifyForCheckFreshCheckoutHasNothingToRun(t *testing.T) {
	states, err := verifyForCheck(context.Background(), t.TempDir(), true)
	if err != nil || states != nil {
		t.Fatalf("no .redgreen at all: states=%v err=%v", states, err)
	}
}

func TestCheckWithoutScannersWritesNothing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	if _, err := checkDir(context.Background(), dir, true); err == nil {
		t.Fatal("check with no scanners returned nil error")
	}
	for _, p := range []string{".redgreen/report.md", ".redgreen/report.sarif", baseline.FileName} {
		if _, err := os.Stat(filepath.Join(dir, p)); !os.IsNotExist(err) {
			t.Errorf("%s written by a check that could not complete", p)
		}
	}
}

func TestCheckRejectsBadBaselineBeforeScanning(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	bad := `{"version":1,"findings":[],"suppress":[{"id":"` + idA + `","reason":""}]}`
	if err := os.WriteFile(filepath.Join(dir, baseline.FileName), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := checkDir(context.Background(), dir, true)
	if err == nil || !strings.Contains(err.Error(), "baseline") {
		t.Fatalf("bad baseline: err = %v", err)
	}
	if code := runCheck(context.Background(), []string{dir}); code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
}

func TestBaselineWithoutScannersWritesNothing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	if _, err := baselineDir(context.Background(), dir); err == nil {
		t.Fatal("baseline with no scanners returned nil error")
	}
	if _, err := os.Stat(baseline.Path(dir)); !os.IsNotExist(err) {
		t.Fatalf("baseline written without a complete scan: %v", err)
	}
}

func TestBaselineRuntimeErrorExitsOne(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if code := runBaseline(context.Background(), []string{t.TempDir()}); code != 1 {
		t.Errorf("baseline without scanners exited %d, want 1", code)
	}
}

func TestCheckUsageErrorsExitTwo(t *testing.T) {
	ctx := context.Background()
	for _, args := range [][]string{nil, {"--bogus", "."}, {".", "."}, {"--no-verify"}} {
		if code := runCheck(ctx, args); code != 2 {
			t.Errorf("runCheck(%v) = %d, want 2", args, code)
		}
	}
	if code := runBaseline(ctx, nil); code != 2 {
		t.Errorf("runBaseline() = %d, want 2", code)
	}
}

func TestRedIssuesCarryFileAndEvidence(t *testing.T) {
	findings := []finding.Finding{mkFinding(idA, "src/app.js", 12, string(proof.VerdictConfirmed))}
	states := []locktest.Saved{
		{FindingID: idA, Path: ".redgreen/tests/a.sh", State: locktest.StateRed},
		{FindingID: idB, Path: ".redgreen/tests/b.sh", State: locktest.StateGreen},
	}
	got := redIssues(findings, states)
	if len(got) != 1 {
		t.Fatalf("red issues = %+v, want one", got)
	}
	iss := got[0]
	if iss.File != "src/app.js" || iss.Line != 12 || iss.Evidence == "" || iss.Test != ".redgreen/tests/a.sh" {
		t.Errorf("issue = %+v", iss)
	}
}

func TestMCPCheckIsGatedByAllowVerify(t *testing.T) {
	has := func(tools []string) bool {
		for _, n := range tools {
			if n == "redgreen_check" {
				return true
			}
		}
		return false
	}
	names := func(allowVerify bool) []string {
		var out []string
		for _, tool := range mcpTools(false, allowVerify, stage1.DefaultToolTimeout, locktest.DefaultTestTimeout) {
			out = append(out, tool.Name)
		}
		return out
	}
	if has(names(false)) {
		t.Error("redgreen_check served without --allow-verify")
	}
	if !has(names(true)) {
		t.Error("redgreen_check missing with --allow-verify")
	}
}

func TestPrintCheckListsFailuresWithLocation(t *testing.T) {
	s := &checkSummary{
		Pass: false,
		Failures: []Issue{{
			Reason: "new finding", FindingID: idA, Rule: "gitleaks.aws", File: "config.env",
			Line: 4, Verdict: "confirmed", Evidence: "AWS_KEY=[REDACTED]",
		}},
	}
	var b strings.Builder
	printCheck(&b, s)
	out := b.String()
	for _, want := range []string{"FAIL", "config.env:4", "gitleaks.aws", "confirmed", "AWS_KEY=[REDACTED]", "new finding"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckRejectsInvalidScannerTimeout(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--scanner-timeout=0s", dir}, {"--scanner-timeout", "-1m", dir}, {"--scanner-timeout=later", dir}, {dir, "--scanner-timeout"},
	} {
		if code := runCheck(context.Background(), args); code != 2 {
			t.Errorf("check %q = %d, want usage error 2", args, code)
		}
	}
	for name, run := range map[string]func(context.Context, []string) int{"scan": runScan, "baseline": runBaseline} {
		if code := run(context.Background(), []string{"--scanner-timeout=0s", dir}); code != 2 {
			t.Errorf("%s with a zero timeout = %d, want usage error 2", name, code)
		}
	}
	if code := runMCP(context.Background(), []string{"--scanner-timeout=0s"}); code != 2 {
		t.Errorf("mcp with a zero timeout = %d, want usage error 2", code)
	}
}

func TestTestTimeoutFlagIsValidated(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--test-timeout=0s", dir}, {"--test-timeout", "-1m", dir}, {"--test-timeout=later", dir}, {dir, "--test-timeout"},
	} {
		if code := runCheck(context.Background(), args); code != 2 {
			t.Errorf("check %q = %d, want usage error 2", args, code)
		}
		if code := runLock(context.Background(), args); code != 2 {
			t.Errorf("lock %q = %d, want usage error 2", args, code)
		}
	}
	if code := runMCP(context.Background(), []string{"--test-timeout=0s"}); code != 2 {
		t.Errorf("mcp with a zero test timeout = %d, want usage error 2", code)
	}
}
