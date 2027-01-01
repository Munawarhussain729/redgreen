package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/baseline"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/fingerprint"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

const (
	testsDirRel      = ".redgreen/tests"
	stateFileRel     = ".redgreen/tests/status.json"
	maxEvidenceRunes = 200
	reasonNewFinding = "new finding"
	reasonStillRed   = "saved test still red"
	reasonNewAndRed  = "new finding; saved test still red"
	unprovenVerdict  = "unproven"
	checkUsage       = "usage: redgreen check [--no-verify] [--scanner-timeout duration] [--test-timeout duration] <dir>"
)

// Issue is one thing that is still wrong: a finding that is new, or a saved
// test that is still red. It is the element of the structured output.
type Issue struct {
	Reason    string `json:"reason"`
	FindingID string `json:"findingId"`
	Rule      string `json:"rule,omitempty"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	Verdict   string `json:"verdict,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
	Test      string `json:"test,omitempty"`
}

// checkSummary is the result of one check; it doubles as the MCP tool's
// structured output. Pass is false while Failures is not empty.
type checkSummary struct {
	Pass         bool    `json:"pass"`
	Verified     bool    `json:"verified"`
	Findings     int     `json:"findings"`
	Baselined    int     `json:"baselined"`
	Suppressed   int     `json:"suppressed"`
	Refuted      int     `json:"refuted"`
	New          int     `json:"new"`
	Red          int     `json:"red"`
	Failures     []Issue `json:"failures"`
	MarkdownPath string  `json:"markdownPath"`
	SARIFPath    string  `json:"sarifPath"`
}

func runCheck(ctx context.Context, args []string) int {
	verify := true
	timeout := stage1.DefaultToolTimeout
	testTimeout := locktest.DefaultTestTimeout
	dir := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-verify":
			verify = false
		case a == "--test-timeout" || strings.HasPrefix(a, "--test-timeout="):
			value, ok := strings.CutPrefix(a, "--test-timeout=")
			if !ok && i+1 < len(args) {
				i++
				value = args[i]
			}
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 {
				fmt.Fprintln(os.Stderr, "check: --test-timeout needs a positive duration such as 30s")
				return 2
			}
			testTimeout = d
		case a == "--scanner-timeout" || strings.HasPrefix(a, "--scanner-timeout="):
			value, ok := strings.CutPrefix(a, "--scanner-timeout=")
			if !ok && i+1 < len(args) {
				i++
				value = args[i]
			}
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 {
				fmt.Fprintln(os.Stderr, "check: --scanner-timeout needs a positive duration such as 20m")
				return 2
			}
			timeout = d
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "check: unknown flag %s\n", a)
			return 2
		case dir != "":
			fmt.Fprintln(os.Stderr, checkUsage)
			return 2
		default:
			dir = a
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, checkUsage)
		return 2
	}

	if verify {
		warnSavedTests(os.Stderr, dir, "pass --no-verify")
	}
	s, err := checkDirWithTimeout(ctx, dir, verify, timeout, testTimeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check:", scrub.Line(err.Error()))
		return 2
	}
	printCheck(os.Stdout, s)
	if !s.Pass {
		return 1
	}
	return 0
}

// checkDir scans, proves and (when verify is set) re-runs the saved tests,
// then judges the findings against the baseline. Any step that cannot
// complete returns an error, which the CLI maps to exit 2: a baseline never
// passes a check that did not run.
func checkDir(ctx context.Context, dir string, verify bool) (*checkSummary, error) {
	return checkDirWithTimeout(ctx, dir, verify, stage1.DefaultToolTimeout, locktest.DefaultTestTimeout)
}

// checkDirWithTimeout is checkDir with a time limit for each scanner and each
// saved test.
func checkDirWithTimeout(ctx context.Context, dir string, verify bool, timeout, testTimeout time.Duration) (*checkSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	base, err := baseline.Load(dir)
	if err != nil {
		return nil, err
	}
	if _, err := scanDirWithTimeout(ctx, dir, timeout); err != nil {
		return nil, err
	}
	if _, err := proveDir(ctx, dir); err != nil {
		return nil, err
	}
	states, err := verifyForCheckWithTimeout(ctx, dir, verify, testTimeout)
	if err != nil {
		return nil, err
	}
	findings, rep, err := writeReport(dir, false)
	if err != nil {
		return nil, err
	}

	s := decide(findings, base, states, verify)
	s.MarkdownPath = rep.MarkdownPath
	s.SARIFPath = rep.SARIFPath
	return s, nil
}

// verifyForCheck re-runs the saved tests. With no tests on record it returns
// nothing. Tests on disk without status.json are an error: nothing says which
// finding each one covers, so the check could not judge them.
func verifyForCheck(ctx context.Context, dir string, verify bool) ([]locktest.Saved, error) {
	return verifyForCheckWithTimeout(ctx, dir, verify, locktest.DefaultTestTimeout)
}

func verifyForCheckWithTimeout(ctx context.Context, dir string, verify bool, testTimeout time.Duration) ([]locktest.Saved, error) {
	if !verify {
		return nil, nil
	}
	_, err := os.Stat(filepath.Join(dir, stateFileRel))
	if errors.Is(err, fs.ErrNotExist) {
		has, err := hasTestFiles(dir)
		if err != nil {
			return nil, err
		}
		if has {
			return nil, fmt.Errorf("%s has tests but no status.json, so their findings are unknown; commit status.json or run with --no-verify", testsDirRel)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := lockDirWithTimeout(ctx, dir, true, testTimeout)
	if err != nil {
		return nil, err
	}
	if err := allTestsRecorded(dir, s.Saved); err != nil {
		return nil, err
	}
	return s.Saved, nil
}

// allTestsRecorded stops the check when a test script has no status entry: it
// would never run, so editing status.json could silence a red test.
func allTestsRecorded(dir string, saved []locktest.Saved) error {
	known := map[string]bool{}
	for _, s := range saved {
		known[filepath.Base(s.Path)] = true
	}
	entries, err := os.ReadDir(filepath.Join(dir, testsDirRel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sh") && !known[e.Name()] {
			return fmt.Errorf("%s/%s has no entry in status.json; run `redgreen lock` again or delete it", testsDirRel, e.Name())
		}
	}
	return nil
}

// warnSavedTests says, before any saved test runs, that the directory's
// shell scripts are about to execute with this user's privileges. hint names
// the flag that skips them, for a repository the user did not write.
func warnSavedTests(w io.Writer, dir, hint string) {
	has, err := hasTestFiles(dir)
	if err != nil || !has {
		return
	}
	fmt.Fprintf(w, "warning: running shell scripts from %s; %s if you do not trust this repository\n",
		filepath.Join(dir, testsDirRel), hint)
}

func hasTestFiles(dir string) (bool, error) {
	entries, err := os.ReadDir(filepath.Join(dir, testsDirRel))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(entries) > 0, nil
}

// decide judges findings and saved tests. A finding is accepted when the
// baseline lists it or a suppression covers it. Otherwise it fails unless
// its proof was refuted. A saved test still red for a finding that is not
// accepted fails too, whether or not the finding is in the scan. states is
// only consulted when verified is set.
func decide(findings []finding.Finding, base *baseline.File, states []locktest.Saved, verified bool) *checkSummary {
	s := &checkSummary{Verified: verified, Findings: len(findings), Failures: []Issue{}}
	byID := make(map[string]*finding.Finding, len(findings))
	newIdx := map[string]int{}

	for i := range findings {
		f := &findings[i]
		byID[f.ID] = f
		_, suppressed := base.Suppressed(f.ID)
		switch {
		case base.Contains(f.ID):
			s.Baselined++
		case suppressed:
			s.Suppressed++
		case f.Proof != nil && f.Proof.Verdict == string(proof.VerdictRefuted):
			s.Refuted++
		default:
			s.New++
			newIdx[f.ID] = len(s.Failures)
			s.Failures = append(s.Failures, issueFor(f.ID, f, reasonNewFinding))
		}
	}

	if verified {
		for _, sv := range states {
			if sv.State != locktest.StateRed {
				continue
			}
			if base.Contains(sv.FindingID) {
				continue
			}
			if _, ok := base.Suppressed(sv.FindingID); ok {
				continue
			}
			s.Red++
			if i, ok := newIdx[sv.FindingID]; ok {
				s.Failures[i].Test = sv.Path
				s.Failures[i].Reason = reasonNewAndRed
				continue
			}
			iss := issueFor(sv.FindingID, byID[sv.FindingID], reasonStillRed)
			iss.Test = sv.Path
			s.Failures = append(s.Failures, iss)
		}
	}

	s.Pass = len(s.Failures) == 0
	return s
}

// redIssues lists the saved tests that are still red, each with the file,
// line and evidence of its finding when the scan still reports it.
func redIssues(findings []finding.Finding, states []locktest.Saved) []Issue {
	byID := make(map[string]*finding.Finding, len(findings))
	for i := range findings {
		byID[findings[i].ID] = &findings[i]
	}
	var out []Issue
	for _, sv := range states {
		if sv.State != locktest.StateRed {
			continue
		}
		iss := issueFor(sv.FindingID, byID[sv.FindingID], reasonStillRed)
		iss.Test = sv.Path
		out = append(out, iss)
	}
	return out
}

// issueFor fills an Issue from a finding; f may be nil when the scan no
// longer reports it.
func issueFor(id string, f *finding.Finding, reason string) Issue {
	iss := Issue{Reason: reason, FindingID: id, Verdict: unprovenVerdict}
	if f == nil {
		return iss
	}
	iss.Rule = f.RuleID
	iss.File = fingerprint.NormalizePath(f.Location.Path)
	iss.Line = f.Location.StartLine
	if f.Proof != nil {
		iss.Verdict = f.Proof.Verdict
		iss.Evidence = clip(scrub.Snippet(f.Proof.Evidence))
	}
	if iss.Evidence == "" {
		iss.Evidence = clip(scrub.Message(f.Message))
	}
	return iss
}

func clip(s string) string {
	r := []rune(s)
	if len(r) <= maxEvidenceRunes {
		return s
	}
	return string(r[:maxEvidenceRunes]) + "..."
}

func (s *checkSummary) text() string {
	verdict := "pass"
	if !s.Pass {
		verdict = fmt.Sprintf("fail, %d problem(s)", len(s.Failures))
	}
	return fmt.Sprintf("check: %s; %d findings, %d new, %d still-red tests -> %s, %s",
		verdict, s.Findings, s.New, s.Red, s.MarkdownPath, s.SARIFPath)
}

// printCheck writes the verdict and one line per failure.
func printCheck(w io.Writer, s *checkSummary) {
	verdict := "PASS"
	if !s.Pass {
		verdict = fmt.Sprintf("FAIL (%d problem(s))", len(s.Failures))
	}
	fmt.Fprintf(w, "check: %s: %d findings, %d baselined, %d suppressed, %d refuted, %d new, %d saved test(s) red\n",
		verdict, s.Findings, s.Baselined, s.Suppressed, s.Refuted, s.New, s.Red)
	for _, f := range s.Failures {
		loc := "(no location)"
		if f.File != "" {
			loc = scrub.Line(f.File)
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", scrub.Line(f.File), f.Line)
			}
		}
		fmt.Fprintf(w, "  %s  %s  rule=%s  verdict=%s", f.Reason, loc, scrub.Line(f.Rule), scrub.Line(f.Verdict))
		if f.Test != "" {
			fmt.Fprintf(w, "  test=%s", scrub.Line(f.Test))
		}
		fmt.Fprintln(w)
		if f.Evidence != "" {
			fmt.Fprintf(w, "    evidence: %s\n", scrub.Line(f.Evidence))
		}
	}
	if s.MarkdownPath != "" {
		fmt.Fprintf(w, "report: %s, %s\n", s.MarkdownPath, s.SARIFPath)
	}
}
