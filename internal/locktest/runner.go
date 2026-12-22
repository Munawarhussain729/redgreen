package locktest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest/store"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

const (
	testsDir  = ".redgreen/tests"
	stateFile = ".redgreen/tests/status.json"
)

// State is the observed colour of a saved test: red while the issue is
// present, green once it has been fixed.
type State string

const (
	StateRed   State = "red"
	StateGreen State = "green"
)

// Saved records a generated test and its last observed state.
type Saved struct {
	FindingID string   `json:"findingId"`
	Path      string   `json:"path"`
	RunCmd    []string `json:"runCmd"`
	State     State    `json:"state"`
}

// Rejected describes a test that passed on the vulnerable tree. It is a
// bug in the reproducer, so the test is not kept.
type Rejected struct {
	FindingID string `json:"findingId"`
	Path      string `json:"path"`
	Reason    string `json:"reason"`
}

// Report is the outcome of a lock or verify run.
type Report struct {
	Saved    []Saved
	Rejected []Rejected
}

// executor runs a generated test in the project directory and returns its
// exit code. Tests are expected to exit non-zero while vulnerable.
type executor func(ctx context.Context, dir string, argv []string) (int, string, error)

func shellExecutor(ctx context.Context, dir string, argv []string) (int, string, error) {
	if len(argv) == 0 {
		return 0, "", fmt.Errorf("empty test command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		return 0, out.String(), nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), out.String(), nil
	}
	return 0, out.String(), err
}

// generatorSet builds a Test from a confirmed proof. A generator.Registry
// satisfies it by dispatching on the reproducer kind.
type generatorSet interface {
	Generate(ctx context.Context, dir string, f finding.Finding, r proof.Result) (Test, error)
}

// Runner generates, checks and re-runs regression tests.
type Runner struct {
	gen  generatorSet
	exec executor
}

func NewRunner(gen generatorSet) *Runner {
	return &Runner{gen: gen, exec: shellExecutor}
}

// Lock writes a test for every confirmed proof with a reproducer, runs it,
// and keeps only those that fail. A test that passes on the current tree
// cannot lock the issue and is rejected.
func (r *Runner) Lock(ctx context.Context, dir string) (*Report, error) {
	recs, err := store.Load(dir)
	if err != nil {
		return nil, err
	}

	report := &Report{}
	states := make([]Saved, 0)
	rankRepeats(recs)
	for _, rec := range recs {
		if rec.Result.Verdict != proof.VerdictConfirmed || rec.Result.Reproducer == nil {
			continue
		}
		t, err := r.gen.Generate(ctx, dir, rec.Finding, rec.Result)
		if err != nil {
			return nil, err
		}
		if err := checkTestPath(t.Path); err != nil {
			return nil, err
		}

		full := filepath.Join(dir, t.Path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(full, t.Content, 0o644); err != nil {
			return nil, err
		}

		code, _, err := r.exec(ctx, dir, t.RunCmd)
		if err != nil {
			return nil, fmt.Errorf("run test %s: %w", t.Path, err)
		}
		if code == 0 {
			if err := os.Remove(full); err != nil {
				return nil, err
			}
			report.Rejected = append(report.Rejected, Rejected{
				FindingID: rec.Finding.ID,
				Path:      t.Path,
				Reason:    "test passed on the vulnerable tree",
			})
			continue
		}
		saved := Saved{
			FindingID: rec.Finding.ID,
			Path:      t.Path,
			RunCmd:    t.RunCmd,
			State:     StateRed,
		}
		states = append(states, saved)
		report.Saved = append(report.Saved, saved)
	}

	if err := writeState(dir, states); err != nil {
		return nil, err
	}
	return report, nil
}

// rankRepeats numbers the confirmed findings that flag the same pattern in
// the same file, in line order, so their tests can tell how many of the
// identical lines must go. Findings on one line share a number.
func rankRepeats(recs []store.Record) {
	key := func(r *proof.Reproducer) string {
		return r.Kind + "\x00" + r.Files["path"] + "\x00" + r.Files["pattern"]
	}
	flagged := func(rec store.Record) bool {
		return rec.Result.Verdict == proof.VerdictConfirmed && rec.Result.Reproducer != nil &&
			rec.Result.Reproducer.Files["pattern"] != ""
	}
	lines := map[string][]int{}
	for _, rec := range recs {
		if !flagged(rec) {
			continue
		}
		k := key(rec.Result.Reproducer)
		line, _ := strconv.Atoi(rec.Result.Reproducer.Files["line"])
		if !slices.Contains(lines[k], line) {
			lines[k] = append(lines[k], line)
		}
	}
	for _, l := range lines {
		slices.Sort(l)
	}
	for _, rec := range recs {
		if !flagged(rec) {
			continue
		}
		line, _ := strconv.Atoi(rec.Result.Reproducer.Files["line"])
		rank := slices.Index(lines[key(rec.Result.Reproducer)], line) + 1
		rec.Result.Reproducer.Files["rank"] = strconv.Itoa(rank)
	}
}

// Verify re-runs the saved tests and records them as green when they now
// pass and red while they still fail.
func (r *Runner) Verify(ctx context.Context, dir string) (*Report, error) {
	states, err := readState(dir)
	if err != nil {
		return nil, err
	}
	report := &Report{}
	for i := range states {
		// status.json comes from the project, so its command is never
		// trusted: only a script under testsDir is run, with sh.
		if err := checkTestPath(states[i].Path); err != nil {
			return nil, err
		}
		if filepath.Ext(states[i].Path) != ".sh" {
			return nil, fmt.Errorf("test path %q is not a .sh script", states[i].Path)
		}
		states[i].RunCmd = []string{"sh", states[i].Path}
		code, _, err := r.exec(ctx, dir, states[i].RunCmd)
		if err != nil {
			return nil, fmt.Errorf("run test %s: %w", states[i].Path, err)
		}
		if code == 0 {
			states[i].State = StateGreen
		} else {
			states[i].State = StateRed
		}
		report.Saved = append(report.Saved, states[i])
	}
	if err := writeState(dir, states); err != nil {
		return nil, err
	}
	return report, nil
}

func checkTestPath(p string) error {
	clean := filepath.Clean(p)
	rel, err := filepath.Rel(testsDir, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == "." {
		return fmt.Errorf("test path %q is outside %s", p, testsDir)
	}
	return nil
}

func readState(dir string) ([]Saved, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, fmt.Errorf("read test state: %w", err)
	}
	var states []Saved
	if err := json.Unmarshal(b, &states); err != nil {
		return nil, fmt.Errorf("parse test state: %w", err)
	}
	return states, nil
}

func writeState(dir string, states []Saved) error {
	full := filepath.Join(dir, stateFile)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(states, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(full, append(b, '\n'), 0o644)
}
