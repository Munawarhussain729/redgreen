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
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest/store"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

const (
	testsDir               = ".redgreen/tests"
	stateFile              = ".redgreen/tests/status.json"
	scanFile               = ".redgreen/findings.sarif"
	defaultTestOutputLimit = 64 * 1024 // combined stdout and stderr
)

// DefaultTestTimeout is the time limit for one saved test unless a caller
// sets another.
const DefaultTestTimeout = 30 * time.Second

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

// Failure records a finding whose test could not be written or run. The
// lock goes on with the other findings and reports the failure at the end.
type Failure struct {
	FindingID string `json:"findingId"`
	Path      string `json:"path,omitempty"`
	Reason    string `json:"reason"`
}

// Report is the outcome of a lock or verify run.
type Report struct {
	Saved    []Saved
	Rejected []Rejected
	Failed   []Failure
}

// executor runs a generated test in the project directory and returns its
// exit code. Tests are expected to exit non-zero while vulnerable.
type executor func(ctx context.Context, dir string, argv []string) (int, string, error)

func shellExecutor(ctx context.Context, dir string, argv []string) (int, string, error) {
	return shellWithLimits(ctx, dir, argv, DefaultTestTimeout, defaultTestOutputLimit)
}

// limitedOutput keeps the prefix for diagnostics and cancels the command
// as soon as its combined stdout and stderr would exceed the limit.
type limitedOutput struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
	cancel   context.CancelFunc
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	remaining := w.limit - w.buf.Len()
	if len(p) > remaining {
		w.buf.Write(p[:remaining])
		w.exceeded = true
		w.cancel()
	} else {
		w.buf.Write(p)
	}
	// Consume the entire write even when truncated so the copy loop
	// cannot turn the limit into an unrelated short-write error.
	return len(p), nil
}

func shellWithLimits(ctx context.Context, dir string, argv []string, timeout time.Duration, maxOutput int) (int, string, error) {
	if len(argv) == 0 {
		return 0, "", fmt.Errorf("empty test command")
	}
	// The script gets an empty HOME, so the user's git, docker and ssh
	// configuration and credentials are not on its path.
	home, err := os.MkdirTemp("", "redgreen-home-")
	if err != nil {
		return 0, "", fmt.Errorf("create test home: %w", err)
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// Bound waits even if a descendant keeps a pipe open after the
	// shell exits. On supported systems cancellation also kills the
	// process group, not just the shell.
	cmd.WaitDelay = time.Second
	configureTestProcess(cmd)
	cmd.Dir = dir
	cmd.Env = testEnv(home)
	out := limitedOutput{limit: maxOutput, cancel: cancel}
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if out.exceeded {
		return 0, out.buf.String(), fmt.Errorf("test exceeded output limit (%d bytes)", maxOutput)
	}
	if err == nil {
		return 0, out.buf.String(), nil
	}
	// A killed test is not evidence that the issue is still present.
	// Preserve cancellation/deadline errors rather than saving a red test.
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.Canceled) {
			return 0, out.buf.String(), fmt.Errorf("test cancelled: %w", ctxErr)
		}
		return 0, out.buf.String(), fmt.Errorf("test did not complete (time limit %s): %w", timeout, ctxErr)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), out.buf.String(), nil
	}
	return 0, out.buf.String(), err
}

// testEnv is all a saved test gets: an empty HOME and a few variables. The
// scripts come from the repository, so tokens in the caller's environment must
// not reach them.
func testEnv(home string) []string {
	env := []string{"HOME=" + home}
	for _, k := range []string{"PATH", "TMPDIR", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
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
	return NewRunnerWithTimeout(gen, DefaultTestTimeout)
}

// NewRunnerWithTimeout is NewRunner with a time limit for each saved test.
func NewRunnerWithTimeout(gen generatorSet, timeout time.Duration) *Runner {
	exec := func(ctx context.Context, dir string, argv []string) (int, string, error) {
		return shellWithLimits(ctx, dir, argv, timeout, defaultTestOutputLimit)
	}
	return &Runner{gen: gen, exec: exec}
}

// Lock writes a test for every confirmed proof whose finding is in the
// latest scan, runs it, and keeps only those that fail. A test that passes
// on the current tree cannot lock the issue and is rejected. Tests saved by
// earlier locks stay, so verify still guards findings that have since been
// fixed. A finding that cannot be locked is recorded in Failed and the
// others go on.
func (r *Runner) Lock(ctx context.Context, dir string) (*Report, error) {
	recs, err := store.Load(dir)
	if err != nil {
		return nil, err
	}
	scan, err := latestScan(dir)
	if err != nil {
		return nil, err
	}
	recs = inScan(recs, scan)
	prev, err := readStateIfPresent(dir)
	if err != nil {
		return nil, err
	}

	report := &Report{}
	var fresh []Saved
	rankRepeats(recs)
	for _, rec := range recs {
		if rec.Result.Verdict != proof.VerdictConfirmed || rec.Result.Reproducer == nil {
			continue
		}
		saved, ok := r.lockOne(ctx, dir, rec, report)
		if ok {
			fresh = append(fresh, saved)
			report.Saved = append(report.Saved, saved)
		}
	}

	replaced := map[string]bool{}
	for _, s := range fresh {
		replaced[s.FindingID] = true
	}
	states := make([]Saved, 0, len(prev)+len(fresh))
	for _, s := range prev {
		if !replaced[s.FindingID] {
			states = append(states, s)
		}
	}
	states = append(states, fresh...)
	if err := writeState(dir, states); err != nil {
		return nil, err
	}
	return report, nil
}

// lockOne generates, writes and runs the test for one proof. It returns the
// saved test when the test is red. Otherwise the file it wrote is put back
// as it was, and the outcome goes into the report.
func (r *Runner) lockOne(ctx context.Context, dir string, rec store.Record, report *Report) (Saved, bool) {
	id := rec.Result.FindingID
	fail := func(path string, err error) (Saved, bool) {
		// A generator error can echo a pattern that holds a secret.
		report.Failed = append(report.Failed, Failure{FindingID: id, Path: path, Reason: scrub.Snippet(err.Error())})
		return Saved{}, false
	}

	t, err := r.gen.Generate(ctx, dir, rec.Finding, rec.Result)
	if err != nil {
		return fail("", err)
	}
	if err := checkTestPath(t.Path); err != nil {
		return fail(t.Path, err)
	}

	full := filepath.Join(dir, t.Path)
	orig, readErr := os.ReadFile(full)
	existed := readErr == nil
	restore := func() error {
		if existed {
			return os.WriteFile(full, orig, 0o644)
		}
		if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return fail(t.Path, err)
	}
	if err := os.WriteFile(full, t.Content, 0o644); err != nil {
		return fail(t.Path, err)
	}

	code, _, err := r.exec(ctx, dir, t.RunCmd)
	if err != nil {
		if rerr := restore(); rerr != nil {
			err = fmt.Errorf("%w; restore %s: %v", err, t.Path, rerr)
		}
		return fail(t.Path, fmt.Errorf("run test: %w", err))
	}
	if code == 0 {
		if err := restore(); err != nil {
			return fail(t.Path, err)
		}
		report.Rejected = append(report.Rejected, Rejected{
			FindingID: id,
			Path:      t.Path,
			Reason:    "test passed on the vulnerable tree",
		})
		return Saved{}, false
	}
	return Saved{
		FindingID: id,
		Path:      t.Path,
		RunCmd:    t.RunCmd,
		State:     StateRed,
	}, true
}

// latestScan returns the IDs of the findings in the latest scan, or nil when
// no scan has been written.
func latestScan(dir string) (map[string]bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, scanFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	fs, err := sarif.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse findings: %w", err)
	}
	ids := make(map[string]bool, len(fs))
	for _, f := range fs {
		id := f.ID
		if id == "" {
			id = stage1.Fingerprint(f)
		}
		ids[id] = true
	}
	return ids, nil
}

// inScan keeps the proofs whose finding the latest scan reports. A proof for
// a finding the scan no longer reports is left over from an earlier scan.
// With no scan on record every proof is kept.
func inScan(recs []store.Record, scan map[string]bool) []store.Record {
	if scan == nil {
		return recs
	}
	out := make([]store.Record, 0, len(recs))
	for _, rec := range recs {
		if scan[rec.Result.FindingID] {
			out = append(out, rec)
		}
	}
	return out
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
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no saved tests in %s; run %q first", testsDir, "redgreen lock <dir>")
	}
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
		// sh follows a symlink to any file on the machine, so only a regular
		// file in the tests directory may run. A missing file stays a red test.
		if fi, err := os.Lstat(filepath.Join(dir, states[i].Path)); err == nil && !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("test %s is not a regular file", states[i].Path)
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

// readStateIfPresent returns the saved tests, or none when no lock has run.
func readStateIfPresent(dir string) ([]Saved, error) {
	states, err := readState(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return states, err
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
