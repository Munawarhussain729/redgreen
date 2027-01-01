package stage1

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type deadlineDocker struct {
	*fakeDocker
	onDigest func(context.Context, string) (string, error)
	onRun    func(context.Context, RunOptions) error
}

func (d deadlineDocker) ImageDigest(ctx context.Context, image string) (string, error) {
	return d.onDigest(ctx, image)
}

func (d deadlineDocker) Run(ctx context.Context, opts RunOptions) error {
	return d.onRun(ctx, opts)
}

// A caller need not supply a deadline to bound the Docker calls.
func TestRunnerSetsScannerDeadline(t *testing.T) {
	f := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "toola", image: "img/a:v1"}})
	r.SetToolTimeout(3 * time.Minute)
	var imageDeadline, runDeadline time.Time
	r.docker = deadlineDocker{
		fakeDocker: f,
		onDigest: func(ctx context.Context, image string) (string, error) {
			d, ok := ctx.Deadline()
			if !ok {
				return "", errors.New("image lookup has no deadline")
			}
			imageDeadline = d
			return f.ImageDigest(ctx, image)
		},
		onRun: func(ctx context.Context, opts RunOptions) error {
			d, ok := ctx.Deadline()
			if !ok {
				return errors.New("scanner has no deadline")
			}
			runDeadline = d
			return f.Run(ctx, opts)
		},
	}
	result, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Ran) != 1 || len(result.Skipped) != 0 {
		t.Fatalf("expected tool to run with a deadline: %+v", result)
	}
	if !imageDeadline.Equal(runDeadline) {
		t.Fatalf("image and scan have different deadlines: %s, %s", imageDeadline, runDeadline)
	}
	if time.Until(runDeadline) <= 0 {
		t.Fatal("scanner deadline must be in the future")
	}
	if remaining := time.Until(runDeadline); remaining < 2*time.Minute || remaining > 3*time.Minute {
		t.Fatalf("configured scanner timeout not applied: %s", remaining)
	}
}

// A timed out scan must be skipped even if it wrote a parseable finding.
// An independent successful tool still runs; the failed report stays uncached.
func TestRunnerTimeoutDoesNotCachePartialReport(t *testing.T) {
	const image = "img/a:v1"
	const other = "img/b:v1"
	f := &fakeDocker{
		digests: map[string]string{image: "sha256:a", other: "sha256:b"},
		reports: map[string]string{image: toolAReport, other: cleanReport},
	}
	r, _ := newTestRunner(t, f, []toolSpec{
		{name: "toola", image: image},
		{name: "toolb", image: other},
	})
	// Only the scanner that hangs gets the short limit. The healthy one keeps
	// the full budget, so a slow runner cannot time it out as well.
	r.toolTimeout = 3 * time.Minute
	r.toolTimeouts = map[string]time.Duration{"toola": 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r.docker = deadlineDocker{
		fakeDocker: f,
		onDigest:   f.ImageDigest,
		onRun: func(ctx context.Context, opts RunOptions) error {
			if err := f.Run(ctx, opts); err != nil {
				return err
			}
			if opts.Image != image {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		},
	}
	dir := t.TempDir()
	result, err := r.Run(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal("scan waited for the caller's deadline, not the per-tool limit")
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Tool != "toola" ||
		!strings.Contains(result.Skipped[0].Reason, "toola timed out") {
		t.Fatalf("timed out scanner not correctly skipped: %+v", result)
	}
	if len(result.Ran) != 1 || result.Ran[0] != "toolb" || len(result.Findings) != 0 {
		t.Fatalf("partial results accepted or independent tool lost: %+v", result)
	}
	// A fresh context and healthy Docker should rerun only the failed tool.
	r.docker = f
	r.toolTimeouts = nil
	r.toolTimeout = DefaultToolTimeout
	retry, err := r.Run(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(retry.Skipped) != 0 || len(retry.Findings) != 1 || f.runsFor(image) != 2 || f.runsFor(other) != 1 {
		t.Fatalf("failed scan was cached or successful cache lost: %+v, runs=%v", retry, f.runs)
	}
}

// An image lookup/pull that stalls is bounded by the same tool deadline.
func TestRunnerTimesOutImageLookup(t *testing.T) {
	f := &fakeDocker{}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "toola", image: "img/a:v1"}})
	r.toolTimeouts = map[string]time.Duration{"toola": 50 * time.Millisecond}
	var runCalled bool
	r.docker = deadlineDocker{
		fakeDocker: f,
		onDigest: func(ctx context.Context, _ string) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		},
		onRun: func(context.Context, RunOptions) error {
			runCalled = true
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := r.Run(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal("image lookup waited for caller's deadline, not the per-tool limit")
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Tool != "toola" ||
		!strings.Contains(result.Skipped[0].Reason, "toola timed out") ||
		len(result.Ran) != 0 || runCalled {
		t.Fatalf("image timeout not correctly skipped: %+v (run called: %v)", result, runCalled)
	}
}

func TestRunnerTimeoutMessageSuggestsFlag(t *testing.T) {
	f := &fakeDocker{}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "toola", image: "img/a:v1"}})
	r.toolTimeout = 20 * time.Millisecond
	r.docker = deadlineDocker{
		fakeDocker: f,
		onDigest: func(ctx context.Context, _ string) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		},
		onRun: f.Run,
	}
	result, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Skipped) != 1 || !strings.Contains(result.Skipped[0].Reason, "--scanner-timeout") {
		t.Fatalf("timeout message has no flag hint: %+v", result.Skipped)
	}
}

func TestRunnerRespectsCanceledParent(t *testing.T) {
	f := &fakeDocker{}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "toola", image: "img/a:v1"}})
	var dockerCalled bool
	r.docker = deadlineDocker{
		fakeDocker: f,
		onDigest: func(context.Context, string) (string, error) {
			dockerCalled = true
			return "", errors.New("should not run")
		},
		onRun: f.Run,
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := r.Run(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Skipped) != 1 || !strings.Contains(result.Skipped[0].Reason, "toola canceled") ||
		len(result.Ran) != 0 || dockerCalled {
		t.Fatalf("canceled parent ignored: %+v (Docker called: %v)", result, dockerCalled)
	}
}
