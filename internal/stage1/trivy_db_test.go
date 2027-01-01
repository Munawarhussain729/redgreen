package stage1

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTrivyDB stands in for Trivy writing its vulnerability database into the
// persistent cache mount, then blocks until the run is stopped.
func writeTrivyDB(t *testing.T, stall bool) func(ctx context.Context, opts RunOptions) error {
	t.Helper()
	return func(ctx context.Context, opts RunOptions) error {
		for _, m := range opts.Mounts {
			if m.Target != "/cache" {
				continue
			}
			dbDir := filepath.Join(m.Source, "db")
			if err := os.MkdirAll(dbDir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dbDir, "trivy.db"), []byte("partial"), 0o600); err != nil {
				return err
			}
		}
		if stall {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
}

// A timed-out Trivy run may leave a half-written database in the shared cache.
// That database must be removed so the next run downloads a fresh copy.
func TestRunnerTrivyDiscardsDatabaseAfterTimeout(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("REDGREEN_CACHE_DIR", cacheHome)

	f := &fakeDocker{digests: map[string]string{"img/trivy:v1": "sha256:t"}}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "trivy", image: "img/trivy:v1"}})
	r.toolTimeout = 50 * time.Millisecond
	r.docker = deadlineDocker{fakeDocker: f, onDigest: f.ImageDigest, onRun: writeTrivyDB(t, true)}

	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || len(res.Ran) != 0 {
		t.Fatalf("timed out trivy not skipped: %+v", res)
	}
	db := filepath.Join(cacheHome, "trivy-db", "db")
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatalf("incomplete trivy database kept after a timeout: stat err=%v", err)
	}
}

// A run that finishes keeps its database, so later scans stay fast.
func TestRunnerTrivyKeepsDatabaseAfterCompletedRun(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("REDGREEN_CACHE_DIR", cacheHome)

	f := &fakeDocker{digests: map[string]string{"img/trivy:v1": "sha256:t"}}
	r, _ := newTestRunner(t, f, []toolSpec{{name: "trivy", image: "img/trivy:v1"}})
	r.docker = deadlineDocker{fakeDocker: f, onDigest: f.ImageDigest, onRun: writeTrivyDB(t, false)}
	f.reports = map[string]string{"img/trivy:v1": cleanReport}

	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cacheHome, "trivy-db", "db", "trivy.db")); err != nil {
		t.Fatalf("completed run lost its database: %v", err)
	}
}
