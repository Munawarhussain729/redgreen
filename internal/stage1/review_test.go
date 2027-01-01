package stage1

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestTrivyDiscardsDatabaseAfterFailedRun(t *testing.T) {
	for msg, keep := range map[string]bool{
		"exit status 137":                          false,
		"exit status 1: init error: DB error: bad": false,
		"exit status 1: parse error in main.tf":    true,
	} {
		cacheHome := t.TempDir()
		t.Setenv("REDGREEN_CACHE_DIR", cacheHome)
		f := &fakeDocker{digests: map[string]string{"img/trivy:v1": "sha256:t"}}
		r, _ := newTestRunner(t, f, []toolSpec{{name: "trivy", image: "img/trivy:v1"}})
		write := writeTrivyDB(t, false)
		r.docker = deadlineDocker{fakeDocker: f, onDigest: f.ImageDigest, onRun: func(ctx context.Context, o RunOptions) error {
			if err := write(ctx, o); err != nil {
				return err
			}
			return errors.New(msg)
		}}
		if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(filepath.Join(cacheHome, "trivy-db", "db"))
		if (err == nil) != keep {
			t.Errorf("%q: database kept=%v, want %v", msg, err == nil, keep)
		}
	}
}

func TestClassifyFileConservativeCases(t *testing.T) {
	langs := map[string]bool{}
	for _, name := range []string{"main.C", "go.mod", "go.sum", ".npmrc", "Makefile", "Containerfile.dev"} {
		if !classifyFile(name, langs) {
			t.Errorf("%s is unknown", name)
		}
	}
	if !langs["cpp"] || !langs["dockerfile"] {
		t.Errorf("languages = %v", langs)
	}
}
