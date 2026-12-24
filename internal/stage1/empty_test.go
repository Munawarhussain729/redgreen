package stage1

import (
	"context"
	"errors"
	"testing"
)

type noPackages struct{ DockerClient }

func (noPackages) ImageDigest(context.Context, string) (string, error) { return "sha", nil }
func (noPackages) Run(context.Context, RunOptions) error {
	return errors.New("exit status 128: No package sources found, --help for usage information.")
}

func TestNoPackageFilesIsNotASkip(t *testing.T) {
	dir := t.TempDir()
	res, err := NewRunner(noPackages{}, NewCache(dir)).Run(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Ran) != 1 || res.Ran[0] != "osv-scanner" {
		t.Fatalf("ran %v, want only osv-scanner", res.Ran)
	}
}
