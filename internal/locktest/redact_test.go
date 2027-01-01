package locktest_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// A reason built from a generator error can echo the pattern it rejected.
// The value must not reach the report or the CLI.
func TestLockFailureReasonIsRedacted(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir)
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	repro := proof.Reproducer{
		Kind:  "secret-regex",
		Files: map[string]string{"path": "config/app.yml", "pattern": secret + "(", "line": "7"},
	}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), proofJSON(t, repro, proof.VerdictConfirmed), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := locktest.NewRunner(generator.New()).Lock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Failed) != 1 {
		t.Fatalf("failed = %+v, want one failure", rep.Failed)
	}
	if strings.Contains(rep.Failed[0].Reason, secret) {
		t.Fatalf("failure reason kept the value: %q", rep.Failed[0].Reason)
	}
}
