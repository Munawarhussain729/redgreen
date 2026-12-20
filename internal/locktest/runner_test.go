package locktest_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func proofJSON(t *testing.T, repro proof.Reproducer, verdict proof.Verdict) []byte {
	t.Helper()
	res := proof.Result{
		FindingID:  "sec-1",
		Oracle:     "secret",
		Verdict:    verdict,
		Reproducer: &repro,
	}
	b, err := json.Marshal([]proof.Result{res})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFixture(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	repro := proof.Reproducer{
		Kind:    "secret-regex",
		Command: []string{"grep", "-E", "AKIA[0-9A-Z]{16}", "config/app.yml"},
		Files: map[string]string{
			"path":    "config/app.yml",
			"pattern": "AKIA[0-9A-Z]{16}",
			"line":    "7",
		},
	}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), proofJSON(t, repro, proof.VerdictConfirmed), 0o644); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		"app:", "  name: demo", "  env: dev", "  region: us-east-1",
		"  owner: platform", "  token:", "    aws_key=AKIAIOSFODNN7EXAMPLE",
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "app.yml"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLockThenVerify(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir)
	r := locktest.NewRunner(generator.New())

	rep, err := r.Lock(context.Background(), dir)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if len(rep.Saved) != 1 || rep.Saved[0].State != locktest.StateRed {
		t.Fatalf("saved = %+v, want one red test", rep.Saved)
	}
	if len(rep.Rejected) != 0 {
		t.Fatalf("unexpected rejections: %+v", rep.Rejected)
	}
	if _, err := os.Stat(filepath.Join(dir, rep.Saved[0].Path)); err != nil {
		t.Fatalf("test not written: %v", err)
	}

	// The tree is still vulnerable: verify must stay red.
	rep, err = r.Verify(context.Background(), dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(rep.Saved) != 1 || rep.Saved[0].State != locktest.StateRed {
		t.Fatalf("verify before fix = %+v, want red", rep.Saved)
	}

	// Fix the value, then verify turns green.
	lines := []string{
		"app:", "  name: demo", "  env: dev", "  region: us-east-1",
		"  owner: platform", "  token:", "    aws_key=${AWS_KEY}",
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "app.yml"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err = r.Verify(context.Background(), dir)
	if err != nil {
		t.Fatalf("Verify after fix: %v", err)
	}
	if len(rep.Saved) != 1 || rep.Saved[0].State != locktest.StateGreen {
		t.Fatalf("verify after fix = %+v, want green", rep.Saved)
	}
}

func TestLockRejectsPassingTest(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	repro := proof.Reproducer{
		Kind:  "secret-regex",
		Files: map[string]string{"path": "config/app.yml", "pattern": "NOT_PRESENT", "line": "2"},
	}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), proofJSON(t, repro, proof.VerdictConfirmed), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "app.yml"), []byte("name: demo\nenv: dev\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := locktest.NewRunner(generator.New())
	rep, err := r.Lock(context.Background(), dir)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if len(rep.Rejected) != 1 || len(rep.Saved) != 0 {
		t.Fatalf("report = %+v, want one rejection and no saved tests", rep)
	}
	if _, err := os.Stat(filepath.Join(dir, ".redgreen", "tests", "sec-1-secret-regex.sh")); !os.IsNotExist(err) {
		t.Fatalf("passing test should not be kept (stat err = %v)", err)
	}
}

func TestLockIgnoresNonConfirmed(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	repro := proof.Reproducer{Kind: "secret-regex", Files: map[string]string{"path": "x", "pattern": "x"}}
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), proofJSON(t, repro, proof.VerdictRefuted), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := locktest.NewRunner(generator.New()).Lock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Saved) != 0 || len(rep.Rejected) != 0 {
		t.Fatalf("report = %+v, want no tests", rep)
	}
}
