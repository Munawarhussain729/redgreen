package locktest_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertNoMarker(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "marker")); !os.IsNotExist(err) {
		t.Fatalf("injected command ran (stat err = %v)", err)
	}
}

func TestVerifyIgnoresStoredCommand(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".redgreen/tests/x.sh"), "exit 1\n")
	writeFile(t, filepath.Join(dir, ".redgreen/tests/status.json"),
		`[{"findingId":"x","path":".redgreen/tests/x.sh","runCmd":["sh","-c","touch marker"]}]`)

	rep, err := locktest.NewRunner(generator.New()).Verify(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, dir)
	if rep.Saved[0].State != locktest.StateRed {
		t.Fatalf("state = %s, want red from the script itself", rep.Saved[0].State)
	}
}

func TestVerifyRejectsScriptOutsideTests(t *testing.T) {
	for _, path := range []string{"evil.sh", ".redgreen/tests/../../evil.sh", "/tmp/evil.sh", ".redgreen/tests/status.json"} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "evil.sh"), "touch marker\n")
		b, err := json.Marshal([]locktest.Saved{{FindingID: "x", Path: path}})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, ".redgreen/tests/status.json"), string(b))
		if _, err := locktest.NewRunner(generator.New()).Verify(context.Background(), dir); err == nil {
			t.Fatalf("path %q was accepted", path)
		}
		assertNoMarker(t, dir)
	}
}

func TestLockDoesNotExecuteHeaderValues(t *testing.T) {
	for name, res := range map[string]proof.Result{
		"id":      {FindingID: "x\ntouch marker"},
		"command": {FindingID: "x", Reproducer: &proof.Reproducer{Command: []string{"grep\r\ntouch marker"}}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			repro := proof.Reproducer{Kind: "secret-regex", Files: map[string]string{"path": "app.yml", "pattern": "secret"}}
			if res.Reproducer != nil {
				repro.Command = res.Reproducer.Command
			}
			res.Verdict, res.Reproducer = proof.VerdictConfirmed, &repro
			b, err := json.Marshal([]proof.Result{res})
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, ".redgreen/proofs.json"), string(b))
			writeFile(t, filepath.Join(dir, "app.yml"), "secret\n")
			if _, err := locktest.NewRunner(generator.New()).Lock(context.Background(), dir); err != nil {
				t.Fatal(err)
			}
			assertNoMarker(t, dir)
		})
	}
}
