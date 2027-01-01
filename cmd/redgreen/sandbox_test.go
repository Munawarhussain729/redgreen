package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSandboxInstallRejectsURLDependencyBeforeDocker(t *testing.T) {
	dir := t.TempDir()
	pkg := `{"dependencies":{"express":"4.19.2","evil":"http://10.0.0.5/evil.tgz"}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runSandbox(context.Background(), []string{"install", dir}); code != 1 {
		t.Fatalf("install with a private dependency = %d, want 1", code)
	}
	if code := runSandbox(context.Background(), []string{"run", "--allow-url-dependencies", dir}); code != 2 {
		t.Fatalf("run with the install-only flag = %d, want usage error 2", code)
	}
	if code := runSandbox(context.Background(), []string{"install", "--bogus", dir}); code != 2 {
		t.Fatalf("unknown flag = %d, want usage error 2", code)
	}
}
